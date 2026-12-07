# Campfire-2: AS-REP Roasting Detection (HTB Sherlock)

| | |
|---|---|
| **Platform** | Hack The Box Sherlocks |
| **Category** | SOC / DFIR · Active Directory |
| **Evidence** | Domain controller Security log (EVTX) only |
| **Tools** | Windows Event Viewer (XML view, XPath filtering) |
| **Verdict** | True positive: AS-REP Roasting of `arthur.kyle` from 172.17.79.129, performed using compromised account `happy.grunwald` |

---

## 1. Summary
The security system alerted on an old, unused admin account requesting a ticket from the KDC. The DC Security log confirmed an **AS-REP Roasting attack**: a Kerberos TGT was requested for **arthur.kyle** with **pre-authentication disabled (PreAuthType 0)** and **RC4 encryption (0x17)**. That gave the attacker material encrypted with arthur.kyle's password hash to crack offline. Pivoting on the source IP found the account the attacker was operating from: **happy.grunwald**.

## 2. Background: what AS-REP Roasting is
Normally, a user must prove their identity before the DC issues a TGT (**Kerberos pre-authentication**). If pre-authentication is disabled on an account (`Do not require Kerberos preauthentication`), **anyone** can request a TGT for it. Part of the DC's reply (the **AS-REP**) is encrypted with the account's password hash, so the attacker can crack it offline with no failed logons or lockouts.

| | Kerberoasting | AS-REP Roasting |
|---|---|---|
| Ticket attacked | Service ticket (TGS) | TGT reply (AS-REP) |
| DC event | 4769 | **4768** |
| Target | Account with an SPN | Account with **pre-auth disabled** |
| Key indicator | Encryption 0x17 | **PreAuthType 0** + encryption 0x17 |

## 3. Investigation steps

### Step 1: Find the AS-REP request (Event 4768)
- Filtered the DC Security log for **Event ID 4768** (Kerberos TGT requested).
- Narrowed to requests **without pre-authentication**:
  ```xml
  *[System[EventID=4768]] and *[EventData[Data[@Name='PreAuthType']='0']]
  ```

![XPath filter PreAuthType 0](images/03-xpath-filter.png)

- Read the timestamp from the XML `SystemTime` field (UTC).

| Field | Value |
|---|---|
| TimeCreated (UTC) | **2024-05-29 06:36:40** |
| Computer | DC01.forela.local |
| TargetUserName | **arthur.kyle** |
| TargetSid | **S-1-5-21-3239415629-1862073780-2394361899-1601** |
| ServiceName | krbtgt |
| PreAuthType | **0** (no pre-authentication) |
| TicketEncryptionType | **0x17** (RC4-HMAC) |
| Status | 0x0 (success, so the AS-REP was issued) |
| IpAddress | ::ffff:**172.17.79.129** |
| IpPort | 61965 |

![DC 4768 with PreAuthType 0](images/01-dc-4768-preauth0.png)


**Key point:** in a 4768, `TargetUserName` is the account the ticket is **for**. With pre-authentication disabled, anyone can ask for it, so **arthur.kyle is the victim, not the requester**. The only trace of the requester is the **source IP**.

### Step 2: Identify the compromised account (pivot on IP)
With no artefacts from the source machine, I pivoted on **172.17.79.129** within the same DC log, looking for Kerberos activity that requires a real, authenticated user.

- Filtered **Event ID 4769** (service ticket requested) from the same IP:
  ```xml
  *[System[EventID=4769]] and *[EventData[Data[@Name='IpAddress']='::ffff:172.17.79.129']]
  ```
- Ignored machine accounts (names ending in `$`).

| Field | Value |
|---|---|
| TargetUserName | **happy.grunwald@FORELA.LOCAL** |
| ServiceName | DC01$ |
| TicketEncryptionType | 0x12 (AES, normal) |
| IpAddress | ::ffff:172.17.79.129 |
| IpPort | 61975 (close to the 4768's 61965, consistent with the same activity) |
| Status | 0x0 |

![DC 4769 from the same IP](images/02-dc-4769-ip-pivot.png)


**Why this is trustworthy:** a 4769 can only be requested with a valid TGT from a proper logon, so `TargetUserName` here is the **authenticated user on the attacking machine**.

## 4. Findings
| Question | Answer |
|---|---|
| Attack time (UTC) | 2024-05-29 06:36:40 |
| Targeted account | arthur.kyle |
| Targeted account SID | S-1-5-21-3239415629-1862073780-2394361899-1601 |
| Source IP (compromised asset) | 172.17.79.129 |
| Compromised account used | happy.grunwald |

## 5. Indicators of compromise
| Type | Value |
|---|---|
| Source IP | 172.17.79.129 |
| Compromised account | happy.grunwald |
| Targeted account | arthur.kyle (SID ...-1601) |
| Behaviour | 4768 with PreAuthType 0 and RC4 for a dormant admin account |

## 6. MITRE ATT&CK mapping
| Tactic | Technique | Evidence |
|---|---|---|
| Credential Access | **T1558.004** Steal or Forge Kerberos Tickets: AS-REP Roasting | 4768, PreAuthType 0, 0x17 |
| Defense Evasion / Initial Access | T1078.002 Valid Accounts: Domain Accounts | Activity from authenticated account happy.grunwald |

## 7. Detection ideas
- **SIEM rule:** Event 4768 where `PreAuthType = 0`, especially with `TicketEncryptionType = 0x17`. Legitimate use is rare, so alerts should be low-noise.
- **Context:** escalate when the target is a privileged, dormant or disabled-in-practice account.
- **Preventive audit:** list accounts with pre-auth disabled and review each one:
  ```powershell
  Get-ADUser -Filter {DoesNotRequirePreAuth -eq $true} -Properties DoesNotRequirePreAuth
  ```
- **Deception:** a decoy account with pre-auth disabled and no legitimate use. Any 4768 for it is malicious.

## 8. Response and recommendations
1. **arthur.kyle:** re-enable Kerberos pre-authentication, reset the password (long and random), and disable the account if it's no longer needed.
2. **happy.grunwald:** treat as compromised. Reset credentials, revoke sessions and review recent activity.
3. **172.17.79.129:** isolate and triage the host to work out how happy.grunwald was compromised and what else ran there.
4. Hunt for activity by arthur.kyle after 06:36:40 UTC, in case the hash has already been cracked and used.
5. Audit all accounts for `DoesNotRequirePreAuth`, enforce AES and phase out RC4.

## 9. Lessons learned
- **4768 = "for whom", 4769 = "by whom".** In AS-REP Roasting the 4768 names the victim. The 4769 from the same IP reveals the attacker's real account.
- **The IP is the pivot** when there are no endpoint artefacts.
- **Dormant privileged accounts are high-value targets.** An alert on an unused admin account is worth investigating straight away.
- **Offline cracking is invisible.** The 4768 request is the only point where defenders can detect the attack.
