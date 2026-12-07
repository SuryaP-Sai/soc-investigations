# Campfire-1: Kerberoasting Detection (HTB Sherlock)

| | |
|---|---|
| **Platform** | Hack The Box Sherlocks |
| **Category** | SOC / DFIR · Active Directory |
| **Evidence** | DC Security log (EVTX) · Workstation PowerShell-Operational log (EVTX) · Workstation Prefetch |
| **Tools** | Windows Event Viewer (XML view) · PECmd (Eric Zimmerman) · Excel |
| **Verdict** | True positive: Kerberoasting against `MSSQLService` from workstation `Forela-Wkstn001` |

---

## 1. Summary
A user (Alonzo) reported unusual files on his machine. Correlating logs from the domain controller with artefacts from the workstation confirmed a **Kerberoasting attack** run under `alonzo.spire`. The attacker:

1. loaded **PowerView.ps1** to enumerate Active Directory and find accounts with SPNs,
2. ran **Rubeus.exe** from the user's Downloads folder, and
3. requested a **RC4-encrypted (0x17) service ticket** for **MSSQLService**, which can then be cracked offline to recover the service account's password.

## 2. Background: what Kerberoasting is
Any authenticated domain user can request a Kerberos service ticket (TGS) for any account with a Service Principal Name (SPN). Part of that ticket is encrypted with the **service account's password hash**. An attacker requests the ticket, asks for weak **RC4** encryption, and cracks it **offline**. The cracking produces no failed logons and no lockouts, so the ticket request on the DC is the main point where defenders can detect the attack.

## 3. Investigation steps

### Step 1: DC Security log: find the malicious ticket request
- Filtered for **Event ID 4769** (Kerberos service ticket requested). For reference, 4768 is a TGT request.
- Excluded noise: service names ending in `$` (computer accounts with long random passwords) and `krbtgt`.
- Looked for **Ticket Encryption Type `0x17` (RC4)**. A modern domain normally issues AES tickets (`0x12`), so an RC4 ticket for a user service account stands out.
- Read the timestamp from the XML `SystemTime` field (UTC). The Event Viewer list column shows local time.

![XPath filter for 4769 RC4](images/04-xpath-filter.png)


| Field | Value |
|---|---|
| TimeCreated (UTC) | 2024-05-21 03:18:09 |
| TargetUserName | alonzo.spire@FORELA.LOCAL |
| ServiceName | **MSSQLService** |
| TicketEncryptionType | **0x17 (RC4-HMAC)** |
| TicketOptions | 0x40800000 |
| IpAddress | ::ffff:**172.17.79.129** (IPv4-mapped IPv6) |
| Status | 0x0 (success) |

![DC 4769 with RC4 encryption](images/01-dc-4769-rc4.png)


**Pivot:** the log lives on the DC, but `IpAddress` identifies the **workstation that made the request**. That's the host to investigate next.

### Step 2: Workstation PowerShell log: AD enumeration
- Filtered `Microsoft-Windows-PowerShell/Operational` for **Event ID 4104** (Script Block Logging). PowerShell logged this event at **Level 3 (Warning)** because it flagged the content as suspicious.

| Field | Value |
|---|---|
| TimeCreated (UTC) | **2024-05-21 03:16:32** |
| Computer | Forela-Wkstn001.forela.local |
| Path | **C:\Users\alonzo.spire\Downloads\powerview.ps1** |
| Content | PowerSploit **PowerView.ps1** (logged across 20 script blocks) |

![PowerShell 4104 PowerView](images/02-ps-4104-powerview_1.png)
![PowerShell 4104 PowerView](images/02-ps-4104-powerview_3.png)


PowerView is used to enumerate AD objects, including users with SPNs (Kerberoastable accounts) and abusable ACLs.

### Step 3: Workstation Prefetch: proof the attack tool ran
- Parsed the Prefetch folder with `PECmd.exe -d <Prefetch> --csv <out>` and reviewed the CSV.
- One non-Windows executable stood out: **RUBEUS.EXE** (a C# Kerberos abuse toolkit).

| Field | Value |
|---|---|
| Prefetch file | RUBEUS.EXE-5873E24B.pf |
| Run count | 1 |
| Last run (UTC) | **2024-05-21 03:18:08** |
| Path (as recorded) | `\VOLUME{01d951602330db46-52233816}\USERS\ALONZO.SPIRE\DOWNLOADS\RUBEUS.EXE` |
| Full path | **C:\Users\Alonzo.spire\Downloads\Rubeus.exe** |
| Also loaded | `RUBEUS.EXE:ZONE.IDENTIFIER`, Mark of the Web, so the file was downloaded from the internet |

![PECmd output showing Rubeus](images/03-pecmd-rubeus.png)


**Drive letter:** Prefetch records a volume ID, not a drive letter. This volume holds 206 of the 207 Prefetch entries, including `\WINDOWS\SYSTEM32` binaries, so it's the system drive (**C:**).

## 4. Correlation
Rubeus ran at **03:18:08** on the workstation. The DC logged the RC4 ticket request from that workstation's IP at **03:18:09**, one second later. That links the attack tool on the endpoint to the ticket request on the DC.

## 5. Timeline (UTC, 2024-05-21)
| Time | Host | Source | Event |
|---|---|---|---|
| 03:16:29 | Forela-Wkstn001 | Prefetch | `powershell.exe` executed |
| 03:16:32 | Forela-Wkstn001 | PowerShell 4104 | `powerview.ps1` loaded from Downloads (AD enumeration) |
| 03:18:08 | Forela-Wkstn001 | Prefetch | `Rubeus.exe` executed from Downloads |
| 03:18:09 | DC | Security 4769 | RC4 (0x17) service ticket issued for **MSSQLService** to 172.17.79.129 |

## 6. Indicators of compromise
| Type | Value |
|---|---|
| Host / IP | Forela-Wkstn001 · 172.17.79.129 |
| Account used | alonzo.spire |
| Targeted account | MSSQLService |
| File | C:\Users\alonzo.spire\Downloads\powerview.ps1 |
| File | C:\Users\Alonzo.spire\Downloads\Rubeus.exe |
| Prefetch | RUBEUS.EXE-5873E24B.pf |

## 7. MITRE ATT&CK mapping
| Tactic | Technique | Evidence |
|---|---|---|
| Execution | T1059.001 PowerShell | 4104 script blocks for PowerView |
| Discovery | T1087.002 Account Discovery: Domain Account | PowerView SPN/user enumeration |
| Command and Control | T1105 Ingress Tool Transfer | Rubeus downloaded (Zone.Identifier) |
| Credential Access | T1558.003 Steal or Forge Kerberos Tickets: Kerberoasting | 4769, RC4, MSSQLService |

## 8. Detection ideas
- **SIEM rule:** Event 4769 where `TicketEncryptionType = 0x17`, `ServiceName` doesn't end in `$` and isn't `krbtgt`. Baseline legacy applications that legitimately use RC4.
- **Volume:** one account requesting many service tickets in a short window.
- **PowerShell:** alert on 4104 containing PowerView function names (e.g. `Get-DomainUser`, `Invoke-Kerberoast`) or the PowerSploit header.
- **Endpoint:** execution of known offensive tools (Rubeus) from user-writable paths such as Downloads. Sysmon Event ID 1 or EDR gives the full path and command line.
- **Deception:** a honeypot SPN account that no legitimate process ever requests a ticket for.

## 9. Response and recommendations
1. **Reset the MSSQLService password straight away**, assuming the ticket has been or will be cracked. Use a 25+ character random password, or move to a **gMSA**.
2. Review MSSQLService logons after 03:18 UTC for signs the account has been used.
3. Isolate and triage Forela-Wkstn001. Remove PowerView and Rubeus, and confirm how they were downloaded.
4. Reset `alonzo.spire`'s credentials and check how the account was compromised.
5. Disable RC4 for Kerberos where possible and enforce AES.
6. Audit all SPN accounts. Remove unnecessary SPNs and apply least privilege.

## 10. Lessons learned
- **Correlate across hosts.** The DC shows *what* happened and *from where*; the endpoint shows *how*.
- **The ticket request is the detection point.** Offline cracking leaves no logs, so the 4769 is the best chance to catch the attack.
- **Time zones matter.** Event Viewer's list view shows local time; the XML `SystemTime` and PECmd output are UTC.
- **Know your artefacts.** Prefetch proves execution and stores volume IDs, not drive letters, so they have to be mapped back to a drive.
