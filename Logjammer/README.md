# HTB Sherlock: Logjammer — Windows Event Log Investigation

**Platform:** Hack The Box (Sherlock, Easy, Retired)

**Category:** DFIR / SOC Analysis

**Tools:** Windows Event Viewer (filtering, XML view), PowerShell `Get-WinEvent`

**Evidence:** `Security.evtx`, `System.evtx`, `Windows PowerShell Operational.evtx`, `Windows Defender Operational.evtx`, `Windows Firewall.evtx`

---

## Scenario

A user, `CyberJunkie`, on host `DESKTOP-887GK2L` performed suspicious activity. Using only the Windows event logs, I reconstructed what the user did, from the first logon through to the clearing of logs.

## Approach

1. Find the user's first interactive logon to anchor the investigation window.
2. Filter each log by relevant event IDs **and** that time window.
3. Attribute events to the user by SID (`S-1-5-21-...-1001`) or logon ID (`0x25f28`) where present, and by timing where the event is logged under SYSTEM.
4. Take every timestamp from the XML `TimeCreated SystemTime` value, which is in UTC.

---

## Findings

### 1. Initial logon (Security, Event ID 4624)

![Logon event 4624](./images/01-logon-4624.png)

![Logon event 4624 details](./images/01-logon-4624-2.png)

| Field | Value |
|---|---|
| Time (UTC) | 2023-03-27 14:37:09 |
| TargetUserName | CyberJunkie |
| LogonType | 2 (Interactive) |
| TargetLogonId | 0x25f28 |

The first successful interactive logon. This logon ID ties later events to the same session.

### 2. Offensive tool downloaded and detected (Defender, Event IDs 1116 / 1117)

![Defender detection 1116](./images/02-defender-detection-1116.png)

![Defender detection 1116 details](./images/02-defender-detection-1116-2.png)

![Defender action 1117](./images/03-defender-action-1117.png)

![Defender action 1117 details](./images/03-defender-action-1117-2.png)

| Field | Value |
|---|---|
| Detected (UTC) | 2023-03-27 14:42:34 |
| Threat | `HackTool:PowerShell/SharpHound.B` (Severity: High, Category: Tool) |
| Path | `C:\Users\CyberJunkie\Downloads\SharpHound-v1.1.0.zip` → `SharpHound.ps1` |
| Origin | Internet (downloaded from GitHub) |
| Action (1117, 14:42:48) | **Quarantine**, for `SharpHound.exe` in the same zip (`HackTool:MSIL/SharpHound!MSR`) |

**SharpHound** is the data collector for BloodHound, used to map Active Directory users, groups and attack paths. The 1117 event records a quarantine attempt, but with error `0x80508023` ("could not find the malware"). The file may already have been removed or moved by the time Defender acted.

### 3. Firewall rule added (Firewall, Event ID 2004)

![Firewall rule 2004](./images/04-firewall-rule-2004.png)

![Firewall rule 2004 details](./images/04-firewall-rule-2004-2.png)

![Firewall rule 2004 details](./images/04-firewall-rule-2004-3.png)

| Field | Value |
|---|---|
| Time (UTC) | 2023-03-27 14:44:43 |
| RuleName | **Metasploit C2 Bypass** |
| Direction | 2 = **Outbound** |
| Protocol | 6 (TCP) |
| RemotePorts | **4444** |
| Action | 3 (Allow) |
| ModifyingUser | CyberJunkie's SID |
| ModifyingApplication | `C:\Windows\System32\mmc.exe` |

This rule allows outbound TCP traffic to port 4444, the default Metasploit listener port. It was created through the Firewall management console. This is preparation for a command-and-control (C2) callback.

### 4. Audit policy changed (Security, Event ID 4719)

![Audit policy 4719](./images/05-audit-policy-4719.png)

![Audit policy 4719 details](./images/05-audit-policy-4719-2.png)

| Field | Value |
|---|---|
| Time (UTC) | 2023-03-27 14:50:03 |
| Category | Object Access |
| Subcategory | **Other Object Access Events** |
| Changes | Success Added |

The event is logged under SYSTEM (`S-1-5-18`), as Windows does for policy changes, so I attributed it by timing within CyberJunkie's session.

**Key link:** *Other Object Access Events* is the subcategory that audits scheduled task creation (4698). Enabling it is why the next event was recorded.

### 5. Scheduled task created for persistence (Security, Event ID 4698)

![Scheduled task 4698](./images/06-scheduled-task-4698.png)

![Scheduled task 4698 XML](./images/06-scheduled-task-4698-2.png)

| Field | Value |
|---|---|
| Time (UTC) | 2023-03-27 14:51:21 |
| TaskName | **HTB-AUTOMATION** |
| Author | DESKTOP-887GK2L\CyberJunkie |
| Command | `C:\Users\CyberJunkie\Desktop\Automation-HTB.ps1` |
| Arguments | `-A cyberjunkie@hackthebox.eu` |
| Trigger | Daily at 09:00 (host local time) |

A user-created daily task running a PowerShell script from the Desktop. This is a persistence mechanism.
*Note:* the task's registration date shows 07:51 local time against 14:51 UTC, which suggests the host clock was set to UTC−7.

### 6. PowerShell command executed (PowerShell Operational, Event ID 4104)

![PowerShell 4104](./images/07-powershell-4104.png)

![PowerShell 4104 details](./images/07-powershell-4104-2.png)

| Field | Value |
|---|---|
| Time (UTC) | 2023-03-27 14:58:33 |
| ScriptBlockText | `Get-FileHash -Algorithm md5 .\Desktop\Automation-HTB.ps1` |

The user calculated the MD5 hash of the same script that the scheduled task runs.

### 7. Event log cleared (System, Event ID 104)

![Log cleared 104](./images/08-log-cleared-104.png)

![Log cleared 104 details](./images/08-log-cleared-104-2.png)

![Log cleared 104 details](./images/08-log-cleared-104-3.png)

| Field | Value |
|---|---|
| Time (UTC) | 2023-03-27 15:01:56 |
| SubjectUserName | CyberJunkie |
| Channel | **Microsoft-Windows-Windows Firewall With Advanced Security/Firewall** |

The user cleared the firewall log, which is where the C2 rule from step 3 was recorded. This is an attempt to remove evidence.
(A clear of the Security log itself would appear as Security Event ID 1102.)

---

## IOCs

| Type | Value |
|---|---|
| Host | DESKTOP-887GK2L |
| User | CyberJunkie (S-1-5-21-3393683511-3463148672-371912004-1001) |
| Firewall rule | Metasploit C2 Bypass (outbound TCP, remote port 4444) |
| Scheduled task | \HTB-AUTOMATION |
| File | C:\Users\CyberJunkie\Desktop\Automation-HTB.ps1 |
| File | C:\Users\CyberJunkie\Downloads\SharpHound-v1.1.0.zip |
| Email (task argument) | cyberjunkie@hackthebox.eu |

## Response

- Disable or contain the CyberJunkie account and isolate DESKTOP-887GK2L.
- Remove the "Metasploit C2 Bypass" firewall rule and the HTB-AUTOMATION scheduled task.
- Collect and analyse Automation-HTB.ps1 (hash, contents) before deletion.
- Confirm SharpHound was quarantined and check for execution or AD enumeration from this host.
- Review network logs for outbound connections to port 4444.
- Restore audit policy to baseline and forward logs to a SIEM so local clearing can't remove evidence.

## Attack timeline (UTC, 2023-03-27)

| Time | Event | Source |
|---|---|---|
| 14:37:09 | CyberJunkie logs on interactively | Security 4624 |
| 14:42:34 | Defender detects SharpHound downloaded from GitHub | Defender 1116 |
| 14:42:48 | Defender quarantine action on SharpHound | Defender 1117 |
| 14:44:43 | Outbound firewall rule "Metasploit C2 Bypass" (TCP 4444) added | Firewall 2004 |
| 14:50:03 | Audit policy: Other Object Access Events, Success enabled | Security 4719 |
| 14:51:21 | Scheduled task HTB-AUTOMATION created | Security 4698 |
| 14:58:33 | `Get-FileHash` run on Automation-HTB.ps1 | PowerShell 4104 |
| 15:01:56 | Firewall event log cleared | System 104 |

## MITRE ATT&CK mapping

| Activity | Technique |
|---|---|
| SharpHound downloaded from GitHub | T1105 Ingress Tool Transfer |
| AD reconnaissance tooling (SharpHound) | T1087.002 Account Discovery: Domain Account |
| Outbound firewall rule for C2 | T1562.004 Impair Defenses: Disable or Modify System Firewall |
| Scheduled task running a script | T1053.005 Scheduled Task/Job: Scheduled Task |
| PowerShell usage | T1059.001 Command and Scripting Interpreter: PowerShell |
| Firewall log cleared | T1070.001 Indicator Removal: Clear Windows Event Logs |

## Detection takeaways

- **Alert on log clearing** (System 104, Security 1102). The clear itself is logged and is a high-fidelity signal.
- **Monitor firewall rule creation** (2004), especially outbound rules to uncommon ports such as 4444 and rules created by non-admin users.
- **Monitor audit policy changes** (4719). Any change to logging configuration outside change management needs review.
- **Watch scheduled tasks** (4698) that run scripts from user-writable paths (Desktop, Downloads, AppData, Temp).
- **Enable PowerShell Script Block Logging** (4104). Without it, step 6 would have been invisible.
- **Correlate across logs.** No single log told the full story; the audit policy → scheduled task link only appears when the Security events are read together.

## Limitations

- The evidence shows SharpHound was **downloaded and detected**. It does not show it was successfully executed.
- No network or Sysmon logs were provided, so I couldn't confirm whether any C2 connection to port 4444 was made.
