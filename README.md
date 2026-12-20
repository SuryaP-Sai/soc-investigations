# SOC Investigations Portfolio

Hands-on blue team investigations, written up as SOC case reports with timelines, IOCs, MITRE ATT&CK mappings and detection ideas.

**Author:** Sai Surya Ponnada | MSc Cybersecurity, University of Southampton | [LinkedIn](https://www.linkedin.com/in/sai-surya-ponnada)

## Cases

| # | Case | Platform | Category | Key skills |
|---|---|---|---|---|
| 1 | [Unit42 – Backdoored UltraVNC Initial Access](HTB-Sherlock-Unit42/README.md) | Hack The Box Sherlocks | Windows Endpoint | Sysmon, Event Viewer, timestomping detection, VirusTotal |
| 2 | [Logjammer – Windows Event Log Tampering & Persistence](Logjammer/README.md) | Hack The Box Sherlocks | Windows Endpoint | Event Viewer, Security/System/Firewall/Defender/PowerShell log analysis, persistence & defence-evasion detection, MITRE ATT&CK mapping |
| 3 | [Campfire-1 – Kerberoasting Detection](Campfire1/) | Hack The Box Sherlocks | Active Directory | Event Viewer, DC 4769, PowerShell 4104, Prefetch (PECmd), MITRE ATT&CK |
| 4 | [Campfire-2 – AS-REP Roasting Detection](Campfire2/) | Hack The Box Sherlocks | Active Directory | Event Viewer, DC 4768/4769, IP pivoting, MITRE ATT&CK |
| 5 | [Brutus – Linux SSH Brute Force & Backdoor Account](Brutus/README.md) | Hack The Box Sherlocks | Linux Endpoint | auth.log & wtmp correlation (utmpdump), grep/awk, session tracking by sshd PID, persistence & sudo abuse detection, Python triage tool, MITRE ATT&CK |

## Method
Every case follows the same structure: summary → investigation steps → evidence → IOCs → ATT&CK mapping → timeline → response → lessons learned.

> All write-ups cover retired or free content, in line with each platform's rules.
