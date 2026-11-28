# VB-SOC-Homelab

A hands-on Security Operations Center (SOC) home lab built in VirtualBox. A Windows 11 endpoint forwards its event logs to Splunk SIEM, and I use controlled tests to practise detection, investigation and incident documentation.

## Lab architecture

| Component | Role | IP |
| --- | --- | --- |
| Windows 11 (`SOC-FINANCE-01`, hostname `Jade`) | Monitored endpoint with Splunk Universal Forwarder | 192.168.50.20 |
| Ubuntu (`SOC-SPLUNK-01`) | Splunk Enterprise (receiving on TCP 9997) | 192.168.50.10 |
| Kali Linux | Attack simulation | 192.168.50.30 |

All VMs sit on an isolated VirtualBox internal network (`SOC-LAB`). The forwarder sends Windows Security, System and Application logs to Splunk.

```
Kali Linux ──(simulated attacks)──> Windows 11 ──(Universal Forwarder)──> Splunk on Ubuntu ──> Investigation & alerts
```

## Investigations

| # | Investigation | Skills shown | Status |
| --- | --- | --- | --- |
| 1 | [Controlled Windows Failed-Logon Investigation](Reports/Controlled_Failed_Logon_Investigation.md) | Event ID 4625 analysis, status/sub-status codes, evidence hashing, NTP/timestamp troubleshooting | Complete |
| 2 | SMB password guessing from Kali + Splunk alerting | Brute-force detection, success-after-failure correlation, scheduled alerts, MITRE ATT&CK T1110 | In progress |
- [Lab setup and investigation screenshots](Screenshots/)
## Highlights from investigation 1

- Validated end-to-end log collection with a uniquely named, controlled failed logon.
- Used sub-status `0xC0000064` to confirm an invalid-username failure and separated the requesting account from the failed target account.
- Preserved the original export unchanged and recorded its SHA-256 hash.
- Found a three-hour timestamp gap between VMs, corrected time-zone and NTP settings, and verified the fix with a fresh test event.

## Repository layout

```
Reports/    Written investigation reports
Evidence/   Original raw event exports referenced by the reports
```

Verify an evidence file against the hash in its report:

```bash
sha256sum Evidence/controlled_failed-logons_4625.txt
```

## Tools

VirtualBox · Windows 11 · Ubuntu · Kali Linux · Splunk Enterprise · Splunk Universal Forwarder · SPL · PowerShell

## Disclaimer

All activity in this lab is authorized and runs on an isolated network I own. Account names, hostnames and IP addresses belong to lab VMs only.
