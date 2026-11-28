# Controlled Windows Failed-Logon Investigation

**Project:** VirtualBox SOC Home Lab  
**Event date:** October 16, 2026  
**Evidence reviewed:** November 12, 2026  
**Disposition:** Expected, authorized lab activity

## Summary

I intentionally attempted to launch a Windows process using the nonexistent local account `JADE\soc_lab_test_01`. Windows rejected the authentication attempt and recorded Security Event 4625. The Universal Forwarder delivered the event to Splunk Enterprise on Ubuntu, where I located it using the test username and exported the original event text.

This validates collection and manual investigation of a known failed logon. The exported event supports an invalid username as the specific failure cause. Automated alerting and malicious activity were not demonstrated by this test.

## Lab environment

| Component | Role |
|---|---|
| VirtualBox | Hypervisor |
| `SOC-FINANCE-01` | Windows 11 VM label; Windows hostname reported as `Jade` |
| Splunk Universal Forwarder | Collects Windows Application, Security, and System logs |
| `SOC-SPLUNK-01` | Ubuntu VM running Splunk Enterprise |
| Internal network `SOC-LAB` | Lab communication: Windows `192.168.50.20`, Splunk `192.168.50.10` |
| TCP port `9997` | Splunk receiving port |

## Evidence

Original export: [`controlled_failed-logons_4625.txt`](../Evidence/controlled_failed-logons_4625.txt)

| Property | Verified value |
|---|---|
| Export size | 2,176 bytes |
| Matching event records in export | 1 |
| SHA-256 | `d54bfa2a0d0b85d2cbe7dc11445f122d5f774562e7cf61add56dcc425168b793` |
| Raw timestamp | `10/16/2026 08:02:29.139 PM` (no UTC offset included) |
| Log / event ID | Security / `4625` |
| Record number | `71561` |
| Computer | `Jade` |
| Requesting subject account | `JADE\janet` |
| Failed target account | `JADE\soc_lab_test_01` |
| Target security ID | `S-1-0-0` |
| Logon type | `2` — Interactive |
| Failure reason | Unknown user name or bad password |
| Status / sub-status | `0xC000006D` / `0xC0000064` |
| Caller process | `C:\Windows\System32\svchost.exe` |
| Caller process ID | `0x9e0` |
| Source address / port | `::1` / `0` |
| Logon process / authentication package | `seclogo` / `Negotiate` |

The export includes a local username and security identifiers, but no password values. The original export is retained unchanged; the hash identifies the exact bytes reviewed and does not independently authenticate their origin or establish an earlier chain of custody.

## Test method

The test used PowerShell credentials for a local account that had not been created. A made-up, non-empty password was entered at the credential prompt.

```powershell
$labCred = Get-Credential -UserName "JADE\soc_lab_test_01" -Message "SOC lab test"
Start-Process cmd.exe -Credential $labCred
```

The process-launch attempt returned an authentication error. Earlier `runas` attempts returned an inability to acquire password input; those input errors were not treated as proof of a recorded authentication failure.

## Splunk investigation

I selected **All time** to include the historical test and searched for its unique username:

```spl
index=* host="Jade" source="WinEventLog:Security" EventCode=4625 "soc_lab_test_01"
```

I expanded the event and compared the requesting subject, failed target account, logon type, status codes, process, and source address. I then exported the result as **Raw Events**.

A broader search returned five failed-logon events during the review: the controlled test and four earlier baseline events.

```spl
index=* host="Jade" source="WinEventLog:Security" EventCode=4625
```

This broader query was saved as the report **SOC Lab - Windows Failed Logons**. Saving a report preserves a reusable search; a scheduled alert was not configured in this exercise.

## Findings

- **Failure cause:** `0xC000006D` indicates an authentication failure; the more specific sub-status `0xC0000064` is consistent with an unknown or invalid username. This matches the intentionally nonexistent test account.
- **Account distinction:** `JADE\janet` is the subject requesting the logon. The failed target is `JADE\soc_lab_test_01`; these fields serve different purposes.
- **Local context:** Logon Type 2 identifies an interactive logon request, and `::1` is IPv6 loopback. Together with the known test procedure, these support a locally initiated test. Type 2 does not by itself establish that a person typed credentials at the sign-in screen.
- **Process context:** Windows recorded `svchost.exe` as the caller. This path alone does not identify the hosted service or prove a process is trustworthy.
- **Disposition:** The event matches the authorized test. No successful login or compromise was established by the evidence reviewed.

## Timestamp handling

The historical test appeared in Splunk at **11:02:29.139 PM**, while its raw event text recorded **8:02:29.139 PM** on October 16. I retained both observations and did not assign an authoritative UTC timestamp to the raw text, which lacks an offset.

During troubleshooting, Windows had been configured for Pacific time while Ubuntu used `America/Toronto`. Windows was changed to `Eastern Standard Time`. After an initial NTP resynchronization failure, restarting Windows Time and running `w32tm /resync /rediscover` succeeded. A subsequent status check showed Leap Indicator 0 and an NTP source.

On November 12, both VMs reported the Toronto offset `-05:00`. I created a new Application event to validate current timestamp handling:

```powershell
eventcreate /T INFORMATION /ID 100 /L APPLICATION /SO SOCLabTest /D "SOC timestamp verification"
```

Splunk's Time column and the new event's raw timestamp both displayed **November 12, 2026, 3:42:33.765 PM**. This verifies matching displayed times for that fresh event. It does not retroactively correct the historical record or prove how the earlier three-hour difference arose.

## Lessons learned

- Validate collection with a uniquely identifiable, controlled test.
- Distinguish password-input errors from authentication failures recorded by Windows.
- Separate the requesting subject from the account whose logon failed.
- Use specific sub-status codes to refine a generic failure message.
- Preserve original exports and document timestamp discrepancies before correlating events.
- Match SPL field capitalization exactly; a misspelled grouping field can yield an empty statistics table even when base events match.

## References

- [Microsoft: Security Event 4625 and field/status-code interpretation](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4625)
- [Microsoft: Windows Time service tools and settings](https://learn.microsoft.com/en-us/windows-server/networking/windows-time-service/windows-time-service-tools-and-settings)
- [Microsoft: eventcreate](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/eventcreate)
- [Splunk: Export data using Splunk Web](https://help.splunk.com/en/splunk-enterprise/search/search-manual/9.4/export-search-results/export-data-using-splunk-web)
## Screenshot evidence

### Windows logs received
Application, Security, and System logs arriving from the Windows workstation.

![Windows logs received in Splunk](../Screenshots/11_Windows_event_logs_received_in_Splunk.png)

### Controlled failed logon detected
The search identifies Event 4625 for the test account `soc_lab_test_01`. The historical timestamp difference is discussed in the timestamp-handling section.

![Controlled Event 4625 detected](../Screenshots/20_Controlled_4625_detected_in_splunk.png)

### Fresh-event timestamp validation
The fresh test event shows matching timestamps in Splunk’s Time column and raw event text.

![Fresh event timestamp alignment](../Screenshots/22_Fresh_event-timestamp-alignment_verified.png)
