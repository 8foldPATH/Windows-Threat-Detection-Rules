# WTD-001: PowerShell Started With an Encoded Command

| | |
| --- | --- |
| **Detection ID** | WTD-001 |
| **Rule file** | [`proc_creation_win_powershell_encoded_command.yml`](proc_creation_win_powershell_encoded_command.yml) |
| **ATT&CK** | Execution: [T1059.001 PowerShell](https://attack.mitre.org/techniques/T1059/001/) · Stealth: [T1027.010 Command Obfuscation](https://attack.mitre.org/techniques/T1027/010/) |
| **Log source** | Sigma `process_creation` (Windows) |
| **Severity** | Medium |
| **Sigma status** | `test` |
| **Validation status** | Lab-validated on 9 December 2026 (Sysmon Event ID 1) |

## Description

Alerts when `powershell.exe` or `pwsh.exe` starts with `-EncodedCommand` or one of its short forms (`-e`, `-ec`, `-en`, `-enc`, `-enco...`), written with either a `-` or a `/` prefix. It also recognises renamed copies of PowerShell through the `OriginalFileName` field.

## Threat scenario

An attacker who can already run code (through a malicious document, a stolen account or a remote-management tool) starts PowerShell with a Base64-encoded command. The encoding hides the real command, often a download cradle or an in-memory loader, from anyone reading the command line and from simple keyword detections. Commodity malware loaders and hands-on-keyboard intruders both use it.

## Required telemetry

| Source | Event | Prerequisite |
| --- | --- | --- |
| Sysmon | 1 (Process Create) | Sysmon config logs all process creation ([`lab/sysmon/sysmon-config.xml`](../../../lab/sysmon/sysmon-config.xml)) |
| Security | 4688 (optional) | "Process Creation" auditing plus "Include command line in process creation events" ([`lab/audit-policy/Enable-LabLogging.ps1`](../../../lab/audit-policy/Enable-LabLogging.ps1)) |
| PowerShell/Operational | 4104 (for triage) | Script block logging, which records the **decoded** command |

## Detection logic

- `selection_powershell`: the process is PowerShell. `Image` ends with `\powershell.exe` or `\pwsh.exe`, **or** `OriginalFileName` is `PowerShell.EXE` or `pwsh.dll`. The second check catches renamed copies.
- `selection_encoded_flag`: the command line contains one of the encoded-command spellings. Each is surrounded by spaces, except `-enco` and `/enco`, which cover every longer form up to `-EncodedCommand`.
- `condition`: both must be true.

The spaces matter. `-ExecutionPolicy` also starts with `-e`; matching ` -e ` with a trailing space keeps it out.

## Example activity

```
"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -enc VwByAGkAdABlAC0ATwB1AHQAcAB1AHQAIAAnAFcAVABEAEwALQBUAGUAcwB0ACAAVwBUAEQALQAwADAAMQAgAGUAbgBjAG8AZABlAGQAIABjAG8AbQBtAGEAbgBkACcA
```

Decoded (from event 4104): `Write-Output 'WTDL-Test WTD-001 encoded command'`

## Testing

**Method:** [`lab/simulations/WTD-001.ps1`](../../../lab/simulations/WTD-001.ps1) ran on the lab VM (Windows Server 2025, built-in Sysmon) on 9 December 2026. It started PowerShell with a harmless encoded command four times, once per flag spelling, then ran two look-alike commands. The 15 minutes of logs were exported with [`lab/Export-LabLogs.ps1`](../../../lab/Export-LabLogs.ps1) and hunted on a Mac with Chainsaw v2.13.1 using its `sigma-event-logs-all.yml` mapping.

| Case | Flag in the command line | Expected | Result |
| --- | --- | --- | --- |
| True positive | `-EncodedCommand` | Alert | Alert (Sysmon 1) |
| True positive | `-enc` | Alert | Alert (Sysmon 1) |
| True positive | `-e` | Alert | Alert (Sysmon 1) |
| True positive | `/enc` | Alert | Alert (Sysmon 1) |
| True negative | `-ExecutionPolicy Bypass -Command ...` | No alert | No alert |
| True negative | `-Command ...` | No alert | No alert |

**Result:** 4 detections on 4 events, all true positives. Both look-alikes appear in the logs (Sysmon 1, Security 4688 and PowerShell 4104) and were not detected. Nothing else in the window triggered the rule. Script block logging recorded the decoded command for all four true positives.

**Evidence:** [`evidence/WTD-001/chainsaw-hunt-2026-12-09.txt`](../../../evidence/WTD-001/chainsaw-hunt-2026-12-09.txt) and [`.json`](../../../evidence/WTD-001/chainsaw-hunt-2026-12-09.json).

## Expected false positives

- Configuration management and deployment tools (for example ConfigMgr, Intune or other remote-management agents) that pass scripts in encoded form.
- Software installers and monitoring agents.
- In-house admin scripts.

None appeared in the lab, but the lab VM is quiet. Expect more in a real environment.

## Tuning recommendations

- **Baseline first:** run the rule over 7 to 30 days of real data and list which parent processes, users and hosts trigger it.
- **Exclude known-good tools by parent process path plus signature or hash**, not by command-line text, which an attacker can copy.
- **Keep exclusions narrow** (a specific parent and a specific user) and document why each one exists.
- **Raise severity to high** when the parent is an Office application, a browser, a script host (`wscript.exe`, `cscript.exe`, `mshta.exe`) or a web server process.

## Known limitations

- **Other dash characters:** PowerShell also accepts en dashes, em dashes and horizontal bars, which this rule misses. Sigma's `windash` modifier would cover them, but Chainsaw v2.13.1 doesn't support it.
- **Unusual separators:** a flag followed by a tab or a quote instead of a space isn't matched.
- **PowerShell without `powershell.exe`:** attackers can run PowerShell inside another program (by loading `System.Management.Automation`), so no PowerShell process starts.
- **No encoding at all:** attackers can skip `-EncodedCommand` and obfuscate in other ways. This rule complements detections on script block content; it doesn't replace them.
- **`pwsh.exe` untested:** it's in the rule, but PowerShell 7 isn't installed on the lab VM.
- **Security 4688 not validated:** the same command lines are logged in 4688, but Chainsaw v2.13.1 maps Sigma's `Image` field only to Sysmon's `Image`, not to 4688's `NewProcessName`, so in Chainsaw the rule only matched Sysmon events.
- **Lab realism:** the test account is the built-in Administrator, and a quiet lab VM says little about false-positive rates on busy production systems.

## Triage guidance

1. **Who and where:** the user, the host and the parent process.
2. **What ran:** read the decoded command from event 4104 for the same process and time. To decode it by hand, Base64-decode it, then read the result as UTF-16LE.
3. **Escalate** if the command downloads content, runs code in memory (`IEX`, `Invoke-Expression`), changes security settings, or the parent process is unusual.

## References

- [MITRE ATT&CK T1059.001: PowerShell](https://attack.mitre.org/techniques/T1059/001/)
- [MITRE ATT&CK T1027.010: Command Obfuscation](https://attack.mitre.org/techniques/T1027/010/)
- [Microsoft Learn: about_PowerShell_exe](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_powershell_exe)
- [Microsoft Learn: about_Logging_Windows](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_logging_windows)
