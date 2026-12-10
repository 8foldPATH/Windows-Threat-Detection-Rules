# WTD-003: Cmd.exe Runs a Chain of Discovery Commands

| | |
| --- | --- |
| **Detection ID** | WTD-003 |
| **Rule file** | [`proc_creation_win_cmd_discovery_command_chain.yml`](proc_creation_win_cmd_discovery_command_chain.yml) |
| **ATT&CK** | Execution: [T1059.003 Windows Command Shell](https://attack.mitre.org/techniques/T1059/003/) · Discovery: [T1033 System Owner/User Discovery](https://attack.mitre.org/techniques/T1033/), [T1087.001 Local Account](https://attack.mitre.org/techniques/T1087/001/), [T1082 System Information Discovery](https://attack.mitre.org/techniques/T1082/), [T1016 System Network Configuration Discovery](https://attack.mitre.org/techniques/T1016/) |
| **Log source** | Sigma `process_creation` (Windows) |
| **Severity** | Medium |
| **Sigma status** | `test` |
| **Validation status** | Lab-validated on 10 December 2026 (Sysmon Event ID 1) |

## Description

Alerts when a single `cmd.exe` command line runs **both** an identity or account discovery command (`whoami`, `net user`, `net localgroup`, `net group`, `quser`) **and** a host or network discovery command (`ipconfig`, `systeminfo`, `hostname`, `netstat`, `arp -a`, `tasklist`, `nltest`, `route print`). It also recognises renamed copies of `cmd.exe` through the `OriginalFileName` field.

## Threat scenario

Straight after gaining access, an attacker needs to know which account they are running as and what kind of machine they have landed on. Malware, web shells and command-and-control tools often send this as one `cmd.exe /c` line, for example:

```
cmd.exe /c whoami & hostname & ipconfig /all
```

`&` runs the next command whatever happens, and `&&` runs it only if the previous one succeeded. Either way, one process creation event records the whole reconnaissance plan in its command line.

## Required telemetry

| Source | Event | Prerequisite |
| --- | --- | --- |
| Sysmon | 1 (Process Create) | Sysmon config logs all process creation ([`lab/sysmon/sysmon-config.xml`](../../../lab/sysmon/sysmon-config.xml)) |
| Security | 4688 (optional) | "Process Creation" auditing plus command-line logging ([`lab/audit-policy/Enable-LabLogging.ps1`](../../../lab/audit-policy/Enable-LabLogging.ps1)). Not validated in Chainsaw (see Known limitations) |

## Detection logic

- `selection_cmd`: the process is `cmd.exe` (`Image` ends with `\cmd.exe`, or `OriginalFileName` is `Cmd.Exe`, which catches renamed copies).
- `selection_identity`: the command line contains an identity or account discovery command.
- `selection_host`: the command line contains a host or network discovery command.
- `condition`: all three must be true.

**Why two families instead of "any two commands":** Sigma conditions can say `1 of` or `all of` a group, but not "2 or more of". This was tested on 10 December 2026: pySigma 2.1.2 rejects `2 of recon_*` with a syntax error, and Chainsaw v2.13.1 can't parse it. Requiring one command from each family guarantees at least two different discovery commands, at the cost of missing chains that use only one family (see Known limitations).

The rule matches only the `cmd.exe` event. The child processes it starts (`whoami.exe`, `ipconfig.exe` and so on) have their own short command lines and don't match.

## Example activity

The command line of a detected event (Sysmon 1, record 4369), started by `powershell.exe`:

```
"C:\Windows\System32\cmd.exe" /c whoami & hostname & ipconfig /all & echo WTDL-Test WTD-003 chain: classic
```

Sysmon then recorded its child processes: `conhost.exe`, `whoami.exe`, `HOSTNAME.EXE` and `ipconfig.exe`.

## Testing

**Method:** [`lab/simulations/WTD-003.ps1`](../../../lab/simulations/WTD-003.ps1) ran on the lab VM (Windows Server 2025, built-in Sysmon) on 10 December 2026. It started `cmd.exe` with `Start-Process`, so the logged command line is exactly the test string, and hid the output. Every command only reads information. The 5 minutes of logs were exported with [`lab/Export-LabLogs.ps1`](../../../lab/Export-LabLogs.ps1) and hunted on a Mac with Chainsaw v2.13.1 using its `sigma-event-logs-all.yml` mapping.

| # | Case | `cmd.exe /c` command line (marker removed) | Expected | Result |
| --- | --- | --- | --- | --- |
| 1 | True positive | `whoami & hostname & ipconfig /all` | Alert | Alert (Sysmon 1, record 4369) |
| 2 | True positive | `whoami /all && net user && systeminfo` | Alert | Alert (record 4374) |
| 3 | True positive | `net localgroup administrators & netstat -ano & tasklist /v` | Alert | Alert (record 4393) |
| 4 | True positive | `quser & arp -a & route print` | Alert | Alert (record 4401) |
| 5 | True positive | `WHOAMI&IPCONFIG` (upper case, no spaces) | Alert | Alert (record 4406) |
| 6 | Known gap | `ipconfig /all & systeminfo & netstat -ano` (host commands only) | No alert (by design) | No alert (record 4410) |
| 7 | True negative | `whoami` on its own | No alert | No alert (record 4415) |
| 8 | True negative | `ver & dir C:\lab` (no discovery) | No alert | No alert (record 4418) |
| 9 | True negative | `powershell.exe -Command "whoami; ipconfig"` (not `cmd.exe`) | No alert | No alert (record 4420) |
| – | True negative | Child process `whoami.exe` started by `cmd.exe` | No alert | No alert (record 4417) |

**Result:** 5 detections on 5 events, all true positives. The look-alikes and child processes were logged and not detected. Nothing else in the window triggered the rule. Security 4688 also recorded all 5 true-positive command lines (records 12661 to 12691).

Case 6 is a genuine reconnaissance chain that the rule deliberately misses. It was run so the gap is measured, not assumed. It isn't stored as a test event, because it isn't a true negative.

**Evidence:**
- Hunt: [`evidence/WTD-003/chainsaw-hunt-2026-12-10.txt`](../../../evidence/WTD-003/chainsaw-hunt-2026-12-10.txt) and [`.json`](../../../evidence/WTD-003/chainsaw-hunt-2026-12-10.json)
- Known gap (case 6): [`evidence/WTD-003/chainsaw-search-known-gap-2026-12-10.json`](../../../evidence/WTD-003/chainsaw-search-known-gap-2026-12-10.json)
- Automated tests: 5 true-positive and 4 true-negative events in [`tests/`](tests/), checked by `pytest` in CI.

## Expected false positives

- Administrators running troubleshooting one-liners, such as `whoami & ipconfig /all` on a support call.
- IT support, inventory, monitoring and remote-support tools that collect user and network details through `cmd.exe`.
- Login scripts or batch jobs that record the user and host for diagnostics.

None appeared in the lab, but the lab VM is quiet. Expect some in a real environment, usually from a few admin accounts and tools.

## Tuning recommendations

- **Baseline first:** run the rule over 7 to 30 days and group hits by parent process, user and host.
- **Exclude known tools by parent process path plus signature**, not by command-line text, which an attacker can copy.
- **Raise severity to high** when the parent is a web server process (`w3wp.exe`, `httpd.exe`, `tomcat`), an Office application, a script host (`wscript.exe`, `cscript.exe`, `mshta.exe`), `rundll32.exe`, or an unusual binary in a user-writable folder. Those parents suggest a web shell, a macro or an implant.
- **Raise severity** when the user is a service account, or when several hosts produce hits within a short time.

## Known limitations

- **One-family chains:** a chain of only host/network commands (case 6) or only identity commands isn't detected. This is the trade-off for not having a "2 or more of" condition.
- **Interactive use:** commands typed into an open `cmd.exe` window don't appear in `cmd.exe`'s own command line, only as separate child processes, so the rule doesn't see them. The same applies to batch files: the command line shows only the file name.
- **Other interpreters:** the same discovery run from PowerShell (case 9), WMI or a C2 tool's built-in commands isn't covered.
- **Keyword matching:** a command line that merely *mentions* the words (for example `echo whoami ipconfig`) would match. Carets (`who^ami`) or environment-variable tricks avoid it.
- **Coverage of the command lists:** commands not listed (for example `net share`, `wmic`, `nbtstat`, `nslookup`, `dsquery`) aren't counted.
- **Security 4688 not validated:** 4688 recorded the same command lines, but Chainsaw v2.13.1 maps Sigma's `Image` field only to Sysmon's `Image`, so in Chainsaw the rule only matched Sysmon events.
- **Lab realism:** a single quiet VM and the built-in Administrator account say little about false-positive rates on busy production systems.

## Triage guidance

1. **Parent process:** this matters most. A parent of `powershell.exe` started by a user is less worrying than `w3wp.exe`, an Office application or an unknown executable.
2. **Who and where:** the user, the host and the logon session. Is this account expected to run admin commands on this host?
3. **What happened next:** look for later activity from the same parent or user, such as downloads (see WTD-002), new accounts, scheduled tasks or services, or access to LSASS.
4. **Escalate** if the parent is unusual, the account is a service account, or the same chain appears on several hosts.

## References

- [MITRE ATT&CK T1059.003: Windows Command Shell](https://attack.mitre.org/techniques/T1059/003/)
- [MITRE ATT&CK T1033: System Owner/User Discovery](https://attack.mitre.org/techniques/T1033/)
- [MITRE ATT&CK T1087.001: Account Discovery: Local Account](https://attack.mitre.org/techniques/T1087/001/)
- [MITRE ATT&CK T1082: System Information Discovery](https://attack.mitre.org/techniques/T1082/)
- [MITRE ATT&CK T1016: System Network Configuration Discovery](https://attack.mitre.org/techniques/T1016/)
