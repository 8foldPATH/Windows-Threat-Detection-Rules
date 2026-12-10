# WTD-004: Office Application or Script Host Starts a Shell

| | |
| --- | --- |
| **Detection ID** | WTD-004 |
| **Rule file** | [`proc_creation_win_office_script_host_spawn_shell.yml`](proc_creation_win_office_script_host_spawn_shell.yml) |
| **ATT&CK** | Execution: [T1204.002 User Execution: Malicious File](https://attack.mitre.org/techniques/T1204/002/), [T1059.001 PowerShell](https://attack.mitre.org/techniques/T1059/001/), [T1059.003 Windows Command Shell](https://attack.mitre.org/techniques/T1059/003/), [T1059.007 JavaScript](https://attack.mitre.org/techniques/T1059/007/) |
| **Log source** | Sigma `process_creation` (Windows) |
| **Severity** | High |
| **Sigma status** | `test` |
| **Validation status** | Lab-validated on 10 December 2026 (Sysmon Event ID 1). Script-host parents tested with the real Windows programs; Office parents tested with a **simulated parent** (renamed binary), because Office isn't installed on the lab VM |

## Description

Alerts when a process starts a command or script interpreter it should rarely start:

- an **Office application** (`WINWORD.EXE`, `EXCEL.EXE`, `POWERPNT.EXE`, `OUTLOOK.EXE`, `MSACCESS.EXE`, `ONENOTE.EXE`) starting `cmd.exe`, PowerShell, or a Windows Script Host program (`wscript.exe`, `cscript.exe`, `mshta.exe`); or
- a **Windows Script Host program** (`wscript.exe`, `cscript.exe`, `mshta.exe`) starting `cmd.exe` or PowerShell.

Children are also recognised by `OriginalFileName`, so renamed copies of `cmd.exe` or PowerShell are caught.

## Threat scenario

Most intrusions start with a user opening something. A phishing email carries a Word document with a macro, or a `.js`, `.vbs` or `.hta` file disguised as an invoice. When the user opens it, Word or Windows Script Host starts `cmd.exe` or PowerShell to download and run the next stage. In the process tree this leaves an unusual pairing: `WINWORD.EXE → powershell.exe`, or `wscript.exe → cmd.exe`. Users rarely start a shell this way themselves, so the pairing is a strong signal even when the command line is obfuscated.

## Required telemetry

| Source | Event | Prerequisite |
| --- | --- | --- |
| Sysmon | 1 (Process Create) | Sysmon config logs all process creation ([`lab/sysmon/sysmon-config.xml`](../../../lab/sysmon/sysmon-config.xml)) |
| Security | 4688 (optional) | "Process Creation" auditing ([`lab/audit-policy/Enable-LabLogging.ps1`](../../../lab/audit-policy/Enable-LabLogging.ps1)). Not validated in Chainsaw (see Known limitations) |

## Detection logic

- `selection_parent_office`: `ParentImage` ends with one of the Office program names.
- `selection_parent_script_host`: `ParentImage` ends with `\wscript.exe`, `\cscript.exe` or `\mshta.exe`.
- `selection_child_shell`: the new process is `cmd.exe`, `powershell.exe` or `pwsh.exe`, by `Image` or by `OriginalFileName`.
- `selection_child_script_host`: the new process is `wscript.exe`, `cscript.exe` or `mshta.exe`, by `Image` or by `OriginalFileName`.
- `condition`: (an Office parent **and** a shell or script-host child) **or** (a script-host parent **and** a shell child).

A script host starting another script host isn't included. Script hosts legitimately call each other in some logon scripts, and the dangerous step is the shell that follows.

## Example activity

Detected event (Sysmon 1, record 4512): `wscript.exe` running a double-clickable `.js` file starts a hidden `cmd.exe`.

```
ParentImage: C:\Windows\System32\wscript.exe
Image:       C:\Windows\System32\cmd.exe
CommandLine: "C:\Windows\System32\cmd.exe" /c echo WTDL-Test WTD-004 chain: wscript-cmd
```

The `.js` file contained one line: `new ActiveXObject("WScript.Shell").Run("cmd.exe /c echo ...", 0, true);`. The `0` hides the window, as malware droppers do.

## Testing

**Method:** [`lab/simulations/WTD-004.ps1`](../../../lab/simulations/WTD-004.ps1) ran on the lab VM (Windows Server 2025, built-in Sysmon) on 10 December 2026. It created a test folder, `C:\lab\WTDL-Test-WTD-004\`, containing three small JScript files and a batch file. Each child process only printed a marker. The folder was deleted at the end. The 5 minutes of logs were exported with [`lab/Export-LabLogs.ps1`](../../../lab/Export-LabLogs.ps1) and hunted on a Mac with Chainsaw v2.13.1 using its `sigma-event-logs-all.yml` mapping.

**About the Office cases:** Office isn't installed on the lab VM, and it needs a licence. The Office parents were therefore **simulated**. A copy of `powershell.exe` was renamed `WINWORD.EXE` or `EXCEL.EXE` and used to start the child. Sysmon recorded the expected `ParentImage` (`C:\lab\WTDL-Test-WTD-004\WINWORD.EXE`), which proves the rule's logic matches. It doesn't prove how real Office behaves: real Word normally starts children through its own macro engine. The stand-ins are visible in the evidence, because Sysmon recorded their `OriginalFileName` as `PowerShell.EXE`.

| # | Case | Parent → child | Expected | Result |
| --- | --- | --- | --- | --- |
| 1 | True positive | `wscript.exe` → `cmd.exe` | Alert | Alert (Sysmon 1, record 4512) |
| 2 | True positive | `cscript.exe` → `powershell.exe` | Alert | Alert (record 4516) |
| 3 | True positive (simulated parent) | `WINWORD.EXE` stand-in → `cmd.exe` | Alert | Alert (record 4521) |
| 4 | True positive (simulated parent) | `EXCEL.EXE` stand-in → `powershell.exe` | Alert | Alert (record 4525) |
| 5 | True positive (simulated parent) | `WINWORD.EXE` stand-in → `wscript.exe` | Alert | Alert (record 4529) |
| 6 | True negative | `explorer.exe` → `cmd.exe` (user opens a `.bat`) | No alert | No alert (record 4533) |
| 7 | True negative | `powershell.exe` → `cmd.exe` | No alert | No alert (record 4536) |
| 8 | True negative | `powershell.exe` → `wscript.exe` (the `.js` starts nothing) | No alert | No alert (record 4538) |
| 9 | True negative | `WINWORD.EXE` stand-in → `findstr.exe` (not a shell) | No alert | No alert (record 4542) |
| – | True negative | `powershell.exe` → `WINWORD.EXE` stand-in (a renamed PowerShell, but with the wrong parent) | No alert | No alert (record 4518) |

**Result:** 5 detections on 5 events, all true positives. The look-alikes were logged and not detected. Nothing else in the window triggered the rule. Microsoft Defender raised no alerts. Security 4688 also recorded the activity (20 events mention the test folder or markers).

**Evidence:**
- Hunt: [`evidence/WTD-004/chainsaw-hunt-2026-12-10.txt`](../../../evidence/WTD-004/chainsaw-hunt-2026-12-10.txt) and [`.json`](../../../evidence/WTD-004/chainsaw-hunt-2026-12-10.json)
- Automated tests: 5 true-positive and 5 true-negative events in [`tests/`](tests/), checked by `pytest` in CI.

## Expected false positives

- Office add-ins, macros or document-management tools that a business uses legitimately and that start command-line tools.
- Logon, inventory or admin scripts written in JScript or VBScript that call `cmd.exe` or PowerShell, run by `wscript.exe` or `cscript.exe`.
- Some installers that use `mshta.exe` or a script host for their user interface.

None appeared in the lab, but the lab VM has no Office and no business software. Expect some in a real environment, usually concentrated on a few scripts and add-ins.

## Tuning recommendations

- **Baseline first:** run the rule over 7 to 30 days and list the parent → child pairs, the script paths and the users.
- **Exclude legitimate scripts by full script path plus host group** (for example a specific logon script on a file share run by `cscript.exe`). Never exclude a whole parent such as `wscript.exe`.
- **Raise to critical** when the script or document is in a user-writable location (`Downloads`, `AppData\Local\Temp`, an email attachment cache, or extracted from a ZIP or ISO), or when the child's command line downloads content or is encoded (pair with WTD-001 and WTD-002).
- **Consider extending the child list** in your environment (for example `rundll32.exe`, `regsvr32.exe`, `certutil.exe`, `bitsadmin.exe`) once the baseline is understood.

## Known limitations

- **Real Office not tested:** the Office rows used a renamed binary as the parent (see Testing). The logic is validated; real Office behaviour isn't.
- **Indirect launches:** malware can break the parent-child link. It can start the shell through WMI (parent `WmiPrvSE.exe`), a scheduled task, COM, or by "parent PID spoofing". None of these leave Office or a script host as the parent.
- **Children not listed:** Office starting other living-off-the-land programs (`rundll32.exe`, `regsvr32.exe`, `certutil.exe`, `msiexec.exe`) isn't covered.
- **Renamed parents:** parents are matched by `ParentImage` only, because Sysmon 1 doesn't record the parent's `OriginalFileName`. A renamed script host wouldn't be recognised as a parent.
- **`mshta.exe` and PowerShell 7 untested:** both are in the rule, but neither was run in the lab.
- **Security 4688 not validated:** 4688 recorded the same processes, but Chainsaw v2.13.1 maps Sigma's `Image` field only to Sysmon's `Image`, so in Chainsaw the rule only matched Sysmon events.
- **Lab realism:** one quiet VM, the built-in Administrator account and no Office say little about false-positive rates on real workstations.

## Triage guidance

1. **What was opened:** find the parent's command line (the document or script path) from its own Sysmon 1 event. Check where the file came from (email, browser download, ZIP or ISO) and whether it's still on disk.
2. **What the child did:** read the child's command line, and any 4104 script blocks if it was PowerShell. Look for downloads, encoding, or new persistence.
3. **Is the parent genuine?** Check the parent's path and its own `OriginalFileName`. Office should run from `Program Files`, and Windows Script Host from `System32` or `SysWOW64`.
4. **Who and where:** the user and the host. Did the user receive a suspicious email or download shortly before?
5. **Escalate** if the file came from outside the organisation, the child downloaded or ran more code, or other hosts show the same file or chain.

## References

- [MITRE ATT&CK T1204.002: User Execution: Malicious File](https://attack.mitre.org/techniques/T1204/002/)
- [MITRE ATT&CK T1059: Command and Scripting Interpreter](https://attack.mitre.org/techniques/T1059/)
- [MITRE ATT&CK T1059.007: JavaScript](https://attack.mitre.org/techniques/T1059/007/)
