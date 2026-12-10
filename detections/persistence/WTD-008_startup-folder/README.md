# WTD-008: Executable, Script or Script-Made Shortcut Created in a Startup Folder

| | |
| --- | --- |
| **Detection ID** | WTD-008 |
| **Rule file** | [`file_event_startup_folder_suspicious_file.yml`](file_event_startup_folder_suspicious_file.yml) |
| **ATT&CK** | Persistence and Privilege Escalation: [T1547.001 Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder](https://attack.mitre.org/techniques/T1547/001/) |
| **Log source** | Sigma `file_event` (Windows), Sysmon Event ID 11 |
| **Severity** | High |
| **Sigma status** | `test` |
| **Validation status** | Lab-validated on 10 December 2026 (Sysmon Event ID 11) |

## Description

Alerts when a file is created in a Windows **Startup folder**, per-user or all-users, and it is either:

- an **executable or script type**: `.exe`, `.scr`, `.com`, `.pif`, `.bat`, `.cmd`, `.vbs`, `.vbe`, `.js`, `.jse`, `.wsf`, `.wsh`, `.hta` or `.ps1`; or
- a **`.lnk` shortcut written by an interpreter**: `powershell.exe`, `pwsh.exe`, `cmd.exe`, `wscript.exe`, `cscript.exe`, `mshta.exe`, `rundll32.exe` or `regsvr32.exe`.

The two Startup folders are:

- per-user: `C:\Users\<user>\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup`
- all users: `C:\ProgramData\Microsoft\Windows\Start Menu\Programs\Startup`

## Threat scenario

Windows opens everything in the Startup folder when a user logs on. That makes it the simplest persistence method of all: copying one file is enough, with no registry editing, no admin rights for the per-user folder, and no special tools. Malware drops a script (`.vbs`, `.js`, `.bat`, `.hta`) or an executable there, or creates a shortcut that quietly starts PowerShell or `mshta`. It's the file-system half of T1547.001; WTD-007 covers the registry half.

## Required telemetry

| Source | Event | Prerequisite |
| --- | --- | --- |
| Sysmon | 11 (File created) | Sysmon config with a file-creation rule for the Startup folders ([`lab/sysmon/sysmon-config.xml`](../../../lab/sysmon/sysmon-config.xml) logs any path containing `\Start Menu\Programs\Startup\`) |

The lab's Sysmon config doesn't log file **deletions** (Sysmon 23/26 are off), so files that are created and quickly removed only leave the creation event.

## Detection logic

- `selection_folder`: `TargetFilename` contains `\Microsoft\Windows\Start Menu\Programs\Startup\`. The full path matters: Sysmon's filter only needs `\Start Menu\Programs\Startup\`, so it also logs look-alike folders that Windows never runs anything from (look-alike 8).
- `selection_executable_type`: the file name ends in an executable or script extension.
- `selection_shortcut` and `selection_interpreter_writer`: the file is a `.lnk` **and** the process that wrote it (`Image`) is an interpreter.
- `condition`: the folder **and** (an executable or script type, **or** a shortcut written by an interpreter).

**Why shortcuts need an interpreter as the writer:** legitimate software normally uses the Startup folder through shortcuts, created by installers or by a user dragging a program in with Explorer. Alerting on every `.lnk` would be noisy. A shortcut created by PowerShell or a script host, though, is a common malware technique (look-alike 6 is a shortcut copied in by `robocopy.exe` instead).

## Example activity

Detected event (Sysmon 11, record 4904): a shortcut created by PowerShell.

```
Image:          C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe
TargetFilename: C:\Users\labadmin\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\WTDL-Test-WTD-008-ps.lnk
```

The shortcut's target was `powershell.exe -NoProfile -WindowStyle Hidden -Command ...`. Sysmon 11 doesn't record a shortcut's target: you need the file itself (see Triage guidance).

## Testing

**Method:** [`lab/simulations/WTD-008.ps1`](../../../lab/simulations/WTD-008.ps1) ran on the lab VM (Windows Server 2025, built-in Sysmon) on 10 December 2026. It created 8 harmless files named `WTDL-Test-WTD-008*`: scripts containing only a comment, a copy of `whoami.exe`, and two shortcuts. It deleted them all a few seconds later, long before any logon, so nothing ran from them. The 5 minutes of logs were exported with [`lab/Export-LabLogs.ps1`](../../../lab/Export-LabLogs.ps1) and hunted on a Mac with Chainsaw v2.13.1, using the project mapping from [`scripts/make_chainsaw_mapping.py`](../../../scripts/make_chainsaw_mapping.py).

| # | Case | Folder | File | Written by | Expected | Result |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | True positive | per-user | `WTDL-Test-WTD-008.bat` | `powershell.exe` | Alert | Alert (Sysmon 11, record 4900) |
| 2 | True positive | per-user | `WTDL-Test-WTD-008.vbs` | `powershell.exe` | Alert | Alert (record 4901) |
| 3 | True positive | all users | `WTDL-Test-WTD-008.exe` (copy of `whoami.exe`) | `powershell.exe` | Alert | Alert (record 4902) |
| 4 | True positive | per-user | `WTDL-Test-WTD-008.hta` | `powershell.exe` | Alert | Alert (record 4903) |
| 5 | True positive | per-user | `WTDL-Test-WTD-008-ps.lnk` (target: hidden PowerShell) | `powershell.exe` | Alert | Alert (record 4904) |
| 6 | True negative | per-user | `WTDL-Test-WTD-008-app.lnk` | `robocopy.exe` | No alert | No alert (record 4906) |
| 7 | True negative | per-user | `WTDL-Test-WTD-008-readme.txt` | `powershell.exe` | No alert | No alert (record 4907) |
| 8 | True negative | fake `C:\lab\WTDL-Test-WTD-008\Start Menu\Programs\Startup\` | `WTDL-Test-WTD-008.bat` | `powershell.exe` | No alert | No alert (record 4908) |

**Result:** 5 detections on 5 events, all true positives. The 3 look-alikes were logged and not detected. Nothing else in the window triggered the rule. Microsoft Defender raised no alerts, even for the `.vbs` and `.hta` files, which contained only a comment.

**Evidence:**
- Hunt: [`evidence/WTD-008/chainsaw-hunt-2026-12-10.txt`](../../../evidence/WTD-008/chainsaw-hunt-2026-12-10.txt) and [`.json`](../../../evidence/WTD-008/chainsaw-hunt-2026-12-10.json)
- Automated tests: 5 true-positive and 3 true-negative events in [`tests/`](tests/), checked by `pytest` in CI.

## Expected false positives

- Administrators or login scripts that copy a batch file or script into users' Startup folders, instead of using Group Policy logon scripts.
- Deployment scripts written in PowerShell that create Startup shortcuts for users.
- Some older software that puts an executable or batch file in the all-users Startup folder.

None appeared in the lab, but the lab VM has no third-party software. Executables and scripts in Startup folders are uncommon on well-managed hosts, which is why the rule is high severity.

## Tuning recommendations

- **Baseline first:** list the current contents of every user's Startup folder and the all-users folder, and check the writer (`Image`) of new files over 30 days.
- **Exclude by exact file name plus exact writing process plus host group** for a known deployment script. Never exclude by folder or extension alone.
- **Raise to critical** when the writer is an Office application, a browser, a script host or anything in a user-writable folder, or when the file appears shortly after a download or email attachment is opened (see WTD-004).
- **Consider extending the extension list** (for example `.url`, `.jar`, `.msi`, `.cpl`) and the writer list, based on what you see.

## Known limitations

- **Shortcuts written by other programs:** a malicious `.lnk` written by the malware's own executable, or by any program not in the interpreter list, isn't detected, even if it starts PowerShell. Sysmon 11 doesn't record the shortcut's target, so the rule can't inspect it.
- **Other file types:** `.url` internet shortcuts (which can point to local files), `.jar`, `.msi` and `.cpl` aren't included.
- **Redirected or moved Startup folders:** a Startup folder moved by Group Policy folder redirection or a changed `User Shell Folders` registry value is outside the matched path. Changing that registry value is itself a persistence technique.
- **Files created elsewhere and renamed:** Sysmon 11 logs creation, so a harmless `.txt` file renamed to `.vbs` inside the Startup folder may not produce a matching event. This wasn't tested.
- **`.ps1` files:** they're in the list, but by default Windows opens `.ps1` files in Notepad rather than running them. Their presence is suspicious, but a `.ps1` on its own doesn't run at logon.
- **Lab realism:** no third-party software, so the false-positive rate is unknown.

## Triage guidance

1. **Collect the file before anything else:** for a `.lnk`, read its target and arguments (for example with PowerShell's `WScript.Shell` `CreateShortcut()` on a copy, or with a shortcut parser). For a script, read it. For an executable, take its hash and signature.
2. **Who wrote it:** `Image`, `ProcessId` and `User` in the event. Look up the writer in Sysmon 1 for its command line and parent. A writer that was itself started by an Office application, a browser or a script host is a strong sign of compromise.
3. **Which folder:** the all-users folder affects every user who logs on and needs admin rights to write to. A per-user folder affects one user.
4. **Has it run?** Look for process creation at that user's next logon with `explorer.exe` as the parent and a matching command line.
5. **Escalate** if the file is a script or executable from an unknown source, the shortcut starts an interpreter, or the writer is unexpected. Remove it only after collecting evidence.

## References

- [MITRE ATT&CK T1547.001: Registry Run Keys / Startup Folder](https://attack.mitre.org/techniques/T1547/001/)
