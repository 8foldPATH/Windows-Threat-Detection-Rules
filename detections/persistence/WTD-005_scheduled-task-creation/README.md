# WTD-005: Scheduled Task Created With a Script Interpreter or User-Writable Path

| | |
| --- | --- |
| **Detection ID** | WTD-005 |
| **Rule file** | [`win_security_scheduled_task_suspicious_action.yml`](win_security_scheduled_task_suspicious_action.yml) |
| **ATT&CK** | Execution, Persistence and Privilege Escalation: [T1053.005 Scheduled Task/Job: Scheduled Task](https://attack.mitre.org/techniques/T1053/005/) |
| **Log source** | Sigma `security` service (Windows), Event ID 4698 |
| **Severity** | Medium |
| **Sigma status** | `test` |
| **Validation status** | Lab-validated on 10 December 2026 (Security Event ID 4698), using a Chainsaw mapping with `TaskContent` added (see Testing) |

## Description

Alerts when a new scheduled task (Security event 4698) has an action that runs:

- a **command or script interpreter**: `powershell.exe`, `pwsh.exe`, `cmd.exe`, `wscript.exe`, `cscript.exe`, `mshta.exe`, `rundll32.exe` or `regsvr32.exe`; or
- a program in a **user-writable folder**: `\Users\Public\`, `\AppData\`, `\Windows\Temp\`, or the environment variables `%PUBLIC%`, `%APPDATA%`, `%LOCALAPPDATA%`, `%TEMP%`, `%TMP%`.

## Threat scenario

After gaining access, an attacker wants their code to keep running after a reboot or logoff. A scheduled task does this with a built-in Windows feature: a task that runs `powershell.exe -WindowStyle Hidden ...` at every logon, or a dropped executable in `AppData` every hour. Tasks can also run as `SYSTEM`, which is why ATT&CK lists the technique under Execution, Persistence and Privilege Escalation. Attackers create tasks with `schtasks.exe`, PowerShell, WMI or the Task Scheduler COM API, often from inside their own tools.

## Required telemetry

| Source | Event | Prerequisite |
| --- | --- | --- |
| Security | 4698 (A scheduled task was created) | Advanced audit policy "Other Object Access Events" (Success) ([`lab/audit-policy/Enable-LabLogging.ps1`](../../../lab/audit-policy/Enable-LabLogging.ps1)) |
| Task Scheduler/Operational | 106 (for triage) | The Task Scheduler log enabled (same script). Records only the task name and user |
| Sysmon | 1 (for triage) | Shows `schtasks.exe` command lines, but not tasks created by other methods (see Testing) |

The key field is `TaskContent`: the task's complete XML definition, including the `<Command>` and `<Arguments>` of every action.

## Detection logic

- `selection_event`: Event ID 4698.
- `selection_interpreter`: `TaskContent` contains an interpreter name directly followed by `</Command>`, for example `powershell.exe</Command>`. Anchoring on the closing tag means a description that merely mentions `powershell.exe` doesn't match (look-alike 8).
- `selection_user_path`: `TaskContent` contains a user-writable folder or its environment variable, anywhere in the task's XML.
- `condition`: the event **and** either action selection.

Legitimate software normally runs from `C:\Program Files` or `C:\Windows\System32`, so the rule ignores those, as long as the program isn't itself an interpreter.

## Example activity

Detected event (Security 4698, record 12988), created by `schtasks.exe`. Extract of `TaskContent`:

```xml
<Actions Context="Author">
  <Exec>
    <Command>powershell.exe</Command>
    <Arguments>-NoProfile -WindowStyle Hidden -Command Write-Output WTDL-Test</Arguments>
  </Exec>
</Actions>
```

## Testing

**Method:** [`lab/simulations/WTD-005.ps1`](../../../lab/simulations/WTD-005.ps1) ran on the lab VM (Windows Server 2025) on 10 December 2026. It created 8 scheduled tasks named `WTDL-Test-WTD-005-*`, then deleted them all. None could run: the `Register-ScheduledTask` tasks had no trigger, and the `schtasks.exe` tasks had a one-time trigger at 00:00 that day, which had already passed. Two creation methods were used, `schtasks.exe` and PowerShell's `Register-ScheduledTask`. The 5 minutes of logs were exported with [`lab/Export-LabLogs.ps1`](../../../lab/Export-LabLogs.ps1) and hunted on a Mac with Chainsaw v2.13.1.

**Chainsaw mapping gap:** Chainsaw only matches Sigma fields listed in its mapping file, and the stock v2.13.1 `sigma-event-logs-all.yml` has no entry for `TaskContent`. Hunting the same logs with the stock mapping gave **0 detections**. [`scripts/make_chainsaw_mapping.py`](../../../scripts/make_chainsaw_mapping.py) makes a local copy with `TaskContent` added (`sigma-event-logs-wtdl.yml`), and that copy gave the results below. The patched file isn't committed, because Chainsaw is GPL-3.0 and this repo is MIT. The automated tests use pySigma, not Chainsaw, so they aren't affected.

| # | Case | Created with | Task action (`<Command>`) | Expected | Result |
| --- | --- | --- | --- | --- | --- |
| 1 | True positive | `schtasks.exe` | `powershell.exe` (hidden window) | Alert | Alert (4698, record 12988) |
| 2 | True positive | `Register-ScheduledTask` | `cmd.exe` | Alert | Alert (record 12997) |
| 3 | True positive | `Register-ScheduledTask` | `C:\Users\labadmin\AppData\Local\Temp\WTDL-Test-WTD-005.exe` | Alert | Alert (record 12998) |
| 4 | True positive | `schtasks.exe` | `mshta.exe` with `C:\Users\Public\...hta` | Alert | Alert (record 13000) |
| 5 | True positive | `Register-ScheduledTask` | `%PUBLIC%\WTDL-Test-WTD-005.exe` | Alert | Alert (record 13001) |
| 6 | True negative | `Register-ScheduledTask` | `C:\Program Files\WTDL-Test\Updater.exe` | No alert | No alert (record 13002) |
| 7 | True negative | `Register-ScheduledTask` | `C:\Windows\System32\w32tm.exe /resync` | No alert | No alert (record 13003) |
| 8 | True negative | `Register-ScheduledTask` | `C:\Program Files\WTDL-Test\Backup.exe`, with "powershell.exe" in the description | No alert | No alert (record 13004) |

**Result:** 5 detections on 5 events, all true positives. The 3 look-alikes were logged and not detected. Nothing else in the window triggered the rule. The 8 deletion events (4699) didn't match either: they don't contain the task XML.

**What the other logs saw:**

| Log | Tasks recorded | What it shows |
| --- | --- | --- |
| Security 4698 | 8 of 8 | Name, full XML (actions, triggers, user), creating process |
| Task Scheduler 106 | 8 of 8 | Task name and user only, not the action |
| Sysmon 1 | 2 of 8 | Only the two `schtasks.exe` command lines. `Register-ScheduledTask` started no new process |

This is why the rule uses 4698. A rule on `schtasks.exe` command lines would have missed 6 of the 8 tasks.

**Evidence:**
- Hunt (patched mapping): [`evidence/WTD-005/chainsaw-hunt-2026-12-10.txt`](../../../evidence/WTD-005/chainsaw-hunt-2026-12-10.txt) and [`.json`](../../../evidence/WTD-005/chainsaw-hunt-2026-12-10.json)
- Hunt (stock mapping, 0 detections): [`evidence/WTD-005/chainsaw-hunt-stock-mapping-2026-12-10.json`](../../../evidence/WTD-005/chainsaw-hunt-stock-mapping-2026-12-10.json)
- Automated tests: 5 true-positive and 3 true-negative events in [`tests/`](tests/), checked by `pytest` in CI.

## Expected false positives

- **Per-user software updaters** that install into `AppData` and schedule themselves there (for example OneDrive, Teams, Zoom or browser updaters). These are the most likely source on workstations.
- **Vendor and Windows maintenance tasks** that run `cmd.exe`, `rundll32.exe` or PowerShell, especially during software installs and Windows updates.
- **Administrators** scheduling PowerShell scripts for maintenance.

None appeared in the lab, but the lab VM has no third-party software. Expect several in a real environment, mostly at install or update time.

## Tuning recommendations

- **Baseline first:** run the rule over 7 to 30 days and list task names, commands and creating processes.
- **Exclude by exact task name plus exact command path** for known software (for example `\OneDrive Standalone Update Task-S-1-5-21-...` running `%localappdata%\Microsoft\OneDrive\OneDriveStandaloneUpdater.exe`). Don't exclude a whole folder such as `AppData`.
- **Raise severity** when the arguments contain `-WindowStyle Hidden`, `-EncodedCommand` (WTD-001), a download (WTD-002), or a URL; when the task runs as `SYSTEM`; or when the task name imitates Microsoft (`\Microsoft\Windows\...`) but the command isn't a Microsoft binary.
- **Consider adding `\ProgramData\`** to the user-writable list once you know which vendors use it legitimately in your environment.

## Known limitations

- **Chainsaw needs the patched mapping:** with the stock v2.13.1 mapping, this rule never matches (0 of 5 in the lab). SIEMs that parse `TaskContent` normally aren't affected.
- **Evasion of the action check:** an attacker can copy a binary to `C:\Program Files\...` (with admin rights) or rename an interpreter, so neither selection matches. They can also use a COM handler action (`<ComHandler>`) instead of `<Exec>`.
- **Quoted or unusual commands:** `"C:\...\powershell.exe"` with quotes, or `powershell` without `.exe` but with a path, may not end exactly in `powershell.exe</Command>`. Only the common forms are listed.
- **Task changes aren't covered:** modifying an existing, legitimate task to run attacker code logs a different event (4702, "task updated"), which this rule doesn't cover.
- **Hidden-task techniques:** some malware (for example Tarrask) creates a task normally and then deletes its security descriptor in the registry to hide it from tools. This rule still sees the original 4698, but later reviews may not find the task. Writing a task's registry keys and file directly, without the Task Scheduler service, may not produce a 4698 at all. This wasn't tested.
- **Lab realism:** no third-party software, so the false-positive rate is unknown.

## Triage guidance

1. **Read the task:** `TaskContent` shows the command, arguments, triggers (logon, boot, timer) and the account it runs as (`<Principal>`).
2. **Who created it:** `SubjectUserName` and `SubjectLogonId`. On this Windows build, 4698 also records `ClientProcessId` and `ParentProcessId`. In the lab, tasks made with `schtasks.exe` showed `schtasks.exe` as the client and its parent PowerShell as the parent. Tasks made with PowerShell's `Register-ScheduledTask` showed **`WmiPrvSE.exe`** as the client, because that module works through WMI. In that case, look for the real script in PowerShell 4104 events from the same time.
3. **Does the target exist?** Check whether the program or script in the action is on disk, its hash, and its signature.
4. **Has it run?** Look for Task Scheduler events 200/201 (action started/completed) and for process creation with `svchost.exe` (the Schedule service) or `taskhostw.exe` as the parent.
5. **Escalate** if the action is hidden, encoded or downloads content, runs as `SYSTEM`, points to a user-writable folder, or the creating user doesn't normally administer this host. Remove the task only after collecting evidence.

## References

- [MITRE ATT&CK T1053.005: Scheduled Task/Job: Scheduled Task](https://attack.mitre.org/techniques/T1053/005/)
- [Microsoft Learn: 4698(S) A scheduled task was created](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4698)
