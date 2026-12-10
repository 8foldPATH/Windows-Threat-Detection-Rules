# WTD-007: Run Key Value Set to a Script Interpreter or Temporary Location

| | |
| --- | --- |
| **Detection ID** | WTD-007 |
| **Rule file** | [`registry_set_run_key_suspicious_value.yml`](registry_set_run_key_suspicious_value.yml) |
| **ATT&CK** | Persistence and Privilege Escalation: [T1547.001 Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder](https://attack.mitre.org/techniques/T1547/001/) |
| **Log source** | Sigma `registry_set` (Windows), Sysmon Event ID 13 |
| **Severity** | Medium |
| **Sigma status** | `test` |
| **Validation status** | Lab-validated on 10 December 2026 (Sysmon Event ID 13) |

## Description

Alerts when a value is written under a `Run` or `RunOnce` key, whether machine-wide (`HKLM`), per-user (`HKCU`, which Sysmon records as `HKU\<SID>`) or the 32-bit `WOW6432Node` copy, and the value's data:

- runs a **command or script interpreter**: `powershell`, `pwsh`, `cmd.exe`, `cmd /c`, `%COMSPEC%`, `mshta`, `rundll32`, `regsvr32`, `wscript` or `cscript`; or
- points to **`C:\Users\Public` or a Temp folder**: `\Users\Public\`, `\AppData\Local\Temp\`, `\Windows\Temp\`, `%PUBLIC%`, `%TEMP%` or `%TMP%`.

## Threat scenario

Every program listed under a Run key starts when a user logs on (Run every time, RunOnce once). It's one of the oldest and most common persistence methods, because it needs no special tools: `reg add` or one line of PowerShell is enough, and the per-user key doesn't even need admin rights. Malware typically adds a value that starts a hidden PowerShell command, an `mshta` or `rundll32` loader, or a dropped executable in a Temp or Public folder.

## Required telemetry

| Source | Event | Prerequisite |
| --- | --- | --- |
| Sysmon | 13 (Registry value set) | Sysmon config with a registry rule covering the Run keys ([`lab/sysmon/sysmon-config.xml`](../../../lab/sysmon/sysmon-config.xml) logs any key containing `\CurrentVersion\Run`) |
| Sysmon | 12 (for triage) | Key creation and value deletion, which shows clean-up or short-lived entries |

Windows' own Security log records registry changes only with object-access auditing and a SACL on each key, so Sysmon is the practical source here.

## Detection logic

- `selection_key`: `TargetObject` contains `\Microsoft\Windows\CurrentVersion\Run\` or `\Microsoft\Windows\CurrentVersion\RunOnce\`. The full `\Microsoft\Windows\` path matters: Sysmon's filter only needs `\CurrentVersion\Run`, so it also logs keys that merely *look* like Run keys and that Windows never runs (look-alike 9).
- `selection_interpreter`: `Details` (the value's data) contains an interpreter.
- `selection_temp_path`: `Details` contains `C:\Users\Public` or a Temp folder.
- `condition`: the key **and** either data selection.

**Why plain `AppData` isn't flagged** (unlike WTD-005 and WTD-006): many normal per-user applications, such as Teams, OneDrive, Spotify and Discord, install into `AppData` and start from the `HKCU` Run key. Flagging all of `AppData` would be noisy, so only its `Temp` subfolder is included (look-alike 7).

Matching is case-insensitive, and that matters here: Windows recorded test 4's key as **`Runonce`** with a lower-case "o", even though the script wrote `RunOnce`.

## Example activity

Detected event (Sysmon 13, record 4829), written by `reg.exe`:

```
EventType:    SetValue
Image:        C:\Windows\System32\reg.exe
TargetObject: HKU\<SID>\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\WTDL-Test-WTD-007-tp-powershell
Details:      powershell.exe -NoProfile -WindowStyle Hidden -Command Write-Output WTDL-Test
```

## Testing

**Method:** [`lab/simulations/WTD-007.ps1`](../../../lab/simulations/WTD-007.ps1) ran on the lab VM (Windows Server 2025, built-in Sysmon) on 10 December 2026. It wrote 9 registry values named `WTDL-Test-WTD-007-*` using `reg.exe` and PowerShell's `Set-ItemProperty`, and deleted all of them a few seconds later, so nothing was left to run at the next logon. The programs they pointed to don't exist. The 5 minutes of logs were exported with [`lab/Export-LabLogs.ps1`](../../../lab/Export-LabLogs.ps1) and hunted on a Mac with Chainsaw v2.13.1, using the project mapping from [`scripts/make_chainsaw_mapping.py`](../../../scripts/make_chainsaw_mapping.py).

| # | Case | Key | Written by | Value data | Expected | Result |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | True positive | HKCU Run | `reg.exe` | `powershell.exe -NoProfile -WindowStyle Hidden -Command ...` | Alert | Alert (Sysmon 13, record 4829) |
| 2 | True positive | HKCU Run | `powershell.exe` | `mshta.exe C:\Users\Public\WTDL-Test-WTD-007.hta` | Alert | Alert (record 4830) |
| 3 | True positive | HKLM Run | `powershell.exe` | `C:\Users\labadmin\AppData\Local\Temp\WTDL-Test-WTD-007.exe` | Alert | Alert (record 4831) |
| 4 | True positive | HKCU RunOnce | `reg.exe` | `cmd.exe /c echo WTDL-Test WTD-007` | Alert | Alert (record 4834) |
| 5 | True positive | HKLM WOW6432Node Run | `powershell.exe` | `rundll32.exe C:\Users\Public\WTDL-Test-WTD-007.dll,Start` | Alert | Alert (record 4835) |
| 6 | True negative | HKCU Run | `powershell.exe` | `"C:\Program Files\WTDL-Test\Tray.exe" /background` | No alert | No alert (record 4836) |
| 7 | True negative | HKCU Run | `powershell.exe` | `"C:\Users\labadmin\AppData\Local\WTDL-Test\App\WTDL-TestApp.exe" --autostart` | No alert | No alert (record 4837) |
| 8 | True negative | HKCU Run | `powershell.exe` | Program Files program; "powershell" only in the value **name** | No alert | No alert (record 4838) |
| 9 | True negative | Fake `HKCU\Software\WTDL-Test-WTD-007\CurrentVersion\Run` | `powershell.exe` | `powershell.exe -NoProfile -Command ...` | No alert | No alert (record 4840) |
| – | True negative | HKCU Run (clean-up) | `powershell.exe` | Sysmon 12 `DeleteValue` of test 1's value | No alert | No alert (record 4841) |

**Result:** 5 detections on 5 events, all true positives. The look-alikes were logged and not detected. Nothing else in the window triggered the rule. Microsoft Defender raised no alerts. Sysmon recorded all 9 writes (event 13), all 9 deletions (event 12 `DeleteValue`), and the fake key's creation and deletion.

**Evidence:**
- Hunt: [`evidence/WTD-007/chainsaw-hunt-2026-12-10.txt`](../../../evidence/WTD-007/chainsaw-hunt-2026-12-10.txt) and [`.json`](../../../evidence/WTD-007/chainsaw-hunt-2026-12-10.json)
- Automated tests: 5 true-positive and 5 true-negative events in [`tests/`](tests/), checked by `pytest` in CI.

## Expected false positives

- Software that starts a helper at logon through `rundll32.exe`, or through a PowerShell or `cmd.exe` wrapper.
- Installers that use `RunOnce` with `cmd.exe` to finish setup after a reboot.
- Login and IT scripts that administrators add to the Run key instead of using Group Policy.

None appeared in the lab, but the lab VM has no third-party software. On workstations, expect some at install and update time.

## Tuning recommendations

- **Baseline first:** list every Run and RunOnce value in your environment (most EDR and inventory tools can export them) and record the writing process (`Image`).
- **Exclude by exact value name plus exact data plus writing process** for known software. Don't exclude by value name alone, because the attacker chooses it.
- **Raise severity** when the writing process is unusual (a script host, an Office application, or something in a user-writable folder), when the data contains `-WindowStyle Hidden`, `-EncodedCommand` (WTD-001) or a URL, or when the value is deleted again within minutes (Sysmon 12), which can indicate an attacker cleaning up.
- **Consider adding `\AppData\Roaming\` and `\ProgramData\`** once the baseline shows which applications use them legitimately.

## Known limitations

- **Plain executables in `AppData`, `ProgramData` or other folders** aren't flagged (see Detection logic). A malicious `.exe` in `AppData\Roaming` with an innocent name is missed.
- **Other autostart keys:** `Policies\Explorer\Run`, `RunOnceEx`, `RunServices`, Winlogon `Userinit`/`Shell`, and many others aren't covered. `Policies\Explorer\Run` also isn't logged by the lab's Sysmon config, because its path doesn't contain `\CurrentVersion\Run`.
- **Indirect values:** data that runs a harmless-looking `.lnk` or batch file in an unflagged folder, which then starts PowerShell, isn't caught here (WTD-004's parent-child logic may help at logon).
- **Offline or alternative writes:** changes made to a registry hive file offline, or by tools that bypass the normal registry API, may not produce Sysmon 13.
- **`pwsh`, `regsvr32`, `wscript`, `cscript` and `%COMSPEC%` untested:** they're in the rule but weren't used in the lab.
- **Lab realism:** no third-party software, so the false-positive rate is unknown.

## Triage guidance

1. **Read the value:** `TargetObject` gives the key and value name. `Details` gives what will run at the next logon. `HKU\<SID>` means one user's hive (resolve the SID to a username), and `HKLM` means every user.
2. **Who wrote it:** `Image`, `ProcessId` and `User` in the same event. Look up that process in Sysmon 1 for its command line and parent.
3. **Does the target exist?** Check the referenced file or script, its hash and signature, and when it was created (Sysmon 11 if logged).
4. **Has it run yet?** Look for process creation at the user's next logon with `explorer.exe` (HKCU/HKLM Run) as the parent and a matching command line.
5. **Escalate** if the data is hidden, encoded or runs a loader, the target is in a user-writable folder, or the writing process is unexpected. Remove the value only after collecting evidence.

## References

- [MITRE ATT&CK T1547.001: Registry Run Keys / Startup Folder](https://attack.mitre.org/techniques/T1547/001/)
- [Microsoft Learn: Run and RunOnce registry keys](https://learn.microsoft.com/en-us/windows/win32/setupapi/run-and-runonce-registry-keys)
