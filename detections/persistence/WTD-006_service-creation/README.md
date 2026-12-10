# WTD-006: Service Installed With a Script Interpreter or User-Writable Path

| | |
| --- | --- |
| **Detection ID** | WTD-006 |
| **Rule file** | [`win_system_service_install_suspicious_image_path.yml`](win_system_service_install_suspicious_image_path.yml) |
| **ATT&CK** | Persistence and Privilege Escalation: [T1543.003 Create or Modify System Process: Windows Service](https://attack.mitre.org/techniques/T1543/003/) |
| **Log source** | Sigma `system` service (Windows), Event ID 7045 |
| **Severity** | High |
| **Sigma status** | `test` |
| **Validation status** | Lab-validated on 10 December 2026 (System Event ID 7045) |

## Description

Alerts when a new Windows service is installed (System event 7045) and its `ImagePath` (the command the service runs) contains:

- a **command or script interpreter**: `cmd.exe` or `%COMSPEC%`, `powershell`, `pwsh`, `mshta`, `rundll32`, `regsvr32`, `wscript` or `cscript`; or
- a **user-writable folder**: `\Users\Public\`, `\AppData\`, `\Windows\Temp\`, or the environment variables `%PUBLIC%`, `%APPDATA%`, `%LOCALAPPDATA%`, `%TEMP%`, `%TMP%`.

## Threat scenario

Services start automatically and usually run as `SYSTEM`, the most powerful account on a Windows machine. An attacker with admin rights can install one to:

- **persist:** a service that starts their implant at every boot;
- **escalate:** run a command as `SYSTEM`, for example `sc create x binPath= "cmd.exe /c <payload>"` followed by `sc start x`;
- **move laterally:** remote execution tools create a service on the target host over the network, and several use `%COMSPEC% /c` (the environment variable that points to `cmd.exe`) as the service command.

ATT&CK's T1543.003 page gives real examples, such as Earth Lusca registering a service with `sc create "SysUpdate" binpath= ...` that runs a `cmd /c start` payload.

## Required telemetry

| Source | Event | Prerequisite |
| --- | --- | --- |
| System | 7045 (A service was installed in the system) | None: logged by default on every Windows version |
| Security | 4697 (for triage) | Audit "Security System Extension" ([`lab/audit-policy/Enable-LabLogging.ps1`](../../../lab/audit-policy/Enable-LabLogging.ps1)). Adds who created the service and from which process |
| Sysmon | 1 (for triage) | Shows `sc.exe` command lines, but not services created by other methods (see Testing) |

7045 was chosen because it needs no extra configuration, so the rule works on hosts where advanced auditing was never set up.

## Detection logic

- `selection_event`: Event ID 7045 (the Windows pipeline also requires the `System` channel).
- `selection_interpreter`: `ImagePath` contains an interpreter name. Unlike scheduled tasks, a service's `ImagePath` is a single string (program plus arguments), so the name can appear anywhere in it.
- `selection_user_path`: `ImagePath` contains a user-writable folder or its environment variable.
- `condition`: the event **and** either selection.

Only `ImagePath` is checked, never the service name, which is free text the attacker chooses (look-alike 8).

## Example activity

Detected event (System 7045, record 3667), created with `sc.exe`:

```
ServiceName: WTDL-Test-WTD-006-tp-comspec
ImagePath:   %COMSPEC% /c echo WTDL-Test WTD-006
ServiceType: user mode service
StartType:   demand start
AccountName: LocalSystem
```

## Testing

**Method:** [`lab/simulations/WTD-006.ps1`](../../../lab/simulations/WTD-006.ps1) ran on the lab VM (Windows Server 2025) on 10 December 2026. It created 8 services named `WTDL-Test-WTD-006-*` with a manual start type, never started any of them, and then deleted them all. Two creation methods were used, `sc.exe` and PowerShell's `New-Service`. The 5 minutes of logs were exported with [`lab/Export-LabLogs.ps1`](../../../lab/Export-LabLogs.ps1) and hunted on a Mac with Chainsaw v2.13.1. The stock mapping and the project mapping from [`scripts/make_chainsaw_mapping.py`](../../../scripts/make_chainsaw_mapping.py) both gave the same 5 detections. Chainsaw's stock mapping already includes `ImagePath`.

| # | Case | Created with | `ImagePath` | Expected | Result |
| --- | --- | --- | --- | --- | --- |
| 1 | True positive | `sc.exe` | `%COMSPEC% /c echo WTDL-Test WTD-006` | Alert | Alert (7045, record 3667) |
| 2 | True positive | `sc.exe` | `C:\Windows\System32\cmd.exe /c echo WTDL-Test WTD-006` | Alert | Alert (record 3668) |
| 3 | True positive | `New-Service` | `powershell.exe -NoProfile -WindowStyle Hidden -Command ...` | Alert | Alert (record 3669) |
| 4 | True positive | `New-Service` | `C:\Users\Public\WTDL-Test-WTD-006.exe` | Alert | Alert (record 3670) |
| 5 | True positive | `sc.exe` | `C:\Windows\Temp\WTDL-Test-WTD-006.exe` | Alert | Alert (record 3671) |
| 6 | True negative | `New-Service` | `"C:\Program Files\WTDL-Test\Agent.exe"` | No alert | No alert (record 3672) |
| 7 | True negative | `sc.exe` | `C:\Windows\System32\svchost.exe -k WTDLTestGroup` | No alert | No alert (record 3673) |
| 8 | True negative | `New-Service` | `"C:\Program Files\WTDL-Test\Helper.exe"`, with "PowerShell" only in the display name | No alert | No alert (record 3675) |

**Result:** 5 detections on 5 events, all true positives. The 3 look-alikes were logged and not detected. Nothing else in the window triggered the rule. Microsoft Defender raised no alerts.

**What the other logs saw:**

| Log | Services recorded | What it shows |
| --- | --- | --- |
| System 7045 | 8 of 8 | Name (the **display name** for `New-Service`), `ImagePath`, type, start type, account. No creating user or process |
| Security 4697 | 8 of 8 | The real service name, the same command (`ServiceFileName`), **who** created it (`SubjectUserName`) and **which process** (`ClientProcessId`) |
| Sysmon 1 | 4 of 8 | Only the four `sc.exe create` command lines. `New-Service` started no new process |

**Evidence:**
- Hunt: [`evidence/WTD-006/chainsaw-hunt-2026-12-10.txt`](../../../evidence/WTD-006/chainsaw-hunt-2026-12-10.txt) and [`.json`](../../../evidence/WTD-006/chainsaw-hunt-2026-12-10.json)
- Automated tests: 5 true-positive and 3 true-negative events in [`tests/`](tests/), checked by `pytest` in CI.

## Expected false positives

- **Software agents** (monitoring, backup, remote support) that register a service wrapping a script or running from `ProgramData` or `AppData`.
- **Administrators** creating a temporary service to run a command as `SYSTEM`, a technique some IT teams use and attackers copy.
- **Remote administration tools** that legitimately install a service on the target, depending on how they're configured.

None appeared in the lab, but the lab VM has no third-party software. New services are rare on most servers, so expect a low but non-zero rate, mostly during software installs.

## Tuning recommendations

- **Baseline first:** list every 7045 over 30 days. Most environments install few services, so a full review is realistic.
- **Exclude by exact service name plus exact `ImagePath`** for known agents. Don't exclude by name alone: the name is attacker-controlled.
- **Raise to critical** when the `ImagePath` contains `/c` with `echo` and a pipe or redirection (`>`, `\\.\pipe\`), a remote path (`\\host\share`), `-EncodedCommand`, or a download. Also raise it when the service is created and then deleted within minutes (System 7036 shows it starting and stopping), which is typical of remote execution tools.
- **Correlate with 4697** to see who created the service and from which process, and with 4624 logon type 3 (network logon) for remote creation (see WTD-015).

## Known limitations

- **Program-only services:** an attacker who copies their own binary into `C:\Program Files\` or `C:\Windows\` (with admin rights) and registers it as a service doesn't match. Remote execution tools that drop a random `.exe` into `C:\Windows\` are therefore missed.
- **Modified services:** changing an existing service's `ImagePath` (`sc config`) doesn't log 7045 and isn't covered. System 7040 records start-type changes, and Sysmon registry events on the `Services` key would be needed.
- **Kernel drivers:** driver services (`ServiceType: kernel mode driver`) are also logged as 7045, but malicious drivers usually live in `System32\drivers` and aren't covered by this logic.
- **Unusual spellings:** environment variables written in other ways (`%SystemRoot%\System32\cmd.exe` matches, but `%windir%\Temp\...` doesn't) and short 8.3 paths (`C:\PROGRA~1\...`) can avoid the lists.
- **`rundll32`, `regsvr32`, `mshta`, Windows Script Host and `pwsh` untested:** they're in the rule but weren't used in the lab.
- **Lab realism:** no third-party software, so the false-positive rate is unknown.

## Triage guidance

1. **Read the `ImagePath`:** what will the service run, as which account (`AccountName`), and does it start automatically?
2. **Who created it:** 7045 doesn't say. Find the matching Security 4697 (same service, same second) for `SubjectUserName` and `ClientProcessId`, then look up that process in Sysmon 1. In the lab, `New-Service` services showed the PowerShell process.
3. **Has it run?** Look for System 7036 ("service entered the running state") and for process creation with `services.exe` as the parent and the same command line.
4. **Remote or local?** A Security 4624 logon type 3 from another host just before suggests remote service creation (lateral movement).
5. **Escalate** if the command runs an interpreter with a payload, the binary is in a user-writable folder or a share, or the creator doesn't normally install software on this host. Collect the binary and the service's registry key (`HKLM\SYSTEM\CurrentControlSet\Services\<name>`) before removing it.

## References

- [MITRE ATT&CK T1543.003: Create or Modify System Process: Windows Service](https://attack.mitre.org/techniques/T1543/003/)
- [Microsoft Learn: sc.exe create](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/sc-create)
