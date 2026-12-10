# WTD-011: SAM or SECURITY Registry Hive Saved to a File

| | |
| --- | --- |
| **Detection ID** | WTD-011 |
| **Rule file** | [`proc_creation_win_reg_save_sam_security_hive.yml`](proc_creation_win_reg_save_sam_security_hive.yml) |
| **ATT&CK** | Credential Access: [T1003.002 OS Credential Dumping: Security Account Manager](https://attack.mitre.org/techniques/T1003/002/); [T1003.004 OS Credential Dumping: LSA Secrets](https://attack.mitre.org/techniques/T1003/004/) |
| **Log source** | Sigma `process_creation` (Windows): Sysmon Event ID 1, and Security 4688 with command-line auditing |
| **Severity** | High |
| **Sigma status** | `test` |
| **Validation status** | **Lab-validated on 10 December 2026 with a harmless stand-in** (a renamed `whoami.exe`, so no hive was saved) **and Dataset-validated** against a public recording of a real `reg save HKLM\SAM` (OTRF Security-Datasets) |

## Description

Alerts on a command line that **saves the SAM or SECURITY registry hive to a file**. Both parts must be present:

| Part | Values |
| --- | --- |
| A save | `save` |
| A sensitive hive | `HKLM\SAM`, `HKLM\SECURITY`, or the same written as `HKEY_LOCAL_MACHINE\...` or `\Registry\Machine\...` |

Reading these hives (`reg query HKLM\SAM`) doesn't match, and neither does saving any other key.

## Threat scenario

Windows keeps local account password hashes in the **SAM** (Security Account Manager) registry hive, and **LSA secrets** (cached domain logons, service account passwords, the machine account password) in the **SECURITY** hive. Both are encrypted with a key stored in the SYSTEM hive. An attacker with admin rights copies the hives with the built-in `reg.exe`, takes the files away and decrypts them offline:

```
reg save HKLM\SAM sam
reg save HKLM\SYSTEM system
reg save HKLM\SECURITY security
```

The local administrator hash can then be reused on other machines that share the password ("pass the hash"). ATT&CK's T1003.002 page uses `reg save HKLM\sam sam` as its example, and lists APT29, Ember Bear and FIN13 among the groups using `reg save`.

**Background: registry hives.** The registry is stored on disk as a few large files called hives (`C:\Windows\System32\config\SAM`, `SECURITY`, `SYSTEM`...). Windows keeps them locked while running, so attackers use `reg save` (which asks Windows for a copy) or a shadow copy (see Known limitations).

## Required telemetry

| Source | Event | Prerequisite |
| --- | --- | --- |
| Sysmon | 1 (Process creation) | Sysmon config logging all process creation ([`lab/sysmon/sysmon-config.xml`](../../../lab/sysmon/sysmon-config.xml)) |
| Security | 4688 (A new process has been created) | "Audit Process Creation" plus "Include command line in process creation events" ([`lab/audit-policy/Enable-LabLogging.ps1`](../../../lab/audit-policy/Enable-LabLogging.ps1)) |

As in WTD-010, **collect both**. Defender blocked two of the three lab attempts at process start, and only 4688 recorded them.

## Detection logic

- `selection_save`: `CommandLine` contains `save`.
- `selection_hive`: `CommandLine` contains one of the six sensitive hive paths.
- `condition`: `selection_save and selection_hive`.

The decisions behind it:
- **Hive paths are matched whole** (`hklm\sam`), not as separate words (`hklm` and `sam`). Otherwise `reg save HKLM\SOFTWARE C:\samples\x.hiv` would match.
- **The SYSTEM hive isn't in the rule.** Attackers need it, but backup tools also save it, and on its own it holds no credentials. SAM and SECURITY are the strong signals. An attacker can't decrypt SAM without also saving SYSTEM, so the matching SAM save still alerts.
- **Only `CommandLine`, not `Image`**, so a renamed or copied `reg.exe` doesn't evade it. As with WTD-010, this also lets Chainsaw match Security 4688.

## Example activity

A real dump, from the public dataset (Sysmon 1, record 3400681):

```
Image:             C:\windows\system32\reg.exe
CommandLine:       "C:\windows\system32\reg.exe" save HKLM\sam sam
ParentCommandLine: "C:\windows\System32\WindowsPowerShell\v1.0\powershell.exe" -noP -sta -w 1 -enc SQBGACgAJABQAFMAVgBlAFIAcwBJAE8AbgBUAEEA...
IntegrityLevel:    High
```

## Testing

This rule was tested in two ways, because a real `reg save HKLM\SAM` would write the machine's password hashes to a file, which the project's safety rules forbid.

### 1. Lab: stand-in for the attack, real `reg.exe` for the look-alikes

**Method:** on 10 December 2026, the commands in the runbook [`lab/simulations/WTD-011.md`](../../../lab/simulations/WTD-011.md) were typed by hand into `cmd.exe` on the lab VM (Windows Server 2025, built-in Sysmon, Defender on with default settings).
- **True positives** used a copy of `whoami.exe` renamed `reg.exe`. `whoami` can't save anything, so **no hive was copied**. The runbook confirms that no SAM or SECURITY file was created.
- **True negatives** used the real `reg.exe` on harmless keys.

It's a runbook rather than a script because Defender's AMSI scan blocked WTD-010's script on its text alone, and disguising a script to get past Defender isn't something this project does.

The 15 minutes of logs were exported with [`lab/Export-LabLogs.ps1`](../../../lab/Export-LabLogs.ps1) and hunted with Chainsaw v2.13.1, using the project mapping from [`scripts/make_chainsaw_mapping.py`](../../../scripts/make_chainsaw_mapping.py).

| # | Case | Command (shortened) | Defender | Expected | Result |
| --- | --- | --- | --- | --- | --- |
| 1 | True positive (stand-in) | `reg.exe save HKLM\SAM ...` | **Blocked** (`Trojan:Win32/RegistryExfil.A`) | Alert | **Alert on 4688 only** (record 14325). No Sysmon 1 event |
| 2 | True positive (stand-in) | `reg.exe save HKLM\SECURITY ...` | **Blocked** (same signature) | Alert | **Alert on 4688 only** (record 14328). No Sysmon 1 event |
| 3 | True positive (stand-in) | `reg.exe save HKEY_LOCAL_MACHINE\SAM ... /y` | **Not detected**: the process ran | Alert | **Alert** (Sysmon 1 record 5959; 4688 record 14329) |
| 4 | True negative (real `reg`) | `reg save "HKLM\SOFTWARE\Microsoft\.NETFramework" ... /y` | Allowed (file saved) | No alert | No alert (Sysmon 1 record 5967; 4688 record 14331) |
| 5 | True negative (real `reg`) | `reg save HKLM\SYSTEM\CurrentControlSet\Control\TimeZoneInformation ... /y` | **Blocked** (same signature) | No alert | No alert (4688 record 14332). No Sysmon 1 event |
| 6 | True negative (real `reg`) | `reg query HKLM\SAM` | Allowed | No alert | No alert (Sysmon 1 record 5969; 4688 record 14333) |

**Result:** 4 detections on 4 events, covering all 3 true positives, and none of the look-alikes on either log.

**Defender and this rule disagree in both directions:**
- **Defender missed test 3.** Its signature caught `HKLM\SAM` but not the long form `HKEY_LOCAL_MACHINE\SAM`, so the process ran. WTD-011 caught it on both logs. This is why a detection rule is still worth having behind anti-virus.
- **Defender blocked test 5**, a harmless save of the time-zone key, because its signature covers any `reg save HKLM\SYSTEM...`. Blocking is cheap when it's wrong, but an alert that fires wrongly costs an analyst's time, so WTD-011 is deliberately narrower.
- As in WTD-010, **the processes Defender blocked appear in Security 4688 but not in Sysmon 1.**

### 2. Dataset: real `reg save HKLM\SAM`, and a measured gap

**Method:** the rule was run with pySigma (the same harness as the CI tests) against two OTRF Security-Datasets recordings (MIT licence).

| Dataset | Command | Expected | Result |
| --- | --- | --- | --- |
| [`empire_shell_reg_dump_sam`](https://github.com/OTRF/Security-Datasets/blob/master/datasets/atomic/windows/credential_access/host/empire_shell_reg_dump_sam.zip) (Sysmon 1, record 3400681) | `reg.exe save HKLM\sam sam` | Alert | **Alert** |
| [`cmd_sam_copy_esentutl`](https://github.com/OTRF/Security-Datasets/blob/master/datasets/atomic/windows/credential_access/host/cmd_sam_copy_esentutl.zip) (Sysmon 1) | `esentutl.exe /y /vss C:\windows/system32/config/SAM /d C:\ProgramData\SAM` | No alert (known gap) | No alert |

The second is a real attack that the rule doesn't cover. It was run so the gap is measured, not assumed. It isn't stored as a test event, because it isn't a true negative.

**Evidence:**
- Lab hunt: [`evidence/WTD-011/chainsaw-hunt-2026-12-10.txt`](../../../evidence/WTD-011/chainsaw-hunt-2026-12-10.txt) and [`.json`](../../../evidence/WTD-011/chainsaw-hunt-2026-12-10.json)
- Defender detections: [`evidence/WTD-011/defender-detections-2026-12-10.txt`](../../../evidence/WTD-011/defender-detections-2026-12-10.txt)
- Dataset sources, checksums and events: [`evidence/WTD-011/dataset-otrf-sam-hive-dumps.md`](../../../evidence/WTD-011/dataset-otrf-sam-hive-dumps.md)
- Automated tests: 2 true positives (1 lab, 1 dataset) and 2 true negatives (lab) in [`tests/`](tests/), checked by `pytest` in CI. The 4688-only results (tests 1, 2 and 5) are in the Chainsaw evidence, because the CI harness checks Sysmon 1.

## Expected false positives

- **Backup, imaging and forensic tools** that copy the whole registry, including SAM and SECURITY.
- **Incident responders** saving hives for investigation.
- **Old administrative scripts** that back up every hive with `reg save`.

None appeared in the lab. Saving SAM or SECURITY is rare in normal administration.

## Tuning recommendations

- **Exclude only known backup tools**, by full path and signer of the parent process, after a baseline. Don't exclude `reg.exe` itself.
- **Raise to critical** when the output file is in a user-writable or staging folder (Temp, `C:\Users\Public`, `C:\ProgramData`, `C:\PerfLogs`), when `reg save HKLM\SYSTEM` runs from the same parent within minutes, or when the parent is a script host, encoded PowerShell (WTD-001) or a remote session.
- **Add a file-copy rule** to close the gap below: Sysmon 1 command lines containing `\config\SAM`, `/config/SAM`, `\config\SECURITY` or `HarddiskVolumeShadowCopy`.

## Known limitations

- **Stand-in in the lab:** the lab proves the rule matches the command line. A real hive save was validated only through the public dataset (a 2020 recording, on a different Windows version).
- **Copying the hive file instead of saving it:** `esentutl /y /vss`, `copy` from a `\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy...` path, or backup tools reading `C:\Windows\System32\config\SAM` directly. The `esentutl` case was measured with a public dataset: **not detected**.
- **No command line:** tools that read the hives through the registry API from inside their own process (Mimikatz `lsadump::sam`, Impacket `secretsdump` run remotely, which uses the Remote Registry service) don't start `reg.exe`. WTD-015 (remote logons) and service events may show the remote case.
- **Command-line obfuscation:** like any command-line rule, it matches exact strings, so an obfuscated command line could avoid them. Sysmon records the command line as typed, not as `reg.exe` finally reads it.
- **Blocked processes may not reach Sysmon:** tests 1, 2 and 5 appeared in 4688 only.
- **Lab realism:** a single VM with Defender only, so the false-positive rate is unknown.

## Triage guidance

1. **Command line:** which hive, and where was the file written? Look for the matching `reg save HKLM\SYSTEM` from the same parent: together they mean the attacker can decrypt the hashes.
2. **Was the file written, and where did it go?** Check for the output file, and for later compression, copying to shares or network connections from the same process tree.
3. **Process tree:** `ParentImage` and `ParentCommandLine`. Encoded PowerShell, a web server, `wsmprovhost.exe` (remote PowerShell) or an unknown executable is malicious until proven otherwise.
4. **Defender:** look for `RegistryExfil` detections (1116/1117) around the same time. A block means this attempt failed, not that the attacker stopped.
5. **Assume local hashes are exposed if it's malicious:** reset the local administrator password (and any other local accounts), check for the same password on other hosts (LAPS prevents this), and look for logons with the local administrator elsewhere (WTD-015). If SECURITY was taken, rotate the service account passwords used on the host.

## References

- [MITRE ATT&CK T1003.002: OS Credential Dumping: Security Account Manager](https://attack.mitre.org/techniques/T1003/002/)
- [MITRE ATT&CK T1003.004: OS Credential Dumping: LSA Secrets](https://attack.mitre.org/techniques/T1003/004/)
- [Microsoft Learn: reg save](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/reg-save)
- [OTRF Security-Datasets](https://github.com/OTRF/Security-Datasets) (MIT licence): `empire_shell_reg_dump_sam`, `cmd_sam_copy_esentutl`
