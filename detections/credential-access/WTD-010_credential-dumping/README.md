# WTD-010: Memory Dump Command Line Targeting LSASS or Using Comsvcs MiniDump

| | |
| --- | --- |
| **Detection ID** | WTD-010 |
| **Rule file** | [`proc_creation_win_lsass_dump_command_line.yml`](proc_creation_win_lsass_dump_command_line.yml) |
| **ATT&CK** | Credential Access: [T1003.001 OS Credential Dumping: LSASS Memory](https://attack.mitre.org/techniques/T1003/001/) |
| **Log source** | Sigma `process_creation` (Windows): Sysmon Event ID 1, and Security 4688 with command-line auditing |
| **Severity** | High |
| **Sigma status** | `test` |
| **Validation status** | **Lab-validated on 10 December 2026 with harmless targets** (the real `comsvcs.dll` command against `ping.exe`, and a renamed `whoami.exe` standing in for ProcDump) **and Dataset-validated** against a public recording of a real `comsvcs.dll` dump of LSASS (OTRF Security-Datasets) |

## Description

Alerts on a **command line that asks for a memory dump the way credential thieves do**. Either of two patterns triggers it:

| Pattern | Example |
| --- | --- |
| `comsvcs` **and** `MiniDump` or `#24` (the same export called by its number), whatever the target | `rundll32.exe C:\Windows\System32\comsvcs.dll, MiniDump 756 C:\Temp\x.dmp full` |
| `lsass` **and** a dump option: `-ma`, `/ma`, `-mm`, `/mm`, `-mp`, `/mp`, `minidump` or `.dmp` | `procdump.exe -accepteula -ma lsass.exe lsass.dmp` |

It complements WTD-009. WTD-009 sees the **handle** to LSASS being opened (Sysmon 10); WTD-010 sees the **command** that asks for the dump (Sysmon 1 or 4688), often a moment earlier.

## Threat scenario

An attacker with admin rights wants the credentials held in LSASS memory (see WTD-009). Rather than run Mimikatz on the host, which anti-virus knows well, they **write a dump of LSASS to a file**, copy it out, and extract the credentials on their own machine. The two most common ways, both given as examples on ATT&CK's T1003.001 page, are:

- **`rundll32.exe comsvcs.dll, MiniDump <PID> <file> full`.** `comsvcs.dll` is part of Windows, so nothing has to be brought in ("living off the land"). ATT&CK lists Sandworm Team among the groups using it.
- **Sysinternals ProcDump `-ma lsass.exe`.** It's a Microsoft-signed tool, so it may be allowed where unknown tools aren't. ATT&CK lists Earth Lusca, among others.

**Background: `#24`.** A DLL's functions (exports) can be called by name or by number (ordinal). `MiniDump` is ordinal 24 in `comsvcs.dll`, so `#24` does the same thing while avoiding the word "MiniDump".

## Required telemetry

| Source | Event | Prerequisite |
| --- | --- | --- |
| Sysmon | 1 (Process creation) | Sysmon config logging all process creation ([`lab/sysmon/sysmon-config.xml`](../../../lab/sysmon/sysmon-config.xml)) |
| Security | 4688 (A new process has been created) | "Audit Process Creation" plus "Include command line in process creation events" ([`lab/audit-policy/Enable-LabLogging.ps1`](../../../lab/audit-policy/Enable-LabLogging.ps1)) |
| Sysmon (triage only) | 11 (File created) | `.dmp` files are logged by the lab Sysmon config |

**Why both logs matter:** in the lab, Defender blocked the two ProcDump-style tests at process start. **Security 4688 recorded both attempts, but Sysmon 1 recorded neither** (details below). Collecting 4688 as well catches attempts that are stopped before Sysmon sees them.

## Detection logic

- `selection_comsvcs`: `CommandLine` contains `comsvcs`.
- `selection_comsvcs_export`: `CommandLine` contains `MiniDump` or `#24`.
- `selection_lsass`: `CommandLine` contains `lsass`.
- `selection_dump_option`: `CommandLine` contains one of the dump options listed above.
- `condition`: `(selection_comsvcs and selection_comsvcs_export) or (selection_lsass and selection_dump_option)`.

Each pattern needs **two** pieces. On their own, `comsvcs`, `lsass` and `-ma` are all normal: `comsvcs.dll` is an ordinary system DLL, tools often list or check LSASS, and dumping ordinary programs is routine troubleshooting.

The rule uses only `CommandLine`, not `Image`, so renaming `rundll32.exe` or `procdump.exe` doesn't evade it. It also means Chainsaw can match Security 4688 events: the project's Chainsaw version maps `Image` only to Sysmon, but it does map `CommandLine` for both logs.

The `comsvcs` pattern deliberately doesn't require `lsass` on the command line. Attackers pass LSASS's **process ID** (a number), not its name, so the target can't be checked here.

## Example activity

A real `comsvcs` dump of LSASS, from the public dataset (Sysmon 1):

```
Image:         C:\Windows\System32\rundll32.exe
CommandLine:   "C:\Windows\System32\rundll32.exe" C:\windows\System32\comsvcs.dll MiniDump 756 C:\Users\wardog\AppData\Local\Temp\lsass-comsvcs.dmp full
ParentImage:   C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe
IntegrityLevel: High
```

## Testing

This rule was tested in two ways, because the project's safety rules forbid dumping LSASS in the lab.

### 1. Lab: real commands against harmless targets

**Method:** on 10 December 2026, the commands in the runbook [`lab/simulations/WTD-010.md`](../../../lab/simulations/WTD-010.md) were typed by hand into `cmd.exe` on the lab VM (Windows Server 2025, built-in Sysmon, Defender on with default settings):
- The `comsvcs` tests used the genuine Windows command, but **dumped a `ping.exe` started for the purpose**, not LSASS.
- The ProcDump tests used **a copy of `whoami.exe` renamed `procdump.exe`**. ProcDump wasn't downloaded, and `whoami` can't dump anything.
- Everything was deleted afterwards.

**Why by hand:** the first attempt was a PowerShell script, as for the other detections. Defender's AMSI scan blocked and quarantined it on its text alone (`HackTool:PowerShell/Lsassdump.A`), before it ran anything. Disguising the script so that Defender couldn't recognise it would have meant evading a security control, so the tests were typed out instead, in full and undisguised. Defender still checked each process as it started.

The logs were exported with [`lab/Export-LabLogs.ps1`](../../../lab/Export-LabLogs.ps1) and hunted on a Mac with Chainsaw v2.13.1, using the project mapping from [`scripts/make_chainsaw_mapping.py`](../../../scripts/make_chainsaw_mapping.py).

| # | Case | Command (shortened) | Defender | Expected | Result |
| --- | --- | --- | --- | --- | --- |
| 1 | True positive | `rundll32 comsvcs.dll, MiniDump <ping PID> ...ping1.dmp full` | Allowed (14 MB dump of `ping` written) | Alert | **Alert** (Sysmon 1 record 5779; 4688 record 14177) |
| 2 | True positive | `rundll32 comsvcs.dll, #24 <ping PID> ...ping2.dmp full` | Allowed (14 MB dump of `ping` written) | Alert | **Alert** (Sysmon 1 record 5782; 4688 record 14178) |
| 3 | True positive (stand-in) | `procdump.exe -accepteula -ma lsass.exe ...` | **Blocked** (`HackTool:Win32/DumpLsass.E`, "Access is denied") | Alert | **Alert on 4688 only** (record 14179). No Sysmon 1 event |
| 4 | True positive (stand-in) | `procdump.exe -accepteula -mm lsass.exe ...` | **Blocked** (same signature) | Alert | **Alert on 4688 only** (record 14186). No Sysmon 1 event |
| 5 | True negative | `procdump.exe -accepteula -ma notepad.exe ...` | Allowed | No alert | No alert (Sysmon 1 record 5793; 4688 record 14187) |
| 6 | True negative | `tasklist /fi "imagename eq lsass.exe"` | Allowed | No alert | No alert (Sysmon 1 record 5801; 4688 record 14189) |
| 7 | True negative | `cmd /c dir C:\Windows\System32\comsvcs.dll` | Allowed | No alert | No alert (Sysmon 1 record 5840) |
| – | True negative | The harmless target: `ping -n 300 127.0.0.1` | Allowed | No alert | No alert (Sysmon 1 record 5770) |

**Result:** 6 detections on 6 events: all 4 true positives (2 on both logs, 2 on 4688 only), and none of the look-alikes.

Notes:
- **Test 7 was run twice.** The first time it was typed as plain `dir`, which is built into `cmd`. That starts no process and logs nothing, so it was re-run as `cmd /c dir`. The re-run's 5-minute export overlapped the first run, so its hunt shows 4 records already counted above (5782, 14178, 14179, 14186). These aren't new detections.
- **Defender's command-line blocking:** Defender recognised `procdump ... lsass.exe` from the command line and stopped the process as it started, although the program was really `whoami`. Windows had already written 4688, but Sysmon wrote no event 1 for these processes.
- **Defender allowed `comsvcs MiniDump` against `ping.exe`.** Its signature appears to look at the target, so on this VM the command itself wasn't blocked. This rule fires on it whatever the target.

### 2. Dataset: real `comsvcs` dump of LSASS

**Method:** the rule was run with pySigma (the same harness as the CI tests) against OTRF Security-Datasets' [`psh_lsass_memory_dump_comsvcs`](https://github.com/OTRF/Security-Datasets/blob/master/datasets/atomic/windows/credential_access/host/psh_lsass_memory_dump_comsvcs.zip) (MIT licence), a recording of a real `comsvcs.dll MiniDump` of LSASS started from PowerShell on 18 October 2020.

| Event | Command line | Expected | Result |
| --- | --- | --- | --- |
| Sysmon 1 (`rundll32.exe`, PID 4824) | `... comsvcs.dll MiniDump 756 ...\lsass-comsvcs.dmp full` | Alert | **Alert** |

The dataset has only this one Sysmon 1 event, so there are no dataset true negatives. The same recording also shows `rundll32.exe` opening LSASS with `0x1fffff` and `0x1410` (both caught by WTD-009), and Sysmon 11 creating `lsass-comsvcs.dmp`.

**Evidence:**
- Lab hunt: [`evidence/WTD-010/chainsaw-hunt-2026-12-10.txt`](../../../evidence/WTD-010/chainsaw-hunt-2026-12-10.txt) and [`.json`](../../../evidence/WTD-010/chainsaw-hunt-2026-12-10.json)
- Test 7 re-run hunt: [`evidence/WTD-010/chainsaw-hunt-2026-12-10-rerun-test7.txt`](../../../evidence/WTD-010/chainsaw-hunt-2026-12-10-rerun-test7.txt) and [`.json`](../../../evidence/WTD-010/chainsaw-hunt-2026-12-10-rerun-test7.json)
- Defender detections (the AMSI block and the two command-line blocks): [`evidence/WTD-010/defender-detections-2026-12-10.txt`](../../../evidence/WTD-010/defender-detections-2026-12-10.txt)
- Dataset source, checksum and events: [`evidence/WTD-010/dataset-otrf-psh-lsass-memory-dump-comsvcs.md`](../../../evidence/WTD-010/dataset-otrf-psh-lsass-memory-dump-comsvcs.md)
- Automated tests: 3 true positives (2 lab, 1 dataset) and 4 true negatives (lab) in [`tests/`](tests/), checked by `pytest` in CI. The CI harness checks `process_creation` rules against Sysmon 1, so the 4688-only results (tests 3 and 4) are in the Chainsaw evidence, not in `tests/`.

## Expected false positives

- **Support cases:** Microsoft support or an administrator may ask for an LSASS dump (`procdump -ma lsass.exe`) to investigate crashes or high CPU. It looks exactly like an attack, so confirm it with the person and the change record.
- **Security and forensic tools** that collect process dumps during incident response.
- **`comsvcs` MiniDump of other processes:** very rare in legitimate use. Administrators normally use ProcDump, Task Manager or WER for ordinary dumps.

None appeared in the lab.

## Tuning recommendations

- **Don't exclude by user or host without a record.** Legitimate LSASS dumps are rare and planned. Treat each one as needing an explanation.
- **Raise to critical** when the dump path is in a user-writable or staging folder (Temp, `C:\Users\Public`, `C:\Windows\Temp`, `C:\PerfLogs`), when the parent is a script host or Office, or when WTD-009 fires for the same process.
- **Correlate with Sysmon 11:** a `.dmp` file created by `rundll32.exe` or by the alerting process confirms the dump was written.
- **Add other dump tools** used in your environment by their command-line options (for example `sqldumper.exe`, `createdump.exe` or `rdrleakdiag.exe`, which have all been abused to dump LSASS).

## Known limitations

- **Stand-ins, not real LSASS dumps, in the lab:** the lab proves the rule matches the real `comsvcs` command line and a ProcDump-style command line. A real LSASS dump was validated only through the public dataset (a 2020 recording, on a different Windows version).
- **ProcDump by PID:** `procdump -ma 756` names LSASS only by its process ID, so the `lsass` pattern misses it. Only WTD-009 (the handle) would catch it.
- **Renamed or copied `comsvcs.dll`:** copying the DLL to another name, or calling the same API from custom code, avoids the word `comsvcs`. Ordinal tricks such as `#+24` or `#-4294967272` also avoid `#24`.
- **No command line at all:** tools that call `MiniDumpWriteDump` directly (Mimikatz, nanodump and many others), Task Manager's "Create dump file", and in-memory loaders produce no telling command line. WTD-009 covers the LSASS handle they need.
- **Blocked processes may not reach Sysmon:** tests 3 and 4 show that a process Defender stops at start can appear in 4688 but not in Sysmon 1. Deployments that collect only Sysmon would miss the attempt.
- **Lab realism:** a single VM with Defender only, so the false-positive rate is unknown.

## Triage guidance

1. **Command line and target:** which pattern matched? For `comsvcs`, find the target PID in Sysmon 1, or with `tasklist` on a live host. Is it LSASS?
2. **Was a dump written?** Look for Sysmon 11 `.dmp` creation by the same process, and check whether the file is still on disk or has been copied, compressed or moved (Sysmon 11 for `.zip`/`.7z`, network connections).
3. **Process tree:** parent and grandparent (Sysmon 1, `ParentImage`, `ParentCommandLine`). PowerShell, a script host, a remote session (`wsmprovhost.exe`) or a scheduled task is suspicious.
4. **Check WTD-009** for an LSASS memory-reading access by the same process, and Defender events (1116/1117) for blocks around the same time.
5. **Assume credentials are exposed if it's malicious:** list the accounts that had logged on to the host (Security 4624), reset their passwords, and check for their use elsewhere (WTD-015). Escalate immediately.

## References

- [MITRE ATT&CK T1003.001: OS Credential Dumping: LSASS Memory](https://attack.mitre.org/techniques/T1003/001/)
- [Microsoft Learn: Sysinternals ProcDump](https://learn.microsoft.com/en-us/sysinternals/downloads/procdump)
- [OTRF Security-Datasets](https://github.com/OTRF/Security-Datasets) (MIT licence): `psh_lsass_memory_dump_comsvcs`
