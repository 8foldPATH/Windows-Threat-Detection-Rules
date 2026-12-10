# WTD-009: LSASS Opened With Memory-Reading Access Rights

| | |
| --- | --- |
| **Detection ID** | WTD-009 |
| **Rule file** | [`proc_access_win_lsass_memory_read_access.yml`](proc_access_win_lsass_memory_read_access.yml) |
| **ATT&CK** | Credential Access: [T1003.001 OS Credential Dumping: LSASS Memory](https://attack.mitre.org/techniques/T1003/001/) |
| **Log source** | Sigma `process_access` (Windows), Sysmon Event ID 10 |
| **Severity** | High |
| **Sigma status** | `test` |
| **Validation status** | **Lab-validated on 10 December 2026 with a harmless stand-in** (handle opened and closed, no memory read) **and Dataset-validated** against a public recording of real Mimikatz (OTRF Security-Datasets) |

## Description

Alerts when a process opens `lsass.exe` with access rights that include **reading its memory** (`PROCESS_VM_READ`, `0x0010`). It uses the access masks typical of credential theft tools:

| `GrantedAccess` | Typical source |
| --- | --- |
| `0x1010`, `0x1410`, `0x1038`, `0x1418`, `0x1438`, `0x143a` | Mimikatz and similar tools (query plus read memory) |
| `0x1f0fff`, `0x1f1fff`, `0x1f2fff`, `0x1f3fff`, `0x1fffff` | Full access: ProcDump, `comsvcs.dll MiniDump`, .NET `Process.Handle` |

Windows' own routine accesses use `0x1000` (query limited information), which can't read memory and doesn't match.

## Threat scenario

LSASS (Local Security Authority Subsystem Service) handles logons, so its memory holds password hashes, Kerberos tickets and sometimes clear-text credentials for everyone who has logged on. An attacker with admin rights opens LSASS with read access and copies those secrets, either directly (Mimikatz `sekurlsa::logonpasswords`) or by writing a memory dump to analyse elsewhere (ProcDump, `rundll32 comsvcs.dll MiniDump`, Task Manager). The stolen credentials are then used to move to other machines. ATT&CK's T1003.001 page lists dozens of groups doing this.

**Background: access masks.** When a program opens another process, it asks for specific rights, combined into a number (a bit mask). Sysmon 10 records the rights actually granted, as `GrantedAccess`. Reading memory needs the `0x0010` bit, which is why it's the core of this rule.

## Required telemetry

| Source | Event | Prerequisite |
| --- | --- | --- |
| Sysmon | 10 (Process accessed) | Sysmon config with a ProcessAccess rule for `lsass.exe` ([`lab/sysmon/sysmon-config.xml`](../../../lab/sysmon/sysmon-config.xml)). Deliberately untuned, so every access is logged |

**Volume:** on the lab VM, Windows accessed LSASS 188 times in 24 hours (27 November 2026 baseline), all with `0x1000`. During the 10 December test, `svchost.exe` and Microsoft Defender (`MsMpEng.exe`) accessed it 8 times in the background, with `0x1000` and `0x101000`.

## Detection logic

- `selection`: `TargetImage` ends with `\lsass.exe` **and** `GrantedAccess` is one of the masks above.
- `condition`: `selection`.

There are no exclusions for named source processes. On the lab VM, no legitimate process opened LSASS with memory-reading rights. In real environments, EDR and anti-virus products often do. Exclude them only after a baseline (see Tuning recommendations).

## Example activity

Real Mimikatz, from the public dataset (Sysmon 10, record 725757):

```
SourceImage:   C:\windows\System32\WindowsPowerShell\v1.0\powershell.exe
TargetImage:   C:\windows\system32\lsass.exe
GrantedAccess: 0x1010
CallTrace:     C:\windows\SYSTEM32\ntdll.dll+9c534|C:\windows\System32\KERNELBASE.dll+2726e|UNKNOWN(000002EE319439BF)
```

## Testing

This rule was tested in two ways, because the project's safety rules forbid real credential dumping in the lab.

### 1. Lab: harmless stand-in

**Method:** [`lab/simulations/WTD-009.ps1`](../../../lab/simulations/WTD-009.ps1) ran on the lab VM (Windows Server 2025, built-in Sysmon) on 10 December 2026. It enabled the debug privilege in its own PowerShell process, then **opened a handle to LSASS and immediately closed it**, five times with different access rights. **It never read LSASS memory and wrote no files.** Sysmon 10 is logged when the handle is opened, so the stand-in produces the same event a real tool would, without touching any credentials.

The script also reported, without changing them: **LSA protection was off** (`RunAsPPL` = 0) and Defender's attack surface reduction rule "Block credential stealing from LSASS" was **not configured**. So every open was allowed, and Defender didn't react to the opens. With LSA protection on, Windows normally refuses memory-reading opens from unprotected processes. That wasn't tested here.

The 5 minutes of logs were exported with [`lab/Export-LabLogs.ps1`](../../../lab/Export-LabLogs.ps1) and hunted on a Mac with Chainsaw v2.13.1, using the project mapping from [`scripts/make_chainsaw_mapping.py`](../../../scripts/make_chainsaw_mapping.py).

| # | Case | Requested | `GrantedAccess` recorded | Expected | Result |
| --- | --- | --- | --- | --- | --- |
| 1 | True positive (stand-in) | `OpenProcess(lsass, 0x1010)` | `0x1010` | Alert | Alert (Sysmon 10, record 4946) |
| 2 | True positive (stand-in) | `OpenProcess(lsass, 0x1410)` | `0x1410` | Alert | Alert (record 4947) |
| 3 | True positive (stand-in) | .NET `Process.Handle` (full access) | `0x1f3fff` | Alert | Alert (record 4948) |
| 4 | True negative | `OpenProcess(lsass, 0x1000)` | `0x1000` | No alert | No alert (record 4944) |
| 5 | True negative | `OpenProcess(lsass, 0x0400)` | `0x1400` | No alert | No alert (record 4945) |
| – | True negative | Windows background: `svchost.exe` | `0x1000` | No alert | No alert (e.g. record 4935) |
| – | True negative | Windows background: `MsMpEng.exe` (Defender) | `0x101000` | No alert | No alert (record 4952) |

**Result:** 3 detections on 3 events, all stand-in true positives. Nothing else in the window triggered the rule, including the 8 background accesses by Windows and Defender.

Two lab observations:
- Windows records the rights actually **granted**, which can differ from those requested: `0x0400` became `0x1400`, and .NET's full-access open became `0x1f3fff`.
- The stand-in's `CallTrace` also ends in `UNKNOWN(...)`, because PowerShell's code is compiled in memory. So an `UNKNOWN` frame isn't, on its own, proof of Mimikatz.

### 2. Dataset: real Mimikatz

**Method:** the rule was run with pySigma (the same harness as the CI tests) against the four LSASS access events in OTRF Security-Datasets' [`empire_mimikatz_logonpasswords`](https://github.com/OTRF/Security-Datasets/blob/master/datasets/atomic/windows/credential_access/host/empire_mimikatz_logonpasswords.zip) (MIT licence), a recording of Mimikatz `sekurlsa::logonpasswords` run through Empire on 7 August 2020.

| Record | Source process | `GrantedAccess` | Expected | Result |
| --- | --- | --- | --- | --- |
| 725757 | `powershell.exe` (real Mimikatz) | `0x1010` | Alert | Alert |
| 725726 | `svchost.exe` | `0x1000` | No alert | No alert |
| 725727 | `svchost.exe` | `0x1000` | No alert | No alert |
| 725817 | `svchost.exe` | `0x2000` | No alert | No alert |

**Result:** the real Mimikatz access was detected, and the three normal accesses weren't.

**Evidence:**
- Lab hunt: [`evidence/WTD-009/chainsaw-hunt-2026-12-10.txt`](../../../evidence/WTD-009/chainsaw-hunt-2026-12-10.txt) and [`.json`](../../../evidence/WTD-009/chainsaw-hunt-2026-12-10.json)
- Dataset source, checksum and event list: [`evidence/WTD-009/dataset-otrf-empire-mimikatz-logonpasswords.md`](../../../evidence/WTD-009/dataset-otrf-empire-mimikatz-logonpasswords.md)
- Automated tests: 4 true positives (3 lab, 1 dataset) and 7 true negatives (4 lab, 3 dataset) in [`tests/`](tests/), checked by `pytest` in CI. Dataset files start with `otrf-`.

## Expected false positives

- **EDR, anti-virus and security tools** that scan LSASS memory. Many open LSASS with full access as part of normal protection.
- **Diagnostics:** administrators capturing an LSASS dump with ProcDump or Task Manager when troubleshooting (this looks exactly like an attack, and should be confirmed with the person).
- **Some backup and monitoring agents.**

None appeared in the lab. Microsoft Defender accessed LSASS, but only with masks that can't read memory. On real endpoints with third-party security software, expect a small number of known sources.

## Tuning recommendations

- **Baseline first:** collect every LSASS access with a memory-reading mask for 7 to 30 days, and group by `SourceImage`, signer and host.
- **Exclude by full `SourceImage` path plus signature** (for example a specific EDR agent in `C:\Program Files\<vendor>\`). Never exclude by file name alone, because an attacker can name their tool `MsMpEng.exe`.
- **Raise to critical** when the source is `rundll32.exe` (comsvcs MiniDump), `procdump.exe` or `taskmgr.exe`, a script host or PowerShell, anything in a user-writable folder, or when a `.dmp` file is created soon after (WTD-010).
- **Use `CallTrace` as supporting evidence:** frames in unexpected DLLs (for example `dbghelp.dll` or `dbgcore.dll`, which write dumps) or `UNKNOWN` frames from a non-.NET process are strong signals.
- **Prevention beats detection here:** enable LSA protection (`RunAsPPL`) and the Defender ASR rule "Block credential stealing from LSASS", then watch for blocked attempts.

## Known limitations

- **Stand-in, not real dumping, in the lab:** the lab proves the rule matches the Sysmon 10 event a tool produces when it opens LSASS. It doesn't prove what happens afterwards. Real dumping was validated only through the public dataset (a 2020 recording, on a different Windows version).
- **Other masks:** tools can ask for unusual combinations not in the list (any mask with the `0x0010` bit set reads memory). Sigma can't test individual bits, so only common masks are listed. A regular expression on the last two hex digits could cover more, at the cost of readability.
- **Handle duplication and indirect access:** techniques that duplicate an existing LSASS handle from another process (`0x40`, `PROCESS_DUP_HANDLE`), or that read LSASS through a kernel driver, a hypervisor or a `MiniDumpWriteDump` callback from inside a trusted process, may not produce a matching event.
- **Offline dumping:** copying LSASS memory from a crash dump, a VM snapshot or a hibernation file never opens the live process.
- **Protected LSASS changes the picture:** with LSA protection on, these opens fail. Whether Sysmon still logs failed attempts wasn't tested, because protection was off on the lab VM.
- **Lab realism:** a single VM with no third-party security software, so the false-positive rate is unknown.

## Triage guidance

1. **Source process:** `SourceImage`, `SourceProcessId` and `SourceUser`. Look it up in Sysmon 1 for its command line, parent and signer. Is it a known security tool installed in `Program Files`, or PowerShell, `rundll32.exe`, ProcDump or something unknown?
2. **Access mask:** a memory-reading mask from an unexpected source is serious. Check `CallTrace` for dump DLLs (`dbghelp.dll`, `dbgcore.dll`, `comsvcs.dll`) or `UNKNOWN` frames.
3. **Look for a dump file:** a new `.dmp` file around the same time (Sysmon 11; see WTD-010), in particular in Temp, `C:\Users\Public` or `C:\Windows\Temp`.
4. **Assume credentials are exposed if it's malicious:** list the accounts that had logged on to the host (Security 4624), reset their passwords, and check for their use elsewhere (WTD-015).
5. **Escalate immediately** unless the source is a confirmed, signed security product. Credential theft usually comes just before lateral movement.

## References

- [MITRE ATT&CK T1003.001: OS Credential Dumping: LSASS Memory](https://attack.mitre.org/techniques/T1003/001/)
- [Microsoft Learn: Process security and access rights](https://learn.microsoft.com/en-us/windows/win32/procthread/process-security-and-access-rights)
- [OTRF Security-Datasets](https://github.com/OTRF/Security-Datasets) (MIT licence): `empire_mimikatz_logonpasswords`
