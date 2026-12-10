# Dataset validation source: OTRF Security-Datasets

WTD-010 is also validated against a public recording of a **real** LSASS dump made with `comsvcs.dll`. The project's safety rules forbid dumping LSASS in the lab, so this is the only real-target test.

| | |
| --- | --- |
| Project | [OTRF Security-Datasets](https://github.com/OTRF/Security-Datasets) (MIT licence) |
| File | [`datasets/atomic/windows/credential_access/host/psh_lsass_memory_dump_comsvcs.zip`](https://github.com/OTRF/Security-Datasets/blob/master/datasets/atomic/windows/credential_access/host/psh_lsass_memory_dump_comsvcs.zip) |
| SHA-256 of the zip (downloaded 10 December 2026) | `0af9e920220d746432f0972be83ad057629695540aecd68c15869d190786e1ae` |
| Contents | `psh_lsass_memory_dump_comsvcs_2020-10-18T19500924.json` (JSON Lines, 287 KB) |
| What it records | `rundll32.exe comsvcs.dll MiniDump` against LSASS (PID 756), started from an elevated `powershell.exe` on 18 October 2020 |

**Events about the dump in the recording:**

| Event | Detail | Used as | Result |
| --- | --- | --- | --- |
| Sysmon 1 | `"C:\Windows\System32\rundll32.exe" C:\windows\System32\comsvcs.dll MiniDump 756 C:\Users\wardog\AppData\Local\Temp\lsass-comsvcs.dmp full` | True positive | WTD-010 matches |
| Security 4688 | Same command line | Not used (the test harness checks Sysmon 1 for `process_creation`) | n/a |
| Sysmon 10 | `rundll32.exe` opens `lsass.exe` with `0x1fffff` and `0x1410` | Not used here | Both are in WTD-009's list |
| Sysmon 11 | `rundll32.exe` creates `lsass-comsvcs.dmp` | Not used | Triage evidence |

This recording is the only Sysmon 1 event in the dataset, so there are no dataset true negatives for WTD-010.

**How the test event was made:**

```bash
python -I scripts/otrf_to_test_event.py <extracted>.json <out_dir> --event-id 1 --match CommandLine=comsvcs
```

This dataset has no `RecordNumber` field, so the file is named after the process ID: `detections/credential-access/WTD-010_credential-dumping/tests/true_positive/otrf-sysmon-1-pid-4824.json`. pySigma checks it in CI.
