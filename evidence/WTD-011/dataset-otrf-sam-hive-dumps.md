# Dataset validation sources: OTRF Security-Datasets

A real `reg save HKLM\SAM` writes the machine's password hashes to a file, which the project's safety rules forbid in the lab. So WTD-011 is validated against two public recordings of real SAM dumps: one the rule should catch, and one it is known to miss.

| | Dataset 1 (true positive) | Dataset 2 (measured known gap) |
| --- | --- | --- |
| Project | [OTRF Security-Datasets](https://github.com/OTRF/Security-Datasets) (MIT licence) | same |
| File | [`empire_shell_reg_dump_sam.zip`](https://github.com/OTRF/Security-Datasets/blob/master/datasets/atomic/windows/credential_access/host/empire_shell_reg_dump_sam.zip) | [`cmd_sam_copy_esentutl.zip`](https://github.com/OTRF/Security-Datasets/blob/master/datasets/atomic/windows/credential_access/host/cmd_sam_copy_esentutl.zip) |
| SHA-256 of the zip (downloaded 10 December 2026) | `5a8ee19860f35da6d4bcadf15178a085b469086c461d3d873d0f4adedba41f0a` | `f7a71135778aeff605abcb88a14a076f0814ab5cb136d07103bdf13c45551b64` |
| Contents | `empire_shell_reg_dump_sam_2020-09-22042823.json` (JSON Lines, 2.8 MB) | `cmd_sam_copy_esentutl_2020-10-1900290001.json` (JSON Lines, 1.2 MB) |
| What it records | `reg.exe save HKLM\sam sam`, run through an Empire agent on 22 September 2020 | `esentutl.exe` copying the SAM file from a shadow copy on 19 October 2020 |

## Dataset 1: `reg save` (true positive)

| Event | Command line | Parent | WTD-011 result |
| --- | --- | --- | --- |
| Sysmon 1, record 3400681 | `"C:\windows\system32\reg.exe" save HKLM\sam sam` | `powershell.exe -noP -sta -w 1 -enc ...` (Empire launcher) | **Match** |
| Security 4688, record 820988 | same | | Not used (the CI harness checks Sysmon 1) |

The parent is an encoded PowerShell command, the pattern WTD-001 detects.

## Dataset 2: `esentutl` (known gap, not a test event)

| Event | Command line | WTD-011 result |
| --- | --- | --- |
| Sysmon 1 (`esentutl.exe`, PID 5136) | `esentutl.exe /y /vss C:\windows/system32/config/SAM /d C:\ProgramData\SAM` | **No match (by design)** |

This copies the SAM **file** from a volume shadow copy, rather than saving the registry hive with `reg`, so the command line contains neither `save` nor `HKLM\SAM`. It's a real attack, so it isn't stored as a true negative. It's documented as a known limitation in the README instead.

## How the test event was made

```bash
python -I scripts/otrf_to_test_event.py <extracted>.json <out_dir> --event-id 1 --match CommandLine=save --match "CommandLine=hklm\sam"
```

Output: `detections/credential-access/WTD-011_sam-hive-dump/tests/true_positive/otrf-sysmon-1-record-3400681.json`, checked by pySigma in CI. The `esentutl` result was checked with the same pySigma harness, run by hand on 10 December 2026.
