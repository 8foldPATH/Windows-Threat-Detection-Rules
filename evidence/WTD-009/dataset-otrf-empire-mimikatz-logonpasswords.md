# Dataset validation source: OTRF Security-Datasets

WTD-009 is also validated against a public recording of a **real** Mimikatz run, because the
project's safety rules forbid real credential dumping in the lab.

| | |
| --- | --- |
| Project | [OTRF Security-Datasets](https://github.com/OTRF/Security-Datasets) (MIT licence) |
| File | [`datasets/atomic/windows/credential_access/host/empire_mimikatz_logonpasswords.zip`](https://github.com/OTRF/Security-Datasets/blob/master/datasets/atomic/windows/credential_access/host/empire_mimikatz_logonpasswords.zip) |
| SHA-256 of the zip (downloaded 10 December 2026) | `bb4c057b62d781be5426e011872ba1a15070c07afbb24848a14458f4b22b06fb` |
| Contents | `empire_mimikatz_logonpasswords_2020-08-07103224.json` (JSON Lines, 43 MB) |
| What it records | Mimikatz `sekurlsa::logonpasswords`, run through the Empire framework inside `powershell.exe`, 7 August 2020 |

**LSASS access events in the recording (Sysmon 10, `TargetImage` = `lsass.exe`):**

| Record | Source process | `GrantedAccess` | Used as | WTD-009 result |
| --- | --- | --- | --- | --- |
| 725757 | `powershell.exe` (Mimikatz via Empire) | `0x1010` | True positive | Match |
| 725726 | `svchost.exe` | `0x1000` | True negative | No match |
| 725727 | `svchost.exe` | `0x1000` | True negative | No match |
| 725817 | `svchost.exe` | `0x2000` | True negative | No match |

The Mimikatz event's `CallTrace` ends in `UNKNOWN(000002EE319439BF)`: code running from memory
rather than from a file on disk.

**How the test events were made:**

```bash
python -I scripts/otrf_to_test_event.py <extracted>.json <out_dir> --event-id 10 --match TargetImage=lsass.exe
```

The converter keeps the Sysmon fields and drops the log collector's fields (host names, message
text). The four files are in `detections/credential-access/WTD-009_lsass-access/tests/`, named
`otrf-sysmon-10-record-<RecordNumber>.json`. They're checked by pySigma in CI. Chainsaw wasn't
used here, because the dataset isn't in `.evtx` format.
