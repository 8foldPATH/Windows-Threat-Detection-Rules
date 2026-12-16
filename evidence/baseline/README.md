# False-positive baseline evidence

Evidence for [`docs/false-positive-review.md`](../../docs/false-positive-review.md).

| File | What it is |
| --- | --- |
| [`hunt-summary-2026-12-15-before-tuning.md`](hunt-summary-2026-12-15-before-tuning.md) | All 15 rules hunted over the baseline export: 75 hits, one line each |
| [`hunt-summary-2026-12-15-after-tuning.md`](hunt-summary-2026-12-15-after-tuning.md) | The same export after WTD-009's filters were added: 13 hits |

- **Export:** `wtdl-win01`, 11 December 2026 15:01 UTC to 15 December 2026 15:17 UTC, made with `Export-LabLogs.ps1 -Minutes 5777` (folder `20261215-151727`, six `.evtx` files, 50.4 MiB). Raw `.evtx` files aren't committed.
- **Hunt:** `chainsaw hunt <export> -s detections/ --mapping sigma-event-logs-wtdl.yml --json -o <file outside the export>` (Chainsaw v2.13.1).
- **Summaries:** made with `python scripts/summarise_hunt.py <hunt.json> <summary.md> --title "..."`, which masks every public IPv4 address and refuses to write if one survives.
- **Why there's no raw hunt output here:** the WTD-015 hits are the analyst's own Remote Desktop logons, and Security 4624 records the home IP address they came from.
- **Restarts during the window:** Windows Update restarted the VM on 12 December at 03:32 and 03:36 UTC, and on 13 December at 03:24 UTC (System 1074, then Kernel-General 12). There were no unexpected shutdowns (System 6008).
- **WTD-009 re-test** of the original lab export after tuning: [`../WTD-009/chainsaw-hunt-2026-12-15-retest-after-tuning.txt`](../WTD-009/chainsaw-hunt-2026-12-15-retest-after-tuning.txt) and [`.json`](../WTD-009/chainsaw-hunt-2026-12-15-retest-after-tuning.json).
