# Windows Threat Detection Library

[![Validate](https://github.com/8foldPATH/Windows-Threat-Detection-Rules/actions/workflows/validate.yml/badge.svg)](https://github.com/8foldPATH/Windows-Threat-Detection-Rules/actions/workflows/validate.yml)

15 Sigma detection rules for Windows attacker techniques. Each one is mapped to MITRE ATT&CK, tested against real telemetry from a lab VM, documented for the analyst who'll triage it, and checked automatically on every pull request.

I built this as a portfolio project while moving from SOC analysis into detection engineering. The aim was a small library that is **finished, working and honest about its limits**, rather than a large one. Every result in this repository comes from a test that actually ran, and its evidence is in [`evidence/`](evidence/).

> **Status: complete (v1.0.0, December 2026).** All 15 detections are validated, the rules have been through a 96-hour false-positive baseline, and CI checks every change.

## At a glance

| | |
| --- | --- |
| **Detections** | 15 Sigma rules, Windows ([table below](#the-detections)) |
| **ATT&CK coverage** | 22 techniques and sub-techniques across 9 of 15 tactics, ATT&CK v20.1 ([matrix](docs/attack-coverage.md), [Navigator layer](docs/attack-navigator-layer.json)) |
| **Validation** | Every rule lab-tested on Windows Server 2025 with harmless simulations and look-alikes. The three credential-theft rules also tested against public recordings of the real tools |
| **Automated tests** | 143 pytest checks: 57 true-positive and 71 true-negative events from the lab and public datasets, run through pySigma in CI |
| **False positives** | 96 hours of normal activity, all 15 rules: 75 hits, 70 of them from one rule, which was then tuned (70 to 8). See the [false-positive review](docs/false-positive-review.md) |
| **Telemetry** | Built-in Sysmon (purpose-built config), Security, System, PowerShell, Defender and Task Scheduler logs |

## The detections

"Lab result" counts alerts on true positives (attack simulations) and on look-alikes (similar but harmless activity that must *not* alert). Each rule's README has the full test table, evidence links, false positives, tuning advice, known limitations and triage steps.

| ID | Detection | ATT&CK | Telemetry | Level | Lab result |
| --- | --- | --- | --- | --- | --- |
| [WTD-001](detections/execution/WTD-001_encoded-powershell/) | PowerShell started with an encoded command | T1059.001, T1027.010 | Sysmon 1 | Medium | 4/4, 0/2 look-alikes |
| [WTD-002](detections/execution/WTD-002_powershell-download-cradle/) | PowerShell download cradle runs remote code in memory | T1059.001, T1105 | PowerShell 4104 | High | 4/4 that ran, 0/4 (a fifth was blocked by Defender) |
| [WTD-003](detections/execution/WTD-003_cmd-discovery-chain/) | cmd.exe runs a chain of discovery commands | T1059.003, T1033, T1087.001, T1082, T1016 | Sysmon 1 | Medium | 5/5, 0/3, plus one measured gap |
| [WTD-004](detections/execution/WTD-004_suspicious-parent-child/) | Office application or script host starts a shell | T1204.002, T1059.001/.003/.007 | Sysmon 1 | High | 5/5, 0/5 (Office parents simulated: Office isn't installed) |
| [WTD-005](detections/persistence/WTD-005_scheduled-task-creation/) | Scheduled task with a script interpreter or user-writable path | T1053.005 | Security 4698 | Medium | 5/5, 0/3 |
| [WTD-006](detections/persistence/WTD-006_service-creation/) | Service installed with a script interpreter or user-writable path | T1543.003 | System 7045 | High | 5/5, 0/3 |
| [WTD-007](detections/persistence/WTD-007_run-key-modification/) | Run key set to a script interpreter or temporary location | T1547.001 | Sysmon 13 | Medium | 5/5, 0/4 |
| [WTD-008](detections/persistence/WTD-008_startup-folder/) | Executable, script or script-made shortcut in a Startup folder | T1547.001 | Sysmon 11 | High | 5/5, 0/3 |
| [WTD-009](detections/credential-access/WTD-009_lsass-access/) | LSASS opened with memory-reading access rights | T1003.001 | Sysmon 10 | High | Stand-in 3/3; real Mimikatz (public dataset) detected; tuned after the baseline |
| [WTD-010](detections/credential-access/WTD-010_credential-dumping/) | Memory-dump command line targeting LSASS or using comsvcs MiniDump | T1003.001 | Sysmon 1, Security 4688 | High | 4/4 on harmless targets, 0/4; real comsvcs dump (dataset) detected |
| [WTD-011](detections/credential-access/WTD-011_sam-hive-dump/) | SAM or SECURITY registry hive saved to a file | T1003.002, T1003.004 | Sysmon 1, Security 4688 | High | Stand-in 3/3, 0/3; real `reg save` (dataset) detected; one measured gap |
| [WTD-012](detections/privilege-escalation/WTD-012_local-account-creation/) | Local user account created | T1136.001 | Security 4720 | Medium | 2/2, 0/17 other account events |
| [WTD-013](detections/privilege-escalation/WTD-013_privileged-group-add/) | Member added to a privileged local group | T1098.007 | Security 4732 | High | 3/3, 0/18 other account events |
| [WTD-014](detections/defence-impairment/WTD-014_defender-config-change/) | Defender exclusion added or protection disabled | T1685 | Defender 5007, 5001 | High | Exclusions 2/2, 0/6; disabling checked on synthetic events only (by design) |
| [WTD-015](detections/lateral-movement/WTD-015_remote-logon/) | Remote logon by RDP or NTLM network logon from another host | T1021.001, T1021.006, T1078.003 | Security 4624 | Medium | 7/7 from a second VM, 0 false matches |

## How each detection was built

Every detection went through the same loop, on its own branch and pull request:

```mermaid
flowchart LR
    A[Research the technique<br/>and its telemetry] --> B[Simulation script<br/>true positives + look-alikes]
    B --> C[Sigma rule<br/>sigma check, chainsaw lint]
    C --> D[Run simulation on<br/>the lab VM, export logs]
    D --> E[Hunt the export<br/>with Chainsaw]
    E --> F[Save evidence and<br/>test events]
    F --> G[README written from<br/>the actual results]
    G --> H[Pull request:<br/>CI must pass]
```

**The lab.** One Azure VM, Windows Server 2025 (build 26100), built by [`lab/azure/deploy.sh`](lab/azure/deploy.sh). Remote Desktop is open only to my own IP address, and the VM shuts down automatically every night. Logging comes from two scripts:
- [`lab/sysmon/sysmon-config.xml`](lab/sysmon/sysmon-config.xml), a Sysmon config that logs only what the rules need: process creation, LSASS access, Startup-folder and `.dmp` files, and Run-key and Defender registry changes;
- [`lab/audit-policy/Enable-LabLogging.ps1`](lab/audit-policy/Enable-LabLogging.ps1), for audit policy, PowerShell script block logging and the Task Scheduler log.

[`lab/Test-LabTelemetry.ps1`](lab/Test-LabTelemetry.ps1) proves all 16 required event IDs are recorded. WTD-015 needed a second, temporary VM ([`lab/azure/deploy-win02.sh`](lab/azure/deploy-win02.sh)) to log on from.

**Simulations.** [`lab/simulations/`](lab/simulations/) has one script or runbook per detection. They're harmless and reversible: everything they create is named `WTDL-Test` and removed afterwards. Each one includes look-alikes the rule must ignore.

**Hunting and evidence.**
- [`lab/Export-LabLogs.ps1`](lab/Export-LabLogs.ps1) exports the last N minutes of six logs, which are then hunted with [Chainsaw](https://github.com/WithSecureLabs/chainsaw). The output is saved to `evidence/WTD-NNN/`.
- Raw `.evtx` files are never committed, because they contain host and account names.

**Automated tests.**
- [`tests/test_rules.py`](tests/test_rules.py) converts each rule with pySigma (SQLite backend, with the Sysmon and Windows pipelines).
- It loads each saved test event into a database table and checks that true positives match and true negatives don't.
- Test events are single, cleaned events taken from the lab exports or from [OTRF Security-Datasets](https://github.com/OTRF/Security-Datasets) (MIT licence; files named `otrf-*`).

**CI.** [`.github/workflows/validate.yml`](.github/workflows/validate.yml) runs on every pull request, and `main` is protected, so nothing merges unless all three checks pass:
- `sigma check --fail-on-issues` (0 errors and 0 issues);
- the pytest suite;
- a check that the ATT&CK coverage files match the rules' tags.

## Repository layout

```
detections/<tactic>/WTD-NNN_<name>/   Sigma rule, README, tests/true_positive/, tests/true_negative/
lab/                                  Azure build, Sysmon config, audit policy, telemetry check, log export
lab/simulations/                      one harmless simulation (script or runbook) per detection
lab/baseline/                         the admin-activity script for the false-positive baseline
evidence/                             Chainsaw hunt output and dataset notes per detection; baseline summaries
tests/                                pytest harness (pySigma + SQLite)
scripts/                              Chainsaw/OTRF converters, mapping patch, hunt summary, ATT&CK coverage
docs/                                 ATT&CK coverage, false-positive review, development log
```

## Running it yourself

**Validate the rules and run the tests.** You need Python 3.12. The tool versions are pinned in [`requirements.txt`](requirements.txt). The first `sigma check` needs internet access to download ATT&CK data.

```bash
python3.12 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
sigma check --fail-on-issues detections/
pytest -v
python scripts/attack_coverage.py --check
```

**What each check proves.** Two checks prove a rule is *written* properly. The other two prove it *catches the right things*.

| Check | What it proves |
| --- | --- |
| `sigma check` | The rule is valid Sigma: correct structure, a valid ID and date, and ATT&CK tags that exist in the current ATT&CK version |
| `chainsaw lint` | Chainsaw can load and parse the rule |
| `chainsaw hunt` | The rule alerts on the real lab logs: the simulation's true positives, and not the look-alikes |
| `pytest` | The saved test events still behave the same after any change, every time, in CI |

**Hunt your own logs with Chainsaw** (tested with v2.13.1). Chainsaw only matches fields listed in its mapping file, and the stock mapping lacks some fields these rules use: `TaskContent` for WTD-005 and Defender's `New Value` for WTD-014. [`scripts/make_chainsaw_mapping.py`](scripts/make_chainsaw_mapping.py) writes a patched copy next to your Chainsaw install. It isn't committed, because Chainsaw is GPL-3.0.

```bash
python scripts/make_chainsaw_mapping.py
chainsaw hunt <folder of .evtx files> -s detections/ --mapping ~/tools/chainsaw/mappings/sigma-event-logs-wtdl.yml
```

**Use the rules in a SIEM.** They're standard Sigma, so `sigma convert` with the right backend and pipeline (for example Splunk, Microsoft Sentinel or Elastic) turns them into queries. Only Chainsaw and the SQLite test harness were used here.

**Rebuild the lab.** Run [`lab/azure/deploy.sh`](lab/azure/deploy.sh) in Azure Cloud Shell. Then, on the VM:
1. Enable the built-in Sysmon feature and install the config with `sysmon -i`.
2. Run `Enable-LabLogging.ps1`.
3. Run `Test-LabTelemetry.ps1` to confirm all 16 event IDs are recorded.

Each simulation's header (or runbook) says how to run it.

## Honest status and limitations

- **One lab machine.** Everything was tested on a single Windows Server 2025 VM with Microsoft Defender and no third-party security software. Workstations, Windows 10 and 11, other EDR products and busy environments weren't tested.
- **Stand-ins for credential theft.** The project's safety rules ruled out real credential dumping in the lab:
  - WTD-009 to WTD-011 were lab-tested with harmless stand-ins that produce the same events. For example, WTD-009 opens and closes an LSASS handle without reading it, and WTD-011 uses a renamed `whoami.exe` in place of `reg.exe`.
  - They were then tested against public recordings of the real tools.
  - Each README says which test is which.
- **Defender blocked some tests.** Where Defender stopped a simulation, the README reports it as blocked, not as a detection. Simulations were never disguised to get past anti-virus.
- **WTD-014's "protection disabled" logic** was checked on synthetic events only, because turning Defender off was outside the safety rules.
- **WTD-004's Office parents** were simulated with renamed copies of `powershell.exe`, because Office isn't installed. They're labelled as such everywhere.
- **Measured gaps are documented, not hidden.** Examples: WTD-003 (a chain of host and network commands only, with no identity or account command) and WTD-011 (`esentutl` copying the SAM hive). Each rule's README has a "Known limitations" section.
- **Chainsaw v2.13.1 limits:**
  - no `windash` modifier, so flag variants are listed explicitly;
  - `Image`-based `process_creation` rules don't match Security 4688 in Chainsaw;
  - the mapping gaps described above.
- **False-positive numbers are a floor.** The 96-hour baseline was one idle server. Real estates will be noisier.

## Safety

- All testing was on lab VMs I own.
- No real credential dumping took place.
- Defender and other security controls stayed on.
- Persistence never outlived a test.
- No test touched other systems.
- Evidence from my own Remote Desktop logons contains my home IP address, so only summaries with public IPs masked are committed ([`scripts/summarise_hunt.py`](scripts/summarise_hunt.py)).

## Future work

Not done, and listed here so it isn't mistaken for done:
- **LSA protection on (`RunAsPPL`):** re-run the WTD-009 stand-in to see whether Sysmon logs refused LSASS opens.
- **An end-to-end attack story:** chain the simulations into one intrusion and show which rules fire, in what order.
- **PowerShell 7 (`pwsh.exe`):** test WTD-001 and WTD-002, which so far are only tested on Windows PowerShell 5.1.
- Correlation rules (for example WTD-012 followed by WTD-013 for the same account), and conversion to a real SIEM.

## Documentation

- [ATT&CK coverage](docs/attack-coverage.md): generated from the rules' tags, plus a Navigator layer.
- [False-positive review](docs/false-positive-review.md): 96 hours, all 15 rules, and how WTD-009 was tuned.
- [Development log](docs/development-log.md): how the project was built, what went wrong, and what I learnt.

## Licence

[MIT](LICENSE).
