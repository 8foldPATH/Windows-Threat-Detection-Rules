# CLAUDE.md: Windows Threat Detection Library

Context for Claude Code. Read this before doing anything in this repo.

## What this project is

A public GitHub portfolio project for Euan, a SOC analyst moving into detection engineering in the UK. The goal is 15 Windows detections written in Sigma, each mapped to MITRE ATT&CK, tested against real telemetry from a lab VM, documented, and checked automatically in CI.

Scope: finished and working, not a masterpiece. Correctness and honesty matter more than quantity. **Never claim a rule was tested unless the test ran and its evidence is in `evidence/`.**

## How to work with me

- I'm a junior detection engineer. Explain what you're doing and why in plain English, and keep it short. Explain a new Sigma, Windows or Git concept the first time it comes up.
- Work in small steps. At checkpoints, stop and ask me to run something and paste the output.
- When I need to run commands, put **one command per code block**, and say whether it runs on the **Mac** (in this repo) or on the **VM** (PowerShell, Terminal (Admin)).
- Don't make large or surprising changes without telling me first. Never install anything with Homebrew.
- Write docs in British English. Sigma tags keep ATT&CK's US spelling.

## Environment

**Mac:** Intel MacBook Pro, 8 GB RAM, macOS 14.7. Homebrew no longer ships prebuilt packages for macOS 14, so it compiles everything from source. Don't use it.

**Repo:** `~/Documents/Projects/Windows Threat Detection Rules`, pushed to GitHub as `8foldPATH/Windows-Threat-Detection-Rules` (public). The `main` branch is protected: changes go through pull requests, and force pushes are blocked.

**Python:** 3.12 (python.org installer) in `.venv`. Activate it with `source .venv/bin/activate`. Tool versions are pinned in `requirements.txt` (sigma-cli 4.0.1, pySigma 2.1.2, pySigma SQLite backend 2.2.0, Sysmon and Windows pipelines 3.0.0, pytest, PyYAML).

**Chainsaw v2.13.1** is in `~/tools/chainsaw`. Mapping file: `~/tools/chainsaw/mappings/sigma-event-logs-all.yml`. If `chainsaw` isn't found, run `source ~/.zshrc`. Newer releases' "x86_64-apple-darwin" downloads actually contain Apple Silicon programs, so stay on v2.13.1. Known limitations of this version:
- No `windash` modifier, so list `-` and `/` flag variants explicitly.
- It maps Sigma's `Image` field only to Sysmon's `Image`, so `process_creation` rules never match Security 4688 events (whose field is `NewProcessName`).

**Lab VM:** Azure resource group `rg-wtdl`, VM `wtdl-win01`, region Sweden Central, size `Standard_D2as_v5`, Windows Server 2025 (build 26100), PowerShell 5.1.
- Local admin `labadmin` is the built-in Administrator (RID 500), so its processes get full tokens and UAC never splits them.
- Azure free trial ends around 26 December 2026. Auto-shutdown runs at 22:00 UTC.
- I manage the VM from the Azure portal or Cloud Shell (`az vm start` / `az vm deallocate --resource-group rg-wtdl --name wtdl-win01`).
- RDP is allowed only from my home IP (NSG `wtdl-win01NSG`, rule `Allow-RDP-MyIP`). My IP changes sometimes; update the rule with `az network nsg rule update ... --source-address-prefixes <ip>`. I connect with Windows App, with the VPN off.

**Telemetry on the VM (all done and verified):**
- Built-in Sysmon (Windows optional feature, schema 4.91) using `lab/sysmon/sysmon-config.xml`. It logs all process creation, LSASS access, Startup-folder and `.dmp` file creation, and Run-key and Defender registry changes. Everything else is off.
- `lab/audit-policy/Enable-LabLogging.ps1`: audit policy (4688 with command line, 4624/4625/4672, 4720, 4732, 4698, 4697), PowerShell script block logging (4104), Task Scheduler log (106), bigger log sizes.
- `lab/Test-LabTelemetry.ps1` confirmed all 16 required event IDs on 27 November 2026.

**You can't reach the VM.** For VM steps, put the script in the repo, push the branch, then give me these commands to run on the VM:

```powershell
Invoke-WebRequest -UseBasicParsing -Uri "https://raw.githubusercontent.com/8foldPATH/Windows-Threat-Detection-Rules/refs/heads/<branch>/<path>" -OutFile C:\lab\<path>
```

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass -Force
```

```powershell
& C:\lab\<path>
```

To get logs back, I run `& C:\lab\Export-LabLogs.ps1 -Minutes 15` on the VM. That copies six `.evtx` files (Sysmon, Security, System, PowerShell, Defender, TaskScheduler) to `~/wtdl-transfer/<yyyyMMdd-HHmmss>/` on the Mac. Raw `.evtx` files are never committed.

## Repo layout and conventions

```
detections/<category>/WTD-NNN_<short-name>/
    <sigma-style-name>.yml      the Sigma rule
    README.md                   documentation (copy WTD-001's structure)
    tests/true_positive/        events that MUST match       (from Step 2.6)
    tests/true_negative/        look-alikes that must NOT match
lab/                            VM build and telemetry scripts
lab/simulations/WTD-NNN.ps1     harmless simulation per detection
evidence/WTD-NNN/               chainsaw-hunt-<date>.txt and .json
tests/                          pytest harness
scripts/                        helper scripts
docs/                           project docs (Phase 7)
.github/workflows/              CI (Step 2.7)
```

- **Categories:** `execution`, `persistence`, `credential-access`, `privilege-escalation`, `defence-evasion`, `lateral-movement`. Rename `defence-evasion` to `defence-impairment` when building WTD-014 (see the ATT&CK note below).
- **Rule filenames** follow SigmaHQ style and must be 10 to 90 characters, for example `proc_creation_win_powershell_encoded_command.yml`.
- **Rule fields:** a lowercase UUID `id` (`uuidgen | tr '[:upper:]' '[:lower:]'`), `status: test`, `date` as YYYY-MM-DD, `author: Euan`, valid ATT&CK tags, `falsepositives`, `level`.
- **ATT&CK v20 change:** Defense Evasion was split into **Stealth (TA0005)**, tagged `attack.stealth`, and **Defense Impairment (TA0112)**, tagged `attack.defense-impairment`. `attack.defense-evasion` now fails `sigma check`.
- **Every rule must pass `sigma check` with 0 errors and 0 issues** (the first run needs internet to download ATT&CK data), plus `chainsaw lint <rule> --kind sigma`.
- **PowerShell scripts** must run on Windows PowerShell 5.1 and contain only ASCII characters.
- **Simulations** are harmless and reversible, name everything they create `WTDL-Test`, clean up after themselves, and include true negatives (look-alikes the rule must ignore).
- **Detection READMEs** include: ID, name, rule file, ATT&CK tactic and technique, log sources and event IDs, severity, Sigma status, validation status (`Lab-validated <date>` / `Dataset-validated` / `Untested`), description, threat scenario, required telemetry, detection logic explained, example activity, testing (method, results table, evidence links), expected false positives, tuning recommendations, known limitations, triage guidance, references. **WTD-001 is the reference example.**

## The loop for each detection

1. Create a branch: `feat/wtd-NNN-<short-name>`.
2. Research the technique (its ATT&CK page) and the telemetry it produces.
3. Write the simulation in `lab/simulations/WTD-NNN.ps1`, with true negatives.
4. Write the rule, then run `sigma check` and `chainsaw lint`.
5. Commit and push the branch, then give me the VM commands. I run the simulation and export the logs.
6. Hunt the export with Chainsaw. Save the output to `evidence/WTD-NNN/` as `.txt` (via `tee`) and `.json` (`--json -o`). Use `chainsaw search` to show the look-alikes were logged.
7. Save test events in `tests/true_positive/` and `tests/true_negative/` (from Step 2.6 onwards), then run `pytest`.
8. Write the detection README from the **actual** results.
9. Commit, push, and open the PR (I do this on GitHub). Wait for CI (from Step 2.7), squash-merge, delete the branch.
10. Tidy up: `git switch main`, `git pull`, `git branch -D <branch>`.

**Git:** branch prefixes are `feat/`, `fix/`, `docs/` and `chore/`. Commit messages are imperative and under about 72 characters, for example `feat(detections): add WTD-005 scheduled task creation`. Never push directly to `main` and never force-push.

## Safety rules

- Only test on `wtdl-win01`.
- No real credential dumping, no disabling Defender or other security controls, no persistence that survives the test, and nothing that touches other systems.
- For credential-access rules (WTD-009 to WTD-011), use harmless stand-ins that produce the same kind of event, or public datasets, and say which in the README.

## Status on 9 December 2026

**Done:** Phase 1 (environment, repo, Git workflow). Phase 2 steps 2.1 to 2.4 (Sysmon, Windows logging, telemetry check, log export). WTD-001 is lab-validated: 4 out of 4 true positives detected, 0 out of 2 look-alikes. Evidence is in `evidence/WTD-001/`.

**Next:**

1. **Step 2.6: automated tests.**
    - A helper in `scripts/` that turns a Chainsaw JSON event into a flat JSON test event: `EventID`, `Channel`, plus every `EventData` field at the top level.
    - `tests/test_rules.py`: for each detection folder, convert its rule with pySigma (SQLite backend, Sysmon pipeline), load its `tests/true_positive/*.json` and `tests/true_negative/*.json` into an in-memory SQLite table called `logs`, and assert that every true positive matches and no true negative does.
    - WTD-001 test events: the 4 hits in `evidence/WTD-001/chainsaw-hunt-2026-12-09.json` (true positives), and the 2 Sysmon look-alike events from `chainsaw search "WTD-001 look-alike"` on export `~/wtdl-transfer/20261209-142308/` (true negatives).
2. **Step 2.7: CI.** Add `.github/workflows/validate.yml` (Python 3.12, install `requirements.txt`, `sigma check` on `detections/`, `pytest`). Then I add "Require status checks to pass" to the `protect-main` ruleset.
3. **Phases 3 to 6:** WTD-002 to WTD-015 (table below), plus a false-positive review across all rules and an ATT&CK coverage matrix generated from the rules' tags.
4. **Phase 7:** the full README (architecture, ATT&CK table, setup, how to run tests, limitations, honest status), `docs/`, and the `v1.0.0` tag. Finish all VM work before the trial ends.

## The 15 detections

| ID | Detection | Folder | ATT&CK | Main telemetry |
| --- | --- | --- | --- | --- |
| WTD-001 | Encoded PowerShell command (done) | execution | T1059.001; T1027.010 (Stealth) | Sysmon 1; 4104 |
| WTD-002 | Suspicious PowerShell execution (e.g. download cradles) | execution | T1059.001 | 4104; Sysmon 1 |
| WTD-003 | Suspicious command interpreter use | execution | T1059.003 | Sysmon 1 |
| WTD-004 | Suspicious parent-child process | execution | T1059; T1204.002 | Sysmon 1 |
| WTD-005 | Scheduled task creation | persistence | T1053.005 | 4698; Task Scheduler 106; Sysmon 1 |
| WTD-006 | Windows service creation | persistence | T1543.003 | System 7045; 4697 |
| WTD-007 | Registry Run key modification | persistence | T1547.001 | Sysmon 12/13 |
| WTD-008 | Startup folder modification | persistence | T1547.001 | Sysmon 11 |
| WTD-009 | Suspicious LSASS access | credential-access | T1003.001 | Sysmon 10 |
| WTD-010 | Potential credential dumping behaviour | credential-access | T1003 | Sysmon 1, 11 |
| WTD-011 | Access to credential stores | credential-access | T1003.002 or T1555 | Sysmon 1, 11 |
| WTD-012 | New local administrator account | privilege-escalation | T1136.001; T1098 | 4720 + 4732 |
| WTD-013 | Account added to a privileged group | privilege-escalation | T1098.007 | 4732 |
| WTD-014 | Defender configuration change | defence-impairment | T1562.001 (Defense Impairment) | Defender 5007, 5001; Sysmon 13 |
| WTD-015 | Remote logon / lateral movement | lateral-movement | T1021.001; T1078 | 4624 (types 10 and 3) |

Check every ATT&CK ID and tactic against attack.mitre.org before using it: ATT&CK changes, and `sigma check` will reject outdated tags.

**Baselines measured on the lab VM:** 188 LSASS accesses by Windows in 24 hours (Sysmon 10, all `GrantedAccess 0x1000`), 288 privileged logons (4672) in 24 hours, and 64 script blocks (4104) from one short script.
