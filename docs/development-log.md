# Development log

A dated record of how this project was built: what was done, the decisions behind it, what went wrong, and what was learnt. It's updated at the end of each step, and it's the raw material for the final project write-up.

Entries are in date order. "PR #n" means the pull request that brought the change into `main`.

## Timeline

| Date | Step | PR |
| --- | --- | --- |
| 27 Nov 2026 | Repo set up, Python tooling pinned, branch protection | #1, #2 |
| 27 Nov 2026 | Lab VM built in Azure | (`lab/azure/deploy.sh`, part of #1) |
| 27 Nov 2026 | Telemetry: Sysmon config, audit policy, telemetry check, log export | #3 to #6 |
| 9 Dec 2026 | WTD-001 Encoded PowerShell command, lab-validated | #7 |
| 9 Dec 2026 | Automated rule tests (pytest + pySigma + SQLite) | #8 |
| 9 Dec 2026 | `CLAUDE.md` made local-only | #9 |
| 9 Dec 2026 | CI: GitHub Actions "Validate rules" | #10 |
| 9 Dec 2026 | WTD-002 PowerShell download cradle, lab-validated | #11 |
| 9 Dec 2026 | This development log; README status updated | #12 |
| 10 Dec 2026 | WTD-003 Cmd.exe discovery command chain, lab-validated | #13 |
| 10 Dec 2026 | WTD-004 Office or script host starts a shell, lab-validated (Office simulated) | #14 |
| 10 Dec 2026 | WTD-005 Suspicious scheduled task creation (4698), lab-validated; Chainsaw mapping script | #15 |
| 10 Dec 2026 | WTD-006 Suspicious service installation (7045), lab-validated | #16 |
| 10 Dec 2026 | WTD-007 Run key value set to an interpreter or Temp path (Sysmon 13), lab-validated | #17 |
| 10 Dec 2026 | WTD-008 Suspicious file in a Startup folder (Sysmon 11), lab-validated | #18 |
| 10 Dec 2026 | WTD-009 LSASS opened with memory-reading rights (Sysmon 10): lab stand-in + OTRF dataset | #19 |
| 10 Dec 2026 | WTD-010 LSASS dump command line (Sysmon 1 / 4688): hand-run lab tests + OTRF dataset | #20 |
| 10 Dec 2026 | WTD-011 SAM/SECURITY registry hive saved (Sysmon 1 / 4688): stand-in + OTRF datasets | #21 |
| 10 Dec 2026 | WTD-012 Local user account created (Security 4720), lab-validated | #22 |
| 10 Dec 2026 | WTD-013 Member added to a privileged local group (Security 4732), lab-validated | #23 |
| 10 Dec 2026 | WTD-014 Defender exclusion added or protection disabled (Defender 5007/5001): exclusions lab-validated, disables logic-only; folder renamed `defence-impairment` | #24 |
| 11 Dec 2026 | Second lab VM `wtdl-win02` (temporary attacker machine) | #25 |
| 11 Dec 2026 | WTD-015 Remote logon by RDP or NTLM network logon (Security 4624), lab-validated with two VMs | #25 |

---

## 27 November 2026: Phase 1, environment and repository

**What was done**
- Created the public repository `8foldPATH/Windows-Threat-Detection-Rules` with the folder layout used throughout: `detections/<category>/`, `lab/`, `evidence/`, `tests/`, `scripts/`, `docs/`. A `.gitkeep` file held each empty folder in place, an MIT `LICENSE` was added, and a `.gitignore` covers the Python virtual environment, caches and raw `.evtx` logs.
- Pinned the Python tooling in `requirements.txt` (PR #2): sigma-cli 4.0.1, pySigma 2.1.2, the pySigma SQLite backend, the Sysmon and Windows pipelines, pytest and PyYAML. Pinning means the Mac and CI run identical versions.
- Protected `main` with a GitHub ruleset (`protect-main`). All changes go through pull requests, and force pushes and branch deletion are blocked.

**Decisions and constraints**
- **No Homebrew.** The Mac is an Intel MacBook Pro on macOS 14, which Homebrew no longer builds packages for, so it compiles everything from source. Python 3.12 came from the python.org installer, and everything else runs in a virtual environment (`.venv`).
- **Chainsaw stays on v2.13.1.** Newer releases' "x86_64-apple-darwin" downloads actually contain Apple Silicon programs, which don't run on an Intel Mac. Two limitations of v2.13.1 came up later: it has no `windash` modifier, and it maps Sigma's `Image` field only to Sysmon's `Image`, so process-creation rules never match Security 4688 events in Chainsaw.

**What went wrong / lessons**
- A deliberate test, "direct push to main should be rejected" (commit `e2eeaf4`, an empty commit), was **not** rejected: it landed on `main`. Branch protection wasn't fully in force at that moment. It does now: on 9 December GitHub reported four active rules on `main` (no deletion, no force pushes, pull request required, and later the "Validate rules" status check). Lesson: test a protection after turning it on, and check the result rather than assuming it.

## 27 November 2026: Lab VM in Azure

**What was done**
- `lab/azure/deploy.sh` builds the single lab VM from Azure Cloud Shell: `wtdl-win01`, Windows Server 2025, size `Standard_D2as_v5` (2 vCPU, 8 GB), in resource group `rg-wtdl`.

**Decisions and constraints**
- **Region:** the resource group lives in UK South, but the VM is in **Sweden Central**, because that's where the free trial had capacity in November 2026.
- **Network exposure:** the firewall (network security group) is created with no inbound rules. One rule then allows RDP (port 3389) from a single home IP address only. When the home IP changes, the rule is updated.
- **Cost control:** a daily auto-shutdown at 22:00 UTC deallocates the VM. The Azure free trial ends around 26 December 2026, so all VM work must finish before then.
- **Admin account:** Azure rejects `admin` and `administrator` as usernames, so the local admin is `labadmin`. It's the built-in Administrator (RID 500), so its processes always get a full admin token and User Account Control never splits it. This makes testing simpler but less realistic, which every detection README notes under "Lab realism".
- The password is typed at a hidden prompt and cleared afterwards, so it never appears in the script or the shell history.

## 27 November 2026: Phase 2, telemetry (Steps 2.1 to 2.4)

**What was done**
- **Sysmon (PR #3):** a purpose-built config, `lab/sysmon/sysmon-config.xml`, for Windows' built-in Sysmon. It logs **only** what the 15 detections need: all process creation (Event ID 1), LSASS access (10), Startup-folder and `.dmp` file creation (11), and Run-key and Defender registry changes (12/13). Everything else is off, so every Sysmon event in the lab has a known reason to exist.
- **Windows logging (PR #4):** `lab/audit-policy/Enable-LabLogging.ps1` turns on the audit policy (4688 with command lines, 4624/4625/4672, 4720, 4732, 4698, 4697), PowerShell script block logging (4104), and the Task Scheduler log (106), and makes the logs bigger.
- **Telemetry check (PR #5):** `lab/Test-LabTelemetry.ps1` performs harmless, reversible actions named `WTDL-Test` and proves each required event ID is recorded. All 16 passed on 27 November.
- **Log export (PR #6):** `lab/Export-LabLogs.ps1` exports the last N minutes of six logs (Sysmon, Security, System, PowerShell, Defender, Task Scheduler) to `.evtx` files and copies them to the Mac through the folder shared in Windows App.

**Decisions**
- **Raw `.evtx` files are never committed:** they contain host and account names. Only single, cleaned test events go into the repo.
- **Baselines measured during the telemetry check** (useful for false-positive work later): 188 LSASS accesses by Windows in 24 hours (all `GrantedAccess 0x1000`), 288 privileged logons (4672) in 24 hours, and 64 script blocks (4104) from one short script.

## 9 December 2026: WTD-001, encoded PowerShell command (PR #7)

**What was done**
- Wrote the first rule, `proc_creation_win_powershell_encoded_command.yml`. It detects `powershell.exe`/`pwsh.exe` started with `-EncodedCommand` or any of its short forms, with a `-` or `/` prefix. ATT&CK: T1059.001 (Execution) and T1027.010 (Stealth).
- Simulation `lab/simulations/WTD-001.ps1`: 4 true positives (one per flag spelling) and 2 look-alikes (`-ExecutionPolicy`, which also starts with `-e`, and a plain `-Command`).
- **Result:** lab-validated, with 4 of 4 true positives detected and 0 of 2 look-alikes. Evidence is in `evidence/WTD-001/`.

**Decisions**
- **ATT&CK v20 change:** Defense Evasion was split into Stealth (TA0005) and Defense Impairment (TA0112). The old tag `attack.defense-evasion` now fails `sigma check`, so WTD-001 uses `attack.stealth`.
- Flags are matched with spaces around them (` -e `), so `-ExecutionPolicy` isn't caught by accident.
- Both Chainsaw limitations are written up honestly in the README. Other dash characters aren't covered (no `windash` support), and Security 4688 wasn't validated, because of the `Image` field mapping.

**Lessons**
- The PR was squash-merged with GitHub's default title ("Feat/wtd 001 encoded powershell"), which doesn't match the commit-message convention. Since then, the PR title is set by hand, because it becomes the commit message on `main`.
- `CLAUDE.md` (the AI assistant's project context file) was committed in this PR. It was later made local-only (see PR #9).

## 9 December 2026: Step 2.6, automated rule tests (PR #8)

**What was done**
- `scripts/chainsaw_to_test_event.py` turns Chainsaw JSON (from `hunt` or `search`) into small, flat JSON test events: `EventID`, `Channel` and every `EventData` field. Each file is named after its source, event ID and record number, so it can be traced back to the original log.
- `tests/test_rules.py` converts each rule to SQL with pySigma's SQLite backend and loads each test event into an in-memory table called `logs`. It then checks that every `tests/true_positive/` event matches and no `tests/true_negative/` event does.
- WTD-001 got 4 true-positive and 2 true-negative test events from its lab run.

**Decisions**
- **Each event is its own test case**, so a failure names the exact file.
- **Case-insensitive comparisons:** Sigma ignores case, but in SQLite only `LIKE` does, and `=` doesn't. Table columns are created with `COLLATE NOCASE` so the tests behave like Sigma.
- **Missing fields count as "no match"**, as in Sigma, instead of crashing the test.
- **Every detection must have at least one true positive.** Otherwise a folder with no test events would pass without proving anything.
- **Proved the tests can fail:** the WTD-001 rule's logic was temporarily inverted (`and not`). All 4 true positives and both look-alikes then failed (6 failures), as expected. The rule was then restored.

**What went wrong / lessons**
- pytest treats any function whose name starts with `test_` as a test, so a helper called `test_cases` broke collection. It was renamed `event_cases`.
- `chainsaw search ... -o <file>` was first pointed at a file **inside the folder being searched**. Chainsaw then tried to read its own half-written output as a log file and stopped. Output now always goes outside the searched folder (`~/wtdl-transfer/`).

## 9 December 2026: `CLAUDE.md` made local-only (PR #9)

**What was done**
- `CLAUDE.md` holds the working notes for the AI assistant used on this project. It had been pushed to the public repo by accident. It was removed from Git tracking (`git rm --cached`) and added to `.gitignore`, so it stays on the Mac but not on GitHub.

**Decisions**
- Before deciding, the file's full Git history was searched for IP addresses, passwords, emails and subscription IDs, and none were found. What was exposed is Azure resource names, the region and the admin username. RDP is locked to one IP, so the risk is low. The admin account's password should still be long and unique.
- **History was not rewritten.** Removing the old versions entirely would need a force push, which the ruleset blocks on purpose, and copies may already be cached. Given the low sensitivity, that wasn't worth it.

**What went wrong / lessons**
- Moving a tracked file to "ignored" has a trap: when `main` was pulled after the merge, Git deleted the local copy too. It had been backed up outside the repo first and was restored from the backup. Lesson: back up before untracking a file you want to keep.

## 9 December 2026: Step 2.7, continuous integration (PR #10)

**What was done**
- `.github/workflows/validate.yml` runs on every pull request into `main`, on pushes to `main`, and on demand. It installs the pinned tools on a fresh Linux machine, then runs `sigma check` on every rule and the pytest suite.
- "Validate rules" was added as a **required status check** in the `protect-main` ruleset, so a pull request can't be merged unless it passes.

**Decisions**
- **`sigma check --fail-on-issues`:** by default, `sigma check` only fails on rule *errors*, while *issues* (best-practice warnings) still pass. The project rule is 0 errors **and** 0 issues, so the flag is needed.
- `chainsaw lint` stays a local check. Adding Chainsaw to CI would need a separate download step.
- "Require branches to be up to date before merging" was left off. With one person committing, it only adds extra clicks.

## 9 December 2026: WTD-002, PowerShell download cradle (PR #11)

**What was done**
- Rule `posh_ps_download_and_execute_cradle.yml`, on PowerShell script block logging (4104). It alerts when one script block both **downloads** (`DownloadString`, `DownloadData`, `Invoke-WebRequest`, `Invoke-RestMethod`, `iwr`, `irm`) **and executes** (`Invoke-Expression`, `iex`). ATT&CK: T1059.001 (Execution) and T1105 Ingress Tool Transfer (Command and Control). Both were checked on attack.mitre.org; the T1105 page quotes this exact cradle.
- Simulation `lab/simulations/WTD-002.ps1`: a small web server bound to `127.0.0.1` only (nothing leaves the VM), 5 cradles and 3 look-alikes, each in a child `powershell.exe`.
- **Result:** lab-validated. All 4 of the cradles that ran were detected, 0 of 4 look-alikes were. One cradle was blocked by Defender (see below).

**Decisions**
- **4104 rather than Sysmon 1:** script block logging records the code PowerShell actually runs, so it sees a cradle however it was launched (command line, script file or encoded command).
- **Both halves required** (download *and* execute), because admins download files with PowerShell all the time.
- **Aliases matched carefully:** a bare `irm ` would also match the end of `-Confirm `, which is common in admin scripts.
- **Test harness gained the pySigma Windows pipeline.** Without it, a 4104 rule converted to SQL with no "Event ID 4104 in the PowerShell log" condition. The pipeline also made WTD-001's SQL stricter (Event ID 1 must come from the Sysmon log), and its tests still passed.

**What went wrong / lessons**
- **The simulation could detect itself.** PowerShell logs the whole simulation script as a 4104 event, comments included. The script therefore builds the execute command names from pieces at runtime (`'I' + 'EX'`) and never writes them in full. Its own 4104 event (record 605) became a useful real-world true negative. The trick is also a genuine bypass of the rule, which the README admits.
- **Microsoft Defender blocked one cradle.** `IEX (Invoke-WebRequest ...).Content` was flagged as `Trojan:Win32/ClickFix.CCB!MTB` and stopped before PowerShell started ("Access is denied"). The logs showed Defender 1116/1117 and three Security 4688 process-creation attempts, but **no Sysmon 1 and no 4104**, so the rule had nothing to see. Defender was left fully on, as the safety rules require, and the test is reported as "not run" rather than as a detection.
- **The first run stopped at the blocked test.** The script treated every error as fatal, so the remaining cradle and all the look-alikes never ran. It now reports a blocked test and carries on.
- **An accidental paste became an investigation.** About 7 minutes after the first runs, the logs showed every line of the terminal output being run as commands. Each line was its own 4104 event. Sysmon showed `mode.com` started with the arguments `LastWriteTime Length Name` (from a table header), and `at.exe` started with a line number from an error message. Cause: in the Windows console, **right-click pastes**. Nothing harmful ran, but the rule matched the pasted cradle lines. Those events were excluded, a clean run was exported with a 5-minute window, and the simulation now prints commands with a leading `#`, so pasting them runs nothing.
- **Triage insight:** after each cradle, PowerShell logged the *downloaded* script as the next 4104 event from the same process, within about 0.3 seconds. An analyst can read the second stage straight from the logs.
- **Noted for WTD-014:** when the VM boots, Defender logs several 5007 "configuration changed" events as it starts up. They're normal and will need filtering out in the Defender configuration-change rule.

## 10 December 2026: WTD-003, cmd.exe discovery command chain (PR #13)

**What was done**
- Rule `proc_creation_win_cmd_discovery_command_chain.yml`, on Sysmon 1. It alerts when one `cmd.exe` command line runs both an identity or account discovery command (`whoami`, `net user`, `net localgroup`, `quser` and similar) **and** a host or network discovery command (`ipconfig`, `systeminfo`, `hostname`, `netstat`, `arp -a`, `tasklist` and similar). ATT&CK: T1059.003 (Execution) plus T1033, T1087.001, T1082 and T1016 (Discovery), all checked on attack.mitre.org.
- Simulation `lab/simulations/WTD-003.ps1`: 5 true positives (including `&&` chaining and an upper-case version with no spaces), 1 deliberate known gap, and 3 look-alikes. Every command only reads information.
- **Result:** lab-validated, with 5 of 5 true positives detected and 0 of 3 look-alikes. Child processes such as `whoami.exe` were not matched either.

**Decisions**
- "Suspicious command interpreter use" is too broad to detect well, so it was narrowed to one behaviour: a discovery chain, the typical first thing an attacker or web shell runs. Command-line obfuscation (carets) was considered and rejected, because installers produce carets too.
- **No "2 or more of" in Sigma.** The plan was "any 2 of these discovery commands", but pySigma 2.1.2 rejects `2 of recon_*` with a syntax error and Chainsaw v2.13.1 can't parse it (tested before writing the rule). The fix was two families, "who am I?" and "where am I?", with one required from each. A chain from only one family is missed. That gap was run in the lab as its own case (record 4410) so it's measured, not assumed, and it isn't stored as a true negative because it isn't one.
- The simulation started `cmd.exe` with `Start-Process`, so the logged command line is exactly the test string, and the output is hidden.

**What went wrong / lessons**
- Nothing broke this time. The WTD-002 lessons (one window, a 5-minute export, `#`-prefixed printed commands, carrying on after a failed test) made the run clean first time.
- The home IP had changed, so RDP was blocked. Starting the VM doesn't depend on the IP (it goes through Azure); only the `Allow-RDP-MyIP` firewall rule needed updating. The IP itself is kept out of the repo.

## 10 December 2026: WTD-004, Office application or script host starts a shell (PR #14)

**What was done**
- Rule `proc_creation_win_office_script_host_spawn_shell.yml`, on Sysmon 1. It alerts when an Office application starts `cmd.exe`, PowerShell or a script host, or when a Windows Script Host program (`wscript.exe`, `cscript.exe`, `mshta.exe`) starts `cmd.exe` or PowerShell. ATT&CK: T1204.002 User Execution: Malicious File, plus T1059.001, T1059.003 and T1059.007, all checked on attack.mitre.org.
- Simulation `lab/simulations/WTD-004.ps1`: 5 true positives and 4 look-alikes, all from a temporary `C:\lab\WTDL-Test-WTD-004\` folder that's deleted at the end.
- **Result:** lab-validated, with 5 of 5 true positives detected and 0 of 5 look-alikes. Defender raised nothing.

**Decisions**
- **Office isn't installed on the VM**, and it needs a licence, so the Office parents were **simulated**: copies of `powershell.exe` renamed `WINWORD.EXE` and `EXCEL.EXE` started the children. This proves the rule's logic (Sysmon records `ParentImage ...\WINWORD.EXE`) but not real Office behaviour, and the README says so in the header, the testing section and the limitations. The script-host parents (`wscript.exe`, `cscript.exe` running real `.js` files) were tested for real.
- Sysmon recorded the stand-ins' `OriginalFileName` as `PowerShell.EXE`, so the simulated parents are identifiable in the evidence, not hidden.
- The stand-in being *started* (`powershell.exe → WINWORD.EXE`, a renamed PowerShell as the child) was kept as an edge-case true negative. It has a shell child by `OriginalFileName`, but the wrong kind of parent.
- Script host → script host was left out of the rule: logon scripts sometimes do this legitimately, and the dangerous step is the shell that follows.
- Sysmon 1 doesn't record the parent's `OriginalFileName`, so a renamed script host can't be recognised as a parent. Recorded as a limitation.

**What went wrong / lessons**
- Nothing broke. `wscript.exe //B` (batch mode) was used so that a script error can't open a pop-up and stall the simulation.
- Lesson: when the real software isn't available, a clearly labelled stand-in still tests the rule logic, as long as the write-up never claims more than that.

## 10 December 2026: WTD-005, suspicious scheduled task creation (PR #15)

**What was done**
- Rule `win_security_scheduled_task_suspicious_action.yml`, the first rule on the **Security log**. It alerts on event 4698 (task created) when the task's XML (`TaskContent`) runs an interpreter (`powershell.exe</Command>`, `cmd.exe</Command>` and so on) or a program in a user-writable folder (`AppData`, `Users\Public`, `Temp`, or their `%VARIABLES%`). ATT&CK: T1053.005, which is listed under Execution, Persistence and Privilege Escalation (checked on attack.mitre.org).
- `scripts/make_chainsaw_mapping.py` creates a local Chainsaw mapping with `TaskContent` added.
- Simulation `lab/simulations/WTD-005.ps1`: 8 tasks (5 suspicious, 3 look-alikes) made with both `schtasks.exe` and `Register-ScheduledTask`. None could run (no trigger, or a one-time trigger already in the past), and all were deleted at the end.
- **Result:** lab-validated, with 5 of 5 true positives detected and 0 of 3 look-alikes.

**Decisions**
- **4698 rather than Sysmon 1 or Task Scheduler 106.** This was confirmed in the lab: 4698 recorded all 8 tasks with their full XML, 106 recorded all 8 but only names and users, and Sysmon 1 saw just the 2 created by `schtasks.exe`. `Register-ScheduledTask` starts no new process.
- **Matching on `</Command>`** (for example `powershell.exe</Command>`), so a task whose description merely mentions PowerShell doesn't match. One look-alike tested exactly this.
- **Not committing the patched mapping:** Chainsaw is GPL-3.0 and this repo is MIT, so the repo has a script that patches the user's own copy instead.

**What went wrong / lessons**
- **Chainsaw silently ignores unmapped fields.** A test rule on `TaskName` matched an old 4698 event, but the same rule on `TaskContent` returned 0 with no error, because the stock mapping has no `TaskContent` entry. Measured on the real run: 0 detections with the stock mapping, 5 with the patched one. Both results are saved as evidence.
- My first test rule was rejected by Chainsaw with no useful message ("failed to parse sigma rule"). It lacked `description`, `author` and `date`, so Chainsaw appears to need fuller metadata than pySigma does.
- I first wrote an invalid condition (`1 of a, b`). `sigma check` would have caught it, but it was fixed before running: `1 of` only takes a name pattern such as `selection_*`.
- **Triage finding:** 4698 on Windows Server 2025 records `ClientProcessId`. For `schtasks.exe` tasks it was `schtasks.exe`. For `Register-ScheduledTask` tasks it was **`WmiPrvSE.exe`**, because the PowerShell ScheduledTasks module works through WMI, so the real creator has to be found in 4104 script blocks.
- 4699 (task deleted) events have an empty `TaskContent`, so they can't trigger the rule. They weren't stored as test events, because they wouldn't prove anything.

## 10 December 2026: WTD-006, suspicious service installation (PR #16)

**What was done**
- Rule `win_system_service_install_suspicious_image_path.yml`, the first rule on the **System log**. It alerts on event 7045 (service installed) when `ImagePath` contains an interpreter (`cmd.exe`, `%COMSPEC%`, PowerShell, `mshta`, `rundll32` and so on) or a user-writable folder. ATT&CK: T1543.003, listed under Persistence and Privilege Escalation (checked on attack.mitre.org, which cites `sc create ... binpath= ...` with a `cmd /c` payload in real intrusions).
- Simulation `lab/simulations/WTD-006.ps1`: 8 services (5 suspicious, 3 look-alikes) made with both `sc.exe` and `New-Service`. All had a manual start type, none were ever started, and all were deleted at the end.
- **Result:** lab-validated, with 5 of 5 true positives detected and 0 of 3 look-alikes.

**Decisions**
- **7045 rather than 4697:** 7045 is logged by default on every Windows version, while 4697 needs advanced auditing. 4697 has better triage data (who created the service and from which process), so the README uses it for triage. The lab confirmed both recorded all 8 services, while Sysmon 1 saw only the 4 `sc.exe` ones.
- **Only `ImagePath` is checked**, never the service name, because the name is chosen by the attacker. One look-alike had "PowerShell" in its name only.
- A `Provider_Name` condition (common in SigmaHQ rules) was considered and dropped: our flat test events don't record the provider, and it would have silently broken the tests.

**What went wrong / lessons**
- **I blamed the tool when the test was wrong.** A quick Chainsaw check returned 0 hits, and I spent several steps suspecting the mapping (a missing `service: system` block). The real cause: the test rule looked for "WTDL" in `ImagePath`, but the old event's `ImagePath` was `cmd.exe /c exit 0`. Only its *name* contained "WTDL". With a correct value, the stock mapping worked first time. The opposite of WTD-005's lesson, and just as important.
- In 7045, the `ServiceName` of a `New-Service` service is its **display name**, which broke my first `chainsaw search` for the look-alikes (spaces instead of hyphens). 4697 records the real name.

## 10 December 2026: WTD-007, Run key persistence (PR #17)

**What was done**
- Rule `registry_set_run_key_suspicious_value.yml`, the first **registry** rule (Sysmon 13). It alerts when a value under a `Run` or `RunOnce` key (HKLM, per-user HKU, or WOW6432Node) has data that runs an interpreter or points to `C:\Users\Public` or a Temp folder. ATT&CK: T1547.001, listed under Persistence and Privilege Escalation (checked on attack.mitre.org; the same technique covers the Startup folder, WTD-008).
- Simulation `lab/simulations/WTD-007.ps1`: 9 values (5 suspicious, 4 look-alikes) written with both `reg.exe` and `Set-ItemProperty`, and all deleted a few seconds later in a `finally` block.
- **Result:** lab-validated, with 5 of 5 true positives detected and 0 of 4 look-alikes (plus a clean-up deletion event).

**Decisions**
- **Plain `AppData` isn't flagged here**, unlike WTD-005 and WTD-006, because normal per-user apps (Teams, OneDrive, Spotify) start from `AppData` through the HKCU Run key. Only `AppData\Local\Temp` is flagged. A look-alike tested a per-user app in `AppData\Local`.
- **The key is matched on the full `\Microsoft\Windows\CurrentVersion\Run\` path.** The lab's own telemetry check (27 November) had used a fake key, `...\WTDL-Test\CurrentVersion\Run`, which Sysmon still logged because its filter only needs `\CurrentVersion\Run`. That became a look-alike: logged, but never run by Windows.
- I wasn't sure Chainsaw had the registry fields (`TargetObject`, `Details`), so I checked the mapping before writing the rule. It had them.

**What went wrong / lessons**
- **Process mistake on my side:** after the user said WTD-006 was merged, I deleted the local branch and created the WTD-007 branch without checking that the merge had reached GitHub. It hadn't yet. Nothing was lost (the branch was on GitHub), and the empty WTD-007 branch was recreated once the merge arrived. Lesson: confirm the merge commit is on `origin/main` before tidying up.
- Windows stored test 4's key as **`Runonce`** (lower-case "o") even though the script wrote `RunOnce`. The rule matched because Sigma is case-insensitive. A case-sensitive search would have missed it.

## 10 December 2026: WTD-008, Startup folder persistence (PR #18)

**What was done**
- Rule `file_event_startup_folder_suspicious_file.yml`, the first **file creation** rule (Sysmon 11). It alerts when a file is created in a real Startup folder (per-user or all-users) and is either an executable or script type (`.exe`, `.bat`, `.vbs`, `.hta`, `.ps1` and so on), or a `.lnk` shortcut written by an interpreter (PowerShell, `cmd.exe`, a script host). ATT&CK: T1547.001, the same technique as WTD-007 (the file-system half).
- Simulation `lab/simulations/WTD-008.ps1`: 8 harmless files (scripts containing only a comment, a copy of `whoami.exe`, and shortcuts) in both Startup folders and a fake one, all deleted a few seconds later in a `finally` block.
- **Result:** lab-validated, with 5 of 5 true positives detected and 0 of 3 look-alikes. Defender raised nothing.

**Decisions**
- **Shortcuts only count if an interpreter wrote them.** Legitimate software uses the Startup folder through shortcuts placed by installers or Explorer, so every `.lnk` would be noisy. Sysmon 11 records the *writer* (`Image`), but not a shortcut's target, so "who wrote it" is the best signal available. A look-alike tested a shortcut copied in by `robocopy.exe`.
- **The folder is anchored on `\Microsoft\Windows\Start Menu\Programs\Startup\`**, the same idea as WTD-007's full Run key path: the Sysmon filter also logs a look-alike folder (`C:\lab\...\Start Menu\Programs\Startup\`), and the rule ignores it.

**What went wrong / lessons**
- **Caught before running:** test 6 first used `xcopy` with a destination ending in `\"`, where Windows can read the backslash as escaping the quote. It was switched to `robocopy`, which takes the source folder, destination folder and file name as separate arguments.
- I expected the all-users folder to be spelt `StartUp`, but Windows Server 2025 reported `Startup`. Matching is case-insensitive, so it made no difference, but it's another reminder not to rely on exact case.
- The clean-up deletions don't appear in the logs, because file-deletion logging (Sysmon 23/26) is off in the lab config. That's recorded as a limitation for triage.

## 10 December 2026: WTD-009, LSASS memory access (PR #19)

**What was done**
- Rule `proc_access_win_lsass_memory_read_access.yml`, the first **credential access** rule and the first on Sysmon 10 (process access). It alerts when `lsass.exe` is opened with a memory-reading access mask (`0x1010`, `0x1410`, `0x1f0fff`, `0x1fffff` and similar). ATT&CK: T1003.001, Credential Access (checked on attack.mitre.org).
- **Two kinds of validation, because real credential dumping is forbidden in the lab:**
  - **Lab stand-in:** `lab/simulations/WTD-009.ps1` opens a handle to LSASS and closes it straight away, without reading memory or writing files. Sysmon 10 is logged at the open, which is what the rule checks. Result: 3 of 3 stand-in opens detected, and 0 of 2 harmless opens plus 8 background accesses by Windows and Defender.
  - **Public dataset:** OTRF Security-Datasets' `empire_mimikatz_logonpasswords` (MIT licence), a real Mimikatz recording from 2020. Result: the real Mimikatz access (`0x1010`) was detected, and the 3 normal accesses weren't.
- `scripts/otrf_to_test_event.py` converts OTRF's JSON Lines format into the project's flat test events, dropping collector fields such as host names.
- The plan, including the stand-in idea, was agreed with the user before any code was written, because this is the first credential-access rule.

**Decisions**
- **Rule on the access mask, not on the source process:** Windows' 188 daily LSASS accesses (27 November baseline) all use `0x1000`, which can't read memory, so the mask alone separates normal from suspicious on this host without exclusions.
- **`CallTrace` isn't in the rule.** The Mimikatz event's call trace ends in `UNKNOWN(...)` (code running from memory), but so does the lab stand-in's, because PowerShell's .NET code is compiled in memory. It's documented as supporting evidence for triage instead.
- **Dataset files are kept apart by name** (`otrf-*.json`) and documented with the download URL, the SHA-256 and the licence in `evidence/WTD-009/`.

**What went wrong / lessons**
- **Predictions corrected by the lab:** I expected .NET's full-access open to show `0x1f0fff`, but Sysmon recorded `0x1f3fff`. A `0x0400` request was recorded as `0x1400`. Sysmon records the rights *granted*, and Windows adds some automatically. Both stayed correct (one is in the list, the other can't read memory), but the comments were fixed to match the evidence.
- **The dataset converter first kept a list-valued `tags` field**, which SQLite can't store. It was caught before running the tests and added to the dropped fields.
- **A command was blocked by Claude Code's safety check:** `rm -f $S/*.json`, with `$S` a shell variable, could delete far too much if the variable were empty. Rather than work around it, the regenerated files went into a new, empty folder. Lesson: avoid `rm` with variables, and write to fresh folders instead.
- **Protection status matters:** on this Server 2025 VM, LSA protection was off (`RunAsPPL` = 0) and Defender's "Block credential stealing from LSASS" ASR rule wasn't configured, so every memory-reading open was allowed and Defender didn't react. This is recorded in the README as both a lab condition and a recommendation.

---

## 10 December 2026: WTD-010, LSASS dump command lines (PR #20)

**What was done**
- Rule `proc_creation_win_lsass_dump_command_line.yml` (T1003.001, Credential Access, checked on attack.mitre.org). It alerts on `comsvcs` with `MiniDump` or `#24`, or on `lsass` with a dump option (`-ma`, `-mm`, `minidump`, `.dmp`...). It's the command-line partner to WTD-009, which sees the LSASS handle.
- **Lab tests with harmless targets:** the real `rundll32 comsvcs.dll, MiniDump` command dumped a `ping.exe` started for the purpose, and a copy of `whoami.exe` renamed `procdump.exe` stood in for ProcDump. Result: 4 of 4 true positives detected (2 on Sysmon 1 and 4688, 2 on 4688 only), and 0 of 4 look-alikes.
- **Public dataset:** OTRF's `psh_lsass_memory_dump_comsvcs`, a real `comsvcs` dump of LSASS from 2020, was detected.
- **The simulation is a runbook** (`lab/simulations/WTD-010.md`), not a script, for the reason below.
- `scripts/otrf_to_test_event.py` now names files by process ID when a dataset has no `RecordNumber`.
- Housekeeping: PR #19 was squash-merged with GitHub's default title ("Feat/wtd 009 lsass access"), not the conventional one. It can't be changed without rewriting `main`'s history, so it stays.

**Decisions**
- **No disguised script.** Defender's AMSI scan blocked and quarantined the first PowerShell simulation on its text alone (`HackTool:PowerShell/Lsassdump.A`), before anything ran. Building the sensitive words at run time would have got past it, but that's evading a security control: Claude Code's safety check refused the change, and I agreed. Instead the commands were typed by hand into `cmd.exe`, in full, with Defender still checking each process at start. The commands are kept as a runbook.
- **Only `CommandLine` in the rule, not `Image`**, so renaming `rundll32.exe` or ProcDump doesn't evade it. A side effect: Chainsaw matches 4688 events too, unlike the earlier process-creation rules.
- **The `comsvcs` pattern doesn't require `lsass`**, because attackers pass the LSASS process ID, not its name.

**What went wrong / lessons**
- **Defender blocked the ProcDump-style tests at process start** (`HackTool:Win32/DumpLsass.E`), from the command line alone, even though the program was really `whoami`. **Security 4688 logged both attempts, but Sysmon 1 logged neither.** This is the first time the second log source caught something Sysmon didn't, and it's now a documented limitation for Sysmon-only deployments.
- **Defender allowed `comsvcs MiniDump` against `ping.exe`**, so a 14 MB dump was written. Its detection appears to depend on the target.
- **`dir` started no process.** It's built into `cmd`, so look-alike 7 logged nothing on the first run. It was re-run as `cmd /c dir`. The re-run's 5-minute export overlapped the first run, so its hunt repeats 4 records already counted. The README says so, so they aren't mistaken for new detections.
- **A literal `<PID>` in `cmd`** was read as "input from a file called PID", so that `taskkill` failed harmlessly and was re-typed with the number.

---

## 10 December 2026: WTD-011, SAM and SECURITY hive dumps (PR #21)

**What was done**
- Rule `proc_creation_win_reg_save_sam_security_hive.yml`: the command line contains `save` and a SAM or SECURITY hive path. ATT&CK T1003.002 (SAM) and T1003.004 (LSA Secrets), both checked on attack.mitre.org. The SECURITY hive turned out to be a separate sub-technique, so the rule carries both tags.
- **Lab, by hand (runbook `lab/simulations/WTD-011.md`):** a copy of `whoami.exe` renamed `reg.exe` stood in for the attack, so no hive was ever saved. The real `reg.exe` was used for the look-alikes. Result: 3 of 3 true positives detected (2 on 4688 only, 1 on both logs), and 0 of 3 look-alikes.
- **Datasets:** OTRF `empire_shell_reg_dump_sam` (a real `reg save HKLM\sam`) was detected. OTRF `cmd_sam_copy_esentutl` (copying the SAM file from a shadow copy) was run to **measure the known gap**: not detected, as designed.
- Of the two options in the plan (T1003.002 or T1555), T1003.002 was chosen. It's the classic SOC detection, with a clear command line.

**Decisions**
- **A runbook from the start**, not a script, because of WTD-010's AMSI block.
- **A stand-in for the true positives**, because a real `reg save HKLM\SAM` writes the password hashes to disk, which is real credential dumping.
- **SYSTEM hive left out of the rule:** it holds no credentials on its own and backup tools save it. Hive paths are matched whole (`hklm\sam`), not as separate words, to avoid matches on file names such as `C:\samples\`.

**What went wrong / lessons**
- **Defender and the rule disagree in both directions.** Defender (`Trojan:Win32/RegistryExfil.A`) blocked `HKLM\SAM` and `HKLM\SECURITY`, but **missed `HKEY_LOCAL_MACHINE\SAM`**, which WTD-011 caught. It also **blocked a harmless `reg save` of a SYSTEM time-zone key**, which WTD-011 deliberately ignores. Anti-virus and detection rules are separate layers with different trade-offs.
- **Again, blocked processes were in 4688 but not Sysmon 1** (3 of them this time), confirming the WTD-010 finding.
- The user asked for a plain-English explanation of what `sigma check` and `chainsaw lint` actually check, since "both pass" had been said many times without explaining it. Worth including in the final README's "How to run the tests" section.

---

## 10 December 2026: WTD-012, local account creation (PR #22)

**What was done**
- Rule `win_security_local_user_account_created.yml`: Security 4720, excluding machine accounts (`$`). Level medium. ATT&CK T1136.001 Create Account: Local Account, tactic Persistence (checked on attack.mitre.org). It lives in the `privilege-escalation` folder, following the project plan, because together with WTD-013 it covers "new local administrator".
- `lab/simulations/WTD-012.ps1` created two **real** test accounts (`net user /add` and `New-LocalUser`), added one to Administrators, disabled both, then deleted both. No stand-in was needed: a disabled test account that's deleted minutes later is safe.
- Result: 2 of 2 account creations detected, and none of the 17 other account and group events from the same run.

**Decisions**
- **The work is split with WTD-013 by event:** 4720 (created) here, 4732 (added to a group) there. Sigma "correlation rules" could join them into one "new local admin" alert, but Chainsaw v2.13.1 can't run them, so the pairing is explained in both READMEs' triage instead.
- **Level medium:** account creation is often legitimate. The pairing with WTD-013 is what makes it serious.
- **Random passwords, never printed.** The script still can't stop Windows recording `net user`'s password in the command line (Sysmon 1 and 4688). Those events weren't committed, and the evidence and test files were checked for the password text.

**What went wrong / lessons**
- **The script hung.** Over 14 characters, `net user /add` asks a hidden Y/N question, and capturing its output (to keep things quiet) hid the question. The password was cut to 14 characters. GitHub's raw links then kept serving the old file for a few minutes, so it hung a few more times before the fix came through.
- **The logs proved what happened:** the cancelled attempts show `net user` commands but no 4720, so no account was created. That was confirmed from evidence rather than assumed.
- **The cleanup had a latent bug, fixed before the first run:** with `$ErrorActionPreference = 'Stop'`, an error message from `net.exe` in PowerShell 5.1 throws, and in a `finally` block it would have skipped the account deletion. The cleanup now runs with `Continue`.
- **Windows' own behaviour:** each new local account gets a 4728 for its hidden primary group "None", and the one made with `net user /add` was also added to **Users** (its own 4732). (First written as "every new account is added to Users"; WTD-013 showed `New-LocalUser` doesn't do that, so this was corrected in PR #23.) 4720 always shows the account as disabled with "password not required" until it's enabled and its password is set a moment later. Both are now noted for WTD-013 and for triage.

---

## 10 December 2026: WTD-013, privileged local group membership (PR #23)

**What was done**
- Rule `win_security_member_added_privileged_local_group.yml`: Security 4732 where the group's SID is one of eight privileged built-in groups (Administrators, Remote Desktop Users, Backup Operators, Remote Management Users, Hyper-V Administrators, Account/Server/Print Operators). Level high. ATT&CK T1098.007 Additional Local or Domain Groups, tactics Persistence and Privilege Escalation (checked on attack.mitre.org).
- `lab/simulations/WTD-013.ps1` created a disabled test account and a custom group, added the account to three privileged groups and the custom group, then undid everything and confirmed it.
- Result: 3 of 3 privileged additions detected, and none of the other 18 account and group events. The pre-flight also showed that the rule matches WTD-012's real "added to Administrators" event.

**Decisions**
- **Match groups by SID, not name:** built-in SIDs are the same in every language, while names are translated.
- **Domain groups left out:** they use different events (4728 and 4756) on domain controllers, and the lab has no domain. Documented as a limitation.
- **The cleanup steps are each wrapped in `try`/`catch`**, building on the WTD-012 lesson, so one "not a member" error can't skip the deletions.

**What went wrong / lessons**
- **A wrong prediction, carried over from WTD-012:** I had written that every new local account is added to **Users** (4732). The WTD-013 run (using `New-LocalUser`) had no such event. Comparing both exports showed that every new account gets a **4728** for its hidden primary group "None" (`-513`), and only `net user /add` also adds it to Users. The WTD-012 README, this log's WTD-012 entry and the script comments were corrected, and the real Users event from WTD-012 (record 14404) is reused as a labelled true negative.
- Lesson: a behaviour seen once with one tool isn't a rule. Check it with the other tools before writing it down as fact.

---

## 10 December 2026: WTD-014, Defender exclusions and disabled protection (PR #24)

**What was done**
- Rule `win_defender_exclusion_added_or_protection_disabled.yml`: Defender event 5007 where the new value is an exclusion, or a protection setting (`DisableRealtimeMonitoring` and similar) set to `0x1`, plus event 5001 (real-time protection disabled). Level high.
- `lab/simulations/WTD-014.ps1`:
  - two **true positives**: an exclusion for a made-up file extension and one for a made-up folder, each removed seconds later;
  - **true negatives**: two harmless setting changes (scan CPU limit, update interval), each put back, plus the two removals.
- Result: 2 of 2 exclusions detected, and none of the 6 other changes. A hunt over all 16 earlier exports (about 40 configuration changes Defender made on its own) found 0 hits.
- The category folder `detections/defence-evasion` was renamed to `detections/defence-impairment` (`git mv`), as planned for ATT&CK v20.

**Decision: how to test without disabling Defender**
- The project's safety rule says "no disabling Defender or other security controls". The user asked whether it would be possible, or better, to make an exception for this one rule, so it wasn't left untested.
- **Decision: no exception. Protection stayed on throughout.** The reasons:
  - **Adding an exclusion is itself the attack technique**, the more common form in real intrusions (ATT&CK lists BlackByte, QakBot and PureCrypter doing it). It produces the exact event (5007) the rule is built on. So testing it is real lab validation of the real behaviour, not a stand-in.
  - **It can be made harmless:** the exclusions named a file extension nothing uses and a folder that was never created, existed for 5 to 6 seconds, and were checked as gone. Defender kept scanning everything real.
  - **The "switch protection off" parts** (setting changes and 5001) would require actually disabling Defender, so they weren't run. They were checked only against synthetic events in the real 5007 format. The README labels them clearly as **not lab-validated, by design**.
- An earlier reply about this was cut off by Claude Code's safety system while it was discussing the disabling option. The final approach, which keeps protection on, was then agreed with the user.
- Outcome: the rule is lab-validated for its main case, and honest about the rest. Nothing is labelled "Untested".

**Decision: ATT&CK technique changed from the plan**
- The plan said T1562.001 (Impair Defenses: Disable or Modify Tools). The ATT&CK web page couldn't be read at first, so the technique was looked up in the ATT&CK v20.1 data that `sigma check` itself downloads: **T1562 no longer exists**. "Disable or Modify Tools" is now **T1685**, under **Defense Impairment (TA0112)**. The T1685 page, read afterwards, confirmed this and lists exclusion and disable examples.
- T1564.012 File/Path Exclusions (Stealth) was considered and rejected: it covers *abusing* existing exclusions, and its page says *adding* one is Disable or Modify Tools.
- This is the "check every ATT&CK ID before using it" rule earning its keep: the plan was written against an older ATT&CK version.

**What went wrong / lessons**
- **A silent Chainsaw gap, caught before it mattered:** Defender's 5007 fields are `Old Value` / `New Value` **with a space**. Chainsaw's stock mapping points `NewValue` at a field without one, so it returned **0 hits** on an event that really matched. This was proved on an old event before the lab run, and on the lab run itself: stock mapping 0, project mapping 2. `make_chainsaw_mapping.py` now supports mapping a Sigma field to a differently named event field, and adds a second `NewValue` entry pointing at `New Value`. The original entry still works for other logs.
- **The test harness** now removes spaces from field names when loading an event (`New Value` becomes `NewValue`), as a SIEM normalises fields on ingest. Test files keep Windows' raw field names.
- **`chainsaw_to_test_event.py`** named Defender files `windows defender-...json`, with a space, taken from the log's name. It now uses hyphens.
- **Sysmon 13 shows `MsMpEng.exe`** (Defender itself) writing the exclusion keys, not the PowerShell that asked for them. So the actor must be found in other logs (4104, Sysmon 1). This is noted in the triage guidance.
- Tamper Protection was off on the lab VM (`IsTamperProtected: False`), so Defender didn't refuse the changes.

---

## 11 December 2026: WTD-015, remote logons, and a second VM (PR #25)

**What was done**
- Rule `win_security_remote_logon_rdp_or_ntlm_network.yml`: 4624 that is Remote Desktop (type 10), or a network logon (type 3) with NTLM, from another IP. It excludes local sources (`-`, `127.0.0.1`, `::1`), anonymous logons and computer accounts. Level medium. ATT&CK T1021.001 (RDP), T1021.006 (WinRM) and T1078.003 (Local Accounts), looked up in the ATT&CK v20.1 data that `sigma check` uses.
- **A second VM, `wtdl-win02`**, built from Azure Cloud Shell step by step with the user, and recorded as `lab/azure/deploy-win02.sh`:
  - the same size, image and region, on the **same subnet** as `wtdl-win01` (10.0.0.5 and 10.0.0.4);
  - its own public IP, with Remote Desktop allowed **only from the analyst's home IP**;
  - the same 22:00 UTC auto-shutdown.
  - The free trial's vCPU quota (4) fitted exactly two 2-vCPU VMs; this was checked first with `az vm list-usage`.
- `lab/simulations/WTD-015.ps1 -Action Setup` / `-Action Cleanup` on `wtdl-win01` created and later removed a **non-admin** test account, with a throwaway password the analyst typed (needed on both machines, never saved). `lab/simulations/WTD-015.md` lists the hand-typed attacker steps on `wtdl-win02`.
- Result: 7 of 7 logons from `wtdl-win02` detected (RDP: type 10 plus two NLA type 3 checks; PowerShell remoting: four type 3 connections). None of the loopback logon, failed logons, service or desktop window manager logons, or logoffs matched. WTD-013 also fired on the test account's group changes, as it would in a real intrusion.

**Decisions**
- **Why a second VM:** the logon must come from another IP. The analyst's own Remote Desktop sessions are real remote logons, but they carry the **home IP**, which must never be published. A VM on the same private network gives safe 10.x addresses.
- **No firewall ports opened.** A connectivity test from `wtdl-win02` showed RDP (3389) and WinRM (5985) open, but SMB (445) blocked by `wtdl-win01`'s firewall. PowerShell remoting was used for the network logon instead of file sharing. SMB is recorded as untested.
- **A non-admin test account**, added to Remote Desktop Users and Remote Management Users: enough to log on, without handing out admin rights.
- **NTLM, not all type 3 logons:** in a domain, normal network logons use Kerberos, so NTLM between hosts is the useful signal. Kerberos lateral movement is documented as a gap.
- **Privacy handling:** every list of events shown during the work masked public IPs. Evidence and test files contain only hits from 10.0.0.5, and were scanned for public IPv4 addresses before committing. The baseline over earlier exports (which matched only the analyst's own home connections) is published as **counts only**.

**What went wrong / lessons**
- **`New-LocalUser` allows at most 48 characters of description.** The first Setup failed on a 57-character description, and the later steps then failed in turn. Setup now stops if the account isn't created.
- **"Could not launch a host process":** remoting as the brand-new non-admin account authenticated (4624 logged) but couldn't start a session. The logon is what the rule needs, and the logs confirmed it was recorded.
- **A username slip:** the first remoting attempt sent `wtdl-win02\labadmin2` (the attacker machine's own account), so it failed with 4625 sub-status `0xc0000064` ("no such user"). The remoting step was re-run, with a check of `$c.UserName` first. The 4625s became extra true negatives.
- **Disconnect versus sign out:** the inner RDP session was disconnected rather than signed out. Cleanup signs out leftover sessions, including disconnected ones, before deleting the account, and the logs show the sign-out (4647).
- **A shell slip on the Mac:** a loop written for bash split its words differently in zsh and wrote two empty, badly named evidence files. They were spotted at once, deleted, and the hunts were re-run one at a time.

---

## Running list of lessons

- Test every protection after enabling it (the direct-push test that got through).
- Never point a tool's output at the folder it's reading from.
- Prove a test can fail before trusting a pass.
- Tool defaults can be weaker than the project rule (`sigma check` passes on issues by default).
- Simulations can trigger their own detections. Design around it and keep the result as a true negative.
- Security controls in the lab (Defender) can stop a test. Report that honestly instead of weakening the control.
- One terminal window, and copy with Ctrl+C rather than right-click.
- Set the PR title by hand before squash-merging.
- Check that every tool in the chain supports a Sigma feature before designing around it ("2 of" isn't supported).
- Run known gaps in the lab as well, so a limitation is measured rather than assumed.
- A labelled stand-in can test rule logic when the real software isn't available, but never claim it tested the real thing.
- A tool returning "0 hits" isn't proof that nothing matched: check that it can see the field at all (Chainsaw's mapping).
- Compare log sources in the lab before choosing one: here, Sysmon 1 saw only 2 of the 8 tasks.
- Before blaming a tool for "0 hits", check the test data actually contains the value being searched for.
- Confirm a merge is on `origin/main` before deleting branches or starting the next one.
- Windows doesn't always keep the case you wrote (`RunOnce` became `Runonce`): match case-insensitively.
- Sysmon records what Windows *granted*, not what was requested: check access masks in real events.
- When real attacks can't be run safely, combine a harmless stand-in (same event) with a public recording of the real thing, and label each clearly.
- If anti-virus blocks a test script, don't disguise the script: run the commands undisguised and record what was blocked.
- Collect a second process-creation source (4688): a process blocked at start can appear there and not in Sysmon.
- Built-in shell commands (`dir`, `echo`) start no process, so they make no process-creation events.
- Anti-virus signatures and detection rules miss different things: test both and record where they disagree.
- Measure a known gap with real data (a public dataset) when the lab can't produce it safely.
- Hiding a command's output can hide its prompts too: a "hang" may be a question nobody can see.
- In Windows PowerShell 5.1, native-command error text can throw under `Stop`: relax it in cleanup blocks.
- GitHub raw links cache for a few minutes after a push.
- A behaviour seen once, with one tool, isn't a rule: check it with the other tools before documenting it.
- Match Windows built-in groups by SID, not by name.
- Field names can differ in small ways (`New Value` vs `NewValue`): prove a rule can match a real event before trusting a 0.
- When a safety rule seems to block a test, look for the form of the technique that stays inside it; it's often the more realistic one.
- ATT&CK changes between versions: check techniques against the data the tools validate with, not only the project plan.
- Check cloud quotas before planning extra machines.
- Keep private data (home IPs) out of evidence by design: generate test traffic from addresses that are safe to publish, and scan before committing.
- A failed logon's sub-status code explains why it failed: read it before assuming the rule or the lab is wrong.

## Open items

- `README.md` status line, updated in the same PR as this log; the full README is Phase 7.
- PowerShell 7 (`pwsh.exe`) isn't installed on the VM, so no rule is tested against it.
- LSA protection is off on the lab VM: whether Sysmon logs refused LSASS opens is untested.
- Check whether anyone is on the `protect-main` ruleset's bypass list (GitHub settings). The public API only shows the active rules.
