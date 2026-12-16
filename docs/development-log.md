# Development log

This is my running record of how I built this project: what I did, why I made the decisions I made, what went wrong, and what I learnt. I update it at the end of every step, and it's the raw material for the final write-up.

Entries are in date order. "PR #n" is the pull request that brought the change into `main`.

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
| 11 Dec 2026 | `wtdl-win02` deleted; plan for a 24-hour false-positive baseline across all 15 rules | #26 |
| 11 Dec 2026 | ATT&CK coverage matrix generated from the rules' tags, checked in CI | #27 |
| 11 to 15 Dec 2026 | False-positive baseline of all 15 rules (96 hours); WTD-009 tuned (70 hits to 8); `docs/false-positive-review.md` | (this branch) |

---

## 27 November 2026: Phase 1, environment and repository

**What I did**
- **Created the public repository** `8foldPATH/Windows-Threat-Detection-Rules`, with the folder layout I've used throughout: `detections/<category>/`, `lab/`, `evidence/`, `tests/`, `scripts/` and `docs/`. A `.gitkeep` file held each empty folder in place. I added an MIT `LICENSE` and a `.gitignore` covering the Python virtual environment, caches and raw `.evtx` logs.
- **Pinned the Python tooling** in `requirements.txt` (PR #2): sigma-cli 4.0.1, pySigma 2.1.2, the pySigma SQLite backend, the Sysmon and Windows pipelines, pytest and PyYAML. Pinning means my Mac and CI run identical versions.
- **Protected `main`** with a GitHub ruleset (`protect-main`). All changes go through pull requests, and force pushes and branch deletion are blocked.

**Decisions and constraints**
- **No Homebrew.** My Mac is an Intel MacBook Pro on macOS 14, which Homebrew no longer builds packages for, so it compiles everything from source. I installed Python 3.12 from python.org, and everything else runs in a virtual environment (`.venv`).
- **Chainsaw stays on v2.13.1.** Newer releases' "x86_64-apple-darwin" downloads actually contain Apple Silicon programs, which don't run on an Intel Mac. Two limitations of v2.13.1 came up later:
  - it has no `windash` modifier;
  - it maps Sigma's `Image` field only to Sysmon's `Image`, so process-creation rules never match Security 4688 events in Chainsaw.

**What went wrong, and what I learnt**
- I made a deliberate test commit, "direct push to main should be rejected" (commit `e2eeaf4`, an empty commit), and it **wasn't** rejected: it landed on `main`. Branch protection wasn't fully in force at that moment. It is now: on 9 December GitHub reported four active rules on `main`:
  - no deletion;
  - no force pushes;
  - a pull request required;
  - later, the "Validate rules" status check.
- Lesson: test a protection after turning it on, and check the result rather than assuming it.

## 27 November 2026: Lab VM in Azure

**What I did**
- `lab/azure/deploy.sh` builds my single lab VM from Azure Cloud Shell: `wtdl-win01`, Windows Server 2025, size `Standard_D2as_v5` (2 vCPU, 8 GB), in resource group `rg-wtdl`.

**Decisions and constraints**
- **Region:** the resource group lives in UK South, but the VM is in **Sweden Central**, because that's where my free trial had capacity in November 2026.
- **Network exposure:** the firewall (network security group) starts with no inbound rules. One rule then allows RDP (port 3389) from my home IP address only. When my home IP changes, I update the rule.
- **Cost control:** a daily auto-shutdown at 22:00 UTC deallocates the VM. My Azure free trial ends around 26 December 2026, so all VM work has to finish before then.
- **Admin account:** Azure rejects `admin` and `administrator` as usernames, so my local admin is `labadmin`. It's the built-in Administrator (RID 500), so its processes always get a full admin token and User Account Control never splits it. That makes testing simpler but less realistic, which every detection README notes under "Lab realism".
- The password is typed at a hidden prompt and cleared afterwards, so it never appears in the script or the shell history.

## 27 November 2026: Phase 2, telemetry (Steps 2.1 to 2.4)

**What I did**
- **Sysmon (PR #3):** I wrote a purpose-built config, `lab/sysmon/sysmon-config.xml`, for Windows' built-in Sysmon. It logs **only** what my 15 detections need:
  - all process creation (Event ID 1);
  - LSASS access (10);
  - Startup-folder and `.dmp` file creation (11);
  - Run-key and Defender registry changes (12/13).

  Everything else is off, so every Sysmon event in the lab has a known reason to exist.
- **Windows logging (PR #4):** `lab/audit-policy/Enable-LabLogging.ps1` turns on:
  - the audit policy (4688 with command lines, 4624/4625/4672, 4720, 4732, 4698, 4697);
  - PowerShell script block logging (4104);
  - the Task Scheduler log (106).

  It also makes the logs bigger.
- **Telemetry check (PR #5):** `lab/Test-LabTelemetry.ps1` performs harmless, reversible actions named `WTDL-Test` and proves each required event ID is recorded. All 16 passed on 27 November.
- **Log export (PR #6):** `lab/Export-LabLogs.ps1` exports the last N minutes of six logs (Sysmon, Security, System, PowerShell, Defender, Task Scheduler) to `.evtx` files, and copies them to my Mac through the folder shared in Windows App.

**Decisions**
- **I never commit raw `.evtx` files:** they contain host and account names. Only single, cleaned test events go into the repo.
- **Baselines I measured during the telemetry check**, for false-positive work later:
  - 188 LSASS accesses by Windows in 24 hours (all `GrantedAccess 0x1000`);
  - 288 privileged logons (4672) in 24 hours;
  - 64 script blocks (4104) from one short script.

## 9 December 2026: WTD-001, encoded PowerShell command (PR #7)

**What I did**
- Wrote my first rule, `proc_creation_win_powershell_encoded_command.yml`. It detects `powershell.exe`/`pwsh.exe` started with `-EncodedCommand` or any of its short forms, with a `-` or `/` prefix. ATT&CK: T1059.001 (Execution) and T1027.010 (Stealth).
- Simulation `lab/simulations/WTD-001.ps1`:
  - 4 true positives, one per flag spelling;
  - 2 look-alikes: `-ExecutionPolicy` (which also starts with `-e`) and a plain `-Command`.
- **Result:** lab-validated, with 4 of 4 true positives detected and 0 of 2 look-alikes. The evidence is in `evidence/WTD-001/`.

**Decisions**
- **ATT&CK v20 change:** Defense Evasion was split into Stealth (TA0005) and Defense Impairment (TA0112). The old tag `attack.defense-evasion` now fails `sigma check`, so WTD-001 uses `attack.stealth`.
- **I match flags with spaces around them** (` -e `), so `-ExecutionPolicy` isn't caught by accident.
- **Both Chainsaw limitations are written up honestly in the README:**
  - other dash characters aren't covered (no `windash` support);
  - Security 4688 wasn't validated, because of the `Image` field mapping.

**What I learnt**
- I squash-merged the PR with GitHub's default title ("Feat/wtd 001 encoded powershell"), which doesn't follow my commit-message convention. Since then I set the PR title by hand, because it becomes the commit message on `main`.
- I committed `CLAUDE.md` (the project context file for my AI coding assistant, Claude Code) in this PR by mistake. I made it local-only later (see PR #9).

## 9 December 2026: Step 2.6, automated rule tests (PR #8)

**What I did**
- `scripts/chainsaw_to_test_event.py` turns Chainsaw JSON (from `hunt` or `search`) into small, flat JSON test events: `EventID`, `Channel` and every `EventData` field. Each file is named after its source, event ID and record number, so I can trace it back to the original log.
- `tests/test_rules.py` converts each rule to SQL with pySigma's SQLite backend and loads each test event into an in-memory table called `logs`. It then checks that every `tests/true_positive/` event matches and no `tests/true_negative/` event does.
- WTD-001 got 4 true-positive and 2 true-negative test events from its lab run.

**Decisions**
- **Each event is its own test case**, so a failure names the exact file.
- **Case-insensitive comparisons:** Sigma ignores case, but in SQLite only `LIKE` does, and `=` doesn't. I create the table columns with `COLLATE NOCASE` so the tests behave like Sigma.
- **Missing fields count as "no match"**, as in Sigma, instead of crashing the test.
- **Every detection must have at least one true positive.** Otherwise a folder with no test events would pass without proving anything.
- **I proved the tests can fail:** I temporarily inverted the WTD-001 rule's logic (`and not`). All 4 true positives and both look-alikes then failed (6 failures), as expected. Then I restored the rule.

**What went wrong, and what I learnt**
- pytest treats any function whose name starts with `test_` as a test, so a helper called `test_cases` broke collection. I renamed it `event_cases`.
- I first pointed `chainsaw search ... -o <file>` at a file **inside the folder being searched**. Chainsaw then tried to read its own half-written output as a log file and stopped. I now always send output outside the searched folder (`~/wtdl-transfer/`).

## 9 December 2026: `CLAUDE.md` made local-only (PR #9)

**What I did**
- `CLAUDE.md` holds the working notes for the AI coding assistant I use on this project. I'd pushed it to the public repo by accident, so I removed it from Git tracking (`git rm --cached`) and added it to `.gitignore`. It stays on my Mac, but not on GitHub.

**Decisions**
- Before deciding, I searched the file's full Git history for IP addresses, passwords, emails and subscription IDs, and found none. What was exposed is Azure resource names, the region and the admin username. RDP is locked to one IP, so the risk is low. The admin account's password should still be long and unique.
- **I didn't rewrite history.** Removing the old versions entirely would need a force push, which my ruleset blocks on purpose, and copies may already be cached. Given the low sensitivity, it wasn't worth it.

**What went wrong, and what I learnt**
- Moving a tracked file to "ignored" has a trap: when I pulled `main` after the merge, Git deleted my local copy too. I'd backed it up outside the repo first, so I restored it from the backup. Lesson: back up before untracking a file you want to keep.

## 9 December 2026: Step 2.7, continuous integration (PR #10)

**What I did**
- `.github/workflows/validate.yml` runs on every pull request into `main`, on pushes to `main`, and on demand. It installs the pinned tools on a fresh Linux machine, then runs `sigma check` on every rule and the pytest suite.
- I added "Validate rules" as a **required status check** in the `protect-main` ruleset, so a pull request can't be merged unless it passes.

**Decisions**
- **`sigma check --fail-on-issues`:** by default, `sigma check` only fails on rule *errors*, while *issues* (best-practice warnings) still pass. My rule is 0 errors **and** 0 issues, so I need the flag.
- `chainsaw lint` stays a local check. Adding Chainsaw to CI would need a separate download step.
- I left "Require branches to be up to date before merging" off. With one person committing, it only adds extra clicks.

## 9 December 2026: WTD-002, PowerShell download cradle (PR #11)

**What I did**
- Rule `posh_ps_download_and_execute_cradle.yml`, on PowerShell script block logging (4104). It alerts when one script block both:
  - **downloads** (`DownloadString`, `DownloadData`, `Invoke-WebRequest`, `Invoke-RestMethod`, `iwr`, `irm`); and
  - **executes** (`Invoke-Expression`, `iex`).

  ATT&CK: T1059.001 (Execution) and T1105 Ingress Tool Transfer (Command and Control). I checked both on attack.mitre.org; the T1105 page quotes this exact cradle.
- Simulation `lab/simulations/WTD-002.ps1`: a small web server bound to `127.0.0.1` only (nothing leaves the VM), 5 cradles and 3 look-alikes, each in a child `powershell.exe`.
- **Result:** lab-validated. All 4 cradles that ran were detected, and 0 of 4 look-alikes were. Defender blocked one cradle (see below).

**Decisions**
- **4104 rather than Sysmon 1:** script block logging records the code PowerShell actually runs, so it sees a cradle however it was launched (command line, script file or encoded command).
- **Both halves required** (download *and* execute), because admins download files with PowerShell all the time.
- **Aliases matched carefully:** a bare `irm ` would also match the end of `-Confirm `, which is common in admin scripts.
- **My test harness gained the pySigma Windows pipeline.** Without it, a 4104 rule converted to SQL with no "Event ID 4104 in the PowerShell log" condition. The pipeline also made WTD-001's SQL stricter (Event ID 1 must come from the Sysmon log), and its tests still passed.

**What went wrong, and what I learnt**
- **The simulation could detect itself.** PowerShell logs the whole simulation script as a 4104 event, comments included. So the script builds the execute command names from pieces at run time (`'I' + 'EX'`) and never writes them in full. Its own 4104 event (record 605) became a useful real-world true negative. The trick is also a genuine bypass of the rule, which the README admits.
- **Microsoft Defender blocked one cradle.**
  - `IEX (Invoke-WebRequest ...).Content` was flagged as `Trojan:Win32/ClickFix.CCB!MTB` and stopped before PowerShell started ("Access is denied").
  - The logs showed Defender 1116/1117 and three Security 4688 process-creation attempts, but **no Sysmon 1 and no 4104**, so the rule had nothing to see.
  - I left Defender fully on, as my safety rules require, and reported the test as "not run" rather than as a detection.
- **The first run stopped at the blocked test.** The script treated every error as fatal, so the remaining cradle and all the look-alikes never ran. It now reports a blocked test and carries on.
- **An accidental paste became an investigation.**
  - About 7 minutes after the first runs, the logs showed every line of the terminal output being run as commands, each line its own 4104 event.
  - Sysmon showed `mode.com` started with the arguments `LastWriteTime Length Name` (from a table header), and `at.exe` started with a line number from an error message.
  - The cause: in the Windows console, **right-click pastes**. Nothing harmful ran, but the rule matched the pasted cradle lines.
  - I excluded those events, exported a clean run with a 5-minute window, and changed the simulation to print commands with a leading `#`, so pasting them runs nothing.
- **Triage insight:** after each cradle, PowerShell logged the *downloaded* script as the next 4104 event from the same process, within about 0.3 seconds. An analyst can read the second stage straight from the logs.
- **Noted for WTD-014:** when the VM boots, Defender logs several 5007 "configuration changed" events as it starts up. They're normal and will need filtering out in the Defender configuration-change rule.

## 10 December 2026: WTD-003, cmd.exe discovery command chain (PR #13)

**What I did**
- Rule `proc_creation_win_cmd_discovery_command_chain.yml`, on Sysmon 1. It alerts when one `cmd.exe` command line runs both:
  - an identity or account discovery command (`whoami`, `net user`, `net localgroup`, `quser` and similar); **and**
  - a host or network discovery command (`ipconfig`, `systeminfo`, `hostname`, `netstat`, `arp -a`, `tasklist` and similar).

  ATT&CK: T1059.003 (Execution) plus T1033, T1087.001, T1082 and T1016 (Discovery), all checked on attack.mitre.org.
- Simulation `lab/simulations/WTD-003.ps1`: 5 true positives (including `&&` chaining and an upper-case version with no spaces), 1 deliberate known gap, and 3 look-alikes. Every command only reads information.
- **Result:** lab-validated, with 5 of 5 true positives detected and 0 of 3 look-alikes. Child processes such as `whoami.exe` weren't matched either.

**Decisions**
- "Suspicious command interpreter use" is too broad to detect well, so I narrowed it to one behaviour: a discovery chain, the typical first thing an attacker or web shell runs. I considered command-line obfuscation (carets) and rejected it, because installers produce carets too.
- **No "2 or more of" in Sigma.**
  - My plan was "any 2 of these discovery commands", but pySigma 2.1.2 rejects `2 of recon_*` with a syntax error, and Chainsaw v2.13.1 can't parse it. I tested both before writing the rule.
  - My fix was two families, "who am I?" and "where am I?", with one required from each.
  - A chain from only one family is missed. I ran that gap in the lab as its own case (record 4410), so it's measured rather than assumed. It isn't stored as a true negative, because it isn't one.
- The simulation started `cmd.exe` with `Start-Process`, so the logged command line is exactly the test string, and the output is hidden.

**What went wrong, and what I learnt**
- Nothing broke this time. The WTD-002 lessons made the run clean first time: one window, a 5-minute export, `#`-prefixed printed commands, and carrying on after a failed test.
- My home IP had changed, so RDP was blocked. Starting the VM doesn't depend on my IP (it goes through Azure); only the `Allow-RDP-MyIP` firewall rule needed updating. I keep the IP itself out of the repo.

## 10 December 2026: WTD-004, Office application or script host starts a shell (PR #14)

**What I did**
- Rule `proc_creation_win_office_script_host_spawn_shell.yml`, on Sysmon 1. It alerts when:
  - an Office application starts `cmd.exe`, PowerShell or a script host; or
  - a Windows Script Host program (`wscript.exe`, `cscript.exe`, `mshta.exe`) starts `cmd.exe` or PowerShell.

  ATT&CK: T1204.002 User Execution: Malicious File, plus T1059.001, T1059.003 and T1059.007, all checked on attack.mitre.org.
- Simulation `lab/simulations/WTD-004.ps1`: 5 true positives and 4 look-alikes, all run from a temporary `C:\lab\WTDL-Test-WTD-004\` folder that's deleted at the end.
- **Result:** lab-validated, with 5 of 5 true positives detected and 0 of 5 look-alikes. Defender raised nothing.

**Decisions**
- **Office isn't installed on my VM**, and it needs a licence, so I **simulated** the Office parents.
  - Copies of `powershell.exe` renamed `WINWORD.EXE` and `EXCEL.EXE` started the children.
  - This proves the rule's logic (Sysmon records `ParentImage ...\WINWORD.EXE`), but not real Office behaviour. The README says so in the header, the testing section and the limitations.
  - The script-host parents (`wscript.exe` and `cscript.exe` running real `.js` files) were tested for real.
- Sysmon recorded the stand-ins' `OriginalFileName` as `PowerShell.EXE`, so the simulated parents are identifiable in the evidence, not hidden.
- I kept the stand-in being *started* (`powershell.exe → WINWORD.EXE`, a renamed PowerShell as the child) as an edge-case true negative. By `OriginalFileName` it's a shell child, but its parent is the wrong kind.
- I left script host → script host out of the rule: logon scripts sometimes do this legitimately, and the dangerous step is the shell that follows.
- Sysmon 1 doesn't record the parent's `OriginalFileName`, so a renamed script host can't be recognised as a parent. I recorded that as a limitation.

**What went wrong, and what I learnt**
- Nothing broke. I used `wscript.exe //B` (batch mode) so that a script error can't open a pop-up and stall the simulation.
- Lesson: when the real software isn't available, a clearly labelled stand-in still tests the rule logic, as long as the write-up never claims more than that.

## 10 December 2026: WTD-005, suspicious scheduled task creation (PR #15)

**What I did**
- Rule `win_security_scheduled_task_suspicious_action.yml`, my first rule on the **Security log**. It alerts on event 4698 (task created) when the task's XML (`TaskContent`) runs:
  - an interpreter (`powershell.exe</Command>`, `cmd.exe</Command>` and so on); or
  - a program in a user-writable folder (`AppData`, `Users\Public`, `Temp`, or their `%VARIABLES%`).

  ATT&CK: T1053.005, which is listed under Execution, Persistence and Privilege Escalation (checked on attack.mitre.org).
- `scripts/make_chainsaw_mapping.py` creates a local Chainsaw mapping with `TaskContent` added.
- Simulation `lab/simulations/WTD-005.ps1`: 8 tasks (5 suspicious, 3 look-alikes), made with both `schtasks.exe` and `Register-ScheduledTask`. None could run (they had no trigger, or a one-time trigger already in the past), and all were deleted at the end.
- **Result:** lab-validated, with 5 of 5 true positives detected and 0 of 3 look-alikes.

**Decisions**
- **4698 rather than Sysmon 1 or Task Scheduler 106.** I confirmed this in the lab:
  - 4698 recorded all 8 tasks, with their full XML;
  - 106 recorded all 8, but only names and users;
  - Sysmon 1 saw just the 2 created by `schtasks.exe`. `Register-ScheduledTask` starts no new process.
- **Matching on `</Command>`** (for example `powershell.exe</Command>`), so a task whose description merely mentions PowerShell doesn't match. One look-alike tested exactly that.
- **I don't commit the patched mapping:** Chainsaw is GPL-3.0 and my repo is MIT, so the repo has a script that patches your own copy instead.

**What went wrong, and what I learnt**
- **Chainsaw silently ignores unmapped fields.** A test rule on `TaskName` matched an old 4698 event, but the same rule on `TaskContent` returned 0 with no error, because the stock mapping has no `TaskContent` entry. Measured on the real run: 0 detections with the stock mapping, 5 with the patched one. I saved both results as evidence.
- Chainsaw rejected my first test rule with no useful message ("failed to parse sigma rule"). It lacked `description`, `author` and `date`, so Chainsaw appears to need fuller metadata than pySigma does.
- I first wrote an invalid condition (`1 of a, b`). `sigma check` would have caught it, but I fixed it before running: `1 of` only takes a name pattern such as `selection_*`.
- **Triage finding:** 4698 on Windows Server 2025 records `ClientProcessId`. For `schtasks.exe` tasks it was `schtasks.exe`. For `Register-ScheduledTask` tasks it was **`WmiPrvSE.exe`**, because the PowerShell ScheduledTasks module works through WMI, so the real creator has to be found in 4104 script blocks.
- 4699 (task deleted) events have an empty `TaskContent`, so they can't trigger the rule. I didn't store them as test events, because they wouldn't prove anything.

## 10 December 2026: WTD-006, suspicious service installation (PR #16)

**What I did**
- Rule `win_system_service_install_suspicious_image_path.yml`, my first rule on the **System log**. It alerts on event 7045 (service installed) when `ImagePath` contains an interpreter (`cmd.exe`, `%COMSPEC%`, PowerShell, `mshta`, `rundll32` and so on) or a user-writable folder. ATT&CK: T1543.003, listed under Persistence and Privilege Escalation. I checked it on attack.mitre.org, which cites `sc create ... binpath= ...` with a `cmd /c` payload in real intrusions.
- Simulation `lab/simulations/WTD-006.ps1`: 8 services (5 suspicious, 3 look-alikes), made with both `sc.exe` and `New-Service`. All had a manual start type, none were ever started, and all were deleted at the end.
- **Result:** lab-validated, with 5 of 5 true positives detected and 0 of 3 look-alikes.

**Decisions**
- **7045 rather than 4697:**
  - 7045 is logged by default on every Windows version, while 4697 needs advanced auditing.
  - 4697 has better triage data (who created the service and from which process), so the README uses it for triage.
  - The lab confirmed both recorded all 8 services, while Sysmon 1 saw only the 4 `sc.exe` ones.
- **I only check `ImagePath`**, never the service name, because the attacker chooses the name. One look-alike had "PowerShell" in its name only.
- I considered a `Provider_Name` condition (common in SigmaHQ rules) and dropped it: my flat test events don't record the provider, and it would have silently broken the tests.

**What went wrong, and what I learnt**
- **I blamed the tool when my test was wrong.**
  - A quick Chainsaw check returned 0 hits, and I spent several steps suspecting the mapping (a missing `service: system` block).
  - The real cause: my test rule looked for "WTDL" in `ImagePath`, but the old event's `ImagePath` was `cmd.exe /c exit 0`. Only its *name* contained "WTDL".
  - With a correct value, the stock mapping worked first time. It's the opposite of WTD-005's lesson, and just as important.
- In 7045, the `ServiceName` of a `New-Service` service is its **display name**. That broke my first `chainsaw search` for the look-alikes (spaces instead of hyphens). 4697 records the real name.

## 10 December 2026: WTD-007, Run key persistence (PR #17)

**What I did**
- Rule `registry_set_run_key_suspicious_value.yml`, my first **registry** rule (Sysmon 13). It alerts when a value under a `Run` or `RunOnce` key (HKLM, per-user HKU, or WOW6432Node) has data that runs an interpreter or points to `C:\Users\Public` or a Temp folder. ATT&CK: T1547.001, listed under Persistence and Privilege Escalation. I checked it on attack.mitre.org; the same technique covers the Startup folder (WTD-008).
- Simulation `lab/simulations/WTD-007.ps1`: 9 values (5 suspicious, 4 look-alikes), written with both `reg.exe` and `Set-ItemProperty`, and all deleted a few seconds later in a `finally` block.
- **Result:** lab-validated, with 5 of 5 true positives detected and 0 of 4 look-alikes (plus a clean-up deletion event).

**Decisions**
- **Plain `AppData` isn't flagged here**, unlike in WTD-005 and WTD-006, because normal per-user apps (Teams, OneDrive, Spotify) start from `AppData` through the HKCU Run key. Only `AppData\Local\Temp` is flagged. One look-alike tested a per-user app in `AppData\Local`.
- **I match the key on the full `\Microsoft\Windows\CurrentVersion\Run\` path.** My telemetry check (27 November) had used a fake key, `...\WTDL-Test\CurrentVersion\Run`, which Sysmon still logged because its filter only needs `\CurrentVersion\Run`. That became a look-alike: logged, but never run by Windows.
- I wasn't sure Chainsaw had the registry fields (`TargetObject`, `Details`), so I checked the mapping before writing the rule. It had them.

**What went wrong, and what I learnt**
- **A process mistake:** after merging WTD-006, I deleted the local branch and created the WTD-007 branch without checking that the merge had reached GitHub. It hadn't yet. Nothing was lost (the branch was on GitHub), and I recreated the empty WTD-007 branch once the merge arrived. Lesson: confirm the merge commit is on `origin/main` before tidying up.
- Windows stored test 4's key as **`Runonce`** (lower-case "o") even though the script wrote `RunOnce`. The rule matched because Sigma is case-insensitive. A case-sensitive search would have missed it.

## 10 December 2026: WTD-008, Startup folder persistence (PR #18)

**What I did**
- Rule `file_event_startup_folder_suspicious_file.yml`, my first **file creation** rule (Sysmon 11). It alerts when a file is created in a real Startup folder (per-user or all-users) and is either:
  - an executable or script type (`.exe`, `.bat`, `.vbs`, `.hta`, `.ps1` and so on); or
  - a `.lnk` shortcut written by an interpreter (PowerShell, `cmd.exe`, a script host).

  ATT&CK: T1547.001, the same technique as WTD-007 (the file-system half).
- Simulation `lab/simulations/WTD-008.ps1`: 8 harmless files (scripts containing only a comment, a copy of `whoami.exe`, and shortcuts) in both Startup folders and a fake one, all deleted a few seconds later in a `finally` block.
- **Result:** lab-validated, with 5 of 5 true positives detected and 0 of 3 look-alikes. Defender raised nothing.

**Decisions**
- **Shortcuts only count if an interpreter wrote them.** Legitimate software uses the Startup folder through shortcuts placed by installers or Explorer, so flagging every `.lnk` would be noisy. Sysmon 11 records the *writer* (`Image`) but not a shortcut's target, so "who wrote it" is the best signal available. A look-alike tested a shortcut copied in by `robocopy.exe`.
- **The folder is anchored on `\Microsoft\Windows\Start Menu\Programs\Startup\`**, the same idea as WTD-007's full Run key path. The Sysmon filter also logs a look-alike folder (`C:\lab\...\Start Menu\Programs\Startup\`), and the rule ignores it.

**What went wrong, and what I learnt**
- **Caught before running:** test 6 first used `xcopy` with a destination ending in `\"`, where Windows can read the backslash as escaping the quote. I switched it to `robocopy`, which takes the source folder, destination folder and file name as separate arguments.
- I expected the all-users folder to be spelt `StartUp`, but Windows Server 2025 reported `Startup`. Matching is case-insensitive, so it made no difference, but it's another reminder not to rely on exact case.
- The clean-up deletions don't appear in the logs, because file-deletion logging (Sysmon 23/26) is off in my lab config. I recorded that as a limitation for triage.

## 10 December 2026: WTD-009, LSASS memory access (PR #19)

**What I did**
- Rule `proc_access_win_lsass_memory_read_access.yml`, my first **credential access** rule and the first on Sysmon 10 (process access). It alerts when `lsass.exe` is opened with a memory-reading access mask (`0x1010`, `0x1410`, `0x1f0fff`, `0x1fffff` and similar). ATT&CK: T1003.001, Credential Access (checked on attack.mitre.org).
- **Two kinds of validation, because I don't allow real credential dumping in my lab:**
  - **A lab stand-in:** `lab/simulations/WTD-009.ps1` opens a handle to LSASS and closes it straight away, without reading memory or writing files. Sysmon 10 is logged when the handle is opened, which is what the rule checks. Result: 3 of 3 stand-in opens detected, and none of the 2 harmless opens or 8 background accesses by Windows and Defender.
  - **A public dataset:** OTRF Security-Datasets' `empire_mimikatz_logonpasswords` (MIT licence), a real Mimikatz recording from 2020. Result: the real Mimikatz access (`0x1010`) was detected, and the 3 normal accesses weren't.
- `scripts/otrf_to_test_event.py` converts OTRF's JSON Lines format into my flat test events, dropping collector fields such as host names.
- Because this was my first credential-access rule, I agreed the whole plan, including the stand-in idea, before writing any code.

**Decisions**
- **The rule is on the access mask, not the source process:** Windows' 188 daily LSASS accesses (27 November baseline) all use `0x1000`, which can't read memory. So on this host the mask alone separates normal from suspicious, with no exclusions.
- **`CallTrace` isn't in the rule.** The Mimikatz event's call trace ends in `UNKNOWN(...)` (code running from memory), but so does my stand-in's, because PowerShell's .NET code is compiled in memory. I documented it as supporting evidence for triage instead.
- **Dataset files are kept apart by name** (`otrf-*.json`) and documented in `evidence/WTD-009/` with the download URL, the SHA-256 and the licence.

**What went wrong, and what I learnt**
- **The lab corrected my predictions:** I expected .NET's full-access open to show `0x1f0fff`, but Sysmon recorded `0x1f3fff`, and a `0x0400` request was recorded as `0x1400`. Sysmon records the rights *granted*, and Windows adds some automatically. Both results stayed correct (one is in the list, the other can't read memory), but I fixed the comments to match the evidence.
- **My dataset converter first kept a list-valued `tags` field**, which SQLite can't store. I caught it before running the tests and added it to the dropped fields.
- **My AI coding assistant's safety check blocked a command:** `rm -f $S/*.json`, with `$S` a shell variable, could delete far too much if the variable were empty. Rather than work around it, I wrote the regenerated files to a new, empty folder. Lesson: avoid `rm` with variables, and write to fresh folders instead.
- **Protection status matters:** on this Server 2025 VM, LSA protection was off (`RunAsPPL` = 0) and Defender's "Block credential stealing from LSASS" ASR rule wasn't configured. So every memory-reading open was allowed, and Defender didn't react. The README records this as both a lab condition and a recommendation.

---

## 10 December 2026: WTD-010, LSASS dump command lines (PR #20)

**What I did**
- Rule `proc_creation_win_lsass_dump_command_line.yml` (T1003.001, Credential Access, checked on attack.mitre.org). It alerts on `comsvcs` with `MiniDump` or `#24`, or on `lsass` with a dump option (`-ma`, `-mm`, `minidump`, `.dmp` and so on). It's the command-line partner to WTD-009, which sees the LSASS handle.
- **Lab tests with harmless targets:** the real `rundll32 comsvcs.dll, MiniDump` command dumped a `ping.exe` I started for the purpose, and a copy of `whoami.exe` renamed `procdump.exe` stood in for ProcDump. Result: 4 of 4 true positives detected (2 on Sysmon 1 and 4688, 2 on 4688 only), and 0 of 4 look-alikes.
- **Public dataset:** OTRF's `psh_lsass_memory_dump_comsvcs`, a real `comsvcs` dump of LSASS from 2020, was detected.
- **The simulation is a runbook** (`lab/simulations/WTD-010.md`) rather than a script, for the reason below.
- `scripts/otrf_to_test_event.py` now names files by process ID when a dataset has no `RecordNumber`.
- Housekeeping: I squash-merged PR #19 with GitHub's default title ("Feat/wtd 009 lsass access"), not my conventional one. It can't be changed without rewriting `main`'s history, so it stays.

**Decisions**
- **No disguised script.** Defender's AMSI scan blocked and quarantined my first PowerShell simulation on its text alone (`HackTool:PowerShell/Lsassdump.A`), before anything ran.
  - Building the sensitive words at run time would have got past it. My AI coding assistant's safety check refused that change as evading a security control, and I agreed.
  - Instead I typed the commands by hand into `cmd.exe`, in full and undisguised, with Defender still checking each process as it started. I kept the commands as a runbook.
- **Only `CommandLine` in the rule, not `Image`**, so renaming `rundll32.exe` or ProcDump doesn't evade it. A side effect: Chainsaw matches 4688 events too, unlike my earlier process-creation rules.
- **The `comsvcs` pattern doesn't require `lsass`**, because attackers pass the LSASS process ID, not its name.

**What went wrong, and what I learnt**
- **Defender blocked the ProcDump-style tests at process start** (`HackTool:Win32/DumpLsass.E`), from the command line alone, even though the program was really `whoami`. **Security 4688 logged both attempts, but Sysmon 1 logged neither.** It was the first time my second log source caught something Sysmon didn't, and it's now a documented limitation for Sysmon-only deployments.
- **Defender allowed `comsvcs MiniDump` against `ping.exe`**, so a 14 MB dump was written. Its detection appears to depend on the target.
- **`dir` started no process.** It's built into `cmd`, so look-alike 7 logged nothing on my first run. I re-ran it as `cmd /c dir`. The re-run's 5-minute export overlapped the first run, so its hunt repeats 4 records already counted. The README says so, so they aren't mistaken for new detections.
- **A literal `<PID>` in `cmd`** was read as "input from a file called PID", so that `taskkill` failed harmlessly. I re-typed it with the number.

---

## 10 December 2026: WTD-011, SAM and SECURITY hive dumps (PR #21)

**What I did**
- Rule `proc_creation_win_reg_save_sam_security_hive.yml`: the command line contains `save` and a SAM or SECURITY hive path. ATT&CK T1003.002 (SAM) and T1003.004 (LSA Secrets), both checked on attack.mitre.org. The SECURITY hive turned out to be a separate sub-technique, so the rule carries both tags.
- **Lab, by hand (runbook `lab/simulations/WTD-011.md`):** a copy of `whoami.exe` renamed `reg.exe` stood in for the attack, so no hive was ever saved. I used the real `reg.exe` for the look-alikes. Result: 3 of 3 true positives detected (2 on 4688 only, 1 on both logs), and 0 of 3 look-alikes.
- **Datasets:** OTRF `empire_shell_reg_dump_sam` (a real `reg save HKLM\sam`) was detected. I also ran OTRF `cmd_sam_copy_esentutl` (copying the SAM file from a shadow copy) to **measure the known gap**: not detected, as designed.
- Of the two options in my plan (T1003.002 or T1555), I chose T1003.002. It's the classic SOC detection, with a clear command line.

**Decisions**
- **A runbook from the start**, not a script, because of WTD-010's AMSI block.
- **A stand-in for the true positives**, because a real `reg save HKLM\SAM` writes the password hashes to disk, which is real credential dumping.
- **SYSTEM hive left out of the rule:** on its own it holds no credentials, and backup tools save it. Hive paths are matched whole (`hklm\sam`), not as separate words, to avoid matching file names such as `C:\samples\`.

**What went wrong, and what I learnt**
- **Defender and my rule disagree in both directions.**
  - Defender (`Trojan:Win32/RegistryExfil.A`) blocked `HKLM\SAM` and `HKLM\SECURITY`, but **missed `HKEY_LOCAL_MACHINE\SAM`**, which WTD-011 caught.
  - It also **blocked a harmless `reg save` of a SYSTEM time-zone key**, which WTD-011 deliberately ignores.
  - Anti-virus and detection rules are separate layers with different trade-offs.
- **Again, blocked processes were in 4688 but not in Sysmon 1** (3 of them this time), confirming the WTD-010 finding.
- I realised I'd been reading "`sigma check` and `chainsaw lint` both pass" for weeks without being sure what each one actually checks, so I got it explained in plain English. In short, those two check that a rule is *written* properly, while `chainsaw hunt` and `pytest` check that it *catches the right things*. That explanation belongs in the final README's "How to run the tests" section.

---

## 10 December 2026: WTD-012, local account creation (PR #22)

**What I did**
- Rule `win_security_local_user_account_created.yml`: Security 4720, excluding machine accounts (`$`). Level medium. ATT&CK T1136.001 Create Account: Local Account, tactic Persistence (checked on attack.mitre.org). It lives in the `privilege-escalation` folder, following my project plan, because together with WTD-013 it covers "new local administrator".
- `lab/simulations/WTD-012.ps1` created two **real** test accounts (`net user /add` and `New-LocalUser`), added one to Administrators, disabled both, then deleted both. I didn't need a stand-in: a disabled test account that's deleted minutes later is safe.
- **Result:** 2 of 2 account creations detected, and none of the 17 other account and group events from the same run.

**Decisions**
- **I split the work with WTD-013 by event:** 4720 (account created) here, 4732 (added to a group) there. Sigma "correlation rules" could join them into one "new local admin" alert, but Chainsaw v2.13.1 can't run them, so I explained the pairing in both READMEs' triage sections instead.
- **Level medium:** account creation is often legitimate. The pairing with WTD-013 is what makes it serious.
- **Random passwords, never printed.** The script still can't stop Windows recording `net user`'s password in the command line (Sysmon 1 and 4688). I didn't commit those events, and I checked the evidence and test files for the password text.

**What went wrong, and what I learnt**
- **The script hung.** With a password over 14 characters, `net user /add` asks a hidden Y/N question, and capturing its output (to keep things quiet) hid the question. I cut the password to 14 characters. GitHub's raw links then kept serving the old file for a few minutes, so it hung a few more times before the fix came through.
- **The logs proved what happened:** the cancelled attempts show `net user` commands but no 4720, so no account was created. I confirmed that from the evidence rather than assuming it.
- **The cleanup had a latent bug, fixed before the first run:** with `$ErrorActionPreference = 'Stop'`, an error message from `net.exe` in PowerShell 5.1 throws, and in a `finally` block that would have skipped the account deletion. The cleanup now runs with `Continue`.
- **Windows' own behaviour:**
  - Each new local account gets a 4728 for its hidden primary group "None", and the one made with `net user /add` was also added to **Users** (its own 4732). I first wrote "every new account is added to Users"; WTD-013 showed that `New-LocalUser` doesn't do that, so I corrected it in PR #23.
  - 4720 always shows a new account as disabled with "password not required", until it's enabled and its password is set a moment later.

  I've noted both for WTD-013 and for triage.

---

## 10 December 2026: WTD-013, privileged local group membership (PR #23)

**What I did**
- Rule `win_security_member_added_privileged_local_group.yml`: Security 4732 where the group's SID is one of eight privileged built-in groups (Administrators, Remote Desktop Users, Backup Operators, Remote Management Users, Hyper-V Administrators, and Account, Server and Print Operators). Level high. ATT&CK T1098.007 Additional Local or Domain Groups, tactics Persistence and Privilege Escalation (checked on attack.mitre.org).
- `lab/simulations/WTD-013.ps1` created a disabled test account and a custom group, added the account to three privileged groups and the custom group, then undid everything and confirmed it.
- **Result:** 3 of 3 privileged additions detected, and none of the other 18 account and group events. The pre-flight also showed that the rule matches WTD-012's real "added to Administrators" event.

**Decisions**
- **Groups are matched by SID, not name:** built-in SIDs are the same in every language, while names are translated.
- **Domain groups left out:** they use different events (4728 and 4756) on domain controllers, and my lab has no domain. I documented that as a limitation.
- **Each cleanup step is wrapped in its own `try`/`catch`**, building on the WTD-012 lesson, so one "not a member" error can't skip the deletions.

**What went wrong, and what I learnt**
- **A wrong prediction, carried over from WTD-012:** I'd written that every new local account is added to **Users** (4732), but the WTD-013 run (using `New-LocalUser`) had no such event.
  - Comparing both exports showed that every new account gets a **4728** for its hidden primary group "None" (`-513`), and only `net user /add` also adds it to Users.
  - I corrected the WTD-012 README, this log's WTD-012 entry and the script comments.
  - I reused the real Users event from WTD-012 (record 14404) as a labelled true negative.
- Lesson: a behaviour seen once with one tool isn't a rule. Check it with the other tools before writing it down as fact.

---

## 10 December 2026: WTD-014, Defender exclusions and disabled protection (PR #24)

**What I did**
- Rule `win_defender_exclusion_added_or_protection_disabled.yml`. It alerts on:
  - Defender event 5007 where the new value is an exclusion, or a protection setting (`DisableRealtimeMonitoring` and similar) set to `0x1`; and
  - event 5001 (real-time protection disabled).

  Level high.
- `lab/simulations/WTD-014.ps1`:
  - two **true positives**: an exclusion for a made-up file extension and one for a made-up folder, each removed seconds later;
  - **true negatives**: two harmless setting changes (scan CPU limit, update interval), each put back, plus the two removals.
- **Result:** 2 of 2 exclusions detected, and none of the 6 other changes. A hunt over all 16 earlier exports (about 40 configuration changes Defender made on its own) found 0 hits.
- I renamed the category folder `detections/defence-evasion` to `detections/defence-impairment` (`git mv`), as I'd planned for ATT&CK v20.

**Decision: how to test without disabling Defender**
- My own safety rule says "no disabling Defender or other security controls". I seriously considered making an exception for this one rule, because I didn't want to leave it untested.
- **I decided against an exception, and protection stayed on throughout.** My reasons:
  - **Adding an exclusion is itself the attack technique**, and it's the more common form in real intrusions (ATT&CK lists BlackByte, QakBot and PureCrypter doing it). It produces the exact event (5007) the rule is built on, so testing it is real lab validation of the real behaviour, not a stand-in.
  - **It can be made harmless:** the exclusions named a file extension nothing uses and a folder that was never created. They existed for 5 to 6 seconds, and the script checked they were gone. Defender kept scanning everything real.
  - **The "switch protection off" parts** (setting changes and 5001) would mean actually disabling Defender, so I didn't run them. I checked them only against synthetic events in the real 5007 format. The README labels them clearly as **not lab-validated, by design**.
- When I first discussed the disabling option with my AI coding assistant, its safety system cut the reply off. I then settled on the approach that keeps protection on.
- **Outcome:** the rule is lab-validated for its main case, and honest about the rest. Nothing is labelled "Untested".

**Decision: the ATT&CK technique changed from my plan**
- My plan said T1562.001 (Impair Defenses: Disable or Modify Tools). I couldn't read the ATT&CK web page at first, so I looked the technique up in the ATT&CK v20.1 data that `sigma check` itself downloads: **T1562 no longer exists**.
- "Disable or Modify Tools" is now **T1685**, under **Defense Impairment (TA0112)**. The T1685 page, which I read afterwards, confirmed this and lists exclusion and disable examples.
- I considered and rejected T1564.012 File/Path Exclusions (Stealth): it covers *abusing* existing exclusions, and its own page says that *adding* one belongs to Disable or Modify Tools.
- This is my "check every ATT&CK ID before using it" rule earning its keep: I'd written the plan against an older ATT&CK version.

**What went wrong, and what I learnt**
- **A silent Chainsaw gap, which I caught before it mattered:**
  - Defender's 5007 fields are `Old Value` / `New Value`, **with a space**. Chainsaw's stock mapping points `NewValue` at a field without one, so it returned **0 hits** on an event that really matched.
  - I proved this on an old event before the lab run, and again on the lab run itself: 0 hits with the stock mapping, 2 with mine.
  - `make_chainsaw_mapping.py` now supports mapping a Sigma field to a differently named event field. It adds a second `NewValue` entry pointing at `New Value`, and the original entry still works for other logs.
- **My test harness** now removes spaces from field names when loading an event (`New Value` becomes `NewValue`), as a SIEM normalises fields on ingest. Test files keep Windows' raw field names.
- **`chainsaw_to_test_event.py`** named Defender files `windows defender-...json`, with a space taken from the log's name. It now uses hyphens.
- **Sysmon 13 shows `MsMpEng.exe`** (Defender itself) writing the exclusion keys, not the PowerShell that asked for them. So the person or tool behind the change must be found in other logs (4104, Sysmon 1). I added this to the triage guidance.
- Tamper Protection was off on my lab VM (`IsTamperProtected: False`), so Defender didn't refuse the changes.

---

## 11 December 2026: WTD-015, remote logons, and a second VM (PR #25)

**What I did**
- Rule `win_security_remote_logon_rdp_or_ntlm_network.yml`: a 4624 from another IP that is either Remote Desktop (type 10) or a network logon (type 3) with NTLM. It excludes local sources (`-`, `127.0.0.1`, `::1`), anonymous logons and computer accounts. Level medium. ATT&CK T1021.001 (RDP), T1021.006 (WinRM) and T1078.003 (Local Accounts), looked up in the ATT&CK v20.1 data that `sigma check` uses.
- **I built a second VM, `wtdl-win02`,** from Azure Cloud Shell, one command at a time, and recorded the steps as `lab/azure/deploy-win02.sh`:
  - the same size, image and region as `wtdl-win01`, on the **same subnet** (10.0.0.5 and 10.0.0.4);
  - its own public IP, with Remote Desktop allowed **only from my home IP**;
  - the same 22:00 UTC auto-shutdown.

  I checked first, with `az vm list-usage`, that my free trial's vCPU quota (4) fitted exactly two 2-vCPU VMs.
- `lab/simulations/WTD-015.ps1 -Action Setup` and `-Action Cleanup` on `wtdl-win01` created and later removed a **non-admin** test account. I typed its throwaway password myself, because I needed it on both machines, and it was never saved. `lab/simulations/WTD-015.md` lists the attacker steps I typed on `wtdl-win02`.
- **Result:** 7 of 7 logons from `wtdl-win02` detected:
  - RDP: the type 10 logon plus two NLA type 3 password checks;
  - PowerShell remoting: four type 3 connections.

  None of the loopback logon, failed logons, service or desktop window manager logons, or logoffs matched. WTD-013 also fired on the test account's group changes, as it would in a real intrusion.

**Decisions**
- **Why a second VM:** the logon has to come from another IP. My own Remote Desktop sessions are real remote logons, but they carry my **home IP**, which must never be published. A VM on the same private network gives safe 10.x addresses.
- **I opened no firewall ports.** A connectivity test from `wtdl-win02` showed RDP (3389) and WinRM (5985) open, but SMB (445) blocked by `wtdl-win01`'s firewall. So I used PowerShell remoting for the network logon instead of file sharing, and recorded SMB as untested.
- **A non-admin test account**, added to Remote Desktop Users and Remote Management Users: enough to log on, without handing out admin rights.
- **NTLM, not all type 3 logons:** in a domain, normal network logons use Kerberos, so NTLM between hosts is the useful signal. Kerberos lateral movement is documented as a gap.
- **Privacy handling:**
  - Every list of events I looked at during the work masked public IPs.
  - The evidence and test files contain only hits from 10.0.0.5, and I scanned them for public IPv4 addresses before committing.
  - The baseline over earlier exports, which matched only my own home connections, is published as **counts only**.

**What went wrong, and what I learnt**
- **`New-LocalUser` allows at most 48 characters of description.** My first Setup failed on a 57-character description, and the later steps then failed in turn. Setup now stops if the account isn't created.
- **"Could not launch a host process":** remoting as the brand-new non-admin account authenticated (the 4624 was logged), but couldn't start a session. The logon is what the rule needs, and the logs confirmed it was recorded.
- **A username slip:** my first remoting attempt sent `wtdl-win02\labadmin2` (the attacker machine's own account), so it failed with 4625 sub-status `0xc0000064` ("no such user"). I re-ran the remoting step, checking `$c.UserName` first. The 4625s became extra true negatives.
- **Disconnect versus sign out:** I disconnected the inner RDP session rather than signing out. Cleanup signs out leftover sessions, including disconnected ones, before deleting the account, and the logs show the sign-out (4647).
- **A shell slip on the Mac:** a loop I'd written for bash split its words differently in zsh, and wrote two empty, badly named evidence files. I spotted them at once, deleted them, and re-ran the hunts one at a time.

---

## 11 December 2026: second VM deleted, and a false-positive baseline planned

**What I did**
- **I deleted `wtdl-win02`** after PR #25 was merged.
  - I'd deallocated it first, to stop compute charges as soon as its evidence was saved.
  - In Cloud Shell, `az vm delete` removed the VM. I then listed its leftovers (firewall, public IP, network card, OS disk) by name, checked that every name contained `wtdl-win02`, and deleted them with `az resource delete`.
  - A final list was empty, and `wtdl-win01` was still running. The shared network stays.
- With all 15 detections validated, I reviewed how to use my remaining VM time (the trial ends around 26 December). I weighed four options:
  - **A.** A false-positive baseline: ordinary admin work, plus about 24 hours of normal background activity, with all 15 rules hunted over it.
  - **B.** Turning LSA protection on, to answer WTD-009's open question.
  - **C.** An end-to-end "attack story" demo chaining my existing simulations.
  - **D.** Testing WTD-001 and WTD-002 against PowerShell 7.
- **I chose A.** B, C and D stay open (see Open items).

**Why A**
- So far I'd tested each rule against its own attack and a few hand-made look-alikes. That shows the rules are *correct*, not how *noisy* they are. A baseline of ordinary activity answers the question a SOC lead actually asks ("what would this have alerted on during a normal day?") with measured numbers. It also feeds my false-positive review.

**Plan**
- I wrote the plan up before writing any code. What I agreed, and what actually happened, goes in the next entry.

---

## 11 December 2026: ATT&CK coverage matrix

**What I did**
- `scripts/attack_coverage.py` reads every rule's ATT&CK tags and writes two files:
  - `docs/attack-coverage.md`: tables by tactic and by rule, linking to each ATT&CK page and each rule's folder;
  - `docs/attack-navigator-layer.json`: a layer for MITRE's ATT&CK Navigator, which colours my coverage on the real ATT&CK matrix (the score is the number of rules).
- Technique and tactic names come from the **same ATT&CK 20.1 data that `sigma check` uses**, so the matrix always matches the version my rules are validated against.
- **Result:** 15 rules, 22 techniques and sub-techniques, **9 of 15 tactics**. Persistence and Privilege Escalation are covered best. Reconnaissance, Resource Development, Initial Access, Collection, Exfiltration and Impact aren't covered, which is expected for host-based Windows detections.
- I added a CI step, `python scripts/attack_coverage.py --check`, which fails a pull request if the generated files are out of date. I proved it can fail first: a hand edit to the Markdown made it exit with code 1.

**Decisions**
- **No inferred coverage.** My first version placed a technique under every tactic ATT&CK lists for it whenever the rule's own tactic tags didn't match. That made WTD-015's T1078.003 (Valid Accounts: Local Accounts) claim **Initial Access**, which no rule really covers. I changed it so techniques only count under tactics the rule itself is tagged with. Anything else is listed separately as a "supporting technique", with the reason.
- **Generated, never hand-edited**, so the matrix can't drift away from the rules.

---

## 11 to 15 December 2026: false-positive baseline, and WTD-009 tuned

**What I did**
- **11 December, 15:20 to 15:25 UTC:** I ran `lab/baseline/Invoke-BaselineAdminActivity.ps1` on `wtdl-win01`. It did 11 quiet admin tasks that look a bit like what my rules hunt for, plus one legitimate but alert-worthy one (a local account added to Remote Desktop Users, then removed). Then I disconnected and left the VM running, with auto-shutdown off.
- **I left it for four days, not one.** I'd planned about 24 hours, but didn't get back to it until 15 December. I wondered if I'd messed it up, but a longer window is a better baseline: it caught three Windows Update restarts and several overnight Defender scans that one day might have missed.
- **15 December:** I worked out the minutes since 11 December 15:00 UTC (5,777) and exported with `Export-LabLogs.ps1 -Minutes 5777`. That gave six files, 50 MB and 37,208 events, covering 11 December 15:01 to 15 December 15:17 UTC. I checked the export reached back past the admin script before trusting it.
- I hunted all 15 rules over the export with Chainsaw and summarised the hits with `scripts/summarise_hunt.py`, which masks public IP addresses. The raw hunt output isn't committed, because WTD-015's hits are my own Remote Desktop logons and contain my home IP.
- I wrote up the results in `docs/false-positive-review.md`, with "hits out of events looked at" for every rule.

**Results**
- **75 hits before tuning.**
  - **11 rules: 0 hits.** This includes WTD-014: there were 63 routine Defender configuration changes, and none of them matched.
  - **WTD-012, WTD-013 and WTD-015: 5 hits, all expected.** Two were the planned test account. Three were my own RDP sessions on 11 and 15 December.
  - **WTD-009: 70 hits, real false positives.** LSASS was opened 5,224 times in total; 70 of those used memory-reading masks:
    - Microsoft Defender (54), mostly during overnight scans, sometimes with `0x1010`, the same mask as real Mimikatz;
    - `wininit.exe` and `csrss.exe` at each restart (6);
    - `netstat.exe` (6);
    - `MRT.exe` (2);
    - `wmiprvse.exe` (2).
- I found out what was running `netstat`: the **Azure Guest Agent** ran `netstat /a /b /o` after each restart. `/b` shows which program owns each connection, which means opening every process, LSASS included.
- **This disproved a claim in my own README.** WTD-009 said "on the lab VM, no legitimate process opened LSASS with memory-reading rights". That was true for the few minutes I'd tested, but not over four days.

**Decisions**
- **I tuned WTD-009 in the rule itself**, not only in the docs. The first suggestion was to leave the rule alone and just document a filter, because every exclusion is a blind spot. I asked why, and changed my mind for three reasons:
  1. Public Sigma rules (SigmaHQ) normally exclude Windows' own components with `filter_main_*` sections, and keep environment-specific exclusions out of the rule.
  2. About 17 false alerts a day from one idle server would make a `high` rule useless in a real SOC.
  3. Re-validating was cheap: no VM needed, just `pytest` and re-hunting exports I already had.
- **What I excluded, and how.** Defender (`MsMpEng.exe` in its platform folder, matched with "starts with the folder" and "ends with the file name", because the folder name includes a version number that changes with updates), `wininit.exe`, `csrss.exe` and `MRT.exe`, all by full path.
  - **I didn't filter on the access mask.** Defender used the same mask as Mimikatz, so only the source process tells them apart.
- **What I didn't exclude:**
  - `netstat.exe`: it's Azure-specific, and `netstat /b` reading LSASS on an ordinary server is worth a look.
  - `wmiprvse.exe`: WMI is a common attacker tool.
  - Both are documented as tuning advice. The Azure one would need a correlation with the parent process, which Sysmon 10 doesn't record.
- **Re-validated:**
  - The original 10 December lab export still gives the same 3 true positives.
  - The OTRF Mimikatz event still matches.
  - The baseline export went from 70 WTD-009 hits to 8.
  - `sigma check` and `chainsaw lint` pass.
  - I added six of the baseline events (Defender with three different masks, `wininit.exe`, `csrss.exe`, `MRT.exe`) as true negatives, so CI catches it if the filters ever break. pytest now runs 143 tests.

**What went wrong, and lessons**
- **Shutting down from inside Windows doesn't stop Azure charges.** I shut the VM down from Windows after the export, but that leaves it "Stopped" and still allocated, so compute is still billed. I deallocated it from Cloud Shell (`az vm deallocate`) and turned the 22:00 auto-shutdown back on.
- **Windows Update restarted the VM three times on its own** (12 December at 03:32 and 03:36, 13 December at 03:24 UTC). I checked System 1074 (who asked for the restart) and 6008 (unexpected shutdown, none) to be sure it wasn't a crash. Those restarts produced 12 of the 70 WTD-009 hits.
- **Defender's log size:** the admin script reported Defender's log maximum as 16 MB, although `Enable-LabLogging.ps1` sets 64 MB. It didn't matter here (four days of Defender events was only 1 MB), but the setting didn't stick, and I haven't found out why. It's in Open items.

---

## Running list of lessons

- Test every protection after enabling it (the direct-push test that got through).
- Never point a tool's output at the folder it's reading from.
- Prove a test can fail before trusting a pass.
- Tool defaults can be weaker than the project rule (`sigma check` passes on issues by default).
- Simulations can trigger their own detections. Design around it, and keep the result as a true negative.
- Security controls in the lab (Defender) can stop a test. Report that honestly instead of weakening the control.
- Use one terminal window, and copy with Ctrl+C rather than right-click.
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
- Anti-virus signatures and detection rules miss different things: test both, and record where they disagree.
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
- Generated coverage can quietly overclaim: only count what the rules themselves are tagged with.
- Short tests hide routine noise: overnight scans, restarts and update tools only show up in a baseline of several days.
- When the source process is the only thing that separates good from bad, exclude by full, protected path, never by file name or access mask.
- Shutting down a cloud VM from inside the OS isn't the same as deallocating it: only deallocating stops compute charges.

## Open items

- `README.md` status line, updated in the same PR as this log; the full README is Phase 7.
- PowerShell 7 (`pwsh.exe`) isn't installed on the VM, so no rule is tested against it (option D, not scheduled).
- LSA protection is off on the lab VM: whether Sysmon logs refused LSASS opens is untested (option B, not scheduled).
- An end-to-end "attack story" demo chaining the simulations (option C, not scheduled).
- False-positive baseline across all 15 rules (option A): done, 11 to 15 December (see `docs/false-positive-review.md`).
- Defender's log maximum showed 16 MB on the VM, not the 64 MB that `Enable-LabLogging.ps1` sets. Not investigated.
- Check whether anyone is on the `protect-main` ruleset's bypass list (GitHub settings). The public API only shows the active rules.
