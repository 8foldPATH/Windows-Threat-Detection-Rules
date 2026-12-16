Windows Threat Detection Library: project write-up

I built this project to show I can work as a detection engineer: deciding what to log, writing the detection logic, proving it works, measuring how noisy it is, and maintaining it as code.

The result is a library of 15 Sigma rules for Windows attacker techniques. Each one is mapped to MITRE ATT&CK, documented, tested against real telemetry from a lab I built, and re-tested automatically on every pull request. I worked on it between 27 November and 16 December 2026, and I recorded every step, decision and mistake as I went in the development log. This document is the summary: what I built, how it works, how it went, and what I learnt.

At a glance
	
Detections	15 Sigma rules: 9 high severity, 6 medium
ATT&CK	22 techniques and sub-techniques tagged. 21 of them count as coverage across 9 of the 15 ATT&CK tactics; the other is a supporting technique (coverage matrix)
Telemetry	Sysmon (events 1, 10, 11, 13), Security (4624, 4688, 4698, 4720, 4732), System (7045), PowerShell (4104), Microsoft Defender (5007, 5001)
Lab	Windows Server 2025 VM in Azure, built from a script, with a purpose-built Sysmon config and audit policy. A second, temporary VM for lateral movement testing
Testing	Every rule hunted over real lab logs with Chainsaw. 128 saved test events (57 true positives, 71 true negatives), giving 143 automated tests
CI	GitHub Actions runs sigma check, the tests and an ATT&CK coverage check on every pull request. main only accepts changes through a pull request that passes
False positives	A 96-hour baseline of a normal server: 75 alerts before tuning, 13 after. 5 of those 13 were expected, which leaves 8 genuine false positives
The detections
ID	What it detects	Telemetry	ATT&CK	Level	How it was validated
WTD-001	PowerShell started with an encoded command	Sysmon 1	T1059.001, T1027.010	Medium	Lab: 4 of 4 detected, 0 of 2 look-alikes
WTD-002	PowerShell download cradle that runs code in memory	PowerShell 4104	T1059.001, T1105	High	Lab: 4 of 4 that ran (Defender blocked a fifth), 0 of 4 look-alikes
WTD-003	cmd.exe running a chain of discovery commands	Sysmon 1	T1059.003, T1033, T1087.001, T1082, T1016	Medium	Lab: 5 of 5, 0 of 3
WTD-004	Office application or script host starting a shell	Sysmon 1	T1204.002, T1059.001, T1059.003, T1059.007	High	Lab: 5 of 5, 0 of 5. Office parents simulated
WTD-005	Scheduled task running an interpreter or a user-writable path	Security 4698	T1053.005	Medium	Lab: 5 of 5, 0 of 3
WTD-006	Service installed with an interpreter or user-writable path	System 7045	T1543.003	High	Lab: 5 of 5, 0 of 3
WTD-007	Run key value pointing at an interpreter or Temp folder	Sysmon 13	T1547.001	Medium	Lab: 5 of 5, 0 of 4
WTD-008	Executable, script or script-made shortcut in a Startup folder	Sysmon 11	T1547.001	High	Lab: 5 of 5, 0 of 3
WTD-009	LSASS opened with memory-reading access rights	Sysmon 10	T1003.001	High	Lab stand-in (3 of 3) plus a public recording of real Mimikatz. Tuned after the baseline
WTD-010	Command line that dumps LSASS memory	Sysmon 1, Security 4688	T1003.001	High	Lab with harmless targets (4 of 4, 0 of 4) plus a public recording of a real dump
WTD-011	SAM or SECURITY registry hive saved to a file	Sysmon 1, Security 4688	T1003.002, T1003.004	High	Lab stand-in (3 of 3, 0 of 3) plus a public recording of a real reg save
WTD-012	Local user account created	Security 4720	T1136.001	Medium	Lab, with real test accounts: 2 of 2, 0 of 17
WTD-013	Account added to a privileged local group	Security 4732	T1098.007	High	Lab: 3 of 3, 0 of 18
WTD-014	Defender exclusion added or protection disabled	Defender 5007, 5001	T1685	High	Lab for exclusions (2 of 2, 0 of 6). The "disabled" branch was checked on synthetic events only, by design
WTD-015	Remote logon by RDP, or NTLM network logon from another host	Security 4624	T1021.001, T1021.006, T1078.003	Medium	Lab with a second VM: 7 of 7 logons

"5 of 5, 0 of 3" means the rule caught all 5 simulated attacks and none of the 3 look-alikes: harmless activity I designed to resemble the attack as closely as possible. Every folder has a README covering the threat, the required telemetry, the logic, false positives, tuning, testing, known limitations and triage guidance.

The lab

My Mac is an Intel MacBook Pro with 8 GB of RAM, which can't comfortably run a Windows VM, so I built the lab in Azure on the free trial. lab/azure/deploy.sh builds it from Cloud Shell: a Windows Server 2025 VM (Standard_D2as_v5) in Sweden Central, because that's where the trial had capacity after every UK region failed with SkuNotAvailable.

A few decisions that mattered:

The firewall starts closed. The network security group is created with no inbound rules, and one rule then allows RDP from my home IP only. An RDP port open to the internet gets brute-forced within minutes, and those failed logons would also have polluted the Security log my rules depend on.
Cost control. A daily auto-shutdown deallocates the VM. I learnt during the project that shutting down from inside Windows isn't the same thing: the VM shows as "Stopped" but is still allocated, and compute is still billed. Only deallocating releases it.
Realism. Azure's admin account is the built-in Administrator (RID 500), so its processes always get a full admin token and UAC never splits it. That made testing simpler but less realistic, and every README says so.
Telemetry: you can't detect what you don't log

I wrote a Sysmon config that logs only what my 15 rules need: all process creation, handles opened to LSASS, files created in Startup folders, and changes to Run keys and Defender settings. Everything else is off. I chose this over a large community config so that every Sysmon event in the lab has a known reason to exist. The trade-off is that it would miss behaviour I didn't plan for, so in production I'd start from a community config and tune it.

Enable-LabLogging.ps1 configures the rest: advanced audit policy with auditpol, command lines in 4688, PowerShell script block logging (4104), the Task Scheduler log and larger log sizes. Test-LabTelemetry.ps1 then performs harmless, reversible actions and proves that each of the 16 event types I need is actually recorded. All 16 passed before I wrote a single rule.

Collecting Security 4688 alongside Sysmon 1 looked redundant at first. It turned out to be one of the most useful decisions in the project, as I explain below.

I never commit raw .evtx files, because they contain host names, account names and, in logon events, my home IP address. Only individual, cleaned test events go into the repo.

How each detection was built

Every rule went through the same loop:

Pick one specific behaviour. "Suspicious command interpreter use" is too vague to detect well, so WTD-003 became "one cmd.exe command line that asks both who am I? and where am I?", which is typically the first thing an attacker or a web shell runs.
Check the ATT&CK ID against the ATT&CK data my tools validate with, not just against my plan.
Find out which events the behaviour really produces, in the lab. For scheduled tasks, I expected Sysmon process creation to be enough. The lab showed Security 4698 recorded all 8 test tasks with their full XML, while Sysmon 1 saw only 2, because Register-ScheduledTask works through WMI and starts no new process.
Write the Sigma rule, and check it with sigma check --fail-on-issues and chainsaw lint.
Write a simulation with true positives and look-alikes, and give everything it creates a WTDL-Test name, so nothing in the logs could be mistaken for real activity. Most simulations clean up in a finally block, so a failure halfway through can't leave a task, service or registry value behind.
Run it on the VM, export the logs and hunt them with Chainsaw on my Mac.
Save the matching events as test cases, run the tests, open a pull request, and let CI check everything again.
Document it, including what it can't detect, and update the development log.
Example: WTD-001, encoded PowerShell

Attackers often Base64-encode PowerShell commands with -EncodedCommand, so the command line is unreadable to an analyst and to keyword searches. PowerShell accepts any unambiguous abbreviation of the parameter (-e, -ec, -enc, -enco and so on), with either - or / in front.

The rule requires PowerShell, identified by Image or by OriginalFileName so a renamed copy is still caught, and one of those flags in the command line. The key decision was matching each flag with a space either side (' -e '). Without the spaces, -e would also match -ExecutionPolicy, which appears in a huge number of legitimate admin scripts. I tested exactly that as a look-alike, along with a plain -Command. The result was 4 of 4 encoded commands detected and 0 of 2 look-alikes. Script block logging also recorded the decoded commands, which is what an analyst would need when triaging the alert.

I documented what the rule misses rather than hiding it. Other dash characters are one example: Sigma's windash modifier handles them, but Chainsaw v2.13.1 doesn't support it, so I left them out rather than ship something I couldn't test.

How I tested

There are four kinds of check, and it took me a while to be precise about what each one proves:

Check	What it proves
sigma check --fail-on-issues	The rule is written correctly: valid structure, required fields, valid ATT&CK tags. By default it passes rules with best-practice issues, so I added the flag
chainsaw lint	Chainsaw can parse the rule
chainsaw hunt over lab logs	The rule catches the simulated attack in real Windows logs, and ignores the look-alikes
pytest	The rule still catches every saved true positive and ignores every saved true negative, after any change

The first two check that a rule is well written. The last two check that it catches the right things.

Regression tests

scripts/chainsaw_to_test_event.py turns each event from a Chainsaw hunt into a small JSON file, named after its log and record number so it can be traced back to the original. tests/test_rules.py converts each rule to SQL with pySigma's SQLite backend, loads each event into an in-memory table, and checks that every true_positive file matches and every true_negative file doesn't. A few details make it behave like Sigma rather than like SQL:

Sigma ignores case and SQL's = doesn't, so the columns use COLLATE NOCASE.
A field missing from an event counts as "no match", as in Sigma, instead of crashing the test.
Field names with spaces, such as Defender's New Value, are normalised the way a SIEM would normalise them on ingest.
Every detection must have at least one true positive, so an empty folder can't pass.

Before trusting the tests, I proved they could fail: I temporarily inverted WTD-001's logic and watched all six of its tests go red.

GitHub Actions installs the same pinned tool versions I use locally and runs sigma check, pytest and the ATT&CK coverage check. The job is a required status check on main, alongside rules that block direct pushes and force pushes.

Validation labels

Some behaviour can't be produced safely in a lab, so each README says exactly what kind of evidence it has:

Lab-validated: the real behaviour, made harmless, ran on my VM and the rule caught it.
Stand-in: something that produces the same event without the harm, such as opening and immediately closing a handle to LSASS.
Dataset-validated: a public recording of the real attack from OTRF Security-Datasets, documented with its URL, SHA-256 and licence.
Synthetic only: hand-made events in the real format, used once, by design, for WTD-014's "protection disabled" branch.

I also ran known gaps deliberately, so each limitation is measured rather than assumed. For example, WTD-011 doesn't detect copying the SAM file from a shadow copy with esentutl, and I confirmed that against a public dataset of exactly that.

Testing the dangerous techniques safely

My rules for the lab were: no real credential dumping, no disabling Defender or other security controls, and no persistence left behind. Those rules looked like obstacles for the credential access and defence impairment detections. In practice, working inside them led to better tests.

LSASS access (WTD-009). Sysmon logs event 10 at the moment a handle to LSASS is opened, before any memory is read. So my simulation opened a handle with memory-reading rights and closed it immediately. That's the same event, with no credentials touched. I then validated against OTRF's recording of real Mimikatz. The lab also corrected my predictions: Sysmon records the access rights granted, not the rights requested, and Windows adds some automatically, so a full-access request appeared as 0x1f3fff rather than the 0x1f0fff I'd expected.

Dump command lines (WTD-010). Defender's AMSI scan quarantined my first simulation script on its text alone, before anything ran. I could have disguised the script by building the sensitive words at run time, but that's evading a security control, so I didn't. Instead I typed the commands by hand, undisguised, against harmless targets: the real comsvcs.dll MiniDump command against a ping.exe I'd started for the purpose, and a renamed whoami.exe standing in for ProcDump. I kept those commands as a runbook.

Two log sources caught what one missed. Defender blocked the ProcDump-style commands at process start. Security 4688 recorded both attempts, and Sysmon 1 recorded neither. The same thing happened again with WTD-011. Blocked attempts are exactly the ones worth knowing about, so this is now a documented limitation for Sysmon-only deployments.

Anti-virus and detection rules miss different things. Defender blocked reg save HKLM\SAM, but missed reg save HKEY_LOCAL_MACHINE\SAM, which WTD-011 caught. It also blocked a harmless reg save of a time-zone key, which WTD-011 deliberately ignores. They're separate layers with different trade-offs, and it's worth testing both.

Defender exclusions (WTD-014). I seriously considered making an exception to my own rule and switching Defender off for this one test. I decided against it once I realised that adding an exclusion is itself the attack technique, and the more common form in real intrusions. It produces the exact event (5007) the rule is built on. So the simulation added two exclusions for things that don't exist, a made-up file extension and a folder that was never created, and removed them about five seconds later, with Defender protecting everything else throughout. The "protection disabled" branch, which would have meant actually disabling Defender, was checked only against synthetic events, and the README says so.

This rule also changed ATT&CK technique. My plan said T1562.001, but when I checked the ATT&CK v20.1 data that sigma check uses, T1562 no longer existed: "Disable or Modify Tools" is now T1685, under the new Defense Impairment tactic.

Lateral movement (WTD-015). The logon had to come from another machine, and my own RDP sessions carry my home IP, which I wasn't going to publish. So I checked the trial's vCPU quota, built a second VM on the same subnet, logged on from it over RDP and PowerShell remoting with a non-admin test account, and deleted the VM once the evidence was saved. All 7 logons were detected. The evidence only contains private 10.x addresses, and I scanned it for public IP addresses before committing it.

The false-positive baseline, and tuning WTD-009

Testing each rule against its own attack shows that the rules are correct. It doesn't show how noisy they are, which is the question a SOC lead actually asks. So once all 15 were validated, I ran Invoke-BaselineAdminActivity.ps1: 11 ordinary admin tasks chosen to resemble what the rules look for, plus one legitimate but alert-worthy task (a local account added to Remote Desktop Users). Then I left the VM running.

I'd planned about 24 hours, but didn't get back to it for four days. That turned out to be a better baseline, because it covered three Windows Update restarts and several overnight Defender scans. The export held 37,208 events across 96 hours. The full results are in the false-positive review.

11 rules: 0 alerts. That included WTD-014, which saw 63 routine Defender configuration changes and matched none of them.
WTD-012, WTD-013 and WTD-015: 5 alerts, all expected. Two were the planned test account, and three were my own RDP sessions.
WTD-009: 70 alerts, all genuine false positives.

LSASS was opened 5,224 times in those four days, and 70 of those opens used memory-reading access rights. 54 came from Defender, mostly during overnight scans, sometimes with 0x1010, the same mask real Mimikatz uses. The rest came from wininit.exe and csrss.exe at each restart, the Malicious Software Removal Tool, WMI, and netstat.exe. I traced the netstat hits to the Azure Guest Agent running netstat /a /b /o after each restart: the /b option looks up which program owns each connection, which means opening every process, LSASS included.

This disproved a claim in my own README, which said no legitimate process on the lab VM opened LSASS with memory-reading rights. That had been true for the few minutes I'd tested, but not over four days.

I weighed leaving the rule untouched and documenting a filter instead, because every exclusion is a blind spot. I decided to tune the rule itself, for three reasons:

Public SigmaHQ rules exclude Windows' own components with filter_main_* sections, and leave environment-specific exclusions to the people deploying them.
Around 17 false alerts a day from one idle server would make a high-severity rule useless in a real SOC. Alert fatigue hides real attacks too.
Re-validating was cheap: I only needed the tests and logs I already had, not the VM.

I excluded Defender, wininit.exe, csrss.exe and MRT.exe by full path. Defender's folder name includes its version number, which changes with updates, so that filter checks both the start of the path and the file name. A fake MsMpEng.exe anywhere else still alerts. I didn't filter on the access mask, because Defender and Mimikatz used the same one: only the source process tells them apart. I didn't exclude netstat.exe, because it's Azure-specific and worth a look on an ordinary server, or WMI, because attackers use it too. Both are documented as tuning advice.

After tuning, the original lab simulation still produced the same 3 detections, the real Mimikatz event still matched, and the baseline went from 70 WTD-009 alerts to 8. I added six of the baseline events as true negatives, so CI will fail if the filters ever stop working. In total the rules produced 13 alerts in 96 hours, 5 of them expected.

What went wrong, and what I learnt from it

I tested a protection, and it failed. I set up branch protection, then deliberately pushed a commit straight to main to prove it was blocked. It wasn't: the ruleset wasn't fully in force yet. That empty commit is still on main, because removing it would need the force push the ruleset now blocks. I now test a control after enabling it, rather than assuming it works.

"0 hits" doesn't mean "nothing matched". Chainsaw only matches fields listed in its mapping file, and silently returns nothing for the rest. WTD-005's rule used TaskContent, which the stock mapping doesn't include, so it returned 0 hits with no error. WTD-014 hit the same problem: Defender's field is New Value, with a space. I wrote make_chainsaw_mapping.py to patch a local copy of the mapping, and saved evidence of both results (0 hits before the patch, 5 after). The patched file isn't committed, because Chainsaw is GPL-3.0 and this repo is MIT.

Then I made the opposite mistake. The next day a quick check returned 0 hits again, and I spent several steps blaming the mapping. This time my test data was wrong: the value I was searching for was in the service's name, not its ImagePath. Before trusting a zero now, I check both that the tool can see the field and that the data contains the value.

My simulation detected itself. PowerShell logs every script it runs, including my WTD-002 simulation, which contained the words the rule looks for. I changed the script to build those words at run time, kept its own log entry as a real-world true negative, and noted in the README that the same trick is a genuine way to evade the rule.

An accidental paste looked like an intrusion. In the Windows console, right-click pastes. I right-clicked by accident, and the logs then showed my terminal's output being run line by line: mode.com started with the arguments LastWriteTime Length Name from a table header. I investigated it like a real incident before working out what had happened. I then changed every simulation to print commands with a leading #, so pasting them runs nothing.

A behaviour seen once isn't a rule. After WTD-012, I wrote that every new local account is added to the Users group. WTD-013, which created its account with a different command, showed that only net user /add does that. I corrected the README, the dev log and the script comments, and reused the real event as a labelled true negative.

Hidden output can hide a question. My WTD-012 script hung because net user /add asks a Y/N question for passwords over 14 characters, and I'd hidden its output to keep things tidy. I used the logs to confirm that no account had been created during the hung attempts, rather than assuming it.

ATT&CK changes between versions. Version 20 split Defense Evasion into Stealth and Defense Impairment, and retired T1562. My plan had been written against an older version. I now check every technique against the data my tools validate with.

Coverage numbers can quietly overclaim. The first version of my coverage script counted a technique under every tactic ATT&CK lists for it. That made WTD-015's T1078.003 claim Initial Access, which no rule really covers. Now a technique only counts under tactics the rule itself is tagged with, and anything else is listed separately as a supporting technique.

Known limitations
One quiet server. The baseline is a floor, not a forecast. Real estates have users, business applications and third-party agents. WTD-004 (no Office installed) and WTD-008 (nothing written to a Startup folder) had no baseline events to judge, so their false-positive rates are unknown.
No domain. There's no Active Directory, so no domain group changes (4728, 4756), no Kerberos-based lateral movement and no domain controller telemetry.
Lab protections were off. LSA protection and Defender Tamper Protection were both off on the VM. Whether Sysmon logs a refused LSASS open is untested.
Untested paths. PowerShell 7 (pwsh.exe) is in the rules but isn't installed on the VM. Lateral movement over SMB is untested, because I didn't open any firewall ports.
Toolchain limits. Chainsaw v2.13.1 doesn't support windash, 2 of conditions or correlation rules, so I designed around them. It also maps Sigma's Image field only to Sysmon's field, so the Image-based process creation rules weren't validated on 4688 in Chainsaw.
Admin token realism. All lab activity ran as the built-in Administrator, which doesn't reflect how most admins' sessions look.
What I'd do next
Convert the rules to KQL in CI with pySigma's Kusto backend, so they could be deployed straight into Microsoft Sentinel or Defender XDR.
Run Chainsaw in CI as well, using the patched mapping, so lab-style hunts happen on every pull request and not only locally.
A correlation rule for "account created, then added to Administrators within minutes" (WTD-012 plus WTD-013), once I'm using a backend that supports correlations.
Turn on LSA protection in the lab and see how WTD-009 behaves when LSASS refuses the open.
An end-to-end attack story that chains the simulations together (malicious document, encoded PowerShell, discovery, persistence, credential access) and shows the detections firing in order.
A small domain lab for Kerberos and DCSync detections.
Real data. A lab proves the rules are correct. Only a week of real production data, with permission, would show how much tuning they really need.
Where to look
To see	Look at
Every decision and mistake, in order	docs/development-log.md
The false-positive baseline and WTD-009 tuning	docs/false-positive-review.md
ATT&CK coverage, plus an ATT&CK Navigator layer	docs/attack-coverage.md
A detection, its tests and its write-up	detections/
Lab build, logging setup and simulations	lab/
Hunt output from each validation run	evidence/
The test harness and CI	tests/test_rules.py, .github/workflows/validate.yml