# False-positive review

How noisy are the 15 rules on a normal Windows server? Each rule was validated against its own attack and a few hand-made look-alikes, which shows the rules are *correct*. This review answers a different question: **what would they have alerted on during ordinary days?**

## Method

| | |
| --- | --- |
| **Machine** | Lab VM `wtdl-win01`: Windows Server 2025 (build 26100), Azure, built-in Sysmon with the [project config](../lab/sysmon/sysmon-config.xml), audit policy from [`Enable-LabLogging.ps1`](../lab/audit-policy/Enable-LabLogging.ps1) |
| **Window** | 11 December 2026 15:01 UTC to 15 December 2026 15:17 UTC (**about 96 hours**) |
| **Activity** | 1. [`Invoke-BaselineAdminActivity.ps1`](../lab/baseline/Invoke-BaselineAdminActivity.ps1) on 11 December, 15:20 to 15:25 UTC: 11 quiet admin tasks chosen to *resemble* what the rules look for (PowerShell administration, a web download that isn't run, single discovery commands, a scheduled task, a service, a Run key, `reg save` of an ordinary key, looking at LSASS, a Defender update and scan, Windows Update and `gpupdate`, installing and removing a Windows feature), plus one legitimate but alert-worthy task (a local account added to Remote Desktop Users, then removed).<br>2. Then four days of normal background activity with nobody logged on: Defender scans, Windows Update (including **three restarts**, on 12 and 13 December), the Azure Guest Agent and scheduled maintenance. |
| **Hunt** | All 15 rules with Chainsaw v2.13.1 and the project mapping ([`scripts/make_chainsaw_mapping.py`](../scripts/make_chainsaw_mapping.py)) |
| **Evidence** | [`evidence/baseline/`](../evidence/baseline/): hit summaries before and after tuning. Public IP addresses are masked, and raw hunt output isn't committed (it contains the analyst's own Remote Desktop logons). |

**Events in the window:** 37,208 in total (Sysmon 11,229; Security 18,607; Task Scheduler 4,392; System 2,532; Defender 292; PowerShell 156).

**Limits of this baseline:** it's one idle server, with no users, no business applications and no third-party security software, for four days. Real estates are far noisier. Treat these numbers as a floor, not a forecast.

## Results

| Rule | Events looked at | Hits before tuning | Hits after tuning | Verdict |
| --- | --- | --- | --- | --- |
| WTD-001 Encoded PowerShell | 5,960 Sysmon 1 | 0 | 0 | Quiet |
| WTD-002 PowerShell download cradle | 139 PowerShell 4104 | 0 | 0 | Quiet (the download that wasn't run didn't alert) |
| WTD-003 cmd.exe discovery chain | 5,960 Sysmon 1 | 0 | 0 | Quiet (single discovery commands didn't alert) |
| WTD-004 Office or script host starts a shell | 5,960 Sysmon 1 | 0 | 0 | Quiet (no Office on the VM, so weak evidence) |
| WTD-005 Scheduled task creation | 4 Security 4698 | 0 | 0 | Quiet (Windows' and the admin script's tasks didn't alert) |
| WTD-006 Service installation | 2 System 7045 | 0 | 0 | Quiet (the Program Files service didn't alert) |
| WTD-007 Run key value | 2 Sysmon 13 | 0 | 0 | Quiet |
| WTD-008 Startup folder file | 0 Sysmon 11 | 0 | 0 | No events to judge: nothing was written to a Startup folder or as a `.dmp` |
| **WTD-009 LSASS memory access** | **5,224 Sysmon 10** | **70** | **8** | **Noisy: tuned** (below) |
| WTD-010 LSASS dump command line | 5,960 Sysmon 1, 5,963 Security 4688 | 0 | 0 | Quiet (`Get-Process lsass` and `tasklist` didn't alert) |
| WTD-011 SAM/SECURITY hive saved | 5,960 Sysmon 1, 5,963 Security 4688 | 0 | 0 | Quiet (`reg save` of an ordinary key didn't alert) |
| WTD-012 Local user account created | 1 Security 4720 | 1 | 1 | Correct: the planned test account |
| WTD-013 Member added to a privileged group | 1 Security 4732 | 1 | 1 | Correct: the planned test account added to Remote Desktop Users |
| WTD-014 Defender exclusion or protection disabled | 63 Defender 5007 | 0 | 0 | Quiet: 63 routine Defender configuration changes (updates, scans) and none matched |
| WTD-015 Remote logon (RDP or NTLM) | 694 Security 4624 | 3 | 3 | Correct: the analyst's own Remote Desktop sessions (11 and 15 December) |
| **Total** | | **75** | **13** | |

**Alert volume after tuning:** 13 alerts in 96 hours. 5 were expected: the planned account test (2) and the analyst's own logons (3). That leaves 8 genuine false positives, all from WTD-009, or about 2 a day.

## WTD-009: what was noisy, and how it was tuned

WTD-009's README had said: "On the lab VM, no legitimate process opened LSASS with memory-reading rights." That was based on windows of a few minutes. Over four days it wasn't true. LSASS was opened 5,224 times; 5,154 used masks that can't read memory and didn't match. The other 70 came from:

| Source process | Hits | Masks | When | Decision |
| --- | --- | --- | --- | --- |
| `MsMpEng.exe` (Microsoft Defender), `C:\ProgramData\Microsoft\Windows Defender\Platform\<version>\` | 54 | `0x1010`, `0x1410`, `0x1418` | Mostly overnight, 02:00 to 04:00 UTC (after Windows Update and during scheduled scans), and 5 while the admin script was running | **Excluded in the rule**, by folder and file name |
| `wininit.exe` and `csrss.exe`, `C:\Windows\System32\` | 6 | `0x1fffff` | At each of the three restarts | **Excluded in the rule**, by full path |
| `MRT.exe` (Malicious Software Removal Tool), `C:\Windows\System32\` | 2 | `0x1410`, `0x1418` | 14 December 03:00, after Windows Update | **Excluded in the rule**, by full path |
| `netstat.exe`, started by the Azure Guest Agent (`WaAppAgent.exe`) as `netstat /a /b /o` | 6 | `0x1410` | Shortly after each restart | **Not excluded**: tuning advice only |
| `wmiprvse.exe` (WMI provider host) | 2 | `0x1410` | 11 December 15:20 (during the admin script) and 15 December 06:03 | **Not excluded**: tuning advice only |

**Why these exclusions are in the rule:**
- They're Windows' own components, present on every Windows machine, so leaving them in would make every deployment noisy in the same way. Public Sigma rules handle this the same way, with `filter_main_*` sections.
- About 17 false alerts a day from one idle server would make a `high` rule unusable in a real SOC. Alert fatigue hides real attacks too.
- **Filtering on the access mask wouldn't work:** Defender used `0x1010`, the same mask as real Mimikatz in the OTRF dataset. The source process is the only safe thing to filter on.

**Why the others stay:**
- `netstat /b` reads LSASS because it looks up which program owns each connection. Here, the Azure Guest Agent ran it. That's specific to Azure VMs. On an ordinary server, it should be investigated, so exclude it only where it's known, for example `netstat.exe` whose parent is `WaAppAgent.exe` (that needs a correlation, not a single-event rule).
- WMI is a common attacker tool. Two hits in four days is a small price.

**What the exclusions cost:** an attacker who can run code *inside* Defender, `wininit.exe` or `csrss.exe` (process injection), or replace those files, isn't detected by this rule. All of these need administrator or SYSTEM rights, and the files and folders are protected by Windows and by Defender's tamper protection. A fake `MsMpEng.exe` anywhere else still alerts, because the filter checks the folder as well as the name. This is recorded in WTD-009's Known limitations.

**Re-validation after tuning:**
- The original lab test export (10 December) still produces the same 3 true-positive alerts (records 4946, 4947 and 4948): [`evidence/WTD-009/chainsaw-hunt-2026-12-15-retest-after-tuning.txt`](../evidence/WTD-009/chainsaw-hunt-2026-12-15-retest-after-tuning.txt).
- The OTRF Mimikatz event (record 725757) still matches in `pytest`.
- Six of the baseline events (Defender with `0x1010`, `0x1410` and `0x1418`; `wininit.exe`; `csrss.exe`; `MRT.exe`) were added as true negatives, so CI fails if the filters ever stop working.
- `sigma check` (0 errors, 0 issues) and `chainsaw lint` pass.

## Lessons for tuning in a real environment

1. **Short test windows hide routine noise.** Scheduled scans, restarts and update tools run overnight or after reboots, so a few minutes of testing never saw them. A baseline needs to cover at least a few days, including a patch cycle.
2. **Exclude by full path, never by file name alone,** and check the path really is protected. Defender's folder name contains its version number, so the filter uses "starts with the platform folder" and "ends with `\MsMpEng.exe`".
3. **Cloud agents are part of the environment.** The Azure Guest Agent produced 6 of the 70 hits. On-premises servers won't have it, but they will have their own monitoring agents.
4. **"Expected" alerts are still alerts.** WTD-012, WTD-013 and WTD-015 fired on legitimate admin work, as designed. In production, they're tuned by context: a change ticket, a known admin workstation or a jump host, not by weakening the rule.
5. **Rules with no events to judge aren't proven quiet.** WTD-004 (no Office) and WTD-008 (no Startup-folder writes) had nothing to fire on. Their false-positive rate stays unknown.
