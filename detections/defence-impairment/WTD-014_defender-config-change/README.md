# WTD-014: Microsoft Defender Exclusion Added or Protection Disabled

| | |
| --- | --- |
| **Detection ID** | WTD-014 |
| **Rule file** | [`win_defender_exclusion_added_or_protection_disabled.yml`](win_defender_exclusion_added_or_protection_disabled.yml) |
| **ATT&CK** | Defense Impairment: [T1685 Disable or Modify Tools](https://attack.mitre.org/techniques/T1685/) |
| **Log source** | Sigma `windefend` service (Windows), Microsoft Defender Antivirus events 5007 and 5001 |
| **Severity** | High |
| **Sigma status** | `test` |
| **Validation status** | **Lab-validated on 10 December 2026 for added exclusions** (two short-lived, scoped exclusions, removed within seconds). **The "protection switched off" parts were not run**, by design (see Testing). They're checked against synthetic events only |

## Description

Alerts when Microsoft Defender Antivirus logs a configuration change that **weakens it**:

| Pattern | Event | What the rule looks for |
| --- | --- | --- |
| **Exclusion added** | 5007 "configuration has changed" | `New Value` contains `\Windows Defender\Exclusions\` (paths, extensions, processes, IP addresses; local or Group Policy) |
| **Protection setting switched off** | 5007 | `New Value` names a protection setting (`DisableRealtimeMonitoring`, `DisableBehaviorMonitoring`, `DisableIOAVProtection`, `DisableOnAccessProtection`, `DisableScriptScanning`, `DisableBlockAtFirstSeen`, `DisableAntiSpyware`, `DisableAntiVirus`) **and** ends with `= 0x1` |
| **Real-time protection disabled** | 5001 | Any |

**Defender logs these itself, whichever tool made the change:** PowerShell (`Add-MpPreference`, `Set-MpPreference`), the registry, Group Policy or the Windows Security app. So the rule doesn't depend on catching the command.

## Threat scenario

Before running tools that antivirus would block (credential dumpers, ransomware), attackers with admin rights often weaken Defender first:
- **An exclusion is quieter**: protection stays on, but the attacker's folder or file type is never scanned. For example, `Add-MpPreference -ExclusionPath C:\Users\Public`.
- **Switching protection off is louder** but more thorough: `Set-MpPreference -DisableRealtimeMonitoring $true`, or the equivalent Group Policy setting.

ATT&CK's T1685 page gives examples of both:
- BlackByte "adds .JS and .EXE extensions to the Microsoft Defender exclusion list";
- QakBot adds its own files to the exclusion list;
- PureCrypter runs `Set-MpPreference -ExclusionPath`;
- Maze and LazyWiper disabled real-time monitoring.

**ATT&CK note:** this project's plan listed this as T1562.001 (Impair Defenses: Disable or Modify Tools). In ATT&CK v20.1, T1562 no longer exists. "Disable or Modify Tools" is now **T1685**, under the new **Defense Impairment** tactic (TA0112). The related **T1564.012 File/Path Exclusions** (Stealth) is about *abusing exclusions that already exist*; its own page says that *adding* one belongs to Disable or Modify Tools.

## Required telemetry

| Source | Event | Prerequisite |
| --- | --- | --- |
| Microsoft-Windows-Windows Defender/Operational | 5007 (configuration changed), 5001 (real-time protection disabled) | Logged by default when Defender Antivirus is the active antivirus (`AMRunningMode: Normal`) |
| Sysmon (triage only) | 13 (registry value set) | The lab Sysmon config logs `\Windows Defender\Exclusions\` and Defender policy keys |

**Field name trap (fixed):** event 5007 calls its fields `Old Value` and `New Value`, **with a space**. Sigma rules use `NewValue`. Chainsaw v2.13.1's stock mapping points `NewValue` at a field without the space, so it **silently returns 0 hits**. Against this lab run it found 0, with the project mapping 2 (see Evidence). [`scripts/make_chainsaw_mapping.py`](../../../scripts/make_chainsaw_mapping.py) adds the correct entry. The project's test harness likewise removes spaces from field names, as a SIEM would when ingesting. Check the same thing in your own SIEM.

## Detection logic

- `selection_config_changed`: `EventID` 5007.
- `selection_exclusion_added`: `NewValue` contains `\Windows Defender\Exclusions\`.
- `selection_protection_setting` **and** `selection_switched_on`: `NewValue` names a protection setting **and** ends with `= 0x1` (on). Turning protection back on (`= 0x0`) doesn't match.
- `selection_realtime_disabled`: `EventID` 5001.
- `condition`: `(selection_config_changed and (selection_exclusion_added or (selection_protection_setting and selection_switched_on))) or selection_realtime_disabled`.

The rule reads `New Value` only. **Removing** an exclusion logs a 5007 with the exclusion in `Old Value` and an empty `New Value`, so removals don't alert. The lab confirmed this.

## Example activity

The lab's path exclusion (Defender 5007, record 762):

```
Product Name: Microsoft Defender Antivirus
Old Value:
New Value:    HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths\C:\lab\WTDL-Test-WTD-014-excluded = 0x0
```

Sysmon 13 records the same change, but with **`Image: ...\MsMpEng.exe`**: Defender writes its own registry keys. So Sysmon 13 doesn't show who asked for the change (see Triage guidance).

## Testing

### What was run, and what wasn't

This project's safety rules forbid disabling security controls. So the test was designed to stay inside them:

| Part of the rule | Tested how | Why |
| --- | --- | --- |
| Exclusion added | **In the lab, for real**: an exclusion for a made-up file extension (`wtdltest014`) and one for a made-up folder that was never created (`C:\lab\WTDL-Test-WTD-014-excluded`). Each was removed seconds later, and the script checked they were gone | Adding an exclusion is itself the attack technique, and it keeps protection on. Scoping it to something that doesn't exist means nothing real went unscanned |
| Protection setting switched off (5007) and 5001 | **Not run.** Checked only against synthetic events written in 5007's real format (pre-flight) | Running it would mean disabling Defender, which the project's safety rules forbid |

### Lab run

**Method:** [`lab/simulations/WTD-014.ps1`](../../../lab/simulations/WTD-014.ps1) ran on the lab VM (Windows Server 2025, Defender Antivirus active) on 10 December 2026. It reported Defender's status before and after without changing it:
- **before:** `RealTimeProtectionEnabled: True`, `IsTamperProtected: False`, `AMRunningMode: Normal`;
- **after:** identical.

The 5 minutes of logs were exported with [`lab/Export-LabLogs.ps1`](../../../lab/Export-LabLogs.ps1) and hunted with Chainsaw v2.13.1, using the project mapping from [`scripts/make_chainsaw_mapping.py`](../../../scripts/make_chainsaw_mapping.py).

| # | Case | Defender 5007 `New Value` (shortened) | Expected | Result |
| --- | --- | --- | --- | --- |
| 1 | True positive: `Add-MpPreference -ExclusionExtension wtdltest014` | `...\Exclusions\Extensions\wtdltest014 = 0x0` | Alert | **Alert** (record 760) |
| 2 | True positive: `Add-MpPreference -ExclusionPath C:\lab\WTDL-Test-WTD-014-excluded` | `...\Exclusions\Paths\C:\lab\WTDL-Test-WTD-014-excluded = 0x0` | Alert | **Alert** (record 762) |
| 3 | True negative: scan CPU limit 50 → 45 → 50 | `...\Scan\AvgCPULoadFactor = 0x2D`, then `0x32` | No alert | No alert (records 756, 757) |
| 4 | True negative: update check interval 0 → 8 → 0 hours | `...\SignatureUpdateInterval = 0x8`, then `0x0` | No alert | No alert (records 758, 759) |
| 5 | True negative: each exclusion removed | (empty; the exclusion is in `Old Value`) | No alert | No alert (records 761, 763) |

**Result:** 2 detections on 2 events, both added exclusions. None of the 6 other configuration changes matched.

- **How long the exclusions existed:** 6 seconds for the extension (records 760 to 761) and 5 seconds for the folder (762 to 763). Both were confirmed gone at the end.
- **Tamper Protection was off** on the lab VM (it's normally managed through Microsoft Defender for Endpoint, which the VM doesn't use). Where it's on, Defender can refuse some of these changes.

### Pre-flight on synthetic events (not lab-validated)

Run with the same pySigma harness as CI, on events written in 5007's real format:

| Synthetic event | Expected | Result |
| --- | --- | --- |
| `...\Real-Time Protection\DisableRealtimeMonitoring = 0x1` | Alert | Alert |
| Event 5001 | Alert | Alert |
| Policy exclusion `HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions\Paths\... = 0x0` | Alert | Alert |
| `...\DisableRealtimeMonitoring = 0x0` (switched back on) | No alert | No alert |
| A matching exclusion event, but in the Security log | No alert | No alert |

These show the rule's logic is right. They **don't** prove that Defender logs real disables in exactly this form. Synthetic events aren't stored in `tests/`, which holds only real events.

### Baseline: false positives in normal activity

The rule was also hunted over **every earlier lab export** (16 exports, 27 November to 10 December 2026). These contain about 40 configuration changes that Defender made by itself, such as start-up progress and notification state. **Result: 0 hits.**

**Evidence:**
- Lab hunt: [`evidence/WTD-014/chainsaw-hunt-2026-12-10.txt`](../../../evidence/WTD-014/chainsaw-hunt-2026-12-10.txt) and [`.json`](../../../evidence/WTD-014/chainsaw-hunt-2026-12-10.json)
- The same hunt with Chainsaw's stock mapping (0 hits): [`evidence/WTD-014/chainsaw-hunt-2026-12-10-stock-mapping.txt`](../../../evidence/WTD-014/chainsaw-hunt-2026-12-10-stock-mapping.txt)
- Baseline over earlier exports: [`evidence/WTD-014/chainsaw-baseline-earlier-exports-2026-12-10.txt`](../../../evidence/WTD-014/chainsaw-baseline-earlier-exports-2026-12-10.txt)
- Automated tests: 2 true positives and 6 true negatives (all real lab events) in [`tests/`](tests/), checked by `pytest` in CI.

## Expected false positives

- **Software vendors' recommended exclusions:** databases (SQL Server), backup agents, virtualisation hosts and build servers are often excluded on purpose. These usually arrive through Group Policy or Intune, in bursts.
- **Administrators** excluding a folder that Defender slows down or blocks.
- **Another antivirus product** taking over and switching Defender's protection off. In that case `AMRunningMode` changes to passive.

## Tuning recommendations

- **Raise to critical** for exclusions of broad or user-writable locations (`C:\`, `C:\Users\`, `C:\Users\Public`, `C:\Windows\Temp`, `C:\ProgramData`, `%TEMP%`), for executable or script extensions (`.exe`, `.dll`, `.ps1`, `.js`) or interpreters (`powershell.exe`, `rundll32.exe`), and for any real-time protection disable.
- **Exclude known, approved exclusions by exact value** (the full `New Value`), not by pattern. Review the approved list regularly.
- **Prefer central management:** if exclusions are only ever set by Group Policy or Intune, any local exclusion (under `HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\` rather than `\Policies\`) deserves attention.
- **Turn on Tamper Protection** where possible, and watch for Defender events showing that it blocked a change.

## Known limitations

- **Disables not lab-tested:** the "protection switched off" logic and 5001 were checked only on synthetic events, because the project doesn't disable security controls. Real disables might be logged differently on some versions.
- **Abusing existing exclusions** (T1564.012), such as dropping files in a folder that's already excluded, makes no configuration change, so this rule can't see it. Review your existing exclusions instead.
- **Blinding the log source:** an attacker who stops Defender's logging or clears its log (T1685.005) removes the events this rule relies on. The Defender service stopping should be monitored separately.
- **Other tamper methods** not covered: uninstalling or stopping Defender, changing `AMRunningMode` by installing another product, or editing Defender's settings offline.
- **Single host, no central management:** the false-positive rate where Group Policy or Intune manage exclusions is unknown.

## Triage guidance

1. **What changed?** Read `New Value`: which exclusion (path, extension, process) or which setting. Is it broad (`C:\`), user-writable or an executable type?
2. **Who changed it?** Event 5007 doesn't say, and Sysmon 13 shows Defender itself (`MsMpEng.exe`) writing the key. Look at the same second for:
   - PowerShell script block logging (4104) containing `Add-MpPreference` or `Set-MpPreference`;
   - process creation (Sysmon 1 or 4688) of `powershell.exe`, `reg.exe` or `gpupdate.exe`, and their parents.
3. **Local or policy?** A value under `\Policies\Microsoft\Windows Defender\` came from Group Policy or Intune. Check the change record.
4. **What happened next?** Look for new files or processes in the excluded location or with the excluded extension (Sysmon 1, 11), and for Defender detections (1116/1117) stopping just after.
5. **If unexpected:** remove the exclusion or turn protection back on, run a full scan, and treat the host as compromised: this usually comes just before the attacker's real tools.

## References

- [MITRE ATT&CK T1685: Disable or Modify Tools](https://attack.mitre.org/techniques/T1685/)
- [MITRE ATT&CK T1564.012: Hide Artifacts: File/Path Exclusions](https://attack.mitre.org/techniques/T1564/012/)
- [Microsoft Learn: Review event logs and error codes to troubleshoot issues with Microsoft Defender Antivirus](https://learn.microsoft.com/en-us/defender-endpoint/troubleshoot-microsoft-defender-antivirus) (events 5001 and 5007)
