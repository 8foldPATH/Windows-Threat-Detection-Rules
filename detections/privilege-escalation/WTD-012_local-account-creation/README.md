# WTD-012: Local User Account Created

| | |
| --- | --- |
| **Detection ID** | WTD-012 |
| **Rule file** | [`win_security_local_user_account_created.yml`](win_security_local_user_account_created.yml) |
| **ATT&CK** | Persistence: [T1136.001 Create Account: Local Account](https://attack.mitre.org/techniques/T1136/001/) |
| **Log source** | Sigma `security` service (Windows), Security Event ID 4720 |
| **Severity** | Medium |
| **Sigma status** | `test` |
| **Validation status** | **Lab-validated on 10 December 2026** (real test accounts, created and deleted) |

## Description

Alerts on **Security event 4720, "A user account was created"**. On a workstation or member server, that means a new **local** account. Machine accounts (names ending in `$`) are excluded.

It's level **medium** on its own. When the same account is then added to Administrators, WTD-013 fires too, and the pair together means **a new local administrator**: see Triage guidance.

## Threat scenario

An attacker who has gained admin rights on a host wants to **keep access** even if the stolen password is changed or the malware is removed. Creating their own local account is simple, and needs only built-in tools:

```
net user support_svc <password> /add
net localgroup administrators support_svc /add
```

The account can then be used over RDP or SMB (WTD-015). ATT&CK's T1136.001 page gives `net user /add` as the Windows example, and lists Kimsuky, APT3 and Wizard Spider among those creating accounts. Names are often chosen to blend in (`support`, `admin2`, `svc_backup`).

## Required telemetry

| Source | Event | Prerequisite |
| --- | --- | --- |
| Security | 4720 (A user account was created) | Audit policy "User Account Management" (success), set by [`lab/audit-policy/Enable-LabLogging.ps1`](../../../lab/audit-policy/Enable-LabLogging.ps1) |

The event is logged by Windows whatever tool creates the account (`net user`, PowerShell `New-LocalUser`, Computer Management, or an API call), so the rule doesn't depend on command lines.

## Detection logic

- `selection`: `EventID` is 4720 (pySigma's Windows pipeline also adds `Channel` = `Security`).
- `filter_machine_account`: `TargetUserName` ends with `$`.
- `condition`: `selection and not filter_machine_account`.

On a normal system, computer accounts are created with a different event (4741), so the filter is a safety net that costs nothing.

## Example activity

The lab's `net user ... /add` (Security 4720, record 14400, shortened):

```
TargetUserName:    WTDL-Test-WTD-012a
TargetDomainName:  wtdl-win01
TargetSid:         S-1-5-21-...-1002
SubjectUserName:   labadmin
SubjectLogonId:    0x857c7
UserAccountControl: %%2080 (Account Disabled), %%2082 ('Password Not Required'), %%2084 (Normal Account)
```

## Testing

**Method:** [`lab/simulations/WTD-012.ps1`](../../../lab/simulations/WTD-012.ps1) ran on the lab VM (Windows Server 2025, not domain-joined) on 10 December 2026. It:
1. created two **real** test accounts, one with `net user /add` and one with `New-LocalUser`, each with a random password that the script never printed or saved;
2. added one to Administrators;
3. disabled both;
4. deleted both, and confirmed they were gone.

The 15 minutes of logs were exported with [`lab/Export-LabLogs.ps1`](../../../lab/Export-LabLogs.ps1) and hunted with Chainsaw v2.13.1, using the project mapping from [`scripts/make_chainsaw_mapping.py`](../../../scripts/make_chainsaw_mapping.py).

| # | Case | Event | Expected | Result |
| --- | --- | --- | --- | --- |
| 1 | True positive: `net user WTDL-Test-WTD-012a <password> /add` | 4720, record 14400 | Alert | **Alert** |
| 2 | True positive: `New-LocalUser WTDL-Test-WTD-012b` | 4720, record 14406 | Alert | **Alert** |
| – | True negative: account enabled | 4722, record 14401 | No alert | No alert |
| – | True negative: password reset | 4724, record 14403 | No alert | No alert |
| – | True negative: account changed | 4738, record 14402 | No alert | No alert |
| – | True negative: added to Administrators | 4732, record 14413 | No alert (WTD-013's job) | No alert |
| – | True negative: account disabled | 4725, record 14414 | No alert | No alert |
| – | True negative: removed from Administrators | 4733, record 14420 | No alert | No alert |
| – | True negative: account deleted | 4726, record 14423 | No alert | No alert |

**Result:** 2 detections on 2 events, both account creations. None of the 17 other account and group events in the same run matched.

Notes:
- **A script bug, fixed before the evidence run.** The first version used a 28-character password. Over 14 characters, `net user /add` stops to ask a Y/N question, which the script's captured output hid, so it seemed to hang. Three attempts were cancelled with Ctrl+C. The logs show their `net user` commands but **no 4720**: the account isn't created until the question is answered. The password was cut to 14 characters, and the successful run used the fixed script.
- **Windows' automatic group changes:** every new local account is put in its hidden primary group "None" (4728, records 14399 and 14405). `net user /add` also adds it to the **Users** group (4732, record 14404), but `New-LocalUser` doesn't. (Corrected in PR #23: this note first said every new account is added to Users.) WTD-013 uses the Users event as a true negative.
- **The password is on the command line:** `net user <name> <password> /add` puts the password in the process command line, so Sysmon 1 and Security 4688 record it. Those events aren't committed. For analysts this is a finding in itself: search process-creation logs for `net user` with `/add` to recover what an attacker set.

**Evidence:**
- Hunt: [`evidence/WTD-012/chainsaw-hunt-2026-12-10.txt`](../../../evidence/WTD-012/chainsaw-hunt-2026-12-10.txt) and [`.json`](../../../evidence/WTD-012/chainsaw-hunt-2026-12-10.json)
- Automated tests: 2 true positives and 7 true negatives (one of each other event type) in [`tests/`](tests/), checked by `pytest` in CI.

## Expected false positives

- **Administrators and helpdesk staff** creating local accounts for support, kiosks or shared machines.
- **Software installers and agents** that create local service accounts (for example some database, backup and monitoring products).
- **Builds and provisioning** (new servers, golden images, configuration management).
- On **domain controllers**, every new domain account logs 4720, so this rule would be very noisy there (see Known limitations).

## Tuning recommendations

- **Raise to high** when WTD-013 fires for the same `TargetSid` within an hour (new local admin), when the creating process is a script host or a remote session, or when it happens outside change windows.
- **Exclude known provisioning** by the creating account (`SubjectUserName`, for example a deployment service account) and expected account names, never by host alone.
- **Scope it:** apply it to workstations and member servers. On domain controllers, use a separate rule for new domain accounts in privileged groups.
- **Alert on the command line too, as a fallback:** Sysmon 1 `net.exe`/`net1.exe` with `user` and `/add` catches the attempt even where account auditing is off.

## Known limitations

- **Domain controllers:** 4720 also logs new domain accounts (T1136.002), so the rule isn't limited to local accounts on a DC. The lab VM isn't domain-joined, so this wasn't tested.
- **Enabling an existing account:** re-enabling a disabled account (for example the built-in Guest or Administrator) logs 4722, not 4720. ATT&CK lists APT3 "creating or enabling" accounts. It isn't covered here.
- **Audit policy dependency:** an attacker with admin rights can turn auditing off first. That logs event 4719 ("System audit policy was changed"), which isn't covered by this project.
- **Single host, single test:** the false-positive rate on a real estate is unknown.

## Triage guidance

1. **Who created it?** `SubjectUserName` and `SubjectLogonId`. Use the logon ID to find the logon (4624) and the process (Sysmon 1 or 4688 around the same time), for example `net.exe` from PowerShell, or a remote session.
2. **What is it called, and what happened next?** Look for 4732 (added to Administrators or Remote Desktop Users; WTD-013), 4722/4724 (enabled, password set) and later logons by the new account (4624; WTD-015).
3. **Don't be misled by the flags:** 4720 always shows the new account as disabled with "password not required", because Windows creates it that way and then enables it and sets the password in the same second (4722 and 4724).
4. **Check the command line:** if `net user` was used, the password is in the 4688 or Sysmon 1 command line, which shows what the attacker can log on with.
5. **If unexpected:** disable the account (don't delete it yet, as it's evidence), check every host for the same account name, and investigate how the creator got admin rights.

## References

- [MITRE ATT&CK T1136.001: Create Account: Local Account](https://attack.mitre.org/techniques/T1136/001/)
- [Microsoft Learn: 4720(S) A user account was created](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4720)
