# WTD-013: Member Added to a Privileged Local Group

| | |
| --- | --- |
| **Detection ID** | WTD-013 |
| **Rule file** | [`win_security_member_added_privileged_local_group.yml`](win_security_member_added_privileged_local_group.yml) |
| **ATT&CK** | Persistence, Privilege Escalation: [T1098.007 Account Manipulation: Additional Local or Domain Groups](https://attack.mitre.org/techniques/T1098/007/) |
| **Log source** | Sigma `security` service (Windows), Security Event ID 4732 |
| **Severity** | High |
| **Sigma status** | `test` |
| **Validation status** | **Lab-validated on 10 December 2026** (a real, disabled test account added to groups, then removed and deleted) |

## Description

Alerts on **Security event 4732, "A member was added to a security-enabled local group"**, when the group is one of these privileged built-in groups:

| Group | SID | Why it matters |
| --- | --- | --- |
| Administrators | `S-1-5-32-544` | Full control of the machine |
| Remote Desktop Users | `S-1-5-32-555` | Can log on over RDP (WTD-015) |
| Backup Operators | `S-1-5-32-551` | Can read any file, including the SAM and SECURITY hives (WTD-011) |
| Remote Management Users | `S-1-5-32-580` | Can use PowerShell remoting (WinRM) |
| Hyper-V Administrators | `S-1-5-32-578` | Control of virtual machines and their disks |
| Account, Server and Print Operators | `S-1-5-32-548`, `-549`, `-550` | Powerful on domain controllers |

Groups are matched by **SID** (security identifier), not by name. Built-in group SIDs are the same on every Windows machine in every language, while names are translated (for example "Administrateurs" in French).

## Threat scenario

After creating an account (WTD-012) or stealing one, an attacker adds it to a privileged group to **gain or keep rights**:

```
net localgroup administrators support_svc /add
net localgroup "Remote Desktop Users" support_svc /add
```

Adding to Remote Desktop Users is quieter than Administrators, but it's enough for remote access. ATT&CK's T1098.007 page mentions both groups. Magic Hound added an account called `DefaultAccount` to Administrators and Remote Desktop Users, and APT3, APT41 and Kimsuky are among the others listed.

## Required telemetry

| Source | Event | Prerequisite |
| --- | --- | --- |
| Security | 4732 (A member was added to a security-enabled local group) | Audit policy "Security Group Management" (success), set by [`lab/audit-policy/Enable-LabLogging.ps1`](../../../lab/audit-policy/Enable-LabLogging.ps1) |

Like 4720, it's logged whatever tool makes the change (`net localgroup`, `Add-LocalGroupMember`, Computer Management, Group Policy or an API call).

## Detection logic

- `selection`: `EventID` is 4732 **and** `TargetSid` (the group) is one of the eight SIDs above. pySigma's Windows pipeline also adds `Channel` = `Security`.
- `condition`: `selection`.

SIDs are compared exactly, so a longer SID that merely starts with `S-1-5-32-544` doesn't match. The pre-flight checked this.

## Example activity

The lab's `net localgroup Administrators WTDL-Test-WTD-013 /add` (Security 4732, record 14512, shortened):

```
TargetUserName:   Administrators
TargetDomainName: Builtin
TargetSid:        S-1-5-32-544
MemberSid:        S-1-5-21-...-1004
MemberName:       -
SubjectUserName:  labadmin
SubjectLogonId:   0x857c7
```

`MemberName` is `-` for local accounts, so the member has to be identified from `MemberSid`, for example by finding the 4720 with the same `TargetSid`.

## Testing

**Method:** [`lab/simulations/WTD-013.ps1`](../../../lab/simulations/WTD-013.ps1) ran on the lab VM (Windows Server 2025, not domain-joined) on 10 December 2026. It:
1. created a **disabled** test account (random password, never printed) and a custom test group;
2. added the account to three privileged groups and to the custom group;
3. removed every membership, deleted the account and the group, and confirmed they were gone.

The 5 minutes of logs were exported with [`lab/Export-LabLogs.ps1`](../../../lab/Export-LabLogs.ps1) and hunted with Chainsaw v2.13.1, using the project mapping from [`scripts/make_chainsaw_mapping.py`](../../../scripts/make_chainsaw_mapping.py).

| # | Case | Event | Expected | Result |
| --- | --- | --- | --- | --- |
| 1 | True positive: `net localgroup Administrators ... /add` | 4732, record 14512 (`S-1-5-32-544`) | Alert | **Alert** |
| 2 | True positive: `Add-LocalGroupMember` Remote Desktop Users | 4732, record 14513 (`S-1-5-32-555`) | Alert | **Alert** |
| 3 | True positive: `Add-LocalGroupMember` Backup Operators | 4732, record 14514 (`S-1-5-32-551`) | Alert | **Alert** |
| 4 | True negative: added to custom group `WTDL-Test-WTD-013-Group` | 4732, record 14516 | No alert | No alert |
| – | True negative: removed from Administrators | 4733, record 14517 | No alert | No alert |
| – | True negative: automatic primary group "None" (`-513`) | 4728, record 14498 | No alert | No alert |
| – | True negative: account created | 4720, record 14499 | No alert | No alert |
| – | True negative: added to **Users** (from the WTD-012 run, export `20261210-211451`) | 4732, record 14404 (`S-1-5-32-545`) | No alert | No alert |

**Result:** 3 detections on 3 events, all three privileged additions. None of the other 18 account and group events in the run matched. These include the custom-group addition, the four removals, the primary-group events and the account and group creation and deletion.

**A prediction corrected by the lab:** I expected Windows to add every new account to **Users** with a 4732. It didn't here. Every new account gets a **4728** for its hidden primary group "None" (SID ending `-513`), but only `net user /add` also adds it to Users. This script used `New-LocalUser`, which doesn't. So the Users true negative is the real event from WTD-012's `net user` run (record 14404), reused and labelled above. The WTD-012 README's note was corrected in this PR.

**Evidence:**
- Hunt: [`evidence/WTD-013/chainsaw-hunt-2026-12-10.txt`](../../../evidence/WTD-013/chainsaw-hunt-2026-12-10.txt) and [`.json`](../../../evidence/WTD-013/chainsaw-hunt-2026-12-10.json)
- Automated tests: 3 true positives and 5 true negatives in [`tests/`](tests/), checked by `pytest` in CI.

## Expected false positives

- **Approved admin changes:** IT granting local admin or RDP access to a person or a support account.
- **Builds and configuration management** (Group Policy "Restricted Groups", Intune, Ansible) adding accounts or groups on every machine, often in bursts.
- **Software installers** adding a service account to Backup Operators or similar.

None appeared in the lab.

## Tuning recommendations

- **Raise to critical** when the member was created minutes earlier (WTD-012, same SID), when the change is made by an unusual account or from a remote session, or outside change windows.
- **Exclude known automation** by the `SubjectUserName` (for example the account that Group Policy or Intune changes run as), not by group.
- **Compare against a baseline** of each group's membership: a new member that isn't in the approved list is what matters.
- **Adjust the group list:** drop groups that don't exist in your estate (Hyper-V Administrators), or add others that are sensitive locally (for example `S-1-5-32-562` Distributed COM Users or `S-1-5-32-573` Event Log Readers).

## Known limitations

- **Domain groups:** adding to Domain Admins, Enterprise Admins or similar logs **4728** (global groups) or **4756** (universal groups) on domain controllers, not 4732. The lab has no domain, so these weren't tested or included.
- **Nested groups:** adding a *group* that contains the attacker (rather than the attacker's account) to Administrators fires the rule, but adding the attacker to that inner group later doesn't.
- **Other ways to gain admin rights:** user rights (for example `SeDebugPrivilege` through Group Policy), service permissions or scheduled tasks give power without a group change.
- **Audit policy dependency:** an attacker can turn auditing off first (event 4719, not covered here).
- **Single host:** the false-positive rate on a real estate is unknown.

## Triage guidance

1. **Who was added, to what, by whom?** `MemberSid` (resolve it with the matching 4720, or `Get-LocalUser -SID` on the host), `TargetUserName`/`TargetSid` and `SubjectUserName`.
2. **Is the member new?** A 4720 for the same SID shortly before (WTD-012) means a **new local administrator**, the classic persistence pattern.
3. **How was it done?** Use `SubjectLogonId` to find the logon (4624) and the process (Sysmon 1 or 4688: `net.exe`/`net1.exe`, PowerShell, a remote session).
4. **What did the account do next?** Logons as the member (4624, especially type 10 for RDP or type 3; WTD-015), and any further group changes.
5. **If unexpected:** remove the membership, disable the account (keep it as evidence), check other hosts for the same change, and investigate how the person making the change got admin rights.

## References

- [MITRE ATT&CK T1098.007: Account Manipulation: Additional Local or Domain Groups](https://attack.mitre.org/techniques/T1098/007/)
- [Microsoft Learn: 4732(S) A member was added to a security-enabled local group](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4732)
- [Microsoft Learn: Security identifiers (well-known SIDs)](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/understand-security-identifiers)
