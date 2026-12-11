# WTD-015: Remote Logon by RDP or NTLM Network Logon From Another Host

| | |
| --- | --- |
| **Detection ID** | WTD-015 |
| **Rule file** | [`win_security_remote_logon_rdp_or_ntlm_network.yml`](win_security_remote_logon_rdp_or_ntlm_network.yml) |
| **ATT&CK** | Lateral Movement: [T1021.001 Remote Services: Remote Desktop Protocol](https://attack.mitre.org/techniques/T1021/001/), [T1021.006 Remote Services: Windows Remote Management](https://attack.mitre.org/techniques/T1021/006/); [T1078.003 Valid Accounts: Local Accounts](https://attack.mitre.org/techniques/T1078/003/) |
| **Log source** | Sigma `security` service (Windows), Security Event ID 4624 |
| **Severity** | Medium |
| **Sigma status** | `test` |
| **Validation status** | **Lab-validated on 11 December 2026** with a second VM (`wtdl-win02`, 10.0.0.5) logging on to `wtdl-win01` (10.0.0.4) over Remote Desktop and PowerShell remoting |

## Description

Alerts on a **successful logon (4624) that came from another computer**, in either of two ways:

| Pattern | Logon type | Typical source |
| --- | --- | --- |
| **Remote Desktop** | 10 (`RemoteInteractive`) | `mstsc`, RDP tools |
| **NTLM network logon** | 3 (`Network`) with `AuthenticationPackageName` = `NTLM` | PowerShell remoting, file shares (SMB), PsExec-style tools, and RDP's own password check before the desktop opens (Network Level Authentication) |

It ignores logons from the machine itself (`IpAddress` of `-`, `127.0.0.1` or `::1`), anonymous logons and computer accounts (names ending in `$`).

**Background: logon types.** Every 4624 has a `LogonType`:
- 2: at the keyboard;
- 3: over the network;
- 5: a service starting;
- 7: unlocking the screen;
- 10: Remote Desktop.

Types 3 and 10 from another IP are what lateral movement looks like on the target.

## Threat scenario

After taking over one machine and stealing a password or hash, an attacker **logs on to the next machine** with it. Remote Desktop gives them a desktop, and PowerShell remoting (WinRM), file shares and service-creation tools give them commands. ATT&CK lists RDP (T1021.001) and WinRM (T1021.006) under Lateral Movement. Using a real account's credentials is T1078 Valid Accounts. Local accounts (T1078.003) are a favourite target, because the same local administrator password is often reused across many machines.

**Why NTLM:** in an Active Directory domain, normal network logons between domain machines use Kerberos. NTLM network logons from workstations are much rarer, and they're what local accounts, pass-the-hash tools and connections by IP address produce. So `type 3 + NTLM + another IP` is a useful filter. On a standalone or workgroup machine, like this lab, every network logon is NTLM.

## Required telemetry

| Source | Event | Prerequisite |
| --- | --- | --- |
| Security | 4624 (An account was successfully logged on) | Audit policy "Logon" (success), set by [`lab/audit-policy/Enable-LabLogging.ps1`](../../../lab/audit-policy/Enable-LabLogging.ps1) |
| Security (triage) | 4625 (failed logon), 4634/4647 (logoff), 4778/4779 (RDP session reconnected/disconnected) | "Logon", "Logoff" and "Other Logon/Logoff Events" auditing |

## Detection logic

- `selection_rdp`: `EventID` 4624 and `LogonType` 10.
- `selection_ntlm_network`: `EventID` 4624, `LogonType` 3, `AuthenticationPackageName` `NTLM`.
- `filter_local_source`: `IpAddress` is `-`, `127.0.0.1` or `::1`.
- `filter_anonymous`: `TargetUserName` is `ANONYMOUS LOGON`.
- `filter_machine_account`: `TargetUserName` ends with `$`.
- `condition`: `(selection_rdp or selection_ntlm_network) and not 1 of filter_*`.

## Example activity

PowerShell remoting from `wtdl-win02` to `wtdl-win01` (Security 4624, record 16879, shortened):

```
LogonType:                 3
TargetUserName:            WTDL-Test-WTD-015
TargetDomainName:          wtdl-win01
AuthenticationPackageName: NTLM
LogonProcessName:          NtLmSsp
LmPackageName:             NTLM V2
KeyLength:                 128
WorkstationName:           wtdl-win02
IpAddress:                 10.0.0.5
```

## Testing

**Method:** this is the only detection that needs a second machine, because the logon has to come from another IP address.
- **`wtdl-win02`**, the "attacker's" machine: a temporary Windows Server 2025 VM on the same private Azure network, built with [`lab/azure/deploy-win02.sh`](../../../lab/azure/deploy-win02.sh). Remote Desktop to it is allowed only from the analyst's home IP, like `wtdl-win01`.
- **Why not use the analyst's own connections?** Remote Desktop sessions from home are real remote logons, but they record the analyst's **home IP address**, which must not be published. Logons from `wtdl-win02` carry a private address (10.0.0.5).

On 11 December 2026:
1. **`wtdl-win01`:** [`lab/simulations/WTD-015.ps1 -Action Setup`](../../../lab/simulations/WTD-015.ps1) created `WTDL-Test-WTD-015`, a normal (non-admin) local account with a throwaway password typed in by the analyst. It was added to Remote Desktop Users and Remote Management Users, which also fires WTD-013.
2. **`wtdl-win02`:** the steps in [`lab/simulations/WTD-015.md`](../../../lab/simulations/WTD-015.md), typed by hand: PowerShell remoting and Remote Desktop to 10.0.0.4 as that account, plus a failed logon.
3. **`wtdl-win01`:** `-Action Cleanup` signed the account out and deleted it and its profile.

File sharing (port 445) between the VMs is blocked by `wtdl-win01`'s Windows Firewall. **No firewall ports were opened**, so PowerShell remoting (port 5985, already allowed from the local subnet) was used for the network logon.

The test ran twice (exports `20261211-134907` and `20261211-135738`). In the first run, the remoting steps used the wrong username (`wtdl-win02\labadmin2`, the attacker machine's own account). The logs show this as 4625 failed logons with sub-status `0xc0000064` ("no such user"). The remoting step was repeated with the right username. The second export overlaps the first, so it repeats run 1's three hits. Unique results:

| # | Case | Event | Expected | Result |
| --- | --- | --- | --- | --- |
| 1 | True positive: Remote Desktop logon from 10.0.0.5 | 4624 type 10, `Negotiate`, record 16149 | Alert | **Alert** |
| 2 | True positive: Remote Desktop's password check (NLA) from 10.0.0.5 | 4624 type 3, NTLM, records 16082 and 16086 (two `mstsc` attempts) | Alert | **Alert** |
| 3 | True positive: PowerShell remoting from 10.0.0.5 | 4624 type 3, NTLM, records 16879, 16884, 16887 and 16893 (remoting opens several connections) | Alert | **Alert** |
| 4 | True negative: PowerShell remoting from `wtdl-win01` to itself | 4624 type 3, NTLM, `IpAddress` `::1`, record 16872 | No alert | No alert |
| 5 | True negative: failed logons from 10.0.0.5 (wrong username) | 4625, records 16058 to 16066 | No alert | No alert |
| – | True negative: Windows' own logons (services, desktop window manager) | 4624 type 5 `SYSTEM` (e.g. record 16068), type 2 `DWM-3` (record 16106) | No alert | No alert |
| – | True negative: logoff | 4634 type 3, record 16891 | No alert | No alert |

**Result:** 7 detections on 7 unique events, all logons from `wtdl-win02`. Nothing else in either export matched.

Notes:
- **The "host process" error:** for the new, non-admin test account, PowerShell remoting accepted the password, logged the 4624, and then failed to start the remote session ("could not launch a host process"). The **logon** is what the rule detects, so this doesn't affect the result. Real attackers usually use an administrator account.
- **WTD-013 fired too:** adding the test account to Remote Desktop Users and Remote Management Users matched WTD-013 (records 16019/16020 in run 1, 16868/16869 in run 2), as a real attacker's preparation would. See [`evidence/WTD-015/wtd013-cross-check-2026-12-11.txt`](../../../evidence/WTD-015/wtd013-cross-check-2026-12-11.txt).

### Baseline: the analyst's own connections

The rule was also hunted over every earlier lab export (18 exports, 27 November to 10 December 2026). It matched only **the analyst's own Remote Desktop connections from home**: 10 hits (9 unique events, because two exports overlap), all as `labadmin`, type 10 or RDP's type 3 password check. These are real remote logons, so they're correct detections and show what everyday administrator activity looks like to this rule. No Windows background logon matched. The baseline file gives counts only. **Source addresses aren't published**, because they're the analyst's home IP.

**Evidence:**
- Run 1 hunt (Remote Desktop): [`evidence/WTD-015/chainsaw-hunt-2026-12-11-run1.txt`](../../../evidence/WTD-015/chainsaw-hunt-2026-12-11-run1.txt) and [`.json`](../../../evidence/WTD-015/chainsaw-hunt-2026-12-11-run1.json)
- Run 2 hunt (PowerShell remoting; overlaps run 1): [`evidence/WTD-015/chainsaw-hunt-2026-12-11-run2.txt`](../../../evidence/WTD-015/chainsaw-hunt-2026-12-11-run2.txt) and [`.json`](../../../evidence/WTD-015/chainsaw-hunt-2026-12-11-run2.json)
- Baseline over earlier exports (counts only): [`evidence/WTD-015/chainsaw-baseline-earlier-exports-2026-12-11.txt`](../../../evidence/WTD-015/chainsaw-baseline-earlier-exports-2026-12-11.txt)
- Automated tests: 3 true positives (one of each kind) and 5 true negatives in [`tests/`](tests/), checked by `pytest` in CI. All evidence and test files were scanned for public IP addresses before committing: none.

## Expected false positives

This is a **medium**-level rule with a high expected volume in many environments:
- **Administrators** using Remote Desktop or PowerShell remoting, as the baseline shows.
- **Jump servers and management tools** (configuration management, monitoring, backup) that log on to many machines.
- **Workgroup machines, older systems, appliances and connections by IP address**, which use NTLM rather than Kerberos.

## Tuning recommendations

- **Baseline who logs on to what, from where:** alert on new combinations of `TargetUserName`, source `IpAddress`/`WorkstationName` and destination, rather than on every logon.
- **Exclude known admin sources** (jump servers, the admin VLAN) by `IpAddress`, and known service accounts by `TargetUserName`.
- **Raise to high or critical** when:
  - the account is a **local** account (`TargetDomainName` equals the computer's own name) logging on over the network, which is a classic sign of reused local admin passwords or pass-the-hash;
  - `KeyLength` is `0` on an NTLM logon, often seen with pass-the-hash tools;
  - the account was created or given rights shortly before (WTD-012, WTD-013);
  - the logon comes from a workstation to a server it never normally touches, or outside working hours.
- **Pair with 4625:** several failed logons from the same source just before a success suggest password guessing.
- **Domains:** consider Microsoft's "Deny access to this computer from the network" for local accounts, plus LAPS. The rule then mostly catches policy breaches.

## Known limitations

- **Kerberos network logons aren't covered:** in a domain, lateral movement with stolen domain credentials over Kerberos (for example pass-the-ticket) is type 3 with `Kerberos` and doesn't match. Adding it would flood the rule with normal domain traffic. The lab has no domain, so this wasn't tested.
- **File sharing (SMB) wasn't tested directly:** port 445 is closed between the lab VMs and wasn't opened. SMB logons with NTLM produce the same type 3 4624, so they should match, but that wasn't run here.
- **Remote Desktop with Restricted Admin or Remote Credential Guard** may record different logon details. Not tested.
- **Source address spoofing or relays:** `IpAddress` shows the last hop. Proxies, jump hosts or NTLM relay attacks hide the real origin.
- **Only the target sees it:** the rule needs Security logs from the machine being logged on to.
- **Two VMs only:** the false-positive rate in a real network is unknown, but the baseline shows that everyday admin logons match by design.

## Triage guidance

1. **Who, from where, how?** `TargetUserName`/`TargetDomainName`, `IpAddress`/`WorkstationName`, `LogonType` and `AuthenticationPackageName`. Is this person expected to log on to this machine, from that machine?
2. **Local or domain account?** A `TargetDomainName` equal to the target's own computer name means a **local** account used over the network. That's unusual in a domain, and suspicious.
3. **What happened before?** Failed logons (4625) from the same source, and the account's creation or group changes (WTD-012, WTD-013).
4. **What happened after?** Use `TargetLogonId` to find processes started in that session (Sysmon 1, 4688): `wsmprovhost.exe` for PowerShell remoting, a new desktop session for RDP. Also check for new services or tasks (WTD-005, WTD-006).
5. **Check the source machine:** if the logon is unexpected, the source is probably compromised too. Investigate it, and reset the account's password everywhere it's used.

## Lab clean-up: deleting `wtdl-win02`

`wtdl-win02` is only needed for this test. In **Azure Cloud Shell**:

1. Delete the VM:
   ```bash
   az vm delete --resource-group rg-wtdl --name wtdl-win02 --yes
   ```
2. List what's left of it (its disk, network card, public IP, firewall and shutdown schedule). Check that every name contains `wtdl-win02` and none contains `wtdl-win01`:
   ```bash
   az resource list --resource-group rg-wtdl --query "[?contains(name,'wtdl-win02')].{name:name, type:type}" --output table
   ```
3. Delete them, then run step 2 again until it lists nothing. Some resources can only be deleted after others, so a second run may be needed:
   ```bash
   az resource delete --ids $(az resource list --resource-group rg-wtdl --query "[?contains(name,'wtdl-win02')].id" --output tsv)
   ```

The shared network (`wtdl-win01VNET`) stays, because `wtdl-win01` uses it.

## References

- [MITRE ATT&CK T1021.001: Remote Services: Remote Desktop Protocol](https://attack.mitre.org/techniques/T1021/001/)
- [MITRE ATT&CK T1021.006: Remote Services: Windows Remote Management](https://attack.mitre.org/techniques/T1021/006/)
- [MITRE ATT&CK T1078.003: Valid Accounts: Local Accounts](https://attack.mitre.org/techniques/T1078/003/)
- [Microsoft Learn: 4624(S) An account was successfully logged on](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4624)
