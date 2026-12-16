# False-positive baseline, 11-15 December 2026: all 15 rules, after WTD-009 tuning

Source: `hunt.json` (Chainsaw v2.13.1 JSON). Public IPv4 addresses are masked.

## Hits per rule

| Rule | Title | Hits |
| --- | --- | --- |
| WTD-001 | PowerShell Started With an Encoded Command | 0 |
| WTD-002 | PowerShell Download Cradle Executes Remote Code in Memory | 0 |
| WTD-003 | Cmd.exe Runs a Chain of Discovery Commands | 0 |
| WTD-004 | Office Application or Script Host Starts a Shell | 0 |
| WTD-005 | Scheduled Task Created With a Script Interpreter or User-Writable Path | 0 |
| WTD-006 | Service Installed With a Script Interpreter or User-Writable Path | 0 |
| WTD-007 | Run Key Value Set to a Script Interpreter or Temporary Location | 0 |
| WTD-008 | Executable, Script or Script-Made Shortcut Created in a Startup Folder | 0 |
| WTD-009 | LSASS Opened With Memory-Reading Access Rights | 8 |
| WTD-010 | Memory Dump Command Line Targeting LSASS or Using Comsvcs MiniDump | 0 |
| WTD-011 | SAM or SECURITY Registry Hive Saved to a File | 0 |
| WTD-012 | Local User Account Created | 1 |
| WTD-013 | Member Added to a Privileged Local Group | 1 |
| WTD-014 | Microsoft Defender Exclusion Added or Protection Disabled | 0 |
| WTD-015 | Remote Logon by RDP or NTLM Network Logon From Another Host | 3 |

**Total:** 13 hits.

## WTD-009

- 2026-12-11T15:20:35 UTC, Microsoft-Windows-Sysmon/Operational 10, record 7715: TargetImage: `C:\Windows\system32\lsass.exe`; GrantedAccess: `0x1410`; SourceImage: `C:\Windows\system32\wbem\wmiprvse.exe`
- 2026-12-12T03:35:03 UTC, Microsoft-Windows-Sysmon/Operational 10, record 9485: TargetImage: `C:\Windows\system32\lsass.exe`; GrantedAccess: `0x1410`; SourceImage: `C:\Windows\system32\netstat.exe`
- 2026-12-12T03:35:03 UTC, Microsoft-Windows-Sysmon/Operational 10, record 9486: TargetImage: `C:\Windows\system32\lsass.exe`; GrantedAccess: `0x1410`; SourceImage: `C:\Windows\system32\netstat.exe`
- 2026-12-12T03:36:47 UTC, Microsoft-Windows-Sysmon/Operational 10, record 9846: TargetImage: `C:\Windows\system32\lsass.exe`; GrantedAccess: `0x1410`; SourceImage: `C:\Windows\system32\netstat.exe`
- 2026-12-12T03:36:48 UTC, Microsoft-Windows-Sysmon/Operational 10, record 9847: TargetImage: `C:\Windows\system32\lsass.exe`; GrantedAccess: `0x1410`; SourceImage: `C:\Windows\system32\netstat.exe`
- 2026-12-13T03:24:48 UTC, Microsoft-Windows-Sysmon/Operational 10, record 13649: TargetImage: `C:\Windows\system32\lsass.exe`; GrantedAccess: `0x1410`; SourceImage: `C:\Windows\system32\netstat.exe`
- 2026-12-13T03:24:48 UTC, Microsoft-Windows-Sysmon/Operational 10, record 13650: TargetImage: `C:\Windows\system32\lsass.exe`; GrantedAccess: `0x1410`; SourceImage: `C:\Windows\system32\netstat.exe`
- 2026-12-15T06:03:41 UTC, Microsoft-Windows-Sysmon/Operational 10, record 17873: TargetImage: `C:\Windows\system32\lsass.exe`; GrantedAccess: `0x1410`; SourceImage: `C:\Windows\system32\wbem\wmiprvse.exe`

## WTD-012

- 2026-12-11T15:24:42 UTC, Security 4720, record 17590: TargetUserName: `WTDL-Test-Baseline`; SubjectUserName: `labadmin`

## WTD-013

- 2026-12-11T15:24:42 UTC, Security 4732, record 17595: TargetUserName: `Remote Desktop Users`; MemberSid: `S-1-5-21-3366361186-1656320352-3700686338-1008`; SubjectUserName: `labadmin`

## WTD-015

- 2026-12-11T15:19:31 UTC, Security 4624, record 17421: TargetUserName: `labadmin`; LogonType: `3`; AuthenticationPackageName: `NTLM`; IpAddress: `x.x.x.x (public, masked)`
- 2026-12-15T14:57:42 UTC, Security 4624, record 35581: TargetUserName: `labadmin`; LogonType: `3`; AuthenticationPackageName: `NTLM`; IpAddress: `x.x.x.x (public, masked)`
- 2026-12-15T14:57:50 UTC, Security 4624, record 35639: TargetUserName: `labadmin`; LogonType: `10`; AuthenticationPackageName: `Negotiate`; IpAddress: `x.x.x.x (public, masked)`; WorkstationName: `wtdl-win01`; SubjectUserName: `wtdl-win01$`

