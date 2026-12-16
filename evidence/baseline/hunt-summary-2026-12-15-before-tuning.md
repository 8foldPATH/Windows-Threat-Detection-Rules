# False-positive baseline, 11-15 December 2026: all 15 rules, before WTD-009 tuning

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
| WTD-009 | LSASS Opened With Memory-Reading Access Rights | 70 |
| WTD-010 | Memory Dump Command Line Targeting LSASS or Using Comsvcs MiniDump | 0 |
| WTD-011 | SAM or SECURITY Registry Hive Saved to a File | 0 |
| WTD-012 | Local User Account Created | 1 |
| WTD-013 | Member Added to a Privileged Local Group | 1 |
| WTD-014 | Microsoft Defender Exclusion Added or Protection Disabled | 0 |
| WTD-015 | Remote Logon by RDP or NTLM Network Logon From Another Host | 3 |

**Total:** 75 hits.

## WTD-009

- 2026-12-11T15:20:35 UTC, Microsoft-Windows-Sysmon/Operational 10, record 7715: TargetImage: `C:\Windows\system32\lsass.exe`; GrantedAccess: `0x1410`; SourceImage: `C:\Windows\system32\wbem\wmiprvse.exe`
- 2026-12-11T15:20:41 UTC, Microsoft-Windows-Sysmon/Operational 10, record 7725: TargetImage: `C:\Windows\system32\lsass.exe`; GrantedAccess: `0x1410`; SourceImage: `C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.26100.4-0\MsMpEng.exe`
- 2026-12-11T15:20:41 UTC, Microsoft-Windows-Sysmon/Operational 10, record 7727: TargetImage: `C:\Windows\system32\lsass.exe`; GrantedAccess: `0x1418`; SourceImage: `C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.26100.4-0\MsMpEng.exe`
- 2026-12-11T15:20:45 UTC, Microsoft-Windows-Sysmon/Operational 10, record 7731: TargetImage: `C:\Windows\system32\lsass.exe`; GrantedAccess: `0x1410`; SourceImage: `C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.26100.4-0\MsMpEng.exe`
- 2026-12-11T15:20:45 UTC, Microsoft-Windows-Sysmon/Operational 10, record 7732: TargetImage: `C:\Windows\system32\lsass.exe`; GrantedAccess: `0x1410`; SourceImage: `C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.26100.4-0\MsMpEng.exe`
- 2026-12-11T15:20:45 UTC, Microsoft-Windows-Sysmon/Operational 10, record 7737: TargetImage: `C:\Windows\system32\lsass.exe`; GrantedAccess: `0x1010`; SourceImage: `C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.26100.4-0\MsMpEng.exe`
- 2026-12-11T18:59:36 UTC, Microsoft-Windows-Sysmon/Operational 10, record 8289: TargetImage: `C:\Windows\system32\lsass.exe`; GrantedAccess: `0x1410`; SourceImage: `C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.26100.4-0\MsMpEng.exe`
- 2026-12-11T18:59:36 UTC, Microsoft-Windows-Sysmon/Operational 10, record 8291: TargetImage: `C:\Windows\system32\lsass.exe`; GrantedAccess: `0x1410`; SourceImage: `C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.26100.4-0\MsMpEng.exe`
- 2026-12-11T18:59:36 UTC, Microsoft-Windows-Sysmon/Operational 10, record 8297: TargetImage: `C:\Windows\system32\lsass.exe`; GrantedAccess: `0x1010`; SourceImage: `C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.26100.4-0\MsMpEng.exe`
- 2026-12-12T00:58:58 UTC, Microsoft-Windows-Sysmon/Operational 10, record 8919: TargetImage: `C:\Windows\system32\lsass.exe`; GrantedAccess: `0x1410`; SourceImage: `C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.26100.4-0\MsMpEng.exe`
- 2026-12-12T00:59:01 UTC, Microsoft-Windows-Sysmon/Operational 10, record 8922: TargetImage: `C:\Windows\system32\lsass.exe`; GrantedAccess: `0x1418`; SourceImage: `C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.26100.4-0\MsMpEng.exe`
- 2026-12-12T02:25:17 UTC, Microsoft-Windows-Sysmon/Operational 10, record 9025: TargetImage: `C:\Windows\system32\lsass.exe`; GrantedAccess: `0x1410`; SourceImage: `C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.26100.4-0\MsMpEng.exe`
- 2026-12-12T02:25:18 UTC, Microsoft-Windows-Sysmon/Operational 10, record 9026: TargetImage: `C:\Windows\system32\lsass.exe`; GrantedAccess: `0x1418`; SourceImage: `C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.26100.4-0\MsMpEng.exe`
- 2026-12-12T02:25:22 UTC, Microsoft-Windows-Sysmon/Operational 10, record 9030: TargetImage: `C:\Windows\system32\lsass.exe`; GrantedAccess: `0x1410`; SourceImage: `C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.26100.4-0\MsMpEng.exe`
- 2026-12-12T02:25:22 UTC, Microsoft-Windows-Sysmon/Operational 10, record 9031: TargetImage: `C:\Windows\system32\lsass.exe`; GrantedAccess: `0x1410`; SourceImage: `C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.26100.4-0\MsMpEng.exe`
- 2026-12-12T02:25:22 UTC, Microsoft-Windows-Sysmon/Operational 10, record 9036: TargetImage: `C:\Windows\system32\lsass.exe`; GrantedAccess: `0x1010`; SourceImage: `C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.26100.4-0\MsMpEng.exe`
- 2026-12-12T02:25:22 UTC, Microsoft-Windows-Sysmon/Operational 10, record 9037: TargetImage: `C:\Windows\system32\lsass.exe`; GrantedAccess: `0x1010`; SourceImage: `C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.26100.4-0\MsMpEng.exe`
- 2026-12-12T03:34:43 UTC, Microsoft-Windows-Sysmon/Operational 10, record 9223: TargetImage: `C:\Windows\system32\lsass.exe`; GrantedAccess: `0x1fffff`; SourceImage: `C:\Windows\system32\wininit.exe`
- 2026-12-12T03:34:43 UTC, Microsoft-Windows-Sysmon/Operational 10, record 9224: TargetImage: `C:\Windows\system32\lsass.exe`; GrantedAccess: `0x1fffff`; SourceImage: `C:\Windows\system32\csrss.exe`
- 2026-12-12T03:35:03 UTC, Microsoft-Windows-Sysmon/Operational 10, record 9485: TargetImage: `C:\Windows\system32\lsass.exe`; GrantedAccess: `0x1410`; SourceImage: `C:\Windows\system32\netstat.exe`
- 2026-12-12T03:35:03 UTC, Microsoft-Windows-Sysmon/Operational 10, record 9486: TargetImage: `C:\Windows\system32\lsass.exe`; GrantedAccess: `0x1410`; SourceImage: `C:\Windows\system32\netstat.exe`
- 2026-12-12T03:36:35 UTC, Microsoft-Windows-Sysmon/Operational 10, record 9583: TargetImage: `C:\Windows\system32\lsass.exe`; GrantedAccess: `0x1fffff`; SourceImage: `C:\Windows\system32\wininit.exe`
- 2026-12-12T03:36:35 UTC, Microsoft-Windows-Sysmon/Operational 10, record 9584: TargetImage: `C:\Windows\system32\lsass.exe`; GrantedAccess: `0x1fffff`; SourceImage: `C:\Windows\system32\csrss.exe`
- 2026-12-12T03:36:47 UTC, Microsoft-Windows-Sysmon/Operational 10, record 9846: TargetImage: `C:\Windows\system32\lsass.exe`; GrantedAccess: `0x1410`; SourceImage: `C:\Windows\system32\netstat.exe`
- 2026-12-12T03:36:48 UTC, Microsoft-Windows-Sysmon/Operational 10, record 9847: TargetImage: `C:\Windows\system32\lsass.exe`; GrantedAccess: `0x1410`; SourceImage: `C:\Windows\system32\netstat.exe`
- 2026-12-12T03:38:36 UTC, Microsoft-Windows-Sysmon/Operational 10, record 9942: TargetImage: `C:\Windows\system32\lsass.exe`; GrantedAccess: `0x1010`; SourceImage: `C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.26100.4-0\MsMpEng.exe`
- 2026-12-12T03:38:36 UTC, Microsoft-Windows-Sysmon/Operational 10, record 9943: TargetImage: `C:\Windows\system32\lsass.exe`; GrantedAccess: `0x1010`; SourceImage: `C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.26100.4-0\MsMpEng.exe`
- 2026-12-12T03:47:42 UTC, Microsoft-Windows-Sysmon/Operational 10, record 10070: TargetImage: `C:\Windows\system32\lsass.exe`; GrantedAccess: `0x1410`; SourceImage: `C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.26100.4-0\MsMpEng.exe`
- 2026-12-12T03:47:57 UTC, Microsoft-Windows-Sysmon/Operational 10, record 10090: TargetImage: `C:\Windows\system32\lsass.exe`; GrantedAccess: `0x1418`; SourceImage: `C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.26100.4-0\MsMpEng.exe`
- 2026-12-12T04:49:17 UTC, Microsoft-Windows-Sysmon/Operational 10, record 11628: TargetImage: `C:\Windows\system32\lsass.exe`; GrantedAccess: `0x1410`; SourceImage: `C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.26100.4-0\MsMpEng.exe`
- 2026-12-12T04:49:17 UTC, Microsoft-Windows-Sysmon/Operational 10, record 11630: TargetImage: `C:\Windows\system32\lsass.exe`; GrantedAccess: `0x1418`; SourceImage: `C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.26100.4-0\MsMpEng.exe`
- 2026-12-12T04:50:37 UTC, Microsoft-Windows-Sysmon/Operational 10, record 11633: TargetImage: `C:\Windows\system32\lsass.exe`; GrantedAccess: `0x1410`; SourceImage: `C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.26100.4-0\MsMpEng.exe`
- 2026-12-12T04:50:37 UTC, Microsoft-Windows-Sysmon/Operational 10, record 11634: TargetImage: `C:\Windows\system32\lsass.exe`; GrantedAccess: `0x1410`; SourceImage: `C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.26100.4-0\MsMpEng.exe`
- 2026-12-12T04:50:37 UTC, Microsoft-Windows-Sysmon/Operational 10, record 11639: TargetImage: `C:\Windows\system32\lsass.exe`; GrantedAccess: `0x1010`; SourceImage: `C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.26100.4-0\MsMpEng.exe`
- 2026-12-12T04:50:37 UTC, Microsoft-Windows-Sysmon/Operational 10, record 11640: TargetImage: `C:\Windows\system32\lsass.exe`; GrantedAccess: `0x1010`; SourceImage: `C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.26100.4-0\MsMpEng.exe`
- 2026-12-12T13:04:29 UTC, Microsoft-Windows-Sysmon/Operational 10, record 12244: TargetImage: `C:\Windows\system32\lsass.exe`; GrantedAccess: `0x1410`; SourceImage: `C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.26100.4-0\MsMpEng.exe`
- 2026-12-12T13:04:40 UTC, Microsoft-Windows-Sysmon/Operational 10, record 12250: TargetImage: `C:\Windows\system32\lsass.exe`; GrantedAccess: `0x1418`; SourceImage: `C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.26100.4-0\MsMpEng.exe`
- 2026-12-13T02:03:43 UTC, Microsoft-Windows-Sysmon/Operational 10, record 13274: TargetImage: `C:\Windows\system32\lsass.exe`; GrantedAccess: `0x1410`; SourceImage: `C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.26100.4-0\MsMpEng.exe`
- 2026-12-13T02:03:50 UTC, Microsoft-Windows-Sysmon/Operational 10, record 13277: TargetImage: `C:\Windows\system32\lsass.exe`; GrantedAccess: `0x1418`; SourceImage: `C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.26100.4-0\MsMpEng.exe`
- 2026-12-13T03:24:40 UTC, Microsoft-Windows-Sysmon/Operational 10, record 13410: TargetImage: `C:\Windows\system32\lsass.exe`; GrantedAccess: `0x1fffff`; SourceImage: `C:\Windows\system32\wininit.exe`
- 2026-12-13T03:24:40 UTC, Microsoft-Windows-Sysmon/Operational 10, record 13411: TargetImage: `C:\Windows\system32\lsass.exe`; GrantedAccess: `0x1fffff`; SourceImage: `C:\Windows\system32\csrss.exe`
- 2026-12-13T03:24:48 UTC, Microsoft-Windows-Sysmon/Operational 10, record 13649: TargetImage: `C:\Windows\system32\lsass.exe`; GrantedAccess: `0x1410`; SourceImage: `C:\Windows\system32\netstat.exe`
- 2026-12-13T03:24:48 UTC, Microsoft-Windows-Sysmon/Operational 10, record 13650: TargetImage: `C:\Windows\system32\lsass.exe`; GrantedAccess: `0x1410`; SourceImage: `C:\Windows\system32\netstat.exe`
- 2026-12-13T03:26:42 UTC, Microsoft-Windows-Sysmon/Operational 10, record 13763: TargetImage: `C:\Windows\system32\lsass.exe`; GrantedAccess: `0x1010`; SourceImage: `C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.26100.4-0\MsMpEng.exe`
- 2026-12-13T03:26:42 UTC, Microsoft-Windows-Sysmon/Operational 10, record 13764: TargetImage: `C:\Windows\system32\lsass.exe`; GrantedAccess: `0x1010`; SourceImage: `C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.26100.4-0\MsMpEng.exe`
- 2026-12-13T03:35:54 UTC, Microsoft-Windows-Sysmon/Operational 10, record 13883: TargetImage: `C:\Windows\system32\lsass.exe`; GrantedAccess: `0x1410`; SourceImage: `C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.26100.4-0\MsMpEng.exe`
- 2026-12-13T03:36:03 UTC, Microsoft-Windows-Sysmon/Operational 10, record 13886: TargetImage: `C:\Windows\system32\lsass.exe`; GrantedAccess: `0x1418`; SourceImage: `C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.26100.4-0\MsMpEng.exe`
- 2026-12-13T15:04:14 UTC, Microsoft-Windows-Sysmon/Operational 10, record 14713: TargetImage: `C:\Windows\system32\lsass.exe`; GrantedAccess: `0x1410`; SourceImage: `C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.26100.4-0\MsMpEng.exe`
- 2026-12-13T15:04:21 UTC, Microsoft-Windows-Sysmon/Operational 10, record 14716: TargetImage: `C:\Windows\system32\lsass.exe`; GrantedAccess: `0x1418`; SourceImage: `C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.26100.4-0\MsMpEng.exe`
- 2026-12-14T02:34:36 UTC, Microsoft-Windows-Sysmon/Operational 10, record 15585: TargetImage: `C:\Windows\system32\lsass.exe`; GrantedAccess: `0x1410`; SourceImage: `C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.26100.4-0\MsMpEng.exe`
- 2026-12-14T02:34:37 UTC, Microsoft-Windows-Sysmon/Operational 10, record 15587: TargetImage: `C:\Windows\system32\lsass.exe`; GrantedAccess: `0x1418`; SourceImage: `C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.26100.4-0\MsMpEng.exe`
- 2026-12-14T02:35:29 UTC, Microsoft-Windows-Sysmon/Operational 10, record 15612: TargetImage: `C:\Windows\system32\lsass.exe`; GrantedAccess: `0x1410`; SourceImage: `C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.26100.4-0\MsMpEng.exe`
- 2026-12-14T02:35:29 UTC, Microsoft-Windows-Sysmon/Operational 10, record 15614: TargetImage: `C:\Windows\system32\lsass.exe`; GrantedAccess: `0x1410`; SourceImage: `C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.26100.4-0\MsMpEng.exe`
- 2026-12-14T02:35:29 UTC, Microsoft-Windows-Sysmon/Operational 10, record 15619: TargetImage: `C:\Windows\system32\lsass.exe`; GrantedAccess: `0x1010`; SourceImage: `C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.26100.4-0\MsMpEng.exe`
- 2026-12-14T02:35:29 UTC, Microsoft-Windows-Sysmon/Operational 10, record 15620: TargetImage: `C:\Windows\system32\lsass.exe`; GrantedAccess: `0x1010`; SourceImage: `C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.26100.4-0\MsMpEng.exe`
- 2026-12-14T03:00:19 UTC, Microsoft-Windows-Sysmon/Operational 10, record 15657: TargetImage: `C:\Windows\system32\lsass.exe`; GrantedAccess: `0x1410`; SourceImage: `C:\Windows\system32\MRT.exe`
- 2026-12-14T03:00:19 UTC, Microsoft-Windows-Sysmon/Operational 10, record 15659: TargetImage: `C:\Windows\system32\lsass.exe`; GrantedAccess: `0x1418`; SourceImage: `C:\Windows\system32\MRT.exe`
- 2026-12-14T03:35:33 UTC, Microsoft-Windows-Sysmon/Operational 10, record 15805: TargetImage: `C:\Windows\system32\lsass.exe`; GrantedAccess: `0x1410`; SourceImage: `C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.26100.4-0\MsMpEng.exe`
- 2026-12-14T03:35:40 UTC, Microsoft-Windows-Sysmon/Operational 10, record 15808: TargetImage: `C:\Windows\system32\lsass.exe`; GrantedAccess: `0x1418`; SourceImage: `C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.26100.4-0\MsMpEng.exe`
- 2026-12-14T17:04:09 UTC, Microsoft-Windows-Sysmon/Operational 10, record 16796: TargetImage: `C:\Windows\system32\lsass.exe`; GrantedAccess: `0x1410`; SourceImage: `C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.26100.4-0\MsMpEng.exe`
- 2026-12-14T17:04:17 UTC, Microsoft-Windows-Sysmon/Operational 10, record 16799: TargetImage: `C:\Windows\system32\lsass.exe`; GrantedAccess: `0x1418`; SourceImage: `C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.26100.4-0\MsMpEng.exe`
- 2026-12-15T02:34:36 UTC, Microsoft-Windows-Sysmon/Operational 10, record 17473: TargetImage: `C:\Windows\system32\lsass.exe`; GrantedAccess: `0x1410`; SourceImage: `C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.26100.4-0\MsMpEng.exe`
- 2026-12-15T02:34:37 UTC, Microsoft-Windows-Sysmon/Operational 10, record 17475: TargetImage: `C:\Windows\system32\lsass.exe`; GrantedAccess: `0x1418`; SourceImage: `C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.26100.4-0\MsMpEng.exe`
- 2026-12-15T02:34:46 UTC, Microsoft-Windows-Sysmon/Operational 10, record 17479: TargetImage: `C:\Windows\system32\lsass.exe`; GrantedAccess: `0x1410`; SourceImage: `C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.26100.4-0\MsMpEng.exe`
- 2026-12-15T02:34:46 UTC, Microsoft-Windows-Sysmon/Operational 10, record 17480: TargetImage: `C:\Windows\system32\lsass.exe`; GrantedAccess: `0x1410`; SourceImage: `C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.26100.4-0\MsMpEng.exe`
- 2026-12-15T02:34:46 UTC, Microsoft-Windows-Sysmon/Operational 10, record 17485: TargetImage: `C:\Windows\system32\lsass.exe`; GrantedAccess: `0x1010`; SourceImage: `C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.26100.4-0\MsMpEng.exe`
- 2026-12-15T02:34:46 UTC, Microsoft-Windows-Sysmon/Operational 10, record 17486: TargetImage: `C:\Windows\system32\lsass.exe`; GrantedAccess: `0x1010`; SourceImage: `C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.26100.4-0\MsMpEng.exe`
- 2026-12-15T03:35:45 UTC, Microsoft-Windows-Sysmon/Operational 10, record 17643: TargetImage: `C:\Windows\system32\lsass.exe`; GrantedAccess: `0x1410`; SourceImage: `C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.26100.4-0\MsMpEng.exe`
- 2026-12-15T03:35:52 UTC, Microsoft-Windows-Sysmon/Operational 10, record 17646: TargetImage: `C:\Windows\system32\lsass.exe`; GrantedAccess: `0x1418`; SourceImage: `C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.26100.4-0\MsMpEng.exe`
- 2026-12-15T06:03:41 UTC, Microsoft-Windows-Sysmon/Operational 10, record 17873: TargetImage: `C:\Windows\system32\lsass.exe`; GrantedAccess: `0x1410`; SourceImage: `C:\Windows\system32\wbem\wmiprvse.exe`

## WTD-012

- 2026-12-11T15:24:42 UTC, Security 4720, record 17590: TargetUserName: `WTDL-Test-Baseline`; SubjectUserName: `labadmin`

## WTD-013

- 2026-12-11T15:24:42 UTC, Security 4732, record 17595: TargetUserName: `Remote Desktop Users`; MemberSid: `S-1-5-21-3366361186-1656320352-3700686338-1008`; SubjectUserName: `labadmin`

## WTD-015

- 2026-12-11T15:19:31 UTC, Security 4624, record 17421: TargetUserName: `labadmin`; LogonType: `3`; AuthenticationPackageName: `NTLM`; IpAddress: `x.x.x.x (public, masked)`
- 2026-12-15T14:57:42 UTC, Security 4624, record 35581: TargetUserName: `labadmin`; LogonType: `3`; AuthenticationPackageName: `NTLM`; IpAddress: `x.x.x.x (public, masked)`
- 2026-12-15T14:57:50 UTC, Security 4624, record 35639: TargetUserName: `labadmin`; LogonType: `10`; AuthenticationPackageName: `Negotiate`; IpAddress: `x.x.x.x (public, masked)`; WorkstationName: `wtdl-win01`; SubjectUserName: `wtdl-win01$`

