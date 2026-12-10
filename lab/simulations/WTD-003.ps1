<#
.SYNOPSIS
    WTD-003 simulation: cmd.exe one-liners that chain discovery commands, plus look-alikes.

.DESCRIPTION
    Every command here only READS information (who am I, what is this host, what is on the
    network). Nothing is changed, created or kept. Output is hidden.

    True positives (WTD-003 SHOULD fire on each): one cmd.exe /c line containing at least one
    identity command AND at least one host/network command:
      1. whoami & hostname & ipconfig /all           (classic first-look chain, "&")
      2. whoami /all && net user && systeminfo       ("&&" chaining)
      3. net localgroup administrators & netstat -ano & tasklist /v
      4. quser & arp -a & route print
      5. WHOAMI&IPCONFIG                             (upper case, no spaces)

    Known gap (WTD-003 is NOT expected to fire; recorded for the README):
      6. ipconfig /all & systeminfo & netstat -ano   (host/network commands only)

    True negatives (WTD-003 should NOT fire):
      7. cmd.exe /c whoami                           (one identity command on its own)
      8. cmd.exe /c ver & dir C:\lab                 (a chain with no discovery commands)
      9. powershell.exe running whoami and ipconfig  (not cmd.exe: outside this rule's scope)

    Each command ends with "echo WTDL-Test WTD-003 ..." so its events are easy to find with
    chainsaw search. Commands are printed with a leading "#", so pasting this output back
    into a console runs nothing.

.NOTES
    Run on the lab VM as labadmin. Then export the logs: & C:\lab\Export-LabLogs.ps1 -Minutes 5
#>
$ErrorActionPreference = 'Stop'
$cmd = "$env:WINDIR\System32\cmd.exe"
$powershell = "$env:WINDIR\System32\WindowsPowerShell\v1.0\powershell.exe"

function Invoke-Test {
    param([string]$Label, [string]$FilePath, [string]$Arguments)
    Write-Host $Label
    Write-Host "  # $(Split-Path $FilePath -Leaf) $Arguments"
    try {
        # Start-Process passes the argument string as-is, so the logged command line matches.
        Start-Process -FilePath $FilePath -ArgumentList $Arguments -Wait -WindowStyle Hidden
    }
    catch {
        Write-Host "  BLOCKED or FAILED: $($_.Exception.Message)" -ForegroundColor Yellow
    }
    Start-Sleep -Seconds 1
}

Write-Host '-- True positives: WTD-003 should detect these --' -ForegroundColor Cyan
Invoke-Test '1. whoami, hostname, ipconfig' $cmd `
    '/c whoami & hostname & ipconfig /all & echo WTDL-Test WTD-003 chain: classic'
Invoke-Test '2. whoami /all, net user, systeminfo with &&' $cmd `
    '/c whoami /all && net user && systeminfo && echo WTDL-Test WTD-003 chain: double-ampersand'
Invoke-Test '3. net localgroup, netstat, tasklist' $cmd `
    '/c net localgroup administrators & netstat -ano & tasklist /v & echo WTDL-Test WTD-003 chain: localgroup-netstat'
Invoke-Test '4. quser, arp, route' $cmd `
    '/c quser & arp -a & route print & echo WTDL-Test WTD-003 chain: quser-arp'
Invoke-Test '5. Upper case, no spaces' $cmd `
    '/c WHOAMI&IPCONFIG&echo WTDL-Test WTD-003 chain: uppercase'

Write-Host ''
Write-Host '-- Known gap: WTD-003 is not expected to detect this --' -ForegroundColor Cyan
Invoke-Test '6. Host and network commands only' $cmd `
    '/c ipconfig /all & systeminfo & netstat -ano & echo WTDL-Test WTD-003 known-gap: host-only'

Write-Host ''
Write-Host '-- True negatives: WTD-003 should NOT detect these --' -ForegroundColor Cyan
Invoke-Test '7. One identity command on its own' $cmd `
    '/c whoami & echo WTDL-Test WTD-003 look-alike: single-whoami'
Invoke-Test '8. A chain with no discovery commands' $cmd `
    '/c ver & dir C:\lab & echo WTDL-Test WTD-003 look-alike: no-discovery'
Invoke-Test '9. The same discovery from PowerShell instead of cmd.exe' $powershell `
    "-NoProfile -Command `"whoami; ipconfig; Write-Output 'WTDL-Test WTD-003 look-alike: powershell'`""

Write-Host ''
Write-Host 'Done. Now export the logs: & C:\lab\Export-LabLogs.ps1 -Minutes 5' -ForegroundColor Green
