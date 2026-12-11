<#
.SYNOPSIS
    False-positive baseline: ordinary admin work on wtdl-win01, to be followed by about 24 hours
    of normal background activity, after which all 15 WTD rules are hunted over the logs.

.DESCRIPTION
    Part 1, quiet admin work (expected: NO alerts). Each task is chosen to resemble something a
    rule looks for, without being malicious:
       1. Everyday PowerShell administration                         (WTD-001, WTD-002)
       2. Download a text file with Invoke-WebRequest, NOT run it    (WTD-002)
       3. One-off discovery commands, each on its own                (WTD-003)
       4. A scheduled task that runs a Windows program               (WTD-005)
       5. A service whose program is under Program Files             (WTD-006)
       6. A Run-key value pointing under Program Files               (WTD-007)
       7. reg save backup of an ordinary key                         (WTD-011)
       8. Look at the LSASS process the normal way                   (WTD-009, WTD-010)
       9. Defender signature update and quick scan                   (WTD-009, WTD-014)
      10. Windows Update scan and gpupdate /force                    (everything)
      11. Install and remove a small Windows feature (Telnet Client) (everything)

    Part 2, legitimate but alert-worthy admin work (expected: alerts, BY DESIGN):
      12. Create a local service account and add it to Remote Desktop Users, then remove it
          (WTD-012 and WTD-013). Its random password is never printed or saved.

    Everything created is named WTDL-Test-Baseline* and removed in the cleanup block. Defender
    protection is not changed (only a signature update and a scan are run).

.NOTES
    Run on wtdl-win01 as labadmin, in Terminal (Admin). Takes about 10 to 20 minutes.
    Afterwards: disconnect (don't sign out), leave the VM running for about 24 hours, then:
      & C:\lab\Export-LabLogs.ps1 -Minutes 1560
#>
$ErrorActionPreference = 'Stop'

$work    = 'C:\lab\WTDL-Test-Baseline'
$task    = 'WTDL-Test-Baseline-Task'
$service = 'WTDL-Test-Baseline-Svc'
$runName = 'WTDL-Test-Baseline'
$runKey  = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run'
$user    = 'WTDL-Test-Baseline'
$logs = @(
    'Security', 'Microsoft-Windows-Sysmon/Operational', 'System',
    'Microsoft-Windows-PowerShell/Operational', 'Microsoft-Windows-Windows Defender/Operational',
    'Microsoft-Windows-TaskScheduler/Operational'
)

function New-RandomPassword {
    # 10 random letters, digits and symbols, plus a fixed ending: 14 characters. Memory only.
    $chars = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!#%+=?'
    $bytes = New-Object byte[] 10
    [System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
    (-join ($bytes | ForEach-Object { $chars[$_ % $chars.Length] })) + 'Qq7!'
}

function Invoke-Step {
    param([string]$Label, [string]$Shown, [scriptblock]$Action)
    Write-Host $Label
    Write-Host "  # $Shown"
    try {
        & $Action
        Write-Host '  done'
    }
    catch {
        Write-Host "  BLOCKED or FAILED: $($_.Exception.Message)" -ForegroundColor Yellow
    }
    Start-Sleep -Seconds 2
}

function Show-Logs {
    param([string]$When)
    Write-Host "  [$When] Log sizes (an export only works if nothing is overwritten):"
    foreach ($name in $logs) {
        try {
            $l = Get-WinEvent -ListLog $name
            $pct = if ($l.MaximumSizeInBytes) { [math]::Round(100 * $l.FileSize / $l.MaximumSizeInBytes) } else { 0 }
            Write-Host ("    {0,-48} {1,6} MB of {2,4} MB ({3}%)" -f $name, [math]::Round($l.FileSize / 1MB, 1), [math]::Round($l.MaximumSizeInBytes / 1MB), $pct)
        }
        catch {
            Write-Host "    $name : could not read ($($_.Exception.Message))" -ForegroundColor Yellow
        }
    }
}

Write-Host '-- Before: status (reported only) --' -ForegroundColor Cyan
Write-Host "  Started (UTC): $((Get-Date).ToUniversalTime().ToString('yyyy-MM-dd HH:mm:ss'))"
try {
    $mp = Get-MpComputerStatus
    Write-Host "  Defender RealTimeProtectionEnabled: $($mp.RealTimeProtectionEnabled); AMRunningMode: $($mp.AMRunningMode)"
}
catch { Write-Host "  Could not read Defender status: $($_.Exception.Message)" -ForegroundColor Yellow }
Show-Logs 'before'

try {
    New-Item -ItemType Directory -Path $work -Force | Out-Null

    Write-Host ''
    Write-Host '-- Part 1: quiet admin work (expected: no alerts) --' -ForegroundColor Cyan

    Invoke-Step '1. Everyday PowerShell administration' 'Get-Service; Get-Process; Get-WinEvent; Get-HotFix' {
        $running = @(Get-Service | Where-Object { $_.Status -eq 'Running' }).Count
        $top = (Get-Process | Sort-Object CPU -Descending | Select-Object -First 3).Name -join ', '
        $null = Get-WinEvent -LogName System -MaxEvents 20
        $hotfixes = @(Get-HotFix).Count
        Write-Host "  $running services running; busiest processes: $top; $hotfixes updates installed"
    }

    Invoke-Step '2. Download a text file (saved, NOT run)' "Invoke-WebRequest <this project's README on GitHub> -OutFile $work\readme.txt" {
        Invoke-WebRequest -UseBasicParsing -Uri 'https://raw.githubusercontent.com/8foldPATH/Windows-Threat-Detection-Rules/main/README.md' -OutFile "$work\readme.txt"
        Write-Host "  saved $((Get-Item "$work\readme.txt").Length) bytes"
    }

    Invoke-Step '3. One-off discovery commands, each on its own' 'ipconfig /all; whoami /groups; systeminfo; hostname; cmd /c ipconfig /all' {
        $null = & ipconfig.exe /all
        $null = & whoami.exe /groups
        $null = & systeminfo.exe
        $null = & hostname.exe
        $null = & cmd.exe /c 'ipconfig /all'
    }

    Invoke-Step "4. Scheduled task $task that runs defrag.exe (never triggered)" "Register-ScheduledTask $task -Action defrag.exe C: /O" {
        $action = New-ScheduledTaskAction -Execute "$env:SystemRoot\System32\defrag.exe" -Argument 'C: /O'
        Register-ScheduledTask -TaskName $task -Action $action -Description 'WTDL baseline test task' | Out-Null
    }

    Invoke-Step "5. Service $service under Program Files (never started)" "New-Service $service -BinaryPathName ""C:\Program Files\WTDL-Test-Baseline\agent.exe"" -StartupType Manual" {
        New-Service -Name $service -BinaryPathName '"C:\Program Files\WTDL-Test-Baseline\agent.exe"' -StartupType Manual -DisplayName 'WTDL Baseline Test Agent' | Out-Null
    }

    Invoke-Step "6. Run-key value $runName under Program Files" "Set-ItemProperty $runKey -Name $runName -Value ""C:\Program Files\WTDL-Test-Baseline\tray.exe""" {
        Set-ItemProperty -Path $runKey -Name $runName -Value '"C:\Program Files\WTDL-Test-Baseline\tray.exe" /background'
    }

    Invoke-Step '7. reg save backup of an ordinary key' "reg save HKLM\SOFTWARE\Microsoft\.NETFramework $work\dotnet.hiv /y" {
        $out = & reg.exe save 'HKLM\SOFTWARE\Microsoft\.NETFramework' "$work\dotnet.hiv" /y 2>&1
        if ($LASTEXITCODE -ne 0) { throw "reg save exit code ${LASTEXITCODE}: $out" }
    }

    Invoke-Step '8. Look at the LSASS process the normal way' 'Get-Process lsass; tasklist /svc /fi "imagename eq lsass.exe"' {
        $l = Get-Process -Name lsass
        $null = & tasklist.exe /svc /fi 'imagename eq lsass.exe'
        Write-Host "  lsass PID $($l.Id)"
    }

    Invoke-Step '9. Defender signature update and quick scan (a few minutes)' 'Update-MpSignature; Start-MpScan -ScanType QuickScan' {
        Update-MpSignature
        Start-MpScan -ScanType QuickScan
    }

    Invoke-Step '10. Windows Update scan and Group Policy refresh' 'UsoClient StartScan; gpupdate /force' {
        $null = & "$env:SystemRoot\System32\UsoClient.exe" StartScan
        $null = & gpupdate.exe /force
    }

    Invoke-Step '11. Install, then remove, the Telnet Client feature (a few minutes)' 'Install-WindowsFeature Telnet-Client; Uninstall-WindowsFeature Telnet-Client' {
        $r1 = Install-WindowsFeature -Name Telnet-Client
        $r2 = Uninstall-WindowsFeature -Name Telnet-Client
        Write-Host "  install: $($r1.ExitCode); remove: $($r2.ExitCode); restart needed: $($r2.RestartNeeded)"
    }

    Write-Host ''
    Write-Host '-- Part 2: legitimate but alert-worthy admin work (expected: WTD-012 and WTD-013 alerts) --' -ForegroundColor Cyan
    Invoke-Step "12. Local service account $user, added to Remote Desktop Users, then removed" "New-LocalUser $user -Password <random>; Add-LocalGroupMember -SID S-1-5-32-555" {
        $secure = ConvertTo-SecureString (New-RandomPassword) -AsPlainText -Force
        New-LocalUser -Name $user -Password $secure -Description 'WTDL baseline test account' | Out-Null
        Add-LocalGroupMember -SID 'S-1-5-32-555' -Member $user
        Start-Sleep -Seconds 2
        Remove-LocalGroupMember -SID 'S-1-5-32-555' -Member $user
        Remove-LocalUser -Name $user
    }
}
finally {
    # Never let one cleanup error stop the others.
    $ErrorActionPreference = 'Continue'
    Write-Host ''
    Write-Host 'Cleaning up everything named WTDL-Test-Baseline*' -ForegroundColor Cyan
    try { Unregister-ScheduledTask -TaskName $task -Confirm:$false -ErrorAction Stop } catch { }
    try { $null = & sc.exe delete $service } catch { }
    try { Remove-ItemProperty -Path $runKey -Name $runName -ErrorAction Stop } catch { }
    try { Remove-LocalGroupMember -SID 'S-1-5-32-555' -Member $user -ErrorAction Stop } catch { }
    try { Remove-LocalUser -Name $user -ErrorAction Stop } catch { }
    try { if ((Get-WindowsFeature -Name Telnet-Client).Installed) { Uninstall-WindowsFeature -Name Telnet-Client | Out-Null } } catch { }
    Remove-Item -Path $work -Recurse -Force -ErrorAction SilentlyContinue

    $left = @()
    if (Get-ScheduledTask -TaskName $task -ErrorAction SilentlyContinue) { $left += "task $task" }
    if (Get-Service -Name $service -ErrorAction SilentlyContinue) { $left += "service $service" }
    if ((Get-ItemProperty -Path $runKey -ErrorAction SilentlyContinue).$runName) { $left += "Run value $runName" }
    if (Get-LocalUser -Name $user -ErrorAction SilentlyContinue) { $left += "account $user" }
    if (Test-Path $work) { $left += $work }
    if ($left.Count -gt 0) {
        Write-Host "  WARNING: still present: $($left -join ', ')" -ForegroundColor Yellow
    }
    else {
        Write-Host '  Everything removed.'
    }
}

Write-Host ''
Write-Host '-- After --' -ForegroundColor Cyan
Write-Host "  Finished (UTC): $((Get-Date).ToUniversalTime().ToString('yyyy-MM-dd HH:mm:ss'))"
Show-Logs 'after'
Write-Host ''
Write-Host 'Done. Now DISCONNECT (do not sign out) and leave the VM running for about 24 hours.' -ForegroundColor Green
Write-Host 'Then reconnect and run:  & C:\lab\Export-LabLogs.ps1 -Minutes 1560' -ForegroundColor Green
