<#
.SYNOPSIS
    WTD-006 simulation: Windows services with suspicious image paths, plus look-alikes.

.DESCRIPTION
    Creates services named WTDL-Test-WTD-006-*, then deletes them all at the end.
    NONE of these services is ever started: each is created with a MANUAL (demand) start type
    and nothing starts it. Most point to programs that don't exist. Nothing persists.

    Two creation methods are used (sc.exe and PowerShell's New-Service), to show that System
    event 7045 is logged either way.

    True positives (WTD-006 SHOULD fire on each):
      1. sc.exe:      %COMSPEC% /c echo ...                (environment variable form of cmd.exe)
      2. sc.exe:      C:\Windows\System32\cmd.exe /c echo ...
      3. New-Service: powershell.exe -WindowStyle Hidden -Command ...
      4. New-Service: C:\Users\Public\WTDL-Test-WTD-006.exe
      5. sc.exe:      C:\Windows\Temp\WTDL-Test-WTD-006.exe

    True negatives (WTD-006 should NOT fire):
      6. New-Service: "C:\Program Files\WTDL-Test\Agent.exe"
      7. sc.exe:      C:\Windows\System32\svchost.exe -k WTDLTestGroup
      8. New-Service: "C:\Program Files\WTDL-Test\Helper.exe", with "PowerShell" only in the
                      service name and display name

    Commands are printed with a leading "#", so pasting this output back runs nothing.

.NOTES
    Run on the lab VM as labadmin. Then export the logs: & C:\lab\Export-LabLogs.ps1 -Minutes 5
#>
$ErrorActionPreference = 'Stop'
$prefix = 'WTDL-Test-WTD-006-'
$sc = "$env:WINDIR\System32\sc.exe"

function New-TestServiceSc {
    param([string]$Label, [string]$Name, [string]$BinPath)
    Write-Host $Label
    # sc.exe needs a space after "binPath=" and "start=".
    $arguments = "create `"$prefix$Name`" binPath= `"$BinPath`" start= demand"
    Write-Host "  # sc.exe $arguments"
    try {
        Start-Process -FilePath $sc -ArgumentList $arguments -Wait -NoNewWindow
    }
    catch {
        Write-Host "  BLOCKED or FAILED: $($_.Exception.Message)" -ForegroundColor Yellow
    }
    Start-Sleep -Seconds 1
}

function New-TestServicePowerShell {
    param([string]$Label, [string]$Name, [string]$BinPath, [string]$DisplayName)
    Write-Host $Label
    Write-Host "  # New-Service -Name $prefix$Name -BinaryPathName '$BinPath' -StartupType Manual"
    try {
        New-Service -Name "$prefix$Name" -BinaryPathName $BinPath -DisplayName $DisplayName `
            -StartupType Manual | Out-Null
        Write-Host '  created'
    }
    catch {
        Write-Host "  BLOCKED or FAILED: $($_.Exception.Message)" -ForegroundColor Yellow
    }
    Start-Sleep -Seconds 1
}

try {
    Write-Host '-- True positives: WTD-006 should detect these --' -ForegroundColor Cyan
    New-TestServiceSc '1. sc.exe, %COMSPEC% /c echo' 'tp-comspec' `
        '%COMSPEC% /c echo WTDL-Test WTD-006'
    New-TestServiceSc '2. sc.exe, cmd.exe /c echo' 'tp-cmd' `
        'C:\Windows\System32\cmd.exe /c echo WTDL-Test WTD-006'
    New-TestServicePowerShell '3. New-Service, hidden PowerShell' 'tp-powershell' `
        'powershell.exe -NoProfile -WindowStyle Hidden -Command Write-Output WTDL-Test' 'WTDL-Test WTD-006 tp-powershell'
    New-TestServicePowerShell '4. New-Service, program in C:\Users\Public' 'tp-users-public' `
        'C:\Users\Public\WTDL-Test-WTD-006.exe' 'WTDL-Test WTD-006 tp-users-public'
    New-TestServiceSc '5. sc.exe, program in C:\Windows\Temp' 'tp-windows-temp' `
        'C:\Windows\Temp\WTDL-Test-WTD-006.exe'

    Write-Host ''
    Write-Host '-- True negatives: WTD-006 should NOT detect these --' -ForegroundColor Cyan
    # Paths with spaces are quoted, as they should be (an unquoted one is a vulnerability).
    New-TestServicePowerShell '6. New-Service, program in C:\Program Files' 'lookalike-program-files' `
        '"C:\Program Files\WTDL-Test\Agent.exe"' 'WTDL-Test WTD-006 lookalike-program-files'
    New-TestServiceSc '7. sc.exe, svchost.exe -k' 'lookalike-svchost' `
        'C:\Windows\System32\svchost.exe -k WTDLTestGroup'
    New-TestServicePowerShell '8. New-Service, "PowerShell" only in the names' 'lookalike-powershell-helper' `
        '"C:\Program Files\WTDL-Test\Helper.exe"' 'WTDL-Test WTD-006 PowerShell Helper'
}
finally {
    Write-Host ''
    Write-Host 'Cleaning up: deleting every WTDL-Test-WTD-006-* service' -ForegroundColor Cyan
    foreach ($service in @(Get-Service -Name "$prefix*" -ErrorAction SilentlyContinue)) {
        # Remove-Service needs PowerShell 6+, so use sc.exe delete on Windows PowerShell 5.1.
        Start-Process -FilePath $sc -ArgumentList "delete `"$($service.Name)`"" -Wait -NoNewWindow
    }
    Start-Sleep -Seconds 1
    $left = @(Get-Service -Name "$prefix*" -ErrorAction SilentlyContinue)
    if ($left.Count -gt 0) {
        Write-Host "  $($left.Count) service(s) still present. Remove them with sc.exe delete." -ForegroundColor Yellow
    }
    else {
        Write-Host '  All test services removed.'
    }
}

Write-Host ''
Write-Host 'Done. Now export the logs: & C:\lab\Export-LabLogs.ps1 -Minutes 5' -ForegroundColor Green
