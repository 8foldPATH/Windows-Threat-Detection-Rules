<#
.SYNOPSIS
    WTD-005 simulation: scheduled tasks with suspicious actions, plus look-alikes.

.DESCRIPTION
    Creates scheduled tasks named WTDL-Test-WTD-005-*, then deletes them all at the end.
    NONE of these tasks can run: tasks made with Register-ScheduledTask have no trigger, and
    tasks made with schtasks.exe have a one-time trigger at 00:00 today, which is already in the
    past. The programs they point to don't even need to exist. Nothing persists.

    Two creation methods are used (schtasks.exe and the PowerShell ScheduledTasks module), to
    show that Security event 4698 is logged either way.

    True positives (WTD-005 SHOULD fire on each):
      1. schtasks.exe: hidden powershell.exe action
      2. Register-ScheduledTask: cmd.exe /c action
      3. Register-ScheduledTask: program in %LOCALAPPDATA%\Temp (expanded path)
      4. schtasks.exe: mshta.exe running a file in C:\Users\Public
      5. Register-ScheduledTask: program under %PUBLIC% (environment variable kept in the XML)

    True negatives (WTD-005 should NOT fire):
      6. Program in C:\Program Files
      7. C:\Windows\System32\w32tm.exe /resync (a real Windows time-sync tool)
      8. Program in C:\Program Files, with "powershell.exe" mentioned only in the description

    Commands are printed with a leading "#", so pasting this output back runs nothing.

.NOTES
    Run on the lab VM as labadmin. Then export the logs: & C:\lab\Export-LabLogs.ps1 -Minutes 5
#>
$ErrorActionPreference = 'Stop'
$prefix = 'WTDL-Test-WTD-005-'
$schtasks = "$env:WINDIR\System32\schtasks.exe"

function New-TestTaskSchtasks {
    param([string]$Label, [string]$Name, [string]$Action)
    Write-Host $Label
    $arguments = "/Create /TN `"$prefix$Name`" /TR `"$Action`" /SC ONCE /ST 00:00 /IT /F"
    Write-Host "  # schtasks.exe $arguments"
    try {
        # -NoNewWindow: if schtasks ever asked a question, it would be visible here.
        Start-Process -FilePath $schtasks -ArgumentList $arguments -Wait -NoNewWindow
    }
    catch {
        Write-Host "  BLOCKED or FAILED: $($_.Exception.Message)" -ForegroundColor Yellow
    }
    Start-Sleep -Seconds 1
}

function New-TestTaskPowerShell {
    param([string]$Label, [string]$Name, [string]$Execute, [string]$Argument, [string]$Description)
    Write-Host $Label
    Write-Host "  # Register-ScheduledTask -TaskName $prefix$Name -Execute '$Execute' -Argument '$Argument'"
    try {
        if ($Argument) {
            $action = New-ScheduledTaskAction -Execute $Execute -Argument $Argument
        }
        else {
            $action = New-ScheduledTaskAction -Execute $Execute
        }
        # No -Trigger: the task can never start on its own.
        Register-ScheduledTask -TaskName "$prefix$Name" -Action $action -Description $Description -Force | Out-Null
    }
    catch {
        Write-Host "  BLOCKED or FAILED: $($_.Exception.Message)" -ForegroundColor Yellow
    }
    Start-Sleep -Seconds 1
}

try {
    Write-Host '-- True positives: WTD-005 should detect these --' -ForegroundColor Cyan
    New-TestTaskSchtasks '1. schtasks.exe, hidden PowerShell action' 'tp-schtasks-powershell' `
        'powershell.exe -NoProfile -WindowStyle Hidden -Command Write-Output WTDL-Test'
    New-TestTaskPowerShell '2. Register-ScheduledTask, cmd.exe action' 'tp-register-cmd' `
        'cmd.exe' '/c echo WTDL-Test WTD-005' 'WTDL-Test WTD-005 true positive'
    New-TestTaskPowerShell '3. Register-ScheduledTask, program in AppData\Local\Temp' 'tp-appdata-temp' `
        "$env:LOCALAPPDATA\Temp\WTDL-Test-WTD-005.exe" '' 'WTDL-Test WTD-005 true positive'
    New-TestTaskSchtasks '4. schtasks.exe, mshta.exe with a file in C:\Users\Public' 'tp-schtasks-mshta' `
        'mshta.exe C:\Users\Public\WTDL-Test-WTD-005.hta'
    New-TestTaskPowerShell '5. Register-ScheduledTask, program under %PUBLIC%' 'tp-env-public' `
        '%PUBLIC%\WTDL-Test-WTD-005.exe' '' 'WTDL-Test WTD-005 true positive'

    Write-Host ''
    Write-Host '-- True negatives: WTD-005 should NOT detect these --' -ForegroundColor Cyan
    New-TestTaskPowerShell '6. Program in C:\Program Files' 'lookalike-program-files' `
        'C:\Program Files\WTDL-Test\Updater.exe' '' 'WTDL-Test WTD-005 look-alike'
    New-TestTaskPowerShell '7. w32tm.exe /resync' 'lookalike-w32tm' `
        "$env:WINDIR\System32\w32tm.exe" '/resync' 'WTDL-Test WTD-005 look-alike'
    New-TestTaskPowerShell '8. Program Files, "powershell.exe" only in the description' 'lookalike-description' `
        'C:\Program Files\WTDL-Test\Backup.exe' '' 'WTDL-Test WTD-005 look-alike: runs after powershell.exe updates'
}
finally {
    Write-Host ''
    Write-Host 'Cleaning up: deleting every WTDL-Test-WTD-005-* task' -ForegroundColor Cyan
    Get-ScheduledTask -TaskName "$prefix*" -ErrorAction SilentlyContinue |
        Unregister-ScheduledTask -Confirm:$false -ErrorAction SilentlyContinue
    $left = @(Get-ScheduledTask -TaskName "$prefix*" -ErrorAction SilentlyContinue)
    if ($left.Count -gt 0) {
        Write-Host "  $($left.Count) task(s) still present. Remove them in Task Scheduler." -ForegroundColor Yellow
    }
    else {
        Write-Host '  All test tasks removed.'
    }
}

Write-Host ''
Write-Host 'Done. Now export the logs: & C:\lab\Export-LabLogs.ps1 -Minutes 5' -ForegroundColor Green
