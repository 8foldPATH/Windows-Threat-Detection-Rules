<#
.SYNOPSIS
    WTD-014 simulation: harmless Defender setting changes, plus two short-lived, scoped exclusions.

.DESCRIPTION
    SAFETY: Defender's protection stays ON throughout. This script never turns off real-time,
    behaviour, script or cloud protection: the project does not disable security controls.

    True positives (WTD-014 SHOULD fire, Defender event 5007 with an exclusion as the new value):
      1. Add-MpPreference -ExclusionExtension wtdltest014
         A made-up file extension: no file on the system uses it.
      2. Add-MpPreference -ExclusionPath C:\lab\WTDL-Test-WTD-014-excluded
         A made-up folder that the script never creates.
      Each exclusion is removed about 3 seconds after it is added, and the script checks it is
      gone. The cleanup block removes both again, in case anything fails part-way.

    True negatives (WTD-014 should NOT fire, also Defender event 5007):
      3. Set-MpPreference -ScanAvgCPULoadFactor  (scan CPU limit), then put back
      4. Set-MpPreference -SignatureUpdateInterval (hours between update checks), then put back
      5. Removing each exclusion again (logged as 5007 too)

    NOT run, by design: turning any protection off (DisableRealtimeMonitoring and similar, or
    event 5001). Those parts of the rule are checked against synthetic events only.

    It first REPORTS (and does not change) Tamper Protection and real-time protection status,
    and reports them again at the end.

.NOTES
    Run on the lab VM as labadmin. Then export the logs: & C:\lab\Export-LabLogs.ps1 -Minutes 5
#>
$ErrorActionPreference = 'Stop'

$extension = 'wtdltest014'
$path      = 'C:\lab\WTDL-Test-WTD-014-excluded'

function Show-Status {
    param([string]$When)
    try {
        $s = Get-MpComputerStatus
        Write-Host "  [$When] RealTimeProtectionEnabled: $($s.RealTimeProtectionEnabled); IsTamperProtected: $($s.IsTamperProtected); AMRunningMode: $($s.AMRunningMode)"
    }
    catch {
        Write-Host "  [$When] Could not read Defender status: $($_.Exception.Message)" -ForegroundColor Yellow
    }
}

function Test-Excluded {
    $p = Get-MpPreference
    [pscustomobject]@{
        Extension = @($p.ExclusionExtension) -contains $extension
        Path      = @($p.ExclusionPath) -contains $path
    }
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

Write-Host '-- Defender status (reported only, nothing is changed) --' -ForegroundColor Cyan
Show-Status 'before'
$before = Get-MpPreference
$cpu = $before.ScanAvgCPULoadFactor
$interval = $before.SignatureUpdateInterval
Write-Host "  ScanAvgCPULoadFactor: $cpu; SignatureUpdateInterval: $interval"
$already = Test-Excluded
if ($already.Extension -or $already.Path) {
    Write-Host '  The test exclusions already exist. Stopping without changes.' -ForegroundColor Yellow
    return
}

try {
    Write-Host ''
    Write-Host '-- True negatives: harmless changes, each put back straight away --' -ForegroundColor Cyan
    $newCpu = if ($cpu -eq 45) { 40 } else { 45 }
    Invoke-Step "3. Scan CPU limit $cpu -> $newCpu -> $cpu" "Set-MpPreference -ScanAvgCPULoadFactor $newCpu; then $cpu" {
        Set-MpPreference -ScanAvgCPULoadFactor $newCpu
        Start-Sleep -Seconds 1
        Set-MpPreference -ScanAvgCPULoadFactor $cpu
    }
    $newInterval = if ($interval -eq 8) { 6 } else { 8 }
    Invoke-Step "4. Update check interval $interval -> $newInterval -> $interval hours" "Set-MpPreference -SignatureUpdateInterval $newInterval; then $interval" {
        Set-MpPreference -SignatureUpdateInterval $newInterval
        Start-Sleep -Seconds 1
        Set-MpPreference -SignatureUpdateInterval $interval
    }

    Write-Host ''
    Write-Host '-- True positives: scoped exclusions, each removed after about 3 seconds --' -ForegroundColor Cyan
    Invoke-Step "1. Exclusion for the made-up extension .$extension" "Add-MpPreference -ExclusionExtension $extension; then Remove-MpPreference" {
        Add-MpPreference -ExclusionExtension $extension
        Start-Sleep -Seconds 3
        Remove-MpPreference -ExclusionExtension $extension
    }
    Invoke-Step "2. Exclusion for the made-up folder $path" "Add-MpPreference -ExclusionPath $path; then Remove-MpPreference" {
        Add-MpPreference -ExclusionPath $path
        Start-Sleep -Seconds 3
        Remove-MpPreference -ExclusionPath $path
    }
}
finally {
    # Never let a cleanup error stop the other cleanup steps.
    $ErrorActionPreference = 'Continue'
    Write-Host ''
    Write-Host 'Cleaning up: making sure both exclusions are gone and both settings are back' -ForegroundColor Cyan
    try { Remove-MpPreference -ExclusionExtension $extension -ErrorAction Stop } catch { }
    try { Remove-MpPreference -ExclusionPath $path -ErrorAction Stop } catch { }
    try { Set-MpPreference -ScanAvgCPULoadFactor $cpu -SignatureUpdateInterval $interval -ErrorAction Stop } catch { }

    $after = Get-MpPreference
    $left = Test-Excluded
    if ($left.Extension -or $left.Path) {
        Write-Host '  WARNING: a test exclusion is still present. Remove it with Remove-MpPreference.' -ForegroundColor Yellow
    }
    else {
        Write-Host '  Both test exclusions are gone.'
    }
    Write-Host "  ScanAvgCPULoadFactor: $($after.ScanAvgCPULoadFactor) (was $cpu); SignatureUpdateInterval: $($after.SignatureUpdateInterval) (was $interval)"
    Show-Status 'after'
}

Write-Host ''
Write-Host 'Done. Now export the logs: & C:\lab\Export-LabLogs.ps1 -Minutes 5' -ForegroundColor Green
