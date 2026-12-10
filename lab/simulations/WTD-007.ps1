<#
.SYNOPSIS
    WTD-007 simulation: Run/RunOnce registry values with suspicious data, plus look-alikes.

.DESCRIPTION
    Writes registry values named WTDL-Test-WTD-007-* and deletes every one of them at the end
    (in a "finally" block, so even if a test fails). The values exist for a few seconds only:
    nothing is left to run at the next logon. Most point to programs that don't exist.

    Two methods are used (reg.exe and PowerShell's Set-ItemProperty), and Sysmon event 13 records
    which program wrote each value.

    True positives (WTD-007 SHOULD fire on each):
      1. reg.exe,          HKCU Run:               hidden powershell.exe
      2. Set-ItemProperty, HKCU Run:               mshta.exe with a file in C:\Users\Public
      3. Set-ItemProperty, HKLM Run:               program in AppData\Local\Temp
      4. reg.exe,          HKCU RunOnce:           cmd.exe /c
      5. Set-ItemProperty, HKLM WOW6432Node Run:   rundll32.exe with a DLL in C:\Users\Public

    True negatives (WTD-007 should NOT fire):
      6. HKCU Run: "C:\Program Files\WTDL-Test\Tray.exe" /background
      7. HKCU Run: program in AppData\Local\WTDL-Test (per-user app, like Teams or OneDrive)
      8. HKCU Run: Program Files program, with "powershell" only in the value NAME
      9. A FAKE key, HKCU\Software\WTDL-Test-WTD-007\CurrentVersion\Run, with a powershell value.
         Sysmon logs it (its filter only needs "\CurrentVersion\Run"), but Windows never runs it.

    Commands are printed with a leading "#", so pasting this output back runs nothing.

.NOTES
    Run on the lab VM as labadmin (HKLM needs admin rights).
    Then export the logs: & C:\lab\Export-LabLogs.ps1 -Minutes 5
#>
$ErrorActionPreference = 'Stop'
$prefix = 'WTDL-Test-WTD-007-'
$reg = "$env:WINDIR\System32\reg.exe"
$hkcuRun = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'
$hkcuRunOnce = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce'
$hklmRun = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run'
$hklmWowRun = 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run'
$fakeKey = "HKCU:\Software\$($prefix.TrimEnd('-'))"
$fakeRun = "$fakeKey\CurrentVersion\Run"

# Every value written, so the cleanup knows what to delete.
$written = New-Object System.Collections.Generic.List[object]

function Set-TestValueReg {
    param([string]$Label, [string]$Key, [string]$Name, [string]$Data)
    Write-Host $Label
    # reg.exe uses HKCU\... rather than PowerShell's HKCU:\...
    $regKey = $Key -replace '^HKCU:\\', 'HKCU\' -replace '^HKLM:\\', 'HKLM\'
    $arguments = "add `"$regKey`" /v `"$prefix$Name`" /t REG_SZ /d `"$Data`" /f"
    Write-Host "  # reg.exe $arguments"
    $written.Add(@($Key, "$prefix$Name"))
    try {
        Start-Process -FilePath $reg -ArgumentList $arguments -Wait -NoNewWindow
    }
    catch {
        Write-Host "  BLOCKED or FAILED: $($_.Exception.Message)" -ForegroundColor Yellow
    }
    Start-Sleep -Seconds 1
}

function Set-TestValuePowerShell {
    param([string]$Label, [string]$Key, [string]$Name, [string]$Data)
    Write-Host $Label
    Write-Host "  # Set-ItemProperty -Path '$Key' -Name '$prefix$Name' -Value '$Data'"
    $written.Add(@($Key, "$prefix$Name"))
    try {
        if (-not (Test-Path $Key)) { New-Item -Path $Key -Force | Out-Null }
        Set-ItemProperty -Path $Key -Name "$prefix$Name" -Value $Data -Type String
        Write-Host '  written'
    }
    catch {
        Write-Host "  BLOCKED or FAILED: $($_.Exception.Message)" -ForegroundColor Yellow
    }
    Start-Sleep -Seconds 1
}

try {
    Write-Host '-- True positives: WTD-007 should detect these --' -ForegroundColor Cyan
    Set-TestValueReg '1. reg.exe, HKCU Run, hidden PowerShell' $hkcuRun 'tp-powershell' `
        'powershell.exe -NoProfile -WindowStyle Hidden -Command Write-Output WTDL-Test'
    Set-TestValuePowerShell '2. Set-ItemProperty, HKCU Run, mshta + Users\Public' $hkcuRun 'tp-mshta' `
        'mshta.exe C:\Users\Public\WTDL-Test-WTD-007.hta'
    Set-TestValuePowerShell '3. Set-ItemProperty, HKLM Run, AppData\Local\Temp' $hklmRun 'tp-temp' `
        "$env:LOCALAPPDATA\Temp\WTDL-Test-WTD-007.exe"
    Set-TestValueReg '4. reg.exe, HKCU RunOnce, cmd.exe /c' $hkcuRunOnce 'tp-runonce-cmd' `
        'cmd.exe /c echo WTDL-Test WTD-007'
    Set-TestValuePowerShell '5. Set-ItemProperty, HKLM WOW6432Node Run, rundll32' $hklmWowRun 'tp-wow64-rundll32' `
        'rundll32.exe C:\Users\Public\WTDL-Test-WTD-007.dll,Start'

    Write-Host ''
    Write-Host '-- True negatives: WTD-007 should NOT detect these --' -ForegroundColor Cyan
    Set-TestValuePowerShell '6. HKCU Run, Program Files' $hkcuRun 'lookalike-program-files' `
        '"C:\Program Files\WTDL-Test\Tray.exe" /background'
    Set-TestValuePowerShell '7. HKCU Run, per-user app in AppData\Local' $hkcuRun 'lookalike-appdata-app' `
        "`"$env:LOCALAPPDATA\WTDL-Test\App\WTDL-TestApp.exe`" --autostart"
    Set-TestValuePowerShell '8. HKCU Run, "powershell" only in the value name' $hkcuRun 'lookalike-powershell-updater' `
        '"C:\Program Files\WTDL-Test\Updater.exe"'
    Set-TestValuePowerShell '9. Fake key ...\WTDL-Test-WTD-007\CurrentVersion\Run (never run by Windows)' $fakeRun 'lookalike-fake-key' `
        'powershell.exe -NoProfile -Command Write-Output WTDL-Test'
}
finally {
    Write-Host ''
    Write-Host 'Cleaning up: deleting every WTDL-Test-WTD-007-* value and the fake key' -ForegroundColor Cyan
    foreach ($item in $written) {
        Remove-ItemProperty -Path $item[0] -Name $item[1] -ErrorAction SilentlyContinue
    }
    Remove-Item -Path $fakeKey -Recurse -Force -ErrorAction SilentlyContinue
    $left = 0
    foreach ($key in @($hkcuRun, $hkcuRunOnce, $hklmRun, $hklmWowRun)) {
        $props = Get-ItemProperty -Path $key -ErrorAction SilentlyContinue
        if ($props) {
            $left += @($props.PSObject.Properties.Name | Where-Object { $_ -like "$prefix*" }).Count
        }
    }
    if (Test-Path $fakeKey) { $left++ }
    if ($left -gt 0) {
        Write-Host "  $left value(s) or key(s) still present. Remove them in regedit." -ForegroundColor Yellow
    }
    else {
        Write-Host '  All test values removed.'
    }
}

Write-Host ''
Write-Host 'Done. Now export the logs: & C:\lab\Export-LabLogs.ps1 -Minutes 5' -ForegroundColor Green
