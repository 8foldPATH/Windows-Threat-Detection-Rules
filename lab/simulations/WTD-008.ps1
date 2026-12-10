<#
.SYNOPSIS
    WTD-008 simulation: suspicious files in the Startup folders, plus look-alikes.

.DESCRIPTION
    Creates harmless files named WTDL-Test-WTD-008* in the per-user and all-users Startup
    folders, then deletes every one of them at the end (in a "finally" block). The files exist
    for a few seconds only, long before any logon, so nothing ever runs from them. The scripts
    contain only a comment; the .exe is a copy of whoami.exe.

    Startup folders:
      per-user:  %APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup
      all users: C:\ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp

    True positives (WTD-008 SHOULD fire on each):
      1. per-user:  WTDL-Test-WTD-008.bat     (written by PowerShell)
      2. per-user:  WTDL-Test-WTD-008.vbs     (written by PowerShell)
      3. all users: WTDL-Test-WTD-008.exe     (a copy of whoami.exe)
      4. per-user:  WTDL-Test-WTD-008.hta     (written by PowerShell)
      5. per-user:  WTDL-Test-WTD-008-ps.lnk  (shortcut made by PowerShell, target: hidden powershell.exe)

    True negatives (WTD-008 should NOT fire):
      6. per-user:  WTDL-Test-WTD-008-app.lnk copied in by robocopy.exe (like an installer placing a shortcut)
      7. per-user:  WTDL-Test-WTD-008-readme.txt (not an executable type)
      8. FAKE folder C:\lab\WTDL-Test-WTD-008\Start Menu\Programs\Startup\WTDL-Test-WTD-008.bat
         (Sysmon logs it, because its filter only needs "\Start Menu\Programs\Startup\",
         but Windows never runs anything from there)

    Commands are printed with a leading "#", so pasting this output back runs nothing.

.NOTES
    Run on the lab VM as labadmin (the all-users folder needs admin rights).
    Then export the logs: & C:\lab\Export-LabLogs.ps1 -Minutes 5
#>
$ErrorActionPreference = 'Stop'
$name = 'WTDL-Test-WTD-008'
$userStartup = [Environment]::GetFolderPath('Startup')
$allStartup = [Environment]::GetFolderPath('CommonStartup')
$staging = "C:\lab\$name"
$fakeStartup = "$staging\Start Menu\Programs\Startup"
$created = New-Object System.Collections.Generic.List[string]

function Invoke-Test {
    param([string]$Label, [string]$Path, [scriptblock]$Action)
    Write-Host $Label
    Write-Host "  # $Path"
    $created.Add($Path)
    try {
        & $Action
        Write-Host '  created'
    }
    catch {
        Write-Host "  BLOCKED or FAILED: $($_.Exception.Message)" -ForegroundColor Yellow
    }
    Start-Sleep -Seconds 1
}

function New-Shortcut {
    param([string]$Path, [string]$Target, [string]$Arguments)
    $shell = New-Object -ComObject WScript.Shell
    $shortcut = $shell.CreateShortcut($Path)
    $shortcut.TargetPath = $Target
    $shortcut.Arguments = $Arguments
    $shortcut.Save()
}

try {
    Write-Host "Per-user Startup folder:  $userStartup"
    Write-Host "All-users Startup folder: $allStartup"
    New-Item -ItemType Directory -Force -Path $staging, $fakeStartup | Out-Null

    Write-Host ''
    Write-Host '-- True positives: WTD-008 should detect these --' -ForegroundColor Cyan
    Invoke-Test '1. .bat in the per-user Startup folder' "$userStartup\$name.bat" {
        Set-Content -Encoding Ascii -Path "$userStartup\$name.bat" -Value '@rem WTDL-Test WTD-008'
    }
    Invoke-Test '2. .vbs in the per-user Startup folder' "$userStartup\$name.vbs" {
        Set-Content -Encoding Ascii -Path "$userStartup\$name.vbs" -Value "' WTDL-Test WTD-008"
    }
    Invoke-Test '3. .exe (copy of whoami.exe) in the all-users Startup folder' "$allStartup\$name.exe" {
        Copy-Item -Path "$env:WINDIR\System32\whoami.exe" -Destination "$allStartup\$name.exe" -Force
    }
    Invoke-Test '4. .hta in the per-user Startup folder' "$userStartup\$name.hta" {
        Set-Content -Encoding Ascii -Path "$userStartup\$name.hta" -Value '<!-- WTDL-Test WTD-008 -->'
    }
    Invoke-Test '5. .lnk made by PowerShell, target hidden powershell.exe' "$userStartup\$name-ps.lnk" {
        New-Shortcut -Path "$userStartup\$name-ps.lnk" -Target 'powershell.exe' `
            -Arguments '-NoProfile -WindowStyle Hidden -Command Write-Output WTDL-Test'
    }

    Write-Host ''
    Write-Host '-- True negatives: WTD-008 should NOT detect these --' -ForegroundColor Cyan
    # The shortcut is made in the staging folder first (not logged), then copied in by robocopy.exe.
    # robocopy takes <source folder> <destination folder> <file>, so no path ends in a backslash.
    New-Shortcut -Path "$staging\$name-app.lnk" -Target 'C:\Program Files\WTDL-Test\App.exe' -Arguments ''
    Invoke-Test '6. .lnk copied in by robocopy.exe' "$userStartup\$name-app.lnk" {
        Start-Process -FilePath "$env:WINDIR\System32\robocopy.exe" `
            -ArgumentList "`"$staging`" `"$userStartup`" `"$name-app.lnk`" /NJH /NJS /NFL /NDL" -Wait -NoNewWindow
    }
    Invoke-Test '7. .txt in the per-user Startup folder' "$userStartup\$name-readme.txt" {
        Set-Content -Encoding Ascii -Path "$userStartup\$name-readme.txt" -Value 'WTDL-Test WTD-008 look-alike'
    }
    Invoke-Test '8. .bat in a FAKE ...\Start Menu\Programs\Startup folder' "$fakeStartup\$name.bat" {
        Set-Content -Encoding Ascii -Path "$fakeStartup\$name.bat" -Value '@rem WTDL-Test WTD-008 look-alike'
    }
}
finally {
    Write-Host ''
    Write-Host 'Cleaning up: deleting every WTDL-Test-WTD-008* file and the staging folder' -ForegroundColor Cyan
    foreach ($path in $created) {
        Remove-Item -LiteralPath $path -Force -ErrorAction SilentlyContinue
    }
    Remove-Item -LiteralPath $staging -Recurse -Force -ErrorAction SilentlyContinue
    $left = @(Get-ChildItem -Path $userStartup, $allStartup -Filter "$name*" -ErrorAction SilentlyContinue)
    if ($left.Count -gt 0 -or (Test-Path $staging)) {
        Write-Host '  Some test files are still present. Delete them by hand:' -ForegroundColor Yellow
        $left | ForEach-Object { Write-Host "    $($_.FullName)" -ForegroundColor Yellow }
    }
    else {
        Write-Host '  All test files removed.'
    }
}

Write-Host ''
Write-Host 'Done. Now export the logs: & C:\lab\Export-LabLogs.ps1 -Minutes 5' -ForegroundColor Green
