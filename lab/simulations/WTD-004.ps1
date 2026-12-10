<#
.SYNOPSIS
    WTD-004 simulation: script hosts and Office stand-ins starting shells, plus look-alikes.

.DESCRIPTION
    Everything is created in C:\lab\WTDL-Test-WTD-004\ and that folder is deleted at the end.
    Every child process only echoes or writes a "WTDL-Test WTD-004 ..." marker.

    Office is NOT installed on the lab VM. The Office cases use a STAND-IN: a copy of
    powershell.exe renamed to WINWORD.EXE or EXCEL.EXE. Sysmon then records the expected
    ParentImage (...\WINWORD.EXE), which tests the rule logic, but it does not prove how real
    Office behaves. The README marks these rows as "simulated parent".

    True positives (WTD-004 SHOULD fire on each child process):
      1. wscript.exe runs a .js file that starts cmd.exe                (real script host)
      2. cscript.exe runs a .js file that starts powershell.exe         (real script host)
      3. WINWORD.EXE stand-in starts cmd.exe                            (simulated parent)
      4. EXCEL.EXE stand-in starts powershell.exe                       (simulated parent)
      5. WINWORD.EXE stand-in starts wscript.exe                        (simulated parent)

    True negatives (WTD-004 should NOT fire):
      6. explorer.exe starts cmd.exe for a .bat file   (a user opening a batch file)
      7. powershell.exe starts cmd.exe                 (ordinary admin scripting)
      8. wscript.exe runs a .js file that starts nothing
      9. WINWORD.EXE stand-in starts findstr.exe        (Office parent, but not a shell)

    Commands are printed with a leading "#", so pasting this output back runs nothing.

.NOTES
    Run on the lab VM as labadmin. Then export the logs: & C:\lab\Export-LabLogs.ps1 -Minutes 5
#>
$ErrorActionPreference = 'Stop'
$dir = 'C:\lab\WTDL-Test-WTD-004'
$sys32 = "$env:WINDIR\System32"
$psExe = "$sys32\WindowsPowerShell\v1.0\powershell.exe"
$word = "$dir\WINWORD.EXE"
$excel = "$dir\EXCEL.EXE"

function Invoke-Test {
    param([string]$Label, [string]$FilePath, [string]$Arguments)
    Write-Host $Label
    Write-Host "  # $(Split-Path $FilePath -Leaf) $Arguments"
    try {
        Start-Process -FilePath $FilePath -ArgumentList $Arguments -Wait -WindowStyle Hidden
    }
    catch {
        Write-Host "  BLOCKED or FAILED: $($_.Exception.Message)" -ForegroundColor Yellow
    }
    Start-Sleep -Seconds 1
}

try {
    # --- Set-up: test folder, script files and Office stand-ins ---
    New-Item -ItemType Directory -Force -Path $dir | Out-Null

    # JScript files. WScript.Shell.Run(command, 0 = hidden window, true = wait).
    Set-Content -Encoding Ascii -Path "$dir\WTDL-Test-wscript-cmd.js" -Value `
        'new ActiveXObject("WScript.Shell").Run("cmd.exe /c echo WTDL-Test WTD-004 chain: wscript-cmd", 0, true);'
    Set-Content -Encoding Ascii -Path "$dir\WTDL-Test-cscript-powershell.js" -Value `
        'new ActiveXObject("WScript.Shell").Run("powershell.exe -NoProfile -Command Write-Output WTDL-Test-WTD-004-chain-cscript-powershell", 0, true);'
    Set-Content -Encoding Ascii -Path "$dir\WTDL-Test-no-child.js" -Value `
        'var marker = "WTDL-Test WTD-004 look-alike: js-no-child";'
    Set-Content -Encoding Ascii -Path "$dir\WTDL-Test-explorer.bat" -Value `
        '@echo WTDL-Test WTD-004 look-alike: explorer-cmd'

    # Office stand-ins: renamed copies of powershell.exe.
    Copy-Item -Path $psExe -Destination $word -Force
    Copy-Item -Path $psExe -Destination $excel -Force

    Write-Host '-- True positives: WTD-004 should detect these --' -ForegroundColor Cyan
    # //B = batch mode (no pop-up dialogs), //Nologo = no banner.
    Invoke-Test '1. wscript.exe -> cmd.exe' "$sys32\wscript.exe" `
        "//B //Nologo `"$dir\WTDL-Test-wscript-cmd.js`""
    Invoke-Test '2. cscript.exe -> powershell.exe' "$sys32\cscript.exe" `
        "//B //Nologo `"$dir\WTDL-Test-cscript-powershell.js`""
    Invoke-Test '3. WINWORD.EXE stand-in -> cmd.exe' $word `
        "-NoProfile -Command `"Start-Process -FilePath cmd.exe -ArgumentList '/c echo WTDL-Test WTD-004 chain: word-cmd' -Wait -WindowStyle Hidden`""
    Invoke-Test '4. EXCEL.EXE stand-in -> powershell.exe' $excel `
        "-NoProfile -Command `"Start-Process -FilePath powershell.exe -ArgumentList '-NoProfile -Command Write-Output WTDL-Test-WTD-004-chain-excel-powershell' -Wait -WindowStyle Hidden`""
    Invoke-Test '5. WINWORD.EXE stand-in -> wscript.exe' $word `
        "-NoProfile -Command `"Start-Process -FilePath wscript.exe -ArgumentList '//B //Nologo $dir\WTDL-Test-no-child.js WTDL-Test-WTD-004-chain-word-wscript' -Wait`""

    Write-Host ''
    Write-Host '-- True negatives: WTD-004 should NOT detect these --' -ForegroundColor Cyan
    # explorer.exe hands the .bat to the running desktop shell, which starts cmd.exe.
    Write-Host '6. explorer.exe -> cmd.exe (opening a .bat file)'
    Write-Host "  # explorer.exe $dir\WTDL-Test-explorer.bat"
    try {
        Start-Process -FilePath "$env:WINDIR\explorer.exe" -ArgumentList "`"$dir\WTDL-Test-explorer.bat`""
    }
    catch {
        Write-Host "  BLOCKED or FAILED: $($_.Exception.Message)" -ForegroundColor Yellow
    }
    Start-Sleep -Seconds 3
    Invoke-Test '7. powershell.exe -> cmd.exe' "$sys32\cmd.exe" `
        '/c echo WTDL-Test WTD-004 look-alike: powershell-cmd'
    Invoke-Test '8. wscript.exe runs a .js file that starts nothing' "$sys32\wscript.exe" `
        "//B //Nologo `"$dir\WTDL-Test-no-child.js`" WTDL-Test-WTD-004-look-alike-js-no-child"
    Invoke-Test '9. WINWORD.EXE stand-in -> findstr.exe (not a shell)' $word `
        "-NoProfile -Command `"Start-Process -FilePath findstr.exe -ArgumentList '/c:WTDL-Test-WTD-004-look-alike-word-findstr NUL' -Wait -WindowStyle Hidden`""
}
finally {
    Write-Host ''
    Write-Host 'Cleaning up: deleting the test folder and stand-ins' -ForegroundColor Cyan
    Start-Sleep -Seconds 2
    Remove-Item -Path $dir -Recurse -Force -ErrorAction SilentlyContinue
    if (Test-Path $dir) {
        Write-Host "  Could not delete $dir yet. Delete it by hand once nothing is using it." -ForegroundColor Yellow
    }
}

Write-Host ''
Write-Host 'Done. Now export the logs: & C:\lab\Export-LabLogs.ps1 -Minutes 5' -ForegroundColor Green
