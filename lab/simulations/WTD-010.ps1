<#
.SYNOPSIS
    WTD-010 simulation: credential-dumping COMMAND LINES with harmless targets, plus look-alikes.

.DESCRIPTION
    SAFETY: this script never dumps LSASS and never downloads ProcDump.
      - The comsvcs.dll MiniDump tests use the genuine Windows command, but the target is a
        harmless ping.exe that this script starts. The ping dump is deleted afterwards.
      - The "procdump.exe" tests use a COPY OF whoami.exe RENAMED procdump.exe. whoami does not
        understand the -ma / -mm options, prints an error and exits: nothing is dumped. Sysmon
        event 1 still records the attacker-style command line, which is what WTD-010 looks at.

    True positives (WTD-010 SHOULD fire on each, if the process is allowed to start):
      1. rundll32 comsvcs.dll, MiniDump <ping PID> <file>.dmp full
      2. rundll32 comsvcs.dll, #24 <ping PID> <file>.dmp full   (MiniDump by ordinal)
      3. procdump.exe (renamed whoami) -accepteula -ma lsass.exe <file>.dmp
      4. procdump.exe (renamed whoami) -accepteula -mm lsass.exe <file>.dmp

    True negatives (WTD-010 should NOT fire):
      5. procdump.exe (renamed whoami) -accepteula -ma notepad.exe <file>.dmp  (not LSASS)
      6. tasklist /fi "imagename eq lsass.exe"                                 (names LSASS, no dump)
      7. cmd /c dir C:\Windows\System32\comsvcs.dll                             (names comsvcs, no MiniDump)

    Defender may block the comsvcs MiniDump tests even though the target is ping.exe. If it
    does, the script reports it and carries on.

.NOTES
    Run on the lab VM as labadmin. Then export the logs: & C:\lab\Export-LabLogs.ps1 -Minutes 5
#>
$ErrorActionPreference = 'Stop'

$work = 'C:\lab\WTDL-Test-WTD-010'
$fakeProcDump = Join-Path $work 'procdump.exe'
$ping = $null

function Invoke-Test {
    param([string]$Label, [string]$FilePath, [string]$Arguments, [string]$DumpFile)
    Write-Host $Label
    Write-Host "  # $FilePath $Arguments"
    try {
        $p = Start-Process -FilePath $FilePath -ArgumentList $Arguments -Wait -PassThru -NoNewWindow
        Write-Host "  exit code $($p.ExitCode)"
        if ($DumpFile) {
            if (Test-Path $DumpFile) {
                Write-Host "  dump file created: $((Get-Item $DumpFile).Length) bytes (deleted at the end)"
            }
            else {
                Write-Host '  no dump file was created'
            }
        }
    }
    catch {
        Write-Host "  BLOCKED or FAILED: $($_.Exception.Message)" -ForegroundColor Yellow
    }
    Start-Sleep -Seconds 1
}

try {
    New-Item -ItemType Directory -Path $work -Force | Out-Null
    Copy-Item -Path "$env:SystemRoot\System32\whoami.exe" -Destination $fakeProcDump -Force

    # A harmless process to dump instead of LSASS.
    $ping = Start-Process -FilePath ping.exe -ArgumentList '-n 120 127.0.0.1' -PassThru -WindowStyle Hidden
    Start-Sleep -Seconds 1
    Write-Host "Harmless target for the comsvcs tests: ping.exe PID $($ping.Id)" -ForegroundColor Cyan

    Write-Host ''
    Write-Host '-- True positives: WTD-010 should detect these --' -ForegroundColor Cyan
    $dump1 = Join-Path $work 'WTDL-Test-WTD-010-ping1.dmp'
    Invoke-Test '1. comsvcs.dll MiniDump (by name), target ping.exe' 'rundll32.exe' "C:\Windows\System32\comsvcs.dll, MiniDump $($ping.Id) $dump1 full" $dump1
    $dump2 = Join-Path $work 'WTDL-Test-WTD-010-ping2.dmp'
    Invoke-Test '2. comsvcs.dll #24 (MiniDump by ordinal), target ping.exe' 'rundll32.exe' "C:\Windows\System32\comsvcs.dll, #24 $($ping.Id) $dump2 full" $dump2
    $dump3 = Join-Path $work 'WTDL-Test-WTD-010-lsass3.dmp'
    Invoke-Test '3. procdump stand-in (renamed whoami) -ma lsass.exe' $fakeProcDump "-accepteula -ma lsass.exe $dump3" $dump3
    $dump4 = Join-Path $work 'WTDL-Test-WTD-010-lsass4.dmp'
    Invoke-Test '4. procdump stand-in (renamed whoami) -mm lsass.exe' $fakeProcDump "-accepteula -mm lsass.exe $dump4" $dump4

    Write-Host ''
    Write-Host '-- True negatives: WTD-010 should NOT detect these --' -ForegroundColor Cyan
    $dump5 = Join-Path $work 'WTDL-Test-WTD-010-notepad5.dmp'
    Invoke-Test '5. procdump stand-in -ma notepad.exe (not LSASS)' $fakeProcDump "-accepteula -ma notepad.exe $dump5" $dump5
    Invoke-Test '6. tasklist filtered on lsass.exe (no dump)' 'tasklist.exe' '/fi "imagename eq lsass.exe"' ''
    Invoke-Test '7. dir comsvcs.dll (no MiniDump)' 'cmd.exe' '/c dir C:\Windows\System32\comsvcs.dll' ''
}
finally {
    Write-Host ''
    Write-Host 'Cleaning up: stopping ping.exe and deleting C:\lab\WTDL-Test-WTD-010' -ForegroundColor Cyan
    if ($ping -and -not $ping.HasExited) { Stop-Process -Id $ping.Id -Force -ErrorAction SilentlyContinue }
    Start-Sleep -Seconds 1
    Remove-Item -Path $work -Recurse -Force -ErrorAction SilentlyContinue
    if (Test-Path $work) {
        Write-Host "  WARNING: $work still exists; delete it by hand." -ForegroundColor Yellow
    }
    else {
        Write-Host '  All test files removed.'
    }
}

Write-Host ''
Write-Host 'Done. Now export the logs: & C:\lab\Export-LabLogs.ps1 -Minutes 5' -ForegroundColor Green
