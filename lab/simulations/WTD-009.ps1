<#
.SYNOPSIS
    WTD-009 simulation: HARMLESS stand-in for LSASS credential dumping, plus look-alikes.

.DESCRIPTION
    SAFETY: this script never reads LSASS memory and never writes a dump file. It only OPENS a
    handle to lsass.exe with different access rights and closes it again straight away. Sysmon
    event 10 (Process Access) is logged when the handle is opened, which is the event the
    WTD-009 rule looks at, so this produces the same kind of event as a real credential dumping
    tool, without touching any credentials.

    It first REPORTS (and does not change) two protections that may block the test:
      - LSA protection (RunAsPPL): if LSASS runs as a protected process, memory-reading opens
        are refused, even for administrators.
      - Defender attack surface reduction rule "Block credential stealing from LSASS".

    True positives (WTD-009 SHOULD fire on each, if the open is allowed and logged):
      1. OpenProcess(lsass, 0x1010)  - the mask Mimikatz typically uses
      2. OpenProcess(lsass, 0x1410)  - query information + read memory
      3. .NET Process.Handle on lsass - opens with full access (.NET Framework asks for 0x1f0fff)

    True negatives (WTD-009 should NOT fire):
      4. OpenProcess(lsass, 0x1000)  - query limited information, as Windows itself does
      5. OpenProcess(lsass, 0x0400)  - query information only
      Plus Windows' own background accesses to LSASS during the run.

    To make the debug privilege available, the script calls .NET's
    Process.EnterDebugMode(), which enables SeDebugPrivilege in THIS PowerShell process only.

.NOTES
    Run on the lab VM as labadmin. Then export the logs: & C:\lab\Export-LabLogs.ps1 -Minutes 5
#>
$ErrorActionPreference = 'Stop'

Write-Host '-- Protections (reported only, nothing is changed) --' -ForegroundColor Cyan
$lsa = Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' -ErrorAction SilentlyContinue
Write-Host "  RunAsPPL value:     $(if ($null -ne $lsa.RunAsPPL) { $lsa.RunAsPPL } else { '(not set)' })"
Write-Host "  RunAsPPLBoot value: $(if ($null -ne $lsa.RunAsPPLBoot) { $lsa.RunAsPPLBoot } else { '(not set)' })"
try {
    $mp = Get-MpPreference
    $asrId = '9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2'  # Block credential stealing from LSASS
    $index = [array]::IndexOf(@($mp.AttackSurfaceReductionRules_Ids), $asrId)
    $state = if ($index -ge 0) { @($mp.AttackSurfaceReductionRules_Actions)[$index] } else { '(not configured)' }
    Write-Host "  Defender ASR 'Block credential stealing from LSASS': $state  (0 off, 1 block, 2 audit, 6 warn)"
}
catch {
    Write-Host "  Could not read Defender settings: $($_.Exception.Message)" -ForegroundColor Yellow
}

# Minimal Win32 calls: OpenProcess and CloseHandle only. Nothing here can read memory.
Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class WtdlTestHandle {
    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern IntPtr OpenProcess(uint access, bool inherit, int processId);
    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool CloseHandle(IntPtr handle);
}
'@

[System.Diagnostics.Process]::EnterDebugMode()
$lsassId = (Get-Process -Name lsass).Id
Write-Host ''
Write-Host "This PowerShell process: PID $PID. lsass.exe: PID $lsassId." -ForegroundColor Cyan
Write-Host '(Sysmon 10 has no command line: find these events by SourceProcessId = the PID above.)'

function Test-Open {
    param([string]$Label, [uint32]$Access)
    Write-Host $Label
    Write-Host ("  # OpenProcess(lsass, 0x{0:x}) then CloseHandle" -f $Access)
    try {
        $handle = [WtdlTestHandle]::OpenProcess($Access, $false, $lsassId)
        if ($handle -eq [IntPtr]::Zero) {
            $err = [Runtime.InteropServices.Marshal]::GetLastWin32Error()
            Write-Host "  REFUSED: Windows error $err ($((New-Object ComponentModel.Win32Exception $err).Message))" -ForegroundColor Yellow
        }
        else {
            [void][WtdlTestHandle]::CloseHandle($handle)
            Write-Host '  opened and closed (no memory read)'
        }
    }
    catch {
        Write-Host "  BLOCKED or FAILED: $($_.Exception.Message)" -ForegroundColor Yellow
    }
    Start-Sleep -Seconds 1
}

Write-Host ''
Write-Host '-- True negatives first: WTD-009 should NOT detect these --' -ForegroundColor Cyan
Test-Open '4. 0x1000 (query limited information, like Windows)' 0x1000
Test-Open '5. 0x0400 (query information)' 0x0400

Write-Host ''
Write-Host '-- True positives: WTD-009 should detect these --' -ForegroundColor Cyan
Test-Open '1. 0x1010 (the mask Mimikatz typically uses)' 0x1010
Test-Open '2. 0x1410 (query information + read memory)' 0x1410
Write-Host '3. .NET Process.Handle (full access)'
Write-Host '  # (Get-Process -Id <lsass>).Handle, then Dispose()'
try {
    $process = Get-Process -Id $lsassId
    $null = $process.Handle
    $process.Dispose()
    Write-Host '  opened and closed (no memory read)'
}
catch {
    Write-Host "  BLOCKED or REFUSED: $($_.Exception.Message)" -ForegroundColor Yellow
}

[System.Diagnostics.Process]::LeaveDebugMode()
Write-Host ''
Write-Host 'Done. Nothing to clean up: no files, no changes. Debug privilege released.' -ForegroundColor Green
Write-Host 'Now export the logs: & C:\lab\Export-LabLogs.ps1 -Minutes 5' -ForegroundColor Green
