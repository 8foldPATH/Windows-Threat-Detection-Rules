<#
.SYNOPSIS
    WTD-001 simulation: harmless PowerShell -EncodedCommand runs, plus look-alikes that must not match.

.DESCRIPTION
    True positives (WTD-001 SHOULD fire on each):
      Starts powershell.exe with a Base64-encoded command, using four spellings of the
      parameter: -EncodedCommand, -enc, -e and /enc.
      The encoded command only prints a marker string. Nothing is downloaded, changed or kept.

    True negatives (WTD-001 should NOT fire):
      Starts powershell.exe with commands that look similar: -ExecutionPolicy (which also
      starts with "-e") and a plain -Command.

    Every command prints a "WTDL-Test WTD-001" marker, so the events are easy to find
    and are recognisable later as test activity.

.NOTES
    Run on the lab VM. Then export the logs: & C:\lab\Export-LabLogs.ps1 -Minutes 15
#>
$ErrorActionPreference = 'Stop'
$powershell = "$env:WINDIR\System32\WindowsPowerShell\v1.0\powershell.exe"

# PowerShell expects -EncodedCommand values as Base64 of the command's UTF-16LE ("Unicode") bytes.
$payload = "Write-Output 'WTDL-Test WTD-001 encoded command'"
$encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($payload))
Write-Host "Payload: $payload"
Write-Host "Encoded: $encoded"

Write-Host ''
Write-Host '-- True positives: WTD-001 should detect these --' -ForegroundColor Cyan
foreach ($flag in @('-EncodedCommand', '-enc', '-e', '/enc')) {
    Write-Host "powershell.exe -NoProfile $flag <base64>"
    & $powershell -NoProfile $flag $encoded
    Start-Sleep -Seconds 1
}

Write-Host ''
Write-Host '-- True negatives: WTD-001 should NOT detect these --' -ForegroundColor Cyan
Write-Host 'powershell.exe -NoProfile -ExecutionPolicy Bypass -Command ...'
& $powershell -NoProfile -ExecutionPolicy Bypass -Command "Write-Output 'WTDL-Test WTD-001 look-alike: ExecutionPolicy'"
Start-Sleep -Seconds 1
Write-Host 'powershell.exe -NoProfile -Command ...'
& $powershell -NoProfile -Command "Write-Output 'WTDL-Test WTD-001 look-alike: plain command'"

Write-Host ''
Write-Host 'Done. Now export the logs: & C:\lab\Export-LabLogs.ps1 -Minutes 15' -ForegroundColor Green