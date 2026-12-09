<#
.SYNOPSIS
    WTD-002 simulation: harmless PowerShell download cradles, plus look-alikes that must not match.

.DESCRIPTION
    Starts a tiny web server on 127.0.0.1 only (nothing leaves the VM). It serves a one-line
    script that prints "WTDL-Test WTD-002 downloaded script ran".

    True positives (WTD-002 SHOULD fire on each): a child powershell.exe downloads that script
    into memory and runs it straight away, five ways:
      1. Net.WebClient DownloadString, short execute alias
      2. System.Net.WebClient DownloadString, long execute cmdlet name
      3. Invoke-WebRequest, then run its .Content
      4. Invoke-RestMethod piped into the execute alias
      5. Net.WebClient DownloadData, bytes decoded to text, then run

    Microsoft Defender may block some of these before powershell.exe starts (it flagged test 3
    as Trojan:Win32/ClickFix.CCB!MTB on 9 December 2026). A blocked test prints "BLOCKED" and
    the script carries on. A blocked process never runs, so it produces no 4104 event.

    True negatives (WTD-002 should NOT fire):
      6. Invoke-WebRequest saving the file to disk (download only, nothing run)
      7. Net.WebClient DownloadFile saving to disk (download only, nothing run)
      8. The execute cmdlet on a local string (run only, nothing downloaded)

    Why the execute command names are built from pieces below: script block logging (4104)
    records THIS script's text too. The rule needs a download method AND an execute method in
    one script block, so writing both here in full would make this script itself a hit.
    Only the child processes contain the full cradle text.

    Every child command ends with a "# WTDL-Test WTD-002 ..." comment, so its events are easy
    to find with chainsaw search. Files created are named WTDL-Test-* and removed at the end.

.NOTES
    Run on the lab VM as labadmin. Then export the logs: & C:\lab\Export-LabLogs.ps1 -Minutes 15
#>
$ErrorActionPreference = 'Stop'
$powershell = "$env:WINDIR\System32\WindowsPowerShell\v1.0\powershell.exe"

$port = 8402
$prefix = "http://127.0.0.1:$port/"
$url = "${prefix}WTDL-Test-WTD-002.ps1"
$payload = "Write-Output 'WTDL-Test WTD-002 downloaded script ran'"
$outFile1 = 'C:\lab\WTDL-Test-WTD-002-save-to-disk.txt'
$outFile2 = 'C:\lab\WTDL-Test-WTD-002-downloadfile.txt'

# Execute command names, assembled at runtime (see .DESCRIPTION).
$runShort = 'I' + 'EX'
$runLong = 'Invoke-' + 'Expression'

# --- Local web server, in a background job so this script can carry on ---
Write-Host "Starting local web server on $prefix" -ForegroundColor Cyan
$server = Start-Job -ArgumentList $prefix, $payload -ScriptBlock {
    param($prefix, $payload)
    $listener = New-Object System.Net.HttpListener
    $listener.Prefixes.Add($prefix)
    $listener.Start()
    try {
        while ($listener.IsListening) {
            $context = $listener.GetContext()
            $bytes = [Text.Encoding]::UTF8.GetBytes($payload)
            $context.Response.ContentType = 'text/plain'
            $context.Response.ContentLength64 = $bytes.Length
            $context.Response.OutputStream.Write($bytes, 0, $bytes.Length)
            $context.Response.Close()
        }
    }
    finally {
        $listener.Stop()
    }
}

function Invoke-Child {
    param([string]$Label, [string]$Command)
    Write-Host "$Label"
    # Printed with a leading "#" so that pasting this output back into PowerShell runs nothing.
    Write-Host "  # powershell.exe -NoProfile -Command $Command"
    try {
        & $powershell -NoProfile -Command $Command
    }
    catch {
        # Microsoft Defender may block a cradle before powershell.exe starts ("Access is denied").
        # Report it and carry on with the remaining tests.
        Write-Host "  BLOCKED or FAILED: $($_.Exception.Message)" -ForegroundColor Yellow
    }
    Start-Sleep -Seconds 1
}

try {
    # Wait (up to 15 seconds) until the server accepts connections.
    $ready = $false
    for ($i = 0; $i -lt 30 -and -not $ready; $i++) {
        try {
            $tcp = New-Object Net.Sockets.TcpClient('127.0.0.1', $port)
            $tcp.Close()
            $ready = $true
        }
        catch {
            Start-Sleep -Milliseconds 500
        }
    }
    if (-not $ready) {
        Receive-Job $server
        throw "Local web server did not start on port $port."
    }

    Write-Host ''
    Write-Host '-- True positives: WTD-002 should detect these --' -ForegroundColor Cyan
    Invoke-Child '1. WebClient DownloadString, short alias' `
        "$runShort (New-Object Net.WebClient).DownloadString('$url') # WTDL-Test WTD-002 cradle: webclient-short"
    Invoke-Child '2. System.Net.WebClient DownloadString, long cmdlet name' `
        "$runLong ((New-Object System.Net.WebClient).DownloadString('$url')) # WTDL-Test WTD-002 cradle: webclient-long"
    Invoke-Child '3. Invoke-WebRequest, run .Content' `
        "$runShort (Invoke-WebRequest -UseBasicParsing -Uri '$url').Content # WTDL-Test WTD-002 cradle: webrequest-content"
    Invoke-Child '4. Invoke-RestMethod piped to the execute alias' `
        "Invoke-RestMethod -Uri '$url' | $runShort # WTDL-Test WTD-002 cradle: restmethod-pipe"
    Invoke-Child '5. WebClient DownloadData, bytes decoded then run' `
        "$runShort ([Text.Encoding]::UTF8.GetString((New-Object Net.WebClient).DownloadData('$url'))) # WTDL-Test WTD-002 cradle: webclient-downloaddata"

    Write-Host ''
    Write-Host '-- True negatives: WTD-002 should NOT detect these --' -ForegroundColor Cyan
    Invoke-Child '6. Invoke-WebRequest saving to disk (download only)' `
        "Invoke-WebRequest -UseBasicParsing -Uri '$url' -OutFile '$outFile1' # WTDL-Test WTD-002 look-alike: save-to-disk"
    Invoke-Child '7. WebClient DownloadFile saving to disk (download only)' `
        "(New-Object Net.WebClient).DownloadFile('$url', '$outFile2') # WTDL-Test WTD-002 look-alike: downloadfile"
    Invoke-Child '8. Execute cmdlet on a local string (run only)' `
        "$runLong 'Write-Output ''WTDL-Test WTD-002 local string ran''' # WTDL-Test WTD-002 look-alike: local-string"
}
finally {
    Write-Host ''
    Write-Host 'Cleaning up: stopping the web server and deleting test files' -ForegroundColor Cyan
    Stop-Job $server -ErrorAction SilentlyContinue
    Remove-Job $server -Force -ErrorAction SilentlyContinue
    Remove-Item $outFile1, $outFile2 -Force -ErrorAction SilentlyContinue
}

Write-Host ''
Write-Host 'Done. Now export the logs: & C:\lab\Export-LabLogs.ps1 -Minutes 15' -ForegroundColor Green
