<#
.SYNOPSIS
    WTD-012 simulation: create two local test accounts, make one an administrator, delete both.

.DESCRIPTION
    SAFETY: each test account gets a random password that is generated in memory and never
    printed or saved by this script. (Windows itself records test 1's command line, password
    included, in Sysmon 1 and Security 4688: that is how "net user /add" works, and the account
    is deleted minutes later.) Both accounts are disabled straight after creation, never log
    on, and are deleted in the cleanup block at the end.

    True positives (WTD-012 SHOULD fire, Security 4720 "A user account was created"):
      1. net user WTDL-Test-WTD-012a <random password> /add   (the classic attacker command)
      2. New-LocalUser WTDL-Test-WTD-012b                      (the PowerShell way)

    Also logged (for WTD-013, which looks at group changes):
      3. net localgroup Administrators WTDL-Test-WTD-012a /add (Security 4732)

    True negatives (WTD-012 should NOT fire): the other account events the same run logs, such
    as 4722 (account enabled), 4724 (password reset), 4725 (account disabled), 4738 (account
    changed), 4733 (removed from group) and 4726 (account deleted).

.NOTES
    Run on the lab VM as labadmin. Then export the logs: & C:\lab\Export-LabLogs.ps1 -Minutes 5
#>
$ErrorActionPreference = 'Stop'

$userA = 'WTDL-Test-WTD-012a'
$userB = 'WTDL-Test-WTD-012b'

function New-RandomPassword {
    # 10 random letters, digits and symbols, plus a fixed ending: 14 characters in total.
    # Longer passwords make "net user /add" stop and ask a Y/N question. Built in memory only.
    $chars = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!#%+=?'
    $bytes = New-Object byte[] 10
    [System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
    # The fixed ending guarantees an upper case letter, a lower case letter, a digit and a
    # symbol, so the password always meets Windows' complexity rule.
    (-join ($bytes | ForEach-Object { $chars[$_ % $chars.Length] })) + 'Qq7!'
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
    Start-Sleep -Seconds 1
}

try {
    Write-Host '-- True positives: WTD-012 should detect these (4720) --' -ForegroundColor Cyan

    Invoke-Step "1. net user $userA <random password> /add" "net user $userA ******** /add" {
        $pw = New-RandomPassword
        $out = & net.exe user $userA $pw /add 2>&1
        if ($LASTEXITCODE -ne 0) { throw "net user exit code ${LASTEXITCODE}: $out" }
        $pw = $null
    }

    Invoke-Step "2. New-LocalUser $userB" "New-LocalUser -Name $userB -Password <random>" {
        $secure = ConvertTo-SecureString (New-RandomPassword) -AsPlainText -Force
        New-LocalUser -Name $userB -Password $secure -Description 'WTDL test account, deleted by WTD-012.ps1' | Out-Null
    }

    Write-Host ''
    Write-Host '-- Also logged for WTD-013 (4732) --' -ForegroundColor Cyan
    Invoke-Step "3. net localgroup Administrators $userA /add" "net localgroup Administrators $userA /add" {
        $out = & net.exe localgroup Administrators $userA /add 2>&1
        if ($LASTEXITCODE -ne 0) { throw "net localgroup exit code ${LASTEXITCODE}: $out" }
    }

    Write-Host ''
    Write-Host '-- Disabling both accounts (logs 4725/4738, true negatives) --' -ForegroundColor Cyan
    foreach ($u in @($userA, $userB)) {
        Invoke-Step "Disable $u" "Disable-LocalUser -Name $u" { Disable-LocalUser -Name $u }
    }
}
finally {
    # Never let a cleanup error stop the account deletion below.
    $ErrorActionPreference = 'Continue'
    Write-Host ''
    Write-Host 'Cleaning up: removing from Administrators and deleting both accounts' -ForegroundColor Cyan
    & net.exe localgroup Administrators $userA /delete 2>&1 | Out-Null
    foreach ($u in @($userA, $userB)) {
        Remove-LocalUser -Name $u -ErrorAction SilentlyContinue
    }
    $left = Get-LocalUser | Where-Object { $_.Name -like 'WTDL-Test-WTD-012*' }
    if ($left) {
        Write-Host "  WARNING: still present: $($left.Name -join ', '). Delete with Remove-LocalUser." -ForegroundColor Yellow
    }
    else {
        Write-Host '  Both test accounts deleted.'
    }
}

Write-Host ''
Write-Host 'Done. Now export the logs: & C:\lab\Export-LabLogs.ps1 -Minutes 5' -ForegroundColor Green
