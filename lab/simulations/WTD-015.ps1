<#
.SYNOPSIS
    WTD-015 simulation, the wtdl-win01 (target) side: create and later remove the test account
    that wtdl-win02 logs on with. The attacker-side steps are in lab/simulations/WTD-015.md.

.DESCRIPTION
    -Action Setup
      1. Asks YOU to type a throwaway password (twice). It is never printed or saved; you type
         it again on wtdl-win02. The account is a normal user, NOT an administrator.
      2. Creates the local account WTDL-Test-WTD-015 and adds it to Remote Desktop Users
         (S-1-5-32-555, so it can use RDP) and Remote Management Users (S-1-5-32-580, so it can
         use PowerShell remoting). These two group changes also fire WTD-013.
      3. True negative: a PowerShell remoting logon from wtdl-win01 to ITSELF (localhost) with
         the test account. That is a network logon from the machine itself, which WTD-015
         must ignore.

    -Action Cleanup (after the wtdl-win02 steps, and after the test account has signed out)
      Signs out any leftover session of the test account, deletes its profile folder, deletes
      the account, and confirms everything is gone.

    True positives (from wtdl-win02, see WTD-015.md): RDP logon (type 10, plus NLA's type 3)
    and a PowerShell remoting logon (type 3, NTLM), both from 10.0.0.5.

.NOTES
    Run on wtdl-win01 as labadmin:
      & C:\lab\simulations\WTD-015.ps1 -Action Setup
      ... steps on wtdl-win02 ...
      & C:\lab\simulations\WTD-015.ps1 -Action Cleanup
    Then export the logs: & C:\lab\Export-LabLogs.ps1 -Minutes 30
#>
param(
    [Parameter(Mandatory = $true)]
    [ValidateSet('Setup', 'Cleanup')]
    [string]$Action
)
$ErrorActionPreference = 'Stop'

$user = 'WTDL-Test-WTD-015'
$groups = @(
    @{ Sid = 'S-1-5-32-555'; Label = 'Remote Desktop Users' },
    @{ Sid = 'S-1-5-32-580'; Label = 'Remote Management Users' }
)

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

if ($Action -eq 'Setup') {
    if (Get-LocalUser -Name $user -ErrorAction SilentlyContinue) {
        Write-Host "$user already exists. Run -Action Cleanup first." -ForegroundColor Yellow
        return
    }
    Write-Host "Choose a THROWAWAY password for $user (12+ characters, 3 of: upper, lower, digit, symbol)."
    Write-Host 'It is not saved anywhere. You will type it again on wtdl-win02.'
    $pw1 = Read-Host -AsSecureString 'Password'
    $pw2 = Read-Host -AsSecureString 'Same password again'
    $plain1 = [Runtime.InteropServices.Marshal]::PtrToStringBSTR([Runtime.InteropServices.Marshal]::SecureStringToBSTR($pw1))
    $plain2 = [Runtime.InteropServices.Marshal]::PtrToStringBSTR([Runtime.InteropServices.Marshal]::SecureStringToBSTR($pw2))
    $same = ($plain1 -ceq $plain2)
    $plain1 = $null; $plain2 = $null
    if (-not $same) {
        Write-Host 'The two passwords did not match. Nothing was created; run Setup again.' -ForegroundColor Yellow
        return
    }

    Write-Host ''
    Write-Host '-- Setup on wtdl-win01 (the target) --' -ForegroundColor Cyan
    Invoke-Step "Create local account $user (a normal user)" "New-LocalUser -Name $user -Password <typed>" {
        # New-LocalUser allows at most 48 characters of description.
        New-LocalUser -Name $user -Password $pw1 -Description 'WTDL test account, deleted by WTD-015.ps1' | Out-Null
    }
    if (-not (Get-LocalUser -Name $user -ErrorAction SilentlyContinue)) {
        Write-Host "The account was not created, so the other steps can't work. Nothing else was changed." -ForegroundColor Yellow
        return
    }
    foreach ($g in $groups) {
        $sid = $g.Sid
        Invoke-Step "Add to $($g.Label) ($sid)" "Add-LocalGroupMember -SID $sid -Member $user" {
            Add-LocalGroupMember -SID $sid -Member $user
        }
    }

    Write-Host ''
    Write-Host '-- True negative: PowerShell remoting from wtdl-win01 to itself --' -ForegroundColor Cyan
    $cred = New-Object System.Management.Automation.PSCredential ("$env:COMPUTERNAME\$user", $pw1)
    Invoke-Step 'Loopback remoting logon as the test account' "Invoke-Command -ComputerName localhost -Credential $env:COMPUTERNAME\$user { whoami }" {
        $who = Invoke-Command -ComputerName localhost -Credential $cred -ScriptBlock { whoami }
        Write-Host "  remote command ran as: $who"
    }
    $cred = $null; $pw1 = $null; $pw2 = $null

    Write-Host ''
    Write-Host 'Setup finished. Now do the steps on wtdl-win02 (lab/simulations/WTD-015.md),' -ForegroundColor Green
    Write-Host "then come back here and run:  & C:\lab\simulations\WTD-015.ps1 -Action Cleanup" -ForegroundColor Green
    return
}

# ---- Cleanup ----
$ErrorActionPreference = 'Continue'
Write-Host '-- Cleanup on wtdl-win01 --' -ForegroundColor Cyan
$account = Get-LocalUser -Name $user -ErrorAction SilentlyContinue
$sid = if ($account) { $account.SID.Value } else { $null }

# Sign out any session the test account still has (Active or Disconnected).
$sessions = @(quser 2>$null | Select-Object -Skip 1 | ForEach-Object {
    if ($_ -match '^\s*>?(\S+)\s+(?:\S+\s+)?(\d+)\s+(Active|Disc)') {
        if ($Matches[1] -eq $user.ToLower() -or $Matches[1] -eq $user) { [int]$Matches[2] }
    }
})
foreach ($id in $sessions) {
    Write-Host "  Signing out the test account's session $id"
    logoff $id
}
if ($sessions.Count -gt 0) { Start-Sleep -Seconds 10 }

if ($sid) {
    try {
        Get-CimInstance -ClassName Win32_UserProfile -ErrorAction Stop |
            Where-Object { $_.SID -eq $sid } |
            Remove-CimInstance -ErrorAction Stop
        Write-Host '  Profile folder deleted (or there was none).'
    }
    catch {
        Write-Host "  Could not delete the profile: $($_.Exception.Message)" -ForegroundColor Yellow
    }
    try { Remove-LocalUser -Name $user -ErrorAction Stop; Write-Host "  Account $user deleted." } catch {
        Write-Host "  Could not delete the account: $($_.Exception.Message)" -ForegroundColor Yellow
    }
}

$leftUser = Get-LocalUser -Name $user -ErrorAction SilentlyContinue
$leftProfile = Test-Path "C:\Users\$user"
if ($leftUser -or $leftProfile) {
    Write-Host "  WARNING: still present: $(if ($leftUser) { 'account ' })$(if ($leftProfile) { "C:\Users\$user" })" -ForegroundColor Yellow
}
else {
    Write-Host '  Test account and its profile are gone.'
}
Write-Host ''
Write-Host 'Done. Now export the logs: & C:\lab\Export-LabLogs.ps1 -Minutes 30' -ForegroundColor Green
