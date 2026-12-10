<#
.SYNOPSIS
    WTD-013 simulation: add a test account to privileged and ordinary local groups, then undo it.

.DESCRIPTION
    SAFETY: one test account is created DISABLED, with a random 14-character password that is
    generated in memory and never printed or saved. It never logs on. Every group change is
    undone, and the account and the test group are deleted in the cleanup block at the end.
    Groups are found by their well-known SIDs, so the script works in any Windows language.

    True positives (WTD-013 SHOULD fire, Security 4732 to a privileged group):
      1. net localgroup Administrators WTDL-Test-WTD-013 /add       (the classic attacker command)
      2. Add-LocalGroupMember Remote Desktop Users  (S-1-5-32-555)
      3. Add-LocalGroupMember Backup Operators      (S-1-5-32-551)

    True negatives (WTD-013 should NOT fire):
      - Windows puts every new local account in its hidden primary group "None" (4728, SID -513)
      4. Add-LocalGroupMember WTDL-Test-WTD-013-Group (a custom local group made for the test)
      - Removing the account from each group (4733), and the other account events (4720, 4726...)
    (Only "net user /add" also adds the account to Users with a 4732; New-LocalUser, used here,
    doesn't. The lab's real "Users" 4732 from WTD-012 is reused as a true negative instead.)

.NOTES
    Run on the lab VM as labadmin. Then export the logs: & C:\lab\Export-LabLogs.ps1 -Minutes 5
#>
$ErrorActionPreference = 'Stop'

$user  = 'WTDL-Test-WTD-013'
$group = 'WTDL-Test-WTD-013-Group'
$privileged = @(
    @{ Sid = 'S-1-5-32-555'; Label = 'Remote Desktop Users' },
    @{ Sid = 'S-1-5-32-551'; Label = 'Backup Operators' }
)

function New-RandomPassword {
    # 10 random letters, digits and symbols, plus a fixed ending: 14 characters in total.
    # The ending guarantees Windows' complexity rule. Built in memory only.
    $chars = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!#%+=?'
    $bytes = New-Object byte[] 10
    [System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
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
    Write-Host '-- Setup (also logs the automatic primary-group 4728: a true negative) --' -ForegroundColor Cyan
    Invoke-Step "Create $user (disabled)" "New-LocalUser -Name $user -Password <random>; Disable-LocalUser" {
        $secure = ConvertTo-SecureString (New-RandomPassword) -AsPlainText -Force
        New-LocalUser -Name $user -Password $secure -Description 'WTDL test account, deleted by WTD-013.ps1' | Out-Null
        Disable-LocalUser -Name $user
    }
    Invoke-Step "Create local group $group" "New-LocalGroup -Name $group" {
        New-LocalGroup -Name $group -Description 'WTDL test group, deleted by WTD-013.ps1' | Out-Null
    }
    $adminsName = (Get-LocalGroup -SID 'S-1-5-32-544').Name

    Write-Host ''
    Write-Host '-- True positives: WTD-013 should detect these --' -ForegroundColor Cyan
    Invoke-Step "1. Add to $adminsName (S-1-5-32-544) with net.exe" "net localgroup $adminsName $user /add" {
        $out = & net.exe localgroup $adminsName $user /add 2>&1
        if ($LASTEXITCODE -ne 0) { throw "net localgroup exit code ${LASTEXITCODE}: $out" }
    }
    $n = 2
    foreach ($g in $privileged) {
        $sid = $g.Sid
        Invoke-Step "$n. Add to $($g.Label) ($sid)" "Add-LocalGroupMember -SID $sid -Member $user" {
            Add-LocalGroupMember -SID $sid -Member $user
        }
        $n++
    }

    Write-Host ''
    Write-Host '-- True negative: WTD-013 should NOT detect this --' -ForegroundColor Cyan
    Invoke-Step "4. Add to custom group $group" "Add-LocalGroupMember -Group $group -Member $user" {
        Add-LocalGroupMember -Group $group -Member $user
    }
}
finally {
    # Never let a cleanup error stop the deletions below.
    $ErrorActionPreference = 'Continue'
    Write-Host ''
    Write-Host 'Cleaning up: removing group memberships, deleting the account and the test group' -ForegroundColor Cyan
    # Each step on its own, so one error (for example "not a member") can't skip the rest.
    foreach ($sid in @('S-1-5-32-544', 'S-1-5-32-555', 'S-1-5-32-551')) {
        try { Remove-LocalGroupMember -SID $sid -Member $user -ErrorAction Stop } catch { }
    }
    try { Remove-LocalGroupMember -Group $group -Member $user -ErrorAction Stop } catch { }
    try { Remove-LocalUser -Name $user -ErrorAction Stop } catch { }
    try { Remove-LocalGroup -Name $group -ErrorAction Stop } catch { }

    $leftUser  = Get-LocalUser  | Where-Object { $_.Name -like 'WTDL-Test-WTD-013*' }
    $leftGroup = Get-LocalGroup | Where-Object { $_.Name -like 'WTDL-Test-WTD-013*' }
    if ($leftUser -or $leftGroup) {
        Write-Host "  WARNING: still present: $(@($leftUser.Name) + @($leftGroup.Name) -join ', ')" -ForegroundColor Yellow
    }
    else {
        Write-Host '  Test account and test group deleted.'
    }
}

Write-Host ''
Write-Host 'Done. Now export the logs: & C:\lab\Export-LabLogs.ps1 -Minutes 5' -ForegroundColor Green
