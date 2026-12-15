<#
.SYNOPSIS
    Bring WIN11-TARGET back to a clean "ready to demo" state between dry runs.

.DESCRIPTION
    Removes leftover DATN-LAB firewall block rules, re-enables the lab account, clears
    stale operation journals, and resynchronises the clock. Run as Administrator on
    WIN11-TARGET after a rehearsal and before taking the "ready to demo" snapshot.

    This only undoes lab side effects on this host. It does NOT touch the SOC-AI
    control store; take a matching SOC-AI snapshot so the two stay in step.
#>
[CmdletBinding()]
param(
    [string]$Account = 'datn_lab01',
    [string]$ExecutorRoot = 'C:\ProgramData\DATN-LabResponse'
)
$ErrorActionPreference = 'Stop'
if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
        ).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run this reset as Administrator.'
}

Write-Host '== Removing leftover DATN-LAB firewall block rules =='
$rules = @(Get-NetFirewallRule -DisplayName 'DATN-LAB-*' -ErrorAction SilentlyContinue)
foreach ($rule in $rules) {
    Write-Host ("  removing " + $rule.DisplayName)
    Remove-NetFirewallRule -Name $rule.Name
}
if (-not $rules) { Write-Host '  none found' }

Write-Host '== Re-enabling the lab account =='
$user = Get-LocalUser -Name $Account -ErrorAction SilentlyContinue
if ($user) {
    Enable-LocalUser -Name $Account
    Write-Host ("  " + $Account + " Enabled=" + (Get-LocalUser -Name $Account).Enabled)
} else {
    Write-Host ("  account " + $Account + " not present; skipping")
}

Write-Host '== Clearing stale operation journals =='
$operations = Join-Path $ExecutorRoot 'operations'
if (Test-Path -LiteralPath $operations) {
    $stale = @(Get-ChildItem -LiteralPath $operations -Filter '*.json' -ErrorAction SilentlyContinue)
    foreach ($file in $stale) { Remove-Item -LiteralPath $file.FullName -Force }
    Write-Host ("  removed " + $stale.Count + " journal file(s)")
} else {
    Write-Host '  no operations directory; skipping'
}

Write-Host '== Resynchronising the clock =='
try {
    Start-Service w32time -ErrorAction SilentlyContinue
    & w32tm /resync /force | Out-Null
    Write-Host ('  ' + (& w32tm /query /status | Select-String 'Last Successful').ToString().Trim())
} catch {
    Write-Warning '  w32tm resync failed; set the clock manually before the demo'
}

Write-Host ''
Write-Host ('Reset complete at ' + (Get-Date).ToUniversalTime().ToString('o') + ' UTC.')
Write-Host 'Now re-run the collectors/Executor, confirm labctl ready, then snapshot both VMs.'
