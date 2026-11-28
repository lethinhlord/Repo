[CmdletBinding()]
param([Parameter(Mandatory=$true)][string]$Root)
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot 'Executor.Common.ps1')
if ([Security.Principal.WindowsIdentity]::GetCurrent().User.Value -cne 'S-1-5-18') { throw 'Canary must run as SYSTEM' }
Assert-LabRoot $Root
$config=Read-LabJson (Join-Path $Root 'endpoint.json');Assert-LabPolicy $config
Write-LabJson (Join-Path $Root 'system-canary.json') @{
    hostname=$env:COMPUTERNAME;policy_sha256=$config.policy_sha256;principal_sid='S-1-5-18'
    script_sha256=(Get-LabSourceHash $Root);observed_at=(Get-LabUnixTime)
}
