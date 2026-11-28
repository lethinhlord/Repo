[CmdletBinding(DefaultParameterSetName='One')]
param(
    [Parameter(Mandatory=$true)][string]$Root,
    [Parameter(Mandatory=$true,ParameterSetName='One')][string]$OperationId,
    [Parameter(Mandatory=$true,ParameterSetName='Expired')][switch]$AllExpired
)
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot 'Executor.Common.ps1')
if ([Security.Principal.WindowsIdentity]::GetCurrent().User.Value -cne 'S-1-5-18') { throw 'Rollback must run as SYSTEM' }
Assert-LabRoot $Root
$config=Read-LabJson (Join-Path $Root 'endpoint.json');Assert-LabPolicy $config
$lock=Enter-LabLock $Root
try {
    $files=@()
    if ($AllExpired) {
        $directory=Join-Path $Root 'operations'
        if (Test-Path -LiteralPath $directory) { $files=@(Get-ChildItem -LiteralPath $directory -Filter '*.json') }
    } else {
        if ($OperationId -cnotmatch '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$') { throw 'Invalid operation ID' }
        $files=@(Get-Item -LiteralPath (Join-Path $Root ('operations\'+$OperationId+'.json')))
    }
    $failed=$false
    foreach ($file in $files) {
        $journal=Read-LabJson $file.FullName
        if ($journal.phase -notin @('ROLLED_BACK','FAILED','NO_MUTATION') -and ($journal.operation.expires_at -le (Get-LabUnixTime) -or $journal.phase -in @('PREPARED','MUTATING','ROLLBACK_PENDING','ROLLBACK_FAILED'))) {
            try { Invoke-LabRollback $Root $config $journal | Out-Null }
            catch { $failed=$true; Write-LabLocalError $Root 'ROLLBACK_FAILED' }
        }
    }
    if ($failed) { throw 'One or more rollbacks failed; retained tasks/journals for retry' }
} finally { $lock.Dispose() }
