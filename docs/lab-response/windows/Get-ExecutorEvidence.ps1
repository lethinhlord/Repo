# Read-only export. No endpoint token/private config/CA private key is exported.
[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$OutputPath,
    [string]$Root=(Join-Path $env:ProgramData 'DATN-LabResponse')
)
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot 'Executor.Common.ps1')
Assert-LabRoot $Root
$destination=[IO.Path]::GetFullPath($OutputPath)
if (Test-Path -LiteralPath $destination) { throw 'Evidence output already exists; preserve previous export' }
$config=Read-LabJson (Join-Path $Root 'endpoint.json');Assert-LabPolicy $config
$lock=Enter-LabLock $Root
try {
    $journals=@();$directory=Join-Path $Root 'operations'
    if (Test-Path -LiteralPath $directory) { $journals=@(Get-ChildItem -LiteralPath $directory -Filter '*.json' | ForEach-Object { Read-LabJson $_.FullName }) }
    $canary=Read-LabJson (Join-Path $Root 'system-canary.json')
    $tasks=@(Get-ScheduledTask -TaskName 'DATN-LabResponse-*' -ErrorAction Stop|ForEach-Object {
        $info=Get-ScheduledTaskInfo -TaskName $_.TaskName
        @{name=$_.TaskName;state=[string]$_.State;principal=[string]$_.Principal.UserId;last_result=$info.LastTaskResult;last_run=$info.LastRunTime.ToUniversalTime().ToString('o')}
    })
    $report=@{
        version='lab-executor-evidence-v1';collected_at=(Get-LabUnixTime);endpoint_id=$config.policy.endpoint_id
        hostname=$env:COMPUTERNAME;policy=$config.policy;policy_sha256=$config.policy_sha256
        canary=$canary;tasks=$tasks;operations=$journals
        evidence_scope='OS_READBACK_AND_LOCAL_ROLLBACK; INDEPENDENT_FUNCTIONAL_PROBES_REQUIRED'
    }
    $stream=[IO.File]::Open($destination,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write)
    try {
        $bytes=[Text.UTF8Encoding]::new($false).GetBytes(($report|ConvertTo-Json -Depth 32)+"`n")
        $stream.Write($bytes,0,$bytes.Length);$stream.Flush($true)
    } finally { $stream.Dispose() }
} finally { $lock.Dispose() }
Write-Output ('Saved executor evidence: '+$destination)
Write-Output ('SHA-256: '+(Get-FileHash -LiteralPath $destination -Algorithm SHA256).Hash.ToLowerInvariant())
