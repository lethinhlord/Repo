[CmdletBinding()]
param([Parameter(Mandatory=$true)][string]$Root,[switch]$Once)
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot 'Executor.Common.ps1')
if (-not [Environment]::Is64BitProcess -or [Security.Principal.WindowsIdentity]::GetCurrent().User.Value -cne 'S-1-5-18') { throw 'Executor requires 64-bit Windows PowerShell running as SYSTEM' }
Assert-LabRoot $Root
$config=Read-LabJson (Join-Path $Root 'endpoint.json');Assert-LabPolicy $config
do {
    try {
        $now=Get-LabUnixTime
        # Recover locally before network activity. The independent watchdog/TTL
        # tasks also recover while this process or the controller is unavailable.
        $lock=Enter-LabLock $Root
        try {
            $directory=Join-Path $Root 'operations'
            if (Test-Path -LiteralPath $directory) {
                foreach ($file in @(Get-ChildItem -LiteralPath $directory -Filter '*.json')) {
                    $journal=Read-LabJson $file.FullName
                    if ($journal.phase -notin @('ROLLED_BACK','FAILED','NO_MUTATION') -and ($journal.operation.expires_at -le $now -or $journal.phase -in @('PREPARED','MUTATING','ROLLBACK_PENDING','ROLLBACK_FAILED'))) {
                        Invoke-LabRollback $Root $config $journal|Out-Null
                    }
                }
            }
        } finally { $lock.Dispose() }
        # Resend immutable receipts until acknowledged; a lost HTTP reply cannot
        # create a second action or extend its expiry.
        if (Test-Path -LiteralPath $directory) {
            foreach ($file in @(Get-ChildItem -LiteralPath $directory -Filter '*.json')) {
                $journal=Read-LabJson $file.FullName
                try { Send-LabReceipt $config $journal $Root } catch { Write-LabLocalError $Root 'RECEIPT_DELIVERY_PENDING' }
            }
        }
        $canary=Read-LabJson (Join-Path $Root 'system-canary.json')
        $now=Get-LabUnixTime
        if ($canary.principal_sid -cne 'S-1-5-18' -or $canary.hostname -ine $env:COMPUTERNAME -or
            $canary.policy_sha256 -cne $config.policy_sha256 -or $canary.script_sha256 -cne (Get-LabSourceHash $Root) -or
            $canary.observed_at -gt $now+15 -or $canary.observed_at -lt $now-86400) { throw 'SYSTEM canary is missing, stale or does not match installed source/policy' }
        $response=Invoke-LabApi $config '/v1/executor/poll' @{
            endpoint_id=$config.policy.endpoint_id;hostname=$env:COMPUTERNAME;policy_sha256=$config.policy_sha256
            canary_passed=$true;canary=$canary
        }
        $response=ConvertTo-LabMap $response
        if (-not $response.ContainsKey('jobs') -or $response.jobs -isnot [Array] -or $response.jobs.Count -gt 8) { throw 'Invalid or excessive job batch' }
        foreach ($job in $response.jobs) {
            $lock=Enter-LabLock $Root
            try { $journal=Invoke-LabJob $Root $config $job }
            catch {
                Write-LabLocalError $Root 'JOB_REFUSED_OR_ROLLBACK_PENDING'
                $journal=$null
                if ($job.operation_id -cmatch '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$') {
                    $existing=Join-Path $Root ('operations\'+$job.operation_id+'.json')
                    if (Test-Path -LiteralPath $existing) { $journal=Read-LabJson $existing }
                    else {
                        $journal=@{operation=$job;phase='NO_MUTATION';detail='Local scope or precondition validation refused; no mutation attempted';updated_at=(Get-LabUnixTime)}
                        Write-LabJson $existing $journal
                    }
                }
            } finally { $lock.Dispose() }
            if ($journal) { try { Send-LabReceipt $config $journal $Root } catch { Write-LabLocalError $Root 'RECEIPT_DELIVERY_PENDING' } }
        }
        # Operator-requested early rollback. The controller lists operations to undo
        # before their TTL; each is still proven by its own ROLLED_BACK receipt.
        $rollbacks=@()
        if ($response.ContainsKey('rollbacks') -and $response.rollbacks -is [Array]) { $rollbacks=$response.rollbacks }
        if ($rollbacks.Count -gt 32) { throw 'Excessive rollback batch' }
        foreach ($operation in $rollbacks) {
            if ($operation -cnotmatch '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$') { continue }
            $file=Join-Path $Root ('operations\'+$operation+'.json')
            if (-not (Test-Path -LiteralPath $file)) { continue }
            $journal=$null
            $lock=Enter-LabLock $Root
            try {
                $journal=Read-LabJson $file
                if ($journal.phase -notin @('ROLLED_BACK','FAILED','NO_MUTATION')) { $journal=Invoke-LabRollback $Root $config $journal }
            } catch { Write-LabLocalError $Root 'EARLY_ROLLBACK_PENDING'; $journal=$null }
            finally { $lock.Dispose() }
            if ($journal) { try { Send-LabReceipt $config $journal $Root } catch { Write-LabLocalError $Root 'RECEIPT_DELIVERY_PENDING' } }
        }
    } catch { Write-LabLocalError $Root 'EXECUTOR_NOT_READY_OR_NETWORK_UNAVAILABLE' }
    if (-not $Once) { Start-Sleep -Seconds 5 }
} while (-not $Once)
