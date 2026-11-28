[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$EnrollmentPath,
    [Parameter(Mandatory=$true)][string]$CaCertificatePath,
    [Parameter(Mandatory=$true)][string]$ExpectedCaSha256,
    [string]$Root=(Join-Path $env:ProgramData 'DATN-LabResponse')
)
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot 'Executor.Common.ps1')
if (-not [Environment]::Is64BitProcess -or -not [Environment]::Is64BitOperatingSystem) { throw '64-bit Windows PowerShell is required' }
$identity=[Security.Principal.WindowsIdentity]::GetCurrent()
$principal=[Security.Principal.WindowsPrincipal]::new($identity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Run Windows PowerShell as Administrator' }
$os=Get-CimInstance Win32_OperatingSystem
if ([int]$os.ProductType -ne 1 -or [int]$os.BuildNumber -lt 22000) { throw 'Executor enrollment is restricted to Windows 11 workstations' }
$Root=[IO.Path]::GetFullPath($Root)
if ($Root -notmatch ('^'+[Regex]::Escape((Join-Path $env:ProgramData 'DATN-LabResponse'))+'(?:-[A-Za-z0-9_-]+)?$')) { throw 'Root must be a dedicated DATN-LabResponse directory under ProgramData' }
if (Test-Path -LiteralPath $Root) { throw 'Installation root already exists. Preserve journals and use the documented upgrade procedure; never reinstall over an active lease' }
foreach ($name in @('DATN-LabResponse-SystemCanary','DATN-LabResponse-RollbackWatchdog','DATN-LabResponse-Executor')) {
    if (Get-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue) { throw 'An existing DATN executor task exists; preserve and inspect the previous installation' }
}
$config=Read-LabJson ([IO.Path]::GetFullPath($EnrollmentPath));Assert-LabPolicy $config
$uri=[Uri]$config.service_url
if (-not $uri.IsAbsoluteUri -or $uri.Scheme -cne 'https' -or $uri.AbsolutePath -cne '/' -or $uri.Query -or $uri.Fragment -or $uri.UserInfo -or $config.service_url.EndsWith('/')) { throw 'service_url must be a bare HTTPS origin without a trailing slash' }
if ($config.token -cnotmatch '^[a-zA-Z0-9_-]{32,256}$') { throw 'Endpoint bearer token must be a generated high-entropy token' }
if ($ExpectedCaSha256 -cnotmatch '^[a-fA-F0-9]{64}$' -or (Get-FileHash -LiteralPath $CaCertificatePath -Algorithm SHA256).Hash -ine $ExpectedCaSha256) { throw 'CA file does not match independently reviewed SHA-256' }
$certificate=[Security.Cryptography.X509Certificates.X509Certificate2]::new([IO.File]::ReadAllBytes([IO.Path]::GetFullPath($CaCertificatePath)))
$constraints=@($certificate.Extensions | Where-Object { $_.Oid.Value -eq '2.5.29.19' })
if ($constraints.Count -ne 1 -or -not $constraints[0].CertificateAuthority -or $certificate.NotBefore.ToUniversalTime() -gt [DateTime]::UtcNow -or $certificate.NotAfter.ToUniversalTime() -lt [DateTime]::UtcNow.AddDays(1)) { throw 'Reviewed CA must be a currently valid CA certificate' }
$protected=@($config.policy.protected_ips)
$addresses=@([Net.Dns]::GetHostAddresses($uri.DnsSafeHost) | Where-Object { $_.AddressFamily -eq [Net.Sockets.AddressFamily]::InterNetwork } | ForEach-Object { $_.ToString() })
if (-not $addresses.Count -or @($addresses | Where-Object { $_ -notin $protected }).Count -or
    @($config.policy.management | Where-Object { $_.address -in $addresses -and $_.protocol -eq 'TCP' -and $_.port -eq $uri.Port }).Count -eq 0) { throw 'Service IPv4/port must be explicitly protected and present in management channels' }
foreach ($command in @('Get-LocalUser','Get-LocalGroupMember','Get-NetFirewallRule','Get-NetFirewallProfile','Register-ScheduledTask','Get-ScheduledTask','Import-Certificate')) { Get-Command $command -ErrorAction Stop|Out-Null }
if ((Get-Service Schedule).Status -ne 'Running') { throw 'Task Scheduler must be running' }
[IO.Directory]::CreateDirectory($Root)|Out-Null
$acl=[Security.AccessControl.DirectorySecurity]::new();$acl.SetAccessRuleProtection($true,$false)
foreach ($sid in @('S-1-5-18','S-1-5-32-544')) {
    $rule=[Security.AccessControl.FileSystemAccessRule]::new([Security.Principal.SecurityIdentifier]::new($sid),'FullControl','ContainerInherit,ObjectInherit','None','Allow');$acl.AddAccessRule($rule)
}
$acl.SetOwner([Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'));Set-Acl -LiteralPath $Root -AclObject $acl
foreach ($name in @('Executor.Common.ps1','Invoke-Executor.ps1','Rollback-Operation.ps1','Write-SystemCanary.ps1')) {
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot $name) -Destination (Join-Path $Root $name) -ErrorAction Stop
    # Files intentionally downloaded from reviewed GitHub source. Unblocking these
    # files does not change the machine/user execution policy or bypass AllSigned.
    Unblock-File -LiteralPath (Join-Path $Root $name)
}
$config.ca_file='enrolled-ca.cer';Write-LabJson (Join-Path $Root 'endpoint.json') $config
[IO.File]::WriteAllBytes((Join-Path $Root 'enrolled-ca.cer'),$certificate.Export([Security.Cryptography.X509Certificates.X509ContentType]::Cert))
Import-Certificate -FilePath (Join-Path $Root 'enrolled-ca.cer') -CertStoreLocation 'Cert:\LocalMachine\Root' -ErrorAction Stop|Out-Null
Assert-LabRoot $Root
$taskPrincipal=New-ScheduledTaskPrincipal -UserId 'S-1-5-18' -LogonType ServiceAccount -RunLevel Highest
$settings=New-ScheduledTaskSettingsSet -StartWhenAvailable -ExecutionTimeLimit (New-TimeSpan -Minutes 5) -RestartCount 10 -RestartInterval (New-TimeSpan -Minutes 1)
$canaryAction=New-ScheduledTaskAction -Execute "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -Argument ('-NoProfile -NonInteractive -File "'+(Join-Path $Root 'Write-SystemCanary.ps1')+'" -Root "'+$Root+'"')
$canaryTriggers=@((New-ScheduledTaskTrigger -AtStartup),(New-ScheduledTaskTrigger -Daily -At (Get-Date).AddMinutes(1)))
Register-ScheduledTask -TaskName 'DATN-LabResponse-SystemCanary' -Action $canaryAction -Trigger $canaryTriggers -Settings $settings -Principal $taskPrincipal -ErrorAction Stop|Out-Null
Assert-LabSystemTask (Get-ScheduledTask -TaskName 'DATN-LabResponse-SystemCanary' -ErrorAction Stop) $canaryAction
Start-ScheduledTask -TaskName 'DATN-LabResponse-SystemCanary'
$deadline=[DateTime]::UtcNow.AddSeconds(60)
while (-not (Test-Path -LiteralPath (Join-Path $Root 'system-canary.json')) -and [DateTime]::UtcNow -lt $deadline) { Start-Sleep -Seconds 1 }
if (-not (Test-Path -LiteralPath (Join-Path $Root 'system-canary.json'))) { throw 'SYSTEM canary failed (including possible AllSigned/execution policy). No worker installed or actions enabled; inspect Task Scheduler. Do not weaken execution policy' }
$canary=Read-LabJson (Join-Path $Root 'system-canary.json')
if ($canary.principal_sid -cne 'S-1-5-18' -or $canary.script_sha256 -cne (Get-LabSourceHash $Root) -or $canary.policy_sha256 -cne $config.policy_sha256) { throw 'SYSTEM canary readback failed' }
$watchdogAction=New-ScheduledTaskAction -Execute "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -Argument ('-NoProfile -NonInteractive -File "'+(Join-Path $Root 'Rollback-Operation.ps1')+'" -Root "'+$Root+'" -AllExpired')
$watchdogTriggers=@((New-ScheduledTaskTrigger -AtStartup),(New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) -RepetitionInterval (New-TimeSpan -Minutes 1)))
Register-ScheduledTask -TaskName 'DATN-LabResponse-RollbackWatchdog' -Action $watchdogAction -Trigger $watchdogTriggers -Settings $settings -Principal $taskPrincipal -ErrorAction Stop|Out-Null
Assert-LabSystemTask (Get-ScheduledTask -TaskName 'DATN-LabResponse-RollbackWatchdog' -ErrorAction Stop) $watchdogAction
$workerAction=New-ScheduledTaskAction -Execute "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -Argument ('-NoProfile -NonInteractive -File "'+(Join-Path $Root 'Invoke-Executor.ps1')+'" -Root "'+$Root+'"')
$workerSettings=New-ScheduledTaskSettingsSet -StartWhenAvailable -MultipleInstances IgnoreNew -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 100 -RestartInterval (New-TimeSpan -Minutes 1)
Register-ScheduledTask -TaskName 'DATN-LabResponse-Executor' -Action $workerAction -Trigger (New-ScheduledTaskTrigger -AtStartup) -Settings $workerSettings -Principal $taskPrincipal -ErrorAction Stop|Out-Null
Assert-LabSystemTask (Get-ScheduledTask -TaskName 'DATN-LabResponse-Executor' -ErrorAction Stop) $workerAction
Start-ScheduledTask -TaskName 'DATN-LabResponse-Executor'
Write-Output 'INSTALLED: SYSTEM canary passed; executor polling enabled. No action is proved by installation. Verify service readiness and run independent effect/TTL probes.'
Write-Output ('Policy SHA-256: '+$config.policy_sha256)
