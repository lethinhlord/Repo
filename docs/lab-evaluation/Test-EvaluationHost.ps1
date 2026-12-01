[CmdletBinding()]
param([Parameter(Mandatory=$true)][string]$OutputPath)
Set-StrictMode -Version 2
$ErrorActionPreference='Stop'
if (-not [Environment]::Is64BitProcess) { throw 'Use elevated 64-bit Windows PowerShell' }
$principal=[Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Elevation required for read-only policy export' }
if ((Get-CimInstance Win32_ComputerSystem).PartOfDomain) { throw 'This protocol is for enrolled local-account lab, not a domain' }
$destination=[IO.Path]::GetFullPath($OutputPath)
if (Test-Path -LiteralPath $destination) { throw 'Preserve the prior preflight' }
$taskTempBase=[IO.Path]::GetFullPath($env:TEMP).TrimEnd('\')
$taskTemp=Join-Path $taskTempBase ('datn-eval-preflight-'+[Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $taskTemp -ErrorAction Stop|Out-Null
try {
    $policyFile=Join-Path $taskTemp 'security.inf'
    & secedit.exe /export /cfg $policyFile /areas SECURITYPOLICY /quiet
    if ($LASTEXITCODE -ne 0) { throw 'Cannot read effective local security policy' }
    $content=Get-Content -LiteralPath $policyFile -Raw
    if ($content -notmatch '(?m)^\s*LockoutBadCount\s*=\s*(\d+)\s*$') { throw 'Missing lockout threshold; do not assume disabled' }
    $lockout=[int]$Matches[1]
    if ($lockout -ne 0 -and $lockout -lt 10) { throw 'Existing lockout policy cannot support this schedule; do not weaken policy' }
    $admins=@(Get-LocalGroupMember -SID 'S-1-5-32-544'|ForEach-Object {$_.SID.Value})
    $accounts=@()
    foreach ($name in @('datn_lab01','datn_lab02','datn_lab03')) {
        $user=Get-LocalUser -Name $name
        $native=Get-CimInstance Win32_UserAccount -Filter ("LocalAccount=True AND Name='$name'")
        if (-not $user.Enabled -or $user.SID.Value -in $admins -or $null -eq $native -or $null -eq $native.Lockout -or $native.Lockout) { throw 'Disposable account must be enabled, unlocked and non-admin' }
        $accounts+=@{name=$name;sid=$user.SID.Value;enabled=$true;locked=$false;administrator=$false}
    }
    foreach ($log in @('Security','Microsoft-Windows-Sysmon/Operational')) {
        if (-not (Get-WinEvent -ListLog $log).IsEnabled) { throw "Native log disabled: $log" }
    }
    $result=@{version='host-eval-preflight-v1';hostname=$env:COMPUTERNAME
        observed_at=[DateTime]::UtcNow.ToString('o');lockout_bad_count=$lockout
        accounts=$accounts;script_sha256=(Get-FileHash -LiteralPath $PSCommandPath -Algorithm SHA256).Hash.ToLowerInvariant()
        changes_made=$false}
    $bytes=[Text.UTF8Encoding]::new($false).GetBytes(($result|ConvertTo-Json -Depth 6)+"`n")
    $stream=[IO.File]::Open($destination,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write)
    try {$stream.Write($bytes,0,$bytes.Length);$stream.Flush($true)} finally {$stream.Dispose()}
} finally {
    $resolved=[IO.Path]::GetFullPath($taskTemp)
    if (-not $resolved.StartsWith($taskTempBase+[IO.Path]::DirectorySeparatorChar,[StringComparison]::OrdinalIgnoreCase) -or
        (Get-Item -LiteralPath $resolved).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Unsafe temporary cleanup path' }
    Remove-Item -LiteralPath $resolved -Recurse -Force
}
Write-Output ('Saved read-only host preflight: '+$destination)
