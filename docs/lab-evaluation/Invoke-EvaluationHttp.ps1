[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$FrozenFile,
    [Parameter(Mandatory=$true)][ValidatePattern('^[a-fA-F0-9]{64}$')][string]$Sha256,
    [Parameter(Mandatory=$true)][string]$OutputPath
)
Set-StrictMode -Version 2
$ErrorActionPreference='Stop'
if ((Get-FileHash -LiteralPath $FrozenFile -Algorithm SHA256).Hash.ToLowerInvariant() -cne $Sha256.ToLowerInvariant()) { throw 'Frozen export transport hash mismatch' }
$spec=Get-Content -LiteralPath $FrozenFile -Raw -Encoding UTF8|ConvertFrom-Json
if ((Get-FileHash -LiteralPath $PSCommandPath -Algorithm SHA256).Hash.ToLowerInvariant() -cne $spec.http_script_sha256) { throw 'Wrong HTTP actor version' }
if ($spec.profile.kind -cne 'http' -or [int]$spec.port -ne 8081) { throw 'Not the registered HTTP profile' }
$PeerIp=[string]$spec.peer_ip;$Port=[int]$spec.port;$RunNonce=[string]$spec.nonce
$Profile='prospective-evaluation'
$methods=@($spec.profile.methods);$uploads=@($spec.profile.uploads);$gaps=@($spec.profile.gaps)
if ($methods.Count -ne 8 -or $uploads.Count -ne 8 -or $gaps.Count -ne 7 -or [int]$spec.profile.response_bytes -ne 512) { throw 'Expected eight bounded native requests' }
for ($i=0;$i -lt 8;$i++) {
    if ($methods[$i] -cnotin @('GET','POST') -or
        ($methods[$i] -ceq 'GET' -and [int]$uploads[$i] -ne 0) -or
        ($methods[$i] -ceq 'POST' -and [int]$uploads[$i] -notin @(512,1024))) { throw 'Invalid frozen method/body' }
}
foreach ($gap in $gaps) { if ([double]::IsNaN([double]$gap) -or [double]::IsInfinity([double]$gap) -or [double]$gap -lt 0.7) { throw 'Invalid gap' } }
if (($gaps|Measure-Object -Sum).Sum -gt 60) { throw 'HTTP schedule exceeds native workflow deadline' }
$address=$null
if (-not [Net.IPAddress]::TryParse($PeerIp,[ref]$address) -or $address.AddressFamily -ne [Net.Sockets.AddressFamily]::InterNetwork -or
    $address.ToString() -cne $PeerIp -or $PeerIp -notmatch '^(10\.|172\.(1[6-9]|2[0-9]|3[01])\.|192\.168\.)' -or $PeerIp -match '\.(0|255)$') { throw 'Expected an enrolled private peer' }
if ($RunNonce -cnotmatch '^[a-f0-9]{32}$') { throw 'Opaque nonce required' }
$destination=[IO.Path]::GetFullPath($OutputPath)
if (Test-Path -LiteralPath $destination) { throw 'Preserve the prior actor receipt' }
if ($env:COMPUTERNAME -ine [string]$spec.hostname) { throw 'Run on the enrolled Windows VM' }
if (-not (Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.IPAddress -ceq [string]$spec.windows_ip })) { throw 'Enrolled Windows data-plane IP is absent' }

$curl=@(Get-Command curl.exe -CommandType Application -ErrorAction Stop)[0].Source
$version=& $curl --version
if ($LASTEXITCODE -ne 0 -or ($version -join ' ') -notmatch '^curl ([0-9]+)\.([0-9]+)\.') { throw 'Cannot verify native curl version' }
if ([int]$Matches[1] -lt 8 -and ([int]$Matches[1] -lt 7 -or [int]$Matches[2] -lt 84)) { throw 'curl 7.84+ with --rate is required' }
$taskTempBase=[IO.Path]::GetFullPath($env:TEMP).TrimEnd('\')
$taskTempName='datn-live-http-'+[Guid]::NewGuid().ToString('N')
$taskTemp=Join-Path $taskTempBase $taskTempName
$processes=[Collections.Generic.List[object]]::new()
$requests=[Collections.Generic.List[object]]::new()
$report=@{
    version='lab-native-traffic-v1';execution_profile_version='lab-http-workflow-v2'
    profile=$Profile;run_nonce=$RunNonce;peer_ip=$PeerIp;port=$Port;process_image=$curl
    profile_source='registered-prospective-evaluation-v1'
    request_clock_scope='CURL_PROCESS_LIFETIME_INCLUDES_TWO_FIXED_LOCAL_READS'
    started_at=[DateTime]::UtcNow.ToString('o');ended_at=$null
    expected_request_count=8;launched_request_count=0;successful_request_count=0
    completed=$false;detail='RUN_INCOMPLETE';requests=@()
    evidence_scope='NATIVE_ACTIVITY_PROVENANCE_ONLY; MODEL_AND_EFFECT_NOT_INFERRED'
}
$clock=[Diagnostics.Stopwatch]::StartNew();$previousStart=0.0
$output=[IO.File]::Open($destination,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::Read)
try {
    if ([DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()/1000 -gt [double]$spec.must_start_by) { throw 'Missed frozen actor start deadline' }
    while ([DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()/1000 -lt [double]$spec.not_before) { Start-Sleep -Milliseconds 250 }
    if ([DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()/1000 -gt [double]$spec.must_start_by) { throw 'Missed frozen actor start deadline after waiting' }
    $clock.Restart()
    $report.started_at=[DateTime]::UtcNow.ToString('o')
    New-Item -ItemType Directory -Path $taskTemp -ErrorAction Stop|Out-Null
    for ($i=0;$i -lt 8;$i++) {
        $arguments=@('--rate','1/2s','--fail-early','--noproxy','*','--http1.0',
            '--connect-timeout','4','--max-time','8','--fail','--silent','--show-error',
            '--header','Connection:close','--request',$methods[$i])
        if ($methods[$i] -eq 'POST') {
            $file=Join-Path $taskTemp ('request-'+$i+'.bin')
            $body=New-Object byte[] ([int]$uploads[$i])
            for ($j=0;$j -lt $body.Length;$j++) { $body[$j]=90 }
            [IO.File]::WriteAllBytes($file,$body)
            $arguments+=@('--header','Content-Type:application/octet-stream','--data-binary',('@'+$file))
        }
        $seq=$i+1
        $url="http://${PeerIp}:$Port/beacon?run=$RunNonce&v=0&n=$seq&z=512"
        # Two fixed local reads keep curl.exe alive for native Sysmon attribution,
        # matching the approved workflow. Their contents are discarded into NUL.
        $arguments+=@('--output','NUL','--write-out','%{http_code}',$url,
            '--next','--noproxy','*','--silent','--show-error','--output','NUL','file:///C:/Windows/win.ini',
            '--next','--noproxy','*','--silent','--show-error','--output','NUL','file:///C:/Windows/win.ini')
        foreach ($value in $arguments) {
            if ($value -match '["\r\n\x00]' -or $value.EndsWith('\')) { throw 'Unsafe native argument' }
        }
        $scheduled=0.0
        if ($i -gt 0) { $scheduled=$previousStart+[double]$gaps[$i-1] }
        $remaining=$scheduled-$clock.Elapsed.TotalSeconds
        if ($remaining -gt 0) { Start-Sleep -Milliseconds ([int][Math]::Ceiling($remaining*1000)) }
        if ($clock.Elapsed.TotalSeconds-$scheduled -gt 2 -or $clock.Elapsed.TotalSeconds -gt 60) { throw 'Missed frozen action deadline' }
        $info=New-Object Diagnostics.ProcessStartInfo
        $info.FileName=$curl
        $info.Arguments=($arguments|ForEach-Object {'"'+$_+'"'}) -join ' '
        $info.UseShellExecute=$false;$info.CreateNoWindow=$true
        $info.RedirectStandardOutput=$true;$info.RedirectStandardError=$true
        $record=@{sequence=$seq;method=$methods[$i];request_body_bytes=[int]$uploads[$i]
            response_body_bytes=512;scheduled_elapsed_seconds=$scheduled
            actual_elapsed_seconds=$clock.Elapsed.TotalSeconds
            started_at=[DateTime]::UtcNow.ToString('o');ended_at=$null
            http_status=$null;exit_code=$null;process_id=$null}
        $previousStart=$clock.Elapsed.TotalSeconds
        $proc=[Diagnostics.Process]::Start($info)
        if ($null -eq $proc) { throw 'Native HTTP process failed to start' }
        $record.process_id=$proc.Id
        $outTask=$proc.StandardOutput.ReadToEndAsync();$errTask=$proc.StandardError.ReadToEndAsync()
        $processes.Add(@{Process=$proc;Record=$record;Output=$outTask;ErrorOutput=$errTask})
        $requests.Add($record);$report.launched_request_count=$requests.Count
    }
    foreach ($item in $processes) {
        $remaining=[int][Math]::Max(1,(75-$clock.Elapsed.TotalSeconds)*1000)
        if (-not $item.Process.WaitForExit($remaining)) { throw 'Native HTTP process timed out' }
        $status=$item.Output.Result.Trim();$null=$item.ErrorOutput.Result
        $item.Record.ended_at=$item.Process.ExitTime.ToUniversalTime().ToString('o')
        $item.Record.exit_code=$item.Process.ExitCode;$item.Record.http_status=$status
        if ($item.Process.ExitCode -ne 0 -or $status -cne '200') { throw 'Native HTTP request failed; inspect per-request receipt' }
        $report.successful_request_count++
    }
    Start-Sleep -Seconds 5
    $report.completed=$true;$report.detail='EIGHT_HTTP_200_RESPONSES_OBSERVED; NATIVE_PIPELINE_VERIFICATION_REQUIRED'
} finally {
    foreach ($item in $processes) {
        try {
            if (-not $item.Process.HasExited) { $item.Process.Kill();$null=$item.Process.WaitForExit(5000) }
            if ($item.Process.HasExited) {
                $item.Record.ended_at=$item.Process.ExitTime.ToUniversalTime().ToString('o')
                $item.Record.exit_code=$item.Process.ExitCode
                $item.Record.http_status=$item.Output.Result.Trim()
            }
        } catch { $report.completed=$false;$report.detail='PROCESS_CLEANUP_REQUIRES_REVIEW' }
        finally { $item.Process.Dispose() }
    }
    $report.ended_at=[DateTime]::UtcNow.ToString('o');$report.requests=@($requests)
    $report.successful_request_count=@($requests|Where-Object {$_.http_status -ceq '200' -and $_.exit_code -eq 0}).Count
    try {
        $bytes=[Text.UTF8Encoding]::new($false).GetBytes(($report|ConvertTo-Json -Depth 12)+"`n")
        $output.Write($bytes,0,$bytes.Length);$output.Flush($true)
    } finally { $output.Dispose() }
    $resolvedTask=[IO.Path]::GetFullPath($taskTemp)
    $expectedTask=[IO.Path]::GetFullPath((Join-Path $taskTempBase $taskTempName))
    if ($resolvedTask -cne $expectedTask -or
        -not $resolvedTask.StartsWith($taskTempBase+[IO.Path]::DirectorySeparatorChar,
                                     [StringComparison]::OrdinalIgnoreCase)) { throw 'Unsafe cleanup path' }
    if (Test-Path -LiteralPath $resolvedTask) {
        if ((Get-Item -LiteralPath $resolvedTask).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Reparse cleanup refused' }
        Remove-Item -LiteralPath $resolvedTask -Recurse -Force
    }
}
Write-Output ('Saved native traffic provenance: '+$destination)
