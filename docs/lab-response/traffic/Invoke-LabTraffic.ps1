# Harmless native HTTP activity. This records provenance, never a detector label.
[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$PeerIp,
    [ValidateRange(1,65535)][int]$Port=8081,
    [Parameter(Mandatory=$true)][ValidateSet('benign','jitter')][string]$Profile,
    [Parameter(Mandatory=$true)][string]$RunNonce,
    [Parameter(Mandatory=$true)][string]$OutputPath
)
Set-StrictMode -Version 2
$ErrorActionPreference='Stop'
$address=$null
if (-not [Net.IPAddress]::TryParse($PeerIp,[ref]$address) -or
    $address.AddressFamily -ne [Net.Sockets.AddressFamily]::InterNetwork -or
    $address.ToString() -cne $PeerIp -or
    $PeerIp -notmatch '^(10\.|172\.(1[6-9]|2[0-9]|3[01])\.|192\.168\.)' -or
    $PeerIp -match '\.(0|255)$') { throw 'Expected one private unicast lab IPv4 peer' }
if ($RunNonce -cnotmatch '^[A-Za-z0-9_-]{8,64}$') { throw 'Invalid attribution nonce' }
$destination=[IO.Path]::GetFullPath($OutputPath)
if (Test-Path -LiteralPath $destination) { throw 'Output already exists; preserve previous receipt' }

# Frozen tcp-api execution profiles from config/development-catalog.yaml.
# "jitter" names emulation provenance; the live predictor must evaluate native evidence.
if ($Profile -eq 'benign') {
    $methods='GET,POST,POST,GET,GET,POST,POST,GET'.Split(',')
    $uploads='0,512,1024,0,0,512,1024,0'.Split(',')
    $gaps='2,2,10,2,2,10,2'.Split(',')
} else {
    $methods='GET,POST,GET,POST,GET,POST,GET,POST'.Split(',')
    $uploads='0,512,0,1024,0,512,0,1024'.Split(',')
    $gaps='3,10,2,8,3,10,2'.Split(',')
}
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
    profile_source='config/development-catalog.yaml#tcp-api'
    request_clock_scope='CURL_PROCESS_LIFETIME_INCLUDES_TWO_FIXED_LOCAL_READS'
    started_at=[DateTime]::UtcNow.ToString('o');ended_at=$null
    expected_request_count=8;launched_request_count=0;successful_request_count=0
    completed=$false;detail='RUN_INCOMPLETE';requests=@()
    evidence_scope='NATIVE_ACTIVITY_PROVENANCE_ONLY; MODEL_AND_EFFECT_NOT_INFERRED'
}
$clock=[Diagnostics.Stopwatch]::StartNew();$previousStart=0.0
$output=[IO.File]::Open($destination,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::Read)
try {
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
