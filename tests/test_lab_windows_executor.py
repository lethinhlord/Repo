"""Exercise Windows action state machine with entirely fake OS providers."""

import hashlib
import json
import os
import shutil
import subprocess
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
WINDOWS = ROOT / "docs/lab-response/windows"
PS = shutil.which("powershell")


def run_ps(tmp_path, body):
    script = tmp_path / "case.ps1"
    script.write_text(
        f"$ErrorActionPreference='Stop'\n. '{WINDOWS / 'Executor.Common.ps1'}'\n" + body,
        encoding="utf-8-sig",
    )
    result = subprocess.run(
        [PS, "-NoProfile", "-NonInteractive", "-File", str(script)],
        text=True,
        capture_output=True,
        timeout=30,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    return json.loads(result.stdout)


@pytest.mark.skipif(not PS, reason="PowerShell JSON interop requires native host")
def test_real_json_roundtrip_preserves_primitive_arrays_and_python_policy_hash(tmp_path):
    value = {"a": ["10.40.0.10"], "b": [], "c": [1], "d": [{"p": 1}], "e": True}
    path = tmp_path / "policy.json"
    path.write_text(json.dumps(value), encoding="utf-8")
    result = run_ps(
        tmp_path,
        f"$value=Read-LabJson '{path}'\n"
        "@{value=$value;hash=(Get-LabPolicyHash $value)}|ConvertTo-Json -Depth 10 -Compress",
    )
    assert result["value"] == value
    expected = hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode())
    assert result["hash"] == expected.hexdigest()


@pytest.mark.skipif(not PS, reason="PowerShell native host required; OS mutation mocked")
def test_policy_and_jobs_reject_scope_changes_before_any_mutation(tmp_path):
    result = run_ps(
        tmp_path,
        r"""
$policy = @{endpoint_id='win11'
hostname=$env:COMPUTERNAME
allowed_ips=@('10.40.0.10')
allowed_account_sids=@('S-1-5-21-1-2-3-1001')
protected_ips=@('10.30.0.10')
protected_account_sids=@()
management=@(@{address='10.30.0.10'
protocol='TCP'
port=8443})
ttl_seconds=300
enabled_actions=@('block_ip','disable_account','quarantine')}
$config = @{policy=$policy;policy_sha256=(Get-LabPolicyHash $policy)}
$job = @{operation_id='11111111-1111-4111-8111-111111111111'
endpoint_id='win11'
action='block_ip'
target='10.40.0.10'
created_at=(Get-LabUnixTime)
expires_at=((Get-LabUnixTime)+300)
policy_sha256=$config.policy_sha256}
Assert-LabPolicy $config
Assert-LabJob $config $job
$rejected=@()
foreach($change in @(
 @{target='10.30.0.10'},@{target='10.40.0.11'},@{target='0.0.0.0/0'},
 @{action='powershell'},@{endpoint_id='other'},@{policy_sha256=('0'*64)},
 @{expires_at=((Get-LabUnixTime)+901)},@{created_at=((Get-LabUnixTime)-120)},
 @{operation_id='../evil'})){
 $candidate=$job.Clone(); foreach($key in $change.Keys){$candidate[$key]=$change[$key]}
 try{Assert-LabJob $config $candidate;$rejected+= $false}catch{$rejected+=$true}
}
@{rejected=$rejected;accepted=$true}|ConvertTo-Json -Compress
""",
    )
    assert result["accepted"]
    assert all(result["rejected"])
    assert len(result["rejected"]) == 9


@pytest.mark.skipif(not PS, reason="PowerShell native host required; OS mutation mocked")
def test_action_arms_rollback_before_mutation_and_retry_never_extends_expiry(tmp_path):
    result = run_ps(
        tmp_path,
        r"""
$script:calls=[Collections.Generic.List[string]]::new()
function Assert-LabNativeTarget($Config,$Job){}
function Get-LabOriginalState($Config,$Job){return @{enabled=$true}}
function Register-LabRollback($Root,$Journal){$script:calls.Add('armed')}
function Invoke-LabMutation($Config,$Journal){$script:calls.Add('mutation')}
function Assert-LabAppliedState($Config,$Journal){$script:calls.Add('readback')}
function Remove-LabRollbackTask($OperationId){}
$root=Join-Path $env:TEMP ([Guid]::NewGuid().ToString());New-Item -Type Directory $root|Out-Null
$config=@{policy=@{endpoint_id='win11'
hostname=$env:COMPUTERNAME
allowed_ips=@('10.40.0.10')
allowed_account_sids=@()
protected_ips=@('10.30.0.10')
protected_account_sids=@()
management=@(@{address='10.30.0.10'
protocol='TCP'
port=8443})
ttl_seconds=300
enabled_actions=@('block_ip')}
policy_sha256=''}
$config.policy_sha256=Get-LabPolicyHash $config.policy
$job=@{operation_id='11111111-1111-4111-8111-111111111111'
endpoint_id='win11'
action='block_ip'
target='10.40.0.10'
created_at=(Get-LabUnixTime)
expires_at=((Get-LabUnixTime)+300)
policy_sha256=$config.policy_sha256}
$one=Invoke-LabJob $root $config $job
$two=Invoke-LabJob $root $config $job
$conflict=$job.Clone();$conflict.expires_at++
$conflictRejected=$false
try{Invoke-LabJob $root $config $conflict|Out-Null}catch{$conflictRejected=$true}
@{calls=@($script:calls)
one=$one.phase
two=$two.phase
expires_at=$one.operation.expires_at
original_expires_at=$job.expires_at
conflict_rejected=$conflictRejected}|ConvertTo-Json -Depth 8 -Compress
Remove-Item -LiteralPath $root -Recurse
""",
    )
    assert result["calls"] == ["armed", "mutation", "readback"]
    assert result["one"] == result["two"] == "APPLIED"
    assert result["expires_at"] == result["original_expires_at"]
    assert result["conflict_rejected"]


@pytest.mark.skipif(not PS, reason="PowerShell native host required; OS mutation mocked")
def test_failed_arm_never_mutates_and_failed_apply_attempts_rollback(tmp_path):
    result = run_ps(
        tmp_path,
        r"""
$script:calls=[Collections.Generic.List[string]]::new();$script:failArm=$true;$script:failUndo=$false
function Assert-LabNativeTarget($Config,$Job){}
function Get-LabOriginalState($Config,$Job){return @{enabled=$true}}
function Register-LabRollback($Root,$Journal){$script:calls.Add('armed')
if($script:failArm){throw 'task-registration-failed'}}
function Invoke-LabMutation($Config,$Journal){$script:calls.Add('mutation');throw 'mutation-failed'}
function Invoke-LabUndo($Config,$Journal){
 $script:calls.Add('undo');if($script:failUndo){throw 'undo-failed'}
}
function Remove-LabRollbackTask($OperationId){}
function Invoke-LabApi($Config,$Route,$Body){$script:receipt=$Body;return @{accepted=$true}}
$root=Join-Path $env:TEMP ([Guid]::NewGuid().ToString());New-Item -Type Directory $root|Out-Null
$config=@{policy=@{endpoint_id='win11'
hostname=$env:COMPUTERNAME
allowed_ips=@('10.40.0.10')
allowed_account_sids=@()
protected_ips=@('10.30.0.10')
protected_account_sids=@()
management=@(@{address='10.30.0.10'
protocol='TCP'
port=8443})
ttl_seconds=300
enabled_actions=@('block_ip')}
policy_sha256=''}
$config.policy_sha256=Get-LabPolicyHash $config.policy
$job=@{operation_id='11111111-1111-4111-8111-111111111111'
endpoint_id='win11'
action='block_ip'
target='10.40.0.10'
created_at=(Get-LabUnixTime)
expires_at=((Get-LabUnixTime)+300)
policy_sha256=$config.policy_sha256}
$one=Invoke-LabJob $root $config $job
$config.service_url='https://10.30.0.10:8443'
Send-LabReceipt $config $one $root
$script:failArm=$false;$job.operation_id='22222222-2222-4222-8222-222222222222'
$two=Invoke-LabJob $root $config $job
$script:failUndo=$true;$job.operation_id='33333333-3333-4333-8333-333333333333'
try{Invoke-LabJob $root $config $job|Out-Null}catch{}
$three=Read-LabJson (Join-Path $root ('operations\'+$job.operation_id+'.json'))
$job.operation_id='44444444-4444-4444-8444-444444444444'
$leaseRejected=$false;try{Invoke-LabJob $root $config $job|Out-Null}catch{$leaseRejected=$true}
@{calls=@($script:calls);one=$one.phase;receipt=$script:receipt.status;two=$two.phase
three=$three.phase;lease_rejected=$leaseRejected}|ConvertTo-Json -Compress
Remove-Item -LiteralPath $root -Recurse
""",
    )
    assert result["calls"] == ["armed", "armed", "mutation", "undo", "armed", "mutation", "undo"]
    assert result["one"] == "NO_MUTATION"
    assert result["receipt"] == "NO_MUTATION"
    assert result["two"] == "ROLLED_BACK"
    assert result["three"] == "ROLLBACK_FAILED"
    assert result["lease_rejected"]


@pytest.mark.skipif(not PS, reason="PowerShell parser required")
def test_all_executor_scripts_parse_on_windows_powershell_51(tmp_path):
    result = run_ps(
        tmp_path,
        f"""
$failures=@()
Get-ChildItem -LiteralPath '{WINDOWS}' -Filter '*.ps1' | ForEach-Object {{
 $tokens=$null;$errors=$null
 [Management.Automation.Language.Parser]::ParseFile($_.FullName,[ref]$tokens,[ref]$errors)|Out-Null
 if($errors.Count){{$failures+=@($errors|ForEach-Object {{$_.Message}})}}
}}
@{{failures=$failures
count=@(Get-ChildItem -LiteralPath '{WINDOWS}' -Filter '*.ps1').Count}}|ConvertTo-Json -Compress
""",
    )
    assert result["failures"] == []
    assert result["count"] >= 5


@pytest.mark.skipif(not PS, reason="PowerShell native host required; OS mutation mocked")
def test_native_block_provider_creates_both_directions_and_restores_only_owned_rules(tmp_path):
    result = run_ps(
        tmp_path,
        r"""
$script:rules=@{};$script:directions=@();$script:removed=@()
function Get-NetFirewallRule($Name,
 $PolicyStore,
 $ErrorAction){if($script:rules.ContainsKey($Name)){return $script:rules[$Name]}}
function New-NetFirewallRule($Name,
 $DisplayName,
 $Group,
 $Direction,
 $Action,
 $RemoteAddress,
 $Profile,
 $Enabled,
 $PolicyStore,
 $ErrorAction){
 $script:directions+= $Direction
 $script:rules[$Name]=[PSCustomObject]@{Name=$Name
Group=$Group
Direction=$Direction
Action=$Action
Address=$RemoteAddress
Enabled=$Enabled}
}
function Get-NetFirewallAddressFilter {
 param([Parameter(ValueFromPipeline=$true)]$InputObject)
 process{return [PSCustomObject]@{RemoteAddress=$InputObject.Address}}
}
function Remove-NetFirewallRule($Name,$PolicyStore,$ErrorAction){$script:removed+=$Name
$script:rules.Remove($Name)}
$journal=@{operation=@{operation_id='11111111-1111-4111-8111-111111111111'
action='block_ip'
target='10.40.0.10'}}
$script:rules['unrelated']=[PSCustomObject]@{Name='unrelated';Group='Owner';Enabled='True'}
Invoke-LabMutation @{} $journal
Assert-LabAppliedState @{} $journal
$during=$script:rules.Count
Invoke-LabUndo @{} $journal
@{directions=$script:directions
during=$during
remaining=@($script:rules.Keys)
removed=$script:removed}|ConvertTo-Json -Compress
""",
    )
    assert result["directions"] == ["Inbound", "Outbound"]
    assert result["during"] == 3
    assert result["remaining"] == ["unrelated"]
    assert len(result["removed"]) == 2


@pytest.mark.skipif(not PS, reason="PowerShell native host required; OS mutation mocked")
def test_rollback_after_crash_and_conflicting_lease_are_safe(tmp_path):
    result = run_ps(
        tmp_path,
        r"""
$script:calls=@()
function Assert-LabNativeTarget($Config,$Job){}
function Get-LabOriginalState($Config,$Job){return @{enabled=$true}}
function Register-LabRollback($Root,$Journal){}
function Invoke-LabMutation($Config,$Journal){$script:calls+='apply'}
function Assert-LabAppliedState($Config,$Journal){}
function Invoke-LabUndo($Config,$Journal){$script:calls+='undo'}
function Remove-LabRollbackTask($OperationId){}
$root=Join-Path $env:TEMP ([Guid]::NewGuid().ToString());New-Item -Type Directory $root|Out-Null
$config=@{policy=@{endpoint_id='win11'
hostname=$env:COMPUTERNAME
allowed_ips=@('10.40.0.10')
allowed_account_sids=@()
protected_ips=@('10.30.0.10')
protected_account_sids=@()
management=@(@{address='10.30.0.10'
protocol='TCP'
port=8443})
ttl_seconds=300
enabled_actions=@('block_ip')}
policy_sha256=''}
$config.policy_sha256=Get-LabPolicyHash $config.policy
$job=@{operation_id='11111111-1111-4111-8111-111111111111'
endpoint_id='win11'
action='block_ip'
target='10.40.0.10'
created_at=(Get-LabUnixTime)
expires_at=((Get-LabUnixTime)+300)
policy_sha256=$config.policy_sha256}
$one=Invoke-LabJob $root $config $job
$other=$job.Clone();$other.operation_id='22222222-2222-4222-8222-222222222222'
$leaseRejected=$false;try{Invoke-LabJob $root $config $other|Out-Null}catch{$leaseRejected=$true}
$one.phase='MUTATING';Write-LabJson (Join-Path $root ('operations\'+$job.operation_id+'.json')) $one
$recovered=Invoke-LabJob $root $config $job
@{calls=$script:calls
lease_rejected=$leaseRejected
recovered=$recovered.phase}|ConvertTo-Json -Compress
Remove-Item -LiteralPath $root -Recurse
""",
    )
    assert result["calls"] == ["apply", "undo"]
    assert result["lease_rejected"]
    assert result["recovered"] == "ROLLED_BACK"


@pytest.mark.skipif(not PS, reason="PowerShell native host required; OS mutation mocked")
def test_preexisting_disabled_account_and_changed_sid_never_get_enabled(tmp_path):
    result = run_ps(
        tmp_path,
        r"""
$script:enabled=$false;$script:enableCalls=0;$script:changed=$false
function Get-LabAccount($Sid){return [PSCustomObject]@{Name='datn_lab01'
SID=[PSCustomObject]@{Value=$(if($script:changed){'S-1-5-21-1-2-3-1002'}else{$Sid})}
Enabled=$script:enabled}}
function Enable-LocalUser {
param([Parameter(ValueFromPipeline=$true)]$InputObject)
process{$script:enableCalls++
$script:enabled=$true}}
$job=@{action='disable_account';target='S-1-5-21-1-2-3-1001'}
$refused=$false;try{Get-LabOriginalState @{} $job|Out-Null}catch{$refused=$true}
$journal=@{operation=$job;original=@{sid=$job.target;name='datn_lab01';enabled=$false}}
Invoke-LabUndo @{} $journal
$script:changed=$true;$journal.original.enabled=$true
$identityRejected=$false;try{Invoke-LabUndo @{} $journal}catch{$identityRejected=$true}
@{preexisting_refused=$refused
enable_calls=$script:enableCalls
identity_rejected=$identityRejected}|ConvertTo-Json -Compress
""",
    )
    assert result["preexisting_refused"]
    assert result["enable_calls"] == 0
    assert result["identity_rejected"]


QUARANTINE_PROVIDERS = r"""
$script:now=1700000000
function Get-LabUnixTime {return $script:now}
$script:rules=@{}
$script:profiles=@{}
foreach($name in @('Domain','Private','Public')){
 $script:profiles[$name]=[PSCustomObject]@{
  Name=$name;Enabled='True';DefaultInboundAction='Block';DefaultOutboundAction='Allow'
  AllowLocalFirewallRules='True'
 }
}
foreach($name in @('Owner-HTTP','Owner-SMB')){
 $script:rules[$name]=[PSCustomObject]@{
  Name=$name;Group='Owner';Enabled='True';Action='Allow';PolicyStoreSourceType='Local'
 }
}
function Get-NetFirewallProfile($Name,$PolicyStore,$ErrorAction){
 if($Name){return $script:profiles[$Name]};return $script:profiles.Values
}
function Get-NetFirewallRule([string[]]$Name,$PolicyStore,$ErrorAction){
 if(-not $Name){return $script:rules.Values}
 foreach($key in $Name){
  if($script:rules.ContainsKey($key)){$script:rules[$key]}
  elseif($ErrorAction -eq 'Stop'){throw "Unknown rule: $key"}
 }
}
$script:disableBatches=@()
$script:expireAfterBatch=$false
function Disable-NetFirewallRule([string[]]$Name,$PolicyStore,$ErrorAction){
 $script:disableBatches += $Name.Count
 foreach($key in $Name){$script:rules[$key].Enabled='False'}
 if($script:expireAfterBatch){$script:now=$job.expires_at}
}
function Enable-NetFirewallRule([string[]]$Name,$PolicyStore,$ErrorAction){
 foreach($key in $Name){$script:rules[$key].Enabled='True'}
}
function Set-NetFirewallProfile($Profile,$Enabled,$DefaultInboundAction,
 $DefaultOutboundAction,$PolicyStore,$ErrorAction){
 foreach($name in $Profile){
  $script:profiles[$name].Enabled=[string]$Enabled
  $script:profiles[$name].DefaultInboundAction=[string]$DefaultInboundAction
  $script:profiles[$name].DefaultOutboundAction=[string]$DefaultOutboundAction
 }
}
function New-NetFirewallRule($Name,$DisplayName,$Group,$Direction,$Action,$RemoteAddress,
 $Protocol,$RemotePort,$Profile,$Enabled,$PolicyStore,$ErrorAction){
 $script:rules[$Name]=[PSCustomObject]@{
  Name=$Name;Group=$Group;Direction=$Direction;Action=$Action;Address=$RemoteAddress
  Enabled=$Enabled;PolicyStoreSourceType='Local';Protocol=$Protocol;RemotePort=$RemotePort
 }
}
function Get-NetFirewallAddressFilter {
 param([Parameter(ValueFromPipeline=$true)]$InputObject)
 process{return [PSCustomObject]@{RemoteAddress=$InputObject.Address}}
}
function Get-NetFirewallPortFilter {
 param([Parameter(ValueFromPipeline=$true)]$InputObject)
 process{return [PSCustomObject]@{
  Protocol=$InputObject.Protocol;RemotePort=$InputObject.RemotePort}}
}
function Remove-NetFirewallRule($Name,$PolicyStore,$ErrorAction){$script:rules.Remove($Name)}
"""


@pytest.mark.skipif(not PS, reason="PowerShell native host required; OS mutation mocked")
def test_quarantine_keeps_only_management_then_restores_profiles_and_original_rules(tmp_path):
    result = run_ps(
        tmp_path,
        QUARANTINE_PROVIDERS
        + r"""
$job=@{operation_id='11111111-1111-4111-8111-111111111111';action='quarantine'
 expires_at=((Get-LabUnixTime)+300)}
$config=@{}
Assert-LabNativeTarget $config $job
$original=Get-LabOriginalState $config $job
$journal=@{operation=$job;original=$original;management=@(
 @{index=0;address='10.30.0.10';protocol='TCP';port=8443},
 @{index=1;address='10.30.0.11';protocol='TCP';port=1514}
)}
Invoke-LabMutation $config $journal
Assert-LabAppliedState $config $journal
$first=@(Get-LabRuleNames $journal)[0]
$script:rules[$first].RemotePort=9999
$portRejected=$false;try{Assert-LabAppliedState $config $journal}catch{$portRejected=$true}
$script:rules[$first].RemotePort=8443
$script:rules[$first].Direction='Inbound'
$directionRejected=$false
try{Assert-LabAppliedState $config $journal}catch{$directionRejected=$true}
$script:rules[$first].Direction='Outbound'
$active=@($script:rules.Values|Where-Object {$_.Enabled -eq 'True'})
$blocked=@($script:profiles.Values|Where-Object {$_.DefaultOutboundAction -eq 'Block'}).Count
Invoke-LabUndo $config $journal
@{active_during=@($active|ForEach-Object {$_.Name});blocked_profiles=$blocked
 port_rejected=$portRejected;direction_rejected=$directionRejected
 remaining=@($script:rules.Keys|Sort-Object)
 restored=@($script:rules.Values|Where-Object {$_.Enabled -eq 'True'}).Count
 outbound_allow=@($script:profiles.Values|Where-Object {$_.DefaultOutboundAction -eq 'Allow'}).Count
}|ConvertTo-Json -Compress
""",
    )
    assert len(result["active_during"]) == 2
    assert all("-mgmt-" in name for name in result["active_during"])
    assert result["blocked_profiles"] == 3
    assert result["port_rejected"] and result["direction_rejected"]
    assert result["remaining"] == ["Owner-HTTP", "Owner-SMB"]
    assert result["restored"] == 2
    assert result["outbound_allow"] == 3


@pytest.mark.skipif(not PS, reason="PowerShell native host required; OS mutation mocked")
@pytest.mark.parametrize("rule_count", [64, 65])
def test_quarantine_rolls_back_when_lease_expires_after_first_batch(tmp_path, rule_count):
    result = run_ps(
        tmp_path,
        QUARANTINE_PROVIDERS
        + f"\n$ruleCount={rule_count}\n"
        + r"""
for($i=$script:rules.Count; $i -lt $ruleCount; $i++){
 $name="Owner-$i"
 $script:rules[$name]=[PSCustomObject]@{
  Name=$name;Group='Owner';Enabled='True';Action='Allow';PolicyStoreSourceType='Local'
 }
}
$before=@($script:rules.Keys|Sort-Object)
$script:expireAfterBatch=$true
$script:armed=$null
$script:removed=$null
function Register-LabRollback($Root,$Journal){$script:armed=$Journal.operation.expires_at}
function Remove-LabRollbackTask($OperationId){$script:removed=$OperationId}
$config=@{policy=@{
 endpoint_id='win11';hostname=$env:COMPUTERNAME;ttl_seconds=300;enabled_actions=@('quarantine')
 allowed_ips=@();protected_ips=@('10.30.0.10');allowed_account_sids=@();protected_account_sids=@()
 management=@(@{address='10.30.0.10';protocol='TCP';port=8443})
}}
$config.policy_sha256=Get-LabPolicyHash $config.policy
$job=@{operation_id='11111111-1111-4111-8111-111111111111';action='quarantine'
 endpoint_id='win11';target='win11';created_at=$script:now;expires_at=($script:now+300)
 policy_sha256=$config.policy_sha256}
$journal=Invoke-LabJob $PSScriptRoot $config $job
$persisted=Read-LabJson (Join-Path $PSScriptRoot ('operations\'+$job.operation_id+'.json'))
@{phase=$journal.phase;persisted_phase=$persisted.phase;batches=$script:disableBatches
 deadline_reached=($script:armed -eq $script:now -and $script:now -eq $job.expires_at)
 task_removed=($script:removed -ceq $job.operation_id)
 original_rules_only=(@(Compare-Object $before @($script:rules.Keys|Sort-Object)).Count -eq 0)
 enabled=@($script:rules.Values|Where-Object {$_.Enabled -eq 'True'}).Count
 outbound_allow=@($script:profiles.Values|Where-Object {$_.DefaultOutboundAction -eq 'Allow'}).Count
}|ConvertTo-Json -Compress
""",
    )
    assert result["phase"] == result["persisted_phase"] == "ROLLED_BACK"
    assert result["batches"] == [64]
    assert result["deadline_reached"] and result["task_removed"]
    assert result["original_rules_only"] and result["enabled"] == rule_count
    assert result["outbound_allow"] == 3


@pytest.mark.skipif(not PS, reason="PowerShell native host required; OS mutation mocked")
def test_quarantine_expired_between_batches_restores_original_state(tmp_path):
    result = run_ps(
        tmp_path,
        r"""
$script:rules=@{}
$script:profiles=@{}
foreach($name in @('Domain','Private','Public')){
 $script:profiles[$name]=[PSCustomObject]@{
  Name=$name;Enabled='True';DefaultInboundAction='Block';DefaultOutboundAction='Allow'
  AllowLocalFirewallRules='True'
 }
}
$script:clock=1000
$script:disableCalls=0
$script:batchSizes=@()
$script:profileChanges=0
function Get-LabUnixTime { return $script:clock }
foreach($name in @(1..130 | ForEach-Object {'Owner-'+$_})){
 $script:rules[$name]=[PSCustomObject]@{
  Name=$name;Group='Owner';Enabled='True';Action='Allow';PolicyStoreSourceType='Local'
 }
}
function Get-NetFirewallProfile($Name,$PolicyStore,$ErrorAction){
 if($Name){return $script:profiles[$Name]};return $script:profiles.Values
}
function Get-NetFirewallRule($Name,$PolicyStore,$ErrorAction){
 if($Name){
  foreach($n in @($Name)){
   if($script:rules.ContainsKey($n)){ $script:rules[$n] }
  }
  return
 }
 return $script:rules.Values
}
function Disable-NetFirewallRule($Name,$PolicyStore,$ErrorAction){
 $script:disableCalls++
 $script:batchSizes+=@($Name).Count
 foreach($n in @($Name)){ $script:rules[$n].Enabled='False' }
 $script:clock=1300
}
function Enable-NetFirewallRule($Name,$PolicyStore,$ErrorAction){
 foreach($n in @($Name)){ $script:rules[$n].Enabled='True' }
}
function Set-NetFirewallProfile($Profile,$Enabled,$DefaultInboundAction,
 $DefaultOutboundAction,$PolicyStore,$ErrorAction){
 $script:profileChanges++
 foreach($name in $Profile){
  $script:profiles[$name].Enabled=[string]$Enabled
  $script:profiles[$name].DefaultInboundAction=[string]$DefaultInboundAction
  $script:profiles[$name].DefaultOutboundAction=[string]$DefaultOutboundAction
 }
}
function New-NetFirewallRule($Name,$DisplayName,$Group,$Direction,$Action,$RemoteAddress,
 $Protocol,$RemotePort,$Profile,$Enabled,$PolicyStore,$ErrorAction){
 $script:rules[$Name]=[PSCustomObject]@{
  Name=$Name;Group=$Group;Direction=$Direction;Action=$Action;Address=$RemoteAddress
  Enabled=$Enabled;PolicyStoreSourceType='Local';Protocol=$Protocol;RemotePort=$RemotePort
 }
}
function Get-NetFirewallAddressFilter {
 param([Parameter(ValueFromPipeline=$true)]$InputObject)
 process{return [PSCustomObject]@{RemoteAddress=$InputObject.Address}}
}
function Get-NetFirewallPortFilter {
 param([Parameter(ValueFromPipeline=$true)]$InputObject)
 process{return [PSCustomObject]@{
  Protocol=$InputObject.Protocol;RemotePort=$InputObject.RemotePort}}
}
function Remove-NetFirewallRule($Name,$PolicyStore,$ErrorAction){$script:rules.Remove($Name)}
$job=@{operation_id='11111111-1111-4111-8111-111111111111'
 action='quarantine';expires_at=((Get-LabUnixTime)+300)}
$config=@{}
Assert-LabNativeTarget $config $job
$original=Get-LabOriginalState $config $job
$journal=@{operation=$job;original=$original;management=@(
 @{index=0;address='10.30.0.10';protocol='TCP';port=8443},
 @{index=1;address='10.30.0.11';protocol='TCP';port=1514}
)}
$expired=$false
try {
 Invoke-LabMutation $config $journal
} catch {
 if($_.Exception.Message -notlike '*Lease expired during quarantine batching*'){
  throw
 }
 $expired=$true
}

$disabledBeforeUndo=@(
 $script:rules.Values | Where-Object {$_.Enabled -eq 'False'}
).Count

$applyProfileChanges=$script:profileChanges

Invoke-LabUndo $config $journal

@{
 expired=$expired
 disable_calls=$script:disableCalls
 batch_sizes=@($script:batchSizes)
 disabled_before_undo=$disabledBeforeUndo
 apply_profile_changes=$applyProfileChanges
 remaining=$script:rules.Count
 restored=@(
  $script:rules.Values | Where-Object {$_.Enabled -eq 'True'}
 ).Count
 outbound_allow=@(
  $script:profiles.Values |
   Where-Object {$_.DefaultOutboundAction -eq 'Allow'}
 ).Count
 management_remaining=@(
  $script:rules.Values |
   Where-Object {$_.Group -eq 'DATN Lab Response'}
 ).Count
}|ConvertTo-Json -Compress
""",
    )
    assert result["expired"]
    assert result["disable_calls"] == 1
    assert result["batch_sizes"] == [64]
    assert result["disabled_before_undo"] == 64
    assert result["apply_profile_changes"] == 0
    assert result["remaining"] == 130
    assert result["restored"] == 130
    assert result["outbound_allow"] == 3
    assert result["management_remaining"] == 0


@pytest.mark.skipif(not PS, reason="PowerShell native host required; OS mutation mocked")
def test_quarantine_refuses_gpo_and_unknown_block_rules_before_mutation(tmp_path):
    result = run_ps(
        tmp_path,
        r"""
$script:source='GroupPolicy';$script:action='Allow'
function Get-NetFirewallRule($PolicyStore,$ErrorAction){
 return [PSCustomObject]@{
  Name='Other';Enabled='True';Action=$script:action;PolicyStoreSourceType=$script:source
 }
}
$job=@{action='quarantine'}
$gpo=$false;try{Assert-LabNativeTarget @{} $job}catch{$gpo=$true}
$script:source='Local';$script:action='Block'
$block=$false;try{Assert-LabNativeTarget @{} $job}catch{$block=$true}
@{gpo_refused=$gpo;block_refused=$block}|ConvertTo-Json -Compress
""",
    )
    assert result == {"gpo_refused": True, "block_refused": True}


@pytest.mark.skipif(not PS, reason="PowerShell native host required; OS mutation mocked")
@pytest.mark.parametrize("count", [0, 1, 2])
def test_controller_json_arrays_and_seven_field_jobs_survive_disk_and_apply(tmp_path, count):
    policy = dict(
        endpoint_id="win11",
        hostname=os.environ["COMPUTERNAME"],
        allowed_ips=["10.40.0.10", "10.40.0.11"],
        allowed_account_sids=[],
        protected_ips=["10.30.0.10"],
        protected_account_sids=[],
        management=[dict(address="10.30.0.10", protocol="TCP", port=8443)],
        ttl_seconds=300,
        enabled_actions=["block_ip"],
    )
    policy_hash = hashlib.sha256(
        json.dumps(
            policy,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
        ).encode()
    ).hexdigest()
    config = dict(policy=policy, policy_sha256=policy_hash)
    now = int(time.time())
    jobs = [
        dict(
            operation_id=f"{index + 1:08x}-1111-4111-8111-111111111111",
            endpoint_id="win11",
            action="block_ip",
            target=policy["allowed_ips"][index],
            created_at=now,
            expires_at=now + 300,
            policy_sha256=policy_hash,
        )
        for index in range(count)
    ]
    endpoint_path = tmp_path / "endpoint.json"
    wire_path = tmp_path / "poll.json"
    endpoint_path.write_text(json.dumps(config), encoding="utf-8")
    wire_path.write_text(json.dumps(dict(jobs=jobs)), encoding="utf-8")
    result = run_ps(
        tmp_path,
        f"""
function Assert-LabNativeTarget($Config,$Job){{}}
function Get-LabOriginalState($Config,$Job){{return @{{rule_names=@();kind='owned_rules'}}}}
function Register-LabRollback($Root,$Journal){{}}
function Invoke-LabMutation($Config,$Journal){{}}
function Assert-LabAppliedState($Config,$Journal){{}}
$config=Read-LabJson '{str(endpoint_path).replace(chr(39), chr(39) * 2)}'
Assert-LabPolicy $config
$wire=Read-LabJson '{str(wire_path).replace(chr(39), chr(39) * 2)}'
$root='{str(tmp_path).replace(chr(39), chr(39) * 2)}'
$phases=@();$keys=@()
foreach($job in $wire.jobs){{
 $keys+=@($job.Keys).Count
 $journal=Invoke-LabJob $root $config $job
 $stored=Read-LabJson (Join-Path $root ('operations\\'+$job.operation_id+'.json'))
 $phases+=$stored.phase
}}
@{{count=$wire.jobs.Count;is_array=($wire.jobs -is [Array]);keys=$keys;phases=$phases
allowed=$config.policy.allowed_ips;empty=$config.policy.allowed_account_sids
hash=(Get-LabPolicyHash $config.policy)}}|ConvertTo-Json -Depth 10 -Compress
""",
    )
    assert result == dict(
        count=count,
        is_array=True,
        keys=[7] * count,
        phases=["APPLIED"] * count,
        allowed=policy["allowed_ips"],
        empty=[],
        hash=policy_hash,
    )


@pytest.mark.skipif(not PS, reason="PowerShell native host required; task providers mocked")
def test_system_rollback_task_readback_rejects_changed_principal_actions_and_deadline(tmp_path):
    result = run_ps(
        tmp_path,
        r"""
function New-ScheduledTaskAction($Execute,$Argument){return @{Execute=$Execute;Arguments=$Argument}}
function New-ScheduledTaskTrigger {param([switch]$Once,$At)
 return @{StartBoundary=$At.ToString('o')}}
function New-ScheduledTaskSettingsSet {
 param([switch]$StartWhenAvailable,$ExecutionTimeLimit,$RestartCount,$RestartInterval)
 return @{StartWhenAvailable=[bool]$StartWhenAvailable}}
function New-ScheduledTaskPrincipal($UserId,$LogonType,$RunLevel){
 return @{UserId=$UserId;LogonType=$LogonType;RunLevel=$RunLevel}}
function Register-ScheduledTask($TaskName,$Action,$Trigger,$Settings,$Principal,$ErrorAction){
 $script:task=@{Principal=$Principal;Actions=@($Action);Triggers=@($Trigger);Settings=$Settings;State='Ready'}
}
function Get-ScheduledTask($TaskName,$ErrorAction){
 switch($script:change){
  'identity' {$script:task.Principal.UserId='S-1-5-19'}
  'logon' {$script:task.Principal.LogonType='Interactive'}
  'level' {$script:task.Principal.RunLevel='Limited'}
  'actions' {$script:task.Actions+=@{Execute='other.exe';Arguments=''}}
  'disabled' {$script:task.State='Disabled'}
  'deadline' {$script:task.Triggers[0].StartBoundary=([DateTime]::Now.AddHours(1).ToString('o'))}
 }
 return $script:task
}
$journal=@{operation=@{operation_id='11111111-1111-4111-8111-111111111111';expires_at=((Get-LabUnixTime)+300)}}
$script:change='';Register-LabRollback 'C:\Fake Protected Root' $journal
$accepted=$script:task.Principal.UserId -eq 'S-1-5-18'
$rejected=@()
foreach($change in @('identity','logon','level','actions','disabled','deadline')){
 $script:change=$change
 try{Register-LabRollback 'C:\Fake Protected Root' $journal;$rejected+=$false}
 catch{$rejected+=$true}
}
@{accepted=$accepted;rejected=$rejected}|ConvertTo-Json -Compress
""",
    )
    assert result == dict(accepted=True, rejected=[True] * 6)


@pytest.mark.skipif(not PS, reason="PowerShell native HttpClient required; no network requests")
def test_https_client_pool_reuses_origin_and_preserves_native_certificate_validation(tmp_path):
    result = run_ps(
        tmp_path,
        r"""
$before=[Net.ServicePointManager]::ServerCertificateValidationCallback
$one=Get-LabHttpClient 'https://10.30.0.10:8443'
$two=Get-LabHttpClient 'https://10.30.0.10:8443/'
$other=Get-LabHttpClient 'https://10.30.0.11:8443'
$bad=$false;try{Get-LabHttpClient 'http://10.30.0.10:8443'|Out-Null}catch{$bad=$true}
$redirect=$script:LabHttpClients['https://10.30.0.10:8443'].handler.AllowAutoRedirect
@{same=[Object]::ReferenceEquals($one,$two)
different=(-not [Object]::ReferenceEquals($one,$other));timeout=$one.Timeout.TotalSeconds
type=$one.GetType().FullName;redirect=$redirect;bad_origin=$bad
default_authorization=($null -eq $one.DefaultRequestHeaders.Authorization)
callback_unchanged=[Object]::ReferenceEquals($before,[Net.ServicePointManager]::ServerCertificateValidationCallback)
}|ConvertTo-Json -Compress
""",
    )
    assert result == dict(
        same=True,
        different=True,
        timeout=20,
        type="System.Net.Http.HttpClient",
        redirect=False,
        bad_origin=True,
        default_authorization=True,
        callback_unchanged=True,
    )


@pytest.mark.skipif(not PS, reason="PowerShell native host required; API mocked")
def test_receipt_ack_retries_failures_survives_restart_and_sends_each_changed_payload(tmp_path):
    result = run_ps(
        tmp_path,
        f"""
$root='{str(tmp_path).replace(chr(39), chr(39) * 2)}'
$config=@{{policy=@{{endpoint_id='win11'}};policy_sha256=('a'*64);service_url='https://10.30.0.10:8443'}}
$journal=@{{operation=@{{operation_id='11111111-1111-4111-8111-111111111111'}}
 phase='APPLIED';updated_at=(Get-LabUnixTime);detail='readback verified'}}
$script:calls=0;$script:behavior='fail'
function Invoke-LabApi($Config,$Route,$Body){{
 $script:calls++
 if($script:behavior -eq 'fail'){{throw 'offline'}}
 if($script:behavior -eq 'malformed'){{return @{{accepted=$false}}}}
 return @{{accepted=$true}}
}}
$failed=$false;try{{Send-LabReceipt $config $journal $root}}catch{{$failed=$true}}
$afterFailure=Test-Path -LiteralPath (Join-Path $root 'receipt-acks.json')
$script:behavior='malformed'
$malformed=$false;try{{Send-LabReceipt $config $journal $root}}catch{{$malformed=$true}}
$script:behavior='ok';Send-LabReceipt $config $journal $root
Send-LabReceipt $config $journal $root
$afterDuplicate=$script:calls
# Dot sourcing again resets process-only state while durable acknowledgements remain.
$fakeApi=${{function:Invoke-LabApi}}
. '{WINDOWS / "Executor.Common.ps1"}'
Set-Item -Path Function:Invoke-LabApi -Value $fakeApi
Send-LabReceipt $config $journal $root
$afterRestart=$script:calls
$journal.phase='ROLLED_BACK';$journal.detail='restored';Send-LabReceipt $config $journal $root
$journal.updated_at++;Send-LabReceipt $config $journal $root
$journal.detail='restoration readback';Send-LabReceipt $config $journal $root
Send-LabReceipt $config $journal $root
@{{failed=$failed;malformed=$malformed;failure_ack_written=$afterFailure
after_duplicate=$afterDuplicate;after_restart=$afterRestart;calls=$script:calls
ledger=(Read-LabJson (Join-Path $root 'receipt-acks.json'))}}|ConvertTo-Json -Depth 10 -Compress
""",
    )
    assert result["failed"] and result["malformed"]
    assert not result["failure_ack_written"]
    assert result["after_duplicate"] == result["after_restart"] == 3
    assert result["calls"] == 6
    assert len(result["ledger"]["receipts"]) == 1


@pytest.mark.skipif(not PS, reason="PowerShell HttpClient with in-memory fake handler; no network")
def test_http_transport_uses_json_per_request_auth_disposal_and_route_boundary(tmp_path):
    result = run_ps(
        tmp_path,
        r"""
Add-Type -AssemblyName System.Net.Http
Add-Type -ReferencedAssemblies System.Net.Http -TypeDefinition @'
using System;
using System.Net;
using System.Net.Http;
using System.Threading;
using System.Threading.Tasks;
public sealed class LabFakeHttpHandler : HttpMessageHandler {
 public int Calls; public bool Fail;
 public string Body, Auth, ContentType, Version, Method, Url;
 public HttpRequestMessage Request; public HttpResponseMessage Response;
 protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request,
                                                       CancellationToken cancellation) {
  Calls++; Request=request; Body=request.Content.ReadAsStringAsync().Result;
  Auth=request.Headers.Authorization.ToString();
  ContentType=request.Content.Headers.ContentType.ToString();
  Version=request.Version.ToString(); Method=request.Method.ToString();
  Url=request.RequestUri.AbsoluteUri;
  Response=new HttpResponseMessage(Fail ? HttpStatusCode.InternalServerError : HttpStatusCode.OK);
  Response.Content=new StringContent("{\"jobs\":[]}");
  return Task.FromResult(Response);
 }
}
'@
$script:handler=[LabFakeHttpHandler]::new()
$script:fakeClient=[Net.Http.HttpClient]::new($script:handler)
function Get-LabHttpClient($Origin){return $script:fakeClient}
$config=@{service_url='https://10.30.0.10:8443';token=('t'*40)}
$reply=Invoke-LabApi $config '/v1/executor/poll' @{endpoint_id='win11';value='plain'}
$requestDisposed=$false
try{$handler.Request.Content.ReadAsStringAsync()|Out-Null}catch{$requestDisposed=$true}
$responseDisposed=$false
try{$handler.Response.Content.ReadAsStringAsync()|Out-Null}catch{$responseDisposed=$true}
$routeRejected=$false
try{Invoke-LabApi $config '/v1/executor/poll?other=1' @{}|Out-Null}catch{$routeRejected=$true}
$handler.Fail=$true
$httpRejected=$false
try{Invoke-LabApi $config '/v1/executor/receipts' @{}|Out-Null}catch{$httpRejected=$true}
@{calls=$handler.Calls;authorization_matches=($handler.Auth -ceq ('Bearer '+$config.token))
content_type=$handler.ContentType;version=$handler.Version;method=$handler.Method
route_rejected=$routeRejected;http_rejected=$httpRejected
request_disposed=$requestDisposed;response_disposed=$responseDisposed
jobs=@($reply.jobs).Count
default_authorization=($null -eq $fakeClient.DefaultRequestHeaders.Authorization)
}|ConvertTo-Json -Compress
$fakeClient.Dispose()
""",
    )
    assert result == dict(
        calls=2,
        authorization_matches=True,
        content_type="application/json; charset=utf-8",
        version="1.1",
        method="POST",
        route_rejected=True,
        http_rejected=True,
        request_disposed=True,
        response_disposed=True,
        jobs=0,
        default_authorization=True,
    )
