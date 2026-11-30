# Windows PowerShell 5.1, 64 bit. Dot sourcing defines functions; it makes no OS changes.
Set-StrictMode -Version 2

function Get-LabUnixTime { return [DateTimeOffset]::UtcNow.ToUnixTimeSeconds() }

function ConvertTo-LabMap($Value) {
    if ($null -eq $Value) { return $null }
    if ($Value -is [string] -or $Value.GetType().IsValueType) { return $Value }
    if ($Value -is [Collections.IDictionary]) {
        $map = @{}; foreach ($key in $Value.Keys) { $map[[string]$key] = ConvertTo-LabMap $Value[$key] }; return $map
    }
    if ($Value -is [PSCustomObject]) {
        $map = @{}; foreach ($entry in $Value.PSObject.Properties) { $map[$entry.Name] = ConvertTo-LabMap $entry.Value }; return $map
    }
    if ($Value -is [Array]) { return ,@(foreach ($item in $Value) { ConvertTo-LabMap $item }) }
    return $Value
}

function ConvertTo-LabCanonical($Value) {
    if ($Value -is [Collections.IDictionary]) {
        $ordered = [ordered]@{}
        foreach ($key in @($Value.Keys | Sort-Object -CaseSensitive)) { $ordered[$key] = ConvertTo-LabCanonical $Value[$key] }
        return $ordered
    }
    if ($Value -is [Array]) { return ,@($Value | ForEach-Object { ConvertTo-LabCanonical $_ }) }
    return $Value
}

function Get-LabPolicyHash($Policy) {
    $text = ConvertTo-LabCanonical $Policy | ConvertTo-Json -Depth 32 -Compress
    $sha = [Security.Cryptography.SHA256]::Create()
    try { return ([BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($text)))).Replace('-','').ToLowerInvariant() }
    finally { $sha.Dispose() }
}

function Read-LabJson([string]$Path) {
    if ((Get-Item -LiteralPath $Path).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Reparse point refused' }
    return ConvertTo-LabMap ([IO.File]::ReadAllText($Path, [Text.Encoding]::UTF8) | ConvertFrom-Json)
}

function Write-LabJson([string]$Path, $Value) {
    $temporary = $Path + '.' + [Guid]::NewGuid().ToString('N') + '.pending'
    $text = ($Value | ConvertTo-Json -Depth 32 -Compress) + "`n"
    $stream = [IO.File]::Open($temporary,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
    try {
        $bytes = [Text.UTF8Encoding]::new($false).GetBytes($text)
        $stream.Write($bytes,0,$bytes.Length); $stream.Flush($true)
    } finally { $stream.Dispose() }
    try {
        if ([IO.File]::Exists($Path)) { [IO.File]::Replace($temporary,$Path,[NullString]::Value) }
        else { [IO.File]::Move($temporary,$Path) }
    } finally { if ([IO.File]::Exists($temporary)) { [IO.File]::Delete($temporary) } }
}

function Assert-LabIPv4([string]$Address) {
    $parsed = $null
    if (-not [Net.IPAddress]::TryParse($Address,[ref]$parsed) -or
        $parsed.AddressFamily -ne [Net.Sockets.AddressFamily]::InterNetwork -or
        $parsed.ToString() -cne $Address -or $Address -match '^(0\.|127\.|169\.254\.|22[4-9]\.|23\d\.|24\d\.|25[0-5]\.)') {
        throw 'Expected a single unicast IPv4 address'
    }
}

function Assert-LabPolicy($Config) {
    $policy = $Config.policy
    $required = @('endpoint_id','hostname','allowed_ips','allowed_account_sids','protected_ips','protected_account_sids','management','ttl_seconds','enabled_actions')
    if (@($policy.Keys).Count -ne $required.Count -or @($required | Where-Object { -not $policy.ContainsKey($_) }).Count) { throw 'Unexpected endpoint policy schema' }
    if ($policy.endpoint_id -cnotmatch '^[a-zA-Z0-9_-]{1,64}$' -or $policy.hostname -cnotmatch '^[a-zA-Z0-9_-]{1,63}$') { throw 'Invalid endpoint identity' }
    if ($policy.hostname -ine $env:COMPUTERNAME) { throw 'Actual computer name differs from enrolled hostname' }
    if ($policy.ttl_seconds -isnot [int] -and $policy.ttl_seconds -isnot [long]) { throw 'TTL must be an integer' }
    if ($policy.ttl_seconds -lt 60 -or $policy.ttl_seconds -gt 900) { throw 'TTL outside 60..900 seconds' }
    foreach ($key in @('allowed_ips','allowed_account_sids','protected_ips','protected_account_sids','management','enabled_actions')) {
        if ($policy[$key] -isnot [Array]) { throw "Policy $key must be an array" }
    }
    foreach ($address in @($policy.allowed_ips) + @($policy.protected_ips)) { Assert-LabIPv4 $address }
    foreach ($sid in @($policy.allowed_account_sids) + @($policy.protected_account_sids)) {
        if ($sid -cnotmatch '^S-1-5-21-(\d+-){2}\d+-\d+$') { throw 'Expected local account SID' }
    }
    foreach ($address in $policy.allowed_ips) { if ($address -in $policy.protected_ips) { throw 'Allowed and protected IPs overlap' } }
    foreach ($sid in $policy.allowed_account_sids) { if ($sid -in $policy.protected_account_sids -or $sid -match '-(500|501|503|504)$') { throw 'Protected or built-in account cannot be allowed' } }
    if (-not $policy.management.Count) { throw 'Explicit management channels required' }
    foreach ($channel in $policy.management) {
        if (@($channel.Keys).Count -ne 3 -or -not $channel.ContainsKey('address') -or -not $channel.ContainsKey('protocol') -or -not $channel.ContainsKey('port')) { throw 'Invalid management channel' }
        Assert-LabIPv4 $channel.address
        if ($channel.address -notin $policy.protected_ips -or $channel.protocol -cnotin @('TCP','UDP') -or ($channel.port -isnot [int] -and $channel.port -isnot [long]) -or $channel.port -lt 1 -or $channel.port -gt 65535) { throw 'Management channel must be explicitly protected' }
    }
    foreach ($action in $policy.enabled_actions) { if ($action -cnotin @('block_ip','disable_account','quarantine')) { throw 'Unknown enabled action' } }
    if ($Config.policy_sha256 -cnotmatch '^[a-f0-9]{64}$' -or (Get-LabPolicyHash $policy) -cne $Config.policy_sha256) { throw 'Enrolled policy hash mismatch' }
}

function Assert-LabJob($Config,$Job) {
    Assert-LabPolicy $Config
    $keys = @('operation_id','endpoint_id','action','target','created_at','expires_at','policy_sha256')
    if (@($Job.Keys).Count -ne $keys.Count -or @($keys | Where-Object { -not $Job.ContainsKey($_) }).Count) { throw 'Unexpected job schema' }
    if ($Job.operation_id -cnotmatch '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$') { throw 'Operation ID must be canonical UUID' }
    if ($Job.endpoint_id -cne $Config.policy.endpoint_id -or $Job.policy_sha256 -cne $Config.policy_sha256) { throw 'Job endpoint/policy mismatch' }
    foreach ($field in @('created_at','expires_at')) { if ($Job[$field] -isnot [int] -and $Job[$field] -isnot [long]) { throw 'Job times must be integer UTC Unix seconds' } }
    $now = Get-LabUnixTime
    if ($Job.created_at -gt $now+15 -or $Job.created_at -lt $now-90 -or $Job.expires_at -le $now -or
        $Job.expires_at - $Job.created_at -gt $Config.policy.ttl_seconds -or $Job.expires_at - $Job.created_at -lt 60) { throw 'Job is expired, delayed or has invalid TTL' }
    if ($Job.action -cnotin $Config.policy.enabled_actions) { throw 'Action is not enrolled' }
    switch -CaseSensitive ($Job.action) {
        'block_ip' {
            Assert-LabIPv4 $Job.target
            if ($Job.target -notin $Config.policy.allowed_ips -or $Job.target -in $Config.policy.protected_ips) { throw 'IP target is outside allowlist or protected' }
        }
        'disable_account' {
            if ($Job.target -cnotin $Config.policy.allowed_account_sids -or $Job.target -in $Config.policy.protected_account_sids) { throw 'Account SID is outside allowlist or protected' }
        }
        'quarantine' { if ($Job.target -cne $Config.policy.endpoint_id) { throw 'Quarantine target is not this endpoint' } }
        default { throw 'Unknown action' }
    }
}

function Get-LabSourceHash([string]$Root) {
    $values = foreach ($name in @('Executor.Common.ps1','Invoke-Executor.ps1','Rollback-Operation.ps1','Write-SystemCanary.ps1')) {
        $name + ':' + (Get-FileHash -LiteralPath (Join-Path $Root $name) -Algorithm SHA256).Hash.ToLowerInvariant()
    }
    $sha=[Security.Cryptography.SHA256]::Create()
    try { return ([BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes(($values -join "`n"))))).Replace('-','').ToLowerInvariant() }
    finally { $sha.Dispose() }
}

function Enter-LabLock([string]$Root) {
    $path = Join-Path $Root 'executor.lock'
    return [IO.File]::Open($path,[IO.FileMode]::OpenOrCreate,[IO.FileAccess]::ReadWrite,[IO.FileShare]::None)
}

function Assert-LabRoot([string]$Root) {
    $item=Get-Item -LiteralPath $Root -ErrorAction Stop
    $cursor=$item
    while ($cursor) {
        if ($cursor.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Installation path contains a reparse point' }
        $cursor=$cursor.Parent
    }
    $acl=Get-Acl -LiteralPath $Root
    if (-not $acl.AreAccessRulesProtected) { throw 'Executor root must not inherit permissions' }
    foreach ($rule in $acl.Access) {
        $sid=$rule.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value
        if ($rule.AccessControlType -eq 'Allow' -and $sid -notin @('S-1-5-18','S-1-5-32-544')) { throw 'Executor directory is accessible to an untrusted principal' }
    }
    foreach ($file in @(Get-ChildItem -LiteralPath $Root -Recurse -Force -ErrorAction Stop)) {
        if ($file.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Executor contents contain a reparse point' }
        foreach ($rule in (Get-Acl -LiteralPath $file.FullName).Access) {
            $sid=$rule.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value
            if ($rule.AccessControlType -eq 'Allow' -and $sid -notin @('S-1-5-18','S-1-5-32-544')) { throw 'Executor content has an untrusted ACL' }
        }
    }
}

function Write-LabLocalError([string]$Root,[string]$Code) {
    # Never serialize exception/HTTP request objects: they may carry the credential.
    $line=[DateTime]::UtcNow.ToString('o')+' '+$Code+"`n"
    [IO.File]::AppendAllText((Join-Path $Root 'executor-events.log'),$line,[Text.UTF8Encoding]::new($false))
}

function Get-LabAccount([string]$Sid) {
    $account = Get-LocalUser -SID ([Security.Principal.SecurityIdentifier]::new($Sid)) -ErrorAction Stop
    if ($account.SID.Value -cne $Sid -or $account.PrincipalSource -ne 'Local') { throw 'Target is not the enrolled local account' }
    if ($Sid -match '-(500|501|503|504)$') { throw 'Built-in account refused' }
    $members = @(Get-LocalGroupMember -SID 'S-1-5-32-544' -ErrorAction Stop)
    if ($Sid -in @($members | ForEach-Object { $_.SID.Value })) { throw 'Administrator account refused' }
    $names = @($account.Name, ('.\'+$account.Name), ($env:COMPUTERNAME+'\'+$account.Name))
    if (@(Get-CimInstance Win32_Service -ErrorAction Stop | Where-Object { $_.StartName -in $names }).Count -or
        @(Get-ScheduledTask -ErrorAction Stop | Where-Object { $_.Principal.UserId -in ($names + @($Sid)) }).Count) { throw 'Service or scheduled-task account refused' }
    return $account
}

function Assert-LabNativeTarget($Config,$Job) {
    if ($Job.action -eq 'block_ip') {
        if ($Job.target -in @(Get-NetIPAddress -AddressFamily IPv4 -ErrorAction Stop | ForEach-Object { $_.IPAddress })) { throw 'Cannot block an address owned by this endpoint' }
        if (@(Get-NetFirewallProfile -PolicyStore ActiveStore -ErrorAction Stop | Where-Object { $_.Enabled -ne 'True' }).Count) { throw 'All firewall profiles must already be enabled for block_ip' }
    }
    if ($Job.action -eq 'disable_account') { Get-LabAccount $Job.target | Out-Null }
    if ($Job.action -eq 'quarantine') {
        $active = @(Get-NetFirewallRule -PolicyStore ActiveStore -ErrorAction Stop | Where-Object { $_.Enabled -eq 'True' })
        if (@($active | Where-Object { $_.PolicyStoreSourceType -ne 'Local' }).Count) { throw 'Quarantine refuses enabled non-local/GPO firewall rules' }
        if (@($active | Where-Object { $_.Action -eq 'Block' }).Count) { throw 'Quarantine refuses existing enabled block rules; management reachability cannot be proven' }
        $profiles = @(Get-NetFirewallProfile -PolicyStore ActiveStore -ErrorAction Stop)
        if ($profiles.Count -ne 3 -or @($profiles | Where-Object { $_.AllowLocalFirewallRules -eq 'False' }).Count) { throw 'Quarantine cannot own active firewall policy' }
    }
}

function Get-LabOriginalState($Config,$Job) {
    switch ($Job.action) {
        'block_ip' { return @{rule_names=@();kind='owned_rules'} }
        'disable_account' {
            $user = Get-LabAccount $Job.target
            if (-not $user.Enabled) { throw 'Account already disabled before operation; refused without mutation' }
            return @{sid=$user.SID.Value;name=$user.Name;enabled=[bool]$user.Enabled}
        }
        'quarantine' {
            return @{
                profiles=@(Get-NetFirewallProfile -PolicyStore PersistentStore | ForEach-Object {
                    @{name=[string]$_.Name;enabled=[string]$_.Enabled;inbound=[string]$_.DefaultInboundAction;outbound=[string]$_.DefaultOutboundAction}
                })
                allowed_rules=@(Get-NetFirewallRule -PolicyStore PersistentStore | Where-Object { $_.Enabled -eq 'True' -and $_.Action -eq 'Allow' } | ForEach-Object { [string]$_.Name })
            }
        }
    }
}

function Get-LabRuleNames($Journal) {
    $prefix = 'DATN-LAB-' + $Journal.operation.operation_id
    if ($Journal.operation.action -eq 'block_ip') { return @(($prefix+'-in'),($prefix+'-out')) }
    return @($Journal.management | ForEach-Object { $prefix+'-mgmt-'+$_.index })
}

function Register-LabRollback([string]$Root,$Journal) {
    $taskName = 'DATN-LabResponse-Rollback-' + $Journal.operation.operation_id
    $script = Join-Path $Root 'Rollback-Operation.ps1'
    $arguments = '-NoProfile -NonInteractive -File "'+$script+'" -Root "'+$Root+'" -OperationId '+$Journal.operation.operation_id
    $action = New-ScheduledTaskAction -Execute "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -Argument $arguments
    $deadline = [DateTimeOffset]::FromUnixTimeSeconds($Journal.operation.expires_at).LocalDateTime
    $trigger = New-ScheduledTaskTrigger -Once -At $deadline
    $settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -ExecutionTimeLimit (New-TimeSpan -Minutes 5) -RestartCount 10 -RestartInterval (New-TimeSpan -Minutes 1)
    $principal = New-ScheduledTaskPrincipal -UserId 'S-1-5-18' -LogonType ServiceAccount -RunLevel Highest
    Register-ScheduledTask -TaskName $taskName -Action $action -Trigger $trigger -Settings $settings -Principal $principal -ErrorAction Stop | Out-Null
    $readback = Get-ScheduledTask -TaskName $taskName -ErrorAction Stop
    Assert-LabSystemTask $readback $action
    if (-not $readback.Settings.StartWhenAvailable -or @($readback.Triggers).Count -ne 1) { throw 'SYSTEM rollback task readback failed' }
    $readbackDeadline=[DateTimeOffset]::Parse($readback.Triggers[0].StartBoundary).ToUnixTimeSeconds()
    if ([Math]::Abs($readbackDeadline-$Journal.operation.expires_at) -gt 1) { throw 'Rollback task deadline differs from immutable operation expiry' }
}

function Assert-LabSystemTask($Task,$Action) {
    if ($Task.Principal.UserId -notin @('SYSTEM','S-1-5-18','NT AUTHORITY\SYSTEM') -or
        [string]$Task.Principal.LogonType -notin @('ServiceAccount','5') -or
        [string]$Task.Principal.RunLevel -notin @('Highest','1') -or
        @($Task.Actions).Count -ne 1 -or $Task.State -eq 'Disabled') { throw 'SYSTEM task principal or enabled state readback failed' }
    $actual=@($Task.Actions)[0]
    if ($actual.Execute -ine $Action.Execute -or $actual.Arguments -cne $Action.Arguments) { throw 'SYSTEM task action readback failed' }
}

function Remove-LabRollbackTask([string]$OperationId) {
    $name = 'DATN-LabResponse-Rollback-' + $OperationId
    $task = Get-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue
    if ($task) { Unregister-ScheduledTask -TaskName $name -Confirm:$false -ErrorAction Stop }
}

function Invoke-LabMutation($Config,$Journal) {
    $job = $Journal.operation; $names = @(Get-LabRuleNames $Journal)
    switch ($job.action) {
        'block_ip' {
            for ($i=0;$i -lt 2;$i++) {
                if (Get-NetFirewallRule -Name $names[$i] -ErrorAction SilentlyContinue) { throw 'Owned rule name already exists before apply' }
                New-NetFirewallRule -Name $names[$i] -DisplayName $names[$i] -Group 'DATN Lab Response' -Direction @('Inbound','Outbound')[$i] -Action Block -RemoteAddress $job.target -Profile Any -Enabled True -PolicyStore PersistentStore -ErrorAction Stop | Out-Null
            }
        }
        'disable_account' { Get-LabAccount $job.target | Disable-LocalUser -ErrorAction Stop }
        'quarantine' {
            foreach ($channel in $Journal.management) {
                $name='DATN-LAB-'+$job.operation_id+'-mgmt-'+$channel.index
                if (Get-NetFirewallRule -Name $name -ErrorAction SilentlyContinue) { throw 'Owned management rule already exists' }
                New-NetFirewallRule -Name $name -DisplayName $name -Group 'DATN Lab Response' -Direction Outbound -Action Allow -RemoteAddress $channel.address -Protocol $channel.protocol -RemotePort $channel.port -Profile Any -Enabled True -PolicyStore PersistentStore -ErrorAction Stop | Out-Null
            }
            $allowed = [string[]]@($Journal.original.allowed_rules)
            for ($offset=0; $offset -lt $allowed.Count; $offset+=64) {
                if ((Get-LabUnixTime) -ge [long]$job.expires_at) {
                    throw 'Lease expired during quarantine batching; initiating rollback'
                }
                $end = [Math]::Min($offset+63, $allowed.Count-1)
                $chunk = [string[]]@($allowed[$offset..$end])
                Disable-NetFirewallRule -Name $chunk -PolicyStore PersistentStore -ErrorAction Stop | Out-Null
            }
            Set-NetFirewallProfile -Profile Domain,Private,Public -Enabled True -DefaultInboundAction Block -DefaultOutboundAction Block -PolicyStore PersistentStore -ErrorAction Stop
        }
    }
}

function Assert-LabAppliedState($Config,$Journal) {
    $job=$Journal.operation
    if ($job.action -eq 'disable_account') {
        if ((Get-LabAccount $job.target).Enabled) { throw 'Account remains enabled after apply' }; return
    }
    $names=@(Get-LabRuleNames $Journal)
    foreach ($name in $names) {
        $rule=Get-NetFirewallRule -Name $name -PolicyStore ActiveStore -ErrorAction Stop
        if ($rule.Enabled -ne 'True' -or $rule.Group -ne 'DATN Lab Response') { throw 'Applied firewall rule is not active' }
        $filter=$rule | Get-NetFirewallAddressFilter -ErrorAction Stop
        if ($job.action -eq 'block_ip') { $expected=$job.target;$direction=if ($name -ceq $names[0]) { 'Inbound' } else { 'Outbound' } }
        else { $channel=@($Journal.management | Where-Object { $name.EndsWith('-mgmt-'+$_.index) })[0];$expected=$channel.address;$direction='Outbound' }
        if (@($filter.RemoteAddress).Count -ne 1 -or $filter.RemoteAddress -cne $expected) { throw 'Firewall rule address differs from operation' }
        if ($rule.Direction -ne $direction) { throw 'Firewall rule direction differs from operation' }
        if ($job.action -eq 'block_ip' -and $rule.Action -ne 'Block') { throw 'Block rule action differs' }
        if ($job.action -eq 'quarantine') {
            if ($rule.Action -ne 'Allow') { throw 'Management rule action differs' }
            $port=$rule | Get-NetFirewallPortFilter -ErrorAction Stop
            $protocols=if ($channel.protocol -eq 'TCP') { @('TCP','6') } else { @('UDP','17') }
            if ([string]$port.Protocol -notin $protocols -or @($port.RemotePort).Count -ne 1 -or [string]@($port.RemotePort)[0] -cne [string]$channel.port) { throw 'Management rule protocol or port differs' }
        }
    }
    if ($job.action -eq 'quarantine') {
        if (@(Get-NetFirewallProfile -PolicyStore ActiveStore | Where-Object { $_.Enabled -ne 'True' -or $_.DefaultInboundAction -ne 'Block' -or $_.DefaultOutboundAction -ne 'Block' }).Count) { throw 'Quarantine profile readback failed' }
        if (@(Get-NetFirewallRule -PolicyStore ActiveStore | Where-Object { $_.Enabled -eq 'True' -and $_.Action -eq 'Allow' -and $_.Name -notin $names }).Count) { throw 'Unexpected enabled allow rule prevents quarantine' }
    }
}

function Invoke-LabUndo($Config,$Journal) {
    $job = $Journal.operation
    if ($job.action -eq 'disable_account') {
        $user = Get-LabAccount $job.target
        if ($user.Name -cne $Journal.original.name -or $user.SID.Value -cne $Journal.original.sid) { throw 'Account identity changed; refusing rollback on replacement' }
        if ($Journal.original.enabled -and -not $user.Enabled) { $user | Enable-LocalUser -ErrorAction Stop }
        if ([bool](Get-LabAccount $job.target).Enabled -ne [bool]$Journal.original.enabled) { throw 'Account rollback readback failed' }
        return
    }
    if ($job.action -eq 'quarantine') {
        foreach ($profile in $Journal.original.profiles) {
            Set-NetFirewallProfile -Profile $profile.name -Enabled $profile.enabled -DefaultInboundAction $profile.inbound -DefaultOutboundAction $profile.outbound -PolicyStore PersistentStore -ErrorAction Stop
        }
        $allowed = [string[]]@($Journal.original.allowed_rules)
        for ($offset=0; $offset -lt $allowed.Count; $offset+=64) {
            $end = [Math]::Min($offset+63, $allowed.Count-1)
            $chunk = [string[]]@($allowed[$offset..$end])
            try {
                Enable-NetFirewallRule -Name $chunk -PolicyStore PersistentStore -ErrorAction Stop | Out-Null
            } catch {
                foreach ($name in $chunk) {
                    Enable-NetFirewallRule -Name $name -PolicyStore PersistentStore -ErrorAction Stop | Out-Null
                }
            }
        }
    }
    foreach ($name in @(Get-LabRuleNames $Journal)) {
        $rule = Get-NetFirewallRule -Name $name -PolicyStore PersistentStore -ErrorAction SilentlyContinue
        if ($rule) {
            if ($rule.Group -ne 'DATN Lab Response') { throw 'Owned firewall rule changed ownership' }
            Remove-NetFirewallRule -Name $name -PolicyStore PersistentStore -ErrorAction Stop
        }
        if (Get-NetFirewallRule -Name $name -PolicyStore ActiveStore -ErrorAction SilentlyContinue) { throw 'Owned firewall rule remains after rollback' }
    }
    if ($job.action -eq 'quarantine') {
        foreach ($profile in $Journal.original.profiles) {
            $current=Get-NetFirewallProfile -Name $profile.name -PolicyStore PersistentStore -ErrorAction Stop
            if ([string]$current.Enabled -cne $profile.enabled -or [string]$current.DefaultInboundAction -cne $profile.inbound -or [string]$current.DefaultOutboundAction -cne $profile.outbound) { throw 'Firewall profile rollback readback failed' }
        }
        $allowed = [string[]]@($Journal.original.allowed_rules)
            for ($offset=0; $offset -lt $allowed.Count; $offset+=64) {
                $end = [Math]::Min($offset+63, $allowed.Count-1)
                $chunk = [string[]]@($allowed[$offset..$end])
                $rules = @(Get-NetFirewallRule -Name $chunk -PolicyStore PersistentStore -ErrorAction Stop)

                if ($rules.Count -ne $chunk.Count) {
                    throw 'Original allow rule readback count mismatch'
                }

                $expected = [System.Collections.Generic.HashSet[string]]::new(
                    [System.StringComparer]::Ordinal
                )

                foreach ($name in $chunk) {
                    if (-not $expected.Add([string]$name)) {
                        throw 'Duplicate original firewall rule name'
                    }
                }

                foreach ($rule in $rules) {
                    if (-not $expected.Remove([string]$rule.Name) -or
                        [string]$rule.Enabled -cne 'True') {
                        throw 'Original allow rule not restored'
                    }
                }

                if ($expected.Count -ne 0) {
                    throw 'Original allow rule missing after rollback'
                }
            }
    }
}

function Invoke-LabRollback([string]$Root,$Config,$Journal) {
    $path=Join-Path $Root ('operations\'+$Journal.operation.operation_id+'.json')
    if ($Journal.phase -in @('ROLLED_BACK','FAILED','NO_MUTATION')) { return $Journal }
    $Journal.phase='ROLLBACK_PENDING'; Write-LabJson $path $Journal
    try {
        Invoke-LabUndo $Config $Journal
        $Journal.phase='ROLLED_BACK'; $Journal.detail='Original OS state restored; independent functional restoration probe still required'
        $Journal.updated_at=Get-LabUnixTime; Write-LabJson $path $Journal
        Remove-LabRollbackTask $Journal.operation.operation_id
    } catch {
        $Journal.phase='ROLLBACK_FAILED'; $Journal.detail='OS rollback failed; retained journal and task for retry; inspect local protected error log'
        $Journal.updated_at=Get-LabUnixTime; Write-LabJson $path $Journal
        throw
    }
    return $Journal
}

function Invoke-LabJob([string]$Root,$Config,$Job) {
    $directory=Join-Path $Root 'operations'; [IO.Directory]::CreateDirectory($directory)|Out-Null
    if ($Job.operation_id -cnotmatch '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$') { throw 'Invalid operation ID' }
    $path=Join-Path $directory ($Job.operation_id+'.json')
    if (Test-Path -LiteralPath $path) {
        $prior=Read-LabJson $path
        if ((Get-LabPolicyHash $prior.operation) -cne (Get-LabPolicyHash $Job)) { throw 'Operation ID reused with different immutable payload' }
        if (($prior.phase -in @('PREPARED','MUTATING','ROLLBACK_PENDING','ROLLBACK_FAILED')) -or ($prior.phase -eq 'APPLIED' -and $prior.operation.expires_at -le (Get-LabUnixTime))) { return Invoke-LabRollback $Root $Config $prior }
        return $prior
    }
    Assert-LabJob $Config $Job
    foreach ($file in @(Get-ChildItem -LiteralPath $directory -Filter '*.json')) {
        $existing=Read-LabJson $file.FullName
        if ($existing.phase -notin @('ROLLED_BACK','FAILED','NO_MUTATION') -and (
            $existing.operation.action -eq 'quarantine' -or $Job.action -eq 'quarantine' -or
            ($existing.operation.action -eq $Job.action -and $existing.operation.target -ceq $Job.target))) { throw 'Conflicting active lease exists; wait for verified rollback' }
    }
    Assert-LabNativeTarget $Config $Job
    $original=Get-LabOriginalState $Config $Job
    $management=@();$index=0
    foreach ($channel in $Config.policy.management) { $management+=@{index=$index;address=$channel.address;protocol=$channel.protocol;port=$channel.port};$index++ }
    $journal=@{operation=$Job;original=$original;management=$management;phase='PREPARED';updated_at=(Get-LabUnixTime);detail='Original state durably recorded before mutation'}
    Write-LabJson $path $journal
    try { Register-LabRollback $Root $journal }
    catch { $journal.phase='NO_MUTATION';$journal.detail='Rollback task could not be armed; no mutation attempted';$journal.updated_at=Get-LabUnixTime; Write-LabJson $path $journal; return $journal }
    try {
        $journal.phase='MUTATING';Write-LabJson $path $journal
        Invoke-LabMutation $Config $journal
        Assert-LabAppliedState $Config $journal
        if ((Get-LabUnixTime) -ge [long]$Job.expires_at) {
            throw 'Lease expired during mutation; refusing APPLIED and initiating rollback'
        }
        $journal.phase='APPLIED';$journal.detail='OS state readback succeeded; independent functional probe required';$journal.updated_at=Get-LabUnixTime
        Write-LabJson $path $journal
    } catch { return Invoke-LabRollback $Root $Config $journal }
    return $journal
}

function Get-LabHttpClient([string]$Origin) {
    $uri=[Uri]$Origin
    if (-not $uri.IsAbsoluteUri -or $uri.Scheme -cne 'https' -or $uri.AbsolutePath -cne '/' -or
        $uri.Query -or $uri.Fragment -or $uri.UserInfo) { throw 'Expected a bare HTTPS origin' }
    $key=$uri.GetLeftPart([UriPartial]::Authority).ToLowerInvariant()
    if (-not (Get-Variable -Name LabHttpClients -Scope Script -ErrorAction SilentlyContinue)) { $script:LabHttpClients=@{} }
    if (-not $script:LabHttpClients.ContainsKey($key)) {
        Add-Type -AssemblyName System.Net.Http
        # Keep the platform chain and hostname validation. No certificate callback
        # is installed; the private CA was enrolled by the separate installer.
        $handler=[Net.Http.HttpClientHandler]::new()
        $handler.AllowAutoRedirect=$false
        $client=[Net.Http.HttpClient]::new($handler)
        $client.Timeout=[TimeSpan]::FromSeconds(20)
        $client.BaseAddress=[Uri]($key+'/')
        $script:LabHttpClients[$key]=@{client=$client;handler=$handler}
    }
    return $script:LabHttpClients[$key].client
}

function Invoke-LabApi($Config,[string]$Route,$Body) {
    if ($Route -cnotin @('/v1/executor/poll','/v1/executor/receipts')) { throw 'Unknown executor API route' }
    $uri=[Uri]($Config.service_url+$Route)
    if ($uri.Scheme -cne 'https') { throw 'TLS service URL required' }
    [Net.ServicePointManager]::SecurityProtocol=[Net.SecurityProtocolType]::Tls12
    $client=Get-LabHttpClient $Config.service_url
    $request=[Net.Http.HttpRequestMessage]::new([Net.Http.HttpMethod]::Post,$uri)
    $response=$null
    try {
        $request.Version=[Version]'1.1'
        $request.Headers.Authorization=[Net.Http.Headers.AuthenticationHeaderValue]::new('Bearer',$Config.token)
        $bytes=[Text.Encoding]::UTF8.GetBytes(($Body|ConvertTo-Json -Depth 24 -Compress))
        $request.Content=[Net.Http.ByteArrayContent]::new($bytes)
        $request.Content.Headers.ContentType=[Net.Http.Headers.MediaTypeHeaderValue]::Parse('application/json; charset=utf-8')
        $response=$client.SendAsync($request).GetAwaiter().GetResult()
        $null=$response.EnsureSuccessStatusCode()
        return $response.Content.ReadAsStringAsync().GetAwaiter().GetResult() | ConvertFrom-Json
    } finally {
        if ($null -ne $response) { $response.Dispose() }
        $request.Dispose()
    }
}

function Send-LabReceipt($Config,$Journal,[string]$Root) {
    if ([string]::IsNullOrWhiteSpace($Root)) { throw 'Protected root required for durable receipt acknowledgements' }
    $status=if ($Journal.phase -eq 'MUTATING') { 'PREPARED' } else { $Journal.phase }
    $receipt=@{
        endpoint_id=$Config.policy.endpoint_id;operation_id=$Journal.operation.operation_id;status=$status
        detail=$Journal.detail;observed_at=[long]$Journal.updated_at
    }
    $hash=Get-LabPolicyHash @{origin=$Config.service_url;policy_sha256=$Config.policy_sha256;receipt=$receipt}
    $path=Join-Path $Root 'receipt-acks.json'
    $ledger=if (Test-Path -LiteralPath $path) { Read-LabJson $path } else { @{version=1;receipts=@{}} }
    if ($ledger.version -ne 1 -or $ledger.receipts -isnot [Collections.IDictionary]) { throw 'Invalid receipt acknowledgement ledger' }
    $id=$Journal.operation.operation_id
    if ($ledger.receipts.ContainsKey($id) -and $ledger.receipts[$id].sha256 -ceq $hash) { return }
    $reply=ConvertTo-LabMap (Invoke-LabApi $Config '/v1/executor/receipts' $receipt)
    if ($null -eq $reply -or $reply -isnot [Collections.IDictionary] -or -not $reply.ContainsKey('accepted') -or
        $reply.accepted -isnot [bool] -or -not $reply.accepted) { throw 'Receipt acknowledgement was not accepted' }
    $ledger.receipts[$id]=@{sha256=$hash;status=$status;observed_at=[long]$Journal.updated_at}
    Write-LabJson $path $ledger
}
