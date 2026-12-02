# User Account Management success auditing, observed on either side of the measured action.
function Get-AccountAuditObservation {
    $observed = [datetime]::UtcNow.ToString('o')
    $guid = '{0CCE9235-69AE-11D9-BED3-505054503030}'
    $success = $null
    $exitCode = $null
    try {
        $lines = @(& auditpol.exe /get "/subcategory:$guid" /r)
        $exitCode = $LASTEXITCODE
        if ($exitCode -eq 0) {
            $policy = @($lines | Where-Object { $_ -like "*$guid*" } |
                ConvertFrom-Csv -Header Machine,Target,Category,Guid,Inclusion,Exclusion | Where-Object Guid -eq $guid)
            if ($policy.Count -eq 1) {
                # This VM's installed language is English. Unknown display values remain undetermined.
                if ($policy[0].Inclusion -match '(?i)\bSuccess\b') { $success = $true }
                elseif ($policy[0].Inclusion -in 'Failure','No Auditing') { $success = $false }
            }
        }
    } catch { $lines = @($_.Exception.Message) }
    [pscustomobject]@{ observed_utc=$observed; success=$success; exit_code=$exitCode; rows=@($lines) }
}

function Get-AccountNetCreateTargets($Processes, $Root, $AccountName, $SystemDirectory) {
    if ($Root.image -ine (Join-Path $SystemDirectory 'cmd.exe') -or !$Root.guid) {
        throw 'Unexpected interactive parent for net.exe.'
    }
    $name = [regex]::Escape([string]$AccountName)
    $arguments = '\s+user\s+(?:"' + $name + '"|' + $name + ')\s+\*\s+/add\s+/active:no\s*$'
    $netPath = Join-Path $SystemDirectory 'net.exe'
    $net1Path = Join-Path $SystemDirectory 'net1.exe'
    $calls = @($Processes | Where-Object {
        $_.parent_guid -ieq $Root.guid -and $_.parent_pid -eq $Root.pid -and
        $_.image -ieq $netPath -and $_.command_line -imatch $arguments
    })
    if (!$calls.Count) { throw 'No matching net.exe child of the measured cmd.exe.' }
    # All matching invocations belong to this measured window; 4720 counts the created account separately.
    $Root
    foreach ($call in $calls | Sort-Object record_id) {
        if (!$call.guid) { throw 'Missing process GUID for a matching net.exe invocation.' }
        $call
        $Processes | Where-Object {
            $_.parent_guid -ieq $call.guid -and $_.parent_pid -eq $call.pid -and $_.image -ieq $net1Path
        } | Sort-Object record_id
    }
}

function Export-AccountObservation {
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Run, [Parameter(Mandatory)][string]$Dir)
    $ErrorActionPreference = 'Stop'
    $actionPath = Join-Path $Dir 'action.json'
    $digest = (Get-FileHash -LiteralPath $actionPath -Algorithm SHA256).Hash
    $action = Get-Content -LiteralPath $actionPath -Raw -Encoding UTF8 | ConvertFrom-Json
    if ($Run.run_id -cne $action.run_id -or $Run.method -cne $action.method -or $Run.label -cne $action.label -or
        $Run.account_name -ine $action.account_name -or $action.host -ine $env:COMPUTERNAME) {
        throw "Passport and action identity differ: $actionPath"
    }
    $export = Join-Path $Dir 'export'
    if (Test-Path -LiteralPath $export) {
        $existing = Get-Content -LiteralPath (Join-Path $export 'source.json') -Raw -Encoding UTF8 | ConvertFrom-Json
        if ($existing.run_id -cne $Run.run_id -or $existing.action_sha256 -ne $digest) { throw 'Saved export belongs to a different action.' }
        foreach ($file in $existing.file_hashes.PSObject.Properties) {
            if ([IO.Path]::GetFileName($file.Name) -cne $file.Name -or
                (Get-FileHash -LiteralPath (Join-Path $export $file.Name) -Algorithm SHA256).Hash -ne $file.Value) { throw "Export hash mismatch: $($file.Name)" }
        }
        return $existing
    }
    $from = [datetimeoffset]::Parse($action.start_utc).UtcDateTime
    $to = [datetimeoffset]::Parse($action.end_utc).UtcDateTime
    if ($from -ge $to -or $to -gt [datetime]::UtcNow.AddSeconds(1)) { throw 'Invalid action interval.' }
    $windowFrom = $from.AddSeconds(-5)
    $windowTo = $to.AddSeconds(5)
    $remaining = ($windowTo.AddSeconds(1) - [datetime]::UtcNow).TotalMilliseconds
    if ($remaining -gt 0) { Start-Sleep -Milliseconds ([int][math]::Ceiling($remaining)) }
    $stage = (New-Item -ItemType Directory -Path (Join-Path $Dir ('export-pending-' + [guid]::NewGuid().ToString('N')))).FullName
    $timeFilter = "TimeCreated[@SystemTime >= '$($windowFrom.ToString('o'))' and @SystemTime <= '$($windowTo.ToString('o'))']"
    $sysLog = 'Microsoft-Windows-Sysmon/Operational'
    $psLog = 'Microsoft-Windows-PowerShell/Operational'
    $securityIssues = [Collections.Generic.List[string]]::new()
    $processIssues = [Collections.Generic.List[string]]::new()
    function Read-AccountEvents([hashtable]$Query) {
        try { Get-WinEvent @Query -ErrorAction Stop }
        catch { if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') { throw } }
    }
    function Export-ChannelFile($channel, $name, $predicate) {
        $path = Join-Path $stage $name
        $message = @(& wevtutil.exe epl $channel $path "/q:*[System[$predicate]]" 2>&1)
        if ($LASTEXITCODE -ne 0 -or !(Test-Path -LiteralPath $path -PathType Leaf)) { throw "Cannot export $channel to $name. $message" }
        $path
    }
    function Read-AccountEventData($event) {
        $fields = @{}
        foreach ($item in ([xml]$event.ToXml()).Event.EventData.Data) { $fields[$item.GetAttribute('Name')] = $item.InnerText }
        $fields
    }
    function Assert-ChannelCoverage($name) {
        if (!(Get-WinEvent -ListLog $name).IsEnabled) { throw "Channel disabled: $name" }
        $oldestEvent = Read-AccountEvents @{LogName=$name; Oldest=$true; MaxEvents=1}
        if (!$oldestEvent -or $oldestEvent.TimeCreated.ToUniversalTime() -gt $from) { throw "Retention does not cover action start: $name" }
    }
    function Assert-SourceChannel($event, $name) {
        if ($event.LogName -ine $name -or $event.MachineName.Split('.')[0] -ine $action.host.Split('.')[0]) { throw "Unexpected machine or channel in $name." }
    }
    $securityTarget = @()
    $securityOther = @()
    $securityAmbiguous = @()
    $targetProcesses = @()
    $traceIds = @()
    $contextId = $null
    $referenceId = $null
    $postAudit = Get-AccountAuditObservation
    try {
        # Add one named non-4720 context record when a quiet window has no events.
        $securityFilter = $timeFilter
        if (!(Read-AccountEvents @{LogName='Security'; FilterXPath="*[System[$timeFilter]]"; MaxEvents=1})) {
            $beforeWindow = "TimeCreated[@SystemTime < '$($windowFrom.ToString('o'))']"
            $context = Read-AccountEvents @{LogName='Security'; FilterXPath="*[System[EventID!=4720 and $beforeWindow]]"; MaxEvents=1}
            if ($context) {
                $contextId = [long]$context.RecordId
                $securityFilter = "($timeFilter) or EventRecordID=$contextId"
            }
        }
        $path = Export-ChannelFile 'Security' 'security.evtx' $securityFilter
        $first = Read-AccountEvents @{Path=$path; MaxEvents=1}
        if (!$first) { throw 'Security EVTX has no records.' }
        Assert-SourceChannel $first 'Security'
        Assert-ChannelCoverage 'Security'
        if ($action.audit_before.success -ne $true -or $postAudit.success -ne $true -or
            [datetimeoffset]::Parse($action.audit_before.observed_utc).UtcDateTime -gt $from) { $securityIssues.Add('Success auditing was not confirmed before and after the action.') }
        foreach ($event in (Read-AccountEvents @{Path=$path; FilterXPath='*[System[EventID=1102 or EventID=4719]]'})) {
            $stamp = $event.TimeCreated.ToUniversalTime()
            if ($stamp -lt $from -or $stamp -gt $to) { continue }
            if ($event.Id -eq 1102 -or (Read-AccountEventData $event).SubcategoryGuid -eq '{0CCE9235-69AE-11D9-BED3-505054503030}') {
                $securityIssues.Add("Audit policy or Security log changed in the action interval, record $($event.RecordId).")
            }
        }
        $creations = @(Read-AccountEvents @{Path=$path; FilterXPath='*[System[EventID=4720]]'})
        foreach ($event in $creations) {
            Assert-SourceChannel $event 'Security'
            $data = Read-AccountEventData $event
            $stamp = $event.TimeCreated.ToUniversalTime()
            $nameMatches = $data.TargetUserName -ieq $action.account_name
            $sidMatches = $data.TargetSid -eq $action.target_sid
            if ($event.ProviderName -ne 'Microsoft-Windows-Security-Auditing') { $securityIssues.Add("Unknown provider for 4720 $($event.RecordId).") }
            if ($stamp -ge $from -and $stamp -le $to -and ($nameMatches -or $sidMatches)) {
                if ($nameMatches -and $sidMatches -and $data.SubjectUserSid -eq $action.actor_sid -and
                    "$($data.SubjectDomainName)\$($data.SubjectUserName)" -ieq $action.user -and
                    $data.TargetDomainName -ieq $action.host.Split('.')[0] -and $action.method -like '*-create') {
                    $securityTarget += [pscustomobject]@{ record_id=[long]$event.RecordId; target_name=$data.TargetUserName; target_sid=$data.TargetSid;
                        actor_sid=$data.SubjectUserSid; user=$action.user; time_utc=$stamp.ToString('o') }
                    continue
                }
                $securityAmbiguous += [long]$event.RecordId
            }
            $securityOther += [long]$event.RecordId
        }
        if ($securityTarget.Count -gt 1 -or $securityAmbiguous.Count) { $securityIssues.Add('Ambiguous 4720 identity in the action window.') }
        if (!$creations.Count) {
            $older = "TimeCreated[@SystemTime < '$($windowFrom.ToString('o'))']"
            $known = Read-AccountEvents @{LogName='Security'; FilterXPath="*[System[EventID=4720 and Provider[@Name='Microsoft-Windows-Security-Auditing'] and $older]]"; MaxEvents=1}
            if ($known) {
                $ref = [long]$known.RecordId
                $withRef = Export-ChannelFile 'Security' 'security-with-reference.evtx' "($securityFilter) or (EventID=4720 and EventRecordID=$ref)"
                $confirmed = @(Read-AccountEvents @{Path=$withRef; FilterXPath='*[System[EventID=4720]]'})
                if ($confirmed.Count -ne 1 -or $confirmed[0].RecordId -ne $ref -or $confirmed[0].TimeCreated -ne $known.TimeCreated) { throw 'Historical Security reference changed across exports.' }
                Assert-SourceChannel $confirmed[0] 'Security'
                $referenceId = $ref
            }
        }
    } catch { $securityIssues.Add($_.Exception.Message) }
    try {
        $path = Export-ChannelFile $sysLog 'sysmon.evtx' $timeFilter
        Assert-ChannelCoverage $sysLog
        $processes = @(foreach ($event in (Read-AccountEvents @{Path=$path; FilterXPath='*[System[EventID=1]]'})) {
            Assert-SourceChannel $event $sysLog
            if ($event.ProviderName -ne 'Microsoft-Windows-Sysmon') { throw 'Unexpected provider for process creation.' }
            $data = Read-AccountEventData $event
            $stamp = [datetimeoffset]::Parse($data.UtcTime,[Globalization.CultureInfo]::InvariantCulture,
                [Globalization.DateTimeStyles]::AssumeUniversal).UtcDateTime
            if ($stamp -lt $from.AddMilliseconds(-1) -or $stamp -gt $to -or $data.User -ine $action.user) { continue }
            [pscustomobject]@{ record_id=[long]$event.RecordId; pid=[long]$data.ProcessId; parent_pid=[long]$data.ParentProcessId
                guid=$data.ProcessGuid; parent_guid=$data.ParentProcessGuid; image=$data.Image; command_line=$data.CommandLine
                user=$data.User; time_utc=$stamp.ToString('o') }
        })
        $method = $action.method
        $root = @($processes | Where-Object { $_.pid -eq $action.process_id -and $_.parent_pid -eq $action.parent_pid -and $_.image -ieq $action.image })
        if ($root.Count -ne 1 -or !$root[0].guid) { throw 'No unique process with the measured PID, parent, image, user and UTC interval.' }
        $targetProcesses = @($root[0])
        $sys = Join-Path $env:SystemRoot 'System32'
        $rootCli = $root[0].command_line
        switch ($method) {
            'net-list' {
                if ($root[0].image -ine (Join-Path $sys 'net.exe') -or $rootCli -notmatch '\s+user\s*$') { throw 'Unexpected net.exe list command.' }
                $net = $root[0]
                $targetProcesses += @($processes | Where-Object { $_.parent_guid -ieq $net.guid -and $_.parent_pid -eq $net.pid -and $_.image -ieq (Join-Path $sys 'net1.exe') })
            }
            { $_ -in 'net-ps-create','net-user-read' } {
                $suffix = '\s+' + [regex]::Escape(($action.arguments -join ' ')) + '\s*$'
                if ($root[0].image -ine (Join-Path $sys 'net.exe') -or $rootCli -notmatch $suffix) { throw 'Unexpected net.exe command in held-out action.' }
                $net = $root[0]
                $targetProcesses += @($processes | Where-Object { $_.parent_guid -ieq $net.guid -and $_.parent_pid -eq $net.pid -and $_.image -ieq (Join-Path $sys 'net1.exe') })
            }
            'cmd-create' {
                $targetProcesses = @(Get-AccountNetCreateTargets $processes $root[0] $action.account_name $sys)
            }
            { $_ -in 'gui-create','gui-read' } {
                if ($root[0].image -ine (Join-Path $sys 'mmc.exe') -or $rootCli -notmatch '(?i)(?:\\|\s|")lusrmgr\.msc"?\s*$') { throw 'Expected an MMC session for Local Users and Groups.' }
            }
            { $_ -in 'ps-create','ps-read','ps-file-create','ps-sid-read' } {
                if ($root[0].image -ine (Join-Path $sys 'WindowsPowerShell\v1.0\powershell.exe')) { throw 'Unexpected PowerShell executable.' }
                if ($method -eq 'ps-file-create' -and $rootCli -notmatch ('\s-File\s+"?' + [regex]::Escape($action.script_path) + '"?\s*$')) { throw 'Expected the prepared local script path.' }
                $psPath = Export-ChannelFile $psLog 'powershell.evtx' $timeFilter
                $traceIds = @(foreach ($trace in (Read-AccountEvents @{Path=$psPath;FilterXPath='*[System[EventID=4104]]'})) {
                    Assert-SourceChannel $trace $psLog
                    $stamp = $trace.TimeCreated.ToUniversalTime()
                    if ($trace.ProviderName -ne 'Microsoft-Windows-PowerShell' -or $trace.ProcessId -ne $root[0].pid -or $stamp -lt $from -or $stamp -gt $to) { continue }
                    $body = (Read-AccountEventData $trace).ScriptBlockText
                    if ($method -eq 'ps-create') {
                        $expected = "New-LocalUser -Name '$($action.account_name)' -Disabled -NoPassword"
                        if ($Run.description) { $expected += " -Description '$($Run.description)'" }
                    } elseif ($method -eq 'ps-read') { $expected = "(Get-LocalUser -Name '$($action.account_name)' -ErrorAction Stop).SID.Value" }
                    else { $expected = $action.test_script }
                    if ($body -and $body.Trim() -ieq $expected) { [long]$trace.RecordId }
                })
                if (!$traceIds.Count) { throw 'PowerShell 4104 did not corroborate the observed account command in its process and interval.' }
            }
            default { throw "Unknown account method: $method" }
        }
    } catch { $processIssues.Add($_.Exception.Message) }
    $hashes = [ordered]@{}
    foreach ($file in Get-ChildItem -LiteralPath $stage -File) { $hashes[$file.Name] = (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash }
    $result = [pscustomobject][ordered]@{
        run_id=$Run.run_id; label=$Run.label; method=$Run.method; account_name=$action.account_name; target_sid=$action.target_sid
        host=$action.host; user=$action.user; actor_sid=$action.actor_sid; start_utc=$action.start_utc; end_utc=$action.end_utc
        action_sha256=$digest; window_start_utc=$windowFrom.ToString('o'); window_end_utc=$windowTo.ToString('o')
        audit_before=$action.audit_before; audit_after=$postAudit; security_context_id=$contextId; reference_id=$referenceId
        security_target_ids=@($securityTarget | ForEach-Object record_id); security_target_events=$securityTarget
        security_other_4720_ids=$securityOther; security_ambiguous_ids=$securityAmbiguous; supporting_4104_ids=$traceIds
        sysmon_target_ids=@($targetProcesses | ForEach-Object record_id); sysmon_target_events=$targetProcesses
        security_ready=($securityIssues.Count -eq 0); sysmon_ready=($processIssues.Count -eq 0)
        problems=@($securityIssues.ToArray()) + @($processIssues.ToArray()); file_hashes=$hashes
    }
    $result | ConvertTo-Json -Depth 7 | Set-Content -LiteralPath (Join-Path $stage 'source.json') -Encoding UTF8
    [IO.Directory]::Move($stage, $export)
    $result
}
