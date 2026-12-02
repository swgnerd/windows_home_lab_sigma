function Test-AccountObservation {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Run, [Parameter(Mandatory)][string]$Dir, [string]$LabRoot = 'C:\Lab',
        [string]$EnginePath, [string]$RulesDirectory, [string]$AnalysisDirectory,
        [switch]$ReviewGuiNameCase
    )

    $ErrorActionPreference = 'Stop'
    $runId = $Run.run_id
    $rules = [ordered]@{
        'ACCOUNT-01' = @('win_security_user_creation.yml','66b6be3d-55d0-4f47-9855-d69df21740ea','07E4A4B8899F265946A0F17B524526E3350FB64E0A6751975272DF84EF96DF85')
        'PS-01' = @('proc_creation_win_powershell_base64_encoded_cmd.yml','ca2092a1-c273-4878-9b4b-0d60115bf5ea','AAA77A412C21E6E98226E130B58F552C9E1A758BB0AE16822225B2FBC284B10C')
        'TASK-01' = @('proc_creation_win_schtasks_creation.yml','92626ddd-662c-49e3-ac59-f6535f12d189','2F8CA8539179E6851171DD23F0D2E5A690E59B30D949AA6E29D04E7B33F82227')
    }
    if (!$EnginePath) { $EnginePath = Join-Path $LabRoot 'tools\Zircolite-4.7.1-windows-x64\Zircolite.exe' }
    if (!$RulesDirectory) { $RulesDirectory = Join-Path $LabRoot 'rules\upstream' }
    if (!$AnalysisDirectory) { $AnalysisDirectory = Join-Path $Dir 'analysis' }
    $export = Join-Path $Dir 'export'
    $actionFile = Join-Path $Dir 'action.json'
    $sourceFile = Join-Path $export 'source.json'
    $analysis = [IO.Directory]::CreateDirectory($AnalysisDirectory).FullName
    $summary = Join-Path $analysis 'comparison.json'
    $isCreate = $Run.method -in 'cmd-create','ps-create','gui-create','net-ps-create','ps-file-create'
    $usesPsTrace = $Run.method -in 'ps-create','ps-read','ps-file-create','ps-sid-read'
    $dataset = if ($runId -like 'acc-test-*') { 'test' } else { 'train' }

    function Read-AccountJson($file) {
        $opts = @{}
        if ((Get-Command ConvertFrom-Json).Parameters.ContainsKey('DateKind')) { $opts.DateKind = 'String' }
        Get-Content -Raw -LiteralPath $file -Encoding UTF8 | ConvertFrom-Json @opts
    }
    function Get-AccountEventIndex($file, $id, $channel, $provider) {
        $events = @{}
        try {
            Get-WinEvent -Path $file -FilterXPath "*[System[EventID=$id]]" -ErrorAction Stop | ForEach-Object {
                if ($_.MachineName -ine $source.host -or $_.LogName -ine $channel -or $_.ProviderName -ine $provider) {
                    throw "Unexpected event source in $file."
                }
                $fields = @{}
                foreach ($node in ([xml]$_.ToXml()).Event.EventData.Data) { $fields[$node.GetAttribute('Name')] = $node.InnerText }
                $key = [long]$_.RecordId
                if ($key -le 0 -or $events.ContainsKey($key)) { throw "Invalid or duplicate EventRecordID $key in $file." }
                $events[$key] = [pscustomobject]@{ data=$fields; utc=$_.TimeCreated.ToUniversalTime() }
            }
        } catch { if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') { throw } }
        $events
    }
    function Read-AccountRuleOutput($prefix, $inputPath, $ruleId) {
        $perf = Read-AccountJson "$prefix-performance.json"
        $files = @($perf.files)
        $f = $files[0]
        if ($perf.schema_version -ne 1 -or $perf.status -ne 'complete' -or $perf.settings.rule_prefilter -ne 'off' -or
            $files.Count -ne 1 -or $f.status -ne 'complete' -or @($f.sources).Count -ne 1 -or $f.sources[0] -ine $inputPath -or
            $null -eq $f.events -or $f.events -lt 0 -or $perf.events -ne $f.events -or $null -eq $f.pruned_rules -or
            $f.pruned_rules -notin 0,1 -or $null -eq $f.rule_errors -or @($f.rule_errors.PSObject.Properties).Count) {
            throw "Incomplete engine statistics or query errors. See $prefix-performance.json."
        }
        $raw = (Get-Content -Raw -Encoding UTF8 -LiteralPath "$prefix.json").Trim()
        if (!$raw.StartsWith('[') -or !$raw.EndsWith(']')) { throw 'Expected a detection JSON array.' }
        $hits = @()
        if ($raw -notmatch '^\[\s*\]$') {
            $det = @(ConvertFrom-Json -InputObject $raw)
            if ($det.Count -ne 1 -or $det[0].id -ne $ruleId) { throw 'Unexpected detection rule ID.' }
            $hits = @($det[0].matches)
            if (!$hits.Count -or $hits.Count -ne $det[0].count -or $hits.Count -gt $f.events -or $f.pruned_rules) {
                throw 'Detection count disagrees with raw matches or execution.'
            }
        }
        [pscustomobject]@{ events=$f.events; pruned=$f.pruned_rules; hits=$hits }
    }

    $inputs = @('action.json','export/source.json','export/security.evtx','export/sysmon.evtx')
    if (Test-Path -LiteralPath (Join-Path $export 'security-with-reference.evtx')) { $inputs += 'export/security-with-reference.evtx' }
    if ($usesPsTrace) { $inputs += 'export/powershell.evtx' }
    $hashes = [ordered]@{}
    $setupError = $null
    try {
        foreach ($entry in $inputs) {
            $inputFile = Join-Path $Dir $entry
            $hashes[$entry] = if (Test-Path -LiteralPath $inputFile -PathType Leaf) { (Get-FileHash -LiteralPath $inputFile -Algorithm SHA256).Hash } else { $null }
        }
        $action = Read-AccountJson $actionFile
        if ($action.dataset -cne $dataset) { throw 'Action dataset differs from the planned run.' }
        $source = Read-AccountJson $sourceFile
        foreach ($key in 'run_id','label','method','account_name') {
            if (!$Run.$key -or $source.$key -cne $Run.$key -or $action.$key -cne $Run.$key) { throw "Passport mismatch in $key." }
        }
        if ($source.action_sha256 -ine $hashes['action.json'] -or !$source.host -or $source.host -ine $action.host -or
            !$action.actor_sid -or $source.target_sid -ine $action.target_sid -or $source.actor_sid -ine $action.actor_sid) {
            throw 'Source and action identity or digest differs.'
        }
        if ($ReviewGuiNameCase) {
            if (!(Test-AccountGuiReadCaseReview $action $source)) { throw 'The saved action does not support a case-only GUI name review.' }
        } elseif ($action.action_success -isnot [bool] -or !$action.action_success) {
            throw "The planned action was not verified. $($action.action_error)"
        }
        if (!$action.target_sid) { throw 'The verified action has no target SID.' }
        $start = [datetimeoffset]::Parse($action.start_utc).UtcDateTime
        $end = [datetimeoffset]::Parse($action.end_utc).UtcDateTime
        if ($end -lt $start -or $start -ne [datetimeoffset]::Parse($source.start_utc).UtcDateTime -or
            $end -ne [datetimeoffset]::Parse($source.end_utc).UtcDateTime) { throw 'Inconsistent action interval.' }
        if ($ReviewGuiNameCase) {
            $sysmonIndex = Get-AccountEventIndex (Join-Path $export 'sysmon.evtx') 1 'Microsoft-Windows-Sysmon/Operational' 'Microsoft-Windows-Sysmon'
            $mmc = $sysmonIndex[[long]$source.sysmon_target_ids[0]]
            $fields = $mmc.data
            $record = $source.sysmon_target_events[0]
            if (!$mmc -or $mmc.utc -lt $start -or $mmc.utc -gt $end -or $fields.User -ine $action.user -or
                $fields.Image -ine $action.image -or [long]$fields.ProcessId -ne $action.process_id -or
                [long]$fields.ParentProcessId -ne $action.parent_pid -or $fields.ProcessGuid -ine $record.guid -or
                $fields.CommandLine -cne $record.command_line) { throw 'The raw MMC event differs from the GUI read observation.' }
        }
        if (Test-Path -LiteralPath $summary -PathType Leaf) {
            $previous = Read-AccountJson $summary
            if ($previous.run_id -cne $runId -or $previous.label -cne $Run.label) { throw 'Unexpected existing comparison.' }
            if ($previous.definitive -eq $true -and [bool]$previous.gui_name_case_review -eq [bool]$ReviewGuiNameCase) {
                foreach ($entry in $inputs) {
                    if ($previous.input_sha256.$entry -ine $hashes[$entry]) { throw "Saved analysis input changed: $entry." }
                }
                if (@($previous.input_sha256.PSObject.Properties).Count -ne $inputs.Count -or
                    @($previous.results).Count -ne 3 -or $previous.artifact_directory -notmatch '^attempt-[0-9a-f]{32}$') {
                    throw 'Saved analysis manifest is incomplete.'
                }
                foreach ($rule in $rules.Keys) {
                    $stored = @($previous.results | Where-Object Rule -eq $rule)
                    if ($stored.Count -ne 1 -or $stored[0].RuleSHA256 -ine $rules[$rule][2] -or
                        $stored[0].Status -notin 'PASS','MISS','ALERT') { throw "Saved row differs for $rule." }
                    foreach ($suffix in '.json','.log','-performance.json') {
                        $name = "$rule$suffix"
                        $artifact = Join-Path (Join-Path $analysis $previous.artifact_directory) $name
                        if ((Get-FileHash -LiteralPath $artifact -Algorithm SHA256).Hash -ine $previous.artifact_sha256.$name) {
                            throw "Changed analysis artifact: $name."
                        }
                    }
                }
                return $previous
            }
        }
    } catch { $setupError = $_.Exception.Message }

    $attemptName = 'attempt-' + [guid]::NewGuid().ToString('N')
    $attempt = [IO.Directory]::CreateDirectory((Join-Path $analysis $attemptName)).FullName
    $rows = @(foreach ($group in $rules.Keys) {
        $filename, $ruleId, $expectedHash = $rules[$group]
        $isAccount = $group -eq 'ACCOUNT-01'
        $expected = [int]($isAccount -and $isCreate)
        $row = [ordered]@{ Rule=$group; RuleId=$ruleId; RuleSHA256=$expectedHash; ExpectedTargetHits=$expected
            Status='ERROR'; TargetHits=$null; OtherHits=$null; ReferenceHits=$null; ProcessedEvents=$null
            ResultPrefix=(Join-Path $attempt $group); Note='' }
        try {
            if ($setupError) { $row.Status='INCOMPLETE'; throw $setupError }
            $path = Join-Path $RulesDirectory $filename
            if ((Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash -ine $expectedHash) { throw "Pinned rule digest differs: $path." }
            $channel = 'Microsoft-Windows-Sysmon/Operational'; $provider = 'Microsoft-Windows-Sysmon'; $id = 1
            $inputPath = Join-Path $export 'sysmon.evtx'
            $targetIds = @($source.sysmon_target_ids)
            $reference = $null
            if ($isAccount) {
                $channel = 'Security'; $provider = 'Microsoft-Windows-Security-Auditing'; $id = 4720
                $inputPath = Join-Path $export 'security.evtx'
                $targetIds = @($source.security_target_ids)
                $reference = $source.reference_id
            }
            $needed = @([IO.Path]::GetFileName($inputPath))
            if ($null -ne $reference) { $needed += 'security-with-reference.evtx' }
            if (!$isAccount -and $usesPsTrace) { $needed += 'powershell.evtx' }
            foreach ($name in $needed) {
                $inputFile = Join-Path $export $name
                if (!(Test-Path -LiteralPath $inputFile -PathType Leaf)) { $row.Status='INCOMPLETE'; throw "Missing input $name." }
                if ((Get-FileHash -LiteralPath $inputFile -Algorithm SHA256).Hash -ine $source.file_hashes.$name) { throw "Input differs from the source manifest: $name." }
            }
            $original = Get-AccountEventIndex $inputPath $id $channel $provider
            $index = $original
            if ($null -ne $reference) {
                $inputPath = Join-Path $export 'security-with-reference.evtx'
                $index = Get-AccountEventIndex $inputPath $id $channel $provider
                if ([long]$reference -le 0 -or $original.ContainsKey([long]$reference) -or !$index.ContainsKey([long]$reference) -or
                    $index[[long]$reference].utc -ge $start -or $index.Count -ne $original.Count+1) { throw 'Invalid earlier reference event.' }
                foreach ($k in $original.Keys) { if (!$index.ContainsKey($k)) { throw "Reference input omits record $k." } }
            } elseif ($isAccount -and $hashes.Contains('export/security-with-reference.evtx')) {
                throw 'Augmented input exists without a declared reference event.'
            }
            $argsList = @('--events',$inputPath,'--ruleset',$path)
            if (!$isAccount) { $argsList += '-p','sysmon' }
            $argsList += '-p','windows-logsources','--no-event-filter','--rule-prefilter','off','--strict',
                '-o',"$($row.ResultPrefix).json",'-l',"$($row.ResultPrefix).log",'--performance-json',"$($row.ResultPrefix)-performance.json"
            Push-Location -LiteralPath $LabRoot
            try { & $EnginePath @argsList | Out-Null; $code = $LASTEXITCODE } finally { Pop-Location }
            if ($code -ne 0) { throw "Zircolite exit $code." }
            $result = Read-AccountRuleOutput $row.ResultPrefix $inputPath $ruleId
            $row.ProcessedEvents = $result.events
            if ($result.events -le 0) { $row.Status='INCOMPLETE'; throw 'No input events were processed.' }
            if ($result.pruned) { $row.Status='CENSUS_SKIPPED'; throw 'The event census skipped the rule.' }
            $seen = @{}
            foreach ($hit in $result.hits) {
                $k = [long]$hit.EventRecordID
                if ($seen.ContainsKey($k) -or !$index.ContainsKey($k) -or $hit.EventID -ne $id -or $hit.Channel -ine $channel -or
                    $hit.Provider_Name -ine $provider -or $hit.Computer -ine $source.host) { throw "Invalid raw match $k." }
                $fields = if ($isAccount) { 'TargetSid','TargetUserName','SubjectUserSid' } else { 'Image','CommandLine','User' }
                foreach ($field in $fields) {
                    if ($hit.$field -cne $index[$k].data[$field]) { throw "Raw and detected $field differ for $k." }
                }
                if (!$isAccount -and ([guid]$hit.ProcessGuid -ne [guid]$index[$k].data.ProcessGuid -or
                    [long]$hit.ProcessId -ne [long]$index[$k].data.ProcessId)) { throw "Process identity differs for $k." }
                $seen[$k] = $true
            }
            $referenceHits = 0
            if ($null -ne $reference) {
                if (!$seen.ContainsKey([long]$reference)) { throw 'The earlier positive reference was not detected.' }
                $referenceHits = 1
            }
            $ready = if ($isAccount) { $source.security_ready } else { $source.sysmon_ready }
            if ($ready -isnot [bool] -or !$ready) {
                $row.Status='INCOMPLETE'
                throw ("Action evidence or channel coverage is incomplete. " + (@($source.problems) -join ' '))
            }
            $targets = @{}
            foreach ($target in $targetIds) {
                $k = [long]$target
                if ($targets.ContainsKey($k) -or !$original.ContainsKey($k)) { throw "Invalid source target $k." }
                $targets[$k] = $true
            }
            if (!$isAccount -and !$targets.Count) { $row.Status='INCOMPLETE'; throw 'No verified Sysmon process for this action.' }
            if ($isAccount) {
                # Distinguish a 4720 for a different user from a conflicting identity for this action.
                foreach ($k in $original.Keys) {
                    $event = $original[$k]
                    $data = $event.data
                    $during = $event.utc -ge $start -and $event.utc -le $end
                    $sameName = $data.TargetUserName -ieq $action.account_name
                    $sameSid = $data.TargetSid -ieq $action.target_sid
                    $matchesAction = $during -and $isCreate -and $sameName -and $sameSid -and $data.SubjectUserSid -ieq $action.actor_sid
                    if ($targets.ContainsKey($k) -ne $matchesAction -or ($during -and ($sameName -or $sameSid) -and !$matchesAction)) {
                        $row.Status='REVIEW'; throw "Ambiguous account identity for 4720 record $k."
                    }
                }
                if ($targets.Count -gt 1) { $row.Status='REVIEW'; throw 'Multiple creation records match this action.' }
            }
            $row.TargetHits = @($targets.Keys | Where-Object { $seen.ContainsKey($_) }).Count
            $row.ReferenceHits = $referenceHits
            $row.OtherHits = $seen.Count - $row.TargetHits - $referenceHits
            if ($row.TargetHits -eq $expected) { $row.Status = 'PASS' }
            elseif ($expected -eq 1 -and !$row.TargetHits) {
                $row.Status = 'MISS'
                $row.Note = if ($targets.Count) { 'The verified 4720 was not detected by the rule.' }
                    else { 'The action created the account, but the verified Security window contains no target 4720.' }
            } else { $row.Status = 'ALERT' }
        } catch { $row.Note = $_.Exception.Message }
        [pscustomobject]$row
    })
    $artifactHashes = [ordered]@{}
    foreach ($file in Get-ChildItem -LiteralPath $attempt -File) { $artifactHashes[$file.Name] = (Get-FileHash -LiteralPath $file.FullName).Hash }
    $report = [pscustomobject][ordered]@{
        run_id=$runId; dataset=$dataset; label=$Run.label; method=$Run.method; account_name=$Run.account_name
        target_sid=$action.target_sid; start_utc=$action.start_utc; end_utc=$action.end_utc
        definitive=(@($rows | Where-Object Status -notin 'PASS','MISS','ALERT').Count -eq 0)
        artifact_directory=$attemptName; input_sha256=$hashes; artifact_sha256=$artifactHashes; results=$rows
    }
    if ($ReviewGuiNameCase) { $report | Add-Member -NotePropertyName gui_name_case_review -NotePropertyValue $true }
    $rawSummary = Join-Path $attempt 'comparison.json'
    $report | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $rawSummary -Encoding UTF8
    $temp = Join-Path $analysis ($attemptName + '.tmp')
    [IO.File]::Copy($rawSummary,$temp)
    try {
        if ([IO.File]::Exists($summary)) { [IO.File]::Replace($temp,$summary,[NullString]::Value) }
        else { [IO.File]::Move($temp,$summary) }
    } finally { if ([IO.File]::Exists($temp)) { [IO.File]::Delete($temp) } }
    $report
}

# The legacy collector recorded this failure after validating the post-action SID
# and enabled state. Reinterpret only its case-sensitive comparison on a GUI read.
function Test-AccountGuiReadCaseReview($Action, $Source) {
    if ($Action.run_id -cne 'acc-train-b06' -or $Action.method -cne 'gui-read' -or
        $Action.label -cne 'benign' -or $Action.dataset -cne 'train' -or
        $Action.account_name -cne 'labadmin' -or $Action.host -ine 'WIN-DETECT-LAB' -or
        $Action.user -ine 'WIN-DETECT-LAB\labadmin' -or $Action.action_success -isnot [bool] -or
        $Action.action_success -or $Action.action_error -cne 'Введённое имя отличается от контрольной записи.' -or
        $Action.observed_name -isnot [string] -or $Action.observed_name -ceq $Action.account_name -or
        ![string]::Equals($Action.observed_name, $Action.account_name, [StringComparison]::OrdinalIgnoreCase)) { return $false }

    if ($Action.before_exists -isnot [bool] -or !$Action.before_exists -or
        $Action.after_exists -isnot [bool] -or !$Action.after_exists -or
        $Action.after_enabled -isnot [bool] -or !$Action.after_enabled -or
        $Action.actor_sid -cnotmatch '^S-1-5-21-[0-9]+-[0-9]+-[0-9]+-[0-9]+$' -or
        $Action.before_sid -cne $Action.actor_sid -or $Action.target_sid -cne $Action.before_sid -or
        $Source.actor_sid -cne $Action.actor_sid -or $Source.target_sid -cne $Action.target_sid -or
        $null -eq $Action.action_exit_code -or $Action.action_exit_code -ne 0 -or
        $Action.process_id -le 0 -or $Action.parent_pid -le 0) { return $false }

    $argsList = @($Action.arguments)
    $events = @($Source.sysmon_target_events)
    $ids = @($Source.sysmon_target_ids)
    if ($Source.security_ready -isnot [bool] -or !$Source.security_ready -or
        $Source.sysmon_ready -isnot [bool] -or !$Source.sysmon_ready -or
        @($Source.problems).Count -or @($Source.security_target_ids).Count -or
        $Action.image -ine 'C:\Windows\System32\mmc.exe' -or
        $argsList.Count -ne 1 -or $argsList[0] -ine 'C:\Windows\System32\lusrmgr.msc' -or
        $events.Count -ne 1 -or $ids.Count -ne 1 -or $ids[0] -le 0) { return $false }

    $mmc = $events[0]
    $command = '"{0}" {1}' -f $Action.image, $argsList[0]
    return ($mmc.record_id -eq $ids[0] -and $mmc.pid -eq $Action.process_id -and
        $mmc.parent_pid -eq $Action.parent_pid -and $mmc.image -ieq $Action.image -and
        $mmc.user -ieq $Action.user -and $mmc.guid -and
        ([string]$mmc.command_line).Trim() -ieq $command)
}
