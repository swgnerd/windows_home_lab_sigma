function Read-AtomicJson([string]$file) {
    $options = @{}
    if ((Get-Command ConvertFrom-Json).Parameters.ContainsKey('DateKind')) { $options.DateKind = 'String' }
    [IO.File]::ReadAllText($file) | ConvertFrom-Json @options
}
function Get-AtomicFields($event) {
    $fields = @{}
    foreach ($item in ([xml]$event.ToXml()).Event.EventData.Data) { $fields[$item.GetAttribute('Name')] = $item.InnerText }
    return $fields
}
function Get-AtomicRecord([string]$file,[string]$channel,[int]$id,[long]$recordId) {
    $providers = @{'Security'='Microsoft-Windows-Security-Auditing'; 'Microsoft-Windows-Sysmon/Operational'='Microsoft-Windows-Sysmon'
        'Microsoft-Windows-PowerShell/Operational'='Microsoft-Windows-PowerShell'}
    if (!$providers.ContainsKey($channel) -or $recordId -lt 1) { throw 'Missing native record identity.' }
    $items = @(Get-WinEvent -Path $file -FilterXPath "*[System[(EventID=$id) and (EventRecordID=$recordId)]]" -ErrorAction Stop)
    if ($items.Count -ne 1 -or $items[0].MachineName -ine 'WIN-DETECT-LAB' -or $items[0].LogName -ine $channel -or
        $items[0].ProviderName -ine $providers[$channel]) { throw "Wrong native identity for $channel record $recordId." }
    return $items[0]
}

function Invoke-AtomicRule($id,$rule,$directory,$target,$ruleFiles,$prefix,$enginePath) {
    $isAccount = $id -ceq 'account'
    $file = if ($isAccount) { 'security.evtx' } else { 'sysmon.evtx' }
    $inputPath = Join-Path $directory $file
    $native = @(Get-WinEvent -Path $inputPath -Oldest -ErrorAction Stop)
    $nativeById = @{}
    foreach ($event in $native) {
        if ($event.MachineName -ine 'WIN-DETECT-LAB' -or $event.LogName -ine $target.LogName -or $nativeById.ContainsKey($event.RecordId)) {
            throw 'EVTX contains an unexpected host, channel or duplicate record.'
        }
        $nativeById[$event.RecordId] = $event
    }
    $engineArgs = @('--events',$inputPath,'--ruleset',$ruleFiles.path)
    if (!$isAccount) { $engineArgs += @('-p','sysmon') }
    $engineArgs += @('-p','windows-logsources','--no-event-filter','--rule-prefilter','off','--strict',
        '-o',"$prefix.json",'-l',"$prefix.log",'--performance-json',"$prefix-performance.json")
    & $enginePath @engineArgs | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "Zircolite exit $LASTEXITCODE." }
    $perf = Read-AtomicJson "$prefix-performance.json"
    $items = @($perf.files)
    if ($perf.schema_version -ne 1 -or $perf.status -cne 'complete' -or $perf.settings.rule_prefilter -ine 'off' -or
        $items.Count -ne 1 -or $items[0].status -cne 'complete' -or @($items[0].sources).Count -ne 1 -or
        $items[0].sources[0] -ine $inputPath -or $items[0].events -ne $native.Count -or $perf.events -ne $native.Count -or !$native.Count -or
        $null -eq $items[0].rule_errors -or @($items[0].rule_errors.PSObject.Properties).Count -or
        $null -eq $items[0].pruned_rules -or $items[0].pruned_rules -ne 0) { throw 'Engine statistics differ from the native EVTX or the rule was skipped.' }
    $json = [IO.File]::ReadAllText("$prefix.json").Trim()
    if (!$json.StartsWith('[') -or !$json.EndsWith(']')) { throw 'Missing detection array.' }
    $recordIds = @()
    if ($json -notmatch '^\[\s*\]$') {
        $detections = @(ConvertFrom-Json -InputObject $json)
        if ($detections.Count -ne 1 -or $detections[0].id -ine $ruleFiles.id -or !$detections[0].count -or
            $detections[0].count -ne @($detections[0].matches).Count) { throw 'Engine returned a different rule identity or count.' }
        foreach ($hit in $detections[0].matches) {
            $number = [long]$hit.EventRecordID
            $original = $nativeById[$number]
            if (!$original -or $number -in $recordIds -or $original.Id -ne $target.Id -or $hit.EventID -ne $original.Id -or
                $hit.Channel -ine $original.LogName -or $hit.Computer -ine $original.MachineName) { throw 'Engine match does not identify the native event.' }
            $fields = Get-AtomicFields $original
            if ($isAccount) {
                if ($hit.TargetSid -cne $fields.TargetSid -or $hit.SubjectUserSid -cne $fields.SubjectUserSid -or $hit.TargetUserName -ine $fields.TargetUserName) {
                    throw 'Account fields differ in the matching record.'
                }
            } elseif ([guid]$hit.ProcessGuid -ne [guid]$fields.ProcessGuid -or $hit.Image -ine $fields.Image -or $hit.CommandLine -cne $fields.CommandLine) {
                throw 'Process fields differ in the matching record.'
            }
            $recordIds += $number
        }
    }
    [pscustomobject]@{processed_events=$native.Count; target_hits=@($recordIds | Where-Object { $_ -eq $target.RecordId }).Count;
        other_hits=@($recordIds | Where-Object { $_ -ne $target.RecordId }).Count; matched_record_ids=$recordIds;
        engine_input=$file; input_sha256=(Get-FileHash -LiteralPath $inputPath).Hash; rule_sha256=$ruleFiles.hash}
}
