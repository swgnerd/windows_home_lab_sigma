# Paste this file into Windows PowerShell in WIN-DETECT-LAB after collection.
# Reads the two exports. Each analysis gets a new results directory.
& {
    $ErrorActionPreference = 'Stop'
    if ($env:COMPUTERNAME -ne 'WIN-DETECT-LAB') { throw 'Open PowerShell in WIN-DETECT-LAB.' }
    $labRoot = 'C:\Lab'
    $tool = Join-Path $labRoot 'tools\Zircolite-4.7.1-windows-x64\Zircolite.exe'
    $rule = Join-Path $labRoot 'rules\upstream\proc_creation_win_schtasks_creation.yml'
    $ruleId = '92626ddd-662c-49e3-ac59-f6535f12d189'
    $expectedHash = '2F8CA8539179E6851171DD23F0D2E5A690E59B30D949AA6E29D04E7B33F82227'
    $sysmonChannel = 'Microsoft-Windows-Sysmon/Operational'
    if (-not (Test-Path -LiteralPath $tool -PathType Leaf)) { throw "Missing Zircolite: $tool" }
    if (-not (Test-Path -LiteralPath $rule -PathType Leaf)) {
        throw "Missing TASK-01 YAML: $rule. Paste and run Import-ScheduledTaskSigmaRule.ps1 in WIN-DETECT-LAB first."
    }
    if ((Get-FileHash -LiteralPath $rule -Algorithm SHA256 -ErrorAction Stop).Hash -ne $expectedHash) {
        throw "Rule hash mismatch: $rule"
    }

    function Read-ExportEvents($path, $eventId) {
        try {
            $records = Get-WinEvent -Path $path -FilterXPath "*[System[EventID=$eventId]]" -Oldest -ErrorAction Stop
        } catch {
            if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*') { return }
            throw
        }
        foreach ($record in $records) {
            $xml = [xml]$record.ToXml()
            $fields = @{}
            foreach ($node in $xml.Event.EventData.Data) {
                $fields[$node.GetAttribute('Name')] = $node.InnerText
            }
            [pscustomobject]@{
                RecordId = [long]$record.RecordId
                Channel = $record.LogName
                Provider = $record.ProviderName
                Computer = $record.MachineName
                Time = [datetimeoffset]::Parse($xml.Event.System.TimeCreated.GetAttribute('SystemTime'))
                Fields = $fields
            }
        }
    }

    $controls = [ordered]@{
        'task-schtasks-create-control-01' = '/Create'
        'task-schtasks-query-control-01'  = '/Query'
    }
    $analysisId = 'analysis-' + [guid]::NewGuid().ToString('N')
    $taskName = $null
    $failures = @()
    $comparison = @()
    Push-Location -LiteralPath $labRoot
    try {
        foreach ($runId in $controls.Keys) {
            $verb = $controls[$runId]
            $isCreate = $verb -eq '/Create'
            $evidence = Join-Path $labRoot "evidence\$runId"
            $output = Join-Path $labRoot "results\$runId\$analysisId"
            $null = New-Item -ItemType Directory -Path $output -Force
            $actionPath = Join-Path $evidence 'action.json'
            $sysmon = Join-Path $evidence 'sysmon.evtx'
            $security = Join-Path $evidence 'security.evtx'
            $json = Join-Path $output 'matches.json'
            $log = Join-Path $output 'execution.log'
            $performance = Join-Path $output 'performance.json'
            try {
                $action = Get-Content -LiteralPath $actionPath -Raw -Encoding UTF8 | ConvertFrom-Json
                if ($action.run_id -ne $runId -or $action.verb -ne $verb -or $null -eq $action.action_exit_code -or $action.action_exit_code -ne 0 -or $action.task_name -notmatch '^\\[^\\]+$') {
                    throw 'Action record is incomplete, unsuccessful or describes a different test.'
                }
                if ($action.task_state -ne 'Disabled' -or $action.rule_sha256 -ne $expectedHash) {
                    throw 'The collection did not confirm the disabled task with the pinned rule.'
                }
                if ($null -ne $taskName -and $action.task_name -ne $taskName) { throw 'Task names differ between the controls.' }
                $taskName = [string]$action.task_name
                $start = [datetimeoffset]::Parse($action.start_utc)
                $end = [datetimeoffset]::Parse($action.end_utc)
                if ($end -lt $start) { throw 'Invalid action time interval.' }
                $verbPattern = '(?i)(?:^|\s)' + [regex]::Escape($verb) + '(?=\s|$)'
                $namePattern = '(?i)(?:^|\s)/tn\s+"?\\?' + [regex]::Escape($taskName.Substring(1)) + '"?(?=\s|$)'
                $source = @(Read-ExportEvents $sysmon 1 | Where-Object {
                    $_.Channel -eq $sysmonChannel -and $_.Provider -eq 'Microsoft-Windows-Sysmon' -and
                    $_.Time -ge $start -and $_.Time -le $end -and
                    [IO.Path]::GetFileName([string]$_.Fields.Image) -ieq 'schtasks.exe' -and
                    $_.Fields.CommandLine -match $verbPattern -and $_.Fields.CommandLine -match $namePattern
                })
                if ($source.Count -ne 1) { throw "Expected one target process in the Sysmon export. Found $($source.Count)." }
                $process = $source[0]
                $hasSecurity = Test-Path -LiteralPath $security -PathType Leaf
                if ($isCreate -and -not $hasSecurity) { throw 'Missing Security export for the creation control.' }
                $registrations = @()
                if ($hasSecurity) {
                    $registrations = @(Read-ExportEvents $security 4698 | Where-Object {
                        $_.Channel -eq 'Security' -and $_.Provider -eq 'Microsoft-Windows-Security-Auditing' -and
                        $_.Computer -eq $process.Computer -and $_.Time -ge $start -and $_.Time -le $end -and
                        $_.Fields.TaskName -ieq $taskName
                    })
                }

                & $tool --events $sysmon --ruleset $rule -p sysmon -p windows-logsources --no-event-filter --rule-prefilter off --performance-json $performance -o $json -l $log
                $exitCode = $LASTEXITCODE
                if ($exitCode -ne 0) { throw "Zircolite exit $exitCode." }
                $perf = Get-Content -LiteralPath $performance -Raw -Encoding UTF8 | ConvertFrom-Json
                $filePerf = @($perf.files)
                if ($perf.schema_version -ne 1 -or $perf.status -ne 'complete' -or $perf.events -le 0 -or $perf.settings.rule_prefilter -ne 'off' -or $filePerf.Count -ne 1) {
                    throw 'Unexpected or incomplete performance report.'
                }
                $file = $filePerf[0]
                if ($file.status -ne 'complete' -or $file.events -le 0 -or $null -eq $file.pruned_rules -or $file.pruned_rules -ne 0 -or $null -eq $file.rule_errors -or @($file.rule_errors.PSObject.Properties).Count -ne 0) {
                    throw 'File processing incomplete, rule skipped, or SQL error.'
                }
                $text = (Get-Content -LiteralPath $json -Raw -Encoding UTF8).Trim()
                if (-not $text.StartsWith('[') -or -not $text.EndsWith(']')) { throw 'Expected a JSON array.' }
                $rows = @()
                if ($text -notmatch '^\[\s*\]$') {
                    $detections = ConvertFrom-Json -InputObject $text
                    if (@($detections).Count -ne 1) { throw 'Expected one matching rule in JSON output.' }
                    $detection = @($detections)[0]
                    if ($detection.id -ne $ruleId) { throw 'Unexpected rule in JSON output.' }
                    $rows = @($detection.matches)
                    if ($rows.Count -lt 1 -or $rows.Count -ne $detection.count) { throw 'Invalid detection count in JSON.' }
                }
                $targetRows = @($rows | Where-Object {
                    $_.EventID -eq 1 -and $_.Channel -eq $sysmonChannel -and $_.Computer -eq $process.Computer -and $_.EventRecordID -eq $process.RecordId
                })
                foreach ($row in $targetRows) {
                    if ($row.Image -ine $process.Fields.Image -or $row.CommandLine -cne $process.Fields.CommandLine) { throw 'Source and detection fields disagree for the same event.' }
                }
                foreach ($row in $rows) {
                    if ($null -eq $row.EventRecordID -or !$row.Channel -or !$row.Computer -or $null -eq $row.EventID) { throw 'Detection is missing its source identity.' }
                }
                $passed = if ($isCreate) { $targetRows.Count -gt 0 -and $registrations.Count -gt 0 } else { $targetRows.Count -eq 0 -and $registrations.Count -eq 0 }
                $outcome = if ($passed) { 'PASS' } else { 'CHECK' }
                $summary = [ordered]@{
                    run_id=$runId; action=$verb; task_name=$taskName; rule_id=$ruleId; rule_sha256=$expectedHash
                    action_exit_code=$action.action_exit_code; registered_state=$action.task_state
                    pipelines=@('sysmon','windows-logsources'); zircolite_exit=$exitCode; events_processed=$perf.events
                    start_utc=$action.start_utc; end_utc=$action.end_utc; computer=$process.Computer
                    source_sysmon_record=$process.RecordId; image=$process.Fields.Image; command_line=$process.Fields.CommandLine
                    source_user=$process.Fields.User; parent_image=$process.Fields.ParentImage
                    security_export_available=$hasSecurity; security_4698_records=@($registrations | ForEach-Object { $_.RecordId })
                    expected_target_match=$isCreate; target_matches=$targetRows.Count
                    other_matches=($rows.Count - $targetRows.Count); empty_detection_array=($rows.Count -eq 0); outcome=$outcome
                }
                $summaryFile = Join-Path $output 'summary.json'
                $summary | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $summaryFile -Encoding UTF8
                $inputs = @(Get-ChildItem -LiteralPath $evidence -File | ForEach-Object { $_.FullName })
                $hashes = Get-FileHash -LiteralPath (@($rule,$json,$log,$performance,$summaryFile) + $inputs) -Algorithm SHA256
                $hashes | ForEach-Object { $_.Hash + '  ' + $_.Path } | Set-Content -LiteralPath (Join-Path $output 'sha256.txt') -Encoding UTF8
                $comparison += [pscustomobject][ordered]@{
                    Action = $verb
                    SysmonRecordId = $process.RecordId
                    TargetHits = $targetRows.Count
                    OtherHits = $summary.other_matches
                    Security4698 = if ($hasSecurity) { $registrations.Count } else { 'no export' }
                    Outcome = $outcome
                    SummaryFile = $summaryFile
                }
                Write-Host "$verb $outcome | Sysmon RecordId $($process.RecordId) | target hits $($targetRows.Count) | other hits $($summary.other_matches) | 4698 IDs $($summary.security_4698_records -join ',')"
                Write-Host "Results: $output"
                if (-not $passed) { $failures += "$runId - unexpected target result or registration evidence" }
            } catch {
                $failures += "$runId - $($_.Exception.Message)"
                Write-Warning "$($failures[-1]) See $evidence and $output."
            }
        }
    } finally { Pop-Location }
    if ($comparison.Count -eq $controls.Count) {
        $pairDir = Join-Path $labRoot "results\task-schtasks-comparison\$analysisId"
        $null = New-Item -ItemType Directory -Path $pairDir -Force
        $pairPath = Join-Path $pairDir 'comparison.json'
        [ordered]@{ task_name=$taskName; rule_id=$ruleId; rule_sha256=$expectedHash; runs=$comparison } |
            ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $pairPath -Encoding UTF8
        $comparison | Format-Table Action, SysmonRecordId, TargetHits, OtherHits, Security4698, Outcome -AutoSize
        Write-Host "Comparison: $pairPath"
    }
    if ($failures.Count) { throw ($failures -join [Environment]::NewLine) }
}
