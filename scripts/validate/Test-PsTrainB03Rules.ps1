# Run in Windows PowerShell 5.1 after exporting the selected PowerShell run.
# The original B03 workflow is the default. Set $PsPlainRunId for another planned PowerShell train run.
& {
    $ErrorActionPreference = 'Stop'
    $global:PsPlainComparisonPath = $null
    if ($env:COMPUTERNAME -ne 'WIN-DETECT-LAB') { throw 'Open Windows PowerShell inside WIN-DETECT-LAB.' }
    $runId = Get-Variable -Name PsPlainRunId -ValueOnly -ErrorAction SilentlyContinue
    if ($null -eq $runId) { $runId = 'ps-train-b03' }
    $scriptPath = $null
    $calcProfile = $null
    $label = 'benign'
    switch -CaseSensitive ($runId) {
        'ps-train-b03' {
            $expectedCommand = "Write-Output 'Workstation inventory report'"
            $expectedOutput = 'Workstation inventory report'
            $export = $global:PsB03ExportPath
        }
        'ps-train-b04' {
            $expectedCommand = '@(10, 20, 30, 40).Count'
            $expectedOutput = '4'
            $export = $global:PsPlainExportPath
        }
        'ps-train-b05' {
            $scriptPath = 'C:\Lab\Get-RowTotal.ps1'
            $scriptHash = 'E8E471AE1EE8A374E9CEEBC86EC1AE736CB178441AE4C8C0F1DBB6C64F127947'
            $expectedBody = @('$row = ''12,8''', '$left, $right = $row -split '',''', '[int]$left + [int]$right') -join "`n"
            $expectedOutput = '20'
        }
        'ps-train-b06' {
            $scriptPath = 'C:\Lab\Get-ReportFolder.ps1'
            $scriptHash = '9DCDE5C0B6B3BA3899C7868E2784DB3EA08829D94756A8A7F297AE3F4EB7E5B8'
            $expectedBody = @('$folder = Get-Item -LiteralPath ''C:\Lab\MonthlyReports'' -ErrorAction Stop', '$folder.Name') -join "`n"
            $expectedOutput = 'MonthlyReports'
        }
        default {
            if (!(Get-Command Get-LocalCalculationProfile -CommandType Function -ErrorAction SilentlyContinue)) {
                . (Join-Path $PSScriptRoot '..\collect\LocalCalculationProfiles.ps1')
            }
            $calcProfile = Get-LocalCalculationProfile -RunId $runId
            if (!$calcProfile -or $calcProfile.RunId -cne $runId) { throw "Unsupported PowerShell run: $runId" }
            $expectedCommand = $calcProfile.Body
            $expectedBody = $calcProfile.Body
            $expectedOutput = $calcProfile.Output
            $label = $calcProfile.Label
        }
    }
    if ($scriptPath -or $calcProfile) { $export = Get-Variable -Name PsPlainExportPath -ValueOnly -ErrorAction SilentlyContinue }
    $root = 'C:\Lab'
    $run = Join-Path $root "evidence\$runId"
    $tool = Join-Path $root 'tools\Zircolite-4.7.1-windows-x64\Zircolite.exe'
    if (-not (Test-Path -LiteralPath $tool -PathType Leaf)) { throw "Missing Zircolite: $tool" }
    if (-not $export) { $export = (Read-Host "Paste the full export directory printed for $runId").Trim().Trim('"') }
    $folder = Get-Item -LiteralPath $export
    if (!$folder.PSIsContainer -or $folder.Parent.FullName -ine $run -or $folder.Name -notmatch '^export-[0-9a-f]{32}$') {
        throw "Expected an export directory directly under $run."
    }
    $export = $folder.FullName
    $sysmon = Join-Path $export 'sysmon.evtx'
    $security = Join-Path $export 'security.evtx'
    $source = Get-Content -Raw -LiteralPath (Join-Path $export 'source.json') -Encoding UTF8 | ConvertFrom-Json
    $actionPath = Join-Path $run 'action.json'
    $action = Get-Content -Raw -Encoding UTF8 -LiteralPath $actionPath | ConvertFrom-Json
    $manifest = @{}
    foreach ($line in (Get-Content -LiteralPath (Join-Path $export 'sha256.txt') -Encoding UTF8)) {
        if ($line -notmatch '^([0-9A-Fa-f]{64})  (.+)$' -or $manifest.ContainsKey($Matches[2])) { throw 'Invalid export hash manifest.' }
        $manifest[$Matches[2]] = $Matches[1]
    }
    $inputsToVerify = @($actionPath,$sysmon,$security,(Join-Path $export 'powershell.evtx'),(Join-Path $export 'source.json'),
        (Join-Path $export 'user-account-management-at-export.txt'))
    $refPath = Join-Path $export 'security-with-reference.evtx'
    if ($manifest.ContainsKey($refPath) -or (Test-Path -LiteralPath $refPath)) { $inputsToVerify += $refPath }
    foreach ($path in $inputsToVerify) {
        if ((Get-FileHash -LiteralPath $path -Algorithm SHA256 -ErrorAction Stop).Hash -ine $manifest[$path]) { throw "Export hash mismatch: $path" }
    }
    if ($source.status -ne 'ready' -or $source.action_sha256 -ine $manifest[$actionPath] -or
        $source.run_id -ne $runId -or $action.run_id -ne $runId -or ([string]$source.host).Split('.')[0] -ine $env:COMPUTERNAME -or
        ([string]$action.host).Split('.')[0] -ine $env:COMPUTERNAME -or $source.start_utc -ne $action.start_utc -or $source.end_utc -ne $action.end_utc -or
        $source.source_record_id -le 0 -or $action.action_success -isnot [bool] -or !$action.action_success -or
        $null -eq $action.action_exit_code -or $action.action_exit_code -ne 0 -or
        @($action.stdout).Count -ne 1 -or @($action.stdout)[0] -cne $expectedOutput) { throw 'Invalid export/action identity or action outcome.' }
    if ($scriptPath) {
        $expectedArgs = @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'RemoteSigned', '-File', $scriptPath)
        if ($action.script_path -ine $scriptPath -or $action.script_sha256 -ine $scriptHash -or
            @($action.arguments).Count -ne $expectedArgs.Count) { throw "Script identity differs from the $runId passport." }
        for ($i = 0; $i -lt $expectedArgs.Count; $i++) {
            if ($action.arguments[$i] -ine $expectedArgs[$i]) { throw "Script arguments differ from the $runId passport." }
        }
    } elseif ($action.command -cne $expectedCommand) { throw 'Command differs from the run passport.' }
    if ($calcProfile) {
        $expectedArgs = @('-NoProfile', '-NonInteractive', '-EncodedCommand', $calcProfile.Token)
        if ($action.encoded_command -cne $calcProfile.Token -or @($action.arguments).Count -ne $expectedArgs.Count) {
            throw "Encoded command differs from the $runId passport."
        }
        for ($i = 0; $i -lt $expectedArgs.Count; $i++) {
            if ($action.arguments[$i] -cne $expectedArgs[$i]) { throw "Encoded action arguments differ from the $runId passport." }
        }
    }
    $runStart = [datetimeoffset]::Parse($source.start_utc)
    $runEnd = [datetimeoffset]::Parse($source.end_utc)
    $sysChannel = 'Microsoft-Windows-Sysmon/Operational'
    function Read-Events($path, $xpath) {
        try { Get-WinEvent -Path $path -FilterXPath $xpath -Oldest -ErrorAction Stop }
        catch { if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') { throw } }
    }
    function Read-EventData($event) {
        $fields = @{}
        foreach ($node in ([xml]$event.ToXml()).Event.EventData.Data) { $fields[$node.GetAttribute('Name')] = $node.InnerText }
        $fields
    }
    # Reopen the exported record; a bookmarked RecordId alone is not unique across exports.
    $targetId = [long]$source.source_record_id
    $target = @(Read-Events $sysmon "*[System[EventID=1 and EventRecordID=$targetId]]")
    if ($target.Count -ne 1 -or $target[0].MachineName -ne $source.host -or $target[0].LogName -ne $sysChannel -or
        $target[0].ProviderName -ne 'Microsoft-Windows-Sysmon') { throw 'Could not verify target in the selected Sysmon export.' }
    $data = Read-EventData $target[0]
    $targetTime = $target[0].TimeCreated.ToUniversalTime()
    if ($data.UtcTime) {
        $targetTime = [datetime]::Parse($data.UtcTime, [Globalization.CultureInfo]::InvariantCulture,
            [Globalization.DateTimeStyles]'AssumeUniversal, AdjustToUniversal')
    }
    if ($data.Image -ine $action.image -or $data.Image -ine $source.source_image -or $data.CommandLine -cne $source.source_command_line -or
        $data.ParentProcessId -ne [string]$action.parent_pid -or $data.ProcessId -ne [string]$source.source_process_id -or
        $data.User -ine $action.user -or $data.ProcessGuid -ine $source.source_process_guid -or
        $targetTime.ToString('o') -cne $source.source_process_time_utc -or
        $targetTime -lt $runStart.UtcDateTime.AddMilliseconds(-1) -or $targetTime -gt $runEnd.UtcDateTime) { throw 'Exported process fields do not match the action/source record.' }
    if ($calcProfile -and ([long]$source.source_process_id -le 0 -or [long]$action.parent_pid -le 0 -or
        $data.User -ine $source.source_user -or $data.ParentProcessId -ne [string]$source.source_parent_process_id -or
        $data.ParentImage -ine $source.source_parent_image)) { throw 'Exported PID, user or parent identity differs from source.json.' }

    if ($scriptPath -or $calcProfile) {
        $imagePattern = [regex]::Escape((Join-Path $PSHOME 'powershell.exe'))
        if ($scriptPath) {
            $options = '-ExecutionPolicy\s+RemoteSigned\s+-File'
            $argument = [regex]::Escape($scriptPath)
        } else {
            $options = '-EncodedCommand'
            $argument = '(?-i:' + [regex]::Escape($calcProfile.Token) + ')'
        }
        $cliPattern = '^\s*(?:"' + $imagePattern + '"|' + $imagePattern + ')\s+-NoProfile\s+-NonInteractive\s+' +
            $options + '\s+(?:"' + $argument + '"|' + $argument + ')\s*$'
        if ($data.CommandLine -notmatch $cliPattern) { throw "Sysmon command line differs from the $runId passport." }
        foreach ($traceId in $source.supporting_4104_record_ids) {
            $recordId = [long]$traceId
            $trace = @(Read-Events (Join-Path $export 'powershell.evtx') "*[System[EventID=4104 and EventRecordID=$recordId]]")
            if ($trace.Count -ne 1 -or $trace[0].LogName -ne 'Microsoft-Windows-PowerShell/Operational' -or
                $trace[0].ProviderName -ne 'Microsoft-Windows-PowerShell' -or $trace[0].MachineName -ne $source.host -or
                $trace[0].ProcessId -ne $source.source_process_id) { throw "Unexpected identity for PowerShell record $recordId." }
            $traceData = Read-EventData $trace[0]
            if ($calcProfile -and ($trace[0].TimeCreated.ToUniversalTime() -lt $runStart.UtcDateTime -or
                $trace[0].TimeCreated.ToUniversalTime() -gt $runEnd.UtcDateTime)) { throw "PowerShell record $recordId is outside the action interval." }
            if (($scriptPath -and $traceData.Path -ine $scriptPath) -or !$traceData.ScriptBlockText -or
                ($traceData.ScriptBlockText.Trim() -replace '\r\n', "`n") -cne $expectedBody) { throw "Unexpected script in PowerShell record $recordId." }
        }
    }

    $rules = [ordered]@{
        'ACCOUNT-01' = @('win_security_user_creation.yml','66b6be3d-55d0-4f47-9855-d69df21740ea','07E4A4B8899F265946A0F17B524526E3350FB64E0A6751975272DF84EF96DF85')
        'PS-01' = @('proc_creation_win_powershell_base64_encoded_cmd.yml','ca2092a1-c273-4878-9b4b-0d60115bf5ea','AAA77A412C21E6E98226E130B58F552C9E1A758BB0AE16822225B2FBC284B10C')
        'TASK-01' = @('proc_creation_win_schtasks_creation.yml','92626ddd-662c-49e3-ac59-f6535f12d189','2F8CA8539179E6851171DD23F0D2E5A690E59B30D949AA6E29D04E7B33F82227')
    }
    $result = Join-Path $root ("results\$runId\analysis-" + [guid]::NewGuid().ToString('N'))
    $null = New-Item -Path $result -ItemType Directory

    function Invoke-LabRule($inputPath, $prefix) {
        $engineArgs = @('--events',$inputPath,'--ruleset',$rulePath)
        if ($group -ne 'ACCOUNT-01') { $engineArgs += @('-p','sysmon') }
        $engineArgs += @('-p','windows-logsources','--no-event-filter','--rule-prefilter','off','--strict',
            '-o',"$prefix.json",'-l',"$prefix.log",'--performance-json',"$prefix-performance.json")
        & $tool @engineArgs | Out-Host
        $engineCode = $LASTEXITCODE
        if ($engineCode -ne 0) { throw "Zircolite exit $engineCode. See $prefix.log" }
        $perf = Get-Content -LiteralPath "$prefix-performance.json" -Raw -Encoding UTF8 | ConvertFrom-Json
        $files = @($perf.files)
        if ($perf.schema_version -ne 1 -or $perf.status -ne 'complete' -or $perf.events -le 0 -or
            $perf.settings.rule_prefilter -ne 'off' -or $files.Count -ne 1) { throw "Invalid or incomplete processing: $prefix-performance.json" }
        $f = $files[0]
        if ($f.status -ne 'complete' -or $f.events -le 0 -or $null -eq $f.pruned_rules -or $null -eq $f.rule_errors -or
            @($f.rule_errors.PSObject.Properties).Count -gt 0) { throw 'Incomplete input or SQL error.' }
        $raw = (Get-Content -LiteralPath "$prefix.json" -Encoding UTF8 -Raw).Trim()
        $matchesList = @()
        if ($raw -notmatch '^\[\s*\]$') {
            if (-not $raw.StartsWith('[') -or -not $raw.EndsWith(']')) { throw 'Expected a detection JSON array.' }
            $decoded = ConvertFrom-Json -InputObject $raw
            if (@($decoded).Count -ne 1) { throw 'Unexpected number of rule result objects.' }
            $detection = @($decoded)[0]
            $matchesList = @($detection.matches)
            if ($detection.id -ne $ruleId -or $matchesList.Count -le 0 -or $detection.count -ne $matchesList.Count) { throw 'Unexpected detection ID/count.' }
        }
        [pscustomobject]@{ Events=$perf.events; Pruned=[int]$f.pruned_rules; Rows=$matchesList }
    }

    $comparison = @()
    $rulesToHash = @()
    Push-Location -LiteralPath $root
    try {
        foreach ($group in $rules.Keys) {
            $fileName, $ruleId, $ruleHash = $rules[$group]
            $rulePath = Join-Path $root "rules\upstream\$fileName"
            $prefix = Join-Path $result $group
            $row = [ordered]@{ Rule=$group; RuleSHA256=$ruleHash; Status='ERROR'; TargetHits=$null; OtherHits=$null
                ReferenceHits=$null; ProcessedEvents=$null; ResultPrefix=$prefix; Note='' }
            if ($calcProfile) { $row.ExpectedTargetHits = [int]($group -eq 'PS-01') }
            try {
                if (-not (Test-Path -LiteralPath $rulePath -PathType Leaf)) { throw "Missing rule: $rulePath" }
                if ((Get-FileHash -LiteralPath $rulePath -Algorithm SHA256).Hash -ne $ruleHash) { throw "Unexpected rule SHA-256: $rulePath" }
                $rulesToHash += $rulePath
                $inputPath = $sysmon
                $witnessId = $null
                if ($group -eq 'ACCOUNT-01') {
                    $inputPath = $security
                    if (!$source.security_window.has_events -or !$source.security_window.covers_start -or @($source.security_window.clear_in_action_record_ids).Count -gt 0) {
                        $row.Status = 'INCOMPLETE'
                        throw 'The Security context is empty, starts after the action, or contains a clearing event in the action interval. Coverage is unverified.'
                    }
                    $first = Get-WinEvent -Path $security -Oldest -MaxEvents 1 -ErrorAction Stop
                    if ($first.LogName -ne 'Security' -or $first.MachineName -ne $source.host) { throw 'Invalid Security context.' }
                    $securityEvents = @(Read-Events $security '*[System[EventID=4720]]')
                    $securityIds = @($securityEvents | ForEach-Object { [long]$_.RecordId })
                    $during = @($securityEvents | Where-Object { [datetimeoffset]$_.TimeCreated -ge $runStart -and [datetimeoffset]$_.TimeCreated -le $runEnd })
                    $referenceExport = Join-Path $export 'security-with-reference.evtx'
                    if ($securityEvents.Count -eq 0 -and (Test-Path -LiteralPath $referenceExport -PathType Leaf)) {
                        $references = @(Read-Events $referenceExport '*[System[EventID=4720]]')
                        if ($references.Count -ne 1 -or $references[0].RecordId -ne $source.security_reference_record_id -or
                            $references[0].MachineName -ne $source.host -or $references[0].LogName -ne 'Security' -or
                            [datetimeoffset]$references[0].TimeCreated -ge $runStart) { throw 'Invalid Security reference event.' }
                        $witnessId = [long]$references[0].RecordId
                        $inputPath = $referenceExport
                    }
                }
                $runResult = Invoke-LabRule $inputPath $prefix
                $row.ProcessedEvents = $runResult.Events
                $actual = @($runResult.Rows)
                $witnessHits = 0
                if ($runResult.Pruned -ne 0) {
                    if ($group -ne 'ACCOUNT-01' -or $runResult.Pruned -ne 1 -or $securityEvents.Count -ne 0 -or $actual.Count -ne 0 -or $null -ne $witnessId) { throw 'Unexpected census pruning. Rule execution unverified.' }
                    $row.Status = 'CENSUS_SKIPPED'
                    throw 'No Security 4720 in this nonempty context. Source census skipped the SQL. Keep the original run; use a retained reference export for execution verification.'
                }
                if ($group -eq 'ACCOUNT-01') {
                    if ($null -ne $witnessId) {
                        $witness = @($actual | Where-Object { $_.EventRecordID -eq $witnessId -and $_.EventID -eq 4720 -and $_.Channel -eq 'Security' -and $_.Computer -eq $source.host })
                        if ($witness.Count -ne 1) { throw 'Expected one positive reference hit.' }
                        $witnessHits = 1
                        $actual = @($actual | Where-Object { $_.EventRecordID -ne $witnessId })
                        $row.Note = 'One earlier live reference event was included in the scoring input and excluded from run hits.'
                    }
                    $seenIds = @($actual | ForEach-Object {
                        if ($_.EventID -ne 4720 -or $_.Channel -ne 'Security' -or $_.Computer -ne $source.host) { throw 'Unexpected match identity in Security.' }
                        [long]$_.EventRecordID
                    })
                    if (($seenIds.Count -ne $securityIds.Count) -or ($seenIds.Count -gt 0 -and @(Compare-Object $securityIds $seenIds).Count -gt 0)) { throw 'Raw Security 4720 record IDs differ from matches.' }
                    $row.ReferenceHits = $witnessHits
                    if ($during.Count -gt 0) {
                        $row.Status = 'REVIEW'
                        $row.Note = '4720 coincides with the action interval. Inspect the source and assign context before scoring. IDs: ' + ($during.RecordId -join ', ')
                        $row.OtherHits = $actual.Count - $during.Count
                    } else { $row.Status = 'PASS'; $row.TargetHits = 0; $row.OtherHits = $actual.Count }
                } else {
                    foreach ($hit in $actual) {
                        if ($hit.EventID -ne 1 -or $hit.Channel -ne $sysChannel -or $hit.Computer -ne $source.host -or $null -eq $hit.EventRecordID) { throw 'Invalid Sysmon match identity.' }
                    }
                    $targetRows = @($actual | Where-Object { $_.EventRecordID -eq $targetId })
                    foreach ($hit in $targetRows) {
                        if ($hit.Image -ine $data.Image -or $hit.CommandLine -cne $data.CommandLine) { throw 'Source and target detection fields differ.' }
                    }
                    $row.TargetHits = $targetRows.Count
                    $row.OtherHits = $actual.Count - $targetRows.Count
                    $row.ReferenceHits = 0
                    if ($calcProfile -and $targetRows.Count -gt 1) { throw 'The target Sysmon record appears more than once in the rule results.' }
                    if ($calcProfile -and $group -eq 'PS-01') {
                        $row.Status = if ($targetRows.Count -eq 1) { 'PASS' } else { 'MISS' }
                    } else {
                        $row.Status = if ($targetRows.Count) { 'ALERT' } else { 'PASS' }
                    }
                }
            } catch {
                $row.Note = $_.Exception.Message
                Write-Warning "$group : $($row.Note)"
            }
            $comparison += [pscustomobject]$row
        }
    } finally { Pop-Location }
    $summary = Join-Path $result 'comparison.json'
    [ordered]@{ run_id=$runId; dataset='train'; label=$label; source_sysmon_record=$targetId; source_process_id=$source.source_process_id
        start_utc=$source.start_utc; end_utc=$source.end_utc; export_directory=$export; results=$comparison } |
        ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $summary -Encoding UTF8
    $inputs = @($actionPath) + @($rulesToHash) + @(Get-ChildItem -LiteralPath $export -File | Select-Object -ExpandProperty FullName)
    $artifacts = @(Get-ChildItem -LiteralPath $result -Recurse -File | Select-Object -ExpandProperty FullName)
    Get-FileHash -LiteralPath ($inputs + $artifacts) -Algorithm SHA256 | ForEach-Object { $_.Hash + '  ' + $_.Path } |
        Set-Content -LiteralPath (Join-Path $result 'sha256.txt') -Encoding UTF8
    $global:PsPlainComparisonPath = $summary
    Write-Host "$runId | Source Sysmon RecordId: $targetId | PID: $($source.source_process_id)"
    $comparison | Format-Table Rule,Status,TargetHits,OtherHits,ReferenceHits,ProcessedEvents -AutoSize
    Write-Host "Comparison: $summary"
}
