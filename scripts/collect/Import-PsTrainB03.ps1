# Run on the host. ExpectedSHA256 is the digest printed inside the VM.
[CmdletBinding()]
param(
    [string]$Archive,
    [Parameter(Mandatory)][ValidatePattern('^[a-fA-F0-9]{64}$')][string]$ExpectedSHA256,
    [ValidatePattern('^ps-train-(?:a0[1-3]|b0[1-6])$')][string]$RunId = 'ps-train-b03',
    [Nullable[long]]$ExpectedRecordId,
    [Nullable[long]]$ExpectedProcessId
)
$ErrorActionPreference = 'Stop'
$RunId = $RunId.ToLowerInvariant()
$legacyPassOnly = $RunId -in 'ps-train-b03', 'ps-train-b04', 'ps-train-b05'
$calculation = $null
$expectedLabel = 'benign'
$scriptEntry = $null
$method = 'Manual -Command'
switch ($RunId) {
    'ps-train-b03' {
        $expectedCommand = "Write-Output 'Workstation inventory report'"
        $expectedOutput = 'Workstation inventory report'
    }
    'ps-train-b04' {
        $expectedCommand = '@(10, 20, 30, 40).Count'
        $expectedOutput = '4'
    }
    'ps-train-b05' {
        $scriptPath = 'C:\Lab\Get-RowTotal.ps1'
        $scriptHash = 'E8E471AE1EE8A374E9CEEBC86EC1AE736CB178441AE4C8C0F1DBB6C64F127947'
        $expectedOutput = '20'
    }
    'ps-train-b06' {
        $scriptPath = 'C:\Lab\Get-ReportFolder.ps1'
        $scriptHash = '9DCDE5C0B6B3BA3899C7868E2784DB3EA08829D94756A8A7F297AE3F4EB7E5B8'
        $expectedOutput = 'MonthlyReports'
    }
    default {
        . (Join-Path $PSScriptRoot 'LocalCalculationProfiles.ps1')
        $calculation = Get-LocalCalculationProfile -RunId $RunId
        $expectedCommand = $calculation.Body
        $expectedOutput = $calculation.Output
        $expectedArgs = @('-NoProfile', '-NonInteractive', '-EncodedCommand', $calculation.Token)
        $expectedLabel = $calculation.Label
        $method = 'Local PowerShell -EncodedCommand'
    }
}
if ($RunId -in 'ps-train-b05', 'ps-train-b06') {
    $scriptEntry = 'input/' + [IO.Path]::GetFileName($scriptPath)
    $expectedArgs = @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'RemoteSigned', '-File', $scriptPath)
    $method = "Manual -File $scriptPath"
    if (!$legacyPassOnly) { $method = "Local PowerShell -File $scriptPath" }
}
$project = Split-Path (Split-Path $PSScriptRoot -Parent) -Parent
$raw = (Get-Item -LiteralPath (Join-Path $project 'data/raw')).FullName
$destination = Join-Path $raw $runId
$csv = Join-Path $project 'data/labels/runs.csv'
$stage = Join-Path $raw ('.import-' + [guid]::NewGuid().ToString('N'))
$rules = [ordered]@{
    'ACCOUNT-01' = 'win_security_user_creation'
    'PS-01' = 'proc_creation_win_powershell_base64_encoded_cmd'
    'TASK-01' = 'proc_creation_win_schtasks_creation'
}
$referenceEntry = 'export/security-with-reference.evtx'
$required = @('action.json', 'export/sha256.txt', 'export/source.json', 'export/sysmon.evtx',
    'export/powershell.evtx', 'export/security.evtx',
    'export/user-account-management-at-export.txt', 'analysis/comparison.json', 'analysis/sha256.txt')
foreach ($group in $rules.Keys) {
    $required += @("analysis/$group.json", "analysis/$group.log", "analysis/$group-performance.json")
}
$allowed = $required + $referenceEntry
if ($legacyPassOnly) { $required += $referenceEntry }
if ($scriptEntry) { $allowed += $scriptEntry }
function Read-Json($path) {
    $argsJson = @{}
    if ((Get-Command ConvertFrom-Json).Parameters.ContainsKey('DateKind')) { $argsJson.DateKind = 'String' }
    Get-Content -Raw -Encoding UTF8 -LiteralPath $path | ConvertFrom-Json @argsJson
}
function Get-Digest($path) { (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash }
function Test-Manifest($relative, $expected) {
    $seen = @{}
    foreach ($line in (Get-Content -LiteralPath (Join-Path $stage $relative) -Encoding UTF8)) {
        if ($line -notmatch '^([a-fA-F0-9]{64})  (.+)$') { throw "Malformed manifest: $relative" }
        $digest, $guestPath = $Matches[1], $Matches[2]
        if (!$expected.ContainsKey($guestPath) -or $seen.ContainsKey($guestPath)) { throw "Unexpected entry in ${relative}: $guestPath" }
        if ($digest -ine $expected[$guestPath]) { throw "File hash mismatch: $guestPath" }
        $seen[$guestPath] = $true
    }
    if ($seen.Count -ne $expected.Count) { throw "Incomplete manifest: $relative" }
}
function Get-Utc($value) {
    if ($value -is [datetime]) { return $value.ToUniversalTime().ToString('o') }
    if ([string]$value -notmatch '(?:Z|[+-]\d{2}:\d{2})$') { throw "Missing time zone: $value" }
    [datetimeoffset]::Parse($value, [Globalization.CultureInfo]::InvariantCulture).UtcDateTime.ToString('o')
}
function Test-RuleResult($group, $entry, $resultFile, $resultText, $ruleId, [bool]$expectedTarget) {
    $hits = @()
    if ($resultText -notmatch '^\[\s*\]$') {
        if (!$resultText.StartsWith('[') -or !$resultText.EndsWith(']')) { throw "Expected a detection array: $group" }
        $detections = @(Read-Json $resultFile)
        if ($detections.Count -ne 1) { throw "Expected one detection group: $group" }
        $detection = $detections[0]
        $hits = @($detection.matches)
        if ($detection.id -ne $ruleId -or !$hits.Count -or $detection.count -ne $hits.Count) { throw "Invalid detection ID or count: $group" }
    }
    $targetCount = 0
    $referenceCount = 0
    $recordIds = @{}
    foreach ($hit in $hits) {
        $id = [long]$hit.EventRecordID
        if ($id -le 0 -or $recordIds.ContainsKey($id) -or $hit.Computer -ine $source.host) { throw "Invalid or duplicate matched record: $group" }
        $recordIds[$id] = $true
        if ($group -eq 'ACCOUNT-01') {
            if ($hit.EventID -ne 4720 -or $hit.Channel -ine 'Security') { throw "Invalid Security match: $id" }
            if ($hasReference -and $id -eq $source.security_reference_record_id) { $referenceCount++ }
        } else {
            if ($hit.EventID -ne 1 -or $hit.Channel -ine $source.source_channel) { throw "Invalid Sysmon match: $id" }
            if ($id -eq $source.source_record_id) {
                if ($hit.Image -ine $source.source_image -or $hit.CommandLine -cne $source.source_command_line) { throw "Invalid target match: $group" }
                $targetCount++
            }
        }
    }
    $otherCount = $hits.Count - $targetCount - $referenceCount
    if ($group -eq 'ACCOUNT-01') {
        $context = $source.security_window
        if (!$context.has_events -or !$context.covers_start -or @($context.clear_in_action_record_ids).Count -or
            @($source.security_4720_in_action_record_ids).Count -or $context.has_4720 -ne [bool]$otherCount -or
            $referenceCount -ne [int]$hasReference -or ($hasReference -and $otherCount)) {
            throw 'The Security detections and recorded coverage require review.'
        }
    }
    $status = 'PASS'
    if ($targetCount -ne [int]$expectedTarget) {
        $status = if ($targetCount) { 'ALERT' } else { 'MISS' }
    }
    if ($entry.Status -cne $status -or $entry.TargetHits -ne $targetCount -or $entry.OtherHits -ne $otherCount -or
        $entry.ReferenceHits -ne $referenceCount) { throw "Rule summary differs from engine matches: $group" }
}

Add-Type -AssemblyName System.IO.Compression
Add-Type -AssemblyName System.IO.Compression.FileSystem
if (!$Archive) {
    $downloads = Join-Path $env:USERPROFILE 'Downloads'
    $candidate = Get-ChildItem -LiteralPath $downloads -File -Filter "$runId-*.zip" |
        Where-Object { (Get-Digest $_.FullName) -eq $ExpectedSHA256 } | Select-Object -First 1
    if (!$candidate) { throw "No $runId ZIP in $downloads matches the guest SHA-256. For another location, use -Archive." }
    $Archive = $candidate.FullName
}
$zipStream = [IO.File]::OpenRead((Get-Item -LiteralPath $Archive).FullName)
try {
    if ((Get-FileHash -InputStream $zipStream -Algorithm SHA256).Hash -ine $ExpectedSHA256) {
        throw 'Archive SHA-256 differs from the digest printed inside the VM.'
    }
    $zipStream.Position = 0
    $zip = [IO.Compression.ZipArchive]::new($zipStream, [IO.Compression.ZipArchiveMode]::Read, $true)
    try {
        $hashes = @{}
        foreach ($entry in $zip.Entries) {
            $name = $entry.FullName.Replace('\','/')
            if ($name -in @('analysis/', 'export/')) { continue }
            if ($scriptEntry -and $name -ceq 'input/') { continue }
            if ($name -cnotin $allowed -or $hashes.ContainsKey($name)) { throw "Unexpected ZIP entry: $name" }
            $path = Join-Path $stage $name
            $null = [IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($path))
            [IO.Compression.ZipFileExtensions]::ExtractToFile($entry, $path)
            $hashes[$name] = Get-Digest $path
        }
        if (!$legacyPassOnly) {
            $summary = Read-Json (Join-Path $stage 'analysis/comparison.json')
            $rows = @($summary.results)
            $statuses = 'PASS', 'ALERT', 'MISS', 'REVIEW', 'ERROR', 'INCOMPLETE', 'CENSUS_SKIPPED'
            if ($summary.run_id -cne $RunId -or $rows.Count -ne $rules.Count -or
                @(Compare-Object @($rules.Keys) @($rows.Rule)).Count -or @($rows | Where-Object { $_.Status -cnotin $statuses }).Count) {
                throw "Missing or invalid rule results for $RunId."
            }
            $unresolved = @($rows | Where-Object { $_.Status -cnotin 'PASS', 'ALERT', 'MISS' })
            if ($unresolved.Count) {
                $details = ($unresolved | ForEach-Object { "$($_.Rule)=$($_.Status)" }) -join ', '
                $exception = [IO.InvalidDataException]::new("Unresolved result ($details). Inspect the original archive: $Archive")
                $exception.Data['SigmaLabReview'] = $true
                throw $exception
            }
            if ($scriptEntry -and !$hashes.ContainsKey($scriptEntry)) { throw "Cannot verify the input script. Inspect the original archive: $Archive" }
            if ($hashes.ContainsKey($referenceEntry)) { $required += $referenceEntry }
        }
        foreach ($name in $required) {
            if (!$hashes.ContainsKey($name)) { throw "Missing ZIP entry: $name" }
        }
    } finally { $zip.Dispose() }

    $action = Read-Json (Join-Path $stage 'action.json')
    $source = Read-Json (Join-Path $stage 'export/source.json')
    $report = Read-Json (Join-Path $stage 'analysis/comparison.json')
    $plan = Read-Json (Join-Path $project 'data/labels/run-plan-v1.json')
    $planned = @($plan.main_runs | Where-Object run_id -eq $runId)
    if ($planned.Count -ne 1 -or $planned[0].scenario_id -ne 'PS-01' -or $planned[0].dataset -ne 'train' -or
        $planned[0].label -ne $expectedLabel -or $report.dataset -ne $planned[0].dataset -or $report.label -ne $planned[0].label) {
        throw 'Run assignment differs from the registered plan.'
    }
    $start = Get-Utc $action.start_utc
    $end = Get-Utc $action.end_utc
    if (@($action.stdout).Count -ne 1 -or @($action.stdout)[0] -cne $expectedOutput) { throw "Output differs from the $RunId passport." }
    if ($scriptEntry) {
        if ($action.script_path -ine $scriptPath -or $action.script_sha256 -ine $scriptHash -or
            @($action.arguments).Count -ne $expectedArgs.Count) { throw "Script identity differs from the $RunId passport." }
        for ($i = 0; $i -lt $expectedArgs.Count; $i++) {
            if ($action.arguments[$i] -ine $expectedArgs[$i]) { throw "Script arguments differ from the $RunId passport." }
        }
        if ($hashes.ContainsKey($scriptEntry) -and $hashes[$scriptEntry] -ine $scriptHash) { throw 'Archived script hash differs from action.json.' }
    } elseif ($action.command -cne $expectedCommand) { throw "Command differs from the $RunId passport." }
    if ($calculation) {
        if ($planned[0].evidence_profile -cne 'ps_encoded' -or $action.encoded_command -cne $calculation.Token -or
            @($action.arguments).Count -ne $expectedArgs.Count) { throw "Encoded command differs from the $RunId passport." }
        for ($i = 0; $i -lt $expectedArgs.Count; $i++) {
            if ($action.arguments[$i] -cne $expectedArgs[$i]) { throw "Encoded arguments differ from the $RunId passport." }
        }
    }
    if ($action.run_id -ne $runId -or $source.run_id -ne $runId -or $report.run_id -ne $runId -or
        $action.action_success -isnot [bool] -or !$action.action_success -or $null -eq $action.action_exit_code -or
        $action.action_exit_code -ne 0 -or $action.host -ne 'WIN-DETECT-LAB' -or
        ([string]$source.host).Split('.')[0] -ine $action.host -or $source.status -ne 'ready' -or
        $source.action_sha256 -ine $hashes['action.json'] -or $start -ge $end -or
        (Get-Utc $source.start_utc) -ne $start -or (Get-Utc $source.end_utc) -ne $end -or
        (Get-Utc $report.start_utc) -ne $start -or (Get-Utc $report.end_utc) -ne $end -or
        [long]$source.source_record_id -le 0 -or $source.source_record_id -ne $report.source_sysmon_record -or
        [long]$source.source_process_id -le 0 -or $source.source_process_id -ne $report.source_process_id) {
        throw 'Action, export and comparison disagree on run identity, times or evidence.'
    }
    $hasReference = $hashes.ContainsKey($referenceEntry)
    if (!$legacyPassOnly) {
        $image = 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe'
        $imagePattern = [regex]::Escape($image)
        if ($calculation) {
            $argument = '(?-i:' + [regex]::Escape($calculation.Token) + ')'
            $mode = '-EncodedCommand'
        } else {
            $argument = [regex]::Escape($scriptPath)
            $mode = '-ExecutionPolicy\s+RemoteSigned\s+-File'
        }
        $commandPattern = '^\s*(?:"' + $imagePattern + '"|' + $imagePattern + ')\s+-NoProfile\s+-NonInteractive\s+' +
            $mode + '\s+(?:"' + $argument + '"|' + $argument + ')\s*$'
        if ($source.source_event_id -ne 1 -or $source.source_channel -ine 'Microsoft-Windows-Sysmon/Operational' -or
            $source.source_provider -ine 'Microsoft-Windows-Sysmon' -or $action.image -ine $image -or
            $source.source_image -ine $image -or $source.source_command_line -notmatch $commandPattern -or
            $source.source_user -ine $action.user -or [long]$action.parent_pid -le 0 -or
            $source.source_parent_process_id -ne $action.parent_pid) { throw "Sysmon source identity differs from the $RunId action." }
    }
    if ($hasReference) {
        if ([long]$source.security_reference_record_id -le 0 -or (Get-Utc $source.security_reference_time_utc) -ge $start) {
            throw 'The historical Security reference does not precede the action.'
        }
    } elseif ($null -ne $source.security_reference_record_id -or $null -ne $source.security_reference_time_utc) {
        throw 'The declared Security reference export is missing.'
    }
    if (($null -ne $ExpectedRecordId -and $ExpectedRecordId -ne $source.source_record_id) -or
        ($null -ne $ExpectedProcessId -and $ExpectedProcessId -ne $source.source_process_id)) {
        throw 'The exported Sysmon record or process ID differs from the supplied observation.'
    }

    $guestEvidence = "C:\Lab\evidence\$runId"
    $guestResults = "C:\Lab\results\$runId"
    $guestExport = [string]$report.export_directory
    if ($guestExport -notmatch ('^' + [regex]::Escape("$guestEvidence\export-") + '[0-9a-f]{32}$')) { throw 'Invalid source export directory.' }
    $exportManifest = @{"$guestEvidence\action.json" = $hashes['action.json']}
    foreach ($name in $required | Where-Object { $_ -like 'export/*' -and $_ -ne 'export/sha256.txt' }) {
        $exportManifest[(Join-Path $guestExport (Split-Path $name -Leaf))] = $hashes[$name]
    }
    Test-Manifest 'export/sha256.txt' $exportManifest
    $analysisManifest = $exportManifest.Clone()
    $analysisManifest[(Join-Path $guestExport 'sha256.txt')] = $hashes['export/sha256.txt']
    $guestAnalysis = $null
    if (@($report.results).Count -ne $rules.Count) { throw 'Expected results for exactly three rules.' }
    foreach ($group in $rules.Keys) {
        $entries = @($report.results | Where-Object Rule -eq $group)
        if ($entries.Count -ne 1) { throw "Missing or duplicate rule: $group" }
        $entry = $entries[0]
        $refHits = [int]($group -eq 'ACCOUNT-01' -and $hasReference)
        if ($legacyPassOnly -and ($entry.Status -ne 'PASS' -or $entry.TargetHits -ne 0 -or $entry.OtherHits -ne 0 -or
            $entry.ReferenceHits -ne $refHits)) { throw "Result differs from the reported run: $group" }
        if ($entry.ProcessedEvents -le 0) { throw "Missing processed events: $group" }
        $perf = Read-Json (Join-Path $stage "analysis/$group-performance.json")
        if (!$legacyPassOnly -and ($perf.schema_version -ne 1 -or $perf.settings.rule_prefilter -ne 'off')) { throw "Unexpected engine settings: $group" }
        $fileStats = @($perf.files)
        $expectedLog = if ($refHits) { 'security-with-reference.evtx' } elseif ($group -eq 'ACCOUNT-01') { 'security.evtx' } else { 'sysmon.evtx' }
        if ($perf.status -ne 'complete' -or $perf.events -ne $entry.ProcessedEvents -or $fileStats.Count -ne 1 -or
            $fileStats[0].status -ne 'complete' -or $fileStats[0].events -ne $entry.ProcessedEvents -or
            $fileStats[0].pruned_rules -ne 0 -or $null -eq $fileStats[0].rule_errors -or
            @($fileStats[0].rule_errors.PSObject.Properties).Count -ne 0 -or
            @($fileStats[0].sources).Count -ne 1 -or @($fileStats[0].sources)[0] -ine (Join-Path $guestExport $expectedLog)) {
            throw "Engine processing record differs from the run summary: $group"
        }
        $prefixPattern = '^(' + [regex]::Escape("$guestResults\analysis-") + '[0-9a-f]{32})\\' + $group + '$'
        if ($entry.ResultPrefix -notmatch $prefixPattern) { throw "Invalid result path: $group" }
        if ($guestAnalysis -and $guestAnalysis -ne $Matches[1]) { throw 'The rule results come from different analyses.' }
        $guestAnalysis = $Matches[1]
        $stem = $rules[$group]
        $localBase = Join-Path $project "rules/windows/upstream/$stem"
        $meta = Read-Json "$localBase.metadata.json"
        $ruleHash = Get-Digest "$localBase.yml"
        if ($meta.source_commit -ne $plan.rule_source_commit -or $meta.rule_id -ne $plan.rules.$group -or
            $ruleHash -ne $meta.sha256 -or $entry.RuleSHA256 -ne $ruleHash) { throw "Pinned rule version differs: $group" }
        $analysisManifest["C:\Lab\rules\upstream\$stem.yml"] = $ruleHash
        $resultFile = Join-Path $stage "analysis/$group.json"
        $resultText = (Get-Content -Raw -Encoding UTF8 -LiteralPath $resultFile).Trim()
        if (!$legacyPassOnly) {
            $expectedTarget = $planned[0].expected_target_match.$group
            if ($expectedTarget -isnot [bool] -or $expectedTarget -ne [bool]($calculation -and $group -eq 'PS-01')) {
                throw "Unexpected target assignment in the plan for $RunId/$group."
            }
            if ($calculation -and $entry.ExpectedTargetHits -ne [int]$expectedTarget) {
                throw "Reported expectation differs from the plan for $RunId/$group."
            }
            Test-RuleResult $group $entry $resultFile $resultText $meta.rule_id $expectedTarget
        } elseif ($refHits -eq 0) {
            if ($resultText -notmatch '^\[\s*\]$') { throw "Expected an empty engine result: $group" }
        } else {
            $result = Read-Json $resultFile
            $detection = @($result)[0]
            $hits = @($detection.matches)
            if (!$resultText.StartsWith('[') -or @($result).Count -ne 1 -or $detection.id -ne $meta.rule_id -or $detection.count -ne 1 -or $hits.Count -ne 1 -or
                $hits[0].EventRecordID -ne $source.security_reference_record_id -or $hits[0].EventID -ne 4720 -or
                $hits[0].Channel -ne 'Security' -or $hits[0].Computer -ine $source.host) { throw 'Security reference detection differs from source.json.' }
        }
    }
    foreach ($name in $required | Where-Object { $_ -like 'analysis/*' -and $_ -ne 'analysis/sha256.txt' }) {
        $analysisManifest[(Join-Path $guestAnalysis (Split-Path $name -Leaf))] = $hashes[$name]
    }
    Test-Manifest 'analysis/sha256.txt' $analysisManifest

    $notes = "$method; Sysmon 1 RecordId=$($source.source_record_id); all three PASS, target=0, other=0; ACCOUNT-01 prior 4720 RecordId=$($source.security_reference_record_id), reference=1; data/raw/$runId/analysis/comparison.json"
    if (!$legacyPassOnly) {
        $outcomes = ($report.results | ForEach-Object { "$($_.Rule)=$($_.Status) target=$($_.TargetHits) other=$($_.OtherHits) reference=$($_.ReferenceHits)" }) -join '; '
        $notes = "$method; Sysmon 1 RecordId=$($source.source_record_id); $outcomes; data/raw/$runId/analysis/comparison.json"
    }
    $row = [pscustomobject][ordered]@{
        run_id=$runId; scenario_id=$planned[0].scenario_id; technique_id='T1059.001'; atomic_guid=''
        dataset=$planned[0].dataset; label=$planned[0].label; start_utc=$start; end_utc=$end
        host=$action.host; execution_status='success'; rule_version=$plan.rule_source_commit
        notes=$notes
    }

    # Serialize registrations across host importer processes. Replace CSV only after the evidence exists.
    $locks = [Threading.Mutex]::new($false, 'Local\SigmaLabRunsCsv')
    $locked = $false
    $tempCsv = $null
    try {
        try { $locked = $locks.WaitOne(10000) } catch [Threading.AbandonedMutexException] { $locked = $true }
        if (!$locked) { throw 'Another import is in progress. Retry after it finishes.' }
        $columns = @($row.PSObject.Properties.Name)
        if ((Get-Content -LiteralPath $csv -Encoding UTF8 -TotalCount 1) -cne ($columns -join ',')) { throw 'Unexpected runs.csv columns.' }
        $existing = @(Import-Csv -LiteralPath $csv -Encoding UTF8 | Where-Object run_id -eq $runId)
        if ($existing.Count -gt 1) { throw "$runId occurs multiple times in runs.csv." }
        if ($existing.Count -eq 1) {
            foreach ($column in $columns) {
                if ($existing[0].$column -cne $row.$column) { throw "Existing runs.csv row differs in $column." }
            }
        }
        if (Test-Path -LiteralPath $destination) {
            $storedScript = $false
            if ($scriptEntry) {
                $storedPath = Join-Path $destination $scriptEntry
                $storedScript = [IO.File]::Exists($storedPath)
                if ($storedScript -and (Get-Digest $storedPath) -ine $scriptHash) { throw "Existing $RunId script hash differs." }
            }
            if (@(Get-ChildItem -LiteralPath $destination -Recurse -Force -File).Count -ne ($required.Count + [int]$storedScript)) { throw 'Existing evidence file count differs.' }
            foreach ($name in $required) {
                if ((Get-Digest (Join-Path $destination $name)) -ne $hashes[$name]) { throw "Existing evidence differs: $name" }
            }
            if ($scriptEntry -and !$storedScript -and $hashes.ContainsKey($scriptEntry)) {
                $null = [IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($storedPath))
                [IO.File]::Move((Join-Path $stage $scriptEntry), $storedPath)
            }
        } else { [IO.Directory]::Move($stage, $destination) }
        if (!$existing.Count) {
            $csvText = [IO.File]::ReadAllText($csv)
            $newline = if ($csvText.Contains("`r`n")) { "`r`n" } else { "`n" }
            $line = @($row | ConvertTo-Csv -NoTypeInformation)[1] + $newline
            if (!$csvText.EndsWith("`n")) { $line = $newline + $line }
            $tempCsv = "$csv.$([guid]::NewGuid().ToString('N')).tmp"
            [IO.File]::Copy($csv, $tempCsv)
            [IO.File]::AppendAllText($tempCsv, $line, [Text.UTF8Encoding]::new($false))
            [IO.File]::Replace($tempCsv, $csv, [System.Management.Automation.Language.NullString]::Value)
        }
    } finally {
        if ($tempCsv -and [IO.File]::Exists($tempCsv)) { [IO.File]::Delete($tempCsv) }
        if ($locked) { $locks.ReleaseMutex() }
        $locks.Dispose()
    }
    Write-Host "Verified ZIP SHA-256: $ExpectedSHA256"
    Write-Host "Verified $($hashes.Count) files and 3 rule versions. Evidence: $destination"
    $row
} finally {
    $zipStream.Dispose()
    if ([IO.Directory]::Exists($stage) -and ([IO.Path]::GetDirectoryName([IO.Path]::GetFullPath($stage)) -eq $raw)) {
        Remove-Item -LiteralPath $stage -Recurse -Force
    }
}
