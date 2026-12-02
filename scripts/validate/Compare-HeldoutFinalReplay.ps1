# Re-run the frozen final rules on registered held-out evidence. Raw outputs use unique batch directories.
[CmdletBinding()]
param([switch]$Fresh)
$ErrorActionPreference = 'Stop'
$project = Split-Path (Split-Path $PSScriptRoot -Parent) -Parent
$raw = Join-Path $project 'data/raw'
$replays = Join-Path $project 'data/normalized/final-test-replay'
$report = Join-Path $project 'reports/heldout-final-replay.json'
$freezePath = Join-Path $project 'lab/freeze.json'
$freezeHash = '0347F4E6D19CB67DF518D01A16CA8A4FBD58AE1E8D5FF831FCCF7523B0A98686'
$rules = 'ACCOUNT-01','PS-01','TASK-01'
function Read-Json($path) { Get-Content -LiteralPath $path -Raw -Encoding UTF8 | ConvertFrom-Json }
function Get-Hash($path) { (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash }
function Get-RecordIds($path,$ruleId) {
    foreach ($detection in (Read-Json $path)) {
        if ($detection.id -ine $ruleId -or $detection.count -ne @($detection.matches).Count) { throw "Bad detection group: $path" }
        foreach ($hit in $detection.matches) {
            if ([long]$hit.EventRecordID -le 0) { throw "Bad EventRecordID: $path" }
            [long]$hit.EventRecordID
        }
    }
}
function Get-SourceName($perfPath) {
    $perf = Read-Json $perfPath
    if ($perf.status -cne 'complete' -or @($perf.files).Count -ne 1 -or $perf.files[0].status -cne 'complete' -or
        @($perf.files[0].sources).Count -ne 1 -or $perf.events -ne $perf.files[0].events) { throw "Invalid performance report: $perfPath" }
    [IO.Path]::GetFileName($perf.files[0].sources[0])
}
if ((Get-Hash $freezePath) -cne $freezeHash) { throw 'Freeze hash differs.' }
$freeze = Read-Json $freezePath
if ($freeze.baseline_equals_final -ne $true) { throw 'The selected final rules differ from baseline.' }
$runner = 'scripts/validate/Measure-TrainArchives.ps1'
foreach ($item in $freeze.sha256.PSObject.Properties) {
    if ($item.Name -like 'vendor/Zircolite-4.7.1-windows-x64/*' -or $item.Name -like 'rules/windows/upstream/*' -or
        $item.Name -in $runner,'data/labels/run-plan-v1.json','docs/adaptations.md') {
        if ((Get-Hash (Join-Path $project $item.Name)) -cne $item.Value) { throw "Frozen file differs: $($item.Name)" }
    }
}
$plan = Read-Json (Join-Path $project 'data/labels/run-plan-v1.json')
$planned = @($plan.main_runs | Where-Object dataset -ceq 'test')
$ledger = @(Import-Csv -LiteralPath (Join-Path $project 'data/labels/runs.csv') |
    Where-Object { $_.dataset -ceq 'test' -and $_.execution_status -ceq 'success' } | Sort-Object run_id)
if (!$ledger.Count -or @($ledger | Group-Object run_id | Where-Object Count -ne 1).Count) { throw 'Missing or duplicate registered test rows.' }
$cases = foreach ($r in $ledger) {
    if ($r.run_id -cnotin $planned.run_id -or $r.rule_version -cne $plan.rule_source_commit) { throw "Unplanned or unfrozen run: $($r.run_id)" }
    $d = Join-Path $raw $r.run_id
    $dir = Join-Path $d 'analysis'
    $comparison = Read-Json (Join-Path $dir 'comparison.json')
    if ($comparison.run_id -cne $r.run_id -or $comparison.dataset -cne 'test' -or $comparison.label -cne $r.label -or
        ($comparison.results.Rule -join ',') -cne ($rules -join ',')) { throw "Comparison differs: $($r.run_id)" }
    if ($comparison.artifact_directory) {
        if ($comparison.artifact_directory -cnotmatch '^attempt-[a-f0-9]{32}$') { throw 'Unexpected baseline output directory.' }
        $dir = Join-Path $dir $comparison.artifact_directory
    }
    $security = Get-SourceName (Join-Path $dir 'ACCOUNT-01-performance.json')
    if ($security -cnotin 'security.evtx','security-with-reference.evtx') { throw "Unexpected Security input: $security" }
    [pscustomobject]@{id=$r.run_id; dir=$d; baseline=$dir; comparison=$comparison; security=$security}
}
$cache = @{}
$null = [IO.Directory]::CreateDirectory($replays)
function Add-Batch($path) {
    $batch = Read-Json $path
    if ($batch.dataset -cne 'test' -or $batch.rule_source_commit -cne $plan.rule_source_commit -or
        $batch.engine_sha256 -cne $freeze.sha256.'vendor/Zircolite-4.7.1-windows-x64/Zircolite.exe' -or
        @($batch.rejected_run_ids).Count) { throw "Unexpected final replay batch: $path" }
    foreach ($group in ($batch.results | Group-Object RunId)) {
        if (($group.Group.Rule -join ',') -cne ($rules -join ',')) { throw "Incomplete replay batch: $path" }
        $cache[$group.Name] = [pscustomobject]@{name=(Split-Path (Split-Path $path -Parent) -Leaf); rows=$group.Group}
    }
}
foreach ($dir in (Get-ChildItem -LiteralPath $replays -Directory -Filter 'batch-*' | Sort-Object LastWriteTimeUtc,Name)) {
    $summary = Join-Path $dir.FullName 'summary.json'
    if ([IO.File]::Exists($summary)) { Add-Batch $summary }
}
$new = @($cases | Where-Object { $Fresh -or !$cache.ContainsKey($_.id) })
foreach ($group in ($new | Group-Object security)) {
    $withReference = $group.Name -ceq 'security-with-reference.evtx'
    $summary = & (Join-Path $project $runner) -Dataset test -RunId @($group.Group.id) -UseSecurityReference:$withReference -FreezeFile $freezePath -FreezeSHA256 $freezeHash -EvidenceRoot $raw -OutputRoot $replays -PassThru
    Add-Batch $summary
}
$rows = foreach ($case in $cases) {
    $out = $cache[$case.id]
    $sourcePath = Join-Path $case.dir 'export/source.json'
    $source = if (Test-Path -LiteralPath $sourcePath -PathType Leaf) { Read-Json $sourcePath }
    $checks = foreach ($rule in $rules) {
        $base = @($case.comparison.results | Where-Object Rule -ceq $rule)[0]
        $repeat = @($out.rows | Where-Object Rule -ceq $rule)[0]
        $file = if ($rule -ceq 'ACCOUNT-01') { $case.security } else { 'sysmon.evtx' }
        $inputPath = Join-Path $case.dir "export/$file"
        $originalHash = if ($case.comparison.analysis_inputs) { $case.comparison.analysis_inputs.("export\$file") } else { $source.file_hashes.$file }
        $originalPrefix = Join-Path $case.baseline $rule
        $repeatPrefix = Join-Path (Join-Path (Join-Path $replays $out.name) $case.id) $rule
        if ((Get-SourceName "$originalPrefix-performance.json") -cne $file -or (Get-SourceName "$repeatPrefix-performance.json") -cne $file -or
            $repeat.Status -cnotin 'MATCHES','NO_MATCH' -or $originalHash -cne $repeat.InputSHA256 -or $originalHash -cne (Get-Hash $inputPath) -or
            $base.RuleSHA256 -cne $repeat.RuleSHA256 -or $base.ProcessedEvents -ne $repeat.Events -or
            (Read-Json "$originalPrefix-performance.json").events -ne $repeat.Events -or (Read-Json "$repeatPrefix-performance.json").events -ne $repeat.Events) {
            throw "Input, rule, processing status or event count differs for $($case.id)/$rule."
        }
        $before = @(Get-RecordIds "$originalPrefix.json" $plan.rules.$rule | Sort-Object)
        $after = @(Get-RecordIds "$repeatPrefix.json" $plan.rules.$rule | Sort-Object)
        if (($before -join ',') -cne ($after -join ',') -or $after.Count -ne $repeat.MatchCount -or
            $before.Count -ne ($base.TargetHits + $base.OtherHits + $base.ReferenceHits)) { throw "Matched EventRecordID multiset differs for $($case.id)/$rule." }
        [ordered]@{rule=$rule;input=$file;input_sha256=$originalHash;rule_sha256=$repeat.RuleSHA256;events=$repeat.Events;matching_record_ids=$after}
    }
    [ordered]@{run_id=$case.id;final_batch=$out.name;rules=@($checks)}
}
$result = [ordered]@{dataset='test';baseline_equals_final=$true;freeze_sha256=$freezeHash;engine_sha256=$freeze.sha256.'vendor/Zircolite-4.7.1-windows-x64/Zircolite.exe';
    planned_runs=$planned.Count;registered_runs=$ledger.Count;verified_pairs=$ledger.Count*3;missing_runs=@($planned.run_id | Where-Object {$_ -cnotin $ledger.run_id});results=@($rows)}
$temporary = "$report.$([guid]::NewGuid().ToString('N')).tmp"
try {
    [IO.File]::WriteAllText($temporary, ($result | ConvertTo-Json -Depth 8), [Text.UTF8Encoding]::new($false))
    if ([IO.File]::Exists($report)) { [IO.File]::Replace($temporary,$report,[NullString]::Value) } else { [IO.File]::Move($temporary,$report) }
} finally { if ([IO.File]::Exists($temporary)) { [IO.File]::Delete($temporary) } }
Write-Host "$($result.verified_pairs) baseline/final pairs verified across $($result.registered_runs) registered runs. $report"
