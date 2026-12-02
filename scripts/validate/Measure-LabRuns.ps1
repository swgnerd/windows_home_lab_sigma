# Summarize the registered main runs of one dataset using their verified baseline comparisons.
[CmdletBinding()]
param(
    [ValidateSet('train','test')][string]$Dataset = 'train',
    [string]$ProjectRoot = (Split-Path (Split-Path $PSScriptRoot -Parent) -Parent),
    [switch]$RequireStoredBlankGuiFullName
)
$ErrorActionPreference = 'Stop'
if ($RequireStoredBlankGuiFullName -and $Dataset -ne 'train') {throw 'This historical sensitivity check applies to train GUI creation only.'}
$plan = Get-Content -LiteralPath (Join-Path $ProjectRoot 'data/labels/run-plan-v1.json') -Encoding UTF8 -Raw | ConvertFrom-Json
$planned = @($plan.main_runs | Where-Object dataset -ceq $Dataset)
$ledger = @(Import-Csv -LiteralPath (Join-Path $ProjectRoot 'data/labels/runs.csv') -Encoding UTF8 | Where-Object dataset -ceq $Dataset)
if (@($ledger | Group-Object run_id | Where-Object Count -gt 1).Count) { throw 'Duplicate run ID in ledger.' }
$ruleIds = @('ACCOUNT-01','PS-01','TASK-01')
$hashes = @{}
$upstream = Join-Path $ProjectRoot 'rules/windows/upstream'
foreach ($file in Get-ChildItem -LiteralPath $upstream -Filter '*.metadata.json') {
    $meta = Get-Content -LiteralPath $file.FullName -Encoding UTF8 -Raw | ConvertFrom-Json
    foreach ($rule in $ruleIds) {
        if ($meta.rule_id -cne $plan.rules.$rule) { continue }
        $yaml = Join-Path $upstream ($file.Name.Replace('.metadata.json','.yml'))
        $digest = (Get-FileHash -LiteralPath $yaml -Algorithm SHA256).Hash
        if ($hashes.ContainsKey($rule) -or $meta.source_commit -ine $plan.rule_source_commit -or $digest -ine $meta.sha256) {
            throw "Ambiguous or changed upstream rule $rule."
        }
        $hashes[$rule] = $digest
    }
}
if ($hashes.Count -ne $ruleIds.Count) { throw 'Missing pinned upstream rule.' }
$assessed = @()
$excluded = @()
foreach ($entry in $ledger) {
    if ($entry.run_id -cin @($plan.supplementary_runs.run_id)) { continue }
    $id = $entry.run_id
    $case = @($planned | Where-Object run_id -ceq $id)
    if ($case.Count -ne 1 -or $case[0].label -cne $entry.label -or $case[0].scenario_id -cne $entry.scenario_id) {
        throw "Ledger and plan differ for $id."
    }
    if ($entry.execution_status -cne 'success') {
        $excluded += [pscustomobject]@{run_id=$id; status=$entry.execution_status}
        continue
    }
    if ($RequireStoredBlankGuiFullName -and $id -in 'acc-train-a02','acc-train-b02') {
        $action = Get-Content -LiteralPath (Join-Path $ProjectRoot "data/raw/$id/action.json") -Encoding UTF8 -Raw | ConvertFrom-Json
        if ($action.run_id -cne $id -or $action.method -cne 'gui-create' -or !$action.PSObject.Properties['after_full_name']) {
            throw "Missing original GUI creation observation for $id."
        }
        if (![string]::IsNullOrEmpty([string]$action.after_full_name)) {
            $excluded += [pscustomobject]@{run_id=$id; status='stored_full_name_nonempty'}
            continue
        }
    }
    $path = Join-Path $ProjectRoot "data/raw/$id/analysis/comparison.json"
    $cmp = Get-Content -LiteralPath $path -Raw -Encoding UTF8 | ConvertFrom-Json
    if ($entry.rule_version -ine $plan.rule_source_commit -or $cmp.run_id -cne $id -or $cmp.label -cne $entry.label -or
        $cmp.dataset -cne $Dataset -or @($cmp.results).Count -ne $ruleIds.Count) {
        throw "Wrong comparison identity or version for $id."
    }
    $perRule = @{}
    foreach ($r in $cmp.results) {
        if ($perRule.ContainsKey($r.Rule) -or $r.Rule -cnotin $ruleIds -or $hashes[$r.Rule] -ine $r.RuleSHA256 -or
            $r.Status -cnotin 'PASS','MISS','ALERT') { throw "Invalid rule result in $id." }
        foreach ($field in 'TargetHits','OtherHits','ReferenceHits') {
            if ($null -eq $r.$field -or [string]$r.$field -notmatch '^\d+$') { throw "Invalid $field in $id/$($r.Rule)." }
        }
        $perRule[$r.Rule] = $r
    }
    $assessed += [pscustomobject]@{id=$id; group=$entry.scenario_id; label=$entry.label; hits=$perRule}
}
function Format-Rate([int]$numerator, [int]$denominator) {
    if ($denominator) { return [math]::Round(100.0 * $numerator / $denominator, 2) }
    return $null
}
$benign = @($assessed | Where-Object label -ceq 'benign')
$attacks = @($assessed | Where-Object label -ceq 'attack')
$metrics = @(foreach ($rule in $ruleIds) {
    $ownAttacks = @($attacks | Where-Object group -ceq $rule)
    $detected = @($ownAttacks | Where-Object { $_.hits[$rule].TargetHits -gt 0 }).Count
    $fp = @($benign | Where-Object { $_.hits[$rule].TargetHits -gt 0 }).Count
    $counts = @($assessed | ForEach-Object { $_.hits[$rule] })
    $targetAlerts = [long](($counts | Measure-Object TargetHits -Sum).Sum)
    $otherAlerts = [long](($counts | Measure-Object OtherHits -Sum).Sum)
    [pscustomobject]@{
        rule=$rule; attack_detected=$detected; attack_assessed=$ownAttacks.Count; recall_pct=(Format-Rate $detected $ownAttacks.Count)
        fp_runs=$fp; benign_assessed=$benign.Count; fp_pct=(Format-Rate $fp $benign.Count)
        alerts=$targetAlerts + $otherAlerts; target_alerts=$targetAlerts; other_alerts=$otherAlerts
        reference_hits=[long](($counts | Measure-Object ReferenceHits -Sum).Sum)
    }
})
$byGroup = @(foreach ($group in ($planned.scenario_id | Sort-Object -Unique)) {
    $subset = @($benign | Where-Object group -ceq $group)
    $row = [ordered]@{group=$group; planned=@($planned | Where-Object scenario_id -ceq $group).Count
        assessed=@($assessed | Where-Object group -ceq $group).Count; benign_assessed=$subset.Count}
    foreach ($rule in $ruleIds) { $row[$rule]=@($subset | Where-Object { $_.hits[$rule].TargetHits -gt 0 }).Count }
    [pscustomobject]$row
})
$anyFp = @($benign | Where-Object { @($_.hits.Values | Where-Object TargetHits -gt 0).Count -gt 0 }).Count
$detectedAttacks = @($attacks | Where-Object { $_.hits[$_.group].TargetHits -gt 0 }).Count
$testedGroups = @($metrics | Where-Object attack_assessed -gt 0)
$coveredGroups = @($testedGroups | Where-Object attack_detected -gt 0)
[pscustomobject]@{
    dataset=$Dataset; rule_commit=$plan.rule_source_commit; planned=$planned.Count; assessed=$assessed.Count
    excluded=$excluded; unregistered=@($planned.run_id | Where-Object { $_ -cnotin @($ledger.run_id) })
    metrics=$metrics; benign_by_group=$byGroup
    family_coverage=[pscustomobject]@{detected=$coveredGroups.Count; assessed=$testedGroups.Count; percent=(Format-Rate $coveredGroups.Count $testedGroups.Count)}
    run_recall=[pscustomobject]@{detected=$detectedAttacks; assessed=$attacks.Count; percent=(Format-Rate $detectedAttacks $attacks.Count)}
    any_rule_fp=[pscustomobject]@{flagged=$anyFp; assessed=$benign.Count; percent=(Format-Rate $anyFp $benign.Count)}
}
