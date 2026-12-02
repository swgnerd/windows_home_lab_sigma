# Host-side replay of saved EVTX files. MatchCount includes every match in the input file.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateNotNullOrEmpty()][string[]]$RunId,
    [string]$EvidenceRoot,
    [string]$OutputRoot,
    [ValidateSet('train','test')][string]$Dataset='train',
    [string]$FreezeFile,
    [ValidatePattern('^[0-9a-fA-F]{64}$')][string]$FreezeSHA256,
    [switch]$UseSecurityReference,
    [switch]$AllowPartial,
    [switch]$PassThru
)
$ErrorActionPreference = 'Stop'
$project = Split-Path (Split-Path $PSScriptRoot -Parent) -Parent
if (!$EvidenceRoot) { $EvidenceRoot = Join-Path $project 'data/raw' }
if (!$OutputRoot) { $OutputRoot = Join-Path $project 'data/normalized/baseline-batches' }
$root = Get-Item -LiteralPath $EvidenceRoot
if (!$root.PSIsContainer) { throw "Expected an evidence directory: $EvidenceRoot" }
$output = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputRoot)
$plan = Get-Content -LiteralPath (Join-Path $project 'data/labels/run-plan-v1.json') -Encoding UTF8 -Raw | ConvertFrom-Json
$allowed = @(($plan.main_runs + $plan.supplementary_runs) | Where-Object dataset -eq $Dataset | ForEach-Object { $_.run_id })
if ($Dataset -eq 'test' -and (!$FreezeFile -or !$FreezeSHA256 -or (Get-FileHash -LiteralPath $FreezeFile).Hash -ine $FreezeSHA256)) {
    throw 'Held-out evaluation requires its frozen configuration and recorded SHA-256.'
}
$engine = Get-Item -LiteralPath (Join-Path $project 'vendor/Zircolite-4.7.1-windows-x64/Zircolite.exe')
if ((Get-FileHash -LiteralPath $engine.FullName).Hash -ine '9AEA8D4ABBAAF2698117116FF684E74889F274AFCE7086F87C05E89700973610') { throw 'Unexpected engine hash.' }
$rules = [ordered]@{
    'ACCOUNT-01' = 'win_security_user_creation'
    'PS-01' = 'proc_creation_win_powershell_base64_encoded_cmd'
    'TASK-01' = 'proc_creation_win_schtasks_creation'
}
$batch = [IO.Directory]::CreateDirectory((Join-Path $output ('batch-' + [guid]::NewGuid().ToString('N')))).FullName
$rows = @()
$rejected = @()
foreach ($id in ($RunId | Select-Object -Unique)) {
    if ($id -cnotin $allowed) { $rejected += $id; Write-Warning "Not a preregistered $Dataset run: $id"; continue }
    $runOutput = [IO.Directory]::CreateDirectory((Join-Path $batch $id)).FullName
    foreach ($group in $rules.Keys) {
        $isSecurity = $group -eq 'ACCOUNT-01'
        $file = if ($isSecurity) { 'security.evtx' } else { 'sysmon.evtx' }
        if ($isSecurity -and $UseSecurityReference) { $file = 'security-with-reference.evtx' }
        $inputPath = Join-Path $root.FullName "$id/export/$file"
        $prefix = Join-Path $runOutput $group
        $row = [ordered]@{ RunId=$id; Rule=$group; RuleSHA256=$null; Input=$inputPath; InputSHA256=$null
            Status='ERROR'; Events=$null; MatchCount=$null; ResultPrefix=$prefix; Detail='' }
        $stream = $null
        try {
            $base = Join-Path $project ("rules/windows/upstream/" + $rules[$group])
            $meta = Get-Content -LiteralPath "$base.metadata.json" -Raw -Encoding UTF8 | ConvertFrom-Json
            $row.RuleSHA256 = (Get-FileHash -LiteralPath "$base.yml" -Algorithm SHA256).Hash
            if ($meta.rule_id -ne $plan.rules.$group -or $meta.source_commit -ne $plan.rule_source_commit -or
                $meta.sha256 -ne $row.RuleSHA256) { throw 'Rule ID, source commit or SHA-256 differs from the registered baseline.' }
            # Keep the input read-only for the duration of this measurement, including the engine's own read.
            $stream = [IO.File]::OpenRead($inputPath)
            $row.InputSHA256 = (Get-FileHash -InputStream $stream -Algorithm SHA256).Hash
            $stream.Position = 0
            $magic = New-Object byte[] 8
            if ($stream.Length -lt 4096 -or $stream.Read($magic, 0, 8) -ne 8 -or
                [BitConverter]::ToString($magic) -ne '45-6C-66-46-69-6C-65-00') { throw "Invalid EVTX header or truncated file: $file" }
            $argsList = @('--events', $inputPath, '--ruleset', "$base.yml")
            if (!$isSecurity) { $argsList += @('-p','sysmon') }
            $argsList += @('-p','windows-logsources','--no-event-filter','--rule-prefilter','off','--strict',
                '-o',"$prefix.json",'-l',"$prefix.log",'--performance-json',"$prefix-performance.json")
            & $engine.FullName @argsList | Out-Null
            if ($LASTEXITCODE -ne 0) { throw "Zircolite exit $LASTEXITCODE. See $prefix.log" }
            $perf = Get-Content -LiteralPath "$prefix-performance.json" -Raw -Encoding UTF8 | ConvertFrom-Json
            $stats = @($perf.files)
            if ($perf.schema_version -ne 1 -or $perf.status -ne 'complete' -or $perf.settings.rule_prefilter -ne 'off' -or
                $stats.Count -ne 1 -or $stats[0].status -ne 'complete' -or @($stats[0].sources).Count -ne 1 -or
                $stats[0].sources[0] -ine $inputPath -or $null -eq $stats[0].events -or $stats[0].events -lt 0 -or
                $perf.events -ne $stats[0].events -or $stats[0].pruned_rules -notin 0,1 -or
                $null -eq $stats[0].rule_errors -or @($stats[0].rule_errors.PSObject.Properties).Count) {
                throw "Missing, inconsistent or incomplete engine statistics. See $prefix-performance.json"
            }
            $row.Events = $stats[0].events
            $raw = (Get-Content -LiteralPath "$prefix.json" -Raw -Encoding UTF8).Trim()
            if (!$raw.StartsWith('[') -or !$raw.EndsWith(']')) { throw 'Expected a detection JSON array.' }
            $n = 0
            if ($raw -notmatch '^\[\s*\]$') {
                $groups = @(ConvertFrom-Json -InputObject $raw)
                if ($groups.Count -ne 1 -or $groups[0].id -ne $meta.rule_id) { throw 'Unexpected rule identity in detections.' }
                $hits = @($groups[0].matches)
                $n = $hits.Count
                $hitChannel = if ($isSecurity) { 'Security' } else { 'Microsoft-Windows-Sysmon/Operational' }
                $hitEvent = if ($isSecurity) { 4720 } else { 1 }
                if (!$n -or $groups[0].count -ne $n -or $stats[0].pruned_rules -or $n -gt $row.Events -or
                    @($hits | Where-Object { $_.Channel -ine $hitChannel -or $_.EventID -ne $hitEvent -or [long]$_.EventRecordID -le 0 }).Count) {
                    throw 'Detection count or matched channel/event differs from engine output or baseline.'
                }
            }
            if (!$row.Events) { $row.Status = 'NO_EVENTS_PROCESSED'; $row.Detail = 'The engine decoded no events.' }
            elseif ($stats[0].pruned_rules) { $row.Status = 'CENSUS_SKIPPED'; $row.Detail = 'Rule skipped by event census.' }
            else {
                $row.Status = if ($n) { 'MATCHES' } else { 'NO_MATCH' }
                $row.MatchCount = $n
            }
        } catch {
            $row.Detail = $_.Exception.Message
            Write-Warning "$id/$group - $($row.Detail)"
        } finally { if ($stream) { $stream.Dispose() } }
        $rows += [pscustomobject]$row
    }
}
$summary = Join-Path $batch 'summary.json'
[ordered]@{ dataset=$Dataset; rule_source_commit=$plan.rule_source_commit; engine_sha256=(Get-FileHash -LiteralPath $engine.FullName).Hash
    rejected_run_ids=$rejected; results=$rows } | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $summary -Encoding UTF8
$rows | Format-Table RunId,Rule,Status,Events,MatchCount -AutoSize | Out-Host
Write-Host "Summary: $summary"
if (!$AllowPartial -and ($rejected.Count -or @($rows | Where-Object Status -in 'ERROR','NO_EVENTS_PROCESSED').Count)) {
    throw "Some inputs require review. See $summary"
}
if ($PassThru) { $summary }
