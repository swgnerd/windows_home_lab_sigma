# Run in the guest with the same collector, three-rule check and packer as a single run.
[CmdletBinding()]
param(
    [scriptblock]$Runner = { param($RunId) & (Join-Path $batchScriptDirectory 'Invoke-TrainRun.ps1') -RunId $RunId },
    [hashtable]$Stages
)
$ErrorActionPreference = 'Stop'
$batchScriptDirectory = $PSScriptRoot
$labRoot = 'C:\Lab'
if ($env:COMPUTERNAME -ine 'WIN-DETECT-LAB' -or $PSVersionTable.PSVersion.ToString(2) -ne '5.1' -or
    ![Environment]::Is64BitProcess -or !([Security.Principal.WindowsPrincipal]::new(
        [Security.Principal.WindowsIdentity]::GetCurrent())).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Open elevated 64-bit Windows PowerShell 5.1 in WIN-DETECT-LAB.'
}
if (!(Get-Command Get-LocalCalculationProfile -CommandType Function -ErrorAction SilentlyContinue)) {
    . (Join-Path $batchScriptDirectory 'LocalCalculationProfiles.ps1')
}

function Save-BatchSummary {
    $json = $batch | ConvertTo-Json -Depth 7
    foreach ($target in $batch.summary, $latest) {
        $temp = "$target.$([guid]::NewGuid().ToString('N')).tmp"
        try {
            [IO.File]::WriteAllText($temp, $json, [Text.UTF8Encoding]::new($true))
            if ([IO.File]::Exists($target)) {
                [IO.File]::Replace($temp, $target, [NullString]::Value)
            } else { [IO.File]::Move($temp, $target) }
        } finally { [IO.File]::Delete($temp) }
    }
}

function Get-PackagedComparison($path) {
    $zip = [IO.Compression.ZipFile]::OpenRead($path)
    try {
        $entry = $zip.GetEntry('analysis/comparison.json')
        if (!$entry) { throw 'Missing analysis/comparison.json in ZIP.' }
        $reader = [IO.StreamReader]::new($entry.Open())
        try { $reader.ReadToEnd() | ConvertFrom-Json } finally { $reader.Dispose() }
    } finally { $zip.Dispose() }
}

function Set-ReportedRules($row, $comparison) {
    if ($comparison.run_id -cne $row.run_id -or $comparison.label -cne $row.label -or
        $comparison.dataset -cne 'train' -or @($comparison.results).Count -ne 3) {
        throw 'Unexpected run, label, dataset or number of rule results in comparison.json.'
    }
    $row.source_sysmon_record = $comparison.source_sysmon_record
    $row.source_process_id = $comparison.source_process_id
    $row.rules = @(foreach ($rule in 'ACCOUNT-01','PS-01','TASK-01') {
        $matching = @($comparison.results | Where-Object Rule -CEQ $rule)
        if ($matching.Count -ne 1) { throw "Expected exactly one result for $rule." }
        $result = $matching[0]
        if ($result.Status -in 'PASS','MISS','ALERT') {
            $expected = [int]($rule -eq 'PS-01')
            if ($null -eq $result.TargetHits -or $result.TargetHits -lt 0 -or $null -eq $result.OtherHits -or
                $result.OtherHits -lt 0 -or $null -eq $result.ReferenceHits -or $result.ReferenceHits -lt 0 -or
                $result.ProcessedEvents -le 0 -or ($result.Status -eq 'PASS' -and $result.TargetHits -ne $expected)) {
                throw "Inconsistent counts for $rule in comparison.json."
            }
        }
        [pscustomobject]@{
            rule=$rule; status=$result.Status; target_hits=$result.TargetHits; other_hits=$result.OtherHits
            reference_hits=$result.ReferenceHits; processed_events=$result.ProcessedEvents; note=$result.Note
        }
    })
}

Add-Type -AssemblyName System.IO.Compression.FileSystem
$runIds = 'ps-train-a01','ps-train-a02','ps-train-a03','ps-train-b01','ps-train-b02'
$mutex = [Threading.Mutex]::new($false, 'Global\WinDetectLabTrainRun')
$locked = $false
try {
    try { $locked = $mutex.WaitOne(0) } catch [Threading.AbandonedMutexException] { $locked = $true }
    if (!$locked) { throw 'Another run is active. Wait for it to finish.' }
    $directory = [IO.Directory]::CreateDirectory((Join-Path $labRoot 'results\ps-calculations')).FullName
    $latest = Join-Path $directory 'latest.json'
    $id = [guid]::NewGuid().ToString('N')
    $batch = [ordered]@{
        schema_version=1; batch_id=$id; status='running'; started_utc=[datetime]::UtcNow.ToString('o'); finished_utc=$null
        summary=(Join-Path $directory "batch-$id.json")
        runs=@(foreach ($runId in $runIds) {
            $profile = Get-LocalCalculationProfile -RunId $runId
            [pscustomobject]@{run_id=$runId; label=$profile.Label; status='pending'; archive=$null; sha256=$null
                comparison=$null; source_sysmon_record=$null; source_process_id=$null; rules=@(); error=$null}
        })
    }
    Save-BatchSummary
    foreach ($row in $batch.runs) {
        $global:PsPlainComparisonPath = $null
        $row.status = 'running'
        Save-BatchSummary
        Write-Host "Running $($row.run_id)"
        try {
            $runnerArgs = @{RunId=$row.run_id}
            if ($Stages) { $runnerArgs.Stages = $Stages }
            & $Runner @runnerArgs | Out-Host
            $receiptPath = Join-Path $labRoot "evidence\$($row.run_id)\transfer.json"
            $receipt = Get-Content -LiteralPath $receiptPath -Raw -Encoding UTF8 | ConvertFrom-Json
            if ($receipt.run_id -cne $row.run_id -or !$receipt.archive -or $receipt.sha256 -notmatch '^[0-9a-f]{64}$') {
                throw "Invalid transfer receipt: $receiptPath"
            }
            $row.archive = $receipt.archive
            $row.sha256 = $receipt.sha256
            $row.comparison = $receipt.comparison
            Set-ReportedRules $row (Get-PackagedComparison $row.archive)
            if (@($row.rules | Where-Object status -notin 'PASS','MISS','ALERT').Count) { $row.status = 'review' }
            elseif (@($row.rules | Where-Object status -ne 'PASS').Count) { $row.status = 'unexpected' }
            else { $row.status = 'complete' }
        } catch {
            $row.status = 'error'
            $row.error = $_.Exception.Message
            if (!$row.comparison -and $global:PsPlainComparisonPath) {
                $row.comparison = $global:PsPlainComparisonPath
                try { Set-ReportedRules $row (Get-Content -LiteralPath $row.comparison -Raw -Encoding UTF8 | ConvertFrom-Json) }
                catch { $row.error += " / $($_.Exception.Message)" }
            }
            Write-Warning "$($row.run_id): $($row.error)"
        }
        Save-BatchSummary
    }
    $batch.status = if (@($batch.runs | Where-Object status -notin 'complete','unexpected').Count) { 'partial' } else { 'complete' }
    $batch.finished_utc = [datetime]::UtcNow.ToString('o')
    Save-BatchSummary
    $table = foreach ($row in $batch.runs) {
        $line = [ordered]@{Run=$row.run_id; Label=$row.label; Status=$row.status}
        foreach ($rule in 'ACCOUNT-01','PS-01','TASK-01') {
            $entry = $row.rules | Where-Object rule -eq $rule
            $line[$rule] = if ($entry) { "$($entry.status) $($entry.target_hits)" } else { '?' }
        }
        [pscustomobject]$line
    }
    $table | Format-Table -AutoSize | Out-Host
    Write-Host "Summary: $latest"
    if ($batch.status -ne 'complete') { throw "Batch needs review. See $latest" }
} finally {
    if ($locked) { $mutex.ReleaseMutex() }
    $mutex.Dispose()
}
