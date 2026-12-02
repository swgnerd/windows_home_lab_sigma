# Create the host manifest after train review. An existing manifest is always read-only.
[CmdletBinding(SupportsShouldProcess)]
param()
$ErrorActionPreference = 'Stop'
$root = Split-Path (Split-Path $PSScriptRoot -Parent) -Parent
$path = Join-Path $root 'lab/freeze.json'
$existing = [IO.File]::Exists($path)
$rows = @(Import-Csv -LiteralPath (Join-Path $root 'data/labels/runs.csv') -Encoding UTF8)
$raw = Join-Path $root 'data/raw'
if (!$existing) {
    # Recognize imports and transferred archives by name without opening test evidence.
    $names = @(Get-ChildItem -LiteralPath $raw -Name)
    foreach ($inbox in Get-ChildItem -LiteralPath $raw -Directory -Filter 'transfer*') {
        $names += @(Get-ChildItem -LiteralPath $inbox.FullName -Name)
    }
    $captures = @($names -match '^(?:(?:acc|desk|ps|task)-test-|(?:task-series-test|workstation-(?:DesktopTest|PowerShellTest)|heldout-accounts)-.*\.zip(?:\.sha256)?$)')
    if (@($rows | Where-Object dataset -eq 'test').Count -or $captures.Count) {
        throw 'Test observations already exist. A new pre-test freeze cannot be created.'
    }
}

$plan = Get-Content -LiteralPath (Join-Path $root 'data/labels/run-plan-v1.json') -Encoding UTF8 -Raw | ConvertFrom-Json
$planned = @(($plan.main_runs + $plan.supplementary_runs) | Where-Object dataset -ceq 'train')
$train = @($rows | Where-Object dataset -ceq 'train' | Sort-Object run_id)
$ids = @($train.run_id)
$expected = @($planned.run_id | Sort-Object)
$difference = @(Compare-Object -ReferenceObject $expected -DifferenceObject $ids -CaseSensitive)
if ($difference.Count -or !$train.Count) {
    throw "Every planned train action needs a recorded disposition. Check these train IDs: $($difference.InputObject -join ', ')."
}
foreach ($row in $train) {
    $case = $planned | Where-Object run_id -ceq $row.run_id
    if ($row.scenario_id -cne $case.scenario_id -or $row.label -cne $case.label -or
        $row.execution_status -cnotin 'success','failed','blocked' -or
        ($row.execution_status -cne 'success' -and [string]::IsNullOrWhiteSpace($row.notes))) {
        throw "Invalid train disposition: $($row.run_id)."
    }
}

# Bind the train rows without including future additions to the CSV from test.
$csvLines = @($train | ConvertTo-Csv -NoTypeInformation)
$bytes = [Text.Encoding]::UTF8.GetBytes(($csvLines -join "`n"))
$sha = [Security.Cryptography.SHA256]::Create()
try { $trainHash = [BitConverter]::ToString($sha.ComputeHash($bytes)).Replace('-','') }
finally { $sha.Dispose() }

$files = @(
    'data/labels/run-plan-v1.json','docs/adaptations.md','lab/atomic/scenarios.md','lab/atomic/task-series.md',
    'scripts/validate/check_labadmin_filter.py','rules/windows/adapted/win_security_user_creation_exclude_labadmin.yml',
    'reports/labadmin-filter/train-replay.json','reports/sqlite-fixtures.json','reports/sqlite-train.json',
    'lab/versions.json','lab/sysmon/sysmon.xml','lab/sigma-cli-requirements.txt',
    'scripts/setup/New-EvaluationFreeze.ps1','scripts/setup/New-AccountTestKit.ps1','data/raw/transfer-train/Run-AccountTest.ps1',
    'scripts/collect/Finish-LabTest.ps1','scripts/collect/Invoke-TaskSeries.ps1','scripts/collect/Invoke-WorkstationWindows.ps1',
    'scripts/collect/Invoke-AccountTestSuite.ps1','scripts/collect/Export-AccountObservation.ps1',
    'scripts/collect/Import-HeldoutAccounts.ps1','scripts/collect/Import-TaskSeries.ps1','scripts/collect/Import-WorkstationWindows.ps1',
    'scripts/collect/Export-RegisteredTrainJsonl.ps1','scripts/validate/check_train_sqlite.py','scripts/validate/check_sqlite_fixtures.py',
    'scripts/validate/Measure-LabRuns.ps1','scripts/validate/Measure-TrainArchives.ps1','scripts/validate/Test-AccountObservation.ps1',
    'pipelines/ACCOUNT-01.sql','pipelines/PS-01.sql','pipelines/TASK-01.sql',
    'vendor/Zircolite-4.7.1-windows-x64/Zircolite.exe','vendor/Zircolite-4.7.1-windows-x64/config/config.yaml'
)
foreach ($rule in 'win_security_user_creation','proc_creation_win_powershell_base64_encoded_cmd','proc_creation_win_schtasks_creation') {
    $files += "rules/windows/upstream/$rule.yml", "rules/windows/upstream/$rule.metadata.json"
}
foreach ($entry in $train | Where-Object execution_status -ceq 'success') {
    $files += "data/raw/$($entry.run_id)/analysis/comparison.json"
}
foreach ($relative in 'vendor/Zircolite-4.7.1-windows-x64/config/transforms','vendor/Zircolite-4.7.1-windows-x64/_internal') {
    foreach ($file in Get-ChildItem -LiteralPath (Join-Path $root $relative) -File -Recurse) {
        $files += $file.FullName.Substring($root.Length + 1).Replace('\','/')
    }
}
$hashes = [ordered]@{}
foreach ($name in ($files | Sort-Object -Unique)) {
    $hashes[$name] = (Get-FileHash -LiteralPath (Join-Path $root $name) -Algorithm SHA256).Hash
}

if ($existing) {
    $prior = Get-Content -LiteralPath $path -Encoding UTF8 -Raw | ConvertFrom-Json
    if ($prior.schema_version -ne 2 -or $prior.baseline_equals_final -ne $true -or
        $prior.train_rows_sha256 -cne $trainHash -or ($ids -join ',') -cne ($prior.registered_train -join ',')) {
        throw 'The existing manifest has a different schema or train record. It was preserved.'
    }
    if (@($prior.sha256.PSObject.Properties).Count -ne $hashes.Count) { throw 'The frozen dependency list differs.' }
    foreach ($name in $hashes.Keys) {
        if ($prior.sha256.$name -cne $hashes[$name]) { throw "Frozen file differs: $name" }
    }
} elseif ($PSCmdlet.ShouldProcess($path,'Create the pre-test evaluation manifest')) {
    $manifest = [ordered]@{schema_version=2; created_utc=[datetime]::UtcNow.ToString('o'); baseline_equals_final=$true
        registered_train=$ids; train_rows_sha256=$trainHash; sha256=$hashes}
    $tmp = $path + '.' + [guid]::NewGuid().ToString('N') + '.tmp'
    try {
        [IO.File]::WriteAllText($tmp, ($manifest | ConvertTo-Json -Depth 5), [Text.UTF8Encoding]::new($false))
        [IO.File]::Move($tmp,$path)
    } finally { if ([IO.File]::Exists($tmp)) { [IO.File]::Delete($tmp) } }
} else { return }
Get-FileHash -LiteralPath $path -Algorithm SHA256
