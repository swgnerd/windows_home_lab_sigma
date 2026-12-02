# Prepare the original tasks and desktop stages after a completed partial account capture.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidatePattern('^heldout-accounts-[a-f0-9]{32}\.zip$')][string]$AccountArchive,
    [Parameter(Mandatory)][ValidatePattern('^[A-Fa-f0-9]{64}$')][string]$AccountSHA256
)
$ErrorActionPreference = 'Stop'
$root = Split-Path (Split-Path $PSScriptRoot -Parent) -Parent
$manifestPath = Join-Path $root 'lab/freeze.json'
$manifest = Get-Content -LiteralPath $manifestPath -Raw -Encoding UTF8 | ConvertFrom-Json
$freezeHash = (Get-FileHash -LiteralPath $manifestPath).Hash
$frozenPath = Join-Path $root 'scripts/collect/Finish-LabTest.ps1'
if ((Get-FileHash -LiteralPath $frozenPath).Hash -cne $manifest.sha256.'scripts/collect/Finish-LabTest.ps1') {
    throw 'Source test wrapper differs from its frozen digest.'
}
$body = [IO.File]::ReadAllText($frozenPath)
function Replace-One([string]$old,[string]$new) {
    $index = $script:body.IndexOf($old,[StringComparison]::Ordinal)
    if ($index -lt 0 -or $script:body.IndexOf($old,$index+$old.Length,[StringComparison]::Ordinal) -ge 0) {
        throw "Expected one source location for $old"
    }
    $script:body = $script:body.Remove($index,$old.Length).Insert($index,$new)
}
Replace-One "param([Parameter(Mandatory)][ValidatePattern('^[A-Fa-f0-9]{64}$')][string]`$FreezeSHA256)" "param()`r`n`$FreezeSHA256 = '$freezeHash'"
# Validate only the two guest scripts eligible to run. Their bodies are unchanged.
$scriptCheck = @'
$captureSource = @{
    tasks = 'scripts/collect/Invoke-TaskSeries.ps1'
    desktop = 'scripts/collect/Invoke-WorkstationWindows.ps1'
}
$manifest = Get-Content -LiteralPath (Join-Path $lab 'freeze.json') -Raw -Encoding UTF8 | ConvertFrom-Json
$remainingStages = @($stages | Where-Object { $_.Key -in 'tasks','desktop' })
foreach ($stage in $remainingStages) {
    $key = $captureSource[$stage.Key]
    $expected = $manifest.sha256.$key
    if (!$expected -or (Get-FileHash -LiteralPath (Join-Path $lab $stage.File)).Hash -cne $expected) {
        throw "Guest collector differs from the freeze: $($stage.File)"
    }
'@
$guard = @'
    if (!(Get-CompletedStage ($stages | Where-Object Key -ceq 'ps'))) {
        throw 'The preceding PowerShell capture has no verified archive.'
    }
    $account = Join-Path $inbox '__PARENT_NAME__'
    $expected = '__PARENT_DIGEST__'
    if ((Get-Content -LiteralPath ($account+'.sha256') -Raw).Trim() -ine $expected -or
        (Get-FileHash -LiteralPath $account).Hash -cne $expected) { throw 'Account archive digest differs.' }
    $zip = [IO.Compression.ZipFile]::OpenRead($account)
    try {
        $summaries = @($zip.Entries | Where-Object FullName -ceq 'summary.json')
        if ($summaries.Count -ne 1) { throw 'Missing or ambiguous account summary.' }
        $reader = [IO.StreamReader]::new($summaries[0].Open())
        try { $accounts = $reader.ReadToEnd() | ConvertFrom-Json } finally { $reader.Dispose() }
    } finally { $zip.Dispose() }
    $expectedIds = ($stages | Where-Object Key -ceq 'accounts').Ids
    if ($accounts.dataset -cne 'test' -or $accounts.freeze_sha256 -ine $FreezeSHA256 -or
        ($accounts.runs.run_id -join ',') -cne ($expectedIds -join ',') -or
        @($accounts.runs | Where-Object { $_.status -cnotin 'collected','review' }).Count) {
        throw 'Unexpected held-out account summary.'
    }
    Write-Host 'PowerShell and account archives verified. Account rows marked review remain open.'
    foreach ($stage in $remainingStages) {
'@
Replace-One '    foreach ($stage in $stages) {' ($guard.Replace('__PARENT_NAME__',$AccountArchive).Replace('__PARENT_DIGEST__',$AccountSHA256.ToUpperInvariant()))
Replace-One 'foreach ($stage in $stages) {' $scriptCheck
Replace-One 'All four guest archives are ready for host import and rule replay.' 'Task and desktop archives are ready for host import and rule replay.'
$tokens = $null
$errors = $null
$null = [Management.Automation.Language.Parser]::ParseInput($body,[ref]$tokens,[ref]$errors)
if ($errors.Count) { throw $errors[0] }
$out = Join-Path $root 'data/raw/transfer-train/Finish-TestRemainder.ps1'
[IO.File]::WriteAllText($out,$body,[Text.UTF8Encoding]::new($true))
Get-FileHash -LiteralPath $out
