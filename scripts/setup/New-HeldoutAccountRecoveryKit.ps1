# Build a capture-only retry from the immutable guest collector. The source reference
# is the host-verified archive or file manifest of the original, possibly partial tree.
[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
$root = Split-Path (Split-Path $PSScriptRoot -Parent) -Parent
$transfer = Join-Path $root 'data/raw/transfer-train'
$original = Join-Path $transfer 'Run-AccountTest.ps1'
$freeze = Get-Content -LiteralPath (Join-Path $root 'lab/freeze.json') -Raw -Encoding UTF8 | ConvertFrom-Json
$expectedKit = $freeze.sha256.'data/raw/transfer-train/Run-AccountTest.ps1'
if (!$expectedKit -or (Get-FileHash -LiteralPath $original).Hash -cne $expectedKit) {
    throw 'Original guest account collector differs from the freeze.'
}
$body = [IO.File]::ReadAllText($original)

function Replace-One([string]$text, [string]$old, [string]$new) {
    $at = $text.IndexOf($old, [StringComparison]::Ordinal)
    if ($at -lt 0 -or $text.IndexOf($old, $at + $old.Length, [StringComparison]::Ordinal) -ge 0) {
        throw "Expected exactly one source location for: $old"
    }
    return $text.Remove($at, $old.Length).Insert($at, $new)
}

$parameters = @'
param(
    [Parameter(Mandatory)][ValidatePattern('^[A-Fa-f0-9]{64}$')][string]$FreezeSHA256,
    [Parameter(Mandatory)][string]$SourceArtifact,
    [Parameter(Mandatory)][ValidatePattern('^[A-Fa-f0-9]{64}$')][string]$SourceSHA256,
    [Parameter(Mandatory)][string]$RunIds,
    [ValidatePattern('^[a-f0-9]{32}$')][string]$AttemptId=[guid]::NewGuid().ToString('N')
)
'@
$body = Replace-One $body "param([Parameter(Mandatory)][ValidatePattern('^[A-Fa-f0-9]{64}$')][string]`$FreezeSHA256)" $parameters
$preflight = @'
    $selected = @(($RunIds -split ',') | ForEach-Object { $_.Trim() })
    $cases = @(Get-HeldoutAccountCases)
    if (@($selected | Sort-Object -Unique).Count -ne $selected.Count -or
        @($selected | Where-Object { $_ -cnotin $cases.run_id }).Count) {
        throw 'Specify distinct held-out account run IDs separated by commas.'
    }
    $originalRoot = Join-Path 'C:\Lab\evidence' ('account-test-' + $FreezeSHA256.Substring(0,12))
    $out = Join-Path 'C:\Lab\evidence' ('account-recovery-' + $AttemptId)
'@
$body = Replace-One $body '    $out=[IO.Directory]::CreateDirectory((''C:\Lab\evidence\account-test-''+$FreezeSHA256.Substring(0,12))).FullName' $preflight
$body = Replace-One $body '        foreach ($c in Get-HeldoutAccountCases) {' @'
        $provenance = [ordered]@{attempt_id=$AttemptId; source_artifact=$SourceArtifact
            source_sha256=$SourceSHA256.ToUpperInvariant(); freeze_sha256=$FreezeSHA256.ToUpperInvariant()
            selected_runs=$selected; recovery_script_sha256=(Get-FileHash -LiteralPath $PSCommandPath).Hash}
        $receipt = Join-Path $out 'recovery.json'
        if (Test-Path -LiteralPath $out) {
            $prior = Get-Content -LiteralPath $receipt -Raw -Encoding UTF8 | ConvertFrom-Json
            foreach ($key in $provenance.Keys) {
                if (($prior.$key -join ',') -cne ($provenance[$key] -join ',')) {
                    throw "The existing attempt has different provenance: $key"
                }
            }
        } else {
            [void][IO.Directory]::CreateDirectory($out)
            $provenance.prepared_utc = [datetime]::UtcNow.ToString('o')
            Save-AccountTestFile $receipt $provenance
        }
        Write-Host "Recovery attempt: $AttemptId"
        $cases = @($cases | Where-Object { $_.run_id -cin $selected })
        foreach ($c in $cases) {
'@
# Preserve the pinned absolute -File command line for the two script-file cases.
$body = Replace-One $body '$a.script_path=Join-Path $dir ''Create-DisabledFixture.ps1''' '$a.script_path=Join-Path (Join-Path $originalRoot $c.run_id) ''Create-DisabledFixture.ps1'''
$body = Replace-One $body '                            [IO.File]::WriteAllText($a.script_path,$a.test_script,[Text.UTF8Encoding]::new($true))' @'
                            if (![IO.File]::Exists($a.script_path)) { throw 'The frozen-path fixture is missing.' }
                            $copy = Join-Path $dir 'Create-DisabledFixture.ps1'
                            [IO.File]::WriteAllText($copy,$a.test_script,[Text.UTF8Encoding]::new($true))
                            if ((Get-FileHash -LiteralPath $copy).Hash -cne (Get-FileHash -LiteralPath $a.script_path).Hash) {
                                throw 'The frozen-path fixture differs from the passport.'
                            }
'@
# WinPS Get-Content attaches provider metadata to each line. Keep its ANSI/BOM decoding
# while passing ordinary System.String values to ConvertTo-Json and to the original checks.
$body = Replace-One $body '$a.stdout=@(Get-Content -LiteralPath $argsList.RedirectStandardOutput)' '$a.stdout=[IO.File]::ReadAllLines($argsList.RedirectStandardOutput,[Text.Encoding]::Default)'
$body = Replace-One $body '[$($rows.Count+1)/9]' '[$($rows.Count+1)/$($cases.Count)]'
$body = Replace-One $body "('heldout-accounts-'+[guid]::NewGuid().ToString('N')+'.zip')" "('heldout-recovery-'+[guid]::NewGuid().ToString('N')+'.zip')"
$errors = $null
$tokens = $null
$null = [Management.Automation.Language.Parser]::ParseInput($body,[ref]$tokens,[ref]$errors)
if ($errors.Count) { throw $errors[0] }
$destination = Join-Path $transfer 'Run-AccountTestRecovery.ps1'
[IO.File]::WriteAllText($destination,$body,[Text.UTF8Encoding]::new($true))
Get-FileHash -LiteralPath $destination -Algorithm SHA256
