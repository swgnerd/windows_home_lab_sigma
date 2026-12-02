# Validate both rows of the second original DesktopTest archive. Publish its B01 only.
[CmdletBinding()]
param([switch]$VerifyOnly)
$ErrorActionPreference = 'Stop'
$root = (Get-Item -LiteralPath (Join-Path $PSScriptRoot '../..')).FullName
$archive = Join-Path $root 'data/raw/transfer-train/workstation-DesktopTest-a9c7753ba53c4c69a2d4944760fe8144.zip'
$digest = '5BF1B630126F418CB02EEFE0193C6DC7F0C801E170A75929E571CEE209898279'
$freeze = Join-Path $root 'lab/freeze.json'
$freezeHash = '0347F4E6D19CB67DF518D01A16CA8A4FBD58AE1E8D5FF831FCCF7523B0A98686'
$importerKey = 'scripts/collect/Import-WorkstationWindows.ps1'
$importer = Join-Path $root $importerKey
if ((Get-FileHash -LiteralPath $freeze).Hash -cne $freezeHash -or
    (Get-Content -LiteralPath ($archive + '.sha256') -Raw).Trim() -ine $digest) { throw 'Unexpected freeze or archive digest.' }
$originalB02 = Get-Content -LiteralPath (Join-Path $root 'data/raw/desk-test-b02/analysis/comparison.json') -Raw -Encoding UTF8 | ConvertFrom-Json
$originalDigest = '200219BB99B51E3222B0E31633DAEC5C017B04541DE495D1D635244AB9B074A8'
$registered = @(Import-Csv -LiteralPath (Join-Path $root 'data/labels/runs.csv') | Where-Object run_id -ceq 'desk-test-b02')
if ($registered.Count -ne 1 -or $registered[0].execution_status -cne 'success' -or
    $registered[0].notes -notlike "*$originalDigest*" -or $originalB02.source_archive_sha256 -cne $originalDigest) {
    throw 'The earlier successful B02 is not registered with the expected evidence.'
}
$manifest = Get-Content -LiteralPath $freeze -Raw -Encoding UTF8 | ConvertFrom-Json
$bytes = [IO.File]::ReadAllBytes($importer)
$sha = [Security.Cryptography.SHA256]::Create()
try { $hash = [BitConverter]::ToString($sha.ComputeHash($bytes)).Replace('-','') }
finally { $sha.Dispose() }
if ($manifest.sha256.$importerKey -cne $hash) { throw 'The frozen importer bytes differ.' }
$source = [Text.Encoding]::UTF8.GetString($bytes).TrimStart([char]0xFEFF)
$anchor = '    if($VerifyOnly -or !$rows.Count){$rows;return}'
if ([regex]::Matches($source, [regex]::Escape($anchor)).Count -ne 1) { throw 'Expected a unique publication point.' }
$select = @'
    if (($rows.run_id -join ',') -cne 'desk-test-b01,desk-test-b02' -or
        @($rows | Where-Object execution_status -cne 'success').Count) { throw 'Both original observations must pass verification.' }
    $rows = @($rows | Where-Object run_id -ceq 'desk-test-b01')
'@
$tokens = $null
$errors = $null
$ast = [Management.Automation.Language.Parser]::ParseInput(
    $source.Replace($anchor, $select + [Environment]::NewLine + $anchor), $importer, [ref]$tokens, [ref]$errors)
if ($errors.Count) { throw $errors[0] }
& $ast.GetScriptBlock() -Archive $archive -ExpectedSHA256 $digest -FreezeFile $freeze -FreezeSHA256 $freezeHash -VerifyOnly:$VerifyOnly
