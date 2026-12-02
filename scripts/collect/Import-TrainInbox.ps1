# On the host, import the ZIP/.zip.sha256 pairs copied from C:\Lab\transfer.
# -WhatIf verifies the transfer only. -ExpectedSHA256 also checks the VM console digest for a single ZIP.
[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory)][string]$Inbox,
    [ValidatePattern('^[a-fA-F0-9]{64}$')][string]$ExpectedSHA256
)

$ErrorActionPreference = 'Stop'
$folder = Get-Item -LiteralPath $Inbox
if (!$folder.PSIsContainer) { throw "Expected an inbox directory: $Inbox" }
$archives = @(Get-ChildItem -LiteralPath $folder.FullName -File -Filter '*.zip' | Sort-Object Name)
$receipts = @(Get-ChildItem -LiteralPath $folder.FullName -File -Filter '*.zip.sha256')
if (!$archives.Count -and !$receipts.Count) { throw "No ZIP or .zip.sha256 files in $($folder.FullName)." }
if ($ExpectedSHA256 -and $archives.Count -ne 1) { throw '-ExpectedSHA256 requires exactly one ZIP in the inbox.' }

$importer = Join-Path $PSScriptRoot 'Import-PsTrainB03.ps1'
$project = Split-Path (Split-Path $PSScriptRoot -Parent) -Parent
$verified = 0
$withFindings = 0
$transferOnly = 0
$needsReview = 0
$failed = 0
foreach ($receipt in $receipts) {
    if (!(Test-Path -LiteralPath (Join-Path $folder.FullName $receipt.BaseName) -PathType Leaf)) {
        $failed++
        Write-Warning "$($receipt.Name): ZIP missing. Copy the matching ZIP and retry."
        [pscustomobject]@{ File=$receipt.Name; Status='Failed'; Detail='ZIP missing. Copy the matching ZIP and retry.' }
    }
}
foreach ($archive in $archives) {
    try {
        if ($archive.Name -notmatch '^(ps-train-(?:a0[1-3]|b0[1-6]))-[a-f0-9]{32}\.zip$') {
            throw 'Unsupported archive. Expected a published PowerShell train ZIP (A01-A03 or B01-B06).'
        }
        $runId = $Matches[1].ToLowerInvariant()
        $sidecar = "$($archive.FullName).sha256"
        if (!(Test-Path -LiteralPath $sidecar -PathType Leaf)) { throw 'Missing .zip.sha256. Copy it from the VM and retry.' }
        $declared = [IO.File]::ReadAllText($sidecar).Trim()
        if ($declared -notmatch '^[a-f0-9]{64}$') { throw 'Expected a single SHA-256 in .zip.sha256.' }
        $stream = [IO.File]::OpenRead($archive.FullName)
        try { $actual = (Get-FileHash -InputStream $stream -Algorithm SHA256).Hash }
        finally { $stream.Dispose() }
        if ($actual -ne $declared) { throw 'ZIP checksum differs from .zip.sha256.' }
        if ($ExpectedSHA256 -and $actual -ne $ExpectedSHA256) { throw 'ZIP checksum differs from the supplied VM digest.' }
        if (!$PSCmdlet.ShouldProcess($archive.FullName, "Verify evidence and register $runId")) {
            $transferOnly++
            [pscustomobject]@{ File=$archive.Name; Status='TransferOnly'; Detail="Transfer SHA-256 verified: $actual" }
            continue
        }
        $null = & $importer -Archive $archive.FullName -ExpectedSHA256 $actual -RunId $runId
        $comparisonPath = Join-Path $project "data/raw/$runId/analysis/comparison.json"
        $report = Get-Content -LiteralPath $comparisonPath -Raw -Encoding UTF8 | ConvertFrom-Json
        $findings = @($report.results | Where-Object { $_.Status -in 'ALERT','MISS' -or $_.OtherHits -gt 0 })
        $verified++
        if ($findings.Count) {
            $withFindings++
            [pscustomobject]@{ File=$archive.Name; Status='VerifiedWithFindings'; Detail=($findings.Rule -join ', ') }
        } else {
            [pscustomobject]@{ File=$archive.Name; Status='Verified'; Detail=$runId }
        }
    } catch {
        Write-Warning "$($archive.Name): $($_.Exception.Message)"
        if ($_.Exception.Data['SigmaLabReview']) {
            $needsReview++
            [pscustomobject]@{ File=$archive.Name; Status='Review'; Detail=$_.Exception.Message }
        } else {
            $failed++
            [pscustomobject]@{ File=$archive.Name; Status='Failed'; Detail=$_.Exception.Message }
        }
    }
}
$summary = "Verified archives: $verified (with findings: $withFindings). Transfer only: $transferOnly. Review: $needsReview. Failed: $failed."
if ($failed -or $needsReview) { throw $summary }
Write-Host $summary
