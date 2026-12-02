# Adapt Windows ZIP path separators for the unchanged, hash-pinned account validation logic.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Archive,
    [Parameter(Mandatory)][ValidatePattern('^[A-Fa-f0-9]{64}$')][string]$ExpectedSHA256,
    [Parameter(Mandatory)][string]$FreezeFile,
    [Parameter(Mandatory)][ValidatePattern('^[A-Fa-f0-9]{64}$')][string]$FreezeSHA256,
    [string]$ParentArchive,
    [ValidatePattern('^acc-test-(?:a03|b0[3-6])$')][string[]]$RunId,
    [switch]$VerifyOnly
)
$ErrorActionPreference='Stop'
$relativeImporter='scripts/collect/Import-HeldoutAccounts.ps1'
$original=Join-Path $PSScriptRoot 'Import-HeldoutAccounts.ps1'
$freeze=(Get-Item -LiteralPath $FreezeFile).FullName
if ((Get-FileHash -LiteralPath $freeze).Hash -ine $FreezeSHA256) {throw 'Freeze digest differs.'}
$manifest=Get-Content -Raw -Encoding UTF8 -LiteralPath $freeze | ConvertFrom-Json
$project=Split-Path (Split-Path $PSScriptRoot -Parent) -Parent
foreach ($name in 'scripts/collect/Invoke-AccountTestSuite.ps1','scripts/validate/Test-AccountObservation.ps1','data/labels/run-plan-v1.json') {
    if ((Get-FileHash -LiteralPath (Join-Path $project $name)).Hash -ine $manifest.sha256.$name) {throw "Frozen input differs: $name"}
}
$archivePath=(Get-Item -LiteralPath $Archive).FullName
if ([bool]$ParentArchive -ne [bool]$RunId) {throw 'For a recovery supply ParentArchive and the explicitly requested RunId list together.'}
$isRecovery=[bool]$ParentArchive
$parentHash='241D8C9F98690B9E59143B63364A5DCFEDB96ACB62D3F95CE974C52625F4DD24'
function Read-ZipJson($entry) {
    if (!$entry) {throw 'Missing expected ZIP metadata.'}
    $reader=[IO.StreamReader]::new($entry.Open())
    $options=@{}
    if ((Get-Command ConvertFrom-Json).Parameters.ContainsKey('DateKind')) {$options.DateKind='String'}
    try {ConvertFrom-Json -InputObject $reader.ReadToEnd() @options} finally {$reader.Dispose()}
}
function Replace-Once([string]$source,[string]$old,[string]$new) {
    if ([regex]::Matches($source,[regex]::Escape($old)).Count -ne 1) {throw 'Unsupported frozen importer source.'}
    $source.Replace($old,$new)
}
Add-Type -AssemblyName System.IO.Compression.FileSystem,System.IO.Compression
$inputStream=[IO.File]::OpenRead($archivePath)
$wrapper=$null
try {
    if ((Get-FileHash -InputStream $inputStream).Hash -ine $ExpectedSHA256){throw 'Original archive digest differs.'}
    $inputStream.Position=0
    $zip=[IO.Compression.ZipArchive]::new($inputStream,[IO.Compression.ZipArchiveMode]::Read,$true)
    try {
        $seen=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
        foreach($entry in $zip.Entries){
            $canonical=$entry.FullName.Replace('\','/')
            if (!$seen.Add($canonical)) {throw "Duplicate normalized ZIP member: $canonical"}
        }
        if ($isRecovery) {
            $parentFile=Get-Item -LiteralPath $ParentArchive
            if ($parentFile.Name -cne 'heldout-accounts-e576bfb21561494b915609a876ae776f.zip') {throw 'Unexpected source archive name.'}
            $psrc=[IO.File]::OpenRead($parentFile.FullName)
            try {
                if ((Get-FileHash -InputStream $psrc).Hash -cne $parentHash) {throw 'Source archive digest differs.'}
                $psrc.Position=0
                $pzip=[IO.Compression.ZipArchive]::new($psrc,[IO.Compression.ZipArchiveMode]::Read,$true)
                try {$parent=Read-ZipJson ($pzip.GetEntry('summary.json'))} finally {$pzip.Dispose()}
            } finally {$psrc.Dispose()}
            $receipt=Read-ZipJson ($zip.GetEntry('recovery.json'))
            $summary=Read-ZipJson ($zip.GetEntry('summary.json'))
            $kit=Join-Path $project 'data/raw/transfer-train/Run-AccountTestRecovery.ps1'
            $kitHash=(Get-FileHash -LiteralPath $kit).Hash
            if ($parent.dataset -cne 'test' -or $parent.freeze_sha256 -ine $FreezeSHA256 -or
                $summary.dataset -cne 'test' -or $summary.freeze_sha256 -ine $FreezeSHA256 -or
                $receipt.freeze_sha256 -ine $FreezeSHA256 -or $receipt.source_sha256 -ine $parentHash -or
                [IO.Path]::GetFileName([string]$receipt.source_artifact) -cne $parentFile.Name -or
                $receipt.attempt_id -cnotmatch '^[a-f0-9]{32}$' -or $receipt.recovery_script_sha256 -ine $kitHash -or
                $kitHash -cne '4C5E13C2001891319B0988CB697ED0CF8CB097C9DB883A4BD56354A533DDFD2F') {throw 'Recovery provenance differs from the original archive, freeze or guest collector.'}
            $prepared=[DateTimeOffset]::Parse($receipt.prepared_utc).UtcDateTime
            $expectedIds=@($parent.runs | Where-Object {$_.status -ceq 'review' -and $_.run_id -cin $RunId} | ForEach-Object {$_.run_id})
            if ($expectedIds.Count -ne $RunId.Count -or ($expectedIds -join ',') -cne ($summary.runs.run_id -join ',') -or
                (($expectedIds | Sort-Object) -join ',') -cne (($RunId | Sort-Object) -join ',') -or
                (($RunId | Sort-Object) -join ',') -cne (($receipt.selected_runs | Sort-Object) -join ',')) {throw 'Selected runs differ from the original review rows, caller, receipt or summary.'}
            foreach ($entry in $zip.Entries) {
                $parts=$entry.FullName.Replace('\','/').Split('/',2)
                if ($parts.Count -eq 1 -and $parts[0] -cin 'summary.json','recovery.json') {continue}
                if ($parts.Count -ne 2 -or $parts[0] -cnotin $expectedIds -or $parts[1] -cnotin '','export/','action.json','action-started.json','cleanup.json','stdout.txt','stderr.txt','Create-DisabledFixture.ps1','export/source.json','export/security.evtx','export/sysmon.evtx','export/powershell.evtx','export/security-with-reference.evtx') {throw "Unexpected recovery member: $($entry.FullName)"}
            }
            foreach ($row in $summary.runs) {
                if ($row.status -ceq 'review') {continue}
                if ($row.status -cne 'collected') {throw 'Unknown recovery action status.'}
                $prefix=$row.run_id+'/'
                $stamp=$zip.GetEntry($prefix+'action-started.json')
                if (!$stamp) {$stamp=$zip.GetEntry(($prefix+'action-started.json').Replace('/','\'))}
                $record=Read-ZipJson $stamp
                $action=$zip.GetEntry($prefix+'action.json')
                if (!$action) {$action=$zip.GetEntry(($prefix+'action.json').Replace('/','\'))}
                $a=Read-ZipJson $action
                $started=[DateTimeOffset]::Parse($record.prepared_utc).UtcDateTime
                if ($record.run_id -cne $row.run_id -or $record.freeze_sha256 -ine $FreezeSHA256 -or
                    $started -lt $prepared -or [DateTimeOffset]::Parse($a.start_utc).UtcDateTime -lt $started) {throw 'Recovery action predates its receipt, or its capture identity differs.'}
            }
        } elseif ($zip.GetEntry('recovery.json')) {throw 'A recovery requires explicit ParentArchive and RunId.'}
    } finally {$zip.Dispose()}

    $stream=[IO.File]::OpenRead($original)
    try {
        if ((Get-FileHash -InputStream $stream).Hash -ine $manifest.sha256.$relativeImporter){throw 'Frozen importer digest differs.'}
        $stream.Position=0
        $reader=[IO.StreamReader]::new($stream)
        try {$source=$reader.ReadToEnd()} finally {$reader.Dispose()}
    } finally {$stream.Dispose()}
    $lookup='$member=$zip.GetEntry("$id/$relative")'
    $fallback='if (!$member) { $member=$zip.GetEntry(("$id/$relative").Replace("/","\")) }'
    $source=Replace-Once $source $lookup ($lookup+[Environment]::NewLine+$fallback)
    if ($isRecovery) {
        # Restrict the frozen batch to the real guest summary rows; the per-action checks still use the original passports.
        $source=Replace-Once $source '$cases=@(Get-HeldoutAccountCases)' '$cases=@(Get-HeldoutAccountCases | Where-Object { $_.run_id -cin $expectedIds })'
        $source=Replace-Once $source 'source ZIP SHA256=$ExpectedSHA256; freeze SHA256=' 'recovery ZIP SHA256=$ExpectedSHA256; original ZIP SHA256=$parentHash; attempt=$($receipt.attempt_id); guest collector SHA256=$kitHash; freeze SHA256='
    }
    if ($VerifyOnly) {
        $beginLock='$lock=[Threading.Mutex]::new($false,''Local\SigmaLabRunsCsv'')'
        $source=Replace-Once $source $beginLock ('$checks; return'+[Environment]::NewLine+$beginLock)
    }
    # The importer locates the repository via its own directory.
    $wrapper=Join-Path $PSScriptRoot ('.account-zip-'+[guid]::NewGuid().ToString('N')+'.ps1')
    [IO.File]::WriteAllText($wrapper,$source,[Text.UTF8Encoding]::new($true))
    & $wrapper -Archive $archivePath -ExpectedSHA256 $ExpectedSHA256 -FreezeFile $freeze -FreezeSHA256 $FreezeSHA256
} finally {
    $inputStream.Dispose()
    if ($wrapper -and [IO.File]::Exists($wrapper)) {[IO.File]::Delete($wrapper)}
}
