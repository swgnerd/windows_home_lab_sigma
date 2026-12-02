# Separate, prospective retry of the Explorer observation in the pinned DesktopTest parent.
[CmdletBinding()]
param(
    [ValidateSet('Capture','Import')][string]$Mode = 'Capture',
    [string]$Archive,
    [string]$ExpectedSHA256,
    [string]$FreezeSHA256 = '0347F4E6D19CB67DF518D01A16CA8A4FBD58AE1E8D5FF831FCCF7523B0A98686',
    [switch]$VerifyOnly
)
$ErrorActionPreference = 'Stop'
$parentId = '30a1ded7755c40dc8c358ad4bdb8c079'
$parentDigest = '200219BB99B51E3222B0E31633DAEC5C017B04541DE495D1D635244AB9B074A8'
$reviewDigest = (Get-FileHash -LiteralPath $PSCommandPath).Hash
if ($FreezeSHA256 -cne '0347F4E6D19CB67DF518D01A16CA8A4FBD58AE1E8D5FF831FCCF7523B0A98686') {
    throw 'This retry belongs to a different freeze.'
}
if ($Mode -eq 'Capture') {
    $freezePath = 'C:\Lab\freeze.json'
    $sourcePath = 'C:\Lab\Record-Workstation-Test.ps1'
    $sourceKey = 'scripts/collect/Invoke-WorkstationWindows.ps1'
    $parentDir = 'C:\Lab\transfer'
} else {
    if (!$Archive -or $ExpectedSHA256 -notmatch '^[0-9A-Fa-f]{64}$') { throw 'Provide the archive path and its guest SHA-256.' }
    $root = (Get-Item -LiteralPath (Join-Path $PSScriptRoot '../..')).FullName
    $freezePath = Join-Path $root 'lab/freeze.json'
    $sourceKey = 'scripts/collect/Import-WorkstationWindows.ps1'
    $sourcePath = Join-Path $root $sourceKey
    $parentDir = Join-Path $root 'data/raw/transfer-train'
}
if ((Get-FileHash -LiteralPath $freezePath).Hash -cne $FreezeSHA256) { throw 'Freeze digest differs.' }
$manifest = Get-Content -LiteralPath $freezePath -Encoding UTF8 -Raw | ConvertFrom-Json
$bytes = [IO.File]::ReadAllBytes($sourcePath)
$sha = [Security.Cryptography.SHA256]::Create()
try { $sourceDigest = [BitConverter]::ToString($sha.ComputeHash($bytes)).Replace('-','') }
finally { $sha.Dispose() }
if ($manifest.sha256.$sourceKey -cne $sourceDigest) { throw 'Frozen implementation differs.' }
$parent = Join-Path $parentDir "workstation-DesktopTest-$parentId.zip"
if ((Get-FileHash -LiteralPath $parent).Hash -cne $parentDigest) { throw 'Parent capture differs.' }
$source = [Text.Encoding]::UTF8.GetString($bytes).TrimStart([char]0xFEFF)

function Replace-Once([string]$text,[string]$old,[string]$new) {
    if ([regex]::Matches($text,[regex]::Escape($old)).Count -ne 1) { throw "Expected one occurrence of $old." }
    $text.Replace($old,$new)
}

if ($Mode -eq 'Capture') {
    $source = Replace-Once $source '$cases=@(Get-Cases)' '$cases=@(Get-Cases | Where-Object run_id -ceq ''desk-test-b01'')'
    $source = Replace-Once $source "Read-Host 'Read the two document names in Explorer. Enter their names here separated by a comma'" 'Read-ObservedDocumentNames'
    $namesEntered = [Collections.Generic.List[string]]::new()
    function Read-ObservedDocumentNames {
        foreach ($prompt in 'Type the FIRST file name you see in Explorer','Type the SECOND file name you see in Explorer') {
            $name = Read-Host $prompt
            $namesEntered.Add([string]$name)
        }
        $namesEntered -join ','
    }
    $metadata = @'
    $runSummary.group = 'DesktopTestRetry'
    $runSummary | Add-Member -NotePropertyName capture_review -NotePropertyValue ([ordered]@{
        parent_batch_id=$parentId; parent_archive_sha256=$parentDigest; frozen_collector_sha256=$sourceDigest
        adapter_sha256=$reviewDigest; observed_names=$namesEntered.ToArray(); input_format='one-visible-name-per-prompt'
    })
'@
    $source = Replace-Once $source "    Save-Json (Join-Path `$capture 'summary.json') `$runSummary" ($metadata + [Environment]::NewLine + "    Save-Json (Join-Path `$capture 'summary.json') `$runSummary")
    $source = Replace-Once $source '"workstation-$Group-$batchId.zip"' '"workstation-$($runSummary.group)-$batchId.zip"'
    $invokeArgs = @{Group='DesktopTest'; FreezeSHA256=$FreezeSHA256}
} else {
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $prior = [IO.Compression.ZipFile]::OpenRead($parent)
    try {
        $item = @($prior.Entries | Where-Object { $_.FullName.Replace('\','/') -ceq 'desk-test-b02/action.json' })
        if ($item.Count -ne 1) { throw 'The parent has no unique final observation.' }
        $reader = [IO.StreamReader]::new($item[0].Open())
        try { $priorEnd = [datetimeoffset]($reader.ReadToEnd() | ConvertFrom-Json).end_utc }
        finally { $reader.Dispose() }
    } finally { $prior.Dispose() }
    $source = Replace-Once $source "'DesktopTrain','DesktopTrainRetry','DesktopTest'" "'DesktopTrain','DesktopTrainRetry','DesktopTestRetry'"
    $selection = @'
    if ($summary.group -cne 'DesktopTestRetry' -or $summary.dataset -cne 'test' -or
        $summary.batch_id -ceq $parentId -or $summary.capture_review.parent_batch_id -cne $parentId -or
        $summary.capture_review.parent_archive_sha256 -cne $parentDigest -or $summary.capture_review.adapter_sha256 -cne $reviewDigest -or
        $summary.capture_review.frozen_collector_sha256 -cne $manifest.sha256.'scripts/collect/Invoke-WorkstationWindows.ps1' -or
        $summary.capture_review.input_format -cne 'one-visible-name-per-prompt' -or
        @($seen.Keys | Where-Object { $_ -cne 'summary.json' -and !$_.StartsWith('desk-test-b01/') }).Count) {
        throw 'Invalid Explorer retry provenance or unexpected archive members.'
    }
    if (@($summary.rows).Count -ne 1 -or $summary.rows[0].run_id -cne 'desk-test-b01' -or $summary.rows[0].status -cne 'captured') {
        throw 'The Explorer observation needs review.'
    }
    $names = @($summary.capture_review.observed_names)
    if ($names.Count -ne 2 -or @($names | Where-Object { $_ -isnot [string] -or [string]::IsNullOrWhiteSpace($_) -or $_ -match '[,\r\n]' }).Count) {
        throw 'Expected one observed file name in each answer.'
    }
    $names = @($names | ForEach-Object { $_.Trim() -replace '\.txt$','' } | Sort-Object)
    $observation = Read-Json (Join-Path $stage 'desk-test-b01/action.json')
    if ([datetimeoffset]$observation.start_utc -le $priorEnd -or
        ($names -join [char]10) -ine ($observation.stdout -join [char]10) -or
        $observation.cli_needle -cne 'C:\Lab\WorkstationInputs\test\ReadingRoom' -or
        $observation.arguments -cne '/n,"C:\Lab\WorkstationInputs\test\ReadingRoom"') { throw 'Explorer answers or measured folder differ.' }
    $cases=@($cases | Where-Object run_id -ceq 'desk-test-b01')
'@
    $source = Replace-Once $source '    if($retry){$cases=@($cases|Where-Object run_id -ceq ''desk-train-b01'')}' $selection
    $oldNotes = '        if($retry){$notes+="; attempt 2 parent=$($summary.parent_archive_sha256)"}'
    $source = Replace-Once $source $oldNotes '        $notes+="; Explorer retry parent=$parentDigest; adapter=$reviewDigest"'
    $invokeArgs = @{Archive=(Get-Item -LiteralPath $Archive).FullName; ExpectedSHA256=$ExpectedSHA256
        FreezeFile=$freezePath; FreezeSHA256=$FreezeSHA256; VerifyOnly=$VerifyOnly}
}
$tokens=$null
$errors=$null
$ast=[Management.Automation.Language.Parser]::ParseInput($source,$sourcePath,[ref]$tokens,[ref]$errors)
if ($errors.Count) { throw $errors[0] }
& $ast.GetScriptBlock() @invokeArgs
