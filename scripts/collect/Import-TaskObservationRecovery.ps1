# Host-only adapter for the one repeated held-out GUI observation.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Archive,
    [Parameter(Mandatory)][ValidatePattern('^[a-fA-F0-9]{64}$')][string]$ExpectedSHA256,
    [string]$ParentArchive
)
$ErrorActionPreference = 'Stop'
$project = Split-Path (Split-Path $PSScriptRoot -Parent) -Parent
$freezePath = Join-Path $project 'lab/freeze.json'
$freezeHash = '0347F4E6D19CB67DF518D01A16CA8A4FBD58AE1E8D5FF831FCCF7523B0A98686'
$expectedParentName = 'task-series-test-fd5fb2db11744157bd7669b4d19b9b48.zip'
$expectedParentHash = 'E5085B5EC9D7EC5258D7783FAF9ED4F2FEF6CCC8CDEB218A99CCF40C0EBAD1BC'
$expectedKitHash = '182F5AD47939BB0EE5FFAD43A72CABADD7EF7185D53A8AAED49FA8029F7A5B46'
if (!$ParentArchive) { $ParentArchive = Join-Path (Join-Path $project 'data/raw/transfer-train') $expectedParentName }
if ((Get-FileHash -LiteralPath $freezePath).Hash -cne $freezeHash) { throw 'Freeze hash differs.' }
if ([IO.Path]::GetFileName($ParentArchive) -cne $expectedParentName -or (Get-FileHash -LiteralPath $ParentArchive).Hash -cne $expectedParentHash) {
    throw 'The original held-out archive differs.'
}
Add-Type -AssemblyName System.IO.Compression.FileSystem
$parentZip = [IO.Compression.ZipFile]::OpenRead((Get-Item -LiteralPath $ParentArchive).FullName)
try {
    $member = @($parentZip.Entries | Where-Object { $_.FullName.Replace('\','/') -ceq 'task-test-b06/action.json' })
    if ($member.Count -ne 1) { throw 'Missing or ambiguous original action.' }
    $reader = [IO.StreamReader]::new($member[0].Open())
    try { $original = $reader.ReadToEnd() | ConvertFrom-Json } finally { $reader.Dispose() }
} finally { $parentZip.Dispose() }
if ($original.run_id -cne 'task-test-b06' -or $original.action_success -ne $false -or $original.observed -cne '' -or
    $original.error -cne 'GUI observation differs.') { throw 'The original observation is not the documented empty response.' }
$frozen = 'scripts/collect/Import-TaskSeries.ps1'
$sourcePath = Join-Path $project $frozen
$manifest = Get-Content -LiteralPath $freezePath -Raw -Encoding UTF8 | ConvertFrom-Json
if ((Get-FileHash -LiteralPath $sourcePath).Hash -cne $manifest.sha256.$frozen) { throw 'Frozen task verifier differs.' }
$source = [IO.File]::ReadAllText($sourcePath)
function Edit-Once([string]$from, [string]$to) {
    $index = $script:source.IndexOf($from, [StringComparison]::Ordinal)
    if ($index -lt 0 -or $index -ne $script:source.LastIndexOf($from, [StringComparison]::Ordinal)) { throw "Unrecognised source fragment: $from" }
    $script:source = $script:source.Replace($from, $to)
}
Edit-Once '^task-series-(train|test)-' '^task-observation-(test)-'
Edit-Once '$_.scenario_id -ceq ''TASK-01'' }' '$_.scenario_id -ceq ''TASK-01'' -and $_.run_id -ceq ''task-test-b06'' }'
Edit-Once '$summary=Read-Json (Join-Path $stage ''summary.json'')' @'
$summary=Read-Json (Join-Path $stage 'summary.json')
    if (@($summary.runs).Count -ne 1 -or $summary.runs[0].run_id -cne 'task-test-b06' -or
        $summary.source_archive -cne $expectedParentName -or $summary.source_sha256 -cne $expectedParentHash -or
        $summary.recovery_kit_sha256 -cne $expectedKitHash -or $batch -ceq 'fd5fb2db11744157bd7669b4d19b9b48' -or
        !$summary.control_cleared_utc) { throw 'Supplemental identity, provenance or control cleanup is missing.' }
'@
Edit-Once '$source=Confirm-TaskAction $run $dir $a $row[0]' @'
if ($a.task_name -ieq $original.task_name -or $a.description -ieq $original.description -or
                $a.expected_observation -cne $a.description -or $a.description -cnotmatch '^Workstation maintenance [0-9a-f]{8}$' -or
                [datetimeoffset]::Parse($a.start_utc) -le [datetimeoffset]::Parse($original.end_utc) -or
                [datetimeoffset]::Parse($summary.control_cleared_utc) -lt [datetimeoffset]::Parse($a.end_utc)) {
                throw 'The new task identity, description or timeline differs.'
            }
            $source=Confirm-TaskAction $run $dir $a $row[0]
'@
Edit-Once 'archive_sha256=$ExpectedSHA256;start_utc=' 'archive_sha256=$ExpectedSHA256;source_archive_sha256=$expectedParentHash;collector_sha256=$expectedKitHash;control_cleared_utc=$summary.control_cleared_utc;start_utc='
Edit-Once 'notes="task series; archive=' 'notes="task GUI observation retry; original archive=$expectedParentHash; archive='
$tokens = $null
$errors = $null
$ast = [Management.Automation.Language.Parser]::ParseInput($source, $sourcePath, [ref]$tokens, [ref]$errors)
if ($errors.Count) { throw ($errors.Message -join ', ') }
& $ast.GetScriptBlock() -Archive $Archive -ExpectedSHA256 $ExpectedSHA256 -FreezeFile $freezePath -FreezeSHA256 $freezeHash
