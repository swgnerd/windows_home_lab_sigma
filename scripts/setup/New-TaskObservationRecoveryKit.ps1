[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
$project = Split-Path (Split-Path $PSScriptRoot -Parent) -Parent
$freezePath = Join-Path $project 'lab/freeze.json'
$freezeHash = '0347F4E6D19CB67DF518D01A16CA8A4FBD58AE1E8D5FF831FCCF7523B0A98686'
if ((Get-FileHash -LiteralPath $freezePath).Hash -cne $freezeHash) { throw 'Freeze hash differs.' }
$manifest = Get-Content -LiteralPath $freezePath -Raw -Encoding UTF8 | ConvertFrom-Json
$source = 'scripts/collect/Invoke-TaskSeries.ps1'
$sourcePath = Join-Path $project $source
if ((Get-FileHash -LiteralPath $sourcePath).Hash -cne $manifest.sha256.$source) { throw 'Frozen task collector differs.' }
$body = [IO.File]::ReadAllText($sourcePath).Replace([string][char]13, '')
function Edit-Once([string]$from, [string]$to) {
    $index = $script:body.IndexOf($from, [StringComparison]::Ordinal)
    if ($index -lt 0 -or $index -ne $script:body.LastIndexOf($from, [StringComparison]::Ordinal)) { throw "Unrecognised source fragment: $from" }
    $script:body = $script:body.Replace($from, $to.Replace([string][char]13, ''))
}
$oldParams = @'
param([Parameter(Mandatory)][ValidateSet('train','test')][string]$Phase,
      [ValidatePattern('^[0-9a-fA-F]{64}$')][string]$FreezeSHA256)
'@
$newParams = @'
param()
$Phase = 'test'
$FreezeSHA256 = '0347F4E6D19CB67DF518D01A16CA8A4FBD58AE1E8D5FF831FCCF7523B0A98686'
$parentArchive = 'task-series-test-fd5fb2db11744157bd7669b4d19b9b48.zip'
$parentHash = 'E5085B5EC9D7EC5258D7783FAF9ED4F2FEF6CCC8CDEB218A99CCF40C0EBAD1BC'
$kitHash = (Get-FileHash -LiteralPath $PSCommandPath -ErrorAction Stop).Hash
'@
Edit-Once ($oldParams.Replace([string][char]13,'')) $newParams
Edit-Once '$cases = @(''a01'',''a02'',''a03'',''b01'',''b02'',''b03'',''b04'',''b05'',''b06'')' @'
if ((Get-FileHash -LiteralPath (Join-Path $transfer $parentArchive)).Hash -cne $parentHash) { throw 'Original task archive differs.' }
$cases = @('b06')
'@
Edit-Once 'Write-Host "In Task Scheduler Library open Properties of $name. Read its description, close Properties and the console, then enter the description shown."' @'
Write-Host "Select Task Scheduler Library. Find exactly $name in the middle list."
                    Write-Host "Double-click it. On General copy or note the entire Description, including the final characters."
                    Write-Host "Close Properties and Task Scheduler. In THIS PowerShell window enter the Description when asked."
'@
Edit-Once '$rec.observed=(Read-Host ''Enter the observed value'').Trim()' @'
do {
                    $rec.observed = ([string](Read-Host 'Enter the full Description you saw (or ? if unavailable)')).Trim()
                    if (!$rec.observed) { Write-Host 'The line was empty. Enter the description you noted, or ? to record an unavailable observation.' }
                } while (!$rec.observed)
'@
Edit-Once 'if($control){ Clear-LabTask $control }' 'if($control){ Clear-LabTask $control; $controlClearedUtc = [datetime]::UtcNow.ToString(''o'') }'
Edit-Once 'freeze_sha256=$freezeDigest;runs=$rows' 'freeze_sha256=$freezeDigest;source_archive=$parentArchive;source_sha256=$parentHash;recovery_kit_sha256=$kitHash;control_cleared_utc=$controlClearedUtc;runs=$rows'
Edit-Once '"task-series-$Phase-$batch.zip"' '"task-observation-$Phase-$batch.zip"'
$tokens = $null
$errors = $null
$null = [Management.Automation.Language.Parser]::ParseInput($body, [ref]$tokens, [ref]$errors)
if ($errors.Count) { throw ($errors.Message -join ', ') }
$dir = [IO.Directory]::CreateDirectory((Join-Path $project 'data/raw/transfer-train')).FullName
$out = Join-Path $dir 'Run-TaskObservationRecovery.ps1'
[IO.File]::WriteAllText($out, $body, [Text.UTF8Encoding]::new($true))
Get-FileHash -LiteralPath $out
