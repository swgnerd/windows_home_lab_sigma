# Replay with the frozen importer, comparing both spellings of a Sysmon GUID by value.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Archive,
    [Parameter(Mandatory)][ValidatePattern('^[A-Fa-f0-9]{64}$')][string]$ExpectedSHA256,
    [Parameter(Mandatory)][string]$FreezeFile,
    [Parameter(Mandatory)][ValidatePattern('^[A-Fa-f0-9]{64}$')][string]$FreezeSHA256,
    [switch]$VerifyOnly
)
$ErrorActionPreference = 'Stop'
$relative = 'scripts/collect/Import-WorkstationWindows.ps1'
$path = Join-Path $PSScriptRoot 'Import-WorkstationWindows.ps1'
if ((Get-FileHash -LiteralPath $FreezeFile).Hash -ine $FreezeSHA256) {
    throw 'Freeze manifest digest differs.'
}
$manifest = Get-Content -LiteralPath $FreezeFile -Encoding UTF8 -Raw | ConvertFrom-Json
$bytes = [IO.File]::ReadAllBytes($path)
$sha = [Security.Cryptography.SHA256]::Create()
try { $hash = [BitConverter]::ToString($sha.ComputeHash($bytes)).Replace('-','') }
finally { $sha.Dispose() }
if ($hash -ine $manifest.sha256.$relative) { throw 'Importer differs from the frozen dependency.' }

function Test-SameProcessGuid([string]$detected, [string]$recorded) {
    $left = [Guid]::Empty
    $right = [Guid]::Empty
    return [Guid]::TryParse($detected, [ref]$left) -and [Guid]::TryParse($recorded, [ref]$right) -and
        $left -ne [Guid]::Empty -and $left -eq $right
}

$source = [Text.Encoding]::UTF8.GetString($bytes).TrimStart([char]0xFEFF)
$old = '$h.ProcessGuid -ine $e.source.target.process_guid'
$new = '!(Test-SameProcessGuid $h.ProcessGuid $e.source.target.process_guid)'
if ([regex]::Matches($source, [regex]::Escape($old)).Count -ne 1) { throw 'Expected one result GUID comparison.' }
$tokens = $null
$errors = $null
# Preserve the original script root for the normal rule-replay and registration paths.
$ast = [Management.Automation.Language.Parser]::ParseInput($source.Replace($old,$new), $path, [ref]$tokens, [ref]$errors)
if ($errors.Count) { throw $errors[0] }
& $ast.GetScriptBlock() @PSBoundParameters
