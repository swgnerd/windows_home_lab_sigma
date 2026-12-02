[CmdletBinding()]
param()
$ErrorActionPreference='Stop'
$root=Split-Path (Split-Path $PSScriptRoot -Parent) -Parent
$dir=[IO.Directory]::CreateDirectory((Join-Path $root 'data/raw/transfer-train')).FullName
$kit=Join-Path $dir 'Run-AccountTest.ps1'
$parts=@(
    'param([Parameter(Mandatory)][ValidatePattern(''^[A-Fa-f0-9]{64}$'')][string]$FreezeSHA256)'
    [IO.File]::ReadAllText((Join-Path $root 'scripts/collect/Export-AccountObservation.ps1'))
    [IO.File]::ReadAllText((Join-Path $root 'scripts/collect/Invoke-AccountTestSuite.ps1'))
    'Invoke-HeldoutAccountSuite $FreezeSHA256'
)
$body=$parts -join [Environment]::NewLine
$errors=$null; $tokens=$null
[void][Management.Automation.Language.Parser]::ParseInput($body,[ref]$tokens,[ref]$errors)
if ($errors.Count) {throw $errors[0]}
[IO.File]::WriteAllText($kit,$body,[Text.UTF8Encoding]::new($true))
Get-FileHash -LiteralPath $kit -Algorithm SHA256
