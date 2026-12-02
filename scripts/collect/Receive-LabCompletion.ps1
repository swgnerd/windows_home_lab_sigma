[CmdletBinding(DefaultParameterSetName='Lab')]
param(
    [Parameter(ParameterSetName='Lab')][switch]$AtomicOnly,
    [Parameter(Mandatory,ParameterSetName='Repeat')][switch]$SnapshotRepeat
)
$ErrorActionPreference = 'Stop'
$project = Split-Path (Split-Path $PSScriptRoot -Parent) -Parent
$relativeDirectory = if ($SnapshotRepeat) { 'data/raw/snapshot-reproducibility' } elseif ($AtomicOnly) { 'data/raw/atomic/inbox' } else { 'data/raw/transfer-train' }
$vmName = if ($SnapshotRepeat) { 'WIN-DETECT-REPRO' } else { 'WIN-DETECT-LAB' }
$dest = [IO.Directory]::CreateDirectory((Join-Path $project $relativeDirectory)).FullName
$vb = New-Object -ComObject VirtualBox.VirtualBox
$s = New-Object -ComObject VirtualBox.Session
$vb.FindMachine($vmName).LockMachine($s,1)
try {
    $g = $s.Console.Guest.Sessions | Where-Object { $_.Name -eq 'File Manager Session' -and $_.User -eq 'labadmin' -and $_.Status -eq 100 } |
        Sort-Object Id -Descending | Select-Object -First 1
    if (!$g) { throw 'Open VirtualBox File Manager and log in as labadmin.' }
    try { $dir = $g.DirectoryOpen('C:\Lab\transfer','',[int[]]@(0)) }
    catch {
        if ($SnapshotRepeat -and $_.Exception.Message -match 'VERR_(FILE|PATH)_NOT_FOUND') { return }
        throw
    }
    try {
        $names = @(while ($true) {
            try { $entry=$dir.Read() } catch { break }
            if (!$entry) { break }
            if ($SnapshotRepeat) {
                if ($entry.Name -cmatch '^snapshot-ps-repeat-[a-f0-9]{32}\.zip$') { [string]$entry.Name }
                continue
            }
            if ($AtomicOnly) {
                if ($entry.Name -cmatch '^atomic-(series|logs)-[a-f0-9]{32}\.zip$') { [string]$entry.Name }
                continue
            }
            if ($entry.Name -match '^(account-train|task-series-(train|test)|task-observation-test|workstation-(DesktopTrain|DesktopTrainRetry|DesktopTest|DesktopTestRetry|PowerShellTest)|heldout-(accounts|recovery))-[a-zA-Z0-9-]+\.zip$' -or
                $entry.Name -match '^heldout-account-state-[a-f0-9]{32}\.json$' -or
                $entry.Name -eq 'heldout-account-cleanup-24406.json') { [string]$entry.Name }
        })
    } finally { $dir.Close() }
    $ready = @($names | Where-Object { $g.FileExists(('C:\Lab\transfer\'+$_+'.sha256'),$false) })
} finally { $s.UnlockMachine() }
foreach ($name in $ready) {
    $archive = Join-Path $dest $name
    $sidecar = $archive + '.sha256'
    if ([IO.File]::Exists($archive) -and [IO.File]::Exists($sidecar)) { continue }
    $null = & (Join-Path $PSScriptRoot 'Copy-LabFile.ps1') FromGuest $sidecar ('C:\Lab\transfer\'+$name+'.sha256') -VMName $vmName
    $digest = ([IO.File]::ReadAllText($sidecar)).Trim()
    if ($digest -notmatch '^[A-Fa-f0-9]{64}$') { throw "Invalid digest in $sidecar" }
    & (Join-Path $PSScriptRoot 'Copy-LabFile.ps1') FromGuest $archive ('C:\Lab\transfer\'+$name) -ExpectedSHA256 $digest -VMName $vmName
}
