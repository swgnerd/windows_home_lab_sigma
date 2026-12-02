[CmdletBinding()]
param([Parameter(Mandatory)][ValidatePattern('^[A-Fa-f0-9]{64}$')][string]$FreezeSHA256)

$ErrorActionPreference = 'Stop'
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = [Security.Principal.WindowsPrincipal]::new($identity)
if ($env:COMPUTERNAME -ine 'WIN-DETECT-LAB' -or $identity.Name -ine 'WIN-DETECT-LAB\labadmin' -or
    !$principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) -or
    ![Environment]::Is64BitProcess -or $PSVersionTable.PSVersion.ToString(2) -ne '5.1') {
    throw 'Use 64-bit Windows PowerShell 5.1 as administrator in WIN-DETECT-LAB under labadmin.'
}
$lab = 'C:\Lab'
if ((Get-FileHash -LiteralPath (Join-Path $lab 'freeze.json') -Algorithm SHA256).Hash -ine $FreezeSHA256) {
    throw 'The guest freeze manifest differs from the digest supplied by the host.'
}
$bin = Join-Path $env:WINDIR 'System32\WindowsPowerShell\v1.0\powershell.exe'
$inbox = [IO.Directory]::CreateDirectory((Join-Path $lab 'transfer')).FullName
$progressDir = [IO.Directory]::CreateDirectory((Join-Path $lab ('results\test-suite-' + $FreezeSHA256.ToLowerInvariant()))).FullName
$nine = 'a01','a02','a03','b01','b02','b03','b04','b05','b06'
$stages = @(
    @{Key='ps'; File='Record-Workstation-Test.ps1'; Args=@('-Group','PowerShellTest'); Prefix='workstation-PowerShellTest'; Ids=@($nine | ForEach-Object { 'ps-test-' + $_ })}
    @{Key='accounts'; File='Run-AccountTest.ps1'; Args=@(); Prefix='heldout-accounts'; Ids=@($nine | ForEach-Object { 'acc-test-' + $_ })}
    @{Key='tasks'; File='Invoke-TaskSeries-Test.ps1'; Args=@('-Phase','test'); Prefix='task-series-test'; Ids=@($nine | ForEach-Object { 'task-test-' + $_ })}
    @{Key='desktop'; File='Record-Workstation-Test.ps1'; Args=@('-Group','DesktopTest'); Prefix='workstation-DesktopTest'; Ids=@('desk-test-b01','desk-test-b02')}
)
foreach ($stage in $stages) {
    if (!(Test-Path -LiteralPath (Join-Path $lab $stage.File) -PathType Leaf)) { throw "Missing guest script: $($stage.File)" }
}

Add-Type -AssemblyName System.IO.Compression.FileSystem
function Get-CompletedStage($stage) {
    $files = @(Get-ChildItem -LiteralPath $inbox -Filter ($stage.Prefix+'-*.zip') -File)
    if (!$files.Count) { return }
    if ($files.Count -ne 1) { throw "Multiple $($stage.Key) archives exist. Review their provenance before continuing." }
    $archive = $files[0]
    $sidecar = (Get-Content -Raw -LiteralPath ($archive.FullName+'.sha256')).Trim()
    if ((Get-FileHash -LiteralPath $archive.FullName).Hash -ine $sidecar) { throw "Digest mismatch: $archive" }
    $zip = [IO.Compression.ZipFile]::OpenRead($archive.FullName)
    try {
        $reader = [IO.StreamReader]::new($zip.GetEntry('summary.json').Open())
        try { $summary = $reader.ReadToEnd() | ConvertFrom-Json } finally { $reader.Dispose() }
    } finally { $zip.Dispose() }
    if ($summary.dataset -cne 'test' -or $summary.freeze_sha256 -ine $FreezeSHA256) { throw "Unexpected dataset or freeze in $archive" }
    $rows = if ($stage.Key -in 'accounts','tasks') { $summary.runs } else { $summary.rows }
    if (($rows.run_id -join ',') -cne ($stage.Ids -join ',')) { throw "Incomplete or unexpected run selection in $archive" }
    foreach ($row in $rows) {
        $ok = switch ($stage.Key) {
            'tasks' { $row.action_success -is [bool] -and $row.action_success -and $row.cleanup -cin 'removed_or_absent','read_only' }
            'accounts' { $row.status -ceq 'collected' -and $row.cleanup -cin 'removed','read_only' }
            default { $row.status -ceq 'captured' }
        }
        if (!$ok) { throw "$($row.run_id) needs review. Preserve the archive $($archive.FullName)." }
    }
    return $archive
}

$mutex = [Threading.Mutex]::new($false,'Global\WinDetectLabTestSuite')
$locked = $false
try {
    try { $locked = $mutex.WaitOne(0) } catch [Threading.AbandonedMutexException] { $locked=$true }
    if (!$locked) { throw 'Another test suite wrapper is running.' }
    foreach ($stage in $stages) {
        $archive = Get-CompletedStage $stage
        if (!$archive) {
            $marker = Join-Path $progressDir ($stage.Key+'.started')
            if ([IO.File]::Exists($marker)) { throw "Interrupted $($stage.Key) capture. Review the guest evidence before retrying." }
            $cmdFile = Join-Path $lab $stage.File
            $cmdArgs = $stage.Args
            $childArgs = @('-NoProfile','-ExecutionPolicy','RemoteSigned','-File',$cmdFile) + $cmdArgs + @('-FreezeSHA256',$FreezeSHA256)
            New-Item -Path $marker -ItemType File -Value ([datetime]::UtcNow.ToString('o')) -ErrorAction Stop | Out-Null
            Write-Host "Collecting $($stage.Key)"
            & $bin @childArgs
            if ($LASTEXITCODE -ne 0) { throw "Collector $($stage.Key) exited with code $LASTEXITCODE. Review its output and saved evidence." }
            $archive = Get-CompletedStage $stage
            if (!$archive) { throw "No completed ZIP for $($stage.Key)." }
        }
        Write-Host "Captured $($stage.Key): $($archive.FullName)"
    }
    Write-Host 'All four guest archives are ready for host import and rule replay.'
} finally {
    if ($locked) { $mutex.ReleaseMutex() }
    $mutex.Dispose()
}
