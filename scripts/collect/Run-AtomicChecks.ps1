# Fixed supplementary observations for WIN-DETECT-LAB.
[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
$actor = [Security.Principal.WindowsIdentity]::GetCurrent()
if ($actor.Name -ine 'WIN-DETECT-LAB\labadmin' -or $env:COMPUTERNAME -ine 'WIN-DETECT-LAB' -or
    $PSVersionTable.PSVersion.ToString(2) -ne '5.1' -or ![Environment]::Is64BitProcess -or
    !([Security.Principal.WindowsPrincipal]::new($actor)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Open Administrator: Windows PowerShell (64-bit) as labadmin inside WIN-DETECT-LAB.'
}
$planPath = Join-Path $PSScriptRoot 'selected-tests.json'
$planHash = (Get-FileHash -LiteralPath $planPath).Hash
if ($planHash -cne 'CED24AF4A65A440D3986528409F62F42D12CEBE8ABF6FF9EC9A8951991798011') { throw 'The supplementary test plan differs.' }
$plan = Get-Content -LiteralPath $planPath -Raw -Encoding UTF8 | ConvertFrom-Json
if ((Get-FileHash -LiteralPath 'C:\Lab\freeze.json').Hash -cne $plan.sigma_freeze_sha256) { throw 'The Sigma freeze differs.' }
$scripts = [ordered]@{
    account='Invoke-AtomicAccountObservation.ps1'
    powershell='Invoke-AtomicPsObservation.ps1'
    task='Invoke-AtomicTaskObservation.ps1'
}
$codeHashes = [ordered]@{'Run-AtomicChecks.ps1'=(Get-FileHash -LiteralPath $PSCommandPath).Hash}
foreach ($name in $scripts.Values) {
    $path = Join-Path $PSScriptRoot $name
    $codeHashes[$name] = (Get-FileHash -LiteralPath $path).Hash
    . $path
}
foreach ($channel in 'Security','Microsoft-Windows-Sysmon/Operational','Microsoft-Windows-PowerShell/Operational') {
    if (!(Get-WinEvent -ListLog $channel -ErrorAction Stop).IsEnabled) { throw "Channel disabled: $channel" }
}
$batch = [guid]::NewGuid().ToString('N')
$root = [IO.Directory]::CreateDirectory("C:\Lab\evidence\atomic-series-$batch").FullName
$transfer = [IO.Directory]::CreateDirectory('C:\Lab\transfer').FullName
$summary = [ordered]@{dataset=$plan.dataset;batch_id=$batch;host=$env:COMPUTERNAME;user=$actor.Name
    commit=$plan.commit;plan_sha256=$planHash;freeze_sha256=$plan.sigma_freeze_sha256
    collectors=$codeHashes;started_utc=[datetime]::UtcNow.ToString('o');groups=@();files=[ordered]@{}}
$lock = [Threading.Mutex]::new($false,'Global\WinDetectLabTrainRun')
$held = $false
try {
    try { $held = $lock.WaitOne(0) } catch [Threading.AbandonedMutexException] { $held = $true }
    if (!$held) { throw 'Another lab measurement is running.' }
    foreach ($group in $scripts.Keys) {
        Write-Host "Collecting Atomic $group..."
        try {
            switch ($group) {
                account    { Invoke-AtomicAccountObservation -Dir $root }
                powershell { Invoke-AtomicPsObservation -Dir $root }
                task       { Invoke-AtomicTaskObservation -Dir $root }
            }
            $summary.groups += [pscustomobject]@{id=$group;status='collected';message=''}
        } catch {
            $summary.groups += [pscustomobject]@{id=$group;status='review';message=$_.Exception.Message}
            Write-Warning "$group - $($_.Exception.Message)"
        }
    }
    $summary.ended_utc = [datetime]::UtcNow.ToString('o')
    foreach ($file in Get-ChildItem -LiteralPath $root -File -Recurse | Sort-Object FullName) {
        $key = $file.FullName.Substring($root.Length + 1).Replace('\','/')
        $summary.files[$key] = (Get-FileHash -LiteralPath $file.FullName).Hash
    }
    [IO.File]::WriteAllText((Join-Path $root 'capture.json'),($summary | ConvertTo-Json -Depth 8),[Text.UTF8Encoding]::new($false))
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $archive = Join-Path $transfer "atomic-series-$batch.zip"
    [IO.Compression.ZipFile]::CreateFromDirectory($root,$archive + '.partial')
    [IO.File]::Move($archive + '.partial',$archive)
    $digest = (Get-FileHash -LiteralPath $archive).Hash
    [IO.File]::WriteAllText(($archive + '.sha256'),$digest,[Text.Encoding]::ASCII)
    $summary.groups | Format-Table -AutoSize | Out-Host
    Write-Host "Archive: $archive"
    Write-Host "SHA256: $digest"
    if (@($summary.groups | Where-Object status -ne 'collected').Count) { throw 'Some observations need review. Preserve this archive.' }
} finally {
    if ($held) { $lock.ReleaseMutex() }
    $lock.Dispose()
}
