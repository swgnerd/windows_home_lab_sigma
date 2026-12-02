[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
if ($env:COMPUTERNAME -ine 'WIN-DETECT-LAB') { throw 'Run this file inside WIN-DETECT-LAB.' }
$bin = Join-Path $env:WINDIR 'System32\WindowsPowerShell\v1.0\powershell.exe'
$inbox = 'C:\Lab\transfer'
Add-Type -AssemblyName System.IO.Compression.FileSystem
function Has-Archive($pattern, $expectedCount, $id) {
    foreach ($file in (Get-ChildItem -LiteralPath $inbox -Filter $pattern -File)) {
        if (!(Test-Path -LiteralPath ($file.FullName+'.sha256'))) { continue }
        $zip = [IO.Compression.ZipFile]::OpenRead($file.FullName)
        try {
            $entry = $zip.GetEntry('summary.json')
            if (!$entry) { continue }
            $reader = [IO.StreamReader]::new($entry.Open())
            try { $summary = $reader.ReadToEnd() | ConvertFrom-Json } finally { $reader.Dispose() }
            $rows = if ($null -ne $summary.rows) { $summary.rows } else { $summary.runs }
            if (@($rows).Count -eq $expectedCount -and $rows.run_id -contains $id) { return $true }
        } finally { $zip.Dispose() }
    }
    return $false
}
if (!(Has-Archive 'task-series-train-*.zip' 10 'task-train-boundary-01')) {
    & $bin -NoProfile -ExecutionPolicy RemoteSigned -File C:\Lab\Invoke-TaskSeries.ps1 -Phase train
    if ($LASTEXITCODE -ne 0 -and !(Has-Archive 'task-series-train-*.zip' 10 'task-train-boundary-01')) { throw 'Task capture did not finish. See the message above.' }
}
if (!(Has-Archive 'account-train-*.zip' 3 'acc-train-a03')) {
    & $bin -NoProfile -ExecutionPolicy RemoteSigned -File C:\Lab\Run-Accounts-FinalTrain.ps1
    if ($LASTEXITCODE -ne 0 -and !(Has-Archive 'account-train-*.zip' 3 'acc-train-a03')) { throw 'Account capture did not finish. See the message above.' }
}
if (!(Has-Archive 'workstation-DesktopTrain-*.zip' 2 'desk-train-b01')) {
    & $bin -NoProfile -ExecutionPolicy RemoteSigned -File C:\Lab\Record-Workstation.ps1 -Group DesktopTrain
    if ($LASTEXITCODE -ne 0) { throw 'Desktop capture requires review.' }
}
Write-Host 'Train capture finished. The ZIP archives and hashes are in C:\Lab\transfer.'
