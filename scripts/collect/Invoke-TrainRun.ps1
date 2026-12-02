# Guest workflow. New-TrainKit.ps1 bundles the same three stages for offline use.
[CmdletBinding()]
param(
    [ValidateSet('ps-train-a01','ps-train-a02','ps-train-a03','ps-train-b01','ps-train-b02',
        'ps-train-b03','ps-train-b04','ps-train-b05','ps-train-b06')]
    [string]$RunId = 'ps-train-b06',
    [hashtable]$Stages = @{
        Export = { & (Join-Path $workflowRoot 'Export-PsTrainB03.ps1') }
        Check  = { & (Join-Path $workflowRoot '..\validate\Test-PsTrainB03Rules.ps1') }
        Pack   = { & (Join-Path $workflowRoot 'Publish-PsTrainB03Archive.ps1') }
    }
)

$ErrorActionPreference = 'Stop'
$workflowRoot = $PSScriptRoot
$PsPlainRunId = $RunId.ToLowerInvariant()
$calculation = $null
if ($PsPlainRunId -cmatch '^ps-train-(a0[1-3]|b0[12])$') {
    if (!(Get-Command Get-LocalCalculationProfile -CommandType Function -ErrorAction SilentlyContinue)) {
        . (Join-Path $workflowRoot 'LocalCalculationProfiles.ps1')
    }
    $calculation = Get-LocalCalculationProfile -RunId $PsPlainRunId
}
$lab = 'C:\Lab'
$evidence = Join-Path $lab "evidence\$PsPlainRunId"
$results = Join-Path $lab "results\$PsPlainRunId"
$actionPath = Join-Path $evidence 'action.json'
$receiptPath = Join-Path $evidence 'transfer.json'
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
if ($env:COMPUTERNAME -ine 'WIN-DETECT-LAB' -or $identity.Name -ine 'WIN-DETECT-LAB\labadmin' -or
    $PSVersionTable.PSVersion.ToString(2) -ne '5.1' -or ![Environment]::Is64BitProcess -or
    !([Security.Principal.WindowsPrincipal]::new($identity)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Open 64-bit Windows PowerShell 5.1 as administrator in WIN-DETECT-LAB, signed in as labadmin.'
}

function Save-NewJson($path, $value) {
    $part = "$path.$([guid]::NewGuid().ToString('N')).tmp"
    $value | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $part -Encoding UTF8
    [IO.File]::Move($part, $path)
}

# Resume a completed stage by its manifest. Never choose the most favorable result.
function Get-StageDirectory($parent, $prefix, $requiredFile) {
    if (!(Test-Path -LiteralPath $parent -PathType Container)) { return }
    $candidates = @(Get-ChildItem -LiteralPath $parent -Directory | Where-Object {
        $_.Name -match "^$prefix-[0-9a-f]{32}$" -and
        (Test-Path -LiteralPath (Join-Path $_.FullName 'sha256.txt') -PathType Leaf) -and
        (Test-Path -LiteralPath (Join-Path $_.FullName $requiredFile) -PathType Leaf)
    })
    if ($candidates.Count -gt 1) { throw "Multiple completed stages under $parent. Inspect their evidence before selecting one." }
    if ($candidates.Count -eq 1) { $candidates[0].FullName }
}

function Initialize-FolderNameInput {
    $folder = Join-Path $lab 'MonthlyReports'
    $file = Join-Path $lab 'Get-ReportFolder.ps1'
    $expectedHash = '9DCDE5C0B6B3BA3899C7868E2784DB3EA08829D94756A8A7F297AE3F4EB7E5B8'
    $null = [IO.Directory]::CreateDirectory($folder)
    if (!(Test-Path -LiteralPath $file)) {
        $body = @('$folder = Get-Item -LiteralPath ''C:\Lab\MonthlyReports'' -ErrorAction Stop', '$folder.Name') -join [Environment]::NewLine
        $bytes = [Text.Encoding]::UTF8.GetBytes($body)
        $stream = [IO.File]::Open($file, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write)
        try { $stream.Write($bytes, 0, $bytes.Length) } finally { $stream.Dispose() }
    }
    $hash = (Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash
    if ($hash -ne $expectedHash) { throw "Existing $file differs from the preregistered script. Inspect it before measuring." }
    [pscustomobject]@{ Path = $file; Hash = $hash }
}

function Start-MeasuredAction {
    if ($calculation) {
        $childArgs = @('-NoProfile', '-NonInteractive', '-EncodedCommand', $calculation.Token)
        $expectedOutput = $calculation.Output
        $record = [ordered]@{ command = $calculation.Body; encoded_command = $calculation.Token }
    } else {
        $inputFile = Initialize-FolderNameInput
        $childArgs = @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'RemoteSigned', '-File', $inputFile.Path)
        $expectedOutput = 'MonthlyReports'
        $record = [ordered]@{ script_path = $inputFile.Path; script_sha256 = $inputFile.Hash }
    }
    $null = New-Item -ItemType Directory -Path $evidence
    $exe = Join-Path $PSHOME 'powershell.exe'
    $start = [datetime]::UtcNow
    $lines = @()
    $code = $null
    $actionError = $null
    try {
        $lines = @(& $exe @childArgs)
        $code = $LASTEXITCODE
    } catch { $actionError = $_.Exception.Message }
    $end = [datetime]::UtcNow
    $record += [ordered]@{
        run_id = $PsPlainRunId; host = $env:COMPUTERNAME; user = $identity.Name; parent_pid = $PID
        image = $exe; arguments = $childArgs
        start_utc = $start.ToString('o'); end_utc = $end.ToString('o'); stdout = $lines
        action_exit_code = $code; action_error = $actionError
        action_success = (!$actionError -and $code -eq 0 -and $lines.Count -eq 1 -and $lines[0] -ceq $expectedOutput)
    }
    Save-NewJson $actionPath $record
}

function Show-Transfer($receipt) {
    $zip = Get-Item -LiteralPath $receipt.archive
    if ($zip.DirectoryName -ine (Join-Path $lab 'transfer') -or $zip.Name -notmatch "^$PsPlainRunId-[0-9a-f]{32}\.zip$" -or
        $receipt.run_id -ne $PsPlainRunId -or (Get-FileHash -LiteralPath $zip.FullName -Algorithm SHA256).Hash -ine $receipt.sha256 -or
        (Get-Content -LiteralPath ($zip.FullName + '.sha256') -Raw).Trim() -ine $receipt.sha256) {
        throw "Cannot verify transfer receipt: $receiptPath"
    }
    Write-Host "Rules: $($receipt.rule_summary)"
    Write-Host "Copy from guest: $($zip.FullName) and $($zip.Name).sha256"
    Write-Host "SHA256: $($receipt.sha256)"
}

$mutex = [Threading.Mutex]::new($false, 'Global\WinDetectLabTrainRun')
$locked = $false
try {
    try { $locked = $mutex.WaitOne(0) } catch [Threading.AbandonedMutexException] { $locked = $true }
    if (!$locked) { throw 'Another train run is active in this VM.' }
    if (Test-Path -LiteralPath $receiptPath -PathType Leaf) {
        Show-Transfer (Get-Content -Raw -LiteralPath $receiptPath -Encoding UTF8 | ConvertFrom-Json)
        return
    }
    if (!(Test-Path -LiteralPath $actionPath -PathType Leaf)) {
        if (!$calculation -and $PsPlainRunId -ne 'ps-train-b06') { throw "Resume requires the original $actionPath." }
        if (Test-Path -LiteralPath $evidence) { throw "An earlier attempt reserved $evidence. Inspect it before repeating any action." }
        # Sysmon includes the parent's command line on the child's process-creation event.
        if ([Environment]::CommandLine -match 'ps-(?:train|test)-|(?:Run-Train|Invoke-TrainRun)\.ps1') {
            throw 'Start the portable guest script without a run ID on its command line.'
        }
        foreach ($channel in 'Security','Microsoft-Windows-Sysmon/Operational','Microsoft-Windows-PowerShell/Operational') {
            if (!(Get-WinEvent -ListLog $channel).IsEnabled) { throw "Enable $channel before measuring." }
        }
        foreach ($required in 'tools\Zircolite-4.7.1-windows-x64\Zircolite.exe','rules\upstream\win_security_user_creation.yml',
            'rules\upstream\proc_creation_win_powershell_base64_encoded_cmd.yml','rules\upstream\proc_creation_win_schtasks_creation.yml') {
            if (!(Test-Path -LiteralPath (Join-Path $lab $required) -PathType Leaf)) { throw "Missing prerequisite: $required" }
        }
        Start-MeasuredAction
    }
    $action = Get-Content -LiteralPath $actionPath -Raw -Encoding UTF8 | ConvertFrom-Json
    if ($action.run_id -cne $PsPlainRunId -or $action.action_success -isnot [bool] -or !$action.action_success) {
        throw "Inspect the recorded outcome in $actionPath."
    }
    $analysis = Get-StageDirectory $results 'analysis' 'comparison.json'
    if ($analysis) {
        $global:PsPlainComparisonPath = Join-Path $analysis 'comparison.json'
    } else {
        $global:PsPlainExportPath = Get-StageDirectory $evidence 'export' 'source.json'
        if (!$global:PsPlainExportPath) {
            $ready = [datetimeoffset]::Parse($action.end_utc).UtcDateTime.AddSeconds(6)
            $wait = ($ready - [datetime]::UtcNow).TotalMilliseconds
            if ($wait -gt 7000) { throw "Action end time is in the future. Inspect $actionPath." }
            if ($wait -gt 0) { Start-Sleep -Milliseconds ([int][Math]::Ceiling($wait)) }
            & $Stages.Export
            if (!$global:PsPlainExportPath) { throw "Export did not finish. Inspect $evidence." }
        }
        if ($PsPlainRunId -eq 'ps-train-b03') { $global:PsB03ExportPath = $global:PsPlainExportPath }
        $global:PsPlainComparisonPath = $null
        & $Stages.Check
        if (!$global:PsPlainComparisonPath) { throw "Analysis did not finish. Inspect $results." }
    }
    $comparison = Get-Content -Raw -Encoding UTF8 -LiteralPath $global:PsPlainComparisonPath | ConvertFrom-Json
    $global:PsPlainArchivePath = $null
    & $Stages.Pack
    if (!$global:PsPlainArchivePath -or !$global:PsPlainArchiveSHA256) { throw "Packaging did not finish. Source report: $global:PsPlainComparisonPath" }
    [IO.File]::WriteAllText(($global:PsPlainArchivePath + '.sha256'), $global:PsPlainArchiveSHA256 + [Environment]::NewLine, [Text.Encoding]::ASCII)
    $receipt = [pscustomobject]@{
        run_id = $PsPlainRunId; comparison = $global:PsPlainComparisonPath
        rule_summary = (@($comparison.results | ForEach-Object { "$($_.Rule)=$($_.Status)" }) -join ', ')
        archive = $global:PsPlainArchivePath; sha256 = $global:PsPlainArchiveSHA256
    }
    Save-NewJson $receiptPath $receipt
    Show-Transfer $receipt
} finally {
    if ($locked) { $mutex.ReleaseMutex() }
    $mutex.Dispose()
}
