# Run inside WIN-DETECT-LAB after recording the three rule results.
# The caller can select a run with $PsPlainRunId and an analysis with $PsPlainComparisonPath.
& {
    $ErrorActionPreference = 'Stop'
    $global:PsPlainArchivePath = $null
    $global:PsPlainArchiveSHA256 = $null
    if ($env:COMPUTERNAME -ne 'WIN-DETECT-LAB') { throw 'Run this in WIN-DETECT-LAB.' }
    $runId = Get-Variable -Name PsPlainRunId -ValueOnly -ErrorAction SilentlyContinue
    if ($null -eq $runId) { $runId = 'ps-train-b03' }
    if ($runId -cnotmatch '^ps-train-(?:a0[1-3]|b0[1-6])$') { throw "Unsupported PowerShell run: $runId" }
    $legacyPassOnly = $runId -in 'ps-train-b03', 'ps-train-b04', 'ps-train-b05'
    if ($runId -eq 'ps-train-b03') {
        $global:PsB03ArchivePath = $null
        $global:PsB03ArchiveSHA256 = $null
    }
    $evidence = "C:\Lab\evidence\$runId"
    $results = "C:\Lab\results\$runId"
    $comparisons = @(Get-ChildItem -LiteralPath $results -Directory | Where-Object Name -Match '^analysis-[0-9a-f]{32}$' |
        ForEach-Object { Get-Item -LiteralPath (Join-Path $_.FullName 'comparison.json') -ErrorAction SilentlyContinue } |
        Select-Object -ExpandProperty FullName)
    if (!$comparisons.Count) { throw "No comparison.json under $results." }
    $path = Get-Variable -Name PsPlainComparisonPath -ValueOnly -ErrorAction SilentlyContinue
    if ($null -eq $path) {
        if ($comparisons.Count -eq 1) {
            $path = $comparisons[0]
        } else {
            $comparisons | Out-Host
            $path = (Read-Host 'Paste the full comparison.json path from your completed analysis').Trim().Trim('"')
        }
    }
    if ($path -notin $comparisons) { throw "Selected comparison.json was not found under ${results}: $path" }
    $comparison = Get-Content -LiteralPath $path -Raw -Encoding UTF8 | ConvertFrom-Json
    $ruleNames = 'ACCOUNT-01', 'PS-01', 'TASK-01'
    $rows = @($comparison.results)
    if ($comparison.run_id -ne $runId -or $rows.Count -ne 3 -or @(Compare-Object $ruleNames $rows.Rule).Count) {
        throw "Expected results for ACCOUNT-01, PS-01 and TASK-01 in $path."
    }
    if ($legacyPassOnly -and @($rows | Where-Object Status -NE 'PASS').Count) {
        throw "Expected three passing results in $path."
    }
    $analysis = Split-Path -Parent $path
    $export = Get-Item -LiteralPath $comparison.export_directory
    if (!$export.PSIsContainer -or $export.Parent.FullName -ine $evidence -or $export.Name -notmatch '^export-[0-9a-f]{32}$') {
        throw 'The comparison must point to an export for this run.'
    }

    $entries = [ordered]@{'action.json' = (Join-Path $evidence 'action.json')}
    $scriptPath = $null
    if ($runId -eq 'ps-train-b06') {
        $scriptPath = 'C:\Lab\Get-ReportFolder.ps1'
        $scriptHash = '9DCDE5C0B6B3BA3899C7868E2784DB3EA08829D94756A8A7F297AE3F4EB7E5B8'
    } elseif ($runId -eq 'ps-train-b05') {
        $scriptPath = 'C:\Lab\Get-RowTotal.ps1'
        $scriptHash = 'E8E471AE1EE8A374E9CEEBC86EC1AE736CB178441AE4C8C0F1DBB6C64F127947'
    }
    if ($scriptPath) {
        $action = Get-Content -LiteralPath $entries['action.json'] -Raw -Encoding UTF8 | ConvertFrom-Json
        if ($action.run_id -cne $runId -or $action.script_path -ine $scriptPath -or $action.script_sha256 -ine $scriptHash) {
            throw "The script path or pre-run hash in action.json differs from the $runId passport."
        }
    }
    $exportFiles = 'sysmon.evtx', 'powershell.evtx', 'security.evtx', 'source.json', 'user-account-management-at-export.txt', 'sha256.txt'
    $reference = 'security-with-reference.evtx'
    if (Test-Path -LiteralPath (Join-Path $export.FullName $reference) -PathType Leaf) { $exportFiles += $reference }
    foreach ($name in $exportFiles) { $entries["export/$name"] = Join-Path $export.FullName $name }
    $analysisFiles = 'comparison.json', 'sha256.txt'
    foreach ($rule in $ruleNames) {
        foreach ($name in "$rule.json", "$rule.log", "$rule-performance.json") {
            # An engine error can stop before producing every artifact. Keep what it wrote.
            if ($legacyPassOnly -or (Test-Path -LiteralPath (Join-Path $analysis $name) -PathType Leaf)) { $analysisFiles += $name }
        }
    }
    foreach ($name in $analysisFiles) { $entries["analysis/$name"] = Join-Path $analysis $name }
    foreach ($file in $entries.Values) {
        if (!(Test-Path -LiteralPath $file -PathType Leaf)) { throw "Required file missing: $file" }
    }

    Add-Type -AssemblyName System.IO.Compression, System.IO.Compression.FileSystem
    function Add-VerifiedScriptCopy($zip, $path, $expectedHash) {
        try { $stream = [IO.File]::OpenRead($path) }
        catch {
            Write-Warning "Input script unavailable for packaging: $path. Its pre-run hash is recorded in action.json."
            return
        }
        try {
            if ((Get-FileHash -InputStream $stream -Algorithm SHA256).Hash -ine $expectedHash) {
                Write-Warning 'Input script has changed. Skipping the copy; its pre-run hash is recorded in action.json.'
                return
            }
            $stream.Position = 0
            $target = $zip.CreateEntry(('input/' + [IO.Path]::GetFileName($path))).Open()
            try { $stream.CopyTo($target) } finally { $target.Dispose() }
        } finally { $stream.Dispose() }
    }
    $outDir = [IO.Directory]::CreateDirectory('C:\Lab\transfer').FullName
    $archive = Join-Path $outDir ("$runId-" + [guid]::NewGuid().ToString('N') + '.zip')
    $partial = "$archive.partial"
    $zip = [IO.Compression.ZipFile]::Open($partial, [IO.Compression.ZipArchiveMode]::Create)
    try {
        try {
            foreach ($entry in $entries.GetEnumerator()) {
                $null = [IO.Compression.ZipFileExtensions]::CreateEntryFromFile($zip, $entry.Value, $entry.Key,
                    [IO.Compression.CompressionLevel]::Optimal)
            }
            if ($scriptPath) { Add-VerifiedScriptCopy $zip $scriptPath $scriptHash }
        } finally { $zip.Dispose() }
        [IO.File]::Move($partial, $archive)
    } finally {
        if ([IO.File]::Exists($partial)) { [IO.File]::Delete($partial) }
    }
    $global:PsPlainArchiveSHA256 = (Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash
    $global:PsPlainArchivePath = $archive
    if ($runId -eq 'ps-train-b03') {
        $global:PsB03ArchivePath = $archive
        $global:PsB03ArchiveSHA256 = $global:PsPlainArchiveSHA256
    }
    Write-Host "Archive: $archive"
    Write-Host "SHA256:  $global:PsPlainArchiveSHA256"
}
