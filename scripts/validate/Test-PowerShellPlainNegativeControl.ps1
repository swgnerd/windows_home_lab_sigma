# Paste the entire file into elevated Windows PowerShell 5.1 in WIN-DETECT-LAB.
# The child command ONLY prints LAB-PS-NEGATIVE-01. No downloads or OS changes.
# The wrapper saves evidence and runs the already installed Zircolite.
& {
    $ErrorActionPreference = 'Stop'
    if ($env:COMPUTERNAME -ne 'WIN-DETECT-LAB') {
        throw 'Run only inside WIN-DETECT-LAB, not on the host.'
    }
    if ($PSVersionTable.PSVersion.Major -ne 5 -or $PSVersionTable.PSVersion.Minor -ne 1 -or -not [Environment]::Is64BitProcess) {
        throw 'Use 64-bit Windows PowerShell 5.1.'
    }
    $labIdentity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $labPrincipal = [Security.Principal.WindowsPrincipal]::new($labIdentity)
    if (-not $labPrincipal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Open Windows PowerShell as administrator to read/export the logs.'
    }

    $labRunId = 'ps-plain-negative-01'
    $labRule = 'C:\Lab\rules\upstream\proc_creation_win_powershell_base64_encoded_cmd.yml'
    $labRuleId = 'ca2092a1-c273-4878-9b4b-0d60115bf5ea'
    $labExpectedHash = 'AAA77A412C21E6E98226E130B58F552C9E1A758BB0AE16822225B2FBC284B10C'
    $labTool = 'C:\Lab\tools\Zircolite-4.7.1-windows-x64\Zircolite.exe'
    $labPowerShell = Join-Path $env:WINDIR 'System32\WindowsPowerShell\v1.0\powershell.exe'
    foreach ($labFile in @($labRule, $labTool, $labPowerShell)) {
        if (-not (Test-Path -LiteralPath $labFile -PathType Leaf)) { throw "Missing file: $labFile" }
    }
    if ((Get-FileHash -LiteralPath $labRule -Algorithm SHA256).Hash -ne $labExpectedHash) {
        throw 'Rule SHA-256 mismatch. Check the import before running the control.'
    }
    $labSysmonChannel = 'Microsoft-Windows-Sysmon/Operational'
    $labPowerShellChannel = 'Microsoft-Windows-PowerShell/Operational'
    foreach ($labChannel in @($labSysmonChannel, $labPowerShellChannel)) {
        $labLogInfo = Get-WinEvent -ListLog $labChannel -ErrorAction Stop
        if (-not $labLogInfo.IsEnabled) { throw "Log disabled: $labChannel" }
    }
    foreach ($labDirectory in @('C:\Lab\evidence', 'C:\Lab\results')) {
        New-Item -ItemType Directory -Path $labDirectory -Force | Out-Null
        if (@(Get-ChildItem -LiteralPath $labDirectory -Filter ($labRunId + '*') -Force).Count -gt 0) {
            throw "Run files already exist in $labDirectory. Preserve them; do not rerun this action over old evidence."
        }
    }
    Set-Location -LiteralPath 'C:\Lab'
    $labUtf8 = [Text.UTF8Encoding]::new($false)
    $labSysmonEvtx = "C:\Lab\evidence\$labRunId-sysmon.evtx"
    $labPowerShellEvtx = "C:\Lab\evidence\$labRunId-powershell.evtx"
    $labRunPath = "C:\Lab\evidence\$labRunId-run.json"
    $labPrefix = "C:\Lab\results\$labRunId-ps-rule"

    # 1. Plain text command: no Base64 and no -EncodedCommand argument.
    $labScript = '$labText = ''LAB-PS-NEGATIVE-01''; Write-Output $labText'
    Write-Host "Source command: $labScript"
    Write-Host 'Launch argument: -Command (plain text)'

    # 2. Start a new process: entering code in the existing shell is not enough.
    $labStart = [datetime]::UtcNow
    $labOutput = @(& $labPowerShell -NoProfile -NonInteractive -Command $labScript)
    $labActionExit = $LASTEXITCODE
    $labEnd = [datetime]::UtcNow
    $labOutputConfirmed = ($labOutput.Count -eq 1 -and [string]$labOutput[0] -ceq 'LAB-PS-NEGATIVE-01')
    $labRun = [ordered]@{
        run_id = $labRunId
        scenario = 'PS-01'
        split = 'train'
        label = 'benign'
        purpose = 'negative_technical_control'
        expected_detection = $false
        computer = $env:COMPUTERNAME
        user = $labIdentity.Name
        start_utc = $labStart.ToString('o')
        end_utc = $labEnd.ToString('o')
        source_script = $labScript
        launch_parameter = '-Command'
        action_exit_code = $labActionExit
        action_output = $labOutput
        action_output_confirmed = $labOutputConfirmed
        rule_id = $labRuleId
        rule_sha256 = $labExpectedHash
        analysis_status = 'not_run'
    }
    [IO.File]::WriteAllText($labRunPath, ($labRun | ConvertTo-Json -Depth 6) + "`n", $labUtf8)
    Write-Host "Action output: $($labOutput -join ' | ')"
    Write-Host "Action LASTEXITCODE: $labActionExit"
    if ($labActionExit -ne 0 -or -not $labOutputConfirmed) {
        throw 'The harmless action did not produce the expected result. Run metadata saved; stop and investigate.'
    }

    # 3. Allow event delivery, then export BOTH full channels within the action window.
    # The delay does not extend the saved action window. No logs are cleared.
    Start-Sleep -Seconds 3
    $labQuery = "*[System[TimeCreated[@SystemTime >= '$($labRun.start_utc)' and @SystemTime <= '$($labRun.end_utc)']]]"
    & wevtutil.exe epl $labSysmonChannel $labSysmonEvtx "/q:$labQuery"
    if ($LASTEXITCODE -ne 0) { throw 'Sysmon export failed.' }
    & wevtutil.exe epl $labPowerShellChannel $labPowerShellEvtx "/q:$labQuery"
    if ($LASTEXITCODE -ne 0) { throw 'PowerShell export failed.' }

    # Read structured XML fields, not the localized Message.
    function Convert-LabEvent {
        param($Event)
        $labXml = [xml]$Event.ToXml()
        $labFields = @{
            EventID = [int]$Event.Id
            EventRecordID = [long]$Event.RecordId
            Channel = [string]$labXml.Event.System.Channel
            Computer = [string]$labXml.Event.System.Computer
            Provider = [string]$labXml.Event.System.Provider.Name
            ExecutionProcessID = [string]$labXml.Event.System.Execution.ProcessID
        }
        foreach ($labData in $labXml.Event.EventData.Data) {
            $labFields[[string]$labData.Name] = [string]$labData.'#text'
        }
        [pscustomobject]$labFields
    }
    $labProcessEvents = @(Get-WinEvent -Path $labSysmonEvtx -FilterXPath '*[System[EventID=1]]' -ErrorAction Stop | ForEach-Object { Convert-LabEvent $_ })
    $labTarget = @($labProcessEvents | Where-Object {
        $_.Provider -eq 'Microsoft-Windows-Sysmon' -and
        $_.Image -ieq $labPowerShell -and
        $_.CommandLine -like '* -Command *' -and
        $_.CommandLine -like '*LAB-PS-NEGATIVE-01*'
    })
    if ($labTarget.Count -ne 1) {
        throw "Expected exactly one target Sysmon event; found $($labTarget.Count). Preserve the exports and inspect them."
    }
    $labSource = $labTarget[0]
    if ($labSource.CommandLine -match '(?i) -e') {
        throw 'Unexpected -e prefix in the plain-command process. Inspect the source event.'
    }
    $labScriptEvents = @()
    try {
        $labScriptEvents = @(Get-WinEvent -Path $labPowerShellEvtx -FilterXPath '*[System[EventID=4104]]' -ErrorAction Stop | ForEach-Object { Convert-LabEvent $_ })
    }
    catch {
        if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') { throw }
    }
    $labChildScriptEvents = @($labScriptEvents | Where-Object {
        $_.ExecutionProcessID -eq [string]$labSource.ProcessId -and
        $_.ScriptBlockText -and $_.ScriptBlockText.Trim() -ceq $labScript
    })
    $labRun['source_event'] = $labSource
    $labRun['supporting_4104_record_ids'] = @($labChildScriptEvents | ForEach-Object { $_.EventRecordID })
    [IO.File]::WriteAllText($labRunPath, ($labRun | ConvertTo-Json -Depth 6) + "`n", $labUtf8)
    $labSource | Format-List EventID, EventRecordID, Image, CommandLine, User, ParentImage

    # 4. Apply only the pinned rule to the Sysmon export.
    & $labTool --events $labSysmonEvtx --ruleset $labRule -p sysmon -p windows-logsources --no-event-filter --rule-prefilter off --performance-json ($labPrefix + '-performance.json') -o ($labPrefix + '.json') -l ($labPrefix + '.log')
    $labToolExit = $LASTEXITCODE
    $labRun['zircolite_exit_code'] = $labToolExit
    $labRun['analysis_status'] = 'executed_pending_verification'
    [IO.File]::WriteAllText($labRunPath, ($labRun | ConvertTo-Json -Depth 6) + "`n", $labUtf8)
    if ($labToolExit -ne 0) { throw "Zircolite exit $labToolExit. Preserve and inspect its log." }
    # Empty input, skipped rules, partial processing and SQL errors are not a pass.
    # Field names are from the Zircolite 4.7.1 performance report, schema 1.
    $labPerformance = Get-Content -LiteralPath ($labPrefix + '-performance.json') -Raw -Encoding UTF8 | ConvertFrom-Json -ErrorAction Stop
    if ($labPerformance.schema_version -ne 1 -or $labPerformance.status -ne 'complete' -or [long]$labPerformance.events -le 0 -or $labPerformance.settings.rule_prefilter -ne 'off') {
        throw 'Processing was incomplete, empty, or used unexpected settings. Inspect the performance report and log.'
    }
    $labFileReports = @($labPerformance.files)
    if ($labFileReports.Count -ne 1) { throw 'Expected exactly one processed Sysmon export.' }
    $labFileReport = $labFileReports[0]
    foreach ($labRequiredField in @('status', 'events', 'pruned_rules', 'rule_errors')) {
        if ($null -eq $labFileReport.PSObject.Properties[$labRequiredField]) {
            throw "Missing performance field: $labRequiredField"
        }
    }
    if ($labFileReport.status -ne 'complete' -or [long]$labFileReport.events -le 0 -or [long]$labFileReport.pruned_rules -ne 0 -or $null -eq $labFileReport.rule_errors -or @($labFileReport.rule_errors.PSObject.Properties).Count -ne 0) {
        throw 'File processing was incomplete or a rule was skipped/failed. This is not a valid negative control.'
    }
    $labJsonText = Get-Content -LiteralPath ($labPrefix + '.json') -Raw -Encoding UTF8
    if ($labJsonText -notmatch '^\s*\[\s*\]\s*$') {
        throw 'Expected an empty JSON array []. Preserve the actual result and inspect any detections; do not call this control passed.'
    }
    $labRun['analysis_status'] = 'negative_control_passed'
    $labRun['detection_count'] = 0
    $labRun['processing_status'] = $labPerformance.status
    $labRun['processed_events'] = $labPerformance.events
    $labRun['pruned_rules'] = $labFileReport.pruned_rules
    [IO.File]::WriteAllText($labRunPath, ($labRun | ConvertTo-Json -Depth 6) + "`n", $labUtf8)

    # 5. Record measured values. This is a benign technical control, not an attack metric.
    $labSummary = @(
        "Run: $labRunId; PS-01; train; benign; negative technical control"
        "UTC: $($labRun.start_utc) .. $($labRun.end_utc)"
        "Action LASTEXITCODE: $labActionExit; marker output confirmed: $labOutputConfirmed"
        "Rule: Suspicious Encoded PowerShell Command Line; $labRuleId"
        "Rule SHA256: $labExpectedHash"
        'Pipelines: sysmon, windows-logsources'
        "Zircolite LASTEXITCODE: $labToolExit"
        'Command mode: -Command; no Base64'
        'Expected detections: 0; actual detections: 0; result JSON: []'
        "Source Sysmon EventRecordID: $($labSource.EventRecordID); target process found in EVTX: True"
        "Processing status: $($labPerformance.status); processed events: $($labPerformance.events)"
        'Pruned rules: 0; rule errors: 0; literal prefilter: off'
        "Supporting child 4104 found: $($labChildScriptEvents.Count -gt 0)"
        'Outcome: negative control passed on a nonempty Sysmon export.'
        'Limit: zero detections in this run does not prove zero false positives on all legitimate PowerShell.'
        'The positive control uses the same pinned rule and pipelines; its results remain separate.'
        'Review the saved Zircolite log for warnings. The empty detection JSON contains no SQL.'
    )
    [IO.File]::WriteAllText(($labPrefix + '-summary.txt'), ($labSummary -join "`n") + "`n", $labUtf8)
    $labEvidenceFiles = @($labRule, $labSysmonEvtx, $labPowerShellEvtx, $labRunPath, ($labPrefix + '.json'), ($labPrefix + '.log'), ($labPrefix + '-performance.json'), ($labPrefix + '-summary.txt'))
    $labHashLines = @($labEvidenceFiles | ForEach-Object {
        $labFileHash = Get-FileHash -LiteralPath $_ -Algorithm SHA256
        $labFileHash.Hash + '  ' + $labFileHash.Path
    })
    [IO.File]::WriteAllText(($labPrefix + '-hashes.txt'), ($labHashLines -join "`n") + "`n", $labUtf8)
    Write-Host "Zircolite LASTEXITCODE: $labToolExit"
    Write-Host "Source Sysmon EventRecordID: $($labSource.EventRecordID)"
    Write-Host "Processing status: $($labPerformance.status); events: $($labPerformance.events)"
    Write-Host 'Detections: None; JSON: []'
    Write-Host "Supporting 4104 found: $($labChildScriptEvents.Count -gt 0)"
    Write-Host "NEGATIVE CONTROL PASSED. Summary and $($labEvidenceFiles.Count) hashes saved: $labPrefix"
    if ($labChildScriptEvents.Count -eq 0) {
        Write-Warning 'The Sysmon rule control passed, but child 4104 was not found. Investigate PowerShell telemetry separately.'
    }
}
