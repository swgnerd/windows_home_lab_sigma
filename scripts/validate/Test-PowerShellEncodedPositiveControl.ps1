# Paste the entire file into elevated Windows PowerShell 5.1 in WIN-DETECT-LAB.
# The child command ONLY prints LAB-PS-POSITIVE-01. No downloads or OS changes.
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

    $labRunId = 'ps-encoded-positive-01'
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

    # 1. The source is visible BEFORE encoding. Encoding is UTF-16LE -> Base64.
    $labScript = '$labText = ''LAB-PS-POSITIVE-01''; Write-Output $labText'
    $labEncoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($labScript))
    if (-not $labEncoded.StartsWith('JAB')) { throw 'Unexpected Base64 prefix for the positive control.' }
    Write-Host "Source command: $labScript"
    Write-Host "Base64 prefix: $($labEncoded.Substring(0, 12))"

    # 2. Start a new process: entering code in the existing shell is not enough.
    $labStart = [datetime]::UtcNow
    $labOutput = @(& $labPowerShell -NoProfile -NonInteractive -EncodedCommand $labEncoded)
    $labActionExit = $LASTEXITCODE
    $labEnd = [datetime]::UtcNow
    $labOutputConfirmed = ($labOutput.Count -eq 1 -and [string]$labOutput[0] -ceq 'LAB-PS-POSITIVE-01')
    $labRun = [ordered]@{
        run_id = $labRunId
        scenario = 'PS-01'
        split = 'train'
        label = 'benign'
        purpose = 'positive_technical_control'
        expected_detection = $true
        computer = $env:COMPUTERNAME
        user = $labIdentity.Name
        start_utc = $labStart.ToString('o')
        end_utc = $labEnd.ToString('o')
        source_script = $labScript
        encoded_command = $labEncoded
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
        $_.CommandLine -like '* -EncodedCommand *' -and
        $_.CommandLine -like ('*' + $labEncoded + '*')
    })
    if ($labTarget.Count -ne 1) {
        throw "Expected exactly one target Sysmon event; found $($labTarget.Count). Preserve the exports and inspect them."
    }
    $labSource = $labTarget[0]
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
    & $labTool --events $labSysmonEvtx --ruleset $labRule -p sysmon -p windows-logsources --no-event-filter --rule-prefilter off -o ($labPrefix + '.json') -l ($labPrefix + '.log')
    $labToolExit = $LASTEXITCODE
    $labRun['zircolite_exit_code'] = $labToolExit
    $labRun['analysis_status'] = 'executed_pending_verification'
    [IO.File]::WriteAllText($labRunPath, ($labRun | ConvertTo-Json -Depth 6) + "`n", $labUtf8)
    if ($labToolExit -ne 0) { throw "Zircolite exit $labToolExit. Preserve and inspect its log." }
    $labDetections = @(Get-Content -LiteralPath ($labPrefix + '.json') -Raw -Encoding UTF8 | ConvertFrom-Json -ErrorAction Stop)
    $labRuleDetections = @($labDetections | Where-Object { $_.id -eq $labRuleId })
    $labMatches = @($labRuleDetections | ForEach-Object { $_.matches })
    $labTargetMatches = @($labMatches | Where-Object {
        [long]$_.EventRecordID -eq [long]$labSource.EventRecordID -and
        [int]$_.EventID -eq 1 -and
        $_.Channel -eq $labSysmonChannel -and
        $_.Computer -eq $labSource.Computer -and
        $_.Image -ieq $labSource.Image -and
        $_.CommandLine -ceq $labSource.CommandLine
    })
    if ($labTargetMatches.Count -eq 0) {
        throw 'No Sigma match on the target source event. Do not mark the control as passed; inspect the JSON and log.'
    }
    $labRun['analysis_status'] = 'positive_control_passed'
    $labRun['target_match_count'] = $labTargetMatches.Count
    [IO.File]::WriteAllText($labRunPath, ($labRun | ConvertTo-Json -Depth 6) + "`n", $labUtf8)

    # 5. Record measured values. This is a benign technical control, not an attack metric.
    $labSummary = @(
        "Run: $labRunId; PS-01; train; benign; positive technical control"
        "UTC: $($labRun.start_utc) .. $($labRun.end_utc)"
        "Action LASTEXITCODE: $labActionExit; marker output confirmed: $labOutputConfirmed"
        "Rule: Suspicious Encoded PowerShell Command Line; $labRuleId"
        "Rule SHA256: $labExpectedHash"
        'Pipelines: sysmon, windows-logsources'
        "Zircolite LASTEXITCODE: $labToolExit"
        "Rule matched events in window: $($labMatches.Count)"
        "Target matched events: $($labTargetMatches.Count)"
        "Source EventRecordID: $($labSource.EventRecordID); JSON EventRecordID and fields match: True"
        "Supporting child 4104 found: $($labChildScriptEvents.Count -gt 0)"
        'Outcome: positive control passed on the target Sysmon event.'
        'Limit: this does not prove malicious intent, all encoded commands coverage, or attack recall.'
        'Review the saved Zircolite log for warnings and the SQL in the detection JSON.'
        'SQL:'
        ($labRuleDetections.sigma -join "`n")
    )
    [IO.File]::WriteAllText(($labPrefix + '-summary.txt'), ($labSummary -join "`n") + "`n", $labUtf8)
    $labEvidenceFiles = @($labRule, $labSysmonEvtx, $labPowerShellEvtx, $labRunPath, ($labPrefix + '.json'), ($labPrefix + '.log'), ($labPrefix + '-summary.txt'))
    $labHashLines = @($labEvidenceFiles | ForEach-Object {
        $labFileHash = Get-FileHash -LiteralPath $_ -Algorithm SHA256
        $labFileHash.Hash + '  ' + $labFileHash.Path
    })
    [IO.File]::WriteAllText(($labPrefix + '-hashes.txt'), ($labHashLines -join "`n") + "`n", $labUtf8)
    Write-Host "Zircolite LASTEXITCODE: $labToolExit"
    Write-Host "Target EventRecordID matched: $($labSource.EventRecordID)"
    Write-Host "Supporting 4104 found: $($labChildScriptEvents.Count -gt 0)"
    Write-Host "POSITIVE CONTROL PASSED. Summary and $($labEvidenceFiles.Count) hashes saved: $labPrefix"
    if ($labChildScriptEvents.Count -eq 0) {
        Write-Warning 'The Sysmon rule control passed, but child 4104 was not found. Investigate PowerShell telemetry separately.'
    }
}
