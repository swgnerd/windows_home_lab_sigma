# Paste into elevated Windows PowerShell 5.1 in WIN-DETECT-LAB.
# Select the PowerShell train run with $PsPlainRunId in the calling scope. Default: B03.
# Reads existing logs. A new directory identifies each export.
& {
    $ErrorActionPreference = 'Stop'
    $global:PsPlainExportPath = $null
    $runId = Get-Variable -Name PsPlainRunId -ValueOnly -ErrorAction SilentlyContinue
    if ($null -eq $runId) { $runId = 'ps-train-b03' }
    $scriptPath = $null
    $calcProfile = $null
    switch -CaseSensitive ($runId) {
        'ps-train-b03' {
            $global:PsB03ExportPath = $null
            $expectedCommand = "Write-Output 'Workstation inventory report'"
            $expectedOutput = 'Workstation inventory report'
        }
        'ps-train-b04' {
            $expectedCommand = '@(10, 20, 30, 40).Count'
            $expectedOutput = '4'
        }
        'ps-train-b05' {
            $scriptPath = 'C:\Lab\Get-RowTotal.ps1'
            $scriptHash = 'E8E471AE1EE8A374E9CEEBC86EC1AE736CB178441AE4C8C0F1DBB6C64F127947'
            $expectedCommand = @('$row = ''12,8''', '$left, $right = $row -split '',''', '[int]$left + [int]$right') -join "`n"
            $expectedOutput = '20'
        }
        'ps-train-b06' {
            $scriptPath = 'C:\Lab\Get-ReportFolder.ps1'
            $scriptHash = '9DCDE5C0B6B3BA3899C7868E2784DB3EA08829D94756A8A7F297AE3F4EB7E5B8'
            $expectedCommand = @('$folder = Get-Item -LiteralPath ''C:\Lab\MonthlyReports'' -ErrorAction Stop', '$folder.Name') -join "`n"
            $expectedOutput = 'MonthlyReports'
        }
        default {
            if (!(Get-Command Get-LocalCalculationProfile -CommandType Function -ErrorAction SilentlyContinue)) {
                . (Join-Path $PSScriptRoot 'LocalCalculationProfiles.ps1')
            }
            $calcProfile = Get-LocalCalculationProfile -RunId $runId
            if (!$calcProfile -or $calcProfile.RunId -cne $runId) { throw "Unsupported PowerShell run: $runId" }
            $expectedCommand = $calcProfile.Body
            $expectedOutput = $calcProfile.Output
        }
    }
    if ($env:COMPUTERNAME -ne 'WIN-DETECT-LAB' -or $PSVersionTable.PSVersion.Major -ne 5) {
        throw 'Use Windows PowerShell 5.1 inside WIN-DETECT-LAB.'
    }
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [Security.Principal.WindowsPrincipal]::new($identity)
    if (!$principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Open Windows PowerShell as administrator to export Security.'
    }
    $root = Join-Path 'C:\Lab\evidence' $runId
    $actionPath = Join-Path $root 'action.json'
    $action = Get-Content -LiteralPath $actionPath -Encoding UTF8 -Raw | ConvertFrom-Json
    $exe = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    if ($action.run_id -cne $runId -or $action.host -ine $env:COMPUTERNAME -or
        $action.action_success -isnot [bool] -or !$action.action_success -or $null -eq $action.action_exit_code -or $action.action_exit_code -ne 0 -or
        @($action.stdout).Count -ne 1 -or @($action.stdout)[0] -cne $expectedOutput -or
        $action.image -ine $exe -or [int64]$action.parent_pid -le 0 -or !$action.user) {
        throw "Unexpected action record. Inspect $actionPath."
    }
    if ($scriptPath) {
        $expectedArgs = @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'RemoteSigned', '-File', $scriptPath)
        if ($action.script_path -ine $scriptPath -or $action.script_sha256 -ine $scriptHash -or
            @($action.arguments).Count -ne $expectedArgs.Count) { throw "Unexpected script identity in $actionPath." }
        for ($i = 0; $i -lt $expectedArgs.Count; $i++) {
            if ($action.arguments[$i] -ine $expectedArgs[$i]) { throw "Unexpected script arguments in $actionPath." }
        }
    } elseif ($action.command -cne $expectedCommand) { throw "Unexpected command in $actionPath." }
    if ($calcProfile) {
        $expectedArgs = @('-NoProfile', '-NonInteractive', '-EncodedCommand', $calcProfile.Token)
        if ($action.encoded_command -cne $calcProfile.Token -or @($action.arguments).Count -ne $expectedArgs.Count) {
            throw "Unexpected encoded command in $actionPath."
        }
        for ($i = 0; $i -lt $expectedArgs.Count; $i++) {
            if ($action.arguments[$i] -cne $expectedArgs[$i]) { throw "Unexpected encoded action arguments in $actionPath." }
        }
    }
    $start = [datetimeoffset]::Parse($action.start_utc).UtcDateTime
    $end = [datetimeoffset]::Parse($action.end_utc).UtcDateTime
    if ($end -le $start) { throw 'Invalid action UTC interval.' }

    $sysmon = 'Microsoft-Windows-Sysmon/Operational'
    $powershellLog = 'Microsoft-Windows-PowerShell/Operational'
    function Read-Events([hashtable]$QueryArgs) {
        try { Get-WinEvent @QueryArgs -ErrorAction Stop }
        catch { if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') { throw } }
    }
    function Time-Predicate([datetime]$from, [datetime]$to) {
        "TimeCreated[@SystemTime >= '$($from.ToString('o'))' and @SystemTime <= '$($to.ToString('o'))']"
    }
    function Export-Channel([string]$channel, [string]$name, [string]$xpath) {
        $path = Join-Path $dir $name
        & wevtutil.exe epl $channel $path "/q:$xpath"
        if ($LASTEXITCODE -ne 0 -or !(Test-Path -LiteralPath $path -PathType Leaf)) { throw "Export failed: $channel -> $path" }
    }
    function Event-Data($xml) {
        $values = @{}
        foreach ($node in $xml.Event.EventData.Data) { $values[$node.GetAttribute('Name')] = $node.InnerText }
        $values
    }
    foreach ($channel in @($sysmon, $powershellLog, 'Security')) {
        if (!(Get-WinEvent -ListLog $channel -ErrorAction Stop).IsEnabled) { throw "Log disabled: $channel" }
    }
    $dir = (New-Item -ItemType Directory -Path (Join-Path $root ('export-' + [guid]::NewGuid().ToString('N')))).FullName
    $from = $start.AddSeconds(-5)
    $to = $end.AddSeconds(5)
    $predicate = Time-Predicate $from $to
    Export-Channel $sysmon 'sysmon.evtx' "*[System[$predicate]]"
    Export-Channel $powershellLog 'powershell.evtx' "*[System[$predicate]]"

    $secFrom = $from
    $secTo = $to
    if (!(Read-Events @{LogName='Security'; FilterXPath="*[System[$predicate]]"; MaxEvents=1})) {
        $secFrom = $start.AddMinutes(-5)
        $secTo = $end.AddMinutes(5)
        $observedUtc = [datetime]::UtcNow
        if ($secTo -gt $observedUtc) { $secTo = $observedUtc }
    }
    $secPred = Time-Predicate $secFrom $secTo
    Export-Channel 'Security' 'security.evtx' "*[System[$secPred]]"
    $securityPath = Join-Path $dir 'security.evtx'
    $secHasEvents = [bool](Read-Events @{Path=$securityPath; MaxEvents=1})
    $oldest = Read-Events @{LogName='Security';Oldest=$true;MaxEvents=1}
    $oldestStamp = $null
    $coversStart = $false
    if ($oldest) {
        $oldestStamp = $oldest.TimeCreated.ToUniversalTime().ToString('o')
        $coversStart = $oldest.TimeCreated.ToUniversalTime() -le $start
    }
    $clearInAction = @(Read-Events @{Path=$securityPath; FilterXPath='*[System[EventID=1102]]'} | Where-Object {
        $stamp = $_.TimeCreated.ToUniversalTime()
        $stamp -ge $start -and $stamp -le $end
    } | ForEach-Object { [long]$_.RecordId })
    $accountEvents = @(Read-Events @{Path=$securityPath; FilterXPath='*[System[EventID=4720]]'} | Where-Object {
        $_.ProviderName -eq 'Microsoft-Windows-Security-Auditing'
    })
    $actionAccountIds = @($accountEvents | Where-Object {
        $stamp = $_.TimeCreated.ToUniversalTime()
        $stamp -ge $start -and $stamp -le $end
    } | ForEach-Object { [long]$_.RecordId })

    # Keep the raw Security EVTX. A second, explicitly tagged input can show that
    # the 4720-only rule executed even when the entire real window lacks this ID.
    $referenceId = $null
    $referenceStamp = $null
    if ($secHasEvents -and $accountEvents.Count -eq 0) {
        $refSelector = "*[System[EventID=4720 and Provider[@Name='Microsoft-Windows-Security-Auditing'] and TimeCreated[@SystemTime < '$($secFrom.ToString('o'))']]]"
        $reference = Read-Events @{LogName='Security';FilterXPath=$refSelector;MaxEvents=1}
        if ($reference) {
            $referenceId = [long]$reference.RecordId
            $referenceStamp = $reference.TimeCreated.ToUniversalTime().ToString('o')
            Export-Channel 'Security' 'security-with-reference.evtx' "*[System[$secPred or (EventID=4720 and EventRecordID=$referenceId)]]"
            $checkRef = @(Read-Events @{Path=(Join-Path $dir 'security-with-reference.evtx');FilterXPath="*[System[EventID=4720 and EventRecordID=$referenceId]]"})
            if ($checkRef.Count -ne 1 -or $checkRef[0].ProviderName -ne 'Microsoft-Windows-Security-Auditing' -or
                $checkRef[0].TimeCreated.ToUniversalTime().ToString('o') -cne $referenceStamp) { throw 'Reference event changed before export.' }
        }
    }

    # Match the native command line; the script's contents belong to event 4104.
    if ($scriptPath) {
        $options = '-NoProfile\s+-NonInteractive\s+-ExecutionPolicy\s+RemoteSigned\s+-File'
        $argument = [regex]::Escape($scriptPath)
    } elseif ($calcProfile) {
        $options = '-NoProfile\s+-NonInteractive\s+-EncodedCommand'
        $argument = '(?-i:' + [regex]::Escape($calcProfile.Token) + ')'
    } else {
        $options = '-NoProfile\s+-NonInteractive\s+-Command'
        $argument = '(?-i:' + [regex]::Escape($expectedCommand) + ')'
    }
    $imagePattern = [regex]::Escape($exe)
    $cliPattern = '^\s*(?:"' + $imagePattern + '"|' + $imagePattern + ')\s+' + $options +
        '\s+(?:"' + $argument + '"|' + $argument + ')\s*$'
    $targets = @(foreach ($event in (Read-Events @{Path=(Join-Path $dir 'sysmon.evtx');FilterXPath='*[System[EventID=1]]'})) {
        if ($event.ProviderName -ne 'Microsoft-Windows-Sysmon' -or $event.LogName -ne $sysmon -or
            $event.MachineName.Split('.')[0] -ine $action.host.Split('.')[0]) { continue }
        $xml = [xml]$event.ToXml()
        $data = Event-Data $xml
        if ($data.Image -ine $action.image -or $data.User -ine $action.user -or
            [long]$data.ParentProcessId -ne [long]$action.parent_pid -or $data.CommandLine -notmatch $cliPattern) { continue }
        # Sysmon UtcTime is process creation time with millisecond precision, independent of log delivery latency.
        $processUtc = $event.TimeCreated.ToUniversalTime()
        if ($data.UtcTime) {
            $processUtc = [datetime]::Parse($data.UtcTime, [Globalization.CultureInfo]::InvariantCulture,
                [Globalization.DateTimeStyles]'AssumeUniversal, AdjustToUniversal')
        }
        if ($processUtc -lt $start.AddMilliseconds(-1) -or $processUtc -gt $end) { continue }
        [pscustomobject]@{Record=[long]$event.RecordId;HostName=$event.MachineName;Data=$data;
            EventTime=$event.TimeCreated.ToUniversalTime().ToString('o');ProcessTime=$processUtc.ToString('o')}
    })
    if ($targets.Count -ne 1) { throw "Expected one target Sysmon event, found $($targets.Count). Keep the exports: $dir" }
    $target = $targets[0]
    $childPid = [long]$target.Data.ProcessId
    $traceIds = @(foreach ($event in (Read-Events @{Path=(Join-Path $dir 'powershell.evtx');FilterXPath='*[System[EventID=4104]]'})) {
        if ($event.ProviderName -ne 'Microsoft-Windows-PowerShell' -or $event.MachineName -ine $target.HostName -or
            $event.ProcessId -ne $childPid) { continue }
        if ($calcProfile -and ($event.TimeCreated.ToUniversalTime() -lt $start -or $event.TimeCreated.ToUniversalTime() -gt $end)) { continue }
        $data = Event-Data ([xml]$event.ToXml())
        if ($scriptPath -and $data.Path -ine $scriptPath) { continue }
        if ($data.ScriptBlockText -and ($data.ScriptBlockText.Trim() -replace '\r\n', "`n") -ceq $expectedCommand) { [long]$event.RecordId }
    })
    # Observation at export time. This snapshot alone cannot establish the audit state at action time.
    $auditExit = $null
    try {
        $auditSnapshot = @(& auditpol.exe /get '/subcategory:{0CCE9235-69AE-11D9-BED3-505054503030}' /r)
        $auditExit = $LASTEXITCODE
    } catch {
        $auditSnapshot = @($_.Exception.Message)
        Write-Warning 'Current audit settings could not be queried; inspect export diagnostics.'
    }
    $auditSnapshot | Set-Content -LiteralPath (Join-Path $dir 'user-account-management-at-export.txt') -Encoding UTF8
    $source = [ordered]@{
        status='ready'; run_id=$action.run_id; host=$target.HostName; start_utc=$action.start_utc; end_utc=$action.end_utc
        action_sha256=(Get-FileHash -LiteralPath $actionPath -Algorithm SHA256).Hash
        source_channel=$sysmon; source_provider='Microsoft-Windows-Sysmon'; source_event_id=1
        source_record_id=$target.Record; source_process_id=$childPid; source_process_guid=$target.Data.ProcessGuid
        source_image=$target.Data.Image; source_command_line=$target.Data.CommandLine; source_user=$target.Data.User
        source_parent_process_id=[long]$target.Data.ParentProcessId; source_parent_image=$target.Data.ParentImage
        source_time_utc=$target.EventTime; source_process_time_utc=$target.ProcessTime
        sysmon_powershell_window=@{start_utc=$from.ToString('o');end_utc=$to.ToString('o')}
        supporting_4104_record_ids=$traceIds
        security_window=@{start_utc=$secFrom.ToString('o');end_utc=$secTo.ToString('o');has_events=$secHasEvents;has_4720=($accountEvents.Count -gt 0);
            oldest_retained_utc=$oldestStamp;covers_start=$coversStart;clear_in_action_record_ids=$clearInAction}
        auditpol_observed_utc=[datetime]::UtcNow.ToString('o'); auditpol_exit_at_export=$auditExit
        security_reference_record_id=$referenceId; security_reference_time_utc=$referenceStamp
        security_4720_in_action_record_ids=$actionAccountIds
    }
    $source | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath (Join-Path $dir 'source.json') -Encoding UTF8
    $files = @($actionPath) + @(Get-ChildItem -LiteralPath $dir -File | ForEach-Object { $_.FullName })
    Get-FileHash -LiteralPath $files -Algorithm SHA256 | ForEach-Object { $_.Hash + '  ' + $_.Path } |
        Set-Content -LiteralPath (Join-Path $dir 'sha256.txt') -Encoding UTF8
    $global:PsPlainExportPath = $dir
    if ($runId -eq 'ps-train-b03') { $global:PsB03ExportPath = $dir }
    Write-Host "Sysmon 1 | RecordId $($target.Record) | ProcessId $childPid | ParentProcessId $($target.Data.ParentProcessId)"
    Write-Host "CommandLine: $($target.Data.CommandLine)"
    Write-Host "Child 4104 records: $($traceIds -join ', ')"
    Write-Host "Security window has records: $secHasEvents | 4720 in action: $($actionAccountIds.Count) | prior reference ID: $referenceId"
    if (!$coversStart -or $clearInAction.Count) { Write-Warning 'Security retention or a log clear prevents verifying continuity for the action interval.' }
    Write-Host "Export directory: $dir"
}
