# Paste into elevated Windows PowerShell 5.1 inside WIN-DETECT-LAB.
& {
    $ErrorActionPreference = 'Stop'
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [Security.Principal.WindowsPrincipal]::new($identity)
    if ($env:COMPUTERNAME -ne 'WIN-DETECT-LAB' -or
        $identity.Name -ine 'WIN-DETECT-LAB\labadmin' -or
        -not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Use an elevated labadmin session inside WIN-DETECT-LAB.'
    }
    $rule = 'C:\Lab\rules\upstream\proc_creation_win_schtasks_creation.yml'
    if (-not (Test-Path -LiteralPath $rule -PathType Leaf)) {
        throw "Missing TASK-01 YAML: $rule. Paste and run Import-ScheduledTaskSigmaRule.ps1 in WIN-DETECT-LAB first."
    }
    $ruleHash = (Get-FileHash -LiteralPath $rule -Algorithm SHA256 -ErrorAction Stop).Hash
    if ($ruleHash -ne '2F8CA8539179E6851171DD23F0D2E5A690E59B30D949AA6E29D04E7B33F82227') {
        throw 'Check the imported TASK-01 rule hash.'
    }
    $sysmon = 'Microsoft-Windows-Sysmon/Operational'
    foreach ($channel in @($sysmon, 'Security')) {
        if (-not (Get-WinEvent -ListLog $channel -ErrorAction Stop).IsEnabled) { throw "Log disabled: $channel" }
    }
    $runs = [ordered]@{'task-schtasks-create-control-01'='/Create'; 'task-schtasks-query-control-01'='/Query'}
    $evidence = 'C:\Lab\evidence'
    foreach ($runId in $runs.Keys) {
        if (Test-Path -LiteralPath (Join-Path $evidence $runId)) { throw "Evidence already exists for $runId. Analyze the saved files." }
    }
    $utf8 = [Text.UTF8Encoding]::new($false)
    $taskCmd = Join-Path $env:WINDIR 'System32\schtasks.exe'
    $token = [guid]::NewGuid().ToString('N')
    $taskLeaf = 'LAB-Sigma-' + $token.Substring(0, 12)
    $taskName = '\' + $taskLeaf
    $description = "Sigma TASK-01 control $token"
    function Find-ControlTask {
        Get-ScheduledTask -ErrorAction Stop | Where-Object { $_.TaskPath -eq '\' -and $_.TaskName -eq $taskLeaf }
    }
    if (@(Find-ControlTask).Count -ne 0) { throw "Task name in use: $taskName" }
    $definition = @"
<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo><Description>$description</Description></RegistrationInfo>
  <Principals><Principal id="LabUser">
    <UserId>$($identity.User.Value)</UserId><LogonType>InteractiveToken</LogonType><RunLevel>LeastPrivilege</RunLevel>
  </Principal></Principals>
  <Settings><AllowStartOnDemand>false</AllowStartOnDemand><Enabled>false</Enabled></Settings>
  <Actions Context="LabUser"><Exec><Command>$env:WINDIR\System32\cmd.exe</Command><Arguments>/d /c echo LAB-TASK-CHECK</Arguments></Exec></Actions>
</Task>
"@
    $createDir = Join-Path $evidence 'task-schtasks-create-control-01'
    $xmlPath = Join-Path $createDir 'definition.xml'
    $attempted = $false
    try {
        foreach ($runId in $runs.Keys) {
            $dir = (New-Item -Path (Join-Path $evidence $runId) -ItemType Directory).FullName
            $verb = $runs[$runId]
            if ($verb -eq '/Create') {
                [IO.File]::WriteAllText($xmlPath, $definition, [Text.Encoding]::Unicode)
                $arguments = @('/Create', '/TN', $taskName, '/XML', $xmlPath)
                $attempted = $true
            } else {
                $arguments = @('/Query', '/TN', $taskName, '/FO', 'LIST', '/V')
            }
            Write-Host ('schtasks.exe ' + ($arguments -join ' '))
            $start = [datetime]::UtcNow
            $output = @(& $taskCmd @arguments)
            $exitCode = $LASTEXITCODE
            $actionEnd = [datetime]::UtcNow
            # Give both event providers time to publish before closing this window.
            Start-Sleep -Seconds 3
            $end = [datetime]::UtcNow
            $record = [ordered]@{
                run_id=$runId; verb=$verb; task_name=$taskName; task_description=$description
                computer=$env:COMPUTERNAME; user=$identity.Name; rule_sha256=$ruleHash
                start_utc=$start.ToString('o'); end_utc=$end.ToString('o'); action_end_utc=$actionEnd.ToString('o')
                action_exit_code=$exitCode; arguments=$arguments; output=$output
                split='train'; label='benign'; expected_detection=($verb -eq '/Create')
            }
            $recordPath = Join-Path $dir 'action.json'
            [IO.File]::WriteAllText($recordPath, ($record | ConvertTo-Json -Depth 5), $utf8)
            $filter = "*[System[TimeCreated[@SystemTime >= '$($record.start_utc)' and @SystemTime <= '$($record.end_utc)']]]"
            foreach ($channel in @($sysmon, 'Security')) {
                $exportName = if ($channel -eq $sysmon) { 'sysmon.evtx' } else { 'security.evtx' }
                & wevtutil.exe epl $channel (Join-Path $dir $exportName) "/q:$filter"
                if ($LASTEXITCODE -ne 0) { throw "Export failed: $channel. Window saved in $recordPath" }
            }
            if ($exitCode -ne 0) { throw "Action failed: schtasks $verb exited $exitCode. See $recordPath" }
            $registered = @(Find-ControlTask)
            if ($registered.Count -ne 1 -or $registered[0].Description -cne $description -or
                [string]$registered[0].State -ne 'Disabled' -or $registered[0].Settings.AllowDemandStart -ne $false -or
                @($registered[0].Triggers | Where-Object { $null -ne $_ }).Count -ne 0) {
                throw 'Task ownership, disabled state, on-demand setting or triggers differ from the control definition.'
            }
            if ($verb -eq '/Query' -and -not ($output -match [regex]::Escape($taskLeaf))) {
                throw 'Query succeeded but the requested name was missing from the output.'
            }
            $record['task_state'] = [string]$registered[0].State
            [IO.File]::WriteAllText($recordPath, ($record | ConvertTo-Json -Depth 5), $utf8)
            Write-Host "$verb exit $exitCode | $taskName | Disabled | $dir"
        }
    } finally {
        if ($attempted) {
            $remaining = @(Find-ControlTask)
            if ($remaining.Count -gt 0) {
                if ($remaining.Count -ne 1 -or $remaining[0].Description -cne $description) {
                    throw "Ownership check failed. Inspect $taskName. Cleanup stopped."
                }
                Unregister-ScheduledTask -TaskPath '\' -TaskName $taskLeaf -Confirm:$false -ErrorAction Stop
            }
            if (@(Find-ControlTask).Count -gt 0) { throw "Cleanup failed: $taskName" }
            [IO.File]::WriteAllText((Join-Path $createDir 'cleanup.txt'), ("Absent after cleanup: $taskName at " + [datetime]::UtcNow.ToString('o')), $utf8)
            Write-Host "Cleanup verified: $taskName is absent."
        }
    }
}
