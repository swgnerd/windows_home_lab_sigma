# Dot-source inside the Windows guest, then pass the new capture's parent directory.
function Invoke-AtomicTaskObservation {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Dir)

    $ErrorActionPreference = 'Stop'
    if ($env:COMPUTERNAME -ine 'WIN-DETECT-LAB') { throw 'Run inside WIN-DETECT-LAB.' }
    $folder = (New-Item -ItemType Directory -Path (Join-Path $Dir 'task') -ErrorAction Stop).FullName
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $utf8 = [Text.UTF8Encoding]::new($false)
    $system = [Environment]::SystemDirectory
    $cmd = Join-Path $system 'cmd.exe'
    $scheduler = Join-Path $system 'schtasks.exe'
    $name = 'spawn'
    $marker = 'ATOMIC-LAB-TASK-' + [guid]::NewGuid().ToString('N')
    $arguments = '/d /c echo ' + $marker
    $sysmon = 'Microsoft-Windows-Sysmon/Operational'
    $record = [ordered]@{
        run_id = 'task'; upstream_guid = '42f53695-ad4a-4546-abb6-7d837f644a71'
        technique = 'T1053.005'; upstream_test = 'Scheduled task Local'
        upstream_commit = 'a0e3f9bc69fed2fd711bd1f1aa87a40c33482fe6'
        upstream_yaml_sha256 = '4E21312A2B23BF4B5945EF2E4B71C7E470B50B71B121BD8FADDF8239C44411DE'
        user = $identity.Name; user_sid = $identity.User.Value; host = $env:COMPUTERNAME
        task_name = '\spawn'; marker = $marker; executor = 'command_prompt'
        task_command = "$cmd $arguments"; adaptations = @()
        registrar_elevated = ([Security.Principal.WindowsPrincipal]::new($identity)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
        target_record_id = $null; security_record_id = $null; action_success = $false
        cleanup_verified = $false; cleanup = 'not_created'; error = $null
    }

    function Read-RootTask {
        Get-ScheduledTask -ErrorAction Stop | Where-Object { $_.TaskPath -ceq '\' -and $_.TaskName -ieq $name }
    }
    function Read-TaskFields($event) {
        $fields = @{}
        foreach ($node in ([xml]$event.ToXml()).Event.EventData.Data) {
            $fields[[string]$node.GetAttribute('Name')] = [string]$node.InnerText
        }
        return $fields
    }
    function Get-RecentEvents($log, $eventId, $since) {
        $utcFrom = $since.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.fffZ',[Globalization.CultureInfo]::InvariantCulture)
        $query = "*[System[(EventID=$eventId) and TimeCreated[@SystemTime >= '$utcFrom']]]"
        try { Get-WinEvent -LogName $log -FilterXPath $query -ErrorAction Stop }
        catch {
            if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound,*') { throw }
        }
    }
    function Confirm-OwnedTask($task) {
        if ($task.TaskName -ine $name -or $task.TaskPath -cne '\' -or
            @($task.Actions).Count -ne 1 -or $task.Actions[0].Execute -ine $cmd -or
            $task.Actions[0].Arguments -cne $arguments) { throw 'Task identity or unique echo marker differs.' }
        $principal = [string]$task.Principal.UserId
        $sid = if ($principal -match '^S-\d-') { $principal } else {
            ([Security.Principal.NTAccount]::new($principal)).Translate([Security.Principal.SecurityIdentifier]).Value
        }
        if ($sid -ine $identity.User.Value) { throw 'Registered task principal differs from the lab user.' }
        return $sid
    }
    function Save-NativeEvent($event, $filename) {
        $xpath = "*[System[(EventID=$($event.Id)) and (EventRecordID=$($event.RecordId))]]"
        $file = Join-Path $folder $filename
        & (Join-Path $system 'wevtutil.exe') epl $event.LogName $file "/q:$xpath"
        if ($LASTEXITCODE -ne 0) { throw "Could not export $filename." }
        $saved = @(Get-WinEvent -Path $file -Oldest -ErrorAction Stop)
        if ($saved.Count -ne 1 -or $saved[0].RecordId -ne $event.RecordId -or
            $saved[0].LogName -cne $event.LogName -or $saved[0].Id -ne $event.Id) {
            throw "Exported event differs: $filename"
        }
    }

    $attempted = $false
    try {
        if (@(Read-RootTask).Count) { throw 'The fixed Atomic name \spawn is already in use.' }
        foreach ($log in $sysmon,'Security') {
            if (!(Get-WinEvent -ListLog $log -ErrorAction Stop).IsEnabled) { throw "Disabled channel: $log" }
        }
        $now = Get-Date
        $future = $now.AddHours(1)
        $time = $future.ToString('HH:mm',[Globalization.CultureInfo]::InvariantCulture)
        $create = "SCHTASKS /Create /SC ONCE /TN $name /TR `"$cmd $arguments`" /ST $time"
        if ($future.Date -gt $now.Date) {
            # A time without a date is interpreted as today. Keep the sole trigger in the future.
            $culture = [Globalization.CultureInfo]::CurrentCulture
            $dateFormat = $culture.DateTimeFormat.ShortDatePattern -replace 'M+', 'MM' -replace 'd+', 'dd' -replace 'y+', 'yyyy'
            $date = $future.ToString($dateFormat,$culture)
            $create += ' /SD ' + $date
            $record.adaptations = @('Explicit start date for a next-day trigger.')
        }
        $record.time = $time
        $record.local_trigger_minute = $future.ToString('yyyy-MM-ddTHH:mm')
        $record.substituted_command = $create
        $emptyInput = Join-Path $folder 'stdin.txt'
        [IO.File]::WriteAllText($emptyInput,'')
        $started = [datetime]::UtcNow
        $record.start_utc = $started.ToString('o')
        $attempted = $true
        $launch = @{
            FilePath=$cmd; ArgumentList=('/d /c ' + $create); WorkingDirectory=$system; PassThru=$true
            RedirectStandardInput=$emptyInput; RedirectStandardOutput=(Join-Path $folder 'stdout.txt')
            RedirectStandardError=(Join-Path $folder 'stderr.txt')
        }
        $process = Start-Process @launch
        try {
            $record.parent_process_id = $process.Id
            $null = $process.Handle
            $process.WaitForExit()
            $record.exit_code = $process.ExitCode
        } finally { $process.Dispose() }
        $record.end_utc = [datetime]::UtcNow.ToString('o')
        if ($record.exit_code -ne 0) { throw "schtasks creation failed: $($record.exit_code)" }
        $task = @(Read-RootTask)
        if ($task.Count -ne 1) { throw 'Registered task not found.' }
        $record.principal_sid = Confirm-OwnedTask $task[0]
        if ([string]$task[0].Principal.RunLevel -notin 'Limited','LeastPrivilege','0') { throw 'Expected limited task run level.' }
        $definition = Export-ScheduledTask -TaskPath '\' -TaskName $name
        $xml = [xml]$definition
        $triggers = @($xml.SelectNodes('/*[local-name()="Task"]/*[local-name()="Triggers"]/*'))
        if ($triggers.Count -ne 1 -or $triggers[0].LocalName -cne 'TimeTrigger' -or $triggers[0].Repetition -or
            ([datetimeoffset]::Parse([string]$triggers[0].StartBoundary)).LocalDateTime.ToString('yyyy-MM-ddTHH:mm') -cne $record.local_trigger_minute) {
            throw 'Expected a single one-time trigger at the recorded local time.'
        }
        [IO.File]::WriteAllText((Join-Path $folder 'definition.xml'),$definition,[Text.Encoding]::Unicode)
        $record.definition_sha256 = (Get-FileHash -LiteralPath (Join-Path $folder 'definition.xml')).Hash
        $record.run_level = [string]$task[0].Principal.RunLevel
        $record.trigger = [string]$triggers[0].StartBoundary
        $deadline = [datetime]::UtcNow.AddSeconds(18)
        do {
            $procHit = @(foreach ($ev in (Get-RecentEvents $sysmon 1 $started)) {
                $f = Read-TaskFields $ev
                if ($ev.ProviderName -ceq 'Microsoft-Windows-Sysmon' -and $f.Image -ieq $scheduler -and
                    $f.ParentImage -ieq $cmd -and [int64]$f.ParentProcessId -eq $record.parent_process_id -and
                    $f.User -ieq $identity.Name -and $f.CommandLine.IndexOf($marker,[StringComparison]::Ordinal) -ge 0 -and
                    $f.CommandLine -imatch '\s/Create\s') { $ev }
            })
            $secHit = @(foreach ($ev in (Get-RecentEvents 'Security' 4698 $started)) {
                $f = Read-TaskFields $ev
                if ($ev.ProviderName -ceq 'Microsoft-Windows-Security-Auditing' -and
                    $f.SubjectUserSid -ceq $identity.User.Value -and $f.TaskName -ieq $record.task_name -and
                    $f.TaskContent.IndexOf($marker,[StringComparison]::Ordinal) -ge 0) { $ev }
            })
            if ($procHit.Count -and $secHit.Count) { break }
            Start-Sleep -Milliseconds 500
        } while ([datetime]::UtcNow -lt $deadline)
        if ($procHit.Count -ne 1 -or $secHit.Count -ne 1) { throw "Expected one process and registration event; found $($procHit.Count) and $($secHit.Count)." }
        $fields = Read-TaskFields $procHit[0]
        $record.process_id = [int64]$fields.ProcessId
        $record.process_guid = $fields.ProcessGuid
        $record.command_line = $fields.CommandLine
        $record.target_record_id = $procHit[0].RecordId
        $record.security_record_id = $secHit[0].RecordId
        Save-NativeEvent $procHit[0] 'sysmon.evtx'
        Save-NativeEvent $secHit[0] 'security.evtx'
        $record.action_success = $true
    } catch { $record.error = $_.Exception.Message } finally {
        try {
            if ($attempted) {
                $existing = @(Read-RootTask)
                if ($existing.Count) {
                    if ($existing.Count -ne 1) { throw 'Task selection is ambiguous.' }
                    $null = Confirm-OwnedTask $existing[0]
                    & $scheduler /Delete /TN $name /F | Out-Null
                    if ($LASTEXITCODE -ne 0 -or @(Read-RootTask).Count) { throw 'Cleanup could not be verified.' }
                    $record.cleanup = 'removed'
                } elseif ($record.exit_code -eq 0 -and $null -ne $record.exit_code) { throw 'Task disappeared before cleanup could attest ownership.' }
                $record.cleanup_verified = $true
            }
        } catch {
            $record.cleanup = 'review'
            $record.cleanup_error = $_.Exception.Message
            $record.action_success = $false
        }
        [IO.File]::WriteAllText((Join-Path $folder 'action.json'),($record | ConvertTo-Json -Depth 5),$utf8)
    }
    if (!$record.action_success) { throw "Atomic task needs review: $($record.error) $($record.cleanup_error)" }
}
