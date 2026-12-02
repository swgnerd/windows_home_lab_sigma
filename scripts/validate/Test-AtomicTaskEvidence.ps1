function Test-AtomicTaskEvidence($Dir,$Action,[string]$SupplementDir,[ref]$Review) {
    $sid = 'S-1-5-21-2182019664-868039093-837581420-1001'
    $user = 'WIN-DETECT-LAB\labadmin'
    $cmd = 'C:\Windows\System32\cmd.exe'
    $image = 'C:\Windows\System32\schtasks.exe'
    if ($Action.run_id -cne 'task' -or $Action.upstream_guid -cne '42f53695-ad4a-4546-abb6-7d837f644a71' -or
        $Action.upstream_yaml_sha256 -cne '4E21312A2B23BF4B5945EF2E4B71C7E470B50B71B121BD8FADDF8239C44411DE' -or
        $Action.upstream_commit -cne 'a0e3f9bc69fed2fd711bd1f1aa87a40c33482fe6' -or $Action.executor -cne 'command_prompt' -or
        $Action.technique -cne 'T1053.005' -or $Action.task_name -cne '\spawn' -or $Action.marker -cnotmatch '^ATOMIC-LAB-TASK-[0-9a-f]{32}$' -or
        $Action.host -ine 'WIN-DETECT-LAB' -or $Action.user -ine $user -or $Action.user_sid -cne $sid -or $Action.principal_sid -cne $sid -or
        $Action.run_level -notin 'Limited','LeastPrivilege','0' -or $null -eq $Action.exit_code -or $Action.exit_code -ne 0 -or
        $Action.cleanup -cne 'removed' -or $Action.cleanup_verified -ne $true -or $Action.cleanup_error) {
        throw 'Atomic task passport, lab identity or verified removal differs.'
    }

    $markerArgs = '/d /c echo ' + $Action.marker
    $payload = "$cmd $markerArgs"
    $when = [datetime]::ParseExact($Action.local_trigger_minute,'yyyy-MM-ddTHH:mm',[Globalization.CultureInfo]::InvariantCulture)
    if ($when.ToString('HH:mm') -cne $Action.time -or $Action.task_command -ine $payload) { throw 'Atomic task inputs differ.' }
    $tail = " /Create /SC ONCE /TN spawn /TR `"$payload`" /ST $($Action.time)"
    $adaptations = @($Action.adaptations)
    if ($adaptations.Count) {
        if ($adaptations.Count -ne 1 -or $adaptations[0] -cne 'Explicit start date for a next-day trigger.' -or
            $Action.substituted_command -notmatch ' /SD (\d{2}/\d{2}/\d{4})$' -or
            [datetime]::ParseExact($Matches[1],'MM/dd/yyyy',[Globalization.CultureInfo]::InvariantCulture).Date -ne $when.Date) {
            throw 'Atomic task date adjustment differs.'
        }
        $tail += ' /SD ' + $when.ToString('MM/dd/yyyy',[Globalization.CultureInfo]::InvariantCulture)
    }
    if ($Action.substituted_command -ine ('SCHTASKS' + $tail)) { throw 'Substituted Atomic command differs.' }
    $logs = $Dir
    $targetId = $Action.target_record_id
    $securityId = $Action.security_record_id
    if ($SupplementDir) {
        if ($Action.action_success -ne $false -or $null -ne $targetId -or $null -ne $securityId -or
            $Action.error -cne 'Expected one process and registration event; found 0 and 0.') { throw 'The original task outcome is ineligible for retrospective attribution.' }
        $logs = $SupplementDir
        $procIds = @(foreach ($e in (Get-WinEvent -Path (Join-Path $logs 'sysmon.evtx') -FilterXPath '*[System[EventID=1]]' -Oldest -ErrorAction Stop)) {
            $f = Get-AtomicFields $e
            if ($f.Image -ieq $image -and $f.ParentImage -ieq $cmd -and $f.User -ieq $user -and
                $f.ParentProcessId -eq [string]$Action.parent_process_id -and $f.CommandLine -imatch '\s/create\s' -and
                $f.CommandLine.Contains([string]$Action.marker)) { $e.RecordId }
        })
        $secIds = @(foreach ($e in (Get-WinEvent -Path (Join-Path $logs 'security.evtx') -FilterXPath '*[System[EventID=4698]]' -Oldest -ErrorAction Stop)) {
            $f = Get-AtomicFields $e
            if ($f.SubjectUserSid -ceq $sid -and $f.TaskName -ieq $Action.task_name -and $f.TaskContent -and
                $f.TaskContent.Contains([string]$Action.marker)) { $e.RecordId }
        })
        if ($procIds.Count -ne 1 -or $secIds.Count -ne 1) { throw "Retrospective task correlation is ambiguous or absent: $($procIds.Count) process and $($secIds.Count) registration records." }
        $targetId = $procIds[0]; $securityId = $secIds[0]
    } elseif ($Action.action_success -ne $true -or $Action.error) { throw 'Initial task observation failed.' }
    $proc = Get-AtomicRecord (Join-Path $logs 'sysmon.evtx') 'Microsoft-Windows-Sysmon/Operational' 1 $targetId
    $sec = Get-AtomicRecord (Join-Path $logs 'security.evtx') 'Security' 4698 $securityId
    $p = Get-AtomicFields $proc
    $s = Get-AtomicFields $sec
    $processPattern = '(?i)^\s*"?(?:C:\\Windows\\System32\\)?schtasks(?:\.exe)?"?\s+' + [regex]::Escape($tail.TrimStart()) + '\s*$'
    $parentPattern = '(?i)^\s*"?(?:C:\\Windows\\System32\\)?cmd(?:\.exe)?"?\s+/d\s+/c\s+' + [regex]::Escape($Action.substituted_command) + '\s*$'
    if ($p.Image -ine $image -or $p.ParentImage -ine $cmd -or $p.User -ine $user -or [long]$p.ProcessId -le 0 -or [long]$p.ParentProcessId -le 0 -or
        [long]$p.ParentProcessId -ne $Action.parent_process_id -or [guid]$p.ProcessGuid -eq [guid]::Empty -or
        $p.CommandLine -notmatch $processPattern -or $p.ParentCommandLine -notmatch $parentPattern -or
        $s.SubjectUserSid -cne $sid -or $s.SubjectUserName -ine 'labadmin' -or $s.SubjectDomainName -ine 'WIN-DETECT-LAB' -or
        $s.TaskName -cne '\spawn' -or ($s.ClientProcessId -and [long]$s.ClientProcessId -ne [long]$p.ProcessId) -or
        ($s.ParentProcessId -and [long]$s.ParentProcessId -ne [long]$p.ParentProcessId)) {
        throw 'Atomic task process, parent command or Security registration differs.'
    }
    if (!$SupplementDir -and ([long]$p.ProcessId -ne $Action.process_id -or [guid]$p.ProcessGuid -ne [guid]$Action.process_guid -or
        $p.CommandLine -cne $Action.command_line)) { throw 'Native process differs from source observation.' }
    $start = [datetimeoffset]::Parse($Action.start_utc).UtcDateTime
    $end = [datetimeoffset]::Parse($Action.end_utc).UtcDateTime
    if ($start -ge $end) { throw 'Atomic task action timestamps are unordered.' }
    $processStart = [datetime]::ParseExact($p.UtcTime,'yyyy-MM-dd HH:mm:ss.fff',[Globalization.CultureInfo]::InvariantCulture,[Globalization.DateTimeStyles]::AssumeUniversal).ToUniversalTime()
    $registered = $sec.TimeCreated.ToUniversalTime()
    if ($processStart -lt $start.AddMilliseconds(-1) -or $processStart -gt $end -or $registered -lt $start -or $registered -gt $end) {
        throw 'Native registration or process start is outside the measured interval.'
    }
    $definition = Join-Path $Dir 'definition.xml'
    if ((Get-FileHash -LiteralPath $definition).Hash -cne $Action.definition_sha256) { throw 'Registered definition hash differs.' }
    foreach ($text in ([IO.File]::ReadAllText($definition)),([string]$s.TaskContent)) {
        if ([string]::IsNullOrWhiteSpace($text) -or $text -match '<!DOCTYPE') { throw 'Unexpected task XML.' }
        $xml = [xml]($text.TrimStart([char]0xfeff))
        $ns = [Xml.XmlNamespaceManager]::new($xml.NameTable)
        $ns.AddNamespace('t','http://schemas.microsoft.com/windows/2004/02/mit/task')
        $actions = $xml.SelectNodes('/t:Task/t:Actions/*',$ns)
        $triggers = $xml.SelectNodes('/t:Task/t:Triggers/*',$ns)
        $principals = $xml.SelectNodes('/t:Task/t:Principals/*',$ns)
        if ($actions.Count -ne 1 -or $actions[0].LocalName -cne 'Exec' -or $actions[0].Command -ine $cmd -or $actions[0].Arguments -cne $markerArgs -or
            $principals.Count -ne 1 -or $principals[0].UserId -notin @($sid,$user,'labadmin') -or
            ([string]$principals[0].RunLevel -cnotin '','LeastPrivilege') -or $xml.Task.Settings.Hidden -eq 'true' -or
            $triggers.Count -ne 1 -or $triggers[0].LocalName -cne 'TimeTrigger' -or $triggers[0].Repetition -or
            [string]$triggers[0].StartBoundary -cne $Action.trigger -or !([string]$Action.trigger).StartsWith($Action.local_trigger_minute + ':')) {
            throw 'Task XML action, trigger, principal, time or visibility differs.'
        }
    }
    if ($Review) { $Review.Value = [ordered]@{source_sysmon_record_id=$proc.RecordId; security_4698_record_id=$sec.RecordId;
        process_id=[long]$p.ProcessId; process_guid=$p.ProcessGuid; parent_process_id=[long]$p.ParentProcessId;
        actor_sid=$s.SubjectUserSid; task_path=$s.TaskName; process_start_utc=$p.UtcTime; security_utc=$registered.ToString('o');
        original_guest_success=$Action.action_success; original_guest_error=$Action.error; cleanup=$Action.cleanup} }
    return $proc
}
