function Get-AtomicPsProof($Id,$Dir,$Action,$EventDir,$BatchId) {
    $inputs = @{
        'ps-default' = 'Write-Host "Hey, Atomic!"'
        'ps-positive' = '$message = "Hey, Atomic!"; Write-Output $message'
    }
    $sysmon = 'Microsoft-Windows-Sysmon/Operational'
    $powerShellLog = 'Microsoft-Windows-PowerShell/Operational'
    $image = 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe'
    $user = 'WIN-DETECT-LAB\labadmin'
    if ($Id -cnotin $inputs.Keys -or $Action.run_id -cne $Id -or $Action.host -ine 'WIN-DETECT-LAB' -or $Action.user -ine $user -or
        $Action.technique -cne 'T1027' -or $Action.atomic_guid -cne 'a50d5a97-2531-499e-a1de-5544c74432c6' -or
        $Action.atomic_commit -cne 'a0e3f9bc69fed2fd711bd1f1aa87a40c33482fe6' -or $Action.input_text -cne $inputs[$Id] -or
        $Action.target_channel -ine $sysmon -or $Action.target_event_id -ne 1 -or $Action.expected_text -cne 'Hey, Atomic!' -or
        $null -eq $Action.action_exit_code -or $Action.action_exit_code -ne 0 -or [long]$Action.executor_pid -le 0 -or
        $null -eq $Action.ps_expected_hits -or $Action.ps_expected_hits -ne [int]($Id -ceq 'ps-positive')) { throw "Invalid upstream action identity or input in $Id." }
    $encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($inputs[$Id]))
    $stdoutFile = Join-Path $Dir 'stdout.txt'
    $lines = [IO.File]::ReadAllLines($stdoutFile,[Text.Encoding]::Default)
    if ($Action.encoded_command -cne $encoded -or $lines.Count -ne 2 -or $lines[0] -cne $encoded -or $lines[1] -cne 'Hey, Atomic!' -or
        @($Action.stdout).Count -ne 2 -or $Action.stdout[0] -cne $lines[0] -or $Action.stdout[1] -cne $lines[1]) {
        throw "The observed stdout differs from the fixed executor behavior in $Id."
    }
    $evtx = Join-Path $EventDir 'sysmon.evtx'
    $log = Join-Path $EventDir 'powershell.evtx'
    $begin = ([datetimeoffset]$Action.start_utc).UtcDateTime
    $end = ([datetimeoffset]$Action.end_utc).UtcDateTime
    if ($begin -ge $end) { throw "Invalid source action window in $Id." }
    $batchPattern = '[0-9a-f]{32}'
    if ($BatchId) {
        if ($BatchId -cnotmatch '^[0-9a-f]{32}$') { throw 'Invalid source batch ID.' }
        $batchPattern = [regex]::Escape($BatchId)
    }
    $parentCLI = '\s-File\s+"?C:\\Lab\\evidence\\atomic-series-' + $batchPattern + '\\' + [regex]::Escape($Id) + '\\observe\.ps1"?\s*$'
    $childCLI = '^(?i:"?(?:' + [regex]::Escape($image) + '|powershell\.exe)"?\s+-EncodedCommand)\s+' + [regex]::Escape($encoded) + '\s*$'
    $parents = @()
    $children = @()
    foreach ($event in Get-WinEvent -Path $evtx -FilterXPath '*[System[EventID=1]]' -ErrorAction Stop) {
        if ($event.ProviderName -ine 'Microsoft-Windows-Sysmon' -or $event.MachineName -ine $Action.host -or $event.LogName -ine $sysmon) { continue }
        $f = Get-AtomicFields $event
        if ($f.Image -ine $image -or $f.User -ine $user) { continue }
        # Sysmon records creation in its UtcTime field; SystemTime can follow event delivery.
        $utc = [datetime]::Parse($f.UtcTime,[Globalization.CultureInfo]::InvariantCulture,[Globalization.DateTimeStyles]::AssumeUniversal).ToUniversalTime()
        if ($utc -lt $begin.AddMilliseconds(-1) -or $utc -gt $end) { continue }
        if ([long]$f.ProcessId -eq [long]$Action.executor_pid -and $f.CommandLine -imatch $parentCLI) {
            $parents += [pscustomobject]@{event=$event; fields=$f; utc=$utc}
        }
        if ([long]$f.ParentProcessId -eq [long]$Action.executor_pid -and $f.ParentImage -ieq $image -and $f.CommandLine -cmatch $childCLI) {
            $children += [pscustomobject]@{event=$event; fields=$f; utc=$utc}
        }
    }
    if ($parents.Count -ne 1 -or $children.Count -ne 1) {
        throw "Expected one measured parent and one encoded child in $Id. Found $($parents.Count) parent and $($children.Count) child."
    }
    $parent=$parents[0]; $child=$children[0]
    $q=$parent.fields; $p=$child.fields
    if ([long]$p.ProcessId -le 0 -or $p.ProcessId -eq $q.ProcessId -or $child.utc -lt $parent.utc -or
        [guid]$q.ProcessGuid -eq [guid]::Empty -or [guid]$p.ProcessGuid -eq [guid]::Empty -or
        [guid]$p.ParentProcessGuid -ne [guid]$q.ProcessGuid -or [guid]$p.ProcessGuid -eq [guid]$q.ProcessGuid) {
        throw "The native child and measured parent process identities differ in $Id."
    }
    $support = @(foreach ($event in Get-WinEvent -Path $log -FilterXPath '*[System[EventID=4104]]' -ErrorAction Stop) {
        if ($event.ProviderName -ine 'Microsoft-Windows-PowerShell' -or $event.MachineName -ine $Action.host -or
            $event.LogName -ine $powerShellLog -or [long]$event.ProcessId -ne [long]$p.ProcessId) { continue }
        $when=$event.TimeCreated.ToUniversalTime()
        $f=Get-AtomicFields $event
        if ($when -ge $child.utc.AddMilliseconds(-1) -and $when -le $end -and $f.MessageNumber -eq 1 -and $f.MessageTotal -eq 1 -and
            ([string]$f.ScriptBlockText).Trim() -ceq $inputs[$Id]) { [long]$event.RecordId }
    })
    if (!$support.Count) { throw "No native 4104 with the exact decoded script and observed child PID in $Id." }
    $record = Get-AtomicRecord $evtx $sysmon 1 $child.event.RecordId
    $facts = [ordered]@{
        run_id=$Id; host=$Action.host; atomic_guid=$Action.atomic_guid; start_utc=$Action.start_utc; end_utc=$Action.end_utc
        target_record_id=[long]$record.RecordId; process_id=[long]$p.ProcessId; process_guid=$p.ProcessGuid; image=$p.Image; command_line=$p.CommandLine
        process_created_utc=$child.utc.ToString('o'); parent_record_id=[long]$parent.event.RecordId; parent_process_id=[long]$q.ProcessId
        parent_process_guid=$q.ProcessGuid; parent_image=$q.Image; parent_command_line=$q.CommandLine; supporting_4104_ids=@($support | Sort-Object)
        stdout_sha256=(Get-FileHash -LiteralPath $stdoutFile).Hash; source_action_sha256=(Get-FileHash -LiteralPath (Join-Path $Dir 'action.json')).Hash
        sysmon_evtx_sha256=(Get-FileHash -LiteralPath $evtx).Hash; powershell_evtx_sha256=(Get-FileHash -LiteralPath $log).Hash
    }
    return [pscustomobject]@{event=$record; review=$facts}
}

function Test-AtomicPsEvidence($Id,$Dir,$Action,$BatchId,[switch]$PassThruProof) {
    if ($Action.action_success -ne $true) { throw "Guest capture needs review for $Id." }
    $proof = Get-AtomicPsProof $Id $Dir $Action $Dir $BatchId
    $facts = $proof.review
    if ($facts.target_record_id -ne $Action.target_record_id -or $facts.parent_record_id -ne $Action.parent_record_id -or
        $facts.process_id -ne $Action.process_id -or $facts.parent_process_id -ne $Action.parent_process_id -or $facts.parent_image -ine $Action.parent_image -or
        $facts.image -ine $Action.image -or $facts.command_line -cne $Action.command_line -or [guid]$facts.process_guid -ne [guid]$Action.process_guid -or
        [guid]$facts.parent_process_guid -ne [guid]$Action.parent_process_guid -or
        @(Compare-Object $facts.supporting_4104_ids @($Action.supporting_4104_ids | Sort-Object)).Count) { throw "Saved guest source identity differs in $Id." }
    if ($PassThruProof) { return $proof }
    return $proof.event
}

function Resolve-AtomicPsEvidence($Id,$Dir,$Action,$EventDir,$BatchId,$ParentArchiveSHA256) {
    if ($Action.action_success -isnot [bool] -or $Action.action_success -or $null -ne $Action.target_record_id -or
        $Action.error -cne 'Could not verify a unique Sysmon process tree and the decoded child 4104.' -or
        $ParentArchiveSHA256 -cne '4BA78FC6155CB10B36CF5F47EC050729DDDBD4817FC45EA984077C6594BD2032' -or
        $BatchId -cne '4a9d9e4bcc9b4d96aa0ebd76a06bb6b3') { throw "Unexpected original guest review in $Id." }
    $proof = Get-AtomicPsProof $Id $Dir $Action $EventDir $BatchId
    $proof.review['parent_archive_sha256'] = $ParentArchiveSHA256
    $proof.review['source_batch_id'] = $BatchId
    $proof.review['guest_observation_status'] = 'review'
    $proof.review['source_error'] = $Action.error
    $proof.review['verification'] = 'Same action window, observed stdout, native Sysmon parent and child, decoded child PowerShell 4104.'
    return $proof
}
