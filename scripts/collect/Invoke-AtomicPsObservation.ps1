function Invoke-AtomicPsObservation {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Dir, [switch]$PositiveOnly)
    $ErrorActionPreference = 'Stop'
    $directory = [IO.Path]::GetFullPath($Dir)
    if ($env:COMPUTERNAME -ine 'WIN-DETECT-LAB' -or $PSVersionTable.PSVersion.ToString(2) -ne '5.1' -or
        ![Environment]::Is64BitProcess -or !$directory.StartsWith('C:\Lab\',[StringComparison]::OrdinalIgnoreCase)) {
        throw 'Use 64-bit Windows PowerShell 5.1 inside WIN-DETECT-LAB and a new directory under C:\Lab.'
    }
    $ps = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $sysmon = 'Microsoft-Windows-Sysmon/Operational'
    $powerShellLog = 'Microsoft-Windows-PowerShell/Operational'
    $inputs = [ordered]@{
        'ps-default' = 'Write-Host "Hey, Atomic!"'
        'ps-positive' = '$message = "Hey, Atomic!"; Write-Output $message'
    }
    # Literal upstream executor from T1027 #2, with its one input restricted to the two cases above.
    $template = @'
$OriginalCommand = '#{powershell_command}'
$Bytes = [System.Text.Encoding]::Unicode.GetBytes($OriginalCommand)
$EncodedCommand =[Convert]::ToBase64String($Bytes)
$EncodedCommand
powershell.exe -EncodedCommand $EncodedCommand
'@
    function Get-RecentEvents($channel,$eventId,$from,$to) {
        $utcFrom = $from.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.fffZ',[Globalization.CultureInfo]::InvariantCulture)
        $utcTo = $to.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.fffZ',[Globalization.CultureInfo]::InvariantCulture)
        $query = "*[System[(EventID=$eventId) and TimeCreated[@SystemTime >= '$utcFrom' and @SystemTime <= '$utcTo']]]"
        try {
            Get-WinEvent -LogName $channel -FilterXPath $query -ErrorAction Stop
        } catch {
            if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound,*') { throw }
        }
    }
    function Get-EventFields($event) {
        $fields = @{}
        foreach ($node in ([xml]$event.ToXml()).Event.EventData.Data) { $fields[$node.GetAttribute('Name')] = $node.InnerText }
        return $fields
    }
    function Export-Records($channel,$recordIds,$path) {
        $predicate = (@($recordIds) | ForEach-Object { 'EventRecordID=' + [long]$_ }) -join ' or '
        & (Join-Path $env:SystemRoot 'System32\wevtutil.exe') epl $channel $path "/q:*[System[$predicate]]"
        if ($LASTEXITCODE -ne 0) { throw "Failed to export $channel." }
        $ids = @((Get-WinEvent -Path $path -ErrorAction Stop).RecordId)
        if ($ids.Count -ne @($recordIds).Count -or @(Compare-Object @($recordIds | Sort-Object) @($ids | Sort-Object)).Count) {
            throw "Exported RecordID list differs for $channel."
        }
    }
    $errors = @()
    $cases = if ($PositiveOnly) { 'ps-positive' } else { $inputs.Keys }
    foreach ($id in $cases) {
        $case = Join-Path $directory $id
        if (Test-Path -LiteralPath $case) { throw "A capture already exists: $case" }
        $null = New-Item -ItemType Directory -Path $case
        $inputText = $inputs[$id]
        $encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($inputText))
        $a = [ordered]@{run_id=$id;action_success=$false;host=$env:COMPUTERNAME;user=[Security.Principal.WindowsIdentity]::GetCurrent().Name
            technique='T1027';atomic_guid='a50d5a97-2531-499e-a1de-5544c74432c6';atomic_commit='a0e3f9bc69fed2fd711bd1f1aa87a40c33482fe6'
            input_text=$inputText;encoded_command=$encoded;expected_text='Hey, Atomic!';ps_expected_hits=[int]($id -eq 'ps-positive')
            target_channel=$sysmon;target_event_id=1;target_record_id=$null;start_utc=$null;end_utc=$null;error=$null}
        try {
            $fixture = Join-Path $case 'atomic-command.ps1'
            [IO.File]::WriteAllText($fixture,$template.Replace('#{powershell_command}',$inputText),[Text.UTF8Encoding]::new($false))
            $outer = Join-Path $case 'observe.ps1'
            $entry = @'
$ErrorActionPreference = 'Stop'
$expected = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
if ((Get-Command powershell.exe -CommandType Application).Source -ine $expected) { throw 'Unexpected child executable.' }
& (Join-Path $PSScriptRoot 'atomic-command.ps1')
exit $LASTEXITCODE
'@
            [IO.File]::WriteAllText($outer,$entry,[Text.UTF8Encoding]::new($false))
            $stdout = Join-Path $case 'stdout.txt'
            $stderr = Join-Path $case 'stderr.txt'
            $begin = [datetime]::UtcNow
            $a.start_utc = $begin.ToString('o')
            $proc = Start-Process -FilePath $ps -ArgumentList ('-NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File "'+$outer+'"') -PassThru -WindowStyle Hidden -WorkingDirectory $case -RedirectStandardOutput $stdout -RedirectStandardError $stderr
            try { $a.executor_pid=$proc.Id; $null=$proc.Handle; $proc.WaitForExit(); $a.action_exit_code=$proc.ExitCode } finally { $proc.Dispose() }
            $end = [datetime]::UtcNow
            $a.end_utc = $end.ToString('o')
            $a.stdout = [IO.File]::ReadAllLines($stdout,[Text.Encoding]::Default)
            if ($a.action_exit_code -ne 0 -or $a.stdout -cnotcontains $encoded -or $a.stdout -cnotcontains $a.expected_text) {
                throw 'The upstream command or its expected output could not be verified.'
            }
            $deadline = [datetime]::UtcNow.AddSeconds(12)
            do {
                $events = @(Get-RecentEvents $sysmon 1 $begin.AddSeconds(-1) $end.AddSeconds(1))
                $children = @()
                $parents = @()
                foreach ($event in $events) {
                    $f = Get-EventFields $event
                    if ($event.ProviderName -ine 'Microsoft-Windows-Sysmon' -or $event.MachineName -ine $env:COMPUTERNAME -or $f.Image -ine $ps) { continue }
                    if ($f.ProcessId -eq $a.executor_pid -and $f.ParentProcessId -eq $PID -and $f.CommandLine.Contains($outer)) {
                        $parents += [pscustomobject]@{record_id=[long]$event.RecordId;fields=$f}
                    }
                    if ($f.ParentProcessId -eq $a.executor_pid -and $f.ParentImage -ieq $ps -and $f.User -ieq $a.user -and
                        $f.CommandLine -cmatch ('(?i:\s-EncodedCommand\s+)' + [regex]::Escape($encoded) + '\s*$')) {
                        $children += [pscustomobject]@{record_id=[long]$event.RecordId;fields=$f}
                    }
                }
                $support = @()
                if ($children.Count -eq 1 -and $parents.Count -eq 1) {
                    $child = $children[0].fields
                    $parent = $parents[0].fields
                    if ([guid]$child.ParentProcessGuid -ne [guid]$parent.ProcessGuid) { throw 'Sysmon parent GUID differs.' }
                    $support = @(Get-RecentEvents $powerShellLog 4104 $begin.AddSeconds(-1) $end.AddSeconds(1) | Where-Object {
                        $_.ProviderName -ieq 'Microsoft-Windows-PowerShell' -and $_.MachineName -ieq $env:COMPUTERNAME -and
                        $_.ProcessId -eq $child.ProcessId -and ([string](Get-EventFields $_).ScriptBlockText).Trim() -ceq $inputText
                    } | ForEach-Object { [long]$_.RecordId })
                }
                if ($support.Count) { break }
                Start-Sleep -Milliseconds 500
            } while ([datetime]::UtcNow -lt $deadline)
            if ($children.Count -ne 1 -or $parents.Count -ne 1 -or !$support.Count) { throw 'Could not verify a unique Sysmon process tree and the decoded child 4104.' }
            $a.target_record_id=$children[0].record_id; $a.process_id=[int]$child.ProcessId; $a.process_guid=$child.ProcessGuid
            $a.image=$child.Image; $a.command_line=$child.CommandLine; $a.parent_process_guid=$parent.ProcessGuid
            $a.parent_process_id=[int]$parent.ProcessId; $a.parent_image=$parent.Image; $a.parent_record_id=$parents[0].record_id
            $a.supporting_4104_ids=$support
            Export-Records $sysmon @($a.target_record_id,$a.parent_record_id) (Join-Path $case 'sysmon.evtx')
            Export-Records $powerShellLog $support (Join-Path $case 'powershell.evtx')
            $a.action_success=$true
        } catch {
            $a.error=$_.Exception.Message
            $errors += "$id - $($a.error)"
        } finally {
            [IO.File]::WriteAllText((Join-Path $case 'action.json'),($a | ConvertTo-Json -Depth 4),[Text.UTF8Encoding]::new($false))
        }
    }
    if ($errors.Count) { throw ($errors -join [Environment]::NewLine) }
}
