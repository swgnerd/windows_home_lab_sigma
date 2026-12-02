[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Archive,
    [Parameter(Mandatory)][ValidatePattern('^[A-Fa-f0-9]{64}$')][string]$ExpectedSHA256,
    [Parameter(Mandatory)][string]$FreezeFile,
    [Parameter(Mandatory)][ValidatePattern('^[A-Fa-f0-9]{64}$')][string]$FreezeSHA256
)
$ErrorActionPreference='Stop'
$project=Split-Path (Split-Path $PSScriptRoot -Parent) -Parent
$raw=(Get-Item -LiteralPath (Join-Path $project 'data/raw')).FullName
$ledger=Join-Path $project 'data/labels/runs.csv'
$engine=Join-Path $project 'vendor/Zircolite-4.7.1-windows-x64/Zircolite.exe'
$rules=Join-Path $project 'rules/windows/upstream'
if ((Get-FileHash -LiteralPath $FreezeFile).Hash -ine $FreezeSHA256 -or
    (Get-FileHash -LiteralPath $engine).Hash -ine '9AEA8D4ABBAAF2698117116FF684E74889F274AFCE7086F87C05E89700973610') {throw 'Freeze or engine digest differs.'}
. (Join-Path $project 'scripts/collect/Invoke-AccountTestSuite.ps1')
. (Join-Path $project 'scripts/validate/Test-AccountObservation.ps1')
function Read-JsonText($value) {
    $opts=@{}
    if ((Get-Command ConvertFrom-Json).Parameters.ContainsKey('DateKind')){$opts.DateKind='String'}
    ConvertFrom-Json -InputObject $value @opts
}
function Read-FileJson($file) { Read-JsonText ([IO.File]::ReadAllText($file)) }
function Get-Fields($event) {
    $f=@{}
    foreach($node in ([xml]$event.ToXml()).Event.EventData.Data){$f[$node.GetAttribute('Name')]=$node.InnerText}
    return $f
}
function Read-Record($dir,$filename,$eid,$rid,$provider,$channel) {
    $path=Join-Path $dir ('export/'+$filename)
    $events=@(Get-WinEvent -Path $path -FilterXPath "*[System[EventID=$eid and EventRecordID=$([long]$rid)]]" -ErrorAction Stop)
    if ($events.Count -ne 1 -or $events[0].ProviderName -ine $provider -or $events[0].LogName -ine $channel -or
        $events[0].MachineName -ine 'WIN-DETECT-LAB') {throw "Unexpected native record $filename/$rid"}
    return $events[0]
}
function Confirm-HeldoutAction($case,$dir,$batchRow) {
    $a=Read-FileJson (Join-Path $dir 'action.json')
    $s=Read-FileJson (Join-Path $dir 'export/source.json')
    $id=$case.run_id; $name=$case.account_name
    $start=[datetimeoffset]::Parse($a.start_utc).UtcDateTime
    $end=[datetimeoffset]::Parse($a.end_utc).UtcDateTime
    if ($a.dataset -cne 'test' -or $a.freeze_sha256 -ine $FreezeSHA256 -or $a.action_success -ne $true -or !$a.after_exists -or
        $a.host -ine 'WIN-DETECT-LAB' -or $a.user -ine 'WIN-DETECT-LAB\labadmin' -or $a.action_exit_code -ne 0 -or
        $a.actor_sid -notmatch '^S-1-5-21-[0-9]+-[0-9]+-[0-9]+-[0-9]+$' -or $end -le $start -or
        $s.security_ready -ne $true -or $s.sysmon_ready -ne $true -or !$a.audit_before.success -or !$s.audit_after.success -or
        $s.action_sha256 -ine (Get-FileHash -LiteralPath (Join-Path $dir 'action.json')).Hash) {throw 'Unverified action or export.'}
    foreach ($data in $a,$s) {
        if($data.run_id -cne $id -or $data.account_name -cne $name -or $data.method -cne $case.method -or
            $data.label -cne $case.label -or $data.target_sid -cne $a.target_sid -or $data.actor_sid -cne $a.actor_sid) {throw 'Passport identity differs.'}
    }
    $create=$case.method.EndsWith('-create')
    if ($create) {
        $receipt=Read-FileJson (Join-Path $dir 'cleanup.json')
        if ($a.before_exists -ne $false -or $a.after_enabled -ne $false -or $a.after_description -cne $case.description -or
            ($case.full_name -and $a.after_full_name -cne $case.full_name) -or @($a.after_group_sids | Where-Object { $_ -cne 'S-1-5-32-545' }).Count -or
            $batchRow.cleanup -cne 'removed' -or $a.target_sid -eq $a.actor_sid -or !$a.target_sid.StartsWith($a.actor_sid.Substring(0,$a.actor_sid.LastIndexOf('-')+1)) -or
            $receipt.status -cne 'removed' -or $receipt.run_id -cne $id -or $receipt.name -cne $name -or $receipt.sid -cne $a.target_sid -or
            @($s.security_target_ids).Count -ne 1) {throw 'Unexpected account attributes, creation evidence or cleanup.'}
        $sec=Read-Record $dir 'security.evtx' 4720 $s.security_target_ids[0] 'Microsoft-Windows-Security-Auditing' 'Security'
        $sf=Get-Fields $sec
        if ($sf.TargetUserName -ine $name -or $sf.TargetSid -cne $a.target_sid -or $sf.SubjectUserSid -cne $a.actor_sid -or
            $sf.TargetDomainName -ine $a.host -or $sf.SubjectDomainName -ine $a.host -or $sf.SubjectUserName -ine 'labadmin' -or
            $sec.TimeCreated.ToUniversalTime() -lt $start -or $sec.TimeCreated.ToUniversalTime() -gt $end) { throw 'Native Security creation differs.' }
    } elseif ($a.before_exists -ne $true -or $a.before_sid -cne $a.target_sid -or $a.before_enabled -ne $a.after_enabled -or
        $batchRow.cleanup -cne 'read_only' -or @($s.security_target_ids).Count -gt 0 -or
        ($name -eq 'labadmin' -and $a.target_sid -cne $a.actor_sid) -or
        ($name -eq 'Guest' -and (!$a.target_sid.EndsWith('-501') -or $a.after_enabled -ne $false -or $a.observed_state -ine 'checked'))) {
        throw 'Control account state differs.'
    }
    $windows='C:\Windows\System32'
    $ps=Join-Path $windows 'WindowsPowerShell\v1.0\powershell.exe'
    $scriptText=$null
    $expectedArgs=switch ($case.method) {
        'net-ps-create' { $image=Join-Path $windows 'net.exe'; "user $name * /add /active:no /comment:`"$($case.description)`"" }
        'net-user-read' { $image=Join-Path $windows 'net.exe'; "user $name" }
        'ps-file-create' {
            $image=$ps; $scriptPath="C:\Lab\evidence\account-test-$($FreezeSHA256.Substring(0,12))\$id\Create-DisabledFixture.ps1"
            $scriptText="New-LocalUser -Name '$name' -FullName '$($case.full_name)' -Disabled -NoPassword -ErrorAction Stop"
            if ($a.script_path -ine $scriptPath -or [IO.File]::ReadAllText((Join-Path $dir 'Create-DisabledFixture.ps1')).Trim() -cne $scriptText) {throw 'Held-out file contents or path differ.'}
            "-NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File $scriptPath"
        }
        'ps-sid-read' {
            $image=$ps; $scriptText="(Get-LocalUser -SID '$($a.before_sid)' -ErrorAction Stop).Name"
            "-NoProfile -NonInteractive -Command `"$scriptText`""
        }
        default { $image=Join-Path $windows 'mmc.exe'; Join-Path $windows 'lusrmgr.msc' }
    }
    if ($a.image -ine $image -or ($a.arguments -join ' ') -ine $expectedArgs) {throw 'Target image or arguments differ from held-out passport.'}
    if ($case.method -in 'net-user-read','ps-sid-read') {
        $saved=[IO.File]::ReadAllText((Join-Path $dir 'stdout.txt'))
        if (($case.method -eq 'net-user-read' -and $saved -notmatch '(?i)User name\s+labadmin(?:\s|$)') -or
            ($case.method -eq 'ps-sid-read' -and $saved.Trim() -ine $name)) {throw 'Captured read output differs.'}
    }
    $records=@($s.sysmon_target_events)
    if (($s.sysmon_target_ids -join ',') -cne ($records.record_id -join ',')) {throw 'Source process list differs.'}
    $roots=@($records|Where-Object { $_.pid -eq $a.process_id -and $_.parent_pid -eq $a.parent_pid -and $_.image -ieq $image })
    if ($roots.Count -ne 1) {throw 'Source process not unique.'}
    $root=$roots[0]
    foreach ($rec in $records) {
        $ev=Read-Record $dir 'sysmon.evtx' 1 $rec.record_id 'Microsoft-Windows-Sysmon' 'Microsoft-Windows-Sysmon/Operational'
        $f=Get-Fields $ev
        $utc=[datetimeoffset]::Parse($f.UtcTime,[Globalization.CultureInfo]::InvariantCulture,[Globalization.DateTimeStyles]::AssumeUniversal).UtcDateTime
        if ($utc -lt $start.AddMilliseconds(-1) -or $utc -gt $end -or [long]$f.ProcessId -ne $rec.pid -or [long]$f.ParentProcessId -ne $rec.parent_pid -or
           $f.ProcessGuid -ine $rec.guid -or $f.ParentProcessGuid -ine $rec.parent_guid -or $f.Image -ine $rec.image -or $f.User -ine $a.user -or
           $f.CommandLine -cne $rec.command_line) {throw 'Native Sysmon fields differ.'}
        if ($rec.record_id -eq $root.record_id) {
            if ($f.ParentImage -ine $ps -or !$f.CommandLine.Trim().EndsWith($expectedArgs,[StringComparison]::OrdinalIgnoreCase)) {throw 'Parent or command line differs.'}
        } elseif ($case.method -notin 'net-user-read','net-ps-create' -or $rec.parent_guid -ine $root.guid -or
            $rec.parent_pid -ne $root.pid -or $f.Image -ine (Join-Path $windows 'net1.exe')) {throw 'Unexpected secondary process.'}
    }
    if ($scriptText) {
        if (!$s.supporting_4104_ids.Count -or $a.test_script -cne $scriptText) {throw 'Missing planned script block.'}
        foreach ($rid in $s.supporting_4104_ids) {
            $trace=Read-Record $dir 'powershell.evtx' 4104 $rid 'Microsoft-Windows-PowerShell' 'Microsoft-Windows-PowerShell/Operational'
            if ($trace.ProcessId -ne $a.process_id -or $trace.TimeCreated.ToUniversalTime() -lt $start -or $trace.TimeCreated.ToUniversalTime() -gt $end -or
                (Get-Fields $trace).ScriptBlockText.Trim() -cne $scriptText) {throw 'Native PowerShell trace differs.'}
        }
    }
    return $a
}
$plan=Read-FileJson (Join-Path $project 'data/labels/run-plan-v1.json')
$cases=@(Get-HeldoutAccountCases)
Add-Type -AssemblyName System.IO.Compression.FileSystem,System.IO.Compression
$zipFile=(Get-Item -LiteralPath $Archive).FullName
$stream=[IO.File]::OpenRead($zipFile)
$stage=[IO.Directory]::CreateDirectory((Join-Path $raw ('.account-test-import-'+[guid]::NewGuid().ToString('N')))).FullName
$verified=@(); $checks=@(); $zip=$null
try {
    if ((Get-FileHash -InputStream $stream).Hash -ine $ExpectedSHA256) {throw 'Archive digest differs.'}
    $stream.Position=0
    $zip=[IO.Compression.ZipArchive]::new($stream,[IO.Compression.ZipArchiveMode]::Read,$true)
    if (@($zip.Entries |Group-Object FullName | Where-Object Count -gt 1).Count){throw 'Duplicate archive member.'}
    $reader=[IO.StreamReader]::new($zip.GetEntry('summary.json').Open())
    try {$summary=Read-JsonText $reader.ReadToEnd()}finally{$reader.Dispose()}
    if ($summary.dataset -cne 'test' -or $summary.freeze_sha256 -ine $FreezeSHA256 -or ($summary.runs.run_id -join ',') -cne ($cases.run_id -join ',')){throw 'Unexpected test batch.'}
    foreach ($case in $cases) {
        $id=$case.run_id
        $batchRow=$summary.runs|Where-Object run_id -ceq $id
        if($batchRow.status -cne 'collected') {$checks+=[pscustomobject]@{id=$id;status='review';detail=$batchRow.detail};continue}
        $dir=[IO.Directory]::CreateDirectory((Join-Path $stage $id)).FullName
        try {
            foreach ($relative in 'action.json','action-started.json','cleanup.json','stdout.txt','stderr.txt','Create-DisabledFixture.ps1','export/source.json','export/security.evtx','export/sysmon.evtx','export/powershell.evtx','export/security-with-reference.evtx') {
                $member=$zip.GetEntry("$id/$relative")
                if (!$member) {continue}
                $file=Join-Path $dir $relative
                $null=[IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($file))
                [IO.Compression.ZipFileExtensions]::ExtractToFile($member,$file)
            }
            $action=Confirm-HeldoutAction $case $dir $batchRow
            $cmp=Test-AccountObservation $case $dir -LabRoot $stage -EnginePath $engine -RulesDirectory $rules
            if (!$cmp.definitive) {throw ("Host replay incomplete. "+($cmp.results.Note -join ' '))}
            $planned=@($plan.main_runs|Where-Object run_id -ceq $id)
            if ($planned.Count -ne 1 -or $planned[0].scenario_id -cne 'ACCOUNT-01' -or $planned[0].dataset -cne 'test' -or $planned[0].label -cne $case.label) {throw 'Unexpected plan row.'}
            foreach ($rule in $cmp.results) {
                if ($rule.RuleId -ine $plan.rules.($rule.Rule) -or $rule.ExpectedTargetHits -ne [int]$planned[0].expected_target_match.($rule.Rule)) {throw 'Rule identity/expected scope differs.'}
            }
            $row=[pscustomobject][ordered]@{run_id=$id;scenario_id='ACCOUNT-01';technique_id='T1136.001';atomic_guid='';dataset='test';label=$case.label
                start_utc=$action.start_utc;end_utc=$action.end_utc;host=$action.host;execution_status='success';rule_version=$plan.rule_source_commit
                notes="Held-out $($case.method); source ZIP SHA256=$ExpectedSHA256; freeze SHA256=$FreezeSHA256; data/raw/$id/analysis/comparison.json"}
            $verified+=$row
            $checks+=[pscustomobject]@{id=$id;status='verified';detail=(($cmp.results | ForEach-Object { "$($_.Rule)=$($_.TargetHits)" }) -join ', ')}
        } catch { $checks+=[pscustomobject]@{id=$id;status='review';detail=$_.Exception.Message} }
    }
    $lock=[Threading.Mutex]::new($false,'Local\SigmaLabRunsCsv')
    $held=$false; $tempCsv=$null
    try {
        try{$held=$lock.WaitOne(15000)}catch [Threading.AbandonedMutexException]{$held=$true}
        if(!$held){throw 'Registry busy.'}
        $known=@(Import-Csv -LiteralPath $ledger -Encoding UTF8)
        $newLines=@(foreach ($row in $verified) {
            $id=$row.run_id; $dest=Join-Path $raw $id; $dir=Join-Path $stage $id
            $existing=@($known|Where-Object run_id -ceq $id)
            if ($existing.Count -gt 1) {throw "Duplicate registry entry $id."}
            if ($existing.Count) {
                # A resumed guest batch can republish the same immutable action in a new ZIP.
                foreach($key in $row.PSObject.Properties.Name | Where-Object { $_ -ne 'notes' }){
                    if($existing[0].$key -cne $row.$key){throw "Existing registry row differs: $id/$key"}
                }
                if ($existing[0].notes -notmatch ('freeze SHA256='+[regex]::Escape($FreezeSHA256)+';')) {throw "Existing row has a different freeze: $id"}
            }
            if ([IO.Directory]::Exists($dest)) {
                foreach ($file in Get-ChildItem -LiteralPath $dir -File -Recurse) {
                    $rel=$file.FullName.Substring($dir.Length+1)
                    if ($rel.StartsWith('analysis\')) {continue}
                    if ((Get-FileHash -LiteralPath (Join-Path $dest $rel)).Hash -ne (Get-FileHash $file.FullName).Hash) {throw "Existing evidence differs: $id/$rel"}
                }
                $prior=Read-FileJson (Join-Path $dest 'analysis/comparison.json')
                $fresh=Read-FileJson (Join-Path $dir 'analysis/comparison.json')
                foreach($r in $fresh.results){$old=@($prior.results|Where-Object Rule -ceq $r.Rule)
                    if($old.Count -ne 1){throw "Existing comparison differs: $id"}
                    foreach($key in 'Status','TargetHits','OtherHits','ReferenceHits','ProcessedEvents','RuleSHA256'){if($old[0].$key -cne $r.$key){throw "Different replay: $id/$key"}}
                }
            } elseif ($existing.Count) {throw "Registered evidence directory missing: $id"}
            else {[IO.Directory]::Move($dir,$dest)}
            if(!$existing.Count){ @($row | ConvertTo-Csv -NoTypeInformation)[1] }
        })
        if ($newLines.Count) {
            $tempCsv=$ledger+'.'+[guid]::NewGuid().ToString('N')+'.tmp'
            [IO.File]::Copy($ledger,$tempCsv)
            $before=[IO.File]::ReadAllText($ledger)
            $nl=if($before.Contains([char]13)){[Environment]::NewLine}else{[char]10}
            $append=($newLines -join $nl)+$nl
            if(!$before.EndsWith([char]10)){$append=$nl+$append}
            [IO.File]::AppendAllText($tempCsv,$append,[Text.UTF8Encoding]::new($false))
            [IO.File]::Replace($tempCsv,$ledger,[NullString]::Value)
        }
    } finally { if($held){$lock.ReleaseMutex()};$lock.Dispose();if($tempCsv -and [IO.File]::Exists($tempCsv)){[IO.File]::Delete($tempCsv)} }
    $checks
} finally {
    if ($zip) {$zip.Dispose()}; $stream.Dispose()
    if ([IO.Directory]::Exists($stage) -and [IO.Path]::GetDirectoryName([IO.Path]::GetFullPath($stage)) -eq $raw -and
        [IO.Path]::GetFileName($stage) -cmatch '^\.account-test-import-[0-9a-f]{32}$'){Remove-Item -LiteralPath $stage -Recurse -Force}
}
