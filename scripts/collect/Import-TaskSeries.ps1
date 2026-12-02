# Verify the observed task actions and native EVTX, replay all three rules, then register definitive rows.
[CmdletBinding()]
param([Parameter(Mandatory)][string]$Archive,
      [Parameter(Mandatory)][ValidatePattern('^[a-fA-F0-9]{64}$')][string]$ExpectedSHA256,
      [string]$FreezeFile,[ValidatePattern('^[a-fA-F0-9]{64}$')][string]$FreezeSHA256)
$ErrorActionPreference='Stop'
$project=Split-Path (Split-Path $PSScriptRoot -Parent) -Parent
$raw=Join-Path $project 'data/raw'
$csv=Join-Path $project 'data/labels/runs.csv'
$plan=Get-Content -Raw -Encoding UTF8 -LiteralPath (Join-Path $project 'data/labels/run-plan-v1.json') | ConvertFrom-Json
$pkg=Get-Item -LiteralPath $Archive
if($pkg.Name -cnotmatch '^task-series-(train|test)-([0-9a-f]{32})\.zip$'){throw 'Unexpected archive name.'}
$phase=$Matches[1]; $batch=$Matches[2]
$replayArgs=@{Dataset=$phase}
if($phase -eq 'test'){
    if(!$FreezeSHA256 -or !$FreezeFile -or (Get-FileHash -LiteralPath $FreezeFile).Hash -ine $FreezeSHA256){throw 'Freeze hash differs.'}
    $replayArgs.FreezeFile=$FreezeFile; $replayArgs.FreezeSHA256=$FreezeSHA256
}
$cases=@(($plan.main_runs + $plan.supplementary_runs) | Where-Object { $_.dataset -ceq $phase -and $_.scenario_id -ceq 'TASK-01' })
$stage=[IO.Directory]::CreateDirectory((Join-Path $raw ('.task-import-'+[guid]::NewGuid().ToString('N')))).FullName
$verified=@(); $reviews=@()
function Read-Json($path) {
    $opts=@{}
    if((Get-Command ConvertFrom-Json).Parameters.ContainsKey('DateKind')){$opts.DateKind='String'}
    Get-Content -LiteralPath $path -Raw -Encoding UTF8 | ConvertFrom-Json @opts
}
function Save-Json($path,$value) {
    [IO.File]::WriteAllText($path,($value|ConvertTo-Json -Depth 8),[Text.UTF8Encoding]::new($false))
}
function Read-Evtx($path,$eventId,$channel,$provider) {
    try {
        Get-WinEvent -Path $path -FilterXPath "*[System[EventID=$eventId]]" -Oldest -ErrorAction Stop | ForEach-Object {
            if($_.LogName -cne $channel -or $_.ProviderName -ine $provider -or $_.MachineName -ine 'WIN-DETECT-LAB') {throw 'Native event source differs.'}
            $f=@{}
            foreach($n in ([xml]$_.ToXml()).Event.EventData.Data){$f[$n.GetAttribute('Name')]=$n.InnerText}
            [pscustomobject]@{id=[long]$_.RecordId;time=$_.TimeCreated.ToUniversalTime();fields=$f}
        }
    }catch{if($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*'){throw}}
}
function Confirm-TaskAction($run,$dir,$action,$batchRow) {
    $id=$run.run_id; $a=$action
    $p=Read-Json (Join-Path $dir 'passport.json')
    $create=$run.evidence_profile -in 'task_create','task_boundary'
    $code=$id.Substring(("task-$phase-").Length)
    $expectedMode=switch($code){'a02'{'cmd'} 'b02'{'cmd'} 'a03'{'file'} 'b05'{'inspect'} 'b06'{'gui'} 'boundary-01'{'boundary'} default {'direct'}}
    $bin='C:\Windows\System32'
    $powershell=Join-Path $bin 'WindowsPowerShell\v1.0\powershell.exe'
    $expectedImage=switch($expectedMode){'direct'{Join-Path $bin 'schtasks.exe'} 'cmd'{Join-Path $bin 'cmd.exe'} 'gui'{Join-Path $bin 'mmc.exe'} default {$powershell}}
    if($a.run_id -cne $id -or $a.dataset -cne $phase -or $a.label -cne $run.label -or $a.action_success -ne $true -or
       $a.action_exit_code -ne 0 -or $p.run_id -cne $id -or $p.label -cne $a.label -or $p.dataset -cne $phase -or $a.mode -cne $expectedMode -or
       $p.task_name -cne $a.task_name -or $p.command_arguments -cne $a.command_arguments -or $p.description -cne $a.description -or
       $a.before_exists -isnot [bool] -or $a.before_exists -eq $create -or $a.task_state -cne 'Disabled' -or
       $a.host -ine 'WIN-DETECT-LAB' -or $a.user -ine 'WIN-DETECT-LAB\labadmin' -or $a.actor_sid -cne 'S-1-5-21-2182019664-868039093-837581420-1001' -or $a.image -ine $expectedImage -or
       $a.task_name -cnotmatch '^Report-[0-9a-f]{8}$' -or $a.process_id -le 0 -or $a.parent_pid -le 0 -or
       $batchRow.action_success -ne $true -or $batchRow.cleanup -cne $a.cleanup -or $a.error -or $batchRow.error -or
       ($create -and $a.cleanup -cne 'removed_or_absent') -or (!$create -and $a.cleanup -cne 'read_only')){throw 'Passport, action outcome, state or cleanup differs.'}
    $start=[DateTimeOffset]::Parse($a.start_utc).UtcDateTime; $end=[DateTimeOffset]::Parse($a.end_utc).UtcDateTime
    if($start -ge $end){throw 'Invalid observation window.'}
    $task='\'+$a.task_name
    $xmlPath="C:\Lab\work\$batch\$($a.task_name).xml"
    $argsExpected=switch($code) {
        'a01' {"/Create /TN $task /XML $xmlPath"}
        'b01' {"/Create /TN $task /XML $xmlPath"}
        'a02' {"/d /c schtasks.exe /Create /TN $task /XML $xmlPath"}
        'b02' {"/d /c schtasks.exe /Create /TN $task /XML $xmlPath"}
        'a03' {"-NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File C:\Lab\work\$batch\$($a.task_name).ps1"}
        'b03' {if($phase -eq 'train'){"/Query /TN $task /FO LIST /V"}else{"/Query /TN $task /FO CSV /V"}}
        'b04' {if($phase -eq 'train'){'/Query /FO TABLE /V'}else{"/Query /TN $task /XML"}}
        'b06' {Join-Path $bin 'taskschd.msc'}
    }
    if ($argsExpected -and $a.command_arguments -ine $argsExpected){throw 'Command differs from the preregistered method.'}
    if ($code -eq 'b05') {
        $cmdlet=if ($phase -eq 'train'){'Get-ScheduledTask'}else{'Get-ScheduledTaskInfo'}
        if ($a.command_arguments -notmatch ([regex]::Escape("$cmdlet -TaskPath '\' -TaskName '$($a.task_name)'")) -and
            $a.command_arguments -notmatch ([regex]::Escape("$cmdlet -TaskName '$($a.task_name)' -TaskPath '\'"))){throw 'Wrong inspection command.'}
    }
    if ($code -eq 'boundary-01' -and $a.command_arguments -notmatch ([regex]::Escape("Register-ScheduledTask -TaskName '$($a.task_name)' -TaskPath '\'"))){throw 'Unexpected boundary operation.'}
    $def=[xml][IO.File]::ReadAllText((Join-Path $dir 'definition.xml'))
    if($def.Task.RegistrationInfo.Description -cne $a.description -or $def.Task.Settings.Enabled -ne 'false' -or
       $def.Task.Settings.AllowStartOnDemand -ne 'false' -or $def.Task.Triggers -or
       $def.Task.Principals.Principal.UserId -cne $a.actor_sid -or $def.Task.Principals.Principal.RunLevel -ne 'LeastPrivilege'){throw 'Inert definition or identity differs.'}
    $style=if($phase -eq 'train'){if($code -in 'a02','b02'){'T2'}else{'T1'}}else{if($code -in 'a02','b02','a03'){'H2'}else{'H1'}}
    $nActions=if($style -eq 'H2'){2}else{1}
    if($a.template -ne $style -or @($def.Task.Actions.Exec).Count -ne $nActions -or ($style -eq 'T2' -and $def.Task.Settings.ExecutionTimeLimit -ne 'PT1M') -or
       ($style -eq 'H1' -and $def.Task.Settings.AllowHardTerminate -ne 'false')){throw 'Task template attributes differ.'}
    $cmds=@($def.Task.Actions.Exec)
    for ($i=0;$i -lt $cmds.Count;$i++){
        $arg=if($i -eq 0){'/d /c echo WORKSTATION-REPORT'}else{'/d /c echo REPORT-END'}
        if($cmds[$i].Command -ine 'C:\Windows\System32\cmd.exe' -or $cmds[$i].Arguments -cne $arg){throw 'Unexpected task action.'}
    }
    $export=Join-Path $dir 'export'
    $processes=@(Read-Evtx (Join-Path $export 'sysmon.evtx') 1 'Microsoft-Windows-Sysmon/Operational' 'Microsoft-Windows-Sysmon')
    $root=@($processes | Where-Object {
        $_.time -ge $start -and $_.time -le $end -and [int]$_.fields.ProcessId -eq $a.process_id -and
        [int]$_.fields.ParentProcessId -eq $a.parent_pid -and $_.fields.ParentImage -ieq $powershell -and $_.fields.Image -ieq $a.image -and $_.fields.User -ieq $a.user -and
        $_.fields.CommandLine.TrimEnd().EndsWith($a.command_arguments,[StringComparison]::OrdinalIgnoreCase)
    })
    if($root.Count -ne 1){throw "Expected one source process: found $($root.Count)."}
    $targetIds=@([long]$root[0].id)
    if($a.mode -in 'cmd','file'){
        $children=@($processes|Where-Object {$_.fields.ParentProcessGuid -ieq $root[0].fields.ProcessGuid -and
            $_.fields.Image -ieq 'C:\Windows\System32\schtasks.exe' -and $_.fields.CommandLine -match '(?i)\s/Create\s' -and
            $_.fields.CommandLine -match ('(?i)\s/TN\s+"?\\'+[regex]::Escape($a.task_name)+'(?="[\s]|\s|$)') -and $_.fields.User -ieq $a.user})
        if($children.Count -ne 1){throw 'The wrapper did not have exactly one verified target schtasks child.'}
        $targetIds += [long]$children[0].id
    }
    if($a.mode -eq 'boundary'){
        $taskClients=@($processes|Where-Object { $_.fields.Image -ieq "$bin\schtasks.exe" -and
            ($_.fields.ParentProcessGuid -ieq $root[0].fields.ProcessGuid -or
             $_.fields.CommandLine.IndexOf($a.task_name,[StringComparison]::OrdinalIgnoreCase) -ge 0) })
        foreach($client in $taskClients){
            if($client.fields.ParentProcessGuid -ine $root[0].fields.ProcessGuid -or $client.fields.User -ine $a.user){throw 'Ambiguous boundary process attribution.'}
            $targetIds += [long]$client.id
        }
    }
    if($a.mode -eq 'file'){
        $script=Join-Path $dir 'action-script.ps1'
        $body="& '$bin\schtasks.exe' /Create /TN '$task' /XML '$xmlPath'" + [Environment]::NewLine + 'exit $LASTEXITCODE'
        if((Get-FileHash $script).Hash -ine $a.script_sha256 -or ![string]::Equals([IO.File]::ReadAllText($script),$body,[StringComparison]::OrdinalIgnoreCase)){throw 'Script digest or fixed action differs.'}
    }
    if($a.mode -eq 'gui' -and ![string]::Equals($a.observed,$a.expected_observation,[StringComparison]::OrdinalIgnoreCase)){throw 'Missing GUI observation.'}
    if(!$create -and $a.mode -ne 'gui'){
        $stdout=Join-Path $dir 'stdout.txt'
        $bytes=[IO.File]::ReadAllBytes($stdout)
        $out=if($bytes.Length -gt 2 -and ($bytes[1] -eq 0 -or $bytes[0] -eq 255)){[Text.Encoding]::Unicode.GetString($bytes)}else{[IO.File]::ReadAllText($stdout)}
        if(!$a.expected_observation -or $out.IndexOf($a.expected_observation,[StringComparison]::OrdinalIgnoreCase) -lt 0){throw 'Saved stdout differs.'}
    }
    $security=Join-Path $export 'security.evtx'
    $registrations=@(Read-Evtx $security 4698 'Security' 'Microsoft-Windows-Security-Auditing'|Where-Object {$_.fields.TaskName -ieq ('\'+$a.task_name)})
    if($registrations.Count -ne [int]$create){throw "Expected $([int]$create) native task registration events, found $($registrations.Count)."}
    if($create){
        $reg=$registrations[0]; $rx=[xml]$reg.fields.TaskContent
        if($reg.time -lt $start -or $reg.time -gt $end -or $reg.fields.SubjectUserSid -ine $a.actor_sid -or
           $rx.Task.RegistrationInfo.Description -cne $a.description -or $rx.Task.Settings.Enabled -ne 'false' -or
           $rx.Task.Settings.AllowStartOnDemand -ne 'false' -or $rx.Task.Triggers -or @($rx.Task.Actions.Exec).Count -ne $nActions){throw 'Native 4698 identity, timestamp or task contents differ.'}
        $nativeActions=@($rx.Task.Actions.Exec)
        for($i=0;$i -lt $nActions;$i++){if($nativeActions[$i].Command -ine $cmds[$i].Command -or $nativeActions[$i].Arguments -cne $cmds[$i].Arguments){throw 'Native registration action differs from checked template.'}}
    }
    $native4720=@(Read-Evtx $security 4720 'Security' 'Microsoft-Windows-Security-Auditing')
    $withRef=@(Read-Evtx (Join-Path $export 'security-with-reference.evtx') 4720 'Security' 'Microsoft-Windows-Security-Auditing')
    $ref=@($withRef|Where-Object id -eq $a.reference_id)
    if($ref.Count -ne 1 -or $ref[0].time -ge $start -or
       ((@($native4720.id|Where-Object {$_}) + @([long]$a.reference_id) | Sort-Object) -join ',') -cne (($withRef.id|Sort-Object) -join ',')){throw 'Security reference/window differs.'}
    [pscustomobject]@{sysmon=$targetIds; reference=[long]$a.reference_id;security_records=@($native4720|ForEach-Object id); registrations=@($registrations|ForEach-Object id)}
}
function Register-TaskRow($row,$dir) {
    $lock=[Threading.Mutex]::new($false,'Local\SigmaLabRunsCsv')
    $held=$false; $temp=$null
    try {
        try{$held=$lock.WaitOne(10000)}catch [Threading.AbandonedMutexException]{$held=$true}
        if(!$held){throw 'Registry busy.'}
        $dest=Join-Path $raw $row.run_id
        $existing=@(Import-Csv -LiteralPath $csv -Encoding UTF8|Where-Object run_id -ceq $row.run_id)
        if ($existing.Count -gt 1){throw 'Duplicate registry entries.'}
        if ($existing.Count){
            foreach($k in $row.PSObject.Properties.Name){if($existing[0].$k -cne $row.$k){throw "Conflicting registry entry in $k."}}
        }
        if(Test-Path -LiteralPath $dest){
            $saved=Read-Json (Join-Path $dest 'analysis/comparison.json')
            $fresh=Read-Json (Join-Path $dir 'analysis/comparison.json')
            if($saved.archive_sha256 -ine $ExpectedSHA256 -or (Get-FileHash (Join-Path $dest 'action.json')).Hash -ine (Get-FileHash (Join-Path $dir 'action.json')).Hash){throw 'Conflicting evidence in registry.'}
            if(($saved.results.Rule -join ',') -cne ($fresh.results.Rule -join ',') -or ($saved.sysmon_target_ids -join ',') -cne ($fresh.sysmon_target_ids -join ',')){throw 'Existing comparison identity differs.'}
            for($i=0;$i -lt $fresh.results.Count;$i++){
                foreach($key in 'RuleSHA256','Status','ExpectedTargetHits','TargetHits','OtherHits','ReferenceHits','ProcessedEvents'){
                    if($saved.results[$i].$key -cne $fresh.results[$i].$key){throw "Existing result differs in $key."}
                }
            }
            foreach($item in $saved.analysis_inputs.PSObject.Properties) {
                if((Get-FileHash (Join-Path $dest $item.Name)).Hash -ine $item.Value){throw 'Registered evidence was modified.'}
            }
        }else{[IO.Directory]::Move($dir,$dest)}
        if (!$existing.Count) {
            $prior=[IO.File]::ReadAllText($csv)
            $nl=if($prior.Contains([char]13)){[Environment]::NewLine}else{[string][char]10}
            $line=@($row|ConvertTo-Csv -NoTypeInformation)[1]
            if(!$prior.EndsWith([char]10)){$prior+=$nl}
            $temp="$csv.$([guid]::NewGuid().ToString('N')).tmp"
            [IO.File]::WriteAllText($temp,$prior+$line+$nl,[Text.UTF8Encoding]::new($false))
            [IO.File]::Replace($temp,$csv,[NullString]::Value)
        }
    }finally{if($temp -and [IO.File]::Exists($temp)){[IO.File]::Delete($temp)};if($held){$lock.ReleaseMutex()};$lock.Dispose()}
}
Add-Type -AssemblyName System.IO.Compression,System.IO.Compression.FileSystem
$stream=[IO.File]::OpenRead($pkg.FullName)
$zip=$null
try {
    if((Get-FileHash -InputStream $stream).Hash -ine $ExpectedSHA256){throw 'Archive hash differs.'}
    $stream.Position=0
    $zip=[IO.Compression.ZipArchive]::new($stream,[IO.Compression.ZipArchiveMode]::Read,$true)
    if(@($zip.Entries|Group-Object FullName|Where-Object Count -gt 1).Count){throw 'Duplicate ZIP members.'}
    $fileNames='passport.json','action.json','definition.xml','action-script.ps1','stdout.txt','stderr.txt','export/sysmon.evtx','export/security.evtx','export/security-with-reference.evtx','export/powershell.evtx'
    foreach($entry in $zip.Entries) {
        $member=$entry.FullName.Replace('\','/')
        if($member.EndsWith('/')) {
            $folder=$member.TrimEnd('/')
            $id,$sub=$folder -split '/',2
            if($entry.Length -ne 0 -or $id -cnotin $cases.run_id -or ($sub -and $sub -cne 'export')){throw "Unexpected archive directory $member"}
            continue
        }
        if($member -ne 'summary.json'){
            $id,$path=$member -split '/',2
            if($id -cnotin $cases.run_id -or $path -cnotin $fileNames){throw "Unexpected archive entry $member"}
        }
        $file=Join-Path $stage $member
        $null=[IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($file))
        [IO.Compression.ZipFileExtensions]::ExtractToFile($entry,$file)
    }
    $summary=Read-Json (Join-Path $stage 'summary.json')
    if($summary.batch_id -cne $batch -or $summary.dataset -cne $phase -or
       ($phase -ceq 'test' -and $summary.freeze_sha256 -ine $FreezeSHA256) -or
       @($summary.runs|Group-Object run_id|Where-Object Count -gt 1).Count){throw 'Batch identity differs.'}
    foreach($run in $cases) {
        $id=$run.run_id
        try{
            $row=@($summary.runs|Where-Object run_id -ceq $id)
            if($row.Count -ne 1){throw 'Missing action.'}
            $dir=Join-Path $stage $id
            $a=Read-Json (Join-Path $dir 'action.json')
            $source=Confirm-TaskAction $run $dir $a $row[0]
            $verified += [pscustomobject]@{run=$run;source=$source;act=$a}
        }catch{$reviews += "$id $($_.Exception.Message)"}
    }
    if($verified.Count) {
        $reportPath=& (Join-Path $project 'scripts/validate/Measure-TrainArchives.ps1') -RunId @($verified|ForEach-Object {$_.run.run_id}) -EvidenceRoot $stage -OutputRoot (Join-Path $stage 'replay') -UseSecurityReference -AllowPartial -PassThru @replayArgs
        $report=Read-Json $reportPath
        foreach($item in $verified){
            $run=$item.run; $id=$run.run_id; $a=$item.act; $s=$item.source; $dir=Join-Path $stage $id
            try{
                $analysis=[IO.Directory]::CreateDirectory((Join-Path $dir 'analysis')).FullName
                $rows=@(foreach($result in $report.results|Where-Object RunId -ceq $id){
                    if($result.Status -notin 'MATCHES','NO_MATCH'){throw "Rule $($result.Rule) status $($result.Status)."}
                    $account=$result.Rule -eq 'ACCOUNT-01'
                    $hits=@()
                    $detectionGroups=Read-Json ($result.ResultPrefix+'.json')
                    foreach($group in $detectionGroups){if($null -ne $group){$hits += @($group.matches)}}
                    if($hits.Count -ne $result.MatchCount){throw "Raw detection count differs for $($result.Rule)."}
                    $target=@($hits|Where-Object {!$account -and [long]$_.EventRecordID -in $s.sysmon}).Count
                    $refHits=@($hits|Where-Object {$account -and [long]$_.EventRecordID -eq $s.reference}).Count
                    if($account -and $refHits -ne 1){throw 'Missing or ambiguous ACCOUNT-01 reference hit.'}
                    $expected=[int]$run.expected_target_match.($result.Rule)
                    $status=if($expected -eq [int]($target -gt 0)){'PASS'}elseif($expected){'MISS'}else{'ALERT'}
                    foreach($tail in '.json','.log','-performance.json'){Copy-Item -LiteralPath ($result.ResultPrefix+$tail) -Destination (Join-Path $analysis ($result.Rule+$tail))}
                    [pscustomobject][ordered]@{Rule=$result.Rule;RuleSHA256=$result.RuleSHA256;Status=$status;ExpectedTargetHits=$expected;TargetHits=$target;OtherHits=$hits.Count-$target-$refHits;ReferenceHits=$refHits;ProcessedEvents=$result.Events}
                })
                if(($rows.Rule -join ',') -cne 'ACCOUNT-01,PS-01,TASK-01'){throw 'Incomplete rule list.'}
                $digests=[ordered]@{}
                foreach($f in Get-ChildItem -File -Recurse -LiteralPath $dir){$digests[$f.FullName.Substring($dir.Length+1)] = (Get-FileHash $f.FullName).Hash}
                Save-Json (Join-Path $analysis 'comparison.json') ([ordered]@{run_id=$id; dataset=$phase; label=$a.label; source_sysmon_record=$s.sysmon[0]; sysmon_target_ids=$s.sysmon;
                    security_4698=$s.registrations;reference_id=$s.reference;archive_sha256=$ExpectedSHA256;start_utc=$a.start_utc;end_utc=$a.end_utc;analysis_inputs=$digests;results=$rows})
                $entry=[pscustomobject][ordered]@{run_id=$id;scenario_id='TASK-01';technique_id='T1053.005';atomic_guid='';dataset=$phase;label=$a.label;
                    start_utc=$a.start_utc;end_utc=$a.end_utc;host=$a.host;execution_status='success';rule_version=$plan.rule_source_commit;
                    notes="task series; archive=$ExpectedSHA256; Sysmon=$($s.sysmon -join ','); 4698=$($s.registrations -join ','); data/raw/$id/analysis/comparison.json"}
                Register-TaskRow $entry $dir
                Write-Host "$id registered | target $($rows.TargetHits -join '/')"
            }catch{$reviews += "$id $($_.Exception.Message)"}
        }
    }
    foreach($line in $reviews){Write-Warning $line}
    if($reviews.Count){throw "Review required for $($reviews.Count) planned actions. Verified actions were registered."}
}finally{
    if($zip){$zip.Dispose()};$stream.Dispose()
    $actual=[IO.Path]::GetFullPath($stage)
    if([IO.Directory]::Exists($actual) -and [IO.Path]::GetDirectoryName($actual) -ieq $raw -and [IO.Path]::GetFileName($actual) -match '^\.task-import-[a-f0-9]{32}$'){Remove-Item -LiteralPath $actual -Recurse -Force}
}
