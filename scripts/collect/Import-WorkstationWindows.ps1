# Register verified workstation captures after replay of all three original rules.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Archive,
    [Parameter(Mandatory)][ValidatePattern('^[0-9a-fA-F]{64}$')][string]$ExpectedSHA256,
    [string]$FreezeFile,
    [string]$FreezeSHA256,
    [switch]$VerifyOnly
)
$ErrorActionPreference='Stop'
$project=Split-Path (Split-Path $PSScriptRoot -Parent) -Parent
$raw=(Get-Item -LiteralPath (Join-Path $project 'data/raw')).FullName
$csv=Join-Path $project 'data/labels/runs.csv'
function Read-Json($path){
    $options=@{}
    if((Get-Command ConvertFrom-Json).Parameters.ContainsKey('DateKind')){$options.DateKind='String'}
    Get-Content -LiteralPath $path -Encoding UTF8 -Raw | ConvertFrom-Json @options
}
function Read-Native($path,$filter){
    try{Get-WinEvent -Path $path -FilterXPath $filter -ErrorAction Stop}
    catch{if($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*'){throw}}
}
function Fields($ev){
    $fields=@{}
    foreach($n in ([xml]$ev.ToXml()).Event.EventData.Data){$fields[$n.GetAttribute('Name')]=$n.InnerText}
    $fields
}
function Get-ExpectedAnswers($id){
    switch($id){
        desk-train-b01 {'North shelf 17'}
        desk-train-b02 {'WIN-DETECT-LAB'}
        desk-test-b01 {'Maple';'River'}
        desk-test-b02 {'WIN-DETECT-LAB\labadmin'}
        ps-test-a01 {'11'}
        ps-test-a02 {'Winter.txt'}
        ps-test-a03 {'7'}
        ps-test-b01 {'15'}
        ps-test-b02 {'Autumn.txt'}
        ps-test-b03 {'Harbor.txt'}
        ps-test-b04 {'9'}
        ps-test-b05 {'January.txt';'June.txt'}
        ps-test-b06 {'16'}
        default {throw "Unknown run $id"}
    }
}
function Check-Evidence($case,$dir){
    $id=$case.run_id
    $passport=Read-Json (Join-Path $dir 'passport.json')
    $action=Read-Json (Join-Path $dir 'action.json')
    $source=Read-Json (Join-Path $dir 'export/source.json')
    $expected=@(Get-ExpectedAnswers $id)
    if($passport.run_id -cne $id -or $action.run_id -cne $id -or $source.run_id -cne $id -or
        $action.dataset -cne $case.dataset -or $source.dataset -cne $case.dataset -or $passport.dataset -cne $case.dataset -or
        $action.label -cne $case.label -or $passport.label -cne $case.label -or $action.method -cne $passport.mode -or
        $action.host -ine 'WIN-DETECT-LAB' -or $action.user -ine 'WIN-DETECT-LAB\labadmin' -or
        $action.action_success -isnot [bool] -or !$action.action_success -or
        ($expected -join [char]10) -ine ($action.stdout -join [char]10) -or
        ($expected -join [char]10) -cne ($passport.expected -join [char]10) -or
        $source.action_sha256 -ine (Get-FileHash -LiteralPath (Join-Path $dir 'action.json')).Hash){throw "Observation differs from the passport for $id."}
    $image=if($case.scenario_id -eq 'PS-01'){'powershell.exe'}else{switch($id){desk-train-b01 {'notepad.exe'}desk-train-b02 {'hostname.exe'}desk-test-b01 {'explorer.exe'}desk-test-b02 {'whoami.exe'}}}
    $mode=if($case.scenario_id -eq 'PS-01'){$case.evidence_profile.Substring(3)}else{[IO.Path]::GetFileNameWithoutExtension($image)}
    $gui=$mode -in 'notepad','explorer'
    if($action.method -cne $mode -or $action.operator_observation -ne $gui -or [IO.Path]::GetFileName($action.image) -ine $image -or
        (!$gui -and ($null -eq $action.action_exit_code -or $action.action_exit_code -ne 0))){throw "Unexpected process, mode or completion $id"}
    $start=[datetimeoffset]::Parse($action.start_utc).UtcDateTime
    $end=[datetimeoffset]::Parse($action.end_utc).UtcDateTime
    $windowStart=[datetimeoffset]::Parse($source.window_start_utc).UtcDateTime
    $windowEnd=[datetimeoffset]::Parse($source.window_end_utc).UtcDateTime
    if($start -ge $end -or $start -ne [datetimeoffset]::Parse($source.start_utc).UtcDateTime -or
        $end -ne [datetimeoffset]::Parse($source.end_utc).UtcDateTime -or $windowStart -gt $start -or $windowEnd -lt $end -or
        [datetimeoffset]::Parse($action.audit_before.utc).UtcDateTime -gt $start -or [datetimeoffset]::Parse($source.audit_after.utc).UtcDateTime -lt $end){throw 'Invalid UTC interval.'}
    foreach($aud in $action.audit_before,$source.audit_after){
        if(!@($aud.rows | Where-Object {$_ -match '0CCE9235-69AE-11D9-BED3-505054503030' -and $_ -match '\bSuccess\b'}).Count){throw 'Account auditing unavailable.'}
    }
    $exp=Join-Path $dir 'export'
    $sec=Join-Path $exp 'security.evtx'
    $sysmon=Join-Path $exp 'sysmon.evtx'
    $req=@('security.evtx','sysmon.evtx')
    if($case.scenario_id -eq 'PS-01'){$req+='powershell.evtx'}
    if($null -ne $source.reference_id){$req+='security-with-reference.evtx'}
    if((($source.file_hashes.PSObject.Properties.Name | Sort-Object) -join ',') -cne (($req|Sort-Object) -join ',')){throw 'Unexpected EVTX manifest.'}
    foreach($f in $req){
        if((Get-FileHash -LiteralPath (Join-Path $exp $f)).Hash -ne $source.file_hashes.$f){throw "Export digest differs: $id/$f"}
    }
    foreach($ev in @(Read-Native $sec '*[System[EventID=1102 or EventID=4719]]')){
        $t=$ev.TimeCreated.ToUniversalTime()
        if($t -ge $start -and $t -le $end -and ($ev.Id -eq 1102 -or (Fields $ev).SubcategoryGuid -eq '{0CCE9235-69AE-11D9-BED3-505054503030}')){throw 'Security clearance or audit change in window.'}
    }
    if($null -ne $source.reference_id){
        $r=[long]$source.reference_id
        $original=@(Read-Native $sec '*[System[EventID=4720]]')
        $with=@(Read-Native (Join-Path $exp 'security-with-reference.evtx') '*[System[EventID=4720]]')
        if($original.Count -ne 0 -or $with.Count -ne 1 -or $with[0].RecordId -ne $r -or
            $with[0].ProviderName -ine 'Microsoft-Windows-Security-Auditing' -or $with[0].LogName -ine 'Security' -or
            $with[0].MachineName -ine $action.host -or $with[0].TimeCreated.ToUniversalTime() -ge $windowStart){throw 'Unverified Security reference.'}
    }
    $target=$source.target
    $sid=[long]$target.record_id
    $native=@(Read-Native $sysmon "*[System[EventID=1 and EventRecordID=$sid]]")
    if($sid -le 0 -or $native.Count -ne 1 -or $native[0].LogName -ine 'Microsoft-Windows-Sysmon/Operational' -or
        $native[0].ProviderName -ine 'Microsoft-Windows-Sysmon' -or $native[0].MachineName -ine $action.host){throw 'Invalid Sysmon process evidence.'}
    $d=Fields $native[0]
    $observed=[datetimeoffset]::Parse($d.UtcTime,[globalization.cultureinfo]::InvariantCulture,[globalization.datetimestyles]::AssumeUniversal).UtcDateTime
    if($observed -lt $start.AddMilliseconds(-1) -or $observed -gt $end -or [long]$d.ProcessId -ne $action.process_id -or
        [long]$d.ParentProcessId -ne $action.parent_pid -or $d.User -ine $action.user -or $d.Image -ine $target.image -or
        [IO.Path]::GetFileName($d.Image) -ine $image -or $d.CommandLine -cne $target.command_line -or
        $d.ProcessGuid -ine $target.process_guid -or ($action.cli_needle -and $d.CommandLine.IndexOf($action.cli_needle,[StringComparison]::Ordinal) -lt 0)){throw 'Action process identity differs from the EVTX.'}
    if($case.scenario_id -eq 'PS-01'){
        $valid=@()
        foreach($rid in $source.supporting_4104_ids){
            $ps=@(Read-Native (Join-Path $exp 'powershell.evtx') "*[System[EventID=4104 and EventRecordID=$([long]$rid)]]")
            if($ps.Count -ne 1 -or $ps[0].ProcessId -ne $action.process_id -or $ps[0].ProviderName -ine 'Microsoft-Windows-PowerShell' -or
                $ps[0].LogName -ine 'Microsoft-Windows-PowerShell/Operational' -or $ps[0].MachineName -ine $action.host -or
                $ps[0].TimeCreated.ToUniversalTime() -lt $start -or $ps[0].TimeCreated.ToUniversalTime() -gt $end -or
                (Fields $ps[0]).ScriptBlockText.Trim() -cne $passport.input_text.Trim()){throw 'Script block differs from action.'}
            $valid+=$rid
        }
        if(!$valid.Count){throw 'Missing script block evidence.'}
        switch($mode){
            encoded {if($action.cli_needle -cne [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($passport.input_text)) -or $d.CommandLine -notmatch '\s-EncodedCommand\s'){throw 'Encoded command differs from the case.'}}
            plain {if($action.cli_needle -cne $passport.input_text -or $d.CommandLine -notmatch '\s-Command\s'){throw 'Plain command differs from the case.'}}
            file {
                $sha=[Security.Cryptography.SHA256]::Create()
                try{$bodyHash=[BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($passport.input_text))).Replace('-','')}finally{$sha.Dispose()}
                if($action.script_sha256 -ne $bodyHash -or $d.CommandLine -notmatch '\s-File\s'){throw 'Script file differs from the case.'}
            }
        }
    }
    [pscustomobject]@{source=$source;action=$action}
}

Add-Type -AssemblyName System.IO.Compression, System.IO.Compression.FileSystem
$archiveFile=Get-Item -LiteralPath $Archive
$plan=Read-Json (Join-Path $project 'data/labels/run-plan-v1.json')
$stream=[IO.File]::OpenRead($archiveFile.FullName)
$stage=Join-Path $raw ('.workstation-import-'+[guid]::NewGuid().ToString('N'))
$null=[IO.Directory]::CreateDirectory($stage)
$stage=(Get-Item -LiteralPath $stage).FullName
$zip=$null
try{
    if((Get-FileHash -InputStream $stream).Hash -ne $ExpectedSHA256){throw 'Archive SHA-256 differs.'}
    $stream.Position=0
    $zip=[IO.Compression.ZipArchive]::new($stream,[IO.Compression.ZipArchiveMode]::Read,$true)
    $seen=@{}
    foreach($entry in $zip.Entries){
        $rel=$entry.FullName.Replace('\','/')
        if($rel -cmatch '^(?:desk-(?:train|test)-b0[12]|ps-test-(?:a0[1-3]|b0[1-6]))/(?:export/)?$' -and $entry.Length -eq 0){continue}
        if($rel -cnotmatch '^(?:summary\.json|(?:desk-(?:train|test)-b0[12]|ps-test-(?:a0[1-3]|b0[1-6]))/(?:passport\.json|action\.json|stdout\.txt|stderr\.txt|export/(?:source\.json|security(?:-with-reference)?\.evtx|sysmon\.evtx|powershell\.evtx)))$' -or $seen.ContainsKey($rel)){throw "Unexpected ZIP member $rel"}
        $seen[$rel]=$true
        $dest=Join-Path $stage $rel
        $null=[IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($dest))
        [IO.Compression.ZipFileExtensions]::ExtractToFile($entry,$dest)
    }
    $summary=Read-Json (Join-Path $stage 'summary.json')
    $dataset=$summary.dataset
    $retry=$summary.group -ceq 'DesktopTrainRetry'
    $scenario=if($summary.group -ceq 'PowerShellTest'){'PS-01'}elseif($summary.group -cin 'DesktopTrain','DesktopTrainRetry','DesktopTest'){'DESKTOP'}else{throw 'Unexpected capture group.'}
    if($dataset -cnotin 'train','test' -or $summary.batch_id -cnotmatch '^[a-f0-9]{32}$' -or
        $archiveFile.Name -cne "workstation-$($summary.group)-$($summary.batch_id).zip" -or
        (($summary.group -cin 'DesktopTrain','DesktopTrainRetry') -ne ($dataset -ceq 'train'))){throw 'Capture identity differs.'}
    if($retry){
        if($summary.attempt_number -ne 2 -or $summary.parent_batch_id -cne '49ef67f7f5ab48b08496af469a876a74' -or
            $summary.batch_id -ceq $summary.parent_batch_id -or
            $summary.parent_archive_sha256 -ine '06BDCC8DF16E7FCB0F0969168E48291C6974220A36D3662EC5A1B556C9E07AC3'){throw 'Unverified Notepad retry parent.'}
    }elseif($null -ne $summary.attempt_number -or $summary.parent_archive_sha256 -or $summary.parent_batch_id){throw 'Unexpected workstation attempt metadata.'}
    if($dataset -eq 'test' -and (!$FreezeFile -or $FreezeSHA256 -notmatch '^[a-f0-9]{64}$' -or
        $summary.freeze_sha256 -ine $FreezeSHA256 -or (Get-FileHash $FreezeFile).Hash -ine $FreezeSHA256)){throw 'Held-out capture differs from frozen configuration.'}
    $cases=@($plan.main_runs|Where-Object {$_.dataset -ceq $dataset -and $_.scenario_id -ceq $scenario})
    if($retry){$cases=@($cases|Where-Object run_id -ceq 'desk-train-b01')}
    if(($cases.run_id -join ',') -cne ($summary.rows.run_id -join ',')){throw 'Capture does not match planned ordered cases.'}
    $rows=@(foreach($row in $summary.rows){
        $id=$row.run_id
        if($row.status -cne 'captured'){Write-Warning "$id requires review: $($row.reason)";continue}
        $case=@($cases|Where-Object run_id -ceq $id)[0]
        $dir=Join-Path $stage $id
        $e=Check-Evidence $case $dir
        $opts=@{Dataset=$dataset;RunId=@($id);EvidenceRoot=$stage;OutputRoot=(Join-Path $stage '_replay');PassThru=$true}
        if($null -ne $e.source.reference_id){$opts.UseSecurityReference=$true}
        if($dataset -eq 'test'){$opts.FreezeFile=$FreezeFile;$opts.FreezeSHA256=$FreezeSHA256}
        $resPath=& (Join-Path $project 'scripts/validate/Measure-TrainArchives.ps1') @opts
        $replay=Read-Json $resPath
        if($replay.results.Count -ne 3 -or ($replay.results.Rule -join ',') -cne 'ACCOUNT-01,PS-01,TASK-01'){throw 'Unexpected rule selection.'}
        $analysis=[IO.Directory]::CreateDirectory((Join-Path $dir 'analysis')).FullName
        $results=@(foreach($r in $replay.results){
            if($r.Status -cnotin 'MATCHES','NO_MATCH' -or $r.Events -le 0){throw "Incomplete replay $id/$($r.Rule)"}
            $entries=@(Read-Json ($r.ResultPrefix+'.json')|Where-Object {$_})
            $hits=@($entries | ForEach-Object {$_.matches} | Where-Object {$_})
            if(@($hits|Group-Object EventRecordID|Where-Object Count -gt 1).Count -or @($hits|Where-Object Computer -ine $e.action.host).Count){throw 'Repeated or mismatched record.'}
            $targetHits=0;$refHits=0
            if($r.Rule -ceq 'ACCOUNT-01'){
                if($null -ne $e.source.reference_id){
                    $refHits=@($hits|Where-Object EventRecordID -eq $e.source.reference_id).Count
                    if($refHits -ne 1){throw 'Positive Security reference missing.'}
                }
            }else{
                $targetEvents=@($hits|Where-Object EventRecordID -eq $e.source.target.record_id)
                foreach($h in $targetEvents){
                    if($h.ProcessGuid -ine $e.source.target.process_guid -or $h.CommandLine -cne $e.source.target.command_line -or $h.Image -ine $e.source.target.image){throw 'Detected process identity differs.'}
                }
                $targetHits=$targetEvents.Count
            }
            $expected=[int]$case.expected_target_match.($r.Rule)
            $status=if($targetHits -eq $expected){'PASS'}elseif($expected){'MISS'}else{'ALERT'}
            foreach($suffix in '.json','.log','-performance.json'){[IO.File]::Copy(($r.ResultPrefix+$suffix),(Join-Path $analysis ($r.Rule+$suffix)))}
            [pscustomobject]@{Rule=$r.Rule;RuleId=$plan.rules.($r.Rule);RuleSHA256=$r.RuleSHA256;Status=$status;ExpectedTargetHits=$expected;TargetHits=$targetHits;OtherHits=($hits.Count-$targetHits-$refHits);ReferenceHits=$refHits;ProcessedEvents=$r.Events}
        })
        $cmp=[pscustomobject]@{run_id=$id;dataset=$dataset;label=$case.label;source_archive_sha256=$ExpectedSHA256;freeze_sha256=$summary.freeze_sha256;definitive=$true;results=$results}
        $cmp|ConvertTo-Json -Depth 6|Set-Content -LiteralPath (Join-Path $analysis 'comparison.json') -Encoding UTF8
        $notes="$($e.action.method); Sysmon 1 RecordId=$($e.source.target.record_id); archive=$ExpectedSHA256; data/raw/$id/analysis/comparison.json"
        if($retry){$notes+="; attempt 2 parent=$($summary.parent_archive_sha256)"}
        [pscustomobject][ordered]@{run_id=$id;scenario_id=$scenario;technique_id=if($scenario -eq 'PS-01'){'T1059.001'}else{''};atomic_guid='';dataset=$dataset;label=$case.label;start_utc=$e.action.start_utc;end_utc=$e.action.end_utc;host=$e.action.host;execution_status='success';rule_version=$plan.rule_source_commit;notes=$notes}
    })
    if($VerifyOnly -or !$rows.Count){$rows;return}
    $lock=[Threading.Mutex]::new($false,'Local\SigmaLabRunsCsv')
    $held=$false
    try{
        try{$held=$lock.WaitOne(15000)}catch [Threading.AbandonedMutexException]{$held=$true}
        if(!$held){throw 'Registry busy.'}
        $existing=@(Import-Csv -LiteralPath $csv -Encoding UTF8)
        $toAdd=@(foreach($r in $rows){
            $prior=@($existing|Where-Object run_id -ceq $r.run_id)
            if($prior.Count -gt 1){throw 'Duplicate registry row.'}
            if($prior.Count){
                foreach($key in $r.PSObject.Properties.Name){if($prior[0].$key -cne $r.$key){throw "Existing $($r.run_id) differs in $key"}}
            }
            $dest=Join-Path $raw $r.run_id
            if([IO.Directory]::Exists($dest)){
                $old=Read-Json (Join-Path $dest 'analysis/comparison.json')
                $fresh=Read-Json (Join-Path $stage "$($r.run_id)/analysis/comparison.json")
                if($old.source_archive_sha256 -ine $ExpectedSHA256 -or
                    ($old.results|ConvertTo-Json -Depth 5 -Compress) -cne ($fresh.results|ConvertTo-Json -Depth 5 -Compress)){throw 'Stored comparison differs.'}
                foreach($f in Get-ChildItem -LiteralPath (Join-Path $stage $r.run_id) -File -Recurse|Where-Object {$_.FullName -notlike '*\analysis\*'}){
                    $relative=$f.FullName.Substring((Join-Path $stage $r.run_id).Length+1)
                    if((Get-FileHash $f.FullName).Hash -ine (Get-FileHash -LiteralPath (Join-Path $dest $relative)).Hash){throw 'Stored raw evidence differs.'}
                }
            }else{[IO.Directory]::Move((Join-Path $stage $r.run_id),$dest)}
            if(!$prior.Count){@($r|ConvertTo-Csv -NoTypeInformation)[1]}
        })
        if($toAdd.Count){
            $tmp="$csv.$([guid]::NewGuid().ToString('N')).tmp"
            try{
                $base=[IO.File]::ReadAllText($csv)
                $newline=if($base.Contains([char]13)){[Environment]::NewLine}else{[string][char]10}
                [IO.File]::Copy($csv,$tmp)
                $append=if($base.EndsWith([char]10)){''}else{$newline}
                [IO.File]::AppendAllText($tmp,$append+($toAdd -join $newline)+$newline,[Text.UTF8Encoding]::new($false))
                [IO.File]::Replace($tmp,$csv,[NullString]::Value)
            }finally{if([IO.File]::Exists($tmp)){[IO.File]::Delete($tmp)}}
        }
    }finally{if($held){$lock.ReleaseMutex()};$lock.Dispose()}
    $rows
}finally{
    if($zip){$zip.Dispose()};$stream.Dispose()
    $full=[IO.Path]::GetFullPath($stage)
    if([IO.Directory]::Exists($full) -and [IO.Path]::GetDirectoryName($full) -ieq $raw -and
        [IO.Path]::GetFileName($full) -cmatch '^\.workstation-import-[0-9a-f]{32}$'){[IO.Directory]::Delete($full,$true)}
}
