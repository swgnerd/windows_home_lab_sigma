# Import the definitive rows of a guest ACCOUNT-01 batch. The original ZIP stays in the inbox.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Archive,
    [Parameter(Mandatory)][ValidatePattern('^[A-Fa-f0-9]{64}$')][string]$ExpectedSHA256,
    [string]$EvidenceReview,
    [switch]$VerifyOnly
)
$ErrorActionPreference = 'Stop'
$project = Split-Path (Split-Path $PSScriptRoot -Parent) -Parent
$raw = (Get-Item (Join-Path $project 'data/raw')).FullName
$csv = Join-Path $project 'data/labels/runs.csv'
$plan = Get-Content -Raw -Encoding UTF8 -LiteralPath (Join-Path $project 'data/labels/run-plan-v1.json') | ConvertFrom-Json
$rulesRoot = Join-Path $project 'rules/windows/upstream'
$engine = Join-Path $project 'vendor/Zircolite-4.7.1-windows-x64/Zircolite.exe'
. (Join-Path $project 'scripts/validate/Test-AccountObservation.ps1')
Add-Type -AssemblyName System.IO.Compression, System.IO.Compression.FileSystem

function Read-JsonText($text) {
    if ((Get-Command ConvertFrom-Json).Parameters.ContainsKey('DateKind')) {
        return ConvertFrom-Json -InputObject $text -DateKind String
    }
    ConvertFrom-Json -InputObject $text
}
function Read-FileJson($file) { Read-JsonText ([IO.File]::ReadAllText($file)) }
function Digest($file) { (Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash }
function Confirm-GuiCreationInput($action, $row, $marker, $cleanup) {
    $contract = 'blank-fields-v1'
    if ($action.gui_input_contract -cne $contract -or $row.gui_input_contract -cne $contract -or
        $marker.gui_input_contract -cne $contract -or $action.dataset -cne 'train' -or
        $action.method -cne 'gui-create' -or $marker.method -cne $action.method -or
        $marker.run_id -cne $action.run_id -or $marker.account_name -cne $action.account_name -or
        $marker.actor_sid -cne $action.actor_sid -or $marker.before_exists -isnot [bool] -or $marker.before_exists -or
        $action.before_exists -isnot [bool] -or $action.before_exists -or $marker.before_sid -or $action.before_sid) {
        throw 'The GUI run has no matching prospective passport and pre-creation observation.'
    }
    if ($action.gui_confirmation -cne $action.account_name -or $action.gui_fields_confirmed -isnot [bool] -or
        !$action.gui_fields_confirmed -or $action.gui_groups_verified -isnot [bool] -or !$action.gui_groups_verified -or
        $action.after_group_sids -isnot [array] -or @($action.after_group_sids | Where-Object { $_ -ne 'S-1-5-32-545' }).Count -or
        $action.after_full_name -isnot [string] -or $action.after_full_name -cnotin '',$action.account_name -or
        $action.after_description -cne '' -or $action.after_exists -isnot [bool] -or !$action.after_exists -or
        $action.after_enabled -isnot [bool] -or $action.after_enabled -or $action.action_success -isnot [bool] -or
        !$action.action_success -or $action.action_error -or $null -eq $action.action_exit_code -or $action.action_exit_code -ne 0) {
        throw 'Missing GUI input confirmation, group check or verified local account state.'
    }
    if ($cleanup.status -cne 'removed' -or !$marker.prepared_utc -or !$action.gui_confirmation_utc -or !$cleanup.utc -or
        [datetimeoffset]$marker.prepared_utc -gt [datetimeoffset]$action.start_utc -or
        [datetimeoffset]$action.gui_confirmation_utc -lt [datetimeoffset]$action.end_utc -or
        [datetimeoffset]$cleanup.utc -lt [datetimeoffset]$action.gui_confirmation_utc) {
        throw 'The pre-action, operator confirmation and owned cleanup chronology is incomplete.'
    }
}
function Get-GuiAccountTimeline($path, $action, $creationID) {
    $from = ([datetimeoffset]$action.start_utc).UtcDateTime
    $to = ([datetimeoffset]$action.end_utc).UtcDateTime
    $events = Get-WinEvent -Path $path -FilterXPath '*[System[EventID=4720 or EventID=4722 or EventID=4725 or EventID=4726 or EventID=4738 or EventID=4781]]' -Oldest -ErrorAction Stop
    $created = $false
    $lastStateEvent = $null
    $timeline = foreach ($event in $events) {
        $utc = $event.TimeCreated.ToUniversalTime()
        if ($utc -lt $from -or $utc -gt $to) { continue }
        $fields = @{}
        foreach ($node in ([xml]$event.ToXml()).Event.EventData.Data) { $fields[$node.GetAttribute('Name')] = $node.InnerText }
        if ($fields.TargetSid -ne $action.target_sid) { continue }
        if ($event.ProviderName -ine 'Microsoft-Windows-Security-Auditing' -or $event.LogName -ine 'Security' -or
            $event.MachineName -ine $action.host -or $fields.SubjectUserSid -ne $action.actor_sid -or
            $fields.TargetUserName -cne $action.account_name -or $event.Id -in 4726,4781) { throw 'Contradictory account lifecycle or actor in the GUI interval.' }
        if ($event.Id -in 4720,4738 -and $fields.DisplayName -and $fields.DisplayName -cnotin '-','%%1793',$action.account_name) {
            throw 'Native Security reports a distinct display name during this GUI action.'
        }
        if ($event.Id -eq 4720) {
            if ($created -or $event.RecordId -ne $creationID) { throw 'Duplicate or mismatched GUI creation.' }
            $created = $true
        } elseif (!$created) { throw 'Account changes precede the attributed creation.' }
        if ($event.Id -in 4722,4725) { $lastStateEvent = $event.Id }
        "$($event.Id)#$($event.RecordId)"
    }
    if (!$created -or $lastStateEvent -eq 4722) { throw 'Native Security lacks the agreed creation or reports a final enable.' }
    $timeline
}
function Unpack-File($relative) {
    # Callers supply fixed names; the sole variable path component is a checked attempt identifier.
    $target = Join-Path $dir $relative
    $null = [IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($target))
    if ($reviewed -and (($relative -ceq 'export/source.json' -and !$guiReview) -or $relative.StartsWith('analysis/'))) {
        [IO.File]::Copy((Join-Path $EvidenceReview $relative),$target)
    } else {
        $entry = $zip.GetEntry($id + '/' + $relative)
        if (!$entry) { throw "Missing evidence: $id/$relative" }
        [IO.Compression.ZipFileExtensions]::ExtractToFile($entry,$target)
    }
}
function Verify-Run($row, $planned) {
    foreach ($relative in 'action.json','export/source.json','analysis/comparison.json') { Unpack-File $relative }
    $action = Read-FileJson (Join-Path $dir 'action.json')
    if (!$usesGuiContract -and ($action.gui_input_contract -or $row.gui_input_contract)) { throw 'GUI input contract belongs only to its registered series.' }
    $source = Read-FileJson (Join-Path $dir 'export/source.json')
    $cmp = Read-FileJson (Join-Path $dir 'analysis/comparison.json')
    if ($reviewed) {
        # Keep the original source and comparison alongside the reviewed results.
        foreach ($pair in @{'export/source.json'='original-source.json'; 'analysis/comparison.json'='original-comparison.json'}.GetEnumerator()) {
            [IO.Compression.ZipFileExtensions]::ExtractToFile($zip.GetEntry("$id/$($pair.Key)"),(Join-Path $dir $pair.Value))
        }
        [IO.File]::Copy((Join-Path $EvidenceReview 'evidence-review.json'),(Join-Path $dir 'evidence-review.json'))
        $old = Read-FileJson (Join-Path $dir 'original-source.json')
        $oldCmp = Read-FileJson (Join-Path $dir 'original-comparison.json')
        if ($row.status -cne 'review' -or $review.original_source_sha256 -ine (Digest (Join-Path $dir 'original-source.json')) -or
            $review.corrected_source_sha256 -ine (Digest (Join-Path $dir 'export/source.json')) -or
            $review.engine_sha256 -ine (Digest $engine) -or $oldCmp.definitive -or
            $review.original_source_path_in_archive -cne "$id/export/source.json" -or
            $old.action_sha256 -ine $source.action_sha256 -or $old.target_sid -ine $source.target_sid -or
            ($review.sysmon_target_record_ids -join ',') -cne ($source.sysmon_target_ids -join ',') -or
            ($review.security_target_record_ids -join ',') -cne ($row.security_target_ids -join ',') -or
            @($old.file_hashes.PSObject.Properties).Count -ne @($source.file_hashes.PSObject.Properties).Count -or
            @($old.file_hashes.PSObject.Properties).Count -ne @($review.raw_input_sha256.PSObject.Properties).Count) {
            throw 'Supplementary review is inconsistent with the verified original capture.'
        }
        foreach ($file in $old.file_hashes.PSObject.Properties) {
            if ($file.Value -ine $source.file_hashes.($file.Name) -or $file.Value -ine $review.raw_input_sha256.($file.Name)) { throw 'Supplement changed a raw input.' }
        }
        if ($guiReview) {
            if ($cmp.gui_name_case_review -ne $true -or !(Test-AccountGuiReadCaseReview $action $source) -or
                $review.original_source_sha256 -ine $review.corrected_source_sha256 -or
                $review.original_action_sha256 -ine (Digest (Join-Path $dir 'action.json')) -or
                $review.original_comparison_sha256 -ine (Digest (Join-Path $dir 'original-comparison.json')) -or
                $review.observed_name -cne $action.observed_name -or $review.expected_name -cne $action.account_name -or
                ($row.sysmon_target_ids -join ',') -cne ($source.sysmon_target_ids -join ',')) {
                throw 'The case-only review differs from the original action, identity or source.'
            }
        } elseif ($old.sysmon_ready) { throw 'The original source did not require supplemental process attribution.' }
        $row.sysmon_target_ids = $review.sysmon_target_record_ids
        foreach ($reported in $cmp.results) {
            $checked = @($review.results | Where-Object Rule -ceq $reported.Rule)
            if ($checked.Count -ne 1) { throw 'Supplement does not cover all rules.' }
            foreach ($key in 'Status','TargetHits','OtherHits','ReferenceHits','ProcessedEvents') {
                if ($checked[0].$key -cne $reported.$key) { throw "Supplement differs in $key." }
            }
        }
        $row.rules = $cmp.results
    }
    $creates = $planned.evidence_profile -ceq 'account_create'
    $methods = @{
        'acc-train-a01'='cmd-create'; 'acc-train-a02'='gui-create'; 'acc-train-a03'='ps-create'
        'acc-train-b01'='cmd-create'; 'acc-train-b02'='gui-create'; 'acc-train-b03'='ps-create'
        'acc-train-b04'='net-list'; 'acc-train-b05'='ps-read'; 'acc-train-b06'='gui-read'
    }
    foreach ($item in $action,$source,$cmp) {
        if ($item.run_id -cne $id -or $item.label -cne $planned.label -or $item.account_name -cne $row.account_name -or
            $item.method -cne $row.method -or $item.target_sid -cne $row.target_sid) { throw "Recorded identities differ for $id." }
    }
    if ((!$action.action_success -and !$guiReview) -or !$action.after_exists -or !$source.sysmon_ready -or !$source.security_ready -or
        !$cmp.definitive -or $action.host -ine 'WIN-DETECT-LAB' -or $action.user -ine 'WIN-DETECT-LAB\labadmin' -or
        $row.label -cne $planned.label -or $row.method -cne $methods[$id] -or ($row.method -like '*-create') -ne $creates) { throw "Unsupported action in $id." }
    if ($creates) {
        Unpack-File 'cleanup.json'
        $clean = Read-FileJson (Join-Path $dir 'cleanup.json')
        if ($row.account_name -cnotmatch '^Office-[0-9]{4}$' -or $action.before_exists -or $action.after_enabled -ne $false -or
            $clean.run_id -cne $id -or $clean.account_name -cne $row.account_name -or $clean.sid -ne $row.target_sid -or
            $clean.status -cne $row.cleanup -or $row.cleanup -notin 'removed','absent' -or
            @($action.after_group_sids | Where-Object { $_ -ne 'S-1-5-32-545' }).Count) { throw "Unverified account state or cleanup in $id." }
    } elseif ($row.cleanup -cne 'read_only' -or $row.account_name -cne 'labadmin' -or !$action.before_exists -or
        $action.before_sid -ne $action.actor_sid -or $action.target_sid -ne $action.before_sid) { throw "Unverified read control in $id." }
    foreach ($name in 'action-started.json','stdout.txt','stderr.txt') {
        if ($zip.GetEntry("$id/$name")) { Unpack-File $name }
    }
    if ($usesGuiContract) {
        $marker = Read-FileJson (Join-Path $dir 'action-started.json')
        Confirm-GuiCreationInput $action $row $marker $clean
        if (@($source.security_target_ids).Count -ne 1 -or @($source.security_ambiguous_ids).Count -or
            $source.action_sha256 -ine (Digest (Join-Path $dir 'action.json'))) { throw 'A single attributable Security 4720 is required.' }
    }
    foreach ($name in $source.file_hashes.PSObject.Properties.Name) {
        if ($name -cnotin 'security.evtx','sysmon.evtx','powershell.evtx','security-with-reference.evtx') { throw "Unknown exported file in $id." }
        Unpack-File "export/$name"
        if ((Digest (Join-Path $dir "export/$name")) -ne $source.file_hashes.$name) { throw "$id/$name hash differs." }
    }
    if ($usesGuiContract) {
        $timeline = @(Get-GuiAccountTimeline (Join-Path $dir 'export/security.evtx') $action $source.security_target_ids[0])
    }
    $attempt = $cmp.artifact_directory
    if ($attempt -cnotmatch '^attempt-[0-9a-f]{32}$') { throw 'Invalid analysis directory.' }
    $subdir = "analysis/$attempt"
    Unpack-File "$subdir/comparison.json"
    if ((Digest (Join-Path $dir "$subdir/comparison.json")) -ne (Digest (Join-Path $dir 'analysis/comparison.json'))) { throw 'Conflicting comparisons.' }
    # Resolve target IDs against native process records, including a clean Sysmon result with no rule hits.
    $records = @($source.sysmon_target_events)
    if (!$records.Count -or ($source.sysmon_target_ids -join ',') -cne ($records.record_id -join ',') -or
        ($source.sysmon_target_ids -join ',') -cne ($row.sysmon_target_ids -join ',') -or
        ($source.security_target_ids -join ',') -cne ($row.security_target_ids -join ',') -or
        $source.reference_id -ne $row.reference_id) { throw 'Batch/source record IDs differ.' }
    $roots = @($records | Where-Object { $_.pid -eq $action.process_id -and $_.parent_pid -eq $action.parent_pid -and $_.image -ieq $action.image })
    if ($roots.Count -ne 1) { throw 'No unique observed action process.' }
    foreach ($record in $records) {
        $rid = [long]$record.record_id
        $ev = Get-WinEvent -Path (Join-Path $dir 'export/sysmon.evtx') -FilterXPath "*[System[EventID=1 and EventRecordID=$rid]]" -ErrorAction Stop
        $fields = @{}
        foreach ($node in ([xml]$ev.ToXml()).Event.EventData.Data) { $fields[$node.GetAttribute('Name')]=$node.InnerText }
        if ($ev.MachineName -ine $action.host -or $ev.ProviderName -ine 'Microsoft-Windows-Sysmon' -or
            $fields.User -ine $action.user -or $fields.Image -ine $record.image -or $fields.CommandLine -cne $record.command_line -or
            [long]$fields.ProcessId -ne $record.pid -or [long]$fields.ParentProcessId -ne $record.parent_pid -or
            $fields.ProcessGuid -ine $record.guid) { throw "Source process differs for $id/#$rid." }
    }
    foreach ($field in $cmp.input_sha256.PSObject.Properties) {
        if ($field.Name -cnotin 'action.json','export/source.json','export/security.evtx','export/sysmon.evtx','export/powershell.evtx','export/security-with-reference.evtx' -or
            (Digest (Join-Path $dir $field.Name)) -ne $field.Value) { throw "Analysis input differs in $id." }
    }
    $replay = Test-AccountObservation $row $dir -LabRoot $stage -AnalysisDirectory (Join-Path $stage "replay-$id") -EnginePath $engine -RulesDirectory $rulesRoot -ReviewGuiNameCase:$guiReview
    if (!$replay.definitive) { throw ("Host replay incomplete for $id. " + (($replay.results | Where-Object Status -notin 'PASS','MISS','ALERT').Note -join ' ')) }
    if (@($cmp.results).Count -ne 3 -or @($row.rules).Count -ne 3) { throw "Expected three results for $id." }
    foreach ($calc in $replay.results) {
        $g = $calc.Rule
        $orig = @($cmp.results | Where-Object Rule -ceq $g)
        $batchRule = @($row.rules | Where-Object Rule -ceq $g)
        if ($orig.Count -ne 1 -or $batchRule.Count -ne 1 -or $calc.RuleId -ine $plan.rules.$g -or
            $calc.ExpectedTargetHits -ne [int]$planned.expected_target_match.$g) { throw "Unexpected rule or target assignment $id/$g." }
        foreach ($f in 'RuleId','RuleSHA256','Status','ExpectedTargetHits','TargetHits','OtherHits','ReferenceHits','ProcessedEvents') {
            if ($orig[0].$f -cne $calc.$f -or $batchRule[0].$f -cne $calc.$f) { throw "$id/$g differs in $f." }
        }
        foreach ($suffix in '.json','.log','-performance.json') {
            $name = "$g$suffix"
            Unpack-File "$subdir/$name"
            if ((Digest (Join-Path $dir "$subdir/$name")) -ine $cmp.artifact_sha256.$name) { throw "Engine artifact hash differs for $id/$name." }
        }
        $guestOutput = @(Read-FileJson (Join-Path $dir "$subdir/$g.json"))
        $hostOutput = @(Read-FileJson ($calc.ResultPrefix+'.json'))
        $guestIds = @($guestOutput | ForEach-Object { $_.matches } | Where-Object { $_ } | ForEach-Object { [long]$_.EventRecordID } | Sort-Object)
        $hostIds = @($hostOutput | ForEach-Object { $_.matches } | Where-Object { $_ } | ForEach-Object { [long]$_.EventRecordID } | Sort-Object)
        if (($guestIds -join ',') -cne ($hostIds -join ',')) { throw "Different raw matches for $id/$g." }
    }
    $note = "$($row.method); account=$($row.account_name); Security target=$($source.security_target_ids -join ','); Sysmon target=$($source.sysmon_target_ids -join ','); "
    $note += ($cmp.results | ForEach-Object { "$($_.Rule)=$($_.Status) target=$($_.TargetHits) other=$($_.OtherHits) reference=$($_.ReferenceHits)" }) -join '; '
    if ($guiReview) { $note += "; case-insensitive GUI name review on original archive $ExpectedSHA256; data/raw/$id/evidence-review.json" }
    elseif ($reviewed) { $note += "; supplemental attribution on original archive $ExpectedSHA256; data/raw/$id/evidence-review.json" }
    if ($isRetry) {
        $note += "; attempt 2 batch=$($batch.batch_id) SHA256=$($ExpectedSHA256.ToUpperInvariant()); parent batch=$($batch.parent_batch_id) SHA256=$($batch.parent_archive_sha256.ToUpperInvariant())"
    }
    if ($batch.series -ceq 'account-final-train') { $note += "; final train batch=$($batch.batch_id) SHA256=$ExpectedSHA256" }
    if ($usesGuiContract) { $note += "; GUI blank-fields-v1 confirmed by operator; stored FullName='$($action.after_full_name)'; Security lifecycle=$($timeline -join ','); batch=$($batch.batch_id) SHA256=$ExpectedSHA256" }
    if ($isGuiA02Retry) { $note += "; A02-only retry of batch=$($batch.parent_batch_id) SHA256=$($batch.parent_archive_sha256)" }
    [pscustomobject][ordered]@{
        run_id=$id; scenario_id='ACCOUNT-01'; technique_id='T1136.001'; atomic_guid=''; dataset='train'; label=$planned.label
        start_utc=$action.start_utc; end_utc=$action.end_utc; host=$action.host; execution_status='success'
        rule_version=$plan.rule_source_commit; notes=("$note; data/raw/$id/analysis/comparison.json")
    }
}

$archiveFile = Get-Item -LiteralPath $Archive
$stream = [IO.File]::OpenRead($archiveFile.FullName)
$stage = Join-Path $raw ('.account-import-'+[guid]::NewGuid().ToString('N'))
$zip = $null
try {
    if ((Get-FileHash -InputStream $stream -Algorithm SHA256).Hash -ine $ExpectedSHA256) { throw 'ZIP digest differs from the guest SHA-256.' }
    $stream.Position=0
    $zip=[IO.Compression.ZipArchive]::new($stream,[IO.Compression.ZipArchiveMode]::Read,$true)
    if (@($zip.Entries | Group-Object FullName | Where-Object Count -gt 1).Count) { throw 'Duplicate ZIP member.' }
    $reader=[IO.StreamReader]::new($zip.GetEntry('summary.json').Open())
    try { $batch=Read-JsonText $reader.ReadToEnd() } finally { $reader.Dispose() }
    if ($batch.schema_version -ne 1 -or $batch.scenario_id -cne 'ACCOUNT-01' -or $batch.dataset -cne 'train' -or
        $batch.rule_source_commit -ine $plan.rule_source_commit -or $batch.status -notin 'partial','complete' -or !$batch.finished_utc -or
        $batch.batch_id -cnotmatch '^[0-9a-f]{32}$' -or $archiveFile.Name -cne "account-train-$($batch.batch_id).zip" -or
        (@($batch.runs | Group-Object run_id | Where-Object Count -gt 1).Count)) { throw 'Unexpected batch identity.' }
    $expected = @($plan.main_runs | Where-Object { $_.dataset -ceq 'train' -and $_.scenario_id -ceq 'ACCOUNT-01' })
    $isRetry = $batch.attempt_number -eq 2
    $isGuiA02Retry = $batch.series -ceq 'account-gui-a02-retry-01'
    $usesGuiContract = $batch.series -ceq 'account-gui-pair-01' -or $isGuiA02Retry
    if (!$usesGuiContract -and ($batch.gui_input_contract -or
        @($batch.runs | Where-Object { $_.gui_input_contract -or $_.account_name -cin 'Office-4261','Office-7584','Office-6932' }).Count)) { throw 'Reserved prospective GUI passport without series identity.' }
    if ($usesGuiContract) {
        $guiRunIds = 'acc-train-a02,acc-train-b02'
        $guiNames = 'Office-4261,Office-7584'
        if ($isGuiA02Retry) { $guiRunIds = 'acc-train-a02'; $guiNames = 'Office-6932' }
        if ($batch.gui_input_contract -cne 'blank-fields-v1' -or $isRetry -or $EvidenceReview -or ($batch.runs.run_id -join ',') -cne $guiRunIds -or
            ($batch.runs.account_name -join ',') -cne $guiNames -or
            @($batch.runs | Where-Object { $_.method -cne 'gui-create' -or $_.gui_input_contract -cne 'blank-fields-v1' }).Count) {
            throw 'Unexpected GUI passports or mixed protocol.'
        }
    } elseif ($batch.series -and ($batch.series -cne 'account-final-train' -or $isRetry -or
        ($batch.runs.run_id -join ',') -cne 'acc-train-a03,acc-train-a02,acc-train-b02' -or
        ($batch.runs.account_name -join ',') -cne 'Office-6417,Office-5174,Office-8345')) { throw 'Unexpected final train passports.' }
    if ($isRetry) {
        $retryIds = 'acc-train-a01','acc-train-a02','acc-train-b06'
        if ($batch.parent_batch_id -cne '6434da165f2b4035861edff7386e1c61' -or
            $batch.parent_archive_sha256 -ine '3683A26CDBFDD2213EC1E8E891C4987344E324B39F0A8E38F78149C308026AD2' -or
            $batch.batch_id -ceq $batch.parent_batch_id -or
            ($batch.runs.run_id -join ',') -cne ($retryIds -join ',')) { throw 'Unexpected retry parent or run selection.' }
    } elseif ($isGuiA02Retry) {
        if ($null -ne $batch.attempt_number -or $batch.parent_batch_id -cne 'c666d191de954ccb8a523907ec1c97f3' -or
            $batch.parent_archive_sha256 -ine '5B6933575034EC61F3A438BB5DB59CF08D71E4D4B9FD690952533A6093BC39D8' -or
            $batch.batch_id -ceq $batch.parent_batch_id) { throw 'Unexpected A02 GUI retry parent.' }
    } elseif (($null -ne $batch.attempt_number -and $batch.attempt_number -ne 1) -or
        $batch.parent_batch_id -or $batch.parent_archive_sha256) { throw 'Unexpected account train attempt metadata.' }
    $review=$null
    if ($EvidenceReview) {
        $EvidenceReview=(Get-Item -LiteralPath $EvidenceReview).FullName
        $review=Read-FileJson (Join-Path $EvidenceReview 'evidence-review.json')
        if ($review.source_archive_sha256 -ine $ExpectedSHA256 -or $review.batch_id -cne $batch.batch_id -or
            $review.run_id -cnotin $batch.runs.run_id -or $review.kind -cnotin 'supplemental replay of saved EVTX','case-only GUI name review') { throw 'Review belongs to a different archive.' }
    }
    $registrations = @(foreach ($row in $batch.runs) {
        $id=$row.run_id
        $planned=@($expected | Where-Object run_id -ceq $id)
        if ($planned.Count -ne 1) { throw 'Unknown run in archive.' }
        $reviewed = $null -ne $review -and $review.run_id -ceq $id
        $guiReview = $reviewed -and $review.kind -ceq 'case-only GUI name review'
        if ((!$reviewed -and $row.status -notin 'complete','unexpected') -or $row.cleanup -notin 'read_only','removed','absent') { continue }
        $dir=[IO.Directory]::CreateDirectory((Join-Path $stage $id)).FullName
        Verify-Run $row $planned[0]
    })
    if (!$registrations.Count) { Write-Host 'No definitive rows to import.'; return }
    if ($VerifyOnly) { $registrations; return }
    $lock=[Threading.Mutex]::new($false,'Local\SigmaLabRunsCsv')
    $held=$false
    $tempCsv=$null
    try {
        try { $held=$lock.WaitOne(10000) } catch [Threading.AbandonedMutexException] { $held=$true }
        if (!$held) { throw 'Another registration is active.' }
        $csvRows=@(Import-Csv -LiteralPath $csv -Encoding UTF8)
        $cols=@($registrations[0].PSObject.Properties.Name)
        if ((Get-Content -LiteralPath $csv -Encoding UTF8 -TotalCount 1) -cne ($cols -join ',')) { throw 'Registry schema differs.' }
        $newLines=@(foreach ($registration in $registrations) {
            $id=$registration.run_id
            $existing=@($csvRows | Where-Object run_id -ceq $id)
            if ($existing.Count -gt 1) { throw "Duplicate entry for $id." }
            if ($existing.Count) {
                foreach ($col in $cols) { if ([string]$existing[0].$col -cne [string]$registration.$col) { throw "Existing row $id differs in $col." } }
            }
            $dest=Join-Path $raw $id
            $dir=Join-Path $stage $id
            if ([IO.Directory]::Exists($dest)) {
                $files=@(Get-ChildItem -LiteralPath $dir -File -Force -Recurse)
                if (@(Get-ChildItem -LiteralPath $dest -Force -File -Recurse).Count -ne $files.Count) { throw "Existing evidence set differs: $id." }
                foreach ($file in $files) {
                    $relative=$file.FullName.Substring($dir.Length+1)
                    if ((Digest (Join-Path $dest $relative)) -ne (Digest $file.FullName)) { throw "Existing evidence differs: $id/$relative." }
                }
            }
            if (!$existing.Count) { @($registration | ConvertTo-Csv -NoTypeInformation)[1] }
        })
        foreach ($registration in $registrations) {
            $dest=Join-Path $raw $registration.run_id
            if (![IO.Directory]::Exists($dest)) { [IO.Directory]::Move((Join-Path $stage $registration.run_id),$dest) }
        }
        if ($newLines.Count) {
            $prior=[IO.File]::ReadAllText($csv)
            $newline=if ($prior.Contains([char]13)) { [Environment]::NewLine } else { [char]10 }
            $append=($newLines -join $newline)+$newline
            if (!$prior.EndsWith([char]10)) { $append=$newline+$append }
            $tempCsv=$csv+'.'+[guid]::NewGuid().ToString('N')+'.tmp'
            [IO.File]::Copy($csv,$tempCsv)
            [IO.File]::AppendAllText($tempCsv,$append,[Text.UTF8Encoding]::new($false))
            [IO.File]::Replace($tempCsv,$csv,[NullString]::Value)
        }
    } finally { if ($held) { $lock.ReleaseMutex() }; $lock.Dispose(); if ($tempCsv -and [IO.File]::Exists($tempCsv)) { [IO.File]::Delete($tempCsv) } }
    $registrations
} finally {
    if ($zip) { $zip.Dispose() }; $stream.Dispose()
    if ([IO.Directory]::Exists($stage) -and [IO.Path]::GetDirectoryName([IO.Path]::GetFullPath($stage)) -eq $raw) {
        Remove-Item -LiteralPath $stage -Recurse -Force
    }
}
