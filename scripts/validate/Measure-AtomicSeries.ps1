# Replay a supplementary capture against the three pinned rules. Each case has one assigned rule.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Archive,
    [Parameter(Mandatory)][ValidatePattern('^[0-9A-Fa-f]{64}$')][string]$ExpectedSHA256,
    [string]$SupplementArchive,
    [ValidatePattern('^[0-9A-Fa-f]{64}$')][string]$SupplementSHA256
)
$ErrorActionPreference = 'Stop'
if ([bool]$SupplementArchive -ne [bool]$SupplementSHA256) { throw 'Provide both the supplementary log ZIP and its guest SHA-256.' }
$project = Split-Path (Split-Path $PSScriptRoot -Parent) -Parent
. (Join-Path $PSScriptRoot 'AtomicEvidence.ps1')

function Test-AtomicAccountEvidence($directory,$action) {
    $actorSid = 'S-1-5-21-2182019664-868039093-837581420-1001'
    $actorDomain = $actorSid.Substring(0,$actorSid.LastIndexOf('-'))
    $created = Read-AtomicJson (Join-Path $directory 'created.json')
    if ($action.source_test_guid -cne 'bc8be0ac-475c-4fbf-9b1d-9fffd77afbde' -or $action.actor -ine 'WIN-DETECT-LAB\labadmin' -or
        $action.actor_sid -cne $actorSid -or $action.target_name -cnotmatch '^AtmLab[a-f0-9]{12}$' -or
        $action.target_sid -cnotmatch ('^'+[regex]::Escape($actorDomain)+'-\d+$') -or $action.target_sid -ceq $actorSid -or
        $action.creation_attempted -ne $true -or $action.before_exists -ne $false -or $action.after_exists -ne $true -or
        $action.after_enabled -ne $false -or $null -eq $action.group_sids -or @($action.group_sids | Where-Object { $_ -cne 'S-1-5-32-545' }).Count -or
        $action.cleanup -cne 'removed_or_absent' -or $action.after_cleanup_sid_present -ne $false -or $action.after_cleanup_name_present -ne $false -or
        $action.action_error -or $action.cleanup_error -or $created.name -cne $action.target_name -or $created.sid -cne $action.target_sid -or
        $created.created_by_sid -cne $actorSid -or [datetimeoffset]::Parse($action.cleanup_utc) -lt [datetimeoffset]::Parse($action.end_utc)) {
        throw 'Account creation, ownership or cleanup receipt differs.'
    }
    $ev = Get-AtomicRecord (Join-Path $directory 'security.evtx') 'Security' 4720 $action.target_record_id
    $fields = Get-AtomicFields $ev
    if ($fields.TargetUserName -cne $action.target_name -or $fields.TargetSid -cne $action.target_sid -or $fields.SubjectUserSid -cne $actorSid -or
        $fields.SubjectUserName -ine 'labadmin' -or $fields.SubjectDomainName -ine 'WIN-DETECT-LAB' -or $fields.TargetDomainName -ine 'WIN-DETECT-LAB' -or
        $ev.RecordId -le $action.before_record_id -or $ev.RecordId -gt $action.last_exported_record_id -or
        $fields.NewUacValue -notmatch '^0x[0-9a-f]+$' -or !([Convert]::ToUInt32($fields.NewUacValue.Substring(2),16) -band 1)) {
        throw 'Security 4720 target, actor or disabled flag differs.'
    }
    return $ev
}
. (Join-Path $PSScriptRoot 'Test-AtomicTaskEvidence.ps1')
. (Join-Path $PSScriptRoot 'Test-AtomicPsEvidence.ps1')

function Read-AtomicSupplement($zipPath,$expected,$parentHash,$parentBatch,$parentManifest,$parentDir,$destination,$collectorPath) {
    $item = Get-Item -LiteralPath $zipPath
    if ($item.Name -cnotmatch '^atomic-logs-([a-f0-9]{32})\.zip$') { throw 'Invalid supplementary archive name.' }
    $recoveryId = $Matches[1]
    $files = @{}
    $stream = [IO.File]::OpenRead($item.FullName)
    try {
        if ((Get-FileHash -InputStream $stream -Algorithm SHA256).Hash -ine $expected) { throw 'Supplementary ZIP digest differs.' }
        $stream.Position = 0
        $zip = [IO.Compression.ZipArchive]::new($stream,[IO.Compression.ZipArchiveMode]::Read,$true)
        try {
            foreach ($entry in $zip.Entries) {
                $key = $entry.FullName.Replace('\','/')
                if ($key -cmatch '^(ps-default|ps-positive|task)/$' -and $entry.Length -eq 0) { continue }
                if (($key -cne 'recovery.json' -and $key -cnotmatch '^(?:(?:ps-default|ps-positive)/(sysmon|powershell)|task/(sysmon|security))\.evtx$') -or
                    $files.ContainsKey($key)) { throw "Invalid supplementary entry: $key" }
                $target = Join-Path $destination $key
                $null = [IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($target))
                $inputStream = $entry.Open()
                try { $dest = [IO.File]::Open($target,[IO.FileMode]::CreateNew)
                    try { $inputStream.CopyTo($dest) } finally { $dest.Dispose() }
                } finally { $inputStream.Dispose() }
                $files[$key] = (Get-FileHash -LiteralPath $target).Hash
            }
        } finally { $zip.Dispose() }
    } finally { $stream.Dispose() }
    $manifest = Read-AtomicJson (Join-Path $destination 'recovery.json')
    if ($manifest.parent_archive_sha256 -ine $parentHash -or $manifest.batch_id -cne $parentBatch -or $manifest.recovery_id -cne $recoveryId -or
        $manifest.host -ine 'WIN-DETECT-LAB' -or $manifest.collector_sha256 -cne (Get-FileHash -LiteralPath $collectorPath).Hash -or
        @($manifest.files.PSObject.Properties).Count -ne $files.Count-1) { throw 'Supplementary provenance differs.' }
    foreach ($key in $files.Keys | Where-Object { $_ -cne 'recovery.json' }) {
        if ($manifest.files.$key -cne $files[$key]) { throw "Supplementary EVTX checksum differs: $key" }
    }
    $windows = @{}
    foreach ($window in $manifest.windows) {
        $id = $window.id
        if ($windows.ContainsKey($id) -or $id -cnotin 'ps-default','ps-positive','task') { throw 'Invalid supplementary action selection.' }
        $key = "$id/action.json"
        $a = Read-AtomicJson (Join-Path $parentDir $key)
        $format = 'yyyy-MM-ddTHH:mm:ss.fffZ'
        $from = [datetimeoffset]::Parse($a.start_utc).UtcDateTime.AddSeconds(-3).ToString($format,[Globalization.CultureInfo]::InvariantCulture)
        $to = [datetimeoffset]::Parse($a.end_utc).UtcDateTime.AddSeconds(3).ToString($format,[Globalization.CultureInfo]::InvariantCulture)
        if ($a.run_id -cne $id -or $window.action_sha256 -cne $parentManifest.files.$key -or
            $from -cne $window.start_utc -or $to -cne $window.end_utc) { throw "Supplementary window differs for $id." }
        $windows[$id] = $window
    }
    if ($windows.Count -ne 3) { throw 'Expected three original action windows.' }
    return $manifest
}

function Test-AtomicWindowMembers($directory,$id,$window) {
    $logs = @{'sysmon'=@('Microsoft-Windows-Sysmon/Operational',1,'Microsoft-Windows-Sysmon')}
    if ($id -ceq 'task') { $logs.security = @('Security',4698,'Microsoft-Windows-Security-Auditing') }
    else { $logs.powershell = @('Microsoft-Windows-PowerShell/Operational',4104,'Microsoft-Windows-PowerShell') }
    $from = [datetimeoffset]::Parse($window.start_utc).UtcDateTime
    $to = [datetimeoffset]::Parse($window.end_utc).UtcDateTime
    foreach ($key in $logs.Keys) {
        $channel,$eventId,$provider = $logs[$key]
        foreach ($event in Get-WinEvent -Path (Join-Path $directory "$key.evtx") -Oldest -ErrorAction Stop) {
            $utc = $event.TimeCreated.ToUniversalTime()
            if ($event.LogName -ine $channel -or $event.Id -ne $eventId -or $event.ProviderName -ine $provider -or $event.MachineName -ine 'WIN-DETECT-LAB' -or
                $utc -lt $from -or $utc -gt $to) { throw "Supplementary $key event $($event.RecordId) is outside the requested log, filter or window." }
        }
    }
}

$planPath = Join-Path $project 'lab/atomic/selected-tests.json'
$planHash = (Get-FileHash -LiteralPath $planPath).Hash
$plan = Read-AtomicJson $planPath
$freezePath = Join-Path $project 'lab/freeze.json'
$freezeHash = (Get-FileHash -LiteralPath $freezePath).Hash
if ($freezeHash -cne '0347F4E6D19CB67DF518D01A16CA8A4FBD58AE1E8D5FF831FCCF7523B0A98686' -or $plan.sigma_freeze_sha256 -cne $freezeHash -or
    $planHash -cne 'CED24AF4A65A440D3986528409F62F42D12CEBE8ABF6FF9EC9A8951991798011') { throw 'Project freeze or supplementary plan differs.' }
$freeze = Read-AtomicJson $freezePath
$engineKey = 'vendor/Zircolite-4.7.1-windows-x64/Zircolite.exe'
$engine = Join-Path $project $engineKey
$engineHash = (Get-FileHash -LiteralPath $engine).Hash
if ($engineHash -cne $freeze.sha256.$engineKey) { throw 'Zircolite hash differs from the pinned engine.' }
$rules = @{}
$names = @{'PS-01'='proc_creation_win_powershell_base64_encoded_cmd';'ACCOUNT-01'='win_security_user_creation';'TASK-01'='proc_creation_win_schtasks_creation'}
foreach ($rule in $names.Keys) {
    $base = 'rules/windows/upstream/'+$names[$rule]
    $yaml = $base+'.yml'
    $metadata = $base+'.metadata.json'
    $rulePath = Join-Path $project $yaml
    $hash = (Get-FileHash -LiteralPath $rulePath).Hash
    if ($hash -cne $freeze.sha256.$yaml -or (Get-FileHash -LiteralPath (Join-Path $project $metadata)).Hash -cne $freeze.sha256.$metadata) {
        throw "Rule differs from freeze: $rule"
    }
    $meta = Read-AtomicJson (Join-Path $project $metadata)
    if ($meta.sha256 -ine $hash) { throw 'Metadata differs from rule bytes.' }
    $rules[$rule] = @{path=$rulePath; id=$meta.rule_id; hash=$hash}
}
$file = Get-Item -LiteralPath $Archive
if ($file.Name -cnotmatch '^atomic-series-([a-f0-9]{32})\.zip$') { throw 'Unexpected ZIP name.' }
$batch = $Matches[1]
$baseOutput = Join-Path $project 'data/normalized/atomic-series'
$null = [IO.Directory]::CreateDirectory($baseOutput)
$out = Join-Path $baseOutput $batch
if (Test-Path -LiteralPath $out) { $out += '-replay-'+[guid]::NewGuid().ToString('N') }
$inStream = [IO.File]::OpenRead($file.FullName)
try {
    $digest = (Get-FileHash -InputStream $inStream -Algorithm SHA256).Hash
    if ($digest -ine $ExpectedSHA256) { throw 'The guest archive SHA-256 differs.' }
    $inStream.Position = 0
    Add-Type -AssemblyName System.IO.Compression
    $zip = [IO.Compression.ZipArchive]::new($inStream,[IO.Compression.ZipArchiveMode]::Read,$true)
    try {
        $members = @{}
        foreach ($entry in $zip.Entries) {
            $key = $entry.FullName.Replace('\','/')
            if ($key -cmatch '^(account|ps-default|ps-positive|task)/$' -and $entry.Length -eq 0) { continue }
            if (($key -cne 'capture.json' -and $key -cnotmatch '^(account|ps-default|ps-positive|task)/[a-zA-Z0-9_-]+\.(evtx|json|xml|txt|ps1)$') -or
                $members.ContainsKey($key)) { throw "Unexpected archive member: $key" }
            $members[$key] = $entry
        }
        if (!$members.ContainsKey('capture.json')) { throw 'Capture manifest is missing.' }
        $null = New-Item -Path $out -ItemType Directory
        $evidence = [IO.Directory]::CreateDirectory((Join-Path $out 'evidence')).FullName
        foreach ($key in $members.Keys) {
            $path = Join-Path $evidence $key
            $null = [IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($path))
            $src = $members[$key].Open()
            try { $dest = [IO.File]::Open($path,[IO.FileMode]::CreateNew)
                try { $src.CopyTo($dest) } finally { $dest.Dispose() }
            } finally { $src.Dispose() }
        }
    } finally { $zip.Dispose() }
} finally { $inStream.Dispose() }
$capture = Read-AtomicJson (Join-Path $evidence 'capture.json')
if ($capture.dataset -cne $plan.dataset -or $capture.batch_id -cne $batch -or $capture.commit -cne $plan.commit -or $capture.plan_sha256 -cne $planHash -or
    $capture.freeze_sha256 -cne $freezeHash -or $capture.host -ine 'WIN-DETECT-LAB' -or $capture.user -ine 'WIN-DETECT-LAB\labadmin') { throw 'Capture identity differs.' }
$collectorNames = @('Run-AtomicChecks.ps1','Invoke-AtomicAccountObservation.ps1','Invoke-AtomicTaskObservation.ps1','Invoke-AtomicPsObservation.ps1')
if (@($capture.collectors.PSObject.Properties).Count -ne $collectorNames.Count) { throw 'Unexpected collector set.' }
$originalHash = '4BA78FC6155CB10B36CF5F47EC050729DDDBD4817FC45EA984077C6594BD2032'
if ($digest -ceq $originalHash) {
    $kitPath = Join-Path $project 'lab/atomic/capture-kit-4a9d9e4b.zip'
    $kitStream = [IO.File]::OpenRead($kitPath)
    try {
        if ((Get-FileHash -InputStream $kitStream -Algorithm SHA256).Hash -cne '8DCD351B7DDBF0158C581EEDC321014BC2D3714A99835422BFDE5E53603E80B8') {
            throw 'Original collector kit differs.'
        }
        $kitStream.Position = 0
        $kit = [IO.Compression.ZipArchive]::new($kitStream,[IO.Compression.ZipArchiveMode]::Read,$true)
        try {
            foreach ($name in @($collectorNames + 'selected-tests.json')) {
                $membersWithName = @($kit.Entries | Where-Object FullName -ceq $name)
                if ($membersWithName.Count -ne 1) { throw "Original kit has no unique member $name." }
                $memberStream = $membersWithName[0].Open()
                try { $hash = (Get-FileHash -InputStream $memberStream -Algorithm SHA256).Hash } finally { $memberStream.Dispose() }
                $requiredHash = if ($name -ceq 'selected-tests.json') { $planHash } else { $capture.collectors.$name }
                if ($hash -cne $requiredHash) { throw "Original kit digest differs for $name." }
            }
        } finally { $kit.Dispose() }
    } finally { $kitStream.Dispose() }
} else {
    foreach ($name in $collectorNames) {
        if ($capture.collectors.$name -cne (Get-FileHash -LiteralPath (Join-Path $project "scripts/collect/$name")).Hash) { throw "Collector hash differs: $name" }
    }
}
if (@($capture.files.PSObject.Properties).Count -ne $members.Count-1) { throw 'The guest manifest file set differs from ZIP members.' }
foreach ($key in $members.Keys | Where-Object { $_ -cne 'capture.json' }) {
    if ($capture.files.$key -cne (Get-FileHash -LiteralPath (Join-Path $evidence $key)).Hash) { throw "Guest member digest differs: $key" }
}
$groups = @{}
foreach ($group in $capture.groups) {
    if ($group.id -cnotin 'account','powershell','task' -or $groups.ContainsKey($group.id) -or $group.status -cnotin 'collected','review') { throw 'Invalid guest group.' }
    $groups[$group.id]=$group
}
if ($groups.Count -ne 3) { throw 'Missing capture group.' }
$supplementDir = Join-Path $out 'supplement'
$supplement = $null
if ($SupplementArchive) {
    $supplementCollector = Join-Path $project 'scripts/collect/Export-AtomicObservationLogs.ps1'
    $supplement = Read-AtomicSupplement $SupplementArchive $SupplementSHA256 $digest $batch $capture $evidence $supplementDir $supplementCollector
}
$rows = foreach ($test in $plan.tests) {
    foreach ($case in $test.cases) {
        $id = $case.id
        $groupName = if ($id -like 'ps-*') { 'powershell' } else { $id }
        $directory = Join-Path $evidence $id
        $eventDir = $directory
        $row = [ordered]@{run_id=$id; atomic_guid=$test.guid; rule=$test.rule; expected_target_hits=$case.expected_target_hits;
            target_record_id=$null; target_hits=$null; other_hits=$null; matched_record_ids=$null; processed_events=$null;
            status='incomplete'; failure_stage='guest_action'; detail=$null; guest_group_status=$groups[$groupName].status; guest_group_message=$groups[$groupName].message}
        try {
            $action = Read-AtomicJson (Join-Path $directory 'action.json')
            if ($action.run_id -cne $id -or $action.action_success -isnot [bool] -or $action.host -ine 'WIN-DETECT-LAB') { throw 'Original action identity differs.' }
            if (!$action.action_success -and (!$supplement -or $id -ceq 'account')) { throw "Guest action incomplete: $($action.error) $($action.action_error)" }
            $row.failure_stage = 'native_validation'
            if (!$action.action_success) {
                $eventDir = Join-Path $supplementDir $id
                $window = $supplement.windows | Where-Object id -ceq $id
                Test-AtomicWindowMembers $eventDir $id $window
                $review = $null
                if ($id -ceq 'task') { $event = Test-AtomicTaskEvidence $directory $action -SupplementDir $eventDir -Review ([ref]$review) }
                else {
                    $resolved = Resolve-AtomicPsEvidence -Id $id -Dir $directory -Action $action -EventDir $eventDir -BatchId $batch -ParentArchiveSHA256 $digest
                    $event = $resolved.event
                    $review = $resolved.review
                }
                $row.evidence_source = 'original action with supplementary native logs'
                $row.observation = $review
            } else {
                $row.evidence_source = 'original capture'
                if ($id -ceq 'account') { $event = Test-AtomicAccountEvidence $directory $action }
                elseif ($id -ceq 'task') { $event = Test-AtomicTaskEvidence $directory $action }
                else { $event = Test-AtomicPsEvidence $id $directory $action }
            }
            $start = [datetimeoffset]::Parse($action.start_utc)
            $end = [datetimeoffset]::Parse($action.end_utc)
            if ($end -lt $start -or $start -lt [datetimeoffset]::Parse($capture.started_utc) -or $end -gt [datetimeoffset]::Parse($capture.ended_utc) -or
                $event.TimeCreated.ToUniversalTime() -lt $start.UtcDateTime.AddSeconds(-1) -or $event.TimeCreated.ToUniversalTime() -gt $end.UtcDateTime.AddSeconds(1)) {
                throw 'Native event time falls outside the measured action or capture.'
            }
            $row.target_record_id = [long]$event.RecordId
            $row.failure_stage = 'sigma_execution'
            $result = Invoke-AtomicRule $id $test.rule $eventDir $event $rules[$test.rule] (Join-Path $out $id) $engine
            foreach ($property in $result.PSObject.Properties) { $row[$property.Name] = $property.Value }
            $row.status = if ($row.target_hits -eq $row.expected_target_hits) { 'expected' } else { 'different' }
            $row.failure_stage = $null
        } catch { $row.detail = $_.Exception.Message }
        [pscustomobject]$row
    }
}
$report = [ordered]@{dataset=$plan.dataset; batch_id=$batch; archive=$file.Name; archive_sha256=$digest; commit=$plan.commit;
    plan_sha256=$planHash; freeze_sha256=$freezeHash; engine_sha256=$engineHash; results=@($rows)}
if ($supplement) {
    $report.supplement_archive = [IO.Path]::GetFileName($SupplementArchive)
    $report.supplement_sha256 = $SupplementSHA256.ToUpperInvariant()
    $report.supplement_id = $supplement.recovery_id
}
$summary = Join-Path $out 'summary.json'
[IO.File]::WriteAllText($summary,($report | ConvertTo-Json -Depth 7),[Text.UTF8Encoding]::new($false))
$rows | Format-Table run_id,rule,status,target_record_id,expected_target_hits,target_hits,other_hits,processed_events,detail -Wrap | Out-Host
Write-Output $summary
if (@($rows | Where-Object status -ceq 'incomplete').Count) { throw "Some measurements require review. See $summary" }
