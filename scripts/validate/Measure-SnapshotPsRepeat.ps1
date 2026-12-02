# Compare newly collected clone evidence to the original Atomic PS positive control.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Archive,
    [Parameter(Mandatory)][ValidatePattern('^[a-fA-F0-9]{64}$')][string]$ExpectedSHA256,
    [Parameter(Mandatory)][guid]$ExpectedVmUuid,
    [Parameter(Mandatory)][string]$ExpectedCloneName,
    [string]$CloneProvenance
)
$ErrorActionPreference = 'Stop'
$project = Split-Path (Split-Path $PSScriptRoot -Parent) -Parent
. (Join-Path $PSScriptRoot 'AtomicEvidence.ps1')
. (Join-Path $PSScriptRoot 'Test-AtomicPsEvidence.ps1')
if (!$CloneProvenance) { $CloneProvenance = Join-Path $project 'reports/snapshot-reproducibility/clone-provenance.json' }
$hostIdentity = Read-AtomicJson $CloneProvenance
if ($hostIdentity.clone_vm -cne $ExpectedCloneName -or [guid]$hostIdentity.clone_hardware_uuid -ne $ExpectedVmUuid -or
    $hostIdentity.source_vm -ine 'WIN-DETECT-LAB' -or $hostIdentity.source_snapshot -cne '03-sigma-ready' -or
    $hostIdentity.source_snapshot_uuid -ine '9eb2be42-8a6c-4257-a855-9aa4d7bd5207' -or $hostIdentity.clone_disk_parent_uuid -cne 'base' -or
    $hostIdentity.attachment -cne 'intnet' -or $hostIdentity.network -cne 'SIGMA-REPRO-ISOLATED') { throw 'The host record does not attest the expected isolated full clone.' }

$sourcePath = Join-Path $project 'reports/atomic-series-results.json'
$sourceHash = (Get-FileHash -LiteralPath $sourcePath).Hash
if ($sourceHash -cne 'D7A00D3674FE0A2080A02D1CBD5E86820E8D9A256A66880F8F2D2BEF2F5AF35A') { throw 'The original observation report differs.' }
$source = Read-AtomicJson $sourcePath
$original = @($source.results | Where-Object run_id -ceq 'ps-positive')
if ($original.Count -ne 1 -or $original[0].target_record_id -ne 8669 -or $original[0].target_hits -ne 1 -or $original[0].rule -cne 'PS-01') { throw 'Missing original PS positive control.' }
$original = $original[0]
$freezePath = Join-Path $project 'lab/freeze.json'
if ((Get-FileHash -LiteralPath $freezePath).Hash -cne $source.freeze_sha256) { throw 'Sigma freeze differs.' }
$freeze = Read-AtomicJson $freezePath
$engineKey = 'vendor/Zircolite-4.7.1-windows-x64/Zircolite.exe'
$engine = Join-Path $project $engineKey
$ruleKey = 'rules/windows/upstream/proc_creation_win_powershell_base64_encoded_cmd'
$rulePath = Join-Path $project ($ruleKey+'.yml')
$metaPath = Join-Path $project ($ruleKey+'.metadata.json')
$ruleHash = (Get-FileHash -LiteralPath $rulePath).Hash
$engineHash = (Get-FileHash -LiteralPath $engine).Hash
if ($engineHash -cne $freeze.sha256.$engineKey -or $engineHash -cne $source.engine_sha256 -or
    $ruleHash -cne $freeze.sha256.($ruleKey+'.yml') -or $ruleHash -cne $original.rule_sha256 -or
    (Get-FileHash -LiteralPath $metaPath).Hash -cne $freeze.sha256.($ruleKey+'.metadata.json')) { throw 'Pinned engine or Sigma definition differs.' }
$rule = @{path=$rulePath;id=(Read-AtomicJson $metaPath).rule_id;hash=$ruleHash}

$file = Get-Item -LiteralPath $Archive
if ($file.Name -cnotmatch '^snapshot-ps-repeat-([a-f0-9]{32})\.zip$') { throw 'Unexpected snapshot capture filename.' }
$batchId = $Matches[1]
$out = Join-Path $project ('data/normalized/snapshot-reproducibility/'+$batchId+'-'+[guid]::NewGuid().ToString('N'))
$dir = Join-Path $out 'ps-positive'
$caseFiles = @('action.json','sysmon.evtx','powershell.evtx','stdout.txt','stderr.txt','observe.ps1','atomic-command.ps1')
$hashes = @{}
Add-Type -AssemblyName System.IO.Compression,System.IO.Compression.FileSystem
$stream = [IO.File]::OpenRead($file.FullName)
try {
    $archiveHash = (Get-FileHash -InputStream $stream -Algorithm SHA256).Hash
    if ($archiveHash -ine $ExpectedSHA256) { throw 'Archive hash differs from the guest receipt.' }
    $stream.Position = 0
    $zip = [IO.Compression.ZipArchive]::new($stream,[IO.Compression.ZipArchiveMode]::Read,$true)
    try {
        $null = [IO.Directory]::CreateDirectory($dir)
        foreach ($entry in $zip.Entries) {
            $name = $entry.FullName.Replace('\','/')
            if ($name -ceq 'ps-positive/' -and $entry.Length -eq 0) { continue }
            if ($name -cne 'capture.json' -and $name -cnotin @($caseFiles | ForEach-Object { 'ps-positive/'+$_ })) { throw "Unexpected archive member: $name" }
            if ($hashes.ContainsKey($name)) { throw "Duplicate archive member: $name" }
            $targetPath = Join-Path $out $name
            [IO.Compression.ZipFileExtensions]::ExtractToFile($entry,$targetPath)
            $hashes[$name] = (Get-FileHash -LiteralPath $targetPath).Hash
        }
    } finally { $zip.Dispose() }
} finally { $stream.Dispose() }
$cap = Read-AtomicJson (Join-Path $out 'capture.json')
$observedUuid = [guid]$cap.observed_hardware_uuid
$wireUuid = [guid]::ParseExact([BitConverter]::ToString($ExpectedVmUuid.ToByteArray()).Replace('-',''),'N')
$sourceUuid = [guid]$cap.source_hardware_uuid
$sourceWireUuid = [guid]::ParseExact([BitConverter]::ToString($sourceUuid.ToByteArray()).Replace('-',''),'N')
if ($ExpectedVmUuid -eq [guid]::Empty -or $ExpectedCloneName -ieq 'WIN-DETECT-LAB' -or
    $sourceUuid -eq [guid]::Empty -or $ExpectedVmUuid -in @($sourceUuid,$sourceWireUuid) -or
    $cap.dataset -cne 'snapshot-reproducibility' -or $cap.batch_id -cne $batchId -or
    $cap.snapshot_uuid -ine '9eb2be42-8a6c-4257-a855-9aa4d7bd5207' -or $cap.clone_name -cne $ExpectedCloneName -or
    [guid]$cap.expected_clone_hardware_uuid -ne $ExpectedVmUuid -or $observedUuid -notin @($ExpectedVmUuid,$wireUuid) -or
    $cap.guest_host -ine 'WIN-DETECT-LAB' -or $cap.guest_user -ine 'WIN-DETECT-LAB\labadmin' -or
    $cap.atomic_commit -cne $source.commit -or $cap.upstream_guid -cne $original.atomic_guid -or
    $cap.source_artifact_sha256 -cne $source.archive_sha256 -or $cap.freeze_sha256 -cne $source.freeze_sha256) {
    throw 'Guest capture differs from the expected clone, snapshot or original control.'
}
if ($cap.status -cne 'collected') { throw "Guest capture needs review: $($cap.detail)" }
if ($hashes.Count -ne $caseFiles.Count+1 -or @($cap.files.PSObject.Properties).Count -ne $caseFiles.Count) { throw 'Incomplete file inventory.' }
foreach ($name in $caseFiles) {
    $key = 'ps-positive/'+$name
    if (!$hashes.ContainsKey($key) -or $hashes[$key] -cne $cap.files.$key) { throw "Guest file digest differs: $key" }
}
$collectors = @('Collect-SnapshotPsRepeat.ps1','Invoke-AtomicPsObservation.ps1')
if (@($cap.collectors.PSObject.Properties).Count -ne $collectors.Count) { throw 'The capture collector set differs.' }
foreach ($name in $collectors) {
    if ((Get-FileHash -LiteralPath (Join-Path $project "scripts/collect/$name")).Hash -cne $cap.collectors.$name) { throw "Guest collector differs: $name" }
}
$action = Read-AtomicJson (Join-Path $dir 'action.json')
if ([datetimeoffset]$action.start_utc -lt [datetimeoffset]$cap.started_utc -or [datetimeoffset]$action.end_utc -gt [datetimeoffset]$cap.ended_utc) { throw 'Action is outside its capture window.' }
$proof = Test-AtomicPsEvidence -Id 'ps-positive' -Dir $dir -Action $action -BatchId $batchId -PassThruProof
$encodedInput = [regex]::Escape($action.encoded_command)
if ($proof.review.stdout_sha256 -cne $original.observation.stdout_sha256 -or
    $proof.review.image -ine $original.observation.image -or $original.observation.command_line -cnotmatch ('(?i:\s-EncodedCommand)\s+' + $encodedInput + '\s*$') -or
    ([guid]$proof.review.process_guid -eq [guid]$original.observation.process_guid -and $proof.review.process_created_utc -ceq $original.observation.process_created_utc)) {
    throw 'Output, executable or input differs, or the capture contains the original process.'
}
$result = Invoke-AtomicRule 'ps-positive' 'PS-01' $dir $proof.event $rule (Join-Path $out 'PS-01') $engine
$same = $result.target_hits -eq $original.target_hits -and $result.other_hits -eq $original.other_hits
$report = [ordered]@{dataset=$cap.dataset;batch_id=$batchId;snapshot_uuid=$cap.snapshot_uuid;clone_name=$cap.clone_name
    clone_vm_uuid=$hostIdentity.clone_uuid;clone_disk_uuid=$hostIdentity.clone_disk_uuid;host_provenance_sha256=(Get-FileHash -LiteralPath $CloneProvenance).Hash
    expected_hardware_uuid=$ExpectedVmUuid.ToString();observed_hardware_uuid=$observedUuid.ToString();archive_sha256=$archiveHash
    original_report_sha256=$sourceHash;freeze_sha256=$source.freeze_sha256;engine_sha256=$engineHash;rule_sha256=$ruleHash;atomic_guid=$original.atomic_guid
    rule='PS-01';expected_stdout=$action.expected_text;original_sysmon_record=$original.target_record_id;original_4104_records=$original.observation.supporting_4104_ids
    original_target_hits=$original.target_hits;original_other_hits=$original.other_hits;original_processed_events=$original.processed_events
    repeat=$proof.review;engine_result=$result;reproduced=$same}
$summary = Join-Path $out 'comparison.json'
[IO.File]::WriteAllText($summary,($report | ConvertTo-Json -Depth 7),[Text.UTF8Encoding]::new($false))
Write-Output $summary
if (!$same) { throw "Independent collection produced a different rule result. See $summary." }
