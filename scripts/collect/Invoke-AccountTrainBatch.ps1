# New-TrainKit.ps1 embeds this workflow, its three functions and the v1 passports.
[CmdletBinding()]
param([Parameter(Mandatory)][object[]]$Runs, [switch]$Retry, [switch]$FinalTrain, [switch]$GuiPair, [switch]$A02Only, [switch]$FreshA02)

$ErrorActionPreference = 'Stop'
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
if ($env:COMPUTERNAME -ine 'WIN-DETECT-LAB' -or $identity.Name -ine 'WIN-DETECT-LAB\labadmin' -or
    $PSVersionTable.PSVersion.ToString(2) -ne '5.1' -or ![Environment]::Is64BitProcess -or
    !([Security.Principal.WindowsPrincipal]::new($identity)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Open 64-bit Windows PowerShell 5.1 as administrator in WIN-DETECT-LAB under labadmin.'
}
if (![Environment]::UserInteractive) { throw 'This batch needs an interactive desktop for its console and MMC observations.' }
$lab = 'C:\Lab'
$evidenceRoot = Join-Path $lab 'evidence'
$resultsRoot = Join-Path $lab 'results\account-train'
if (@(@($FinalTrain,$Retry,$GuiPair,$A02Only) | Where-Object { $_.IsPresent }).Count -gt 1) { throw 'Select one batch.' }
if ($FreshA02 -and !$A02Only) { throw 'Fresh measurements are supported only for the single A02 case.' }
if ($GuiPair -or $A02Only) {
    if ($A02Only) {
        $series = 'account-gui-a02-retry-01'
        $ids = @('acc-train-a02')
        $guiNames = 'Office-6932'
        $guiLabels = 'attack'
    } else {
        $series = 'account-gui-pair-01'
        $ids = 'acc-train-a02','acc-train-b02'
        $guiNames = 'Office-4261,Office-7584'
        $guiLabels = 'attack,benign'
    }
    if (($Runs.account_name -join ',') -cne $guiNames -or
        ($Runs.label -join ',') -cne $guiLabels -or
        @($Runs | Where-Object {
            $_.method -cne 'gui-create' -or $_.dataset -cne 'train' -or
            $_.gui_input_contract -cne 'blank-fields-v1' -or [string]$_.description -cne ''
        }).Count) { throw 'Unexpected GUI passports.' }
    $evidenceRoot = Join-Path $evidenceRoot $series
    $resultsRoot = Join-Path (Join-Path $lab 'results') $series
} elseif ($FinalTrain) {
    $ids = 'acc-train-a03','acc-train-a02','acc-train-b02'
    $evidenceRoot = Join-Path $evidenceRoot 'account-final-train'
    $resultsRoot = Join-Path $lab 'results\account-final-train'
} elseif ($Retry) {
    $ids = 'acc-train-a01','acc-train-a02','acc-train-b06'
    $evidenceRoot = Join-Path $evidenceRoot 'account-retry-02'
    $resultsRoot = Join-Path $lab 'results\account-train-retry-02'
} else {
    $ids = 'acc-train-a01','acc-train-a02','acc-train-a03','acc-train-b01','acc-train-b02','acc-train-b03','acc-train-b04','acc-train-b05','acc-train-b06'
}
if (($Runs.run_id -join ',') -cne ($ids -join ',')) { throw 'Unexpected ACCOUNT-01 train passports.' }
function Write-AccountBatchJson($path, $data) {
    $temp = "$path.$([guid]::NewGuid().ToString('N')).tmp"
    try {
        [IO.File]::WriteAllText($temp, ($data | ConvertTo-Json -Depth 12), [Text.UTF8Encoding]::new($true))
        if ([IO.File]::Exists($path)) { [IO.File]::Replace($temp,$path,[NullString]::Value) }
        else { [IO.File]::Move($temp,$path) }
    } finally { if ([IO.File]::Exists($temp)) { [IO.File]::Delete($temp) } }
}

function Complete-AccountCleanup($run, $dir, $action, $source) {
    if ($run.method -notlike '*-create') { return 'read_only' }
    # Removing a lab object is permitted only after the export identifies the new, disabled account.
    $name = $run.account_name
    $sid = [string]$action.target_sid
    if ($name -cnotmatch '^Office-[0-9]{4}$' -or $action.run_id -cne $run.run_id -or
        $action.account_name -ine $name -or $action.host -ine $env:COMPUTERNAME -or $action.actor_sid -ne $identity.User.Value -or
        $action.before_exists -isnot [bool] -or $action.before_exists -or $action.after_exists -ne $true -or
        $action.after_enabled -isnot [bool] -or $action.after_enabled -or $sid -notmatch '^S-1-5-21-[0-9]+-[0-9]+-[0-9]+-[0-9]+$' -or
        $sid -eq $identity.User.Value -or $source.run_id -cne $run.run_id -or $source.target_sid -ne $sid -or
        $source.actor_sid -ne $action.actor_sid -or
        !(Test-Path -LiteralPath (Join-Path $dir 'export/security.evtx') -PathType Leaf)) {
        return 'review'
    }
    $current = @(Get-LocalUser -ErrorAction Stop | Where-Object { $_.SID.Value -eq $sid -or $_.Name -ieq $name })
    $path = Join-Path $dir 'cleanup.json'
    if ($current.Count) {
        if ($current.Count -ne 1 -or $current[0].SID.Value -ne $sid -or $current[0].Name -ine $name -or
            $current[0].Enabled -or (Test-Path -LiteralPath $path)) { return 'review' }
        if (!$action.action_success) {
            if (!$FinalTrain -or !$source.security_ready -or $run.method -ne 'gui-create' -or
                $action.after_full_name -cne $name -or $action.action_error -cne "У учётки $name заполнено поле Full name. По паспорту оно пустое.") { return 'review' }
            foreach ($group in (Get-LocalGroup -ErrorAction Stop | Where-Object { $_.SID.Value -ne 'S-1-5-32-545' })) {
                if (@(Get-LocalGroupMember -SID $group.SID -ErrorAction Stop | Where-Object { $_.SID.Value -eq $sid }).Count) { return 'review' }
            }
        }
        $created = @($source.security_target_events)
        if ($created.Count -ne 1 -or $created[0].target_sid -ne $sid -or $created[0].target_name -ine $name -or
            $created[0].actor_sid -ne $action.actor_sid -or @($source.security_ambiguous_ids).Count -gt 0) { return 'review' }
        Remove-LocalUser -SID $current[0].SID -Confirm:$false -ErrorAction Stop
        if (@(Get-LocalUser -ErrorAction Stop | Where-Object { $_.SID.Value -eq $sid -or $_.Name -ieq $name }).Count) { return 'review' }
        $status = 'removed'
    } elseif (Test-Path -LiteralPath $path) {
        $receipt = Get-Content $path -Raw -Encoding UTF8 | ConvertFrom-Json
        if ($receipt.run_id -cne $run.run_id -or $receipt.sid -ne $sid -or $receipt.status -notin 'absent','removed') { return 'review' }
        return $receipt.status
    } else { $status = 'absent' }
    Write-AccountBatchJson $path ([ordered]@{run_id=$run.run_id; account_name=$name; sid=$sid; status=$status; utc=[datetime]::UtcNow.ToString('o')})
    return $status
}

function Publish-AccountBatch($archive, $summary, $cases) {
    Add-Type -AssemblyName System.IO.Compression, System.IO.Compression.FileSystem
    $part = "$archive.partial"
    $zip = [IO.Compression.ZipFile]::Open($part, [IO.Compression.ZipArchiveMode]::Create)
    try {
        $null = [IO.Compression.ZipFileExtensions]::CreateEntryFromFile($zip,$summary,'summary.json')
        foreach ($case in $cases) {
            $dir = Join-Path $evidenceRoot $case.run_id
            if (!(Test-Path -LiteralPath $dir -PathType Container)) { continue }
            $files = @(foreach ($item in 'action-started.json','action.json','cleanup.json','stdout.txt','stderr.txt','export','analysis') {
                $src = Join-Path $dir $item
                if ([IO.File]::Exists($src)) { Get-Item -LiteralPath $src }
                elseif ([IO.Directory]::Exists($src)) { Get-ChildItem -LiteralPath $src -File -Recurse }
            })
            foreach ($file in $files) {
                $relative = $file.FullName.Substring($dir.Length+1).Replace('\','/')
                $null = [IO.Compression.ZipFileExtensions]::CreateEntryFromFile($zip,$file.FullName,($case.run_id + '/' + $relative))
            }
        }
    } finally { $zip.Dispose() }
    [IO.File]::Move($part,$archive)
    $digest = (Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash
    [IO.File]::WriteAllText(($archive+'.sha256'),$digest+[Environment]::NewLine,[Text.Encoding]::ASCII)
    Write-Host "Archive: $archive"
    Write-Host "SHA256: $digest"
}

$mutex = [Threading.Mutex]::new($false,'Global\WinDetectLabTrainRun')
$locked = $false
try {
    try { $locked=$mutex.WaitOne(0) } catch [Threading.AbandonedMutexException] { $locked=$true }
    if (!$locked) { throw 'Another lab measurement is active.' }
    if ($FreshA02) {
        # Retain failed observations. Resume a successful action or an interrupted directory in place.
        $seriesEvidenceRoot = $evidenceRoot
        $measurement = 1
        while ($true) {
            $savedPath = Join-Path $evidenceRoot 'acc-train-a02\action.json'
            if (![IO.File]::Exists($savedPath)) { break }
            $saved = Get-Content -Raw -Encoding UTF8 -LiteralPath $savedPath | ConvertFrom-Json
            if ($saved.run_id -cne 'acc-train-a02' -or $saved.account_name -cne 'Office-6932' -or
                $saved.gui_input_contract -cne 'blank-fields-v1' -or $saved.action_success -isnot [bool]) {
                throw "Проверьте сохранённый паспорт A02: $savedPath"
            }
            if ($saved.action_success) {
                Write-Host 'Действие A02 уже подтверждено. Продолжается обработка сохранённых журналов.'
                break
            }
            $measurement++
            $evidenceRoot = Join-Path $seriesEvidenceRoot ("measurement-$measurement")
        }
        Write-Host "Каталог наблюдения A02: $evidenceRoot"
    }
    foreach ($channel in 'Security','Microsoft-Windows-Sysmon/Operational','Microsoft-Windows-PowerShell/Operational') {
        if (!(Get-WinEvent -ListLog $channel -ErrorAction Stop).IsEnabled) { throw "Log disabled: $channel" }
    }
    $newCases = @($Runs | Where-Object { !(Test-Path -LiteralPath (Join-Path $evidenceRoot ($_.run_id+'\action.json'))) })
    if ($newCases.Count -and (Get-AccountAuditObservation).success -ne $true) {
        throw 'Confirm successful User Account Management auditing before starting new measurements.'
    }
    foreach ($cmd in 'Get-LocalUser','Remove-LocalUser') { $null=Get-Command -Name $cmd -ErrorAction Stop }
    $required = [ordered]@{
        'tools\Zircolite-4.7.1-windows-x64\Zircolite.exe'='9AEA8D4ABBAAF2698117116FF684E74889F274AFCE7086F87C05E89700973610'
        'rules\upstream\win_security_user_creation.yml'='07E4A4B8899F265946A0F17B524526E3350FB64E0A6751975272DF84EF96DF85'
        'rules\upstream\proc_creation_win_powershell_base64_encoded_cmd.yml'='AAA77A412C21E6E98226E130B58F552C9E1A758BB0AE16822225B2FBC284B10C'
        'rules\upstream\proc_creation_win_schtasks_creation.yml'='2F8CA8539179E6851171DD23F0D2E5A690E59B30D949AA6E29D04E7B33F82227'
    }
    foreach ($file in $required.Keys) {
        if ((Get-FileHash -LiteralPath (Join-Path $lab $file) -Algorithm SHA256).Hash -ne $required[$file]) { throw "Version differs: $file" }
    }
    $outDir=[IO.Directory]::CreateDirectory($resultsRoot).FullName
    $transfer=[IO.Directory]::CreateDirectory((Join-Path $lab 'transfer')).FullName
    $batchId=[guid]::NewGuid().ToString('N')
    $latest=Join-Path $outDir 'latest.json'
    $summary=Join-Path $outDir "batch-$batchId.json"
    $archive=Join-Path $transfer "account-train-$batchId.zip"
    $batch=[ordered]@{
        schema_version=1; batch_id=$batchId; dataset='train'; scenario_id='ACCOUNT-01'; rule_source_commit=$Runs[0].rule_source_commit; status='running'
        started_utc=[datetime]::UtcNow.ToString('o'); finished_utc=$null; archive=$archive
        runs=@(foreach ($case in $Runs) {
            $record = [ordered]@{run_id=$case.run_id; label=$case.label; method=$case.method; account_name=$case.account_name
                status='pending'; cleanup=$null; target_sid=$null; security_target_ids=@(); sysmon_target_ids=@()
                reference_id=$null; rules=@(); error=$null}
            if ($GuiPair -or $A02Only) { $record.gui_input_contract = $case.gui_input_contract }
            [pscustomobject]$record
        })
    }
    if ($Retry) {
        $batch.attempt_number = 2
        $batch.parent_batch_id = '6434da165f2b4035861edff7386e1c61'
        $batch.parent_archive_sha256 = '3683A26CDBFDD2213EC1E8E891C4987344E324B39F0A8E38F78149C308026AD2'
    }
    if ($FinalTrain) { $batch.series = 'account-final-train' }
    if ($GuiPair -or $A02Only) {
        $batch.series = $series
        $batch.gui_input_contract = 'blank-fields-v1'
    }
    if ($A02Only) {
        $batch.parent_batch_id = 'c666d191de954ccb8a523907ec1c97f3'
        $batch.parent_archive_sha256 = '5B6933575034EC61F3A438BB5DB59CF08D71E4D4B9FD690952533A6093BC39D8'
    }
    Write-AccountBatchJson $latest $batch
    for ($i=0; $i -lt $Runs.Count; $i++) {
        $run=$Runs[$i]
        $row=$batch.runs[$i]
        $row.status='running'
        Write-AccountBatchJson $latest $batch
        Write-Host ("[{0}/{1}] {2}" -f ($i+1),$Runs.Count,$run.run_id)
        $dir=[IO.Directory]::CreateDirectory((Join-Path $evidenceRoot $run.run_id)).FullName
        $action=$null
        $source=$null
        try {
            try {
                $action=Invoke-AccountObservation $run $dir -GuideGui:$FreshA02
                $row.target_sid=$action.target_sid
                $source=Export-AccountObservation $run $dir
                $row.security_target_ids=@($source.security_target_ids)
                $row.sysmon_target_ids=@($source.sysmon_target_ids)
                $row.reference_id=$source.reference_id
                $comparison=Test-AccountObservation $run $dir
                $row.rules=@($comparison.results)
                if ((($row.rules.Rule | Sort-Object) -join ',') -cne 'ACCOUNT-01,PS-01,TASK-01') { throw 'Missing or duplicate rule results.' }
                if (!$action.action_success -or @($row.rules|Where-Object Status -notin 'PASS','MISS','ALERT').Count) { $row.status='review' }
                elseif (@($row.rules|Where-Object Status -ne 'PASS').Count) { $row.status='unexpected' }
                else { $row.status='complete' }
            } finally {
                if ($null -ne $action -and $null -ne $source) {
                    try { $row.cleanup=Complete-AccountCleanup $run $dir $action $source }
                    catch { $row.cleanup='review'; $row.error=$_.Exception.Message }
                } elseif ($run.method -like '*-create') { $row.cleanup='review' }
            }
        } catch {
            $row.status='error'; $row.error=$_.Exception.Message
            Write-Warning "$($run.run_id): $($row.error)"
        }
        if (!$row.rules.Count) {
            $row.rules=@(foreach ($rule in 'ACCOUNT-01','PS-01','TASK-01') {
                [pscustomobject]@{Rule=$rule; Status='INCOMPLETE'; TargetHits=$null; OtherHits=$null; ReferenceHits=$null; ProcessedEvents=$null; Note=$row.error}
            })
        }
        Write-AccountBatchJson $latest $batch
    }
    $batch.status=if (@($batch.runs|Where-Object { $_.status -notin 'complete','unexpected' -or $_.cleanup -eq 'review' }).Count) {'partial'} else {'complete'}
    $batch.finished_utc=[datetime]::UtcNow.ToString('o')
    Write-AccountBatchJson $latest $batch
    Write-AccountBatchJson $summary $batch
    $table=foreach ($row in $batch.runs) {
        $line=[ordered]@{Run=$row.run_id; Label=$row.label; Status=$row.status}
        foreach ($rule in 'ACCOUNT-01','PS-01','TASK-01') {
            $value=$row.rules|Where-Object Rule -eq $rule
            $line[$rule]=if ($value) {"$($value.Status) $($value.TargetHits)"} else {'?'}
        }
        $line.Cleanup=$row.cleanup
        [pscustomobject]$line
    }
    $table|Format-Table -AutoSize|Out-Host
    Write-Host "Summary: $latest"
    Publish-AccountBatch $archive $summary $Runs
    if ($batch.status -ne 'complete') { throw 'Some runs need review. See the saved summary and archive.' }
} finally {
    if ($locked) { $mutex.ReleaseMutex() }
    $mutex.Dispose()
}
