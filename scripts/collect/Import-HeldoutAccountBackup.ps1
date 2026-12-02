# Recover individual completed guest observations from a hashed host copy while the batch is still open.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$BackupDirectory,
    [Parameter(Mandatory)][ValidatePattern('^[0-9a-fA-F]{64}$')][string]$ManifestSHA256,
    [Parameter(Mandatory)][ValidatePattern('^[0-9a-fA-F]{64}$')][string]$FreezeSHA256,
    [Parameter(Mandatory)][ValidatePattern('^acc-test-(?:a0[1-3]|b0[1-6])$')][string[]]$RunId,
    [switch]$VerifyOnly
)
$ErrorActionPreference='Stop'
$project=Split-Path (Split-Path $PSScriptRoot -Parent) -Parent
$raw=(Get-Item -LiteralPath (Join-Path $project 'data/raw')).FullName
$backup=(Get-Item -LiteralPath $BackupDirectory).FullName
$freezeFile=Join-Path $project 'lab/freeze.json'
$manifest=Join-Path $backup 'host-copy-manifest.json'
if ((Get-FileHash -LiteralPath $manifest).Hash -ine $ManifestSHA256 -or
    (Get-FileHash -LiteralPath $freezeFile).Hash -ine $FreezeSHA256) {throw 'Backup manifest or evaluation freeze SHA-256 differs.'}
$freeze=Get-Content -Raw -Encoding UTF8 -LiteralPath $freezeFile | ConvertFrom-Json
$engine=Join-Path $project 'vendor/Zircolite-4.7.1-windows-x64/Zircolite.exe'
$rules=Join-Path $project 'rules/windows/upstream'
$importer='scripts/collect/Import-HeldoutAccounts.ps1'
foreach ($dep in $importer,'scripts/collect/Invoke-AccountTestSuite.ps1','scripts/validate/Test-AccountObservation.ps1','scripts/setup/New-EvaluationFreeze.ps1') {
    if ((Get-FileHash -LiteralPath (Join-Path $project $dep)).Hash -ine $freeze.sha256.$dep) {throw "Frozen dependency differs: $dep"}
}
$null=& (Join-Path $project 'scripts/setup/New-EvaluationFreeze.ps1')
. (Join-Path $project 'scripts/collect/Invoke-AccountTestSuite.ps1')
. (Join-Path $project 'scripts/validate/Test-AccountObservation.ps1')
# Reuse the checks from the frozen full-batch importer without executing its ZIP/summary entry point.
$tokens=$null; $errors=$null
$ast=[Management.Automation.Language.Parser]::ParseFile((Join-Path $project $importer),[ref]$tokens,[ref]$errors)
if ($errors.Count) {throw $errors[0]}
foreach ($name in 'Read-JsonText','Read-FileJson','Get-Fields','Read-Record','Confirm-HeldoutAction') {
    $fn=@($ast.EndBlock.Statements | Where-Object {$_ -is [Management.Automation.Language.FunctionDefinitionAst] -and $_.Name -ceq $name})
    if ($fn.Count -ne 1) {throw "Missing frozen evidence check: $name"}
    . ([ScriptBlock]::Create($fn[0].Extent.Text))
}
$cases=@(Get-HeldoutAccountCases)
$plan=Read-FileJson (Join-Path $project 'data/labels/run-plan-v1.json')
$files=@(Read-FileJson $manifest)
$allowed='action.json','action-started.json','cleanup.json','stdout.txt','stderr.txt','Create-DisabledFixture.ps1',
    'export\source.json','export\security.evtx','export\sysmon.evtx','export\powershell.evtx','export\security-with-reference.evtx'
$ledger=Join-Path $project 'data/labels/runs.csv'
$checks=@()
foreach ($id in ($RunId | Select-Object -Unique)) {
    $case=$cases | Where-Object run_id -ceq $id
    $target=@($plan.main_runs | Where-Object run_id -ceq $id)
    if (!$case -or $target.Count -ne 1 -or $target[0].dataset -cne 'test' -or $target[0].scenario_id -cne 'ACCOUNT-01' -or $target[0].label -cne $case.label) {throw "Invalid planned case: $id"}
    $staging=[IO.Directory]::CreateDirectory((Join-Path $raw ('.account-backup-'+[guid]::NewGuid().ToString('N')))).FullName
    try {
        $dir=[IO.Directory]::CreateDirectory((Join-Path $staging $id)).FullName
        $entries=@($files | Where-Object {$_.path.Replace('/','\').StartsWith($id+'\',[StringComparison]::Ordinal)})
        $copied=@{}
        foreach ($entry in $entries) {
            $member=$entry.path.Replace('/','\').Substring($id.Length+1)
            if ($member -cnotin $allowed -or $copied.ContainsKey($member)) {throw "Unexpected or duplicate backup member: $member"}
            $destFile=Join-Path $dir $member
            $null=[IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($destFile))
            [IO.File]::Copy((Join-Path (Join-Path $backup $id) $member),$destFile)
            if ((Get-Item -LiteralPath $destFile).Length -ne $entry.size -or (Get-FileHash -LiteralPath $destFile).Hash -ine $entry.sha256) {throw "Backup member differs: $member"}
            $copied[$member]=$entry.sha256
        }
        $marker=Read-FileJson (Join-Path $dir 'action-started.json')
        if ($marker.freeze_sha256 -ine $FreezeSHA256 -or $marker.run_id -cne $id) {throw 'Guest preparation marker differs.'}
        $cleanup=if ($case.method.EndsWith('-create')) {(Read-FileJson (Join-Path $dir 'cleanup.json')).status} else {'read_only'}
        $action=Confirm-HeldoutAction $case $dir ([pscustomobject]@{cleanup=$cleanup})
        $src=Read-FileJson (Join-Path $dir 'export/source.json')
        foreach($inputFile in $src.file_hashes.PSObject.Properties) {
            if($copied['export\'+$inputFile.Name] -ine $inputFile.Value){throw "Guest export digest differs: $($inputFile.Name)"}
        }
        $cmp=Test-AccountObservation $case $dir -LabRoot $staging -EnginePath $engine -RulesDirectory $rules
        if (!$cmp.definitive -or ($cmp.results.Rule -join ',') -cne 'ACCOUNT-01,PS-01,TASK-01') {throw ("Incomplete host replay. "+($cmp.results.Note -join ' '))}
        foreach ($r in $cmp.results) {
            if ($r.RuleId -ine $plan.rules.($r.Rule) -or $r.ExpectedTargetHits -ne [int]$target[0].expected_target_match.($r.Rule)) {throw 'Rule or expectation differs from the plan.'}
        }
        $result=[pscustomobject]@{run_id=$id;status='verified';security_record_ids=($src.security_target_ids -join ',');sid=$action.target_sid;target_hits=($cmp.results.TargetHits -join ',');cleanup=$cleanup;reason=''}
        if ($VerifyOnly) { $checks += $result; continue }
        $row=[pscustomobject][ordered]@{run_id=$id;scenario_id='ACCOUNT-01';technique_id='T1136.001';atomic_guid='';dataset='test';label=$case.label
            start_utc=$action.start_utc;end_utc=$action.end_utc;host=$action.host;execution_status='success';rule_version=$plan.rule_source_commit
            notes="Held-out $($case.method); host backup $([IO.Path]::GetFileName($backup)) manifest SHA256=$ManifestSHA256; freeze SHA256=$FreezeSHA256; data/raw/$id/analysis/comparison.json"}
        $lock=[Threading.Mutex]::new($false,'Local\SigmaLabRunsCsv')
        $held=$false; $tmp=$null
        try {
            try {$held=$lock.WaitOne(15000)} catch [Threading.AbandonedMutexException] {$held=$true}
            if (!$held){throw 'Registry busy.'}
            $known=@(Import-Csv -LiteralPath $ledger -Encoding UTF8 | Where-Object run_id -ceq $id)
            $final=Join-Path $raw $id
            if ($known.Count -gt 1 -or ($known.Count -and ![IO.Directory]::Exists($final))){throw "Inconsistent registry for $id."}
            if ($known.Count){
                foreach ($key in $row.PSObject.Properties.Name | Where-Object {$_ -ne 'notes'}) {if($row.$key -cne $known[0].$key){throw "Existing registry differs: $key"}}
                if ($known[0].notes -notmatch ('freeze SHA256='+[regex]::Escape($FreezeSHA256)+';')) {throw 'Existing freeze differs.'}
            }
            if ([IO.Directory]::Exists($final)){
                foreach ($member in $copied.Keys){if ((Get-FileHash -LiteralPath (Join-Path $final $member)).Hash -ine $copied[$member]){throw "Existing evidence differs: $member"}}
                $prior=Read-FileJson (Join-Path $final 'analysis/comparison.json')
                foreach ($r in $cmp.results){
                    $old=@($prior.results | Where-Object Rule -ceq $r.Rule)
                    if ($old.Count -ne 1){throw "Existing comparison differs: $($r.Rule)"}
                    foreach ($key in 'RuleSHA256','Status','TargetHits','OtherHits','ReferenceHits','ProcessedEvents'){if($old[0].$key -cne $r.$key){throw "Existing $($r.Rule) differs: $key"}}
                }
            } else {[IO.Directory]::Move($dir,$final)}
            if (!$known.Count){
                $tmp=$ledger+'.'+[guid]::NewGuid().ToString('N')+'.tmp'
                [IO.File]::Copy($ledger,$tmp)
                $priorText=[IO.File]::ReadAllText($tmp)
                $nl=if($priorText.Contains([char]13)){"`r`n"}else{"`n"}
                $line=@($row|ConvertTo-Csv -NoTypeInformation)[1]+$nl
                if (!$priorText.EndsWith("`n")) {$line=$nl+$line}
                [IO.File]::AppendAllText($tmp,$line,[Text.UTF8Encoding]::new($false))
                [IO.File]::Replace($tmp,$ledger,[NullString]::Value)
            }
        } finally {if($held){$lock.ReleaseMutex()};$lock.Dispose();if($tmp -and [IO.File]::Exists($tmp)){[IO.File]::Delete($tmp)}}
        $checks += $result
    } catch {
        $checks += [pscustomobject]@{run_id=$id;status='review';security_record_ids='';sid='';target_hits='';cleanup='';reason=$_.Exception.Message}
    } finally {
        if ([IO.Directory]::Exists($staging) -and [IO.Path]::GetDirectoryName([IO.Path]::GetFullPath($staging)) -eq $raw -and [IO.Path]::GetFileName($staging) -cmatch '^\.account-backup-[0-9a-f]{32}$') {Remove-Item -LiteralPath $staging -Recurse -Force}
    }
}
$checks
if (@($checks | Where-Object status -ceq 'review').Count) {throw 'Some account observations require review.'}
