[CmdletBinding()]
param([string]$OutputRoot)
$ErrorActionPreference='Stop'
$root=(Get-Item (Join-Path $PSScriptRoot '../..')).FullName
if(!$OutputRoot){$OutputRoot=Join-Path $root 'data/normalized/fixture-checks'}
$dir=[IO.Directory]::CreateDirectory((Join-Path $OutputRoot ([guid]::NewGuid().ToString('N')))).FullName
$exe=Join-Path $root 'vendor/Zircolite-4.7.1-windows-x64/Zircolite.exe'
if((Get-FileHash $exe).Hash -ine '9AEA8D4ABBAAF2698117116FF684E74889F274AFCE7086F87C05E89700973610'){throw 'Different Zircolite build.'}
$cases=@(
    @('ACCOUNT-01','account-01-controls','win_security_user_creation'),
    @('PS-01','ps-01-boundary','proc_creation_win_powershell_base64_encoded_cmd'),
    @('TASK-01','task-01-controls','proc_creation_win_schtasks_creation')
)
$list=@(foreach($case in $cases){
    $folder=[IO.Directory]::CreateDirectory((Join-Path $dir $case[0])).FullName
    $inputPath=Join-Path $root ('tests/fixtures/'+$case[1]+'/events.json')
    $expectedFile=Join-Path $root ('tests/fixtures/'+$case[1]+'/expected.json')
    $rule=Join-Path $root ('rules/windows/upstream/'+$case[2]+'.yml')
    $meta=Get-Content -LiteralPath ($rule -replace '\.yml$','.metadata.json') -Encoding UTF8 -Raw|ConvertFrom-Json
    if((Get-FileHash $rule).Hash -ine $meta.sha256){throw 'Rule digest differs.'}
    $argsList=@('--events',$inputPath,'--json-array-input','--ruleset',$rule)
    if($case[0] -ne 'ACCOUNT-01'){$argsList+=@('-p','sysmon')}
    $argsList+=@('-p','windows-logsources','--no-event-filter','--rule-prefilter','off','--strict',
        '-o',(Join-Path $folder 'matches.json'),'-l',(Join-Path $folder 'execution.log'),'--performance-json',(Join-Path $folder 'performance.json'))
    Push-Location $folder
    try{& $exe @argsList | Out-Null; if($LASTEXITCODE -ne 0){throw "Fixture execution failed for $($case[0])."}}finally{Pop-Location}
    $expected=@(Get-Content -LiteralPath $expectedFile -Raw -Encoding UTF8|ConvertFrom-Json|ForEach-Object {$_})
    $want=@($expected|Where-Object match|ForEach-Object record|Sort-Object)
    $detections=@(Get-Content -LiteralPath (Join-Path $folder 'matches.json') -Raw -Encoding UTF8|ConvertFrom-Json|ForEach-Object {$_})
    $got=@($detections.matches|ForEach-Object EventRecordID|Sort-Object)
    $perf=Get-Content -LiteralPath (Join-Path $folder 'performance.json') -Raw -Encoding UTF8|ConvertFrom-Json
    $compiledSql=[IO.File]::ReadAllText((Join-Path $root ('pipelines/'+$case[0]+'.sql')))
    if($detections.Count -ne 1 -or $detections[0].id -ne $meta.rule_id -or
        $compiledSql -cne $detections[0].sigma[0] -or ($got -join ',') -cne ($want -join ',') -or
        $perf.status -ne 'complete' -or $perf.files[0].events -ne $expected.Count -or
        $perf.files[0].pruned_rules -ne 0 -or @($perf.files[0].rule_errors.PSObject.Properties).Count){throw "Unexpected fixture result: $($case[0])."}
    [pscustomobject]@{rule=$case[0];fixture=('tests/fixtures/'+$case[1]+'/events.json');fixture_sha256=(Get-FileHash $inputPath).Hash
        sql_sha256=(Get-FileHash -LiteralPath (Join-Path $root ('pipelines/'+$case[0]+'.sql'))).Hash
        decoded=$perf.files[0].events;expected_ids=$want;actual_ids=$got;status=$perf.status;rules_pruned=$perf.files[0].pruned_rules}
})
$out=Join-Path $dir 'summary.json'
$list|ConvertTo-Json -Depth 6|Set-Content -LiteralPath $out -Encoding UTF8
$list|Format-Table rule,decoded,actual_ids,status|Out-Host
$out
