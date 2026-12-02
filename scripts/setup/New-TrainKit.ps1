# Build the standalone guest entry points from their shared source files.
param([switch]$FreshA02Only)
$ErrorActionPreference = 'Stop'
$repoRoot = Split-Path (Split-Path $PSScriptRoot -Parent) -Parent
$utf8 = [Text.UTF8Encoding]::new($true, $true)
$stages = [ordered]@{
    Export = 'scripts/collect/Export-PsTrainB03.ps1'
    Check  = 'scripts/validate/Test-PsTrainB03Rules.ps1'
    Pack   = 'scripts/collect/Publish-PsTrainB03Archive.ps1'
}

$common = @(
    [IO.File]::ReadAllText((Join-Path $repoRoot 'scripts/collect/LocalCalculationProfiles.ps1'), $utf8)
    '$trainStages = @{'
    foreach ($stage in $stages.GetEnumerator()) {
        "    $($stage.Key) = {"
        [IO.File]::ReadAllText((Join-Path $repoRoot $stage.Value), $utf8)
        '    }'
    }
    '}'
)
$workflow = [IO.File]::ReadAllText((Join-Path $repoRoot 'scripts/collect/Invoke-TrainRun.ps1'), $utf8)
$batch = [IO.File]::ReadAllText((Join-Path $repoRoot 'scripts/collect/Invoke-CalculationBatch.ps1'), $utf8)
$singleParts = @('param([string]$RunId = ''ps-train-b06'')') + $common + @('& {', $workflow, '} -RunId $RunId -Stages $trainStages', '')
$batchParts = @('param()') + $common + @('$runOne = {', $workflow, '}', '& {', $batch, '} -Runner $runOne -Stages $trainStages', '')

$directory = [IO.Directory]::CreateDirectory((Join-Path $repoRoot 'data/raw/transfer-train'))
function Write-GuestScript($name, $parts) {
    if ($FreshA02Only -and $name -cne 'Run-A02-Fresh.ps1') { return }
    $content = $parts -join [char]10
    $tokens = $null
    $parseErrors = $null
    $null = [System.Management.Automation.Language.Parser]::ParseInput($content, [ref]$tokens, [ref]$parseErrors)
    if ($parseErrors.Count) { throw ($parseErrors -join [Environment]::NewLine) }
    $outputPath = Join-Path $directory.FullName $name
    $tempPath = Join-Path $directory.FullName ([guid]::NewGuid().ToString('N') + '.tmp')
    try {
        [IO.File]::WriteAllText($tempPath, $content, $utf8)
        $hash = (Get-FileHash -LiteralPath $tempPath -Algorithm SHA256).Hash
        if ([IO.File]::Exists($outputPath)) {
            if ((Get-FileHash -LiteralPath $outputPath -Algorithm SHA256).Hash -ne $hash) {
                [IO.File]::Replace($tempPath, $outputPath, [NullString]::Value)
            }
        } else {
            try { [IO.File]::Move($tempPath, $outputPath) }
            catch [IO.IOException] {
                if (![IO.File]::Exists($outputPath) -or (Get-FileHash -LiteralPath $outputPath -Algorithm SHA256).Hash -ne $hash) { throw }
            }
        }
        [pscustomobject]@{ Path = $outputPath; SHA256 = $hash }
    } finally {
        [IO.File]::Delete($tempPath)
    }
}
Write-GuestScript 'Run-Lab.ps1' $singleParts
Write-GuestScript 'Run-Reports.ps1' $batchParts

# Keep case labels and rule expectations tied to the frozen plan. Only the concrete
# object names and interaction methods are local parameters of this train batch.
$accountMethods = 'cmd-create','gui-create','ps-create','cmd-create','gui-create','ps-create','net-list','ps-read','gui-read'
$accountNames = 'Office-4186','Office-7023','Office-3659','Office-5917','Office-2468','Office-8372','labadmin','labadmin','labadmin'
$accountIds = 'acc-train-a01','acc-train-a02','acc-train-a03','acc-train-b01','acc-train-b02','acc-train-b03','acc-train-b04','acc-train-b05','acc-train-b06'
$plan = Get-Content -Raw -Encoding UTF8 -LiteralPath (Join-Path $repoRoot 'data/labels/run-plan-v1.json') | ConvertFrom-Json
$passports = @(for ($i=0; $i -lt $accountIds.Count; $i++) {
    $case = @($plan.main_runs | Where-Object run_id -ceq $accountIds[$i])
    $creates = $accountMethods[$i] -like '*-create'
    if ($case.Count -ne 1 -or $case[0].dataset -cne 'train' -or $case[0].scenario_id -cne 'ACCOUNT-01' -or
        $case[0].expected_target_match.'ACCOUNT-01' -ne $creates -or $case[0].expected_target_match.'PS-01' -or $case[0].expected_target_match.'TASK-01') {
        throw "ACCOUNT-01 passport differs from plan: $($accountIds[$i])"
    }
    [ordered]@{
        run_id=$case[0].run_id; label=$case[0].label; method=$accountMethods[$i]; account_name=$accountNames[$i]
        description=if ($accountIds[$i] -eq 'acc-train-a03') {'Monthly reports'} else {''}
        expected_target_match=$case[0].expected_target_match; rule_source_commit=$plan.rule_source_commit
    }
})
$accountSources = foreach ($file in 'collect/Invoke-AccountObservation.ps1','collect/Export-AccountObservation.ps1','validate/Test-AccountObservation.ps1') {
    [IO.File]::ReadAllText((Join-Path $repoRoot "scripts/$file"), $utf8)
}
$accountWorkflow = [IO.File]::ReadAllText((Join-Path $repoRoot 'scripts/collect/Invoke-AccountTrainBatch.ps1'), $utf8)
function Write-AccountGuestScript([string]$Name, [object[]]$Cases, [switch]$Retry, [switch]$FinalTrain, [switch]$GuiPair, [switch]$A02Only, [switch]$FreshA02) {
    $parts = @(
        'param()'
        $accountSources
        '$accountCases = ConvertFrom-Json -InputObject @'''
        (ConvertTo-Json -InputObject $Cases -Depth 5)
        "'@"
        '& {'
        $accountWorkflow
        if ($FreshA02) { '} -Runs $accountCases -A02Only -FreshA02' }
        elseif ($A02Only) { '} -Runs $accountCases -A02Only' }
        elseif ($GuiPair) { '} -Runs $accountCases -GuiPair' }
        elseif ($FinalTrain) { '} -Runs $accountCases -FinalTrain' }
        elseif ($Retry) { '} -Runs $accountCases -Retry' } else { '} -Runs $accountCases' }
    )
    Write-GuestScript $Name $parts
}
Write-AccountGuestScript -Name 'Run-Accounts.ps1' -Cases $passports
$retryCases = @($passports | Where-Object { $_.run_id -cin 'acc-train-a01','acc-train-a02','acc-train-b06' })
Write-AccountGuestScript -Name 'Run-Accounts-Retry.ps1' -Cases $retryCases -Retry
function Get-NamedAccountCases($Names, [switch]$GuiPair) {
    foreach ($id in $Names.Keys) {
        $old = $passports | Where-Object { $_.run_id -ceq $id }
        $caseCopy = [ordered]@{}
        foreach ($key in $old.Keys) { $caseCopy[$key] = $old[$key] }
        $caseCopy.account_name = $Names[$id]
        if ($GuiPair) {
            $caseCopy.dataset = 'train'
            $caseCopy.gui_input_contract = 'blank-fields-v1'
        }
        $caseCopy
    }
}
$finalNames = [ordered]@{'acc-train-a03'='Office-6417'; 'acc-train-a02'='Office-5174'; 'acc-train-b02'='Office-8345'}
$finalCases = @(Get-NamedAccountCases $finalNames)
Write-AccountGuestScript -Name 'Run-Accounts-FinalTrain.ps1' -Cases $finalCases -FinalTrain
$pairNames = [ordered]@{'acc-train-a02'='Office-4261'; 'acc-train-b02'='Office-7584'}
$pairCases = @(Get-NamedAccountCases $pairNames -GuiPair)
Write-AccountGuestScript -Name 'Run-GuiPair.ps1' -Cases $pairCases -GuiPair
$a02Cases = @(Get-NamedAccountCases ([ordered]@{'acc-train-a02'='Office-6932'}) -GuiPair)
Write-AccountGuestScript -Name 'Run-A02-Only.ps1' -Cases $a02Cases -A02Only
Write-AccountGuestScript -Name 'Run-A02-Fresh.ps1' -Cases $a02Cases -FreshA02
