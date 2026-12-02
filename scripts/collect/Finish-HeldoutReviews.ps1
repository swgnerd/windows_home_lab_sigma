# Coordinates three independent captures. Each archive remains a separate guest artifact.
[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
$lab = 'C:\Lab'
$transfer = Join-Path $lab 'transfer'
$powerShell = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
$freeze = '0347F4E6D19CB67DF518D01A16CA8A4FBD58AE1E8D5FF831FCCF7523B0A98686'
$parent = 'heldout-accounts-e576bfb21561494b915609a876ae776f.zip'
$parentHash = '241D8C9F98690B9E59143B63364A5DCFEDB96ACB62D3F95CE974C52625F4DD24'
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
if ($env:COMPUTERNAME -ine 'WIN-DETECT-LAB' -or $identity.Name -ine 'WIN-DETECT-LAB\labadmin' -or
    !([Security.Principal.WindowsPrincipal]::new($identity)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Open Administrator: Windows PowerShell inside WIN-DETECT-LAB.'
}
$hashes = @{
    'freeze.json' = $freeze
    'Remove-HeldoutAccount24406.ps1' = '535BCF2A51FD414E13F002F7BFCF444866045CEEFA5E350A82F21C84173EC236'
    'Run-AccountTestRecovery.ps1' = '4C5E13C2001891319B0988CB697ED0CF8CB097C9DB883A4BD56354A533DDFD2F'
    'Run-TaskObservationRecovery.ps1' = '182F5AD47939BB0EE5FFAD43A72CABADD7EF7185D53A8AAED49FA8029F7A5B46'
    'Invoke-DesktopB01Retry.ps1' = 'A4257E542F7A1492E0F92CA08066FFAB5E3462A497CEE88839BFEDBE195FDB9F'
}
foreach ($name in $hashes.Keys) {
    if ((Get-FileHash -LiteralPath (Join-Path $lab $name)).Hash -cne $hashes[$name]) { throw "Unexpected file: $name" }
}
$receipts = [IO.Directory]::CreateDirectory((Join-Path $lab 'results\heldout-review-session-01')).FullName
function Confirm-Archive([string]$path) {
    $hash = (Get-FileHash -LiteralPath $path).Hash
    if ($hash -cne [IO.File]::ReadAllText(($path + '.sha256')).Trim().ToUpperInvariant()) { throw "SHA256 differs: $path" }
    return $hash
}
function Invoke-Capture($step, $pattern, [scriptblock]$action) {
    $marker = Join-Path $receipts ($step + '.json')
    try {
        if ([IO.File]::Exists($marker)) {
            $saved = [IO.File]::ReadAllText($marker) | ConvertFrom-Json
            if ($saved.archive -notlike $pattern -or [IO.Path]::GetFileName($saved.archive) -cne $saved.archive -or
                (Confirm-Archive (Join-Path $transfer $saved.archive)) -cne $saved.sha256) { throw 'Saved archive differs.' }
            Write-Host "Already captured: $($saved.archive)"
            return
        }
        $before = @(Get-ChildItem -LiteralPath $transfer -Filter $pattern -File | Select-Object -ExpandProperty Name)
        & $action
        $new = @(Get-ChildItem -LiteralPath $transfer -Filter $pattern -File | Where-Object { $_.Name -notin $before })
        if ($new.Count -ne 1) { throw "Expected one new archive, found $($new.Count)." }
        $hash = Confirm-Archive $new[0].FullName
        $json = @{archive=$new[0].Name; sha256=$hash} | ConvertTo-Json
        $temp = "$marker.$([guid]::NewGuid()).tmp"
        [IO.File]::WriteAllText($temp,$json)
        [IO.File]::Move($temp,$marker)
    } catch { $problems.Add("$step - $($_.Exception.Message)"); Write-Warning $problems[$problems.Count-1] }
}
$problems = [Collections.Generic.List[string]]::new()
Write-Host '1/3 Accounts. At the Guest step, look at Account is disabled. Close the console and type checked, clear, or unknown.'
Invoke-Capture Accounts 'heldout-recovery-*.zip' {
    & $powerShell -NoProfile -ExecutionPolicy RemoteSigned -File (Join-Path $lab 'Remove-HeldoutAccount24406.ps1')
    if ($LASTEXITCODE -ne 0) { throw 'Could not verify removal of the original SID. Accounts paused.' }
    & $powerShell -NoProfile -ExecutionPolicy RemoteSigned -File (Join-Path $lab 'Run-AccountTestRecovery.ps1') -FreezeSHA256 $freeze -SourceArtifact $parent -SourceSHA256 $parentHash -RunIds 'acc-test-a03,acc-test-b03,acc-test-b04,acc-test-b05,acc-test-b06' -AttemptId '0c75197273684ceaa4a5d7d4549f1dbc'
    if ($LASTEXITCODE -ne 0) { throw 'Account collector exited with an error.' }
}
Write-Host '2/3 Task Scheduler. Open the named Report task, copy its full Description, close Task Scheduler and enter that text.'
Invoke-Capture Tasks 'task-observation-test-*.zip' {
    & $powerShell -NoProfile -ExecutionPolicy RemoteSigned -File (Join-Path $lab 'Run-TaskObservationRecovery.ps1')
    if ($LASTEXITCODE -ne 0) { throw 'Task collector exited with an error.' }
}
Write-Host '3/3 Explorer. Read the two document names. Enter one name at each prompt.'
Invoke-Capture Desktop 'workstation-DesktopTestRetry-*.zip' {
    & $powerShell -NoProfile -ExecutionPolicy RemoteSigned -File (Join-Path $lab 'Invoke-DesktopB01Retry.ps1')
    if ($LASTEXITCODE -ne 0) { throw 'Desktop collector exited with an error.' }
}
if ($problems.Count) { throw ($problems -join [Environment]::NewLine) }
Write-Host 'Capture finished. All three archives are ready for verification.'
