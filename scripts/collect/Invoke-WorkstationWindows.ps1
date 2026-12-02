# Portable guest capture for the preregistered workstation and PowerShell cases.
[CmdletBinding()]
param(
    [ValidateSet('DesktopTrain','DesktopTrainRetry','DesktopTest','PowerShellTest')][string]$Group='DesktopTrain',
    [string]$FreezeSHA256
)
$ErrorActionPreference = 'Stop'
if($MyInvocation.MyCommand.Name -ieq 'Record-NotepadRetry.ps1'){$Group='DesktopTrainRetry'}
$lab = 'C:\Lab'
$actor = [Security.Principal.WindowsIdentity]::GetCurrent()
if ($env:COMPUTERNAME -ine 'WIN-DETECT-LAB' -or $actor.Name -ine 'WIN-DETECT-LAB\labadmin' -or
    $PSVersionTable.PSVersion.ToString(2) -ne '5.1' -or ![Environment]::Is64BitProcess -or
    !([Security.Principal.WindowsPrincipal]::new($actor)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Use administrator Windows PowerShell 5.1 x64 under WIN-DETECT-LAB\labadmin.'
}
$dataset = if ($Group -in 'DesktopTrain','DesktopTrainRetry') {'train'} else {'test'}
if ($dataset -eq 'test') {
    if ($FreezeSHA256 -notmatch '^[0-9a-f]{64}$' -or (Get-FileHash -LiteralPath (Join-Path $lab 'freeze.json')).Hash -ine $FreezeSHA256) {
        throw 'Supply the frozen host SHA-256 for C:\Lab\freeze.json before test collection.'
    }
}
$sys = Join-Path $env:SystemRoot 'System32'
$fixture = Join-Path $lab ('WorkstationInputs\' + $dataset)
$pslog = 'Microsoft-Windows-PowerShell/Operational'
$syslog = 'Microsoft-Windows-Sysmon/Operational'

function New-FixedFile([string]$path,[string]$content) {
    $bytes = [Text.Encoding]::UTF8.GetBytes($content)
    if ([IO.File]::Exists($path)) {
        if ([Convert]::ToBase64String([IO.File]::ReadAllBytes($path)) -cne [Convert]::ToBase64String($bytes)) {
            throw "A prepared file differs: $path"
        }
    } else {
        $stream = [IO.File]::Open($path,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write)
        try { $stream.Write($bytes,0,$bytes.Length) } finally { $stream.Dispose() }
    }
}
function Save-Json($path,$value) {
    $tmp = "$path.$([guid]::NewGuid().ToString('N')).tmp"
    try {
        [IO.File]::WriteAllText($tmp,($value | ConvertTo-Json -Depth 9),[Text.UTF8Encoding]::new($true))
        [IO.File]::Move($tmp,$path)
    } finally { if ([IO.File]::Exists($tmp)){[IO.File]::Delete($tmp)} }
}
function Read-Events($filter) {
    try { Get-WinEvent @filter -ErrorAction Stop }
    catch { if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') {throw} }
}
function Get-Fields($event) {
    $fields=@{}
    foreach ($node in ([xml]$event.ToXml()).Event.EventData.Data) { $fields[$node.GetAttribute('Name')] = $node.InnerText }
    $fields
}
function Get-Audit {
    $guid='{0CCE9235-69AE-11D9-BED3-505054503030}'
    $rows=@(& "$sys\auditpol.exe" /get "/subcategory:$guid" /r)
    if ($LASTEXITCODE -ne 0 -or !@($rows | Where-Object {$_ -like "*$guid*" -and $_ -match '\bSuccess\b'}).Count) {throw 'User Account Management success auditing unavailable.'}
    [pscustomobject]@{utc=[datetime]::UtcNow.ToString('o');rows=$rows}
}
function New-Case($id,$mode,$inputText,[string[]]$output) {
    [pscustomobject]@{run_id=$id;mode=$mode;input_text=$inputText;expected=$output;dataset=$dataset;label=if($id -match '-a0[1-3]$'){'attack'}else{'benign'}}
}
function Get-Cases {
    switch ($Group) {
        {$_ -in 'DesktopTrain','DesktopTrainRetry'} {
            $notebook=Join-Path $fixture 'Warehouse.txt'
            New-FixedFile $notebook "North shelf 17`r`nInventory note"
            New-Case desk-train-b01 notepad $notebook 'North shelf 17'
            if($Group -eq 'DesktopTrain'){New-Case desk-train-b02 hostname '' 'WIN-DETECT-LAB'}
        }
        DesktopTest {
            $dir=[IO.Directory]::CreateDirectory((Join-Path $fixture 'ReadingRoom')).FullName
            New-FixedFile (Join-Path $dir 'Maple.txt') 'Maple'
            New-FixedFile (Join-Path $dir 'River.txt') 'River'
            if ((@(Get-ChildItem -LiteralPath $dir -Force | Sort-Object Name | ForEach-Object Name) -join ',') -cne 'Maple.txt,River.txt') {throw 'Unexpected content in prepared folder.'}
            New-Case desk-test-b01 explorer $dir @('Maple','River')
            New-Case desk-test-b02 whoami '' 'WIN-DETECT-LAB\labadmin'
        }
        PowerShellTest {
            New-Case ps-test-a01 encoded '$first = [datetime]::new(2025,2,1); ([datetime]::new(2025,2,12) - $first).Days' '11'
            New-Case ps-test-a02 encoded '$path = ''C:\Reports\Winter.txt''; [IO.Path]::GetFileName($path)' 'Winter.txt'
            New-Case ps-test-a03 encoded '$word = ''cabinet''; $word.Length' '7'
            New-Case ps-test-b01 encoded '$first = [datetime]::new(2025,3,2); ([datetime]::new(2025,3,17) - $first).Days' '15'
            New-Case ps-test-b02 encoded '$path = ''C:\Reports\Autumn.txt''; [IO.Path]::GetFileName($path)' 'Autumn.txt'
            New-Case ps-test-b03 plain "[IO.Path]::GetFileName('C:\Notes\Harbor.txt')" 'Harbor.txt'
            New-Case ps-test-b04 plain "'Driftwood'.Length" '9'
            $list=Join-Path $fixture 'InventoryList.txt'
            New-FixedFile $list "C:\Notes\January.txt`r`nC:\Notes\June.txt"
            New-Case ps-test-b05 file "Get-Content -LiteralPath '$list' | ForEach-Object { [IO.Path]::GetFileName(`$_) }" @('January.txt','June.txt')
            $size=Join-Path $fixture 'Quarter.txt'
            New-FixedFile $size 'Quarterly ledger'
            New-Case ps-test-b06 file "(Get-Item -LiteralPath '$size').Length" '16'
        }
    }
}
function Save-Window($run,$action,$dir) {
    $start=[datetimeoffset]::Parse($action.start_utc).UtcDateTime
    $end=[datetimeoffset]::Parse($action.end_utc).UtcDateTime
    $from=$start.AddSeconds(-1)
    $to=$end.AddSeconds(2)
    $remaining=($to.AddSeconds(1)-[datetime]::UtcNow).TotalMilliseconds
    if($remaining -gt 0){Start-Sleep -Milliseconds ([int][Math]::Ceiling($remaining))}
    $range="TimeCreated[@SystemTime >= '$($from.ToString('o'))' and @SystemTime <= '$($to.ToString('o'))']"
    $export=[IO.Directory]::CreateDirectory((Join-Path $dir 'export')).FullName
    function Export-WindowFile($channel,$filename,$predicate) {
        $path=Join-Path $export $filename
        & "$sys\wevtutil.exe" epl $channel $path "/q:*[System[$predicate]]"
        if ($LASTEXITCODE -ne 0 -or ![IO.File]::Exists($path)){throw "Cannot export $channel."}
        $path
    }
    foreach($channel in 'Security',$syslog){
        $oldest=Read-Events @{LogName=$channel;Oldest=$true;MaxEvents=1}
        if(!$oldest -or $oldest.TimeCreated.ToUniversalTime() -gt $start){throw "Log retention does not cover $channel."}
    }
    $security=Export-WindowFile Security 'security.evtx' $range
    $syspath=Export-WindowFile $syslog 'sysmon.evtx' $range
    $refId=$null
    if(!@(Read-Events @{Path=$security;FilterXPath='*[System[EventID=4720]]';MaxEvents=1}).Count){
        $ref=Read-Events @{LogName='Security';FilterXPath="*[System[EventID=4720 and Provider[@Name='Microsoft-Windows-Security-Auditing'] and TimeCreated[@SystemTime < '$($from.ToString('o'))']]]";MaxEvents=1}
        if(!$ref){throw 'No earlier 4720 reference for a quiet Security input.'}
        $refId=[long]$ref.RecordId
        $null=Export-WindowFile Security 'security-with-reference.evtx' "($range) or (EventID=4720 and EventRecordID=$refId)"
    }
    $targets=@(foreach($ev in (Read-Events @{Path=$syspath;FilterXPath='*[System[EventID=1]]'})){
        $fields=Get-Fields $ev
        if($ev.MachineName -ine $action.host -or $ev.ProviderName -ine 'Microsoft-Windows-Sysmon' -or $ev.LogName -ine $syslog){throw 'Unexpected Sysmon source.'}
        if([long]$fields.ProcessId -ne $action.process_id -or [long]$fields.ParentProcessId -ne $action.parent_pid -or $fields.User -ine $action.user){continue}
        $ts=[datetimeoffset]::Parse($fields.UtcTime,[Globalization.CultureInfo]::InvariantCulture,[Globalization.DateTimeStyles]::AssumeUniversal).UtcDateTime
        if($ts -lt $start.AddMilliseconds(-1) -or $ts -gt $end -or
            [IO.Path]::GetFileName($fields.Image) -ine [IO.Path]::GetFileName($action.image) -or !$fields.ProcessGuid){continue}
        if($action.cli_needle -and $fields.CommandLine.IndexOf($action.cli_needle,[StringComparison]::Ordinal) -lt 0){continue}
        [pscustomobject]@{record_id=[long]$ev.RecordId;process_guid=$fields.ProcessGuid;image=$fields.Image;command_line=$fields.CommandLine}
    })
    if($targets.Count -ne 1){throw "Expected one process linked by PID, parent, UTC, user, image and arguments. Found $($targets.Count)."}
    $traceIds=@()
    if($run.mode -in 'encoded','plain','file'){
        $pspath=Export-WindowFile $pslog 'powershell.evtx' $range
        $traceIds=@(foreach($ev in (Read-Events @{Path=$pspath;FilterXPath='*[System[EventID=4104]]'})){
            $ts=$ev.TimeCreated.ToUniversalTime()
            if($ev.LogName -ieq $pslog -and $ev.MachineName -ieq $action.host -and $ev.ProviderName -ieq 'Microsoft-Windows-PowerShell' -and
               $ev.ProcessId -eq $action.process_id -and $ts -ge $start -and $ts -le $end -and (Get-Fields $ev).ScriptBlockText.Trim() -ceq $run.input_text.Trim()){[long]$ev.RecordId}
        })
        if(!$traceIds.Count){throw 'No PowerShell 4104 corroborating the fixed script body.'}
    }
    $after=Get-Audit
    $hashes=[ordered]@{}
    foreach($f in Get-ChildItem -LiteralPath $export -File){$hashes[$f.Name]=(Get-FileHash -LiteralPath $f.FullName).Hash}
    Save-Json (Join-Path $export 'source.json') ([ordered]@{
        run_id=$run.run_id;dataset=$dataset;target=$targets[0];reference_id=$refId;supporting_4104_ids=$traceIds
        start_utc=$action.start_utc;end_utc=$action.end_utc;window_start_utc=$from.ToString('o');window_end_utc=$to.ToString('o')
        audit_after=$after;action_sha256=(Get-FileHash -LiteralPath (Join-Path $dir 'action.json')).Hash;file_hashes=$hashes
    })
}
function Invoke-Case($run,$dir){
    $file=$null
    $needle=''
    $argsText=''
    $expected=@($run.expected)
    $gui=$run.mode -in 'notepad','explorer'
    switch($run.mode){
        encoded { $image=Join-Path $PSHOME 'powershell.exe'; $needle=[Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($run.input_text)); $argsText="-NoProfile -NonInteractive -EncodedCommand $needle" }
        plain { $image=Join-Path $PSHOME 'powershell.exe'; $needle=$run.input_text; $argsText='-NoProfile -NonInteractive -Command "'+$needle+'"' }
        file {
            $image=Join-Path $PSHOME 'powershell.exe'
            $name=if($run.run_id -eq 'ps-test-b05'){'ListNames.ps1'}else{'CountBytes.ps1'}
            $file=Join-Path $fixture $name; New-FixedFile $file $run.input_text
            $needle=$file; $argsText='-NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File "'+$file+'"'
        }
        hostname {$image=Join-Path $sys 'hostname.exe'}
        whoami {$image=Join-Path $sys 'whoami.exe'}
        notepad {$image=Join-Path $sys 'notepad.exe';$needle=$run.input_text;$argsText='"'+$needle+'"'}
        explorer {$image=Join-Path $env:SystemRoot 'explorer.exe';$needle=$run.input_text;$argsText='/n,"'+$needle+'"'}
    }
    Save-Json (Join-Path $dir 'passport.json') $run
    $notepadBefore=@()
    if($run.mode -eq 'notepad') {
        $notepadBefore=@(Get-Process -Name Notepad -ErrorAction SilentlyContinue | ForEach-Object Id)
    }
    if($gui) {
        if($run.mode -eq 'notepad'){Write-Host 'The measurement opens Warehouse.txt. If Notepad already has other documents, select the Warehouse.txt tab.'}
        else {Write-Host 'Close any previous Explorer window for this folder. The next window opens the folder.'}
        if($Group -ne 'DesktopTrainRetry'){$null=Read-Host 'Press Enter when ready'}
    }
    $audit=Get-Audit
    $start=[datetime]::UtcNow
    $argsStart=@{FilePath=$image;PassThru=$true}
    if($argsText){$argsStart.ArgumentList=$argsText}
    if(!$gui) {
        $argsStart.WindowStyle='Hidden'
        $argsStart.RedirectStandardOutput=Join-Path $dir 'stdout.txt'
        $argsStart.RedirectStandardError=Join-Path $dir 'stderr.txt'
    }
    $p=Start-Process @argsStart
    $processId=$p.Id
    $code=$null
    if($gui){
        if($run.mode -eq 'notepad'){
            do {
                $answer=Read-Host 'Read the FIRST line of Warehouse.txt in Notepad. Return to this PowerShell window and type that line (or ? to end this attempt)'
                if($null -eq $answer){throw 'No interactive input available.'}
                if([string]::IsNullOrWhiteSpace($answer)){Write-Host 'An answer is required. Switch to the Warehouse.txt tab and read the first line.'}
            } while([string]::IsNullOrWhiteSpace($answer))
            $observed=@($answer.Trim())
        }
        else {
            $answer=Read-Host 'Read the two document names in Explorer. Enter their names here separated by a comma'
            $observed=@($answer -split ',' | ForEach-Object {($_.Trim() -replace '\.txt$','')} | Sort-Object)
        }
        $end=[datetime]::UtcNow
        Write-Host 'You may now close that document or folder window.'
    } else {
        $null=$p.Handle; $p.WaitForExit(); $code=$p.ExitCode; $end=[datetime]::UtcNow
        $observed=@([IO.File]::ReadAllLines($argsStart.RedirectStandardOutput))
    }
    $p.Dispose()
    $success=(($observed -join [char]10) -ieq ($expected -join [char]10)) -and ($gui -or $code -eq 0)
    $action=[pscustomobject]@{
        run_id=$run.run_id;dataset=$dataset;label=$run.label;method=$run.mode;host=$env:COMPUTERNAME;user=$actor.Name;actor_sid=$actor.User.Value
        image=$image;arguments=$argsText;cli_needle=$needle;process_id=$processId;parent_pid=$PID
        start_utc=$start.ToString('o');end_utc=$end.ToString('o');stdout=$observed;expected=$expected;action_exit_code=$code
        action_success=[bool]$success;audit_before=$audit;operator_observation=$gui;notepad_processes_before=$notepadBefore
        script_sha256=if($file){(Get-FileHash -LiteralPath $file).Hash}else{$null}
    }
    Save-Json (Join-Path $dir 'action.json') $action
    if(!$success){throw 'The observed output differs from the prepared case.'}
    Save-Window $run $action $dir
}
$mutex=[Threading.Mutex]::new($false,'Global\WinDetectLabTrainRun')
$held=$false
try{
    try{$held=$mutex.WaitOne(0)}catch [Threading.AbandonedMutexException]{$held=$true}
    if(!$held){throw 'Another measurement is active.'}
    foreach($channel in @('Security',$syslog,$pslog)){if(!(Get-WinEvent -ListLog $channel).IsEnabled){throw "Disabled channel $channel."}}
    $null=[IO.Directory]::CreateDirectory($fixture)
    $cases=@(Get-Cases)
    $batchId=[guid]::NewGuid().ToString('N')
    $capture=[IO.Directory]::CreateDirectory((Join-Path $lab "evidence\workstation-$batchId")).FullName
    $rows=@(foreach($run in $cases) {
        Write-Host "Collecting $($run.run_id)"
        $dir=[IO.Directory]::CreateDirectory((Join-Path $capture $run.run_id)).FullName
        try {Invoke-Case $run $dir; $status='captured';$reason=''}
        catch {$status='review';$reason=$_.Exception.Message;Write-Warning "$($run.run_id): $reason"}
        [pscustomobject]@{run_id=$run.run_id;status=$status;reason=$reason}
    })
    $runSummary=[pscustomobject]@{batch_id=$batchId;dataset=$dataset;group=$Group;freeze_sha256=$FreezeSHA256;rows=$rows}
    if($Group -eq 'DesktopTrainRetry'){
        $runSummary | Add-Member -NotePropertyName attempt_number -NotePropertyValue 2
        $runSummary | Add-Member -NotePropertyName parent_batch_id -NotePropertyValue '49ef67f7f5ab48b08496af469a876a74'
        $runSummary | Add-Member -NotePropertyName parent_archive_sha256 -NotePropertyValue '06BDCC8DF16E7FCB0F0969168E48291C6974220A36D3662EC5A1B556C9E07AC3'
    }
    Save-Json (Join-Path $capture 'summary.json') $runSummary
    $transfer=[IO.Directory]::CreateDirectory((Join-Path $lab 'transfer')).FullName
    $zip=Join-Path $transfer ("workstation-$Group-$batchId.zip")
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    [IO.Compression.ZipFile]::CreateFromDirectory($capture,$zip)
    $digest=(Get-FileHash -LiteralPath $zip).Hash
    [IO.File]::WriteAllText(($zip+'.sha256'),$digest+[Environment]::NewLine,[Text.Encoding]::ASCII)
    $rows|Format-Table -Wrap -AutoSize|Out-Host
    Write-Host "Archive: $zip"
    Write-Host "SHA256: $digest"
} finally {if($held){$mutex.ReleaseMutex()};$mutex.Dispose()}
