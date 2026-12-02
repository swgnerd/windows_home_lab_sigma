# Run this file in the lab guest. It writes one archive for its requested split.
[CmdletBinding()]
param([Parameter(Mandatory)][ValidateSet('train','test')][string]$Phase,
      [ValidatePattern('^[0-9a-fA-F]{64}$')][string]$FreezeSHA256)
$ErrorActionPreference = 'Stop'
$actor = [Security.Principal.WindowsIdentity]::GetCurrent()
if ($env:COMPUTERNAME -ine 'WIN-DETECT-LAB' -or $actor.Name -ine 'WIN-DETECT-LAB\labadmin' -or
    $PSVersionTable.PSVersion.ToString(2) -ne '5.1' -or ![Environment]::Is64BitProcess -or
    !([Security.Principal.WindowsPrincipal]::new($actor)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run Windows PowerShell 5.1 x64 as administrator under WIN-DETECT-LAB\labadmin.'
}
$lab = 'C:\Lab'
if ($Phase -eq 'test') {
    $freezeDigest = (Get-FileHash -LiteralPath (Join-Path $lab 'freeze.json') -Algorithm SHA256).Hash
    if (!$FreezeSHA256 -or $freezeDigest -ine $FreezeSHA256) { throw 'The supplied freeze digest differs.' }
}
$sys = Join-Path $env:WINDIR 'System32'
$ps = Join-Path $sys 'WindowsPowerShell\v1.0\powershell.exe'
$schtasks = Join-Path $sys 'schtasks.exe'
$sysmon = 'Microsoft-Windows-Sysmon/Operational'
$channels = [ordered]@{'sysmon.evtx'=$sysmon;'security.evtx'='Security';'powershell.evtx'='Microsoft-Windows-PowerShell/Operational'}
$encoding = [Text.UTF8Encoding]::new($false)
$batch = [guid]::NewGuid().ToString('N')
$root = Join-Path $lab ("evidence\task-series-$Phase-$batch")
$work = Join-Path $lab ("work\" + $batch)
$transfer = Join-Path $lab 'transfer'
$cases = @('a01','a02','a03','b01','b02','b03','b04','b05','b06')
if ($Phase -eq 'train') { $cases += 'boundary-01' }
function Save-Json($path,$value) {
    [IO.File]::WriteAllText($path,($value | ConvertTo-Json -Depth 8),$encoding)
}
function Get-LabTask($name) {
    @(Get-ScheduledTask -ErrorAction Stop | Where-Object { $_.TaskPath -eq '\' -and $_.TaskName -ceq $name })
}
function New-Definition($name,$tag,$style) {
    $more = ''
    if ($style -eq 'T2') { $more = '<ExecutionTimeLimit>PT1M</ExecutionTimeLimit>' }
    if ($style -eq 'H1') { $more = '<AllowHardTerminate>false</AllowHardTerminate>' }
    $action = "<Exec><Command>$sys\cmd.exe</Command><Arguments>/d /c echo WORKSTATION-REPORT</Arguments></Exec>"
    if ($style -eq 'H2') {
        $action += "<Exec><Command>$sys\cmd.exe</Command><Arguments>/d /c echo REPORT-END</Arguments></Exec>"
    }
    $desc = if ($style -eq 'H1') { "Workstation maintenance $tag" } else { "Workstation report $tag" }
    $xml = @"
<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
<RegistrationInfo><Description>$desc</Description></RegistrationInfo>
<Principals><Principal id="Owner"><UserId>$($actor.User.Value)</UserId><LogonType>InteractiveToken</LogonType><RunLevel>LeastPrivilege</RunLevel></Principal></Principals>
<Settings><AllowStartOnDemand>false</AllowStartOnDemand><Enabled>false</Enabled>$more</Settings>
<Actions Context="Owner">$action</Actions></Task>
"@
    $file = Join-Path $work ($name+'.xml')
    [IO.File]::WriteAllText($file,$xml,[Text.Encoding]::Unicode)
    [pscustomobject]@{Name=$name;Desc=$desc;File=$file;Style=$style}
}
function Confirm-LabTask($def) {
    $found = @(Get-LabTask $def.Name)
    if ($found.Count -ne 1 -or $found[0].Description -cne $def.Desc -or
        [string]$found[0].State -ne 'Disabled' -or $found[0].Settings.AllowDemandStart -ne $false -or
        @($found[0].Triggers | Where-Object {$_}).Count) { throw "Unexpected task state or identity: $($def.Name)" }
    [string]$found[0].State
}
function Clear-LabTask($def) {
    $found = @(Get-LabTask $def.Name)
    if ($found.Count) {
        $null = Confirm-LabTask $def
        Unregister-ScheduledTask -TaskPath '\' -TaskName $def.Name -Confirm:$false -ErrorAction Stop
        if (@(Get-LabTask $def.Name).Count) { throw "Cleanup failed: $($def.Name)" }
    }
}
function Export-Native($channel,$file,$query) {
    & wevtutil.exe epl $channel $file "/q:$query"
    if ($LASTEXITCODE -ne 0) { throw "Event export failed: $channel" }
}
function New-TaskDef($style) {
    $token = [guid]::NewGuid().ToString('N')
    $name = 'Report-'+$token.Substring(0,8)
    if (@(Get-LabTask $name).Count) { throw "Name collision: $name" }
    New-Definition $name ($token.Substring(8,8)) $style
}
$mutex = [Threading.Mutex]::new($false,'Global\WinDetectLabTrainRun')
$locked = $false
$control = $null
$rows = @()
try {
    try { $locked = $mutex.WaitOne(0) } catch [Threading.AbandonedMutexException] { $locked = $true }
    if (!$locked) { throw 'Another measurement is active.' }
    foreach ($ch in $channels.Values) { if (!(Get-WinEvent -ListLog $ch).IsEnabled) { throw "Log disabled: $ch" } }
    foreach ($path in $root,$work,$transfer) { $null=[IO.Directory]::CreateDirectory($path) }
    # Preparation happens outside all action windows. Pull a prior positive for ACCOUNT-01's event census.
    $reference = Get-WinEvent -FilterHashtable @{LogName='Security';Id=4720} -MaxEvents 1 -ErrorAction Stop
    $controlStyle = if ($Phase -eq 'train') { 'T1' } else { 'H1' }
    $control = New-TaskDef $controlStyle
    $null = Register-ScheduledTask -TaskName $control.Name -TaskPath '\' -Xml ([IO.File]::ReadAllText($control.File)) -ErrorAction Stop
    $null = Confirm-LabTask $control
    foreach ($code in $cases) {
        $id = "task-$Phase-$code"
        Write-Host "[$($rows.Count+1)/$($cases.Count)] $id"
        $dir = [IO.Directory]::CreateDirectory((Join-Path $root $id)).FullName
        $export = [IO.Directory]::CreateDirectory((Join-Path $dir 'export')).FullName
        $create = $code -in 'a01','a02','a03','b01','b02','boundary-01'
        $def = $control
        $rec = [ordered]@{run_id=$id; dataset=$Phase; host=$env:COMPUTERNAME; user=$actor.Name; actor_sid=$actor.User.Value;
            label=if($code.StartsWith('a')){'attack'}else{'benign'}; parent_pid=$PID; action_success=$false; cleanup='pending'; error=$null}
        try {
            if ($create) {
                $style = if ($Phase -eq 'train') { if ($code -in 'a02','b02') {'T2'} else {'T1'} }
                         else { if ($code -in 'a02','b02','a03') {'H2'} else {'H1'} }
                $def = New-TaskDef $style
            }
            $name = $def.Name
            $rec.task_name = $name; $rec.description = $def.Desc; $rec.template = $def.Style
            Copy-Item -LiteralPath $def.File -Destination (Join-Path $dir 'definition.xml')
            $rec.before_exists = @(Get-LabTask $name).Count -eq 1
            if ($rec.before_exists -eq $create) { throw 'Unexpected starting task state.' }
            $image = $schtasks
            $cli = "/Create /TN \$name /XML $($def.File)"
            $rec.mode = 'direct'
            $expected = $name
            if ($code -in 'a02','b02') { $image = Join-Path $sys 'cmd.exe'; $cli = "/d /c schtasks.exe $cli"; $rec.mode = 'cmd' }
            if ($code -eq 'a03') {
                $image = $ps; $wrapper = Join-Path $work ($name+'.ps1')
                $body = "& '$schtasks' /Create /TN '\$name' /XML '$($def.File)'" + [Environment]::NewLine + 'exit $LASTEXITCODE'
                [IO.File]::WriteAllText($wrapper,$body,$encoding)
                Copy-Item -LiteralPath $wrapper -Destination (Join-Path $dir 'action-script.ps1')
                $rec.script_sha256 = (Get-FileHash $wrapper).Hash
                if ($rec.script_sha256 -ne (Get-FileHash (Join-Path $dir 'action-script.ps1')).Hash) {throw 'Script copy differs.'}
                $cli = "-NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File $wrapper"; $rec.mode='file'
            }
            if ($code -eq 'boundary-01') {
                $image=$ps; $cli = "-NoProfile -NonInteractive -Command `"`$ErrorActionPreference='Stop';Register-ScheduledTask -TaskName '$name' -TaskPath '\' -Xml ([IO.File]::ReadAllText('$($def.File)')) | Out-Null`""
                $rec.mode='boundary'
            }
            if ($code -eq 'b03') {
                $format = if($Phase -eq 'train'){'LIST'}else{'CSV'}
                $cli="/Query /TN \$name /FO $format /V"
            }
            if ($code -eq 'b04') {
                if($Phase -eq 'train'){ $cli='/Query /FO TABLE /V' }else{ $cli="/Query /TN \$name /XML"; $expected=$def.Desc }
            }
            if ($code -eq 'b05') {
                $image=$ps; $rec.mode='inspect'
                if($Phase -eq 'train'){
                    $cli="-NoProfile -NonInteractive -Command `"`$t=Get-ScheduledTask -TaskPath '\' -TaskName '$name' -ErrorAction Stop;Write-Output (`$t.TaskName+'|'+[string]`$t.State)`""
                    $expected="$name|Disabled"
                }else{
                    $info=Get-ScheduledTaskInfo -TaskName $name -TaskPath '\' -ErrorAction Stop
                    $expected="$($info.LastTaskResult)|$($info.LastRunTime.Ticks)"
                    $cli="-NoProfile -NonInteractive -Command `"`$t=Get-ScheduledTaskInfo -TaskPath '\' -TaskName '$name' -ErrorAction Stop;Write-Output ([string]`$t.LastTaskResult+'|'+[string]`$t.LastRunTime.Ticks)`""
                }
            }
            if ($code -eq 'b06') {
                $image=Join-Path $sys 'mmc.exe'; $cli=Join-Path $sys 'taskschd.msc'; $rec.mode='gui'
                if($Phase -eq 'train'){
                    Write-Host "In Task Scheduler Library find $name. Read its State, close the console, then enter the state shown."
                    $expected='Disabled'
                }else{
                    Write-Host "In Task Scheduler Library open Properties of $name. Read its description, close Properties and the console, then enter the description shown."
                    $expected=$def.Desc
                }
            }
            $rec.image=$image; $rec.command_arguments=$cli; $rec.expected_observation=$expected
            $launch=@{FilePath=$image; ArgumentList=$cli; PassThru=$true; WorkingDirectory=$sys}
            if($rec.mode -ne 'gui'){
                $launch.WindowStyle='Hidden'
                $launch.RedirectStandardOutput=Join-Path $dir 'stdout.txt'
                $launch.RedirectStandardError=Join-Path $dir 'stderr.txt'
            }
            Save-Json (Join-Path $dir 'passport.json') $rec
            $start=[datetime]::UtcNow
            $rec.start_utc=$start.ToString('o')
            $p=Start-Process @launch
            $null=$p.Handle; $rec.process_id=$p.Id
            $p.WaitForExit(); $rec.action_exit_code=$p.ExitCode; $p.Dispose()
            $end=[datetime]::UtcNow
            $rec.end_utc=$end.ToString('o')
            Start-Sleep -Milliseconds 1300
            $window="TimeCreated[@SystemTime >= '$($rec.start_utc)' and @SystemTime <= '$($rec.end_utc)']"
            foreach ($filename in $channels.Keys) { Export-Native $channels[$filename] (Join-Path $export $filename) "*[System[$window]]" }
            $rec.reference_id=[long]$reference.RecordId
            Export-Native 'Security' (Join-Path $export 'security-with-reference.evtx') "*[System[$window or (EventID=4720 and EventRecordID=$($rec.reference_id))]]"
            $rec.task_state=Confirm-LabTask $def
            if ($rec.action_exit_code -ne 0) {throw "Action exit $($rec.action_exit_code)"}
            if ($rec.mode -eq 'gui') {
                $rec.observed=(Read-Host 'Enter the observed value').Trim()
                if (![string]::Equals($rec.observed,$expected,[StringComparison]::OrdinalIgnoreCase)){throw 'GUI observation differs.'}
            } elseif (!$create) {
                $file=Join-Path $dir 'stdout.txt'
                $bytes=[IO.File]::ReadAllBytes($file)
                # XML from schtasks can be UTF-16 without a byte order mark.
                $out=if($bytes.Length -gt 2 -and ($bytes[1] -eq 0 -or $bytes[0] -eq 255)){[Text.Encoding]::Unicode.GetString($bytes)}else{[IO.File]::ReadAllText($file)}
                if($out.IndexOf($expected,[StringComparison]::OrdinalIgnoreCase) -lt 0){throw 'Expected value missing from command output.'}
            }
            $rec.action_success=$true
        } catch { $rec.error=$_.Exception.Message; Write-Warning "$id $($rec.error)" }
        finally {
            if ($create -and $def -ne $control) {
                try { Clear-LabTask $def; $rec.cleanup='removed_or_absent' }
                catch { $rec.cleanup='review'; $rec.cleanup_error=$_.Exception.Message }
            }else{ $rec.cleanup='read_only' }
            Save-Json (Join-Path $dir 'action.json') $rec
            $rows += [pscustomobject]@{run_id=$id;action_success=$rec.action_success;cleanup=$rec.cleanup;error=$rec.error}
        }
    }
} finally {
    try {
        if($control){ Clear-LabTask $control }
    } finally {
        try{
            if($rows.Count) {
                Save-Json (Join-Path $root 'summary.json') ([ordered]@{batch_id=$batch;dataset=$Phase;freeze_sha256=$freezeDigest;runs=$rows})
                $zip=Join-Path $transfer "task-series-$Phase-$batch.zip"
                Add-Type -AssemblyName System.IO.Compression.FileSystem
                [IO.Compression.ZipFile]::CreateFromDirectory($root,($zip+'.partial'))
                [IO.File]::Move(($zip+'.partial'),$zip)
                $digest=(Get-FileHash $zip).Hash
                [IO.File]::WriteAllText(($zip+'.sha256'),$digest,[Text.Encoding]::ASCII)
                $rows | Format-Table -AutoSize | Out-Host
                Write-Host "Archive: $zip"; Write-Host "SHA256: $digest"
            }
        } finally {if($locked){$mutex.ReleaseMutex()};$mutex.Dispose()}
    }
}
