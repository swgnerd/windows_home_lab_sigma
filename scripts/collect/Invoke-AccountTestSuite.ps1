# Embedded with Export-AccountObservation by New-AccountTestKit.ps1.
function Get-HeldoutAccountCases {
    $specs = @(
        @('a01','net-ps-create','LabEval4101','','Training inventory'),
        @('a02','gui-create','LabEval4102','Inventory Reviewer','Training inventory review'),
        @('a03','ps-file-create','LabEval4103','Archive Reviewer',''),
        @('b01','net-ps-create','LabEval4201','','Ticket inventory'),
        @('b02','gui-create','LabEval4202','Project Reviewer','Project inventory review'),
        @('b03','ps-file-create','LabEval4203','Training Reviewer',''),
        @('b04','net-user-read','labadmin','',''),
        @('b05','ps-sid-read','labadmin','',''),
        @('b06','gui-read','Guest','','')
    )
    foreach ($item in $specs) {
        [pscustomobject]@{run_id=('acc-test-'+$item[0]); dataset='test'
            label=if ($item[0].StartsWith('a')) { 'attack' } else { 'benign' }
            method=$item[1]; account_name=$item[2]; full_name=$item[3]; description=$item[4]}
    }
}

function Invoke-HeldoutAccountSuite([string]$FreezeSHA256) {
    $ErrorActionPreference='Stop'
    $identity=[Security.Principal.WindowsIdentity]::GetCurrent()
    $principal=[Security.Principal.WindowsPrincipal]::new($identity)
    if ($env:COMPUTERNAME -ine 'WIN-DETECT-LAB' -or $identity.Name -ine 'WIN-DETECT-LAB\labadmin' -or
        !$principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) -or
        $PSVersionTable.PSVersion.ToString(2) -ne '5.1' -or ![Environment]::Is64BitProcess) {
        throw 'Use elevated Windows PowerShell 5.1 x64 as WIN-DETECT-LAB\labadmin.'
    }
    $freeze='C:\Lab\freeze.json'
    if ($FreezeSHA256 -notmatch '^[0-9a-fA-F]{64}$' -or (Get-FileHash -LiteralPath $freeze).Hash -ine $FreezeSHA256) { throw 'Frozen manifest digest differs.' }
    $out=[IO.Directory]::CreateDirectory(('C:\Lab\evidence\account-test-'+$FreezeSHA256.Substring(0,12))).FullName
    $net=Join-Path $env:SystemRoot 'System32\net.exe'
    $ps=Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $mmc=Join-Path $env:SystemRoot 'System32\mmc.exe'
    $snap=Join-Path $env:SystemRoot 'System32\lusrmgr.msc'
    $rows=@()
    function Read-LabName($name) { Get-LocalUser -ErrorAction Stop | Where-Object Name -ieq $name }
    function Save-AccountTestFile($file,$value) {
        $temp=$file+'.'+[guid]::NewGuid().ToString('N')+'.tmp'
        try {
            [IO.File]::WriteAllText($temp,($value|ConvertTo-Json -Depth 9),[Text.UTF8Encoding]::new($true))
            [IO.File]::Move($temp,$file)
        } finally { if ([IO.File]::Exists($temp)) { [IO.File]::Delete($temp) } }
    }
    $lock=[Threading.Mutex]::new($false,'Global\WinDetectLabTrainRun')
    $held=$false
    try {
        try { $held=$lock.WaitOne(0) } catch [Threading.AbandonedMutexException] { $held=$true }
        if (!$held){throw 'Another measurement is active.'}
        foreach ($c in Get-HeldoutAccountCases) {
            $dir=[IO.Directory]::CreateDirectory((Join-Path $out $c.run_id)).FullName
            $actionPath=Join-Path $dir 'action.json'
            $marker=Join-Path $dir 'action-started.json'
            $row=[ordered]@{run_id=$c.run_id; status='review'; detail=''; cleanup=$null}
            $name=$c.account_name
            $create=$c.method.EndsWith('-create')
            Write-Host "[$($rows.Count+1)/9] $($c.run_id)  $name"
            try {
                if (![IO.File]::Exists($actionPath)) {
                    if ([IO.File]::Exists($marker)) { throw 'Interrupted measurement; preserve its marker.' }
                    $before=Read-LabName $name
                    if ($create -and $before) { throw "The planned unique name already exists: $name" }
                    if (!$create -and (!$before -or ($name -ieq 'labadmin' -and $before.SID.Value -ne $identity.User.Value) -or
                        ($name -ieq 'Guest' -and ($before.Enabled -or !$before.SID.Value.EndsWith('-501'))))) { throw "Unexpected control account: $name" }
                    $audit=Get-AccountAuditObservation
                    if (!$audit.success) { throw 'Successful account auditing is required.' }
                    $a=[ordered]@{run_id=$c.run_id; dataset='test'; label=$c.label; method=$c.method; host=$env:COMPUTERNAME; user=$identity.Name
                        actor_sid=$identity.User.Value; freeze_sha256=$FreezeSHA256; account_name=$name; audit_before=$audit
                        parent_pid=$PID; before_exists=[bool]$before; before_sid=$before.SID.Value; before_enabled=$before.Enabled
                        after_exists=$null; after_enabled=$null; after_full_name=$null; after_description=$null; target_sid=$null
                        process_id=$null; image=$null; arguments=@(); action_exit_code=$null; test_script=$null; script_path=$null
                        start_utc=$null; end_utc=$null; after_group_sids=@(); observed_state=$null; stdout=@(); action_success=$false; action_error=$null }
                    $visible=$false
                    switch($c.method) {
                        'net-ps-create' {
                            $a.image=$net
                            # The password goes only to net.exe's hidden interactive prompts.
                            $a.arguments=@('user',$name,'*','/add','/active:no',('/comment:"'+$c.description+'"'))
                            Write-Host 'A separate net.exe window will ask for a lab-only password twice. Type it there and press Enter each time.'
                            $visible=$true
                        }
                        'gui-create' {
                            $a.image=$mmc; $a.arguments=@($snap); $visible=$true
                            Write-Host "Users > New User: $name | Full name: $($c.full_name) | Description: $($c.description)"
                            Write-Host 'Select Account is disabled before Create. Close the dialog and the MMC window afterwards.'
                        }
                        'ps-file-create' {
                            $a.image=$ps
                            $a.script_path=Join-Path $dir 'Create-DisabledFixture.ps1'
                            $a.test_script="New-LocalUser -Name '$name' -FullName '$($c.full_name)' -Disabled -NoPassword -ErrorAction Stop"
                            [IO.File]::WriteAllText($a.script_path,$a.test_script,[Text.UTF8Encoding]::new($true))
                            $a.arguments=@('-NoProfile','-NonInteractive','-ExecutionPolicy','RemoteSigned','-File',$a.script_path)
                        }
                        'net-user-read' { $a.image=$net; $a.arguments=@('user',$name) }
                        'ps-sid-read' {
                            $a.image=$ps; $a.test_script="(Get-LocalUser -SID '$($before.SID.Value)' -ErrorAction Stop).Name"
                            $a.arguments=@('-NoProfile','-NonInteractive','-Command',('"'+$a.test_script+'"'))
                        }
                        'gui-read' {
                            $a.image=$mmc; $a.arguments=@($snap); $visible=$true
                            Write-Host 'Open Users > Guest > Properties and observe Account is disabled. Close both the properties and MMC.'
                        }
                    }
                    Save-AccountTestFile $marker @{run_id=$c.run_id; freeze_sha256=$FreezeSHA256; prepared_utc=[datetime]::UtcNow.ToString('o')}
                    $a.start_utc=[datetime]::UtcNow.ToString('o')
                    try {
                        $argsList=@{FilePath=$a.image; ArgumentList=$a.arguments; PassThru=$true}
                        if (!$visible) {
                            $argsList.WindowStyle='Hidden'
                            $argsList.RedirectStandardOutput=Join-Path $dir 'stdout.txt'
                            $argsList.RedirectStandardError=Join-Path $dir 'stderr.txt'
                        }
                        $p=Start-Process @argsList
                        try { $a.process_id=$p.Id; $null=$p.Handle; $p.WaitForExit(); $a.action_exit_code=$p.ExitCode } finally { $p.Dispose() }
                        $a.end_utc=[datetime]::UtcNow.ToString('o')
                        if ($c.method -eq 'gui-read') { $a.observed_state=([string](Read-Host 'State of the Account is disabled checkbox in Guest properties (checked / clear / unknown)')).Trim() }
                        if (!$visible) { $a.stdout=@(Get-Content -LiteralPath $argsList.RedirectStandardOutput) }
                        $after=Read-LabName $name
                        $a.after_exists=[bool]$after; $a.after_enabled=$after.Enabled; $a.target_sid=$after.SID.Value
                        $a.after_full_name=[string]$after.FullName; $a.after_description=[string]$after.Description
                        if ($a.action_exit_code -ne 0 -or !$after -or $after.Name -ine $name) {throw 'Action exit/name verification failed.'}
                        if ($create) {
                            if ($after.Enabled -or $after.SID.AccountDomainSid.Value -ne $identity.User.AccountDomainSid.Value -or
                                $a.after_description -cne $c.description -or ($c.full_name -and $a.after_full_name -cne $c.full_name)) {throw 'Created account attributes differ.'}
                            $a.after_group_sids=@(foreach ($g in Get-LocalGroup) {
                                if (@(Get-LocalGroupMember -SID $g.SID -ErrorAction Stop | Where-Object { $_.SID.Value -eq $a.target_sid }).Count) { $g.SID.Value }
                            })
                            if (@($a.after_group_sids | Where-Object { $_ -ne 'S-1-5-32-545' }).Count) {throw 'Additional local group found.'}
                        } else {
                            if ($a.before_sid -ne $a.target_sid -or $a.before_enabled -ne $a.after_enabled) {throw 'Read control changed.'}
                            if ($c.method -eq 'gui-read' -and $a.observed_state -ine 'checked') {throw 'Reported GUI observation differs from the control.'}
                            if ($c.method -eq 'net-user-read' -and !(($a.stdout -join ' ') -match '(?i)User name\s+labadmin(?:\s|$)')) {throw 'Net output lacks the control account.'}
                            if ($c.method -eq 'ps-sid-read' -and ($a.stdout.Count -ne 1 -or $a.stdout[0].Trim() -ine $name)) {throw 'SID lookup differs.'}
                        }
                        $a.action_success=$true
                    } catch { $a.action_error=$_.Exception.Message }
                    if (!$a.end_utc) { $a.end_utc=[datetime]::UtcNow.ToString('o') }
                    Save-AccountTestFile $actionPath $a
                }
                $action=Get-Content -LiteralPath $actionPath -Raw -Encoding UTF8 | ConvertFrom-Json
                if ($action.freeze_sha256 -ine $FreezeSHA256 -or $action.run_id -cne $c.run_id -or $action.account_name -cne $name) {throw 'Saved action differs from the frozen passport.'}
                $source=Export-AccountObservation $c $dir
                if (!$action.action_success -or !$source.security_ready -or !$source.sysmon_ready) {throw ("Action/export incomplete. "+$action.action_error+' '+($source.problems -join ' '))}
                if ($create) {
                    $receipt=Join-Path $dir 'cleanup.json'
                    $existing=@(Get-LocalUser | Where-Object { $_.Name -ieq $name -or $_.SID.Value -eq $action.target_sid })
                    if (![IO.File]::Exists($receipt)) {
                        $ev=@($source.security_target_events)
                        if ($action.before_exists -or $existing.Count -ne 1 -or $existing[0].SID.Value -ne $action.target_sid -or
                            $existing[0].Name -ine $name -or $existing[0].Enabled -or $name -notmatch '^LabEval4[12]0[1-3]$' -or
                            $ev.Count -ne 1 -or $ev[0].target_sid -ne $action.target_sid -or $ev[0].target_name -ine $name -or
                            $ev[0].actor_sid -ne $identity.User.Value) {throw 'No unique eligible disabled lab account or 4720 for cleanup.'}
                        Remove-LocalUser -SID $existing[0].SID -Confirm:$false -ErrorAction Stop
                        if (@(Get-LocalUser | Where-Object { $_.Name -ieq $name -or $_.SID.Value -eq $action.target_sid }).Count) {throw 'Cleanup failed.'}
                        Save-AccountTestFile $receipt @{run_id=$c.run_id;name=$name;sid=$action.target_sid;status='removed';utc=[datetime]::UtcNow.ToString('o')}
                    } elseif ($existing.Count) { throw 'An account is present after an earlier cleanup receipt.' }
                    $row.cleanup='removed'
                } else { $row.cleanup='read_only' }
                $row.status='collected'
            } catch { $row.detail=$_.Exception.Message; Write-Warning $row.detail }
            $rows+=[pscustomobject]$row
        }
        $zip=Join-Path 'C:\Lab\transfer' ('heldout-accounts-'+[guid]::NewGuid().ToString('N')+'.zip')
        $summary=Join-Path $out 'summary.json'
        [IO.File]::WriteAllText($summary,(@{dataset='test';freeze_sha256=$FreezeSHA256;runs=$rows}|ConvertTo-Json -Depth 6),[Text.UTF8Encoding]::new($true))
        Add-Type -AssemblyName System.IO.Compression.FileSystem
        [IO.Compression.ZipFile]::CreateFromDirectory($out,$zip)
        $hash=(Get-FileHash -LiteralPath $zip).Hash
        [IO.File]::WriteAllText(($zip+'.sha256'),$hash,[Text.Encoding]::ASCII)
        $rows | Format-Table run_id,status,cleanup,detail -AutoSize -Wrap | Out-Host
        Write-Host "Archive: $zip"; Write-Host "SHA256: $hash"
    } finally {if ($held){$lock.ReleaseMutex()}; $lock.Dispose()}
}
