# T1136.001, bc8be0ac-475c-4fbf-9b1d-9fffd77afbde.
# The local variation creates a disabled account and removes only its returned SID.
function Invoke-AtomicAccountObservation {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Dir)
    $ErrorActionPreference = 'Stop'
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [Security.Principal.WindowsPrincipal]::new($identity)
    if ($env:COMPUTERNAME -ine 'WIN-DETECT-LAB' -or $identity.Name -ine 'WIN-DETECT-LAB\labadmin' -or
        !$principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) -or
        $PSVersionTable.PSVersion.ToString(2) -ne '5.1' -or ![Environment]::Is64BitProcess) {
        throw 'Use elevated 64-bit Windows PowerShell 5.1 as labadmin in WIN-DETECT-LAB.'
    }
    $folder = (New-Item -ItemType Directory -Path (Join-Path $Dir 'account')).FullName
    $name = 'AtmLab' + [guid]::NewGuid().ToString('N').Substring(0,12)
    $ownedSid = $null
    $state = [ordered]@{
        run_id='account'; source_test_guid='bc8be0ac-475c-4fbf-9b1d-9fffd77afbde'
        host=$env:COMPUTERNAME; actor=$identity.Name; actor_sid=$identity.User.Value
        target_name=$name; target_sid=$null; target_record_id=$null
        start_utc=$null; end_utc=$null; before_record_id=$null; last_exported_record_id=$null
        before_exists=$null; after_exists=$null; after_enabled=$null; group_sids=$null
        creation_attempted=$false; action_success=$false; cleanup='not_attempted'; after_cleanup_sid_present=$null
        after_cleanup_name_present=$null; cleanup_utc=$null; action_error=$null; cleanup_error=$null
    }
    try {
        $state.before_exists = @(Get-LocalUser | Where-Object Name -ieq $name).Count -gt 0
        if ($state.before_exists) { throw 'Generated lab account name is already in use.' }
        $state.before_record_id = [long](Get-WinEvent -LogName Security -MaxEvents 1).RecordId
        $state.start_utc = [datetime]::UtcNow.ToString('o')
        $state.creation_attempted = $true
        $state.cleanup = 'no_owned_sid_returned'
        $created = New-LocalUser -Name $name -NoPassword -Disabled -ErrorAction Stop
        if (!$created.SID -or $created.SID.AccountDomainSid.Value -cne $identity.User.AccountDomainSid.Value -or
            $created.Name -cne $name) { throw 'The new user did not return the expected local identity.' }
        $ownedSid = $created.SID
        $state.target_sid = $ownedSid.Value
        $state.cleanup = 'pending'
        [IO.File]::WriteAllText((Join-Path $folder 'created.json'),(@{
            name=$name; sid=$ownedSid.Value; created_by_sid=$identity.User.Value; utc=[datetime]::UtcNow.ToString('o')
        } | ConvertTo-Json))
        $current = Get-LocalUser -SID $ownedSid
        $state.after_exists = $true
        $state.after_enabled = $current.Enabled
        if ($current.Name -cne $name -or $current.Enabled) { throw 'Expected the new account to be disabled.' }
        $state.group_sids = @(foreach ($group in Get-LocalGroup) {
            if (Get-LocalGroupMember -SID $group.SID | Where-Object { $_.SID.Value -ceq $ownedSid.Value }) {
                $group.SID.Value
            }
        })
        if (@($state.group_sids | Where-Object { $_ -ne 'S-1-5-32-545' }).Count) {
            throw 'Unexpected local group membership for the lab fixture.'
        }
        $query = "*[System[(EventID=4720) and (EventRecordID > $($state.before_record_id))] and EventData[Data[@Name='TargetSid']='$($ownedSid.Value)']]"
        $deadline = [datetime]::UtcNow.AddSeconds(15)
        do {
            try { $matches = @(Get-WinEvent -LogName Security -FilterXPath $query) }
            catch {
                if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound,*') { throw }
                $matches = @()
            }
            if ($matches.Count) { break }
            Start-Sleep -Milliseconds 300
        } while ([datetime]::UtcNow -lt $deadline)
        if ($matches.Count -ne 1) { throw "Expected one Security 4720 for $name, found $($matches.Count)." }
        $event = $matches[0]
        $fields = @{}
        foreach ($item in ([xml]$event.ToXml()).Event.EventData.Data) {
            $fields[$item.GetAttribute('Name')] = $item.InnerText
        }
        if ($event.MachineName -ine $env:COMPUTERNAME -or $event.ProviderName -ine 'Microsoft-Windows-Security-Auditing' -or
            $fields.TargetUserName -cne $name -or $fields.TargetSid -cne $ownedSid.Value -or
            $fields.SubjectUserSid -cne $identity.User.Value -or $fields.SubjectUserName -ine 'labadmin' -or
            $fields.TargetDomainName -ine $env:COMPUTERNAME -or $fields.SubjectDomainName -ine $env:COMPUTERNAME) {
            throw 'Security 4720 identity differs from the measured actor or account.'
        }
        $state.target_record_id = [long]$event.RecordId
        $state.last_exported_record_id = [long](Get-WinEvent -LogName Security -MaxEvents 1).RecordId
        $state.end_utc = [datetime]::UtcNow.ToString('o')
        $range = "*[System[(EventRecordID > $($state.before_record_id)) and (EventRecordID <= $($state.last_exported_record_id))]]"
        $evtx = Join-Path $folder 'security.evtx'
        & "$env:SystemRoot\System32\wevtutil.exe" epl Security $evtx "/q:$range"
        if ($LASTEXITCODE -ne 0) { throw "Security export exited $LASTEXITCODE." }
        $exported = @(Get-WinEvent -Path $evtx -FilterXPath $query)
        if ($exported.Count -ne 1 -or $exported[0].RecordId -ne $event.RecordId) {
            throw 'The exported EVTX does not contain the same target record.'
        }
        $state.action_success = $true
    } catch { $state.action_error = $_.Exception.Message }
    finally {
        if (!$state.end_utc) { $state.end_utc = [datetime]::UtcNow.ToString('o') }
        if ($ownedSid) {
            try {
                $remaining = @(Get-LocalUser | Where-Object { $_.SID.Value -ceq $ownedSid.Value })
                if ($remaining.Count -eq 1 -and $remaining[0].Name -ceq $name) {
                    Remove-LocalUser -SID $ownedSid -Confirm:$false
                } elseif ($remaining.Count) { throw 'The owned SID changed name; cleanup requires review.' }
                $usersAfter = @(Get-LocalUser)
                $state.after_cleanup_sid_present = @($usersAfter | Where-Object { $_.SID.Value -ceq $ownedSid.Value }).Count -gt 0
                $state.after_cleanup_name_present = @($usersAfter | Where-Object Name -ieq $name).Count -gt 0
                if ($state.after_cleanup_sid_present -or $state.after_cleanup_name_present) {
                    throw 'The original SID or generated name is still present after cleanup.'
                }
                $state.cleanup = 'removed_or_absent'
                $state.cleanup_utc = [datetime]::UtcNow.ToString('o')
            } catch { $state.cleanup = 'review'; $state.cleanup_error = $_.Exception.Message }
        }
        [IO.File]::WriteAllText((Join-Path $folder 'action.json'),($state | ConvertTo-Json -Depth 4))
    }
    if ($state.action_error -or $state.cleanup_error) {
        throw (@($state.action_error,$state.cleanup_error | Where-Object { $_ }) -join ' / ')
    }
}
