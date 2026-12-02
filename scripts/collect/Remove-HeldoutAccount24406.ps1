# Cleanup of the original incomplete A03 capture; subsequent attempts have different SIDs.
[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
$name = 'LabEval4103'
$sid = [Security.Principal.SecurityIdentifier]::new('S-1-5-21-2182019664-868039093-837581420-1020')
$actorSid = 'S-1-5-21-2182019664-868039093-837581420-1001'
$reviewHash = '1FA8304D2255BAB1966AEAFD920BA7AE08B842C1DE8DE7AFC00B1A16B5F84E12'
$archiveHash = '241D8C9F98690B9E59143B63364A5DCFEDB96ACB62D3F95CE974C52625F4DD24'
$freezeHash = '0347F4E6D19CB67DF518D01A16CA8A4FBD58AE1E8D5FF831FCCF7523B0A98686'
$transfer = 'C:\Lab\transfer'
$reviewFile = Join-Path $transfer 'heldout-account-state-fb4ebfc484ee4303b899d4d9ab8375f5.json'
$archiveFile = Join-Path $transfer 'heldout-accounts-e576bfb21561494b915609a876ae776f.zip'
$receipt = Join-Path $transfer 'heldout-account-cleanup-24406.json'
$intent = Join-Path $transfer 'heldout-account-cleanup-24406-started.json'
$actor = [Security.Principal.WindowsIdentity]::GetCurrent()
if ($env:COMPUTERNAME -ine 'WIN-DETECT-LAB' -or $actor.Name -ine 'WIN-DETECT-LAB\labadmin' -or
    $actor.User.Value -cne $actorSid -or $PSVersionTable.PSVersion.ToString(2) -ne '5.1' -or ![Environment]::Is64BitProcess -or
    !([Security.Principal.WindowsPrincipal]::new($actor)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Use elevated 64-bit Windows PowerShell 5.1 as WIN-DETECT-LAB\labadmin.'
}
if ((Get-FileHash -LiteralPath $reviewFile).Hash -cne $reviewHash -or
    (Get-FileHash -LiteralPath $archiveFile).Hash -cne $archiveHash -or
    (Get-FileHash -LiteralPath 'C:\Lab\freeze.json').Hash -cne $freezeHash) { throw 'Input evidence differs.' }
$review = Get-Content -LiteralPath $reviewFile -Encoding UTF8 -Raw | ConvertFrom-Json
$observed = $review.a03.current_state
if ($review.a03.unique_creation_matches_current_sid_and_actor -ne $true -or
    $observed.sid -cne $sid.Value -or $observed.name -cne $name -or $observed.enabled -ne $false -or
    $observed.full_name -cne 'Archive Reviewer' -or $observed.description -cne '' -or
    @($observed.groups).Count -or @($observed.group_errors).Count) { throw 'Inspection does not attest the expected fixture.' }

function Read-Target { Get-LocalUser -ErrorAction Stop | Where-Object { $_.Name -ieq $name -or $_.SID.Value -ceq $sid.Value } }
function Assert-Target($users) {
    if (@($users).Count -ne 1 -or $users[0].Name -cne $name -or $users[0].SID.Value -cne $sid.Value -or
        $users[0].Enabled -ne $false -or $users[0].FullName -cne $observed.full_name -or
        [string]$users[0].Description -cne $observed.description) { throw 'The original disabled fixture changed or is absent.' }
}
function Write-NewFile([string]$path,[string]$text) {
    $tmp = $path + '.' + [guid]::NewGuid().ToString('N') + '.tmp'
    try {
        [IO.File]::WriteAllText($tmp,$text,[Text.UTF8Encoding]::new($false))
        [IO.File]::Move($tmp,$path)
    } finally { if ([IO.File]::Exists($tmp)) { [IO.File]::Delete($tmp) } }
}
function Confirm-Sidecar {
    $hash = (Get-FileHash -LiteralPath $receipt).Hash
    if ([IO.File]::Exists($receipt+'.sha256')) {
        if ([IO.File]::ReadAllText($receipt+'.sha256').Trim() -cne $hash) { throw 'Existing cleanup receipt hash differs.' }
    } else { Write-NewFile ($receipt+'.sha256') $hash }
    Write-Output "SHA256: $hash"
}
$captureLock = [Threading.Mutex]::new($false,'Global\WinDetectLabTrainRun')
$held = $false
try {
    try { $held = $captureLock.WaitOne(0) } catch [Threading.AbandonedMutexException] { $held = $true }
    if (!$held) { throw 'A lab capture or cleanup is in progress.' }
    if ([IO.File]::Exists($receipt)) {
        $prior = [IO.File]::ReadAllText($receipt) | ConvertFrom-Json
        if ($prior.status -cne 'removed' -or $prior.name -cne $name -or $prior.target_sid -cne $sid.Value -or
            $prior.actor_sid -cne $actorSid -or $prior.creation_record_id -ne 24406 -or
            $prior.inspection_sha256 -cne $reviewHash -or $prior.archive_sha256 -cne $archiveHash -or
            $prior.freeze_sha256 -cne $freezeHash -or $prior.after_name_present -ne $false -or $prior.after_sid_present -ne $false -or
            @(Read-Target | Where-Object { $_.SID.Value -ceq $sid.Value }).Count) { throw 'Prior cleanup receipt is inconsistent.' }
        Confirm-Sidecar
        Write-Output "Cleanup already verified: $receipt"
        return
    }
    if ([IO.File]::Exists($receipt+'.sha256')) { throw 'Cleanup digest exists without its receipt.' }
    $event = Get-WinEvent -LogName Security -FilterXPath "*[System[Provider[@Name='Microsoft-Windows-Security-Auditing'] and EventID=4720 and EventRecordID=24406]]" -ErrorAction Stop
    $fields = @{}
    foreach ($node in ([xml]$event.ToXml()).Event.EventData.Data) { $fields[$node.GetAttribute('Name')] = $node.InnerText }
    if ($event.MachineName -ine $env:COMPUTERNAME -or $fields.TargetUserName -cne $name -or $fields.TargetSid -cne $sid.Value -or
        $fields.TargetDomainName -ine $env:COMPUTERNAME -or $fields.SubjectDomainName -ine $env:COMPUTERNAME -or
        $fields.SubjectUserName -ine 'labadmin' -or $fields.SubjectUserSid -cne $actorSid -or
        $event.TimeCreated.ToUniversalTime() -ne ([datetimeoffset]::Parse($review.a03.security_4720[0].utc)).UtcDateTime) {
        throw 'Current Security 4720 #24406 differs from the verified inspection.'
    }
    Assert-Target @(Read-Target)
    foreach ($group in Get-LocalGroup -ErrorAction Stop) {
        if (Get-LocalGroupMember -SID $group.SID -ErrorAction Stop | Where-Object { $_.SID.Value -ceq $sid.Value }) {
            throw 'The original fixture now has local group membership.'
        }
    }
    $start = [ordered]@{run_id='acc-test-a03'; started_utc=[datetime]::UtcNow.ToString('o'); host=$env:COMPUTERNAME
        name=$name; target_sid=$sid.Value; actor_sid=$actorSid; creation_record_id=24406
        inspection_sha256=$reviewHash; archive_sha256=$archiveHash; freeze_sha256=$freezeHash}
    if ([IO.File]::Exists($intent)) {
        $previous = [IO.File]::ReadAllText($intent) | ConvertFrom-Json
        foreach ($key in $start.Keys | Where-Object { $_ -ne 'started_utc' }) {
            if ($previous.$key -cne $start[$key]) { throw 'An earlier cleanup intent differs.' }
        }
        $start.started_utc = $previous.started_utc
    } else { Write-NewFile $intent ($start | ConvertTo-Json) }
    Assert-Target @(Read-Target)
    Remove-LocalUser -SID $sid -ErrorAction Stop -Confirm:$false
    if (@(Read-Target).Count) { throw 'The name or SID is present after cleanup. Review the original intent.' }
    $start.status = 'removed'
    $start.verified_utc = [datetime]::UtcNow.ToString('o')
    $start.after_name_present = $false
    $start.after_sid_present = $false
    Write-NewFile $receipt ($start | ConvertTo-Json)
    Confirm-Sidecar
    Write-Output "Cleanup verified: $receipt"
} finally { if ($held) { $captureLock.ReleaseMutex() }; $captureLock.Dispose() }
