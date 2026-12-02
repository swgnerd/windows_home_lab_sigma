# Read-only observations for the incomplete held-out account captures.
[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
$lab = 'C:\Lab'
$freezeHash = '0347F4E6D19CB67DF518D01A16CA8A4FBD58AE1E8D5FF831FCCF7523B0A98686'
$archiveName = 'heldout-accounts-e576bfb21561494b915609a876ae776f.zip'
$archiveHash = '241D8C9F98690B9E59143B63364A5DCFEDB96ACB62D3F95CE974C52625F4DD24'
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$admin = [Security.Principal.WindowsPrincipal]::new($identity)
if ($env:COMPUTERNAME -ine 'WIN-DETECT-LAB' -or $identity.Name -ine 'WIN-DETECT-LAB\labadmin' -or
    !$admin.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) -or
    ![Environment]::Is64BitProcess -or $PSVersionTable.PSVersion.ToString(2) -ne '5.1') {
    throw 'Use Administrator: Windows PowerShell 5.1 in WIN-DETECT-LAB as labadmin.'
}
$transfer = Join-Path $lab 'transfer'
if ((Get-FileHash -LiteralPath (Join-Path $lab 'freeze.json')).Hash -cne $freezeHash) { throw 'Freeze digest differs.' }
Add-Type -AssemblyName System.IO.Compression, System.IO.Compression.FileSystem
function Read-Member($zip, [string]$path) {
    $entry = $zip.GetEntry($path)
    if (!$entry) { throw "Missing archived member: $path" }
    $reader = [IO.StreamReader]::new($entry.Open())
    try { $reader.ReadToEnd() | ConvertFrom-Json } finally { $reader.Dispose() }
}
$archivePath = Join-Path $transfer $archiveName
$stream = [IO.File]::OpenRead($archivePath)
try {
    if ((Get-FileHash -InputStream $stream -Algorithm SHA256).Hash -cne $archiveHash) { throw 'Account capture digest differs.' }
    $stream.Position = 0
    $zip = [IO.Compression.ZipArchive]::new($stream, [IO.Compression.ZipArchiveMode]::Read)
    try {
        $start = Read-Member $zip 'acc-test-a03\action-started.json'
        $next = Read-Member $zip 'acc-test-b01\action-started.json'
        $benign = Read-Member $zip 'acc-test-b03\action.json'
    } finally { $zip.Dispose() }
} finally { $stream.Dispose() }
if ($start.run_id -cne 'acc-test-a03' -or $next.run_id -cne 'acc-test-b01' -or $benign.run_id -cne 'acc-test-b03' -or
    $start.freeze_sha256 -ine $freezeHash -or $next.freeze_sha256 -ine $freezeHash -or $benign.freeze_sha256 -ine $freezeHash -or
    $benign.actor_sid -cne $identity.User.Value -or $benign.user -ine $identity.Name -or $benign.account_name -cne 'LabEval4203') {
    throw 'Capture markers or operator differ from the original capture.'
}
function Read-AccountObservation([string]$name, [string]$from, [string]$to) {
    $lo = [datetimeoffset]::Parse($from).UtcDateTime
    $hi = [datetimeoffset]::Parse($to).UtcDateTime
    if ($hi -le $lo) { throw "Invalid archive interval for $name." }
    $time = "TimeCreated[@SystemTime >= '$($lo.ToString('o'))' and @SystemTime < '$($hi.ToString('o'))']"
    $provider = "Provider[@Name='Microsoft-Windows-Security-Auditing']"
    $filter = "*[System[$provider and EventID=4720 and $time] and EventData[Data[@Name='TargetUserName']='$name']]"
    $events = @(try { Get-WinEvent -LogName Security -FilterXPath $filter -Oldest -ErrorAction Stop }
        catch { if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') { throw } })
    $creations = @(foreach ($event in $events) {
        $fields = @{}
        foreach ($node in ([xml]$event.ToXml()).Event.EventData.Data) { $fields[$node.GetAttribute('Name')] = $node.InnerText }
        [ordered]@{record_id=[long]$event.RecordId; utc=$event.TimeCreated.ToUniversalTime().ToString('o')
            computer=[string]$event.MachineName; target_name=$fields.TargetUserName; target_domain=$fields.TargetDomainName
            target_sid=$fields.TargetSid; actor_name=$fields.SubjectUserName; actor_domain=$fields.SubjectDomainName
            actor_sid=$fields.SubjectUserSid}
    })
    $user = Get-LocalUser -ErrorAction Stop | Where-Object { $_.Name -ieq $name }
    $state = $null
    if ($user) {
        $groupErrors = [Collections.Generic.List[string]]::new()
        $groups = @(try { foreach ($group in Get-LocalGroup -ErrorAction Stop) {
            try {
                $member = Get-LocalGroupMember -SID $group.SID -ErrorAction Stop | Where-Object { $_.SID.Value -ceq $user.SID.Value }
                if ($member) { [ordered]@{sid=$group.SID.Value; name=[string]$group.Name} }
            } catch { $groupErrors.Add("$($group.SID.Value): $($_.Exception.Message)") }
        } } catch { $groupErrors.Add($_.Exception.Message) })
        $state = [ordered]@{name=[string]$user.Name; sid=$user.SID.Value; enabled=[bool]$user.Enabled
            full_name=[string]$user.FullName; description=[string]$user.Description; groups=$groups; group_errors=$groupErrors.ToArray()}
    }
    $matches = @($creations | Where-Object { $state -and $_.computer -ieq $env:COMPUTERNAME -and
        $_.target_name -ceq $state.name -and $_.target_domain -ieq $env:COMPUTERNAME -and $_.target_sid -ceq $state.sid -and
        $_.actor_name -ieq 'labadmin' -and $_.actor_domain -ieq $env:COMPUTERNAME -and $_.actor_sid -ceq $identity.User.Value })
    [ordered]@{expected_name=$name; window_start_utc=$lo.ToString('o'); window_end_exclusive_utc=$hi.ToString('o')
        security_4720=$creations; current_state=$state; unique_creation_matches_current_sid_and_actor=($creations.Count -eq 1 -and $matches.Count -eq 1)}
}
$result = [ordered]@{host=[string]$env:COMPUTERNAME; observed_utc=[datetime]::UtcNow.ToString('o'); actor_sid=$identity.User.Value
    freeze_sha256=$freezeHash; original_archive=$archiveName; original_archive_sha256=$archiveHash
    inspector_sha256=(Get-FileHash -LiteralPath $PSCommandPath).Hash
    a03_window_basis='Original A03 start marker through the next original B01 start marker; exact A03 end was not captured.'
    a03=(Read-AccountObservation 'LabEval4103' $start.prepared_utc $next.prepared_utc)
    b03=(Read-AccountObservation 'LabEval4203' $benign.start_utc $benign.end_utc)}
$file = Join-Path $transfer ('heldout-account-state-' + [guid]::NewGuid().ToString('N') + '.json')
[IO.File]::WriteAllText($file, ($result | ConvertTo-Json -Depth 8), [Text.UTF8Encoding]::new($false))
$digest = (Get-FileHash -LiteralPath $file).Hash
[IO.File]::WriteAllText(($file + '.sha256'), $digest, [Text.Encoding]::ASCII)
Write-Host "Review: $file"
Write-Host "SHA256: $digest"
