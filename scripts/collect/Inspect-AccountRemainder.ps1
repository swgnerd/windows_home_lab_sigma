# Read-only follow-up for the interrupted A03 and the B02 identity in the original batch.
[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
$actor = [Security.Principal.WindowsIdentity]::GetCurrent()
if ($env:COMPUTERNAME -ine 'WIN-DETECT-LAB' -or $actor.Name -ine 'WIN-DETECT-LAB\labadmin' -or
    $PSVersionTable.PSVersion.ToString(2) -ne '5.1' -or ![Environment]::Is64BitProcess) {
    throw 'Use 64-bit Windows PowerShell 5.1 as labadmin in WIN-DETECT-LAB.'
}
Add-Type -AssemblyName System.IO.Compression.FileSystem
$transfer = 'C:\Lab\transfer'
$batchId = '6434da165f2b4035861edff7386e1c61'
$expectedHash = '3683A26CDBFDD2213EC1E8E891C4987344E324B39F0A8E38F78149C308026AD2'
$original = Join-Path $transfer "account-train-$batchId.zip"
if ((Get-FileHash -LiteralPath $original -Algorithm SHA256).Hash -ne $expectedHash) { throw 'Original batch SHA-256 differs.' }
$zip = [IO.Compression.ZipFile]::OpenRead($original)
function Read-OriginalRecord($name) {
    $reader = [IO.StreamReader]::new($zip.GetEntry($name).Open())
    try { $reader.ReadToEnd() | ConvertFrom-Json } finally { $reader.Dispose() }
}
try {
    $marker = Read-OriginalRecord 'acc-train-a03/action-started.json'
    $next = Read-OriginalRecord 'acc-train-b01/action-started.json'
    $b02 = Read-OriginalRecord 'acc-train-b02/action.json'
    $batch = Read-OriginalRecord 'summary.json'
} finally { $zip.Dispose() }
$start = [datetimeoffset]::Parse($marker.prepared_utc).UtcDateTime
# The resumed batch encountered the existing A03 marker before starting its B01 action.
$end = [datetimeoffset]::Parse($batch.started_utc).UtcDateTime
if ($marker.run_id -cne 'acc-train-a03' -or $marker.account_name -cne 'Office-3659' -or $marker.before_exists -ne $false -or
    $marker.actor_sid -ne $actor.User.Value -or $batch.batch_id -cne $batchId -or $next.run_id -cne 'acc-train-b01' -or
    $end -le $start -or $end -gt [datetimeoffset]::Parse($next.prepared_utc).UtcDateTime -or
    $b02.host -ine $env:COMPUTERNAME -or $b02.account_name -cne 'Office-2468' -or $b02.actor_sid -ne $actor.User.Value -or !$b02.target_sid) {
    throw 'Archived marker, bounds or account identity are inconsistent.'
}

$id = [guid]::NewGuid().ToString('N')
$root = 'C:\Lab\results\account-review'
$dir = [IO.Directory]::CreateDirectory((Join-Path $root $id)).FullName
$issues = [Collections.Generic.List[string]]::new()
$channels = [ordered]@{}
$timeFilter = "TimeCreated[@SystemTime >= '$($start.ToString('o'))' and @SystemTime < '$($end.ToString('o'))']"
function Get-Fields($event) {
    $data = @{}
    foreach ($node in ([xml]$event.ToXml()).Event.EventData.Data) { $data[$node.GetAttribute('Name')] = $node.InnerText }
    $data
}
function Get-SelectedRecords($name, $eventId, $provider, $selection) {
    $info = [ordered]@{channel=$name; event_id=$eventId; enabled=$null; earliest_utc=$null; retains_start=$null; query_completed=$false; records=@(); file=$null}
    $channels[$provider] = $info
    try {
        $info.enabled = (Get-WinEvent -ListLog $name -ErrorAction Stop).IsEnabled
        $first = Get-WinEvent -LogName $name -Oldest -MaxEvents 1 -ErrorAction Stop
        $info.earliest_utc = $first.TimeCreated.ToUniversalTime().ToString('o')
        $info.retains_start = $first.TimeCreated.ToUniversalTime() -le $start
        try { $events = @(Get-WinEvent -LogName $name -FilterXPath "*[System[EventID=$eventId and $timeFilter]]" -ErrorAction Stop) }
        catch { if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') {throw}; $events = @() }
        $selected = @(foreach ($event in $events) {
            if ($event.ProviderName -ne $provider -or $event.LogName -ne $name -or $event.MachineName.Split('.')[0] -ine $env:COMPUTERNAME) { continue }
            $data = Get-Fields $event
            & $selection $event $data
        })
        $info.records = $selected
        if ($selected.Count) {
            $filter = (@($selected | ForEach-Object { "EventRecordID=$([long]$_.record_id)" }) -join ' or ')
            $path = Join-Path $dir "$eventId.evtx"
            & wevtutil.exe epl $name $path "/q:*[System[EventID=$eventId and $timeFilter and ($filter)]]"
            if ($LASTEXITCODE -ne 0) { throw "EVTX export exit $LASTEXITCODE" }
            $verified = @(Get-WinEvent -Path $path -ErrorAction Stop)
            if ($verified.Count -ne $selected.Count -or @(Compare-Object @($selected.record_id) @($verified.RecordId)).Count) { throw 'EVTX record identifiers changed during export.' }
            $info.file = [IO.Path]::GetFileName($path)
        }
        $info.query_completed = $true
    } catch { $issues.Add("$name : $($_.Exception.Message)") }
}
$inspectTime = [datetime]::UtcNow.ToString('o')
$current = @()
try {
    $users = @(Get-LocalUser -ErrorAction Stop)
    $current = @(foreach ($name in $marker.account_name,$b02.account_name) {
        $matches = @($users | Where-Object { $_.Name -ieq $name -or ($name -eq $b02.account_name -and $_.SID.Value -eq $b02.target_sid) })
        [pscustomobject]@{
            requested_name=$name; objects=@(foreach ($user in $matches) {
                [pscustomobject]@{name=$user.Name; sid=$user.SID.Value; enabled=$user.Enabled; matches_b02_archived_sid=($user.SID.Value -eq $b02.target_sid)}
            })
        }
    })
} catch { $issues.Add("Local accounts: $($_.Exception.Message)") }
$actorDomain = $actor.User.AccountDomainSid.Value
Get-SelectedRecords 'Security' 4720 'Microsoft-Windows-Security-Auditing' {
    param($event,$data)
    if ($data.TargetUserName -ine $marker.account_name) { return }
    [pscustomobject]@{record_id=[long]$event.RecordId; utc=$event.TimeCreated.ToUniversalTime().ToString('o'); target_sid=$data.TargetSid
        matches_actor=($data.SubjectUserSid -eq $marker.actor_sid); local_account=($data.TargetDomainName -ieq $env:COMPUTERNAME -and $data.TargetSid -like "$actorDomain-*")}
}
$exe = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
$cli = '^\s*(?:"' + [regex]::Escape($exe) + '"|' + [regex]::Escape($exe) + ')\s+-NoProfile\s*$'
Get-SelectedRecords 'Microsoft-Windows-Sysmon/Operational' 1 'Microsoft-Windows-Sysmon' {
    param($event,$data)
    if ($data.Image -ine $exe -or $data.ParentImage -ine $exe -or $data.User -ine $actor.Name -or $data.CommandLine -notmatch $cli -or
        $data.ParentCommandLine -notmatch '(?i)\s-File\s+"?C:\\Lab\\Run-Accounts\.ps1"?\s*$') {return}
    [pscustomobject]@{record_id=[long]$event.RecordId; utc=$event.TimeCreated.ToUniversalTime().ToString('o'); pid=[long]$data.ProcessId; process_guid=$data.ProcessGuid}
}
$expectedCommand = "New-LocalUser -Name 'Office-3659' -Disabled -NoPassword -Description 'Monthly reports'"
Get-SelectedRecords 'Microsoft-Windows-PowerShell/Operational' 4104 'Microsoft-Windows-PowerShell' {
    param($event,$data)
    if (!$data.ScriptBlockText -or $data.ScriptBlockText.Trim() -ine $expectedCommand) {return}
    $matchingRoots = @($channels['Microsoft-Windows-Sysmon'].records | Where-Object {
        $_.pid -eq $event.ProcessId -and ([datetimeoffset]::Parse($_.utc).UtcDateTime -le $event.TimeCreated.ToUniversalTime())
    })
    [pscustomobject]@{record_id=[long]$event.RecordId; utc=$event.TimeCreated.ToUniversalTime().ToString('o'); pid=[long]$event.ProcessId
        actor_sid_matches=($event.UserId -and $event.UserId.Value -eq $marker.actor_sid); source_process_records=@($matchingRoots | ForEach-Object record_id)}
}
$report = [ordered]@{batch_id=$batchId; original_archive_sha256=$expectedHash; review_id=$id; purpose='Supplemental evidence only'
    interval_basis='A03 reservation to start of the later batch that skipped A03'; lower_utc=$start.ToString('o'); upper_utc_exclusive=$end.ToString('o')
    accounts_observed_utc=$inspectTime; local_accounts=$current; channels=$channels; issues=$issues.ToArray()}
$report | ConvertTo-Json -Depth 9 | Set-Content -LiteralPath (Join-Path $dir 'report.json') -Encoding UTF8
$archive = Join-Path $transfer "account-review-$id.zip"
[IO.Compression.ZipFile]::CreateFromDirectory($dir,"$archive.partial")
[IO.File]::Move("$archive.partial",$archive)
$digest = (Get-FileHash -Algorithm SHA256 -LiteralPath $archive).Hash
[IO.File]::WriteAllText(($archive+'.sha256'),$digest+[Environment]::NewLine,[Text.Encoding]::ASCII)
$pointer = Join-Path $root 'latest.json'
$tmp = Join-Path $root ("$id.tmp")
@{archive=$archive;sha256=$digest;report=(Join-Path $dir 'report.json');review_id=$id} |
    ConvertTo-Json | Set-Content -LiteralPath $tmp -Encoding UTF8
if ([IO.File]::Exists($pointer)) { [IO.File]::Replace($tmp,$pointer,[NullString]::Value) } else { [IO.File]::Move($tmp,$pointer) }
Write-Host "Review: $pointer"
Write-Host "Archive: $archive"
if ($issues.Count) { Write-Warning ($issues -join ' | ') }
