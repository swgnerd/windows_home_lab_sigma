# Read-only supplement from the original action windows. No test action is invoked.
[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
if ($env:COMPUTERNAME -ine 'WIN-DETECT-LAB') { throw 'Run inside WIN-DETECT-LAB.' }
$batch = '4a9d9e4bcc9b4d96aa0ebd76a06bb6b3'
$parentHash = '4BA78FC6155CB10B36CF5F47EC050729DDDBD4817FC45EA984077C6594BD2032'
$transfer = 'C:\Lab\transfer'
$parentArchive = Join-Path $transfer "atomic-series-$batch.zip"
if ((Get-FileHash -LiteralPath $parentArchive).Hash -cne $parentHash) { throw 'Unexpected original archive.' }
Add-Type -AssemblyName System.IO.Compression.FileSystem
$parent = [IO.Compression.ZipFile]::OpenRead($parentArchive)
function Read-OriginalJson([string]$relative) {
    $entries = @($parent.Entries | Where-Object { $_.FullName.Replace('\','/') -ceq $relative })
    if ($entries.Count -ne 1) { throw "Missing or duplicate original $relative" }
    $reader = [IO.StreamReader]::new($entries[0].Open())
    try { return ($reader.ReadToEnd() | ConvertFrom-Json) } finally { $reader.Dispose() }
}
$recoveryId = [guid]::NewGuid().ToString('N')
$out = [IO.Directory]::CreateDirectory("C:\Lab\evidence\atomic-logs-$recoveryId").FullName
$note = [ordered]@{parent_archive_sha256=$parentHash;batch_id=$batch;recovery_id=$recoveryId;host=$env:COMPUTERNAME
    collector_sha256=(Get-FileHash -LiteralPath $PSCommandPath).Hash;windows=@();files=[ordered]@{}}
try {
    $capture = Read-OriginalJson 'capture.json'
    foreach ($id in 'ps-default','ps-positive','task') {
        $action = Read-OriginalJson "$id/action.json"
        $begin = [datetimeoffset]::Parse($action.start_utc,[Globalization.CultureInfo]::InvariantCulture).UtcDateTime.AddSeconds(-3)
        $end = [datetimeoffset]::Parse($action.end_utc,[Globalization.CultureInfo]::InvariantCulture).UtcDateTime.AddSeconds(3)
        if ($action.run_id -cne $id -or $action.host -ine $env:COMPUTERNAME -or $end -le $begin -or ($end-$begin).TotalMinutes -gt 5) { throw "Invalid capture window for $id." }
        # Windows Event Log requires UTC. Explicit XPath avoids WinPS 5.1 local-time ambiguity.
        $from = $begin.ToString('yyyy-MM-ddTHH:mm:ss.fffZ',[Globalization.CultureInfo]::InvariantCulture)
        $to = $end.ToString('yyyy-MM-ddTHH:mm:ss.fffZ',[Globalization.CultureInfo]::InvariantCulture)
        $note.windows += [pscustomobject]@{id=$id;start_utc=$from;end_utc=$to;action_sha256=$capture.files."$id/action.json"}
        $folder = [IO.Directory]::CreateDirectory((Join-Path $out $id)).FullName
        $channels = [ordered]@{'sysmon'=@('Microsoft-Windows-Sysmon/Operational',1)}
        if ($id -eq 'task') { $channels.security = @('Security',4698) }
        else { $channels.powershell = @('Microsoft-Windows-PowerShell/Operational',4104) }
        foreach ($kind in $channels.Keys) {
            $log,$eventId = $channels[$kind]
            $query = "*[System[(EventID=$eventId) and TimeCreated[@SystemTime >= '$from' and @SystemTime <= '$to']]]"
            $file = Join-Path $folder "$kind.evtx"
            & "$env:SystemRoot\System32\wevtutil.exe" epl $log $file "/q:$query"
            if ($LASTEXITCODE -ne 0) { throw "Reading $log exited $LASTEXITCODE. Run the supplement in the Administrator PowerShell window." }
            $note.files["$id/$kind.evtx"] = (Get-FileHash -LiteralPath $file).Hash
        }
    }
} finally { $parent.Dispose() }
$note.exported_utc = [datetime]::UtcNow.ToString('o')
[IO.File]::WriteAllText((Join-Path $out 'recovery.json'),($note | ConvertTo-Json -Depth 6),[Text.UTF8Encoding]::new($false))
$zip = Join-Path $transfer "atomic-logs-$recoveryId.zip"
[IO.Compression.ZipFile]::CreateFromDirectory($out,$zip + '.partial')
[IO.File]::Move($zip + '.partial',$zip)
$hash = (Get-FileHash -LiteralPath $zip).Hash
[IO.File]::WriteAllText(($zip + '.sha256'),$hash,[Text.Encoding]::ASCII)
Write-Host "Archive: $zip"
Write-Host "SHA256: $hash"
