# Run the fixed positive PowerShell control once on the isolated snapshot clone.
[CmdletBinding(DefaultParameterSetName='File')]
param(
    [Parameter(ParameterSetName='File')][string]$IdentityFile,
    [Parameter(Mandatory,ParameterSetName='Explicit')][guid]$CloneHardwareUUID,
    [Parameter(Mandatory,ParameterSetName='Explicit')][string]$CloneName,
    [Parameter(Mandatory,ParameterSetName='Explicit')][guid]$SourceHardwareUUID
)
$ErrorActionPreference = 'Stop'
$snapshot = '9eb2be42-8a6c-4257-a855-9aa4d7bd5207'
if ($PSCmdlet.ParameterSetName -eq 'File') {
    if ([string]::IsNullOrWhiteSpace($IdentityFile)) {
        $IdentityFile = Join-Path $PSScriptRoot 'clone-identity.json'
    }
    $expected = Get-Content -LiteralPath $IdentityFile -Raw -Encoding UTF8 | ConvertFrom-Json
    if ([guid]$expected.snapshot_uuid -ne [guid]$snapshot) { throw 'Unexpected source snapshot in clone-identity.json.' }
    $CloneName = [string]$expected.clone_name
    $CloneHardwareUUID = [guid]$expected.clone_hardware_uuid
    $SourceHardwareUUID = [guid]$expected.source_hardware_uuid
}

# Older SMBIOS consumers can present the first three UUID fields in the opposite byte order.
function Get-SmbiosAlternate([guid]$id) {
    $bytes = $id.ToByteArray()
    [Array]::Reverse($bytes, 0, 4)
    [Array]::Reverse($bytes, 4, 2)
    [Array]::Reverse($bytes, 6, 2)
    [guid]::new($bytes)
}
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
if ($PSVersionTable.PSVersion.ToString(2) -ne '5.1' -or ![Environment]::Is64BitProcess -or
    $env:COMPUTERNAME -ine 'WIN-DETECT-LAB' -or $identity.Name -ine 'WIN-DETECT-LAB\labadmin') {
    throw 'Use 64-bit Windows PowerShell 5.1 as labadmin inside the clone.'
}
$observed = [guid](Get-CimInstance -ClassName Win32_ComputerSystemProduct -ErrorAction Stop).UUID
$sourceForms = @($SourceHardwareUUID,(Get-SmbiosAlternate $SourceHardwareUUID))
$cloneForms = @($CloneHardwareUUID,(Get-SmbiosAlternate $CloneHardwareUUID))
if ([string]::IsNullOrWhiteSpace($CloneName) -or $CloneName -ieq 'WIN-DETECT-LAB' -or
    $SourceHardwareUUID -eq [guid]::Empty -or $CloneHardwareUUID -eq [guid]::Empty -or
    $CloneHardwareUUID -in $sourceForms -or $observed -notin $cloneForms -or $observed -in $sourceForms) {
    throw "Hardware UUID differs from the authorized clone. Observed $observed, expected $CloneHardwareUUID."
}
foreach ($channel in 'Microsoft-Windows-Sysmon/Operational','Microsoft-Windows-PowerShell/Operational') {
    if (!(Get-WinEvent -ListLog $channel -ErrorAction Stop).IsEnabled) { throw "Disabled channel: $channel" }
    try { $null = Get-WinEvent -LogName $channel -MaxEvents 1 -ErrorAction Stop }
    catch { if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound,*') { throw } }
}
$collector = Join-Path $PSScriptRoot 'Invoke-AtomicPsObservation.ps1'
. $collector
$batch = [guid]::NewGuid().ToString('N')
# Keep the same observable executable, input and parent command layout as the reference action.
$root = [IO.Directory]::CreateDirectory("C:\Lab\evidence\atomic-series-$batch").FullName
$transfer = [IO.Directory]::CreateDirectory('C:\Lab\transfer').FullName
$metadata = [ordered]@{
    dataset='snapshot-reproducibility'
    batch_id=$batch
    snapshot_uuid=$snapshot
    clone_name=$CloneName
    expected_clone_hardware_uuid=$CloneHardwareUUID.ToString('D')
    observed_hardware_uuid=$observed.ToString('D')
    source_hardware_uuid=$SourceHardwareUUID.ToString('D')
    guest_host=$env:COMPUTERNAME
    guest_user=$identity.Name
    atomic_commit='a0e3f9bc69fed2fd711bd1f1aa87a40c33482fe6'
    upstream_guid='a50d5a97-2531-499e-a1de-5544c74432c6'
    source_artifact_sha256='4BA78FC6155CB10B36CF5F47EC050729DDDBD4817FC45EA984077C6594BD2032'
    freeze_sha256='0347F4E6D19CB67DF518D01A16CA8A4FBD58AE1E8D5FF831FCCF7523B0A98686'
    collectors=[ordered]@{
        'Invoke-AtomicPsObservation.ps1'=(Get-FileHash -LiteralPath $collector).Hash
        'Collect-SnapshotPsRepeat.ps1'=(Get-FileHash -LiteralPath $PSCommandPath).Hash
    }
    started_utc=[datetime]::UtcNow.ToString('o')
    ended_utc=$null; status='review'; detail=$null; files=[ordered]@{}
}
try {
    Invoke-AtomicPsObservation -Dir $root -PositiveOnly
    $metadata.status='collected'
} catch {
    $metadata.detail=$_.Exception.Message
    Write-Warning $metadata.detail
}
$metadata.ended_utc=[datetime]::UtcNow.ToString('o')
foreach ($file in Get-ChildItem -LiteralPath $root -File -Recurse) {
    $relative = $file.FullName.Substring($root.Length + 1).Replace('\','/')
    $metadata.files[$relative] = (Get-FileHash -LiteralPath $file.FullName).Hash
}
[IO.File]::WriteAllText((Join-Path $root 'capture.json'),($metadata | ConvertTo-Json -Depth 6),[Text.UTF8Encoding]::new($false))
Add-Type -AssemblyName System.IO.Compression.FileSystem
$zip = Join-Path $transfer "snapshot-ps-repeat-$batch.zip"
[IO.Compression.ZipFile]::CreateFromDirectory($root,"$zip.partial")
[IO.File]::Move("$zip.partial",$zip)
$hash = (Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash
[IO.File]::WriteAllText("$zip.sha256",$hash,[Text.Encoding]::ASCII)
Write-Host "Archive: $zip"
Write-Host "SHA256:  $hash"
if ($metadata.status -ne 'collected') { throw "Snapshot capture needs review: $($metadata.detail)" }
