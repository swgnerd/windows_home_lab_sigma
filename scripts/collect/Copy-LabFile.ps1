[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateSet('ToGuest','FromGuest')][string]$Direction,
    [Parameter(Mandatory)][string]$HostFile,
    [Parameter(Mandatory)][string]$GuestFile,
    [ValidatePattern('^[0-9A-Fa-f]{64}$')][string]$ExpectedSHA256,
    [ValidateSet('WIN-DETECT-LAB','WIN-DETECT-REPRO')][string]$VMName = 'WIN-DETECT-LAB'
)
$ErrorActionPreference = 'Stop'
$hostPath = [IO.Path]::GetFullPath($HostFile)
$guestPath = [IO.Path]::GetFullPath($GuestFile)
if (!$guestPath.StartsWith('C:\Lab\',[StringComparison]::OrdinalIgnoreCase)) { throw 'Guest destination must be inside C:\Lab.' }
$dir = [IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($hostPath)).FullName
$temp = Join-Path $dir ([guid]::NewGuid().ToString('N')+'.tmp')
function Wait-Transfer($progress) {
    $progress.WaitForCompletion(45000)
    if (!$progress.Completed -or $progress.ResultCode -ne 0) { throw "VirtualBox file copy failed: $($progress.ResultCode)" }
}
$vb = New-Object -ComObject VirtualBox.VirtualBox
$session = New-Object -ComObject VirtualBox.Session
$vb.FindMachine($VMName).LockMachine($session,1)
try {
    $g = $session.Console.Guest.Sessions |
        Where-Object { $_.Name -eq 'File Manager Session' -and $_.User -eq 'labadmin' -and $_.Status -eq 100 } |
        Sort-Object Id -Descending | Select-Object -First 1
    if (!$g) { throw "Open Machine > File Manager for $VMName and sign in as labadmin." }
    if ($Direction -eq 'ToGuest') {
        $digest = (Get-FileHash -LiteralPath $hostPath).Hash
        if ($ExpectedSHA256 -and $digest -ne $ExpectedSHA256) { throw 'Unexpected host file hash.' }
        if (!$g.FileExists($guestPath,$false)) {
            $stage = $guestPath+'.'+[guid]::NewGuid().ToString('N')+'.part'
            Wait-Transfer ($g.FileCopyToGuest($hostPath,$stage,[int[]]@(0)))
            Wait-Transfer ($g.FileCopyFromGuest($stage,$temp,[int[]]@(0)))
            if ((Get-FileHash -LiteralPath $temp).Hash -ne $digest) { throw 'Staged file digest differs.' }
            $g.FsObjRename($stage,$guestPath,[int[]]@(0))
            [IO.File]::Delete($temp)
        }
        Wait-Transfer ($g.FileCopyFromGuest($guestPath,$temp,[int[]]@(0)))
        if ((Get-FileHash -LiteralPath $temp).Hash -ne $digest) { throw 'Guest file already contains different bytes.' }
    } else {
        Wait-Transfer ($g.FileCopyFromGuest($guestPath,$temp,[int[]]@(0)))
        $digest = (Get-FileHash -LiteralPath $temp).Hash
        if ($ExpectedSHA256 -and $digest -ne $ExpectedSHA256) { throw 'Unexpected guest file hash.' }
        if ([IO.File]::Exists($hostPath)) {
            if ((Get-FileHash -LiteralPath $hostPath).Hash -ne $digest) { throw 'Host file already contains different bytes.' }
        } else { [IO.File]::Move($temp,$hostPath) }
    }
    [pscustomobject]@{HostFile=$hostPath;GuestFile=$guestPath;SHA256=$digest}
} finally {
    if ([IO.File]::Exists($temp)) { [IO.File]::Delete($temp) }
    $session.UnlockMachine()
}
