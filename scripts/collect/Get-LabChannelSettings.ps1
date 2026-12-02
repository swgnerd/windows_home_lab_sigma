[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
if ([Environment]::MachineName -ine 'WIN-DETECT-LAB') {
    throw 'Read channel configuration inside WIN-DETECT-LAB.'
}

$names = @(
    'Security'
    'Microsoft-Windows-Sysmon/Operational'
    'Microsoft-Windows-PowerShell/Operational'
    'Microsoft-Windows-TaskScheduler/Operational'
)
$channels = foreach ($name in $names) {
    $config = $null
    try {
        $config = [System.Diagnostics.Eventing.Reader.EventLogConfiguration]::new($name)
        [ordered]@{
            name = $name
            enabled = $config.IsEnabled
            maximum_size_bytes = $config.MaximumSizeInBytes
            retention_mode = $config.LogMode.ToString()
        }
    } catch {
        [ordered]@{ name = $name; error = $_.Exception.GetBaseException().Message }
    } finally {
        if ($null -ne $config) { $config.Dispose() }
    }
}
[ordered]@{
    computer = [Environment]::MachineName
    observed_utc = [DateTime]::UtcNow.ToString('o')
    source = 'Windows Event Log channel configuration (EventLogConfiguration)'
    channels = @($channels)
} | ConvertTo-Json -Depth 4
