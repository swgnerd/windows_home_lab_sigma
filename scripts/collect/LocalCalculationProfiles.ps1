# Fixed local inputs and stdout for the five preregistered PowerShell train cases.
function Get-LocalCalculationProfile {
    param([Parameter(Mandatory)][string]$RunId)
    switch -CaseSensitive ($RunId) {
        'ps-train-a01' { $body = '$left = 18; $right = 7; $left + $right'; $out = '25'; $label = 'attack' }
        'ps-train-a02' { $body = '$words = ''Morning'',''Brief''; $words -join '' '''; $out = 'Morning Brief'; $label = 'attack' }
        'ps-train-a03' { $body = '$values = 3,6,9; $values.Count'; $out = '3'; $label = 'attack' }
        'ps-train-b01' { $body = '$left = 24; $right = 8; $left + $right'; $out = '32'; $label = 'benign' }
        'ps-train-b02' { $body = '$words = ''Service'',''Summary''; $words -join '' '''; $out = 'Service Summary'; $label = 'benign' }
        default { throw "No fixed calculation for $RunId." }
    }
    [pscustomobject]@{
        RunId = $RunId
        Label = $label
        Body = $body
        Output = $out
        Token = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($body))
    }
}
