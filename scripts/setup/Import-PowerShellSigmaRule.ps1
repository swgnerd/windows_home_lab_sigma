# Copy this entire file into Windows PowerShell 5.1 INSIDE WIN-DETECT-LAB.
# Imports a pinned Sigma rule offline. Does not execute the test command or Zircolite.
& {
    $ErrorActionPreference = 'Stop'
    if ($env:COMPUTERNAME -ne 'WIN-DETECT-LAB') {
        throw 'Run this import only inside the WIN-DETECT-LAB virtual machine.'
    }

    $labExpectedHash = 'AAA77A412C21E6E98226E130B58F552C9E1A758BB0AE16822225B2FBC284B10C'
    $labSourceUrl = 'https://raw.githubusercontent.com/SigmaHQ/sigma/698f0912f571d5fac3bf8c51f5421139834a011c/rules/windows/process_creation/proc_creation_win_powershell_base64_encoded_cmd.yml'
    $labRulePath = 'C:\Lab\rules\upstream\proc_creation_win_powershell_base64_encoded_cmd.yml'
    $labUtf8 = [System.Text.UTF8Encoding]::new($false)

    # Verbatim upstream rule. Normalise only the clipboard transport's line endings.
    $labRuleText = @'
title: Suspicious Encoded PowerShell Command Line
id: ca2092a1-c273-4878-9b4b-0d60115bf5ea
status: test
description: Detects suspicious powershell process starts with base64 encoded commands (e.g. Emotet)
references:
    - https://app.any.run/tasks/6217d77d-3189-4db2-a957-8ab239f3e01e
author: Florian Roth (Nextron Systems), Markus Neis, Jonhnathan Ribeiro, Daniil Yugoslavskiy, Anton Kutepov, oscd.community
date: 2018-09-03
modified: 2023-04-06
tags:
    - attack.execution
    - attack.t1059.001
logsource:
    category: process_creation
    product: windows
detection:
    selection_img:
        - Image|endswith:
              - '\powershell.exe'
              - '\pwsh.exe'
        - OriginalFileName:
              - 'PowerShell.EXE'
              - 'pwsh.dll'
    selection_cli_enc:
        CommandLine|contains: ' -e' # covers -en and -enc
    selection_cli_content:
        CommandLine|contains:
            - ' JAB'
            - ' SUVYI'
            - ' SQBFAFgA'
            - ' aQBlAHgA'
            - ' aWV4I'
            - ' IAA'
            - ' IAB'
            - ' UwB'
            - ' cwB'
    selection_standalone:
        CommandLine|contains:
            - '.exe -ENCOD '
            - ' BA^J e-' # Reversed
    filter_optional_remote_signed:
        CommandLine|contains: ' -ExecutionPolicy remotesigned '
    condition: selection_img and (all of selection_cli_* or selection_standalone) and not 1 of filter_optional_*
level: high
regression_tests_path: regression_data/rules/windows/process_creation/proc_creation_win_powershell_base64_encoded_cmd/info.yml
'@

    $labRuleText = $labRuleText.Replace("`r`n", "`n").TrimEnd([char[]]"`r`n") + "`n"
    $labRuleBytes = $labUtf8.GetBytes($labRuleText)
    $labHasher = [System.Security.Cryptography.SHA256]::Create()
    try {
        $labEmbeddedHash = [System.BitConverter]::ToString($labHasher.ComputeHash($labRuleBytes)).Replace('-', '')
    }
    finally {
        $labHasher.Dispose()
    }
    if ($labEmbeddedHash -ne $labExpectedHash) {
        throw 'Pasted rule differs from the pinned upstream file. Nothing has been written.'
    }

    if (Test-Path -LiteralPath $labRulePath) {
        if ((Get-FileHash -LiteralPath $labRulePath -Algorithm SHA256).Hash -ne $labExpectedHash) {
            throw 'A different rule already exists at the destination. Preserve it and check the path.'
        }
    }
    else {
        New-Item -ItemType Directory -Path 'C:\Lab\rules\upstream' -Force | Out-Null
        [System.IO.File]::WriteAllBytes($labRulePath, $labRuleBytes)
    }

    [System.IO.File]::WriteAllText(($labRulePath -replace '\.yml$', '.source.txt'), $labSourceUrl + "`n", $labUtf8)
    [System.IO.File]::WriteAllText(($labRulePath -replace '\.yml$', '.sha256'), $labExpectedHash + "`n", $labUtf8)
    $labLicenseNotice = "SigmaHQ rules: Detection Rule License (DRL) 1.1.`nhttps://github.com/SigmaHQ/Detection-Rule-License`nOriginal authors are preserved in the YAML.`n"
    [System.IO.File]::WriteAllText(($labRulePath -replace '\.yml$', '.license.txt'), $labLicenseNotice, $labUtf8)

    $labActualHash = Get-FileHash -LiteralPath $labRulePath -Algorithm SHA256
    if ($labActualHash.Hash -ne $labExpectedHash) {
        throw 'The saved rule failed SHA-256 verification.'
    }
    $labActualHash | Format-List Path, Hash
    Write-Host 'Rule imported; SHA-256 matches the pinned upstream file.'
}
