# Copy this entire file into Windows PowerShell 5.1 INSIDE WIN-DETECT-LAB.
# Imports a pinned Sigma rule offline. Does not create users or execute Zircolite.
& {
    $ErrorActionPreference = 'Stop'
    if ($env:COMPUTERNAME -ne 'WIN-DETECT-LAB') {
        throw 'Run this import only inside the WIN-DETECT-LAB virtual machine.'
    }

    $labExpectedHash = '6E9C5D7EF5EAAB2ECC8064D6F4176B22D9CD31676AD190CE554414212B7A4206'
    $labSourceUrl = 'https://raw.githubusercontent.com/SigmaHQ/sigma/698f0912f571d5fac3bf8c51f5421139834a011c/rules/windows/process_creation/proc_creation_win_net_user_add.yml'
    $labRulePath = 'C:\Lab\rules\upstream\proc_creation_win_net_user_add.yml'
    $labUtf8 = [System.Text.UTF8Encoding]::new($false)

    # Verbatim upstream rule. Normalise only the clipboard transport's line endings.
    $labRuleText = @'
title: New User Created Via Net.EXE
id: cd219ff3-fa99-45d4-8380-a7d15116c6dc
related:
    - id: b9f0e6f5-09b4-4358-bae4-08408705bd5c
      type: similar
status: test
description: Identifies the creation of local users via the net.exe command.
references:
    - https://eqllib.readthedocs.io/en/latest/analytics/014c3f51-89c6-40f1-ac9c-5688f26090ab.html
    - https://github.com/redcanaryco/atomic-red-team/blob/f339e7da7d05f6057fdfcdd3742bfcf365fee2a9/atomics/T1136.001/T1136.001.md
author: Endgame, JHasenbusch (adapted to Sigma for oscd.community)
date: 2018-10-30
modified: 2023-02-21
tags:
    - attack.persistence
    - attack.t1136.001
logsource:
    category: process_creation
    product: windows
detection:
    selection_img:
        - Image|endswith:
              - '\net.exe'
              - '\net1.exe'
        - OriginalFileName:
              - 'net.exe'
              - 'net1.exe'
    selection_cli:
        CommandLine|contains|all:
            - 'user'
            - 'add'
    condition: all of selection_*
falsepositives:
    - Legitimate user creation.
    - Better use event IDs for user creation rather than command line rules.
level: medium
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
