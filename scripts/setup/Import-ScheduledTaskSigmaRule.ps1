# Copy this entire file into Windows PowerShell 5.1 INSIDE WIN-DETECT-LAB.
# Imports the pinned TASK-01 Sigma rule offline and prints its SHA-256.
& {
    $ErrorActionPreference = 'Stop'
    if ($env:COMPUTERNAME -ne 'WIN-DETECT-LAB') {
        throw 'Run this import only inside the WIN-DETECT-LAB virtual machine.'
    }

    $labExpectedHash = '2F8CA8539179E6851171DD23F0D2E5A690E59B30D949AA6E29D04E7B33F82227'
    $labSourceUrl = 'https://raw.githubusercontent.com/SigmaHQ/sigma/698f0912f571d5fac3bf8c51f5421139834a011c/rules/windows/process_creation/proc_creation_win_schtasks_creation.yml'
    $labRulePath = 'C:\Lab\rules\upstream\proc_creation_win_schtasks_creation.yml'
    $labUtf8 = [System.Text.UTF8Encoding]::new($false)

    # Verbatim upstream rule. Normalise only the clipboard transport's line endings.
    $labRuleText = @'
title: Scheduled Task Creation Via Schtasks.EXE
id: 92626ddd-662c-49e3-ac59-f6535f12d189
status: test
description: Detects the creation of scheduled tasks by user accounts via the "schtasks" utility.
references:
    - https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/schtasks-create
author: Florian Roth (Nextron Systems)
date: 2019-01-16
modified: 2025-10-22
tags:
    - attack.execution
    - attack.persistence
    - attack.privilege-escalation
    - attack.t1053.005
    - attack.s0111
    - car.2013-08-001
    - stp.1u
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        Image|endswith: '\schtasks.exe'
        CommandLine|contains: ' /create '
    filter_main_system_user:
        User|contains: # covers many language settings
            - 'AUTHORI'
            - 'AUTORI'
    filter_optional_msoffice:
        #  schtasks.exe /Create /tn "Microsoft\Office\Office Performance Monitor" /XML "C:\ProgramData\Microsoft\ClickToRun\{9AC08E99-230B-47e8-9721-4577B7F124EA}\Microsoft_Office_Office Performance Monitor.xml"
        ParentImage:
            - 'C:\Program Files\Microsoft Office\root\integration\integrator.exe'
            - 'C:\Program Files (x86)\Microsoft Office\root\integration\integrator.exe'
        Image:
            - 'C:\Windows\System32\schtasks.exe'
            - 'C:\Windows\SysWOW64\schtasks.exe'
        CommandLine|contains: 'Microsoft\Office\Office Performance Monitor'
    condition: selection and not 1 of filter_main_* and not 1 of filter_optional_*
falsepositives:
    - Administrative activity
    - Software installation
level: low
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
