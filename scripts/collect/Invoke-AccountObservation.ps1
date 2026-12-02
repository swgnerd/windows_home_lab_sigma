function Invoke-AccountObservation {
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Run, [Parameter(Mandatory)][string]$Dir, [switch]$GuideGui)

    $ErrorActionPreference = 'Stop'
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [Security.Principal.WindowsPrincipal]::new($identity)
    if ($env:COMPUTERNAME -ine 'WIN-DETECT-LAB' -or $identity.Name -ine 'WIN-DETECT-LAB\labadmin' -or
        ![Environment]::Is64BitProcess -or $PSVersionTable.PSVersion.ToString(2) -ne '5.1' -or
        !$principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Откройте Windows PowerShell 5.1 x64 от администратора под labadmin в WIN-DETECT-LAB.'
    }
    $name = [string]$Run.account_name
    $method = [string]$Run.method
    $inputContract = [string]$Run.gui_input_contract
    if ($inputContract -and ($inputContract -cne 'blank-fields-v1' -or $Run.dataset -cne 'train' -or
        $method -cne 'gui-create' -or $Run.run_id -cnotin 'acc-train-a02','acc-train-b02')) {
        throw 'Неизвестная версия паспорта для ввода в оснастке.'
    }
    $methods = @{
        'acc-train-a01'='cmd-create'; 'acc-train-a02'='gui-create'; 'acc-train-a03'='ps-create'
        'acc-train-b01'='cmd-create'; 'acc-train-b02'='gui-create'; 'acc-train-b03'='ps-create'
        'acc-train-b04'='net-list'; 'acc-train-b05'='ps-read'; 'acc-train-b06'='gui-read'
    }
    $create = $method -like '*-create'
    $label = if ($Run.run_id -like 'acc-train-a*') { 'attack' } else { 'benign' }
    $description = if ($Run.run_id -ceq 'acc-train-a03') { 'Monthly reports' } else { '' }
    if (!$methods.ContainsKey($Run.run_id) -or $method -cne $methods[$Run.run_id] -or
        $Run.label -cne $label -or [string]$Run.description -cne $description -or
        ($create -and $name -cnotmatch '^Office-[0-9]{4}$') -or (!$create -and $name -cne 'labadmin')) {
        throw 'Карточка не совпадает с планом лаборатории ACCOUNT-01.'
    }

    function Read-State {
        # Enumerating the local SAM propagates provider failures. An empty result then means an absent name.
        Get-LocalUser -ErrorAction Stop | Where-Object { $_.Name -ieq $name }
    }
    function Save-Observation([string]$path, $value) {
        $temp = "$path.$([guid]::NewGuid().ToString('N')).tmp"
        try {
            [IO.File]::WriteAllText($temp, ($value | ConvertTo-Json -Depth 8), [Text.UTF8Encoding]::new($true))
            [IO.File]::Move($temp, $path)
        } finally { [IO.File]::Delete($temp) }
    }
    $dirPath = [IO.Directory]::CreateDirectory($Dir).FullName
    $actionPath = Join-Path $dirPath 'action.json'
    if ([IO.File]::Exists($actionPath)) {
        $saved = Get-Content -LiteralPath $actionPath -Raw -Encoding UTF8 | ConvertFrom-Json
        if ($saved.run_id -cne $Run.run_id -or $saved.label -cne $label -or $saved.method -cne $method -or
            [string]$saved.gui_input_contract -cne $inputContract -or
            $saved.account_name -cne $name -or $saved.expected_description -cne $description -or
            $saved.actor_sid -ne $identity.User.Value) { throw "Карточка и сохранённое действие различаются: $actionPath" }
        return $saved
    }
    $marker = Join-Path $dirPath 'action-started.json'
    if ([IO.File]::Exists($marker)) { throw "Предыдущая попытка прервалась. Проверить $marker и учётку $name." }
    $system = Join-Path $env:WINDIR 'System32'
    $powershell = Join-Path $system 'WindowsPowerShell\v1.0\powershell.exe'
    $operatorCommand = $null
    $interactive = $method -in 'cmd-create','ps-create','gui-create','gui-read'
    switch ($method) {
        'cmd-create' {
            $image = Join-Path $system 'cmd.exe'
            $childArgs = @('/D')
            $operatorCommand = "net user $name * /add /active:no"
            Write-Host 'В отдельном окне cmd выполните команду ниже. Дважды введите отдельный лабораторный пароль. Ввод скрыт. После сообщения об успехе введите exit в том же окне.'
        }
        'ps-create' {
            $image = $powershell
            $childArgs = @('-NoProfile')
            $operatorCommand = "New-LocalUser -Name '$name' -Disabled -NoPassword"
            if ($description) { $operatorCommand += " -Description '$description'" }
            Write-Host 'В новом окне PowerShell выполните команду ниже. После появления результата введите exit.'
        }
        'gui-create' {
            $image = Join-Path $system 'mmc.exe'
            $childArgs = @((Join-Path $system 'lusrmgr.msc'))
            if ($GuideGui) {
                Write-Host 'В открывшейся оснастке щёлкните правой кнопкой по Users и выберите New User.'
                Write-Host "В верхнем поле User name наберите вручную: $name" -ForegroundColor Cyan
                Write-Host 'Оставьте Full name и Description пустыми. Отметьте Account is disabled. Сверьте User name и нажмите Create.'
                Write-Host "Закройте форму кнопкой Close. Нажмите F5 в Users и найдите строку $name. Затем закройте оснастку."
                Write-Host 'Когда PowerShell спросит, какую строку вы увидели, введите её имя. Если подтвердить условия не удалось, введите ?.'
            } elseif ($inputContract) {
                Write-Host "В Users откройте New User. В User name введите $name."
                Write-Host 'Перед Create убедитесь, что Full name и Description пусты, а Account is disabled отмечен. Нажмите Create.'
                Write-Host "Закройте диалог кнопкой Close. В списке Users найдите $name (F5 обновляет список). Оставьте свойства как есть и закройте оснастку."
            } else {
                Write-Host "Откройте Users > New User. Введите имя $name. Оставьте Full name и Description пустыми. Перед Create включите Account is disabled. После создания закройте оснастку."
            }
        }
        'gui-read' {
            $image = Join-Path $system 'mmc.exe'
            $childArgs = @((Join-Path $system 'lusrmgr.msc'))
            Write-Host 'Откройте Users, найдите учётку, под которой вы вошли в лабораторию, и запомните точное имя из списка. Закройте оснастку.'
        }
        'net-list' {
            $image = Join-Path $system 'net.exe'
            $childArgs = @('user')
        }
        'ps-read' {
            $image = $powershell
            $childArgs = @('-NoProfile','-NonInteractive','-Command','"(Get-LocalUser -Name ''labadmin'' -ErrorAction Stop).SID.Value"')
        }
    }
    if ($operatorCommand) { Write-Host $operatorCommand -ForegroundColor Cyan }
    if ($GuideGui) {
        do {
            $ready = Read-Host 'Сейчас просто нажмите Enter. Имя вводится в следующем окне'
        } while ($ready)
    } elseif ($interactive) { $null = Read-Host 'Когда готовы, нажмите Enter, чтобы открыть окно для этого действия' }
    $beforeAudit = Get-AccountAuditObservation
    $before = Read-State
    if ($create -and $before) { throw "Имя $name уже занято до измерения. Учётка сохранена." }
    if (!$create -and (!$before -or $before.SID.Value -ne $identity.User.Value)) {
        throw 'Сверка контрольной записи labadmin перед действием не прошла.'
    }
    $prepared = [ordered]@{run_id=$Run.run_id; method=$method; account_name=$name; before_exists=[bool]$before
        before_sid=$before.SID.Value; actor_sid=$identity.User.Value; prepared_utc=[datetime]::UtcNow.ToString('o')}
    if ($inputContract) { $prepared.gui_input_contract = $inputContract }
    Save-Observation $marker $prepared

    $record = [ordered]@{
        run_id=$Run.run_id; dataset='train'; label=$label; method=$method; account_name=$name
        host=$env:COMPUTERNAME; user=$identity.Name; actor_sid=$identity.User.Value; parent_pid=$PID
        image=$image; arguments=$childArgs; operator_command=$operatorCommand; expected_description=$description
        target_sid=$null; before_exists=[bool]$before; before_sid=$before.SID.Value
        after_exists=$null; after_enabled=$null; after_description=$null; after_full_name=$null; after_group_sids=@()
        process_id=$null; start_utc=$null; end_utc=$null; stdout=@(); stderr=@(); observed_name=$null
        action_exit_code=$null; action_success=$false; action_error=$null; audit_before=$beforeAudit
    }
    if ($inputContract) {
        $record.gui_input_contract = $inputContract
        $record.gui_confirmation = $null
        $record.gui_fields_confirmed = $false
        $record.gui_confirmation_utc = $null
        $record.gui_groups_verified = $false
    }
    $startArgs = @{FilePath=$image; ArgumentList=$childArgs; WorkingDirectory=$system; PassThru=$true}
    if (!$interactive) {
        $startArgs.WindowStyle = 'Hidden'
        $startArgs.RedirectStandardOutput = Join-Path $dirPath 'stdout.txt'
        $startArgs.RedirectStandardError = Join-Path $dirPath 'stderr.txt'
    }
    $process = $null
    $record.start_utc = [datetime]::UtcNow.ToString('o')
    try {
        $process = Start-Process @startArgs
        $record.process_id = $process.Id
        if ($method -eq 'cmd-create') {
            Write-Host 'Пакет ждёт закрытия cmd. Если перед вами по-прежнему PowerShell, переключитесь в окно командной строки через Alt+Tab внутри виртуалки.'
        }
        # On WinPS 5.1, obtain the handle before waiting so ExitCode remains available.
        $null = $process.Handle
        $process.WaitForExit()
        $record.end_utc = [datetime]::UtcNow.ToString('o')
        $record.action_exit_code = $process.ExitCode
        if ($method -eq 'gui-read') {
            do {
                $record.observed_name = ([string](Read-Host 'Введите имя, увиденное в списке Users. Если не успели его увидеть, введите ?')).Trim()
            } while (!$record.observed_name)
        }
        if (!$interactive) {
            $encoding = [Text.Encoding]::GetEncoding([Globalization.CultureInfo]::CurrentCulture.TextInfo.OEMCodePage)
            $record.stdout = [IO.File]::ReadAllLines($startArgs.RedirectStandardOutput,$encoding)
            $record.stderr = [IO.File]::ReadAllLines($startArgs.RedirectStandardError,$encoding)
        }
        $after = Read-State
        $record.after_exists = [bool]$after
        if ($after) {
            $record.target_sid = $after.SID.Value
            $record.after_enabled = $after.Enabled
            $record.after_description = [string]$after.Description
            $record.after_full_name = [string]$after.FullName
        }
        if (!$after -or $after.Name -cne $name) { throw "После действия не найдена ожидаемая запись $name." }
        if ($create) {
            if ($after.Enabled) { throw "Учётка $name осталась включённой." }
            if ([string]$after.Description -cne $description) { throw "Поле Description учётки $name отличается от паспорта." }
            if (!$inputContract -and $after.FullName) { throw "У учётки $name заполнено поле Full name. По паспорту оно пустое." }
            if ($after.SID.AccountDomainSid.Value -ne $identity.User.AccountDomainSid.Value) { throw "Домен SID учётки $name отличается от локального." }
            $groups = @(Get-LocalGroup -ErrorAction Stop)
            if ($inputContract -and 'S-1-5-32-544' -notin $groups.SID.Value) { throw 'Проверка списка локальных групп не завершена.' }
            $record.after_group_sids = @(foreach ($group in $groups) {
                $members = @(Get-LocalGroupMember -SID $group.SID -ErrorAction Stop)
                if (@($members | Where-Object { $_.SID.Value -eq $after.SID.Value }).Count) { $group.SID.Value }
            })
            if (@($record.after_group_sids | Where-Object { $_ -ne 'S-1-5-32-545' }).Count) {
                throw "У новой записи $name обнаружена дополнительная локальная группа."
            }
            if ($inputContract) {
                $record.gui_groups_verified = $true
                if ($record.action_exit_code -ne 0) { throw "Оснастка завершилась с кодом $($record.action_exit_code)." }
                Write-Host 'Подтвердите то, что увидели: до нажатия Create поля Full name и Description были пусты, Account is disabled был отмечен. После создания запись появилась в Users, её свойства остались без ручных изменений.'
                do {
                    $answer = ([string](Read-Host "Если всё так, введите имя только что созданной строки, которую вы увидели в Users (эта попытка — $name). Если не убедились, введите ?")).Trim()
                    if ($answer -and $answer -cne $name -and $answer -cne '?') {
                        Write-Host 'Введено другое имя. Если вы видели созданную строку и проверили условия, исправьте ввод. Иначе введите ?.'
                    }
                } until ($answer -ceq $name -or $answer -ceq '?')
                $record.gui_confirmation = $answer
                $record.gui_confirmation_utc = [datetime]::UtcNow.ToString('o')
                $record.gui_fields_confirmed = $record.gui_confirmation -ceq $name
                if (!$record.gui_fields_confirmed) { throw 'Оператор не подтвердил условия ввода в оснастке.' }
                if ($record.after_full_name -cnotin '',$name) { throw "Значение Full name учётки $name выходит за пределы паспорта." }
            }
        } else {
            if ($after.SID.Value -ne $record.before_sid -or $after.Enabled -ne $before.Enabled) { throw 'Контрольная запись изменилась во время прогона.' }
            if (!$interactive -and $record.action_exit_code -ne 0) {
                throw "Ошибка чтения учёток, код $($record.action_exit_code)."
            }
            if ($method -eq 'net-list' -and !(($record.stdout -split '\s+') -ccontains $name)) { throw 'В выводе net user отсутствует labadmin.' }
            if ($method -eq 'ps-read' -and ($record.stdout.Count -ne 1 -or $record.stdout[0].Trim() -cne $record.before_sid)) { throw 'Дочерний PowerShell вернул неожиданный SID.' }
            if ($method -eq 'gui-read' -and ![string]::Equals($record.observed_name, $after.Name, [StringComparison]::OrdinalIgnoreCase)) {
                throw 'Введённое имя отличается от контрольной записи.'
            }
        }
        $record.action_success = $true
    } catch { $record.action_error = $_.Exception.Message }
    finally {
        if (!$record.end_utc) { $record.end_utc = [datetime]::UtcNow.ToString('o') }
        if ($process) { $process.Dispose() }
    }
    Save-Observation $actionPath $record
    [pscustomobject]$record
}
