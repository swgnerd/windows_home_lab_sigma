# Паспорта сценариев

## ps-train-b03 · Заголовок отчёта

Паспорт подготовлен 22 ноября 2026 года до запуска. Основание — [план v1](../../data/labels/run-plan-v1.json), профиль `ps_plain`. Единица оценки — один запуск дочернего процесса в VM.

| Поле | Запланированное значение |
|---|---|
| Правило, набор, метка | PS-01 · train · benign |
| Техника и способ | T1059.001 (группа правила), разрешённый ручной запуск, `atomic_guid` пуст |
| Назначение | Блок подготовки локального отчёта печатает фиксированный заголовок |
| Среда | WIN-DETECT-LAB, Windows PowerShell 5.1 x64, сеанс labadmin. Действие выполняется с правами родительского сеанса. |
| Вход | Отдельный `powershell.exe` с ключами `-NoProfile -NonInteractive -Command`; текст команды — `Write-Output 'Workstation inventory report'` |
| Успех действия | Ровно одна строка stdout `Workstation inventory report`, код дочернего процесса 0 |
| Основное свидетельство для Sigma | Sysmon/Operational, Event ID 1. Сверить время, хост, Image, CommandLine, ParentProcessId и RecordId целевого события. |
| Дополнительные журналы | PowerShell/Operational, событие 4104 с текстом дочернего процесса при включённом аудите. Для общей оценки сохранить также Security за окно. |
| Ожидаемые целевые совпадения baseline | PS-01 = 0, ACCOUNT-01 = 0, TASK-01 = 0. Нейтральный заголовок нужен только для сверки вывода. |
| Версии правил | SigmaHQ `698f0912f571d5fac3bf8c51f5421139834a011c`; UUID и SHA-256 — в [реестре](../../docs/rule-selection.md). |
| Очистка | Дочерний процесс завершится сам. Сохраняем артефакты прогона. |

### Выполнение в гостевой системе

Вставить блок целиком один раз в Windows PowerShell 5.1 x64 внутри WIN-DETECT-LAB. Новая папка выделяет отдельное место под доказательства. При наличии папки команда остановится, чтобы сохранить предыдущее измерение.

```powershell
& {
    $ErrorActionPreference = 'Stop'
    if ($env:COMPUTERNAME -ne 'WIN-DETECT-LAB') { throw 'Open PowerShell in WIN-DETECT-LAB.' }

    $dir = 'C:\Lab\evidence\ps-train-b03'
    New-Item -Path $dir -ItemType Directory | Out-Null
    $exe = "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe"
    $command = "Write-Output 'Workstation inventory report'"
    $user = [Security.Principal.WindowsIdentity]::GetCurrent().Name

    $start = [datetime]::UtcNow.ToString('o')
    $lines = @(& $exe -NoProfile -NonInteractive -Command $command)
    $exitCode = $LASTEXITCODE
    $end = [datetime]::UtcNow.ToString('o')

    $record = [pscustomobject]@{
        run_id = 'ps-train-b03'; host = $env:COMPUTERNAME; user = $user
        parent_pid = $PID; image = $exe; command = $command
        start_utc = $start; end_utc = $end
        stdout = $lines; action_exit_code = $exitCode
        action_success = ($exitCode -eq 0 -and $lines.Count -eq 1 -and $lines[0] -ceq 'Workstation inventory report')
    }
    $record | ConvertTo-Json | Set-Content -LiteralPath "$dir\action.json" -Encoding UTF8
    $record | Format-List stdout, action_exit_code, action_success, start_utc, end_utc
}
```

Пользователь подтвердил `action_success=True`, код 0 и сохранение `C:\Lab\evidence\ps-train-b03\action.json` в VM. Поле `parent_pid` относится к оболочке, запустившей дочерний PowerShell. Фактические UTC-границы, номера событий и вывод Sigma берём из артефактов соответствующего прогона.

### Экспорт и сверка с правилами

1. В административном Windows PowerShell 5.1 гостевой машины выполнить [экспорт](../../scripts/collect/Export-PsTrainB03.ps1). Он использует сохранённые границы действия и создаёт новый каталог экспорта. Для атрибуции целевого Sysmon 1 нужны хост, исполняемый файл, командная строка, время и родительский PID. Зафиксировать EventRecordID и PID найденного дочернего процесса. В PowerShell/Operational найти дополнительное свидетельство 4104 по дочернему PID и тексту команды.
2. Выполнить [анализ](../../scripts/validate/Test-PsTrainB03Rules.ps1) на этом экспорте. Вход PS-01 и TASK-01 — Sysmon; вход ACCOUNT-01 — Security. Запись о создании пользователя из другого окна, если она используется как положительный контроль исполнения ACCOUNT-01, помечается отдельно. Сравнить число целевых совпадений с планом только после проверки входа и обработки.
3. Сохранить исходный `action.json`, набор проверенных EVTX, номера событий, вывод всех трёх правил и контрольные суммы. После переноса и сверки хешей связать измеренные значения с `ps-train-b03` в журнале фактических прогонов.

## ps-train-b04 · Подсчёт элементов массива

Паспорт подготовлен 22 ноября 2026 года до запуска. Единица оценки — один запуск дочернего процесса Windows PowerShell с обычным параметром `-Command`. [План v1](../../data/labels/run-plan-v1.json)

| Поле | Запланированное значение |
|---|---|
| Сценарий и разметка | `PS-01`, профиль `ps_plain`, набор `train`, метка `benign` |
| Цель и способ | Разрешённый ручной подсчёт количества значений в локальном отчёте. Группа техники `T1059.001`, поле `atomic_guid` пустое. |
| Среда | `WIN-DETECT-LAB`, пользователь `labadmin`, Windows PowerShell 5.1 x64 |
| Вход | Фиксированный массив `10, 20, 30, 40`. Дочерний `powershell.exe` получает `-NoProfile -NonInteractive -Command` и текст `@(10, 20, 30, 40).Count`. |
| Успех действия | Ровно одна строка стандартного вывода `4` и код завершения дочернего процесса `0` |
| Ожидаемые целевые совпадения | `PS-01 = 0`, `ACCOUNT-01 = 0`, `TASK-01 = 0` |
| Версия правил | SigmaHQ `698f0912f571d5fac3bf8c51f5421139834a011c`. [Версии и SHA-256](../../docs/rule-selection.md) |
| Проверка по журналам | Найти Sysmon 1 по хосту, времени, Image, CommandLine и ParentProcessId. Записать EventRecordID и PID ребёнка. В PowerShell/Operational проверить 4104 по этому PID и тексту команды. Security за окно нужен для ACCOUNT-01. |
| Что сохраняем | `C:\Lab\evidence\ps-train-b04\action.json` с фактическими UTC-границами, выводом и кодом процесса. Дочерний процесс завершается сам. |

### Выполнение в гостевой системе

Вставить блок целиком один раз в Windows PowerShell виртуалки. Каталог создаётся до начала измерения. Если он уже существует, команда остановится до запуска дочернего процесса.

```powershell
& {
    $ErrorActionPreference = 'Stop'
    $user = [Security.Principal.WindowsIdentity]::GetCurrent().Name
    if ($user -ine 'WIN-DETECT-LAB\labadmin' -or $env:COMPUTERNAME -ine 'WIN-DETECT-LAB') {
        throw 'Open Windows PowerShell as labadmin in WIN-DETECT-LAB.'
    }
    if ($PSVersionTable.PSVersion.ToString(2) -ne '5.1' -or ![Environment]::Is64BitProcess) {
        throw 'Use 64-bit Windows PowerShell 5.1.'
    }
    $dir = 'C:\Lab\evidence\ps-train-b04'
    New-Item -Path $dir -ItemType Directory | Out-Null
    $exe = "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe"
    $command = '@(10, 20, 30, 40).Count'

    $start = [datetime]::UtcNow.ToString('o')
    $lines = @(& $exe -NoProfile -NonInteractive -Command $command)
    $code = $LASTEXITCODE
    $end = [datetime]::UtcNow.ToString('o')

    $record = [pscustomobject]@{
        run_id = 'ps-train-b04'
        host = $env:COMPUTERNAME
        user = $user
        parent_pid = $PID
        image = $exe
        command = $command
        start_utc = $start
        end_utc = $end
        stdout = $lines
        action_exit_code = $code
        action_success = ($code -eq 0 -and $lines.Count -eq 1 -and $lines[0] -ceq '4')
    }
    $record | ConvertTo-Json | Set-Content -LiteralPath "$dir\action.json" -Encoding UTF8
    $record | Format-List stdout, action_exit_code, action_success, start_utc, end_utc
}
```

### Экспорт и проверка трёх правил

На хосте открыть PowerShell в корне проекта и скопировать блок для виртуалки командой ниже. Два файла обслуживают оба прогона с обычным `-Command`. Переменная внутри блока выбирает `ps-train-b04`.

```powershell
$steps = @(
    '& {'
    '$ErrorActionPreference = "Stop"'
    '$PsPlainRunId = "ps-train-b04"'
    (Get-Content -LiteralPath '.\scripts\collect\Export-PsTrainB03.ps1' -Raw -Encoding UTF8 -ErrorAction Stop)
    (Get-Content -LiteralPath '.\scripts\validate\Test-PsTrainB03Rules.ps1' -Raw -Encoding UTF8 -ErrorAction Stop)
    '}'
)
$steps -join [Environment]::NewLine | Set-Clipboard
```

В WIN-DETECT-LAB открыть Windows PowerShell ISE 5.1 x64 от имени администратора, создать новую вкладку сценария, вставить текст и нажать F5. Экспорт использует UTC из уже сохранённого `action.json`. В выводе сверить `CommandLine` с паспортом и записать Sysmon `RecordId`. В `source.json` сохраняются поля процесса и доступные номера событий PowerShell 4104.

В таблице Zircolite сверить `TargetHits` с ожиданиями паспорта. `OtherHits` учитывает прочие совпадения, `ReferenceHits` отдельно показывает добавленное контрольное событие Security 4720 из более раннего окна, если оно использовалось. Статусы `INCOMPLETE`, `CENSUS_SKIPPED` и `ERROR` требуют проверки причины в `Note` соответствующей строки. Сохранить напечатанный путь к `comparison.json` вместе с каталогом экспорта и файлами `sha256.txt`.

### Результат по выводу из виртуалки

Дочерний PowerShell вывел одну строку `4` и завершился с кодом `0`. Все три правила получили `PASS`. Ожидание по целевому действию подтвердилось у каждого правила (`TargetHits = 0`). Фоновых совпадений также не было (`OtherHits = 0`). Правило ACCOUNT-01 обработало 24 события Security и дало одно контрольное совпадение с более ранним событием 4720. Правила PS-01 и TASK-01 обработали по два события из одного экспорта Sysmon, у обоих `ReferenceHits = 0`.

В гостевом `source.json` целевой процесс связан с событием Sysmon 1, `EventRecordID = 5976`, PID `8380`. Командная строка совпадает с паспортом.

```text
"C:\WINDOWS\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -Command "@(10, 20, 30, 40).Count"
```

На хосте SHA-256 архива `1640AEFE60A18C2834DDA241D2130AFC39D79A11EA15D455F98AC4755CC8614E` совпал с выводом виртуалки и файлом `.zip.sha256`. Проверены 19 файлов и версии трёх правил. В исходных EVTX найдены целевая запись Sysmon 5976 и контрольная запись Security 23134, созданная до начала прогона. В журнале зарегистрирована одна строка `ps-train-b04` с меткой `benign` в наборе `train` и статусом `success`. [Результаты правил](../../data/raw/ps-train-b04/analysis/comparison.json) · [Журнал прогонов](../../data/labels/runs.csv)

## ps-train-b05 · Сумма двух столбцов строки

Паспорт подготовлен 22 ноября 2026 года до измерения. Цель — проверить реакцию исходных правил на разрешённый локальный сценарий PowerShell, который считает итог строки отчёта. [План v1](../../data/labels/run-plan-v1.json)

| Поле | Запланированное значение |
|---|---|
| Сценарий и разметка | `PS-01`, профиль `ps_file`, набор `train`, метка `benign` |
| Техника и способ | Группа правила `T1059.001`, ручной запуск, поле `atomic_guid` пустое |
| Среда и файл | `WIN-DETECT-LAB`, пользователь `labadmin`, Windows PowerShell 5.1 x64. Локальный файл `C:\Lab\Get-RowTotal.ps1` |
| SHA-256 файла до запуска | `E8E471AE1EE8A374E9CEEBC86EC1AE736CB178441AE4C8C0F1DBB6C64F127947`. Получен из вывода `Get-FileHash` в виртуалке. |
| Вход | Одна фиксированная строка `12,8` внутри скрипта. Запятая разделяет два целых числа. Скрипт складывает значения столбцов. |
| Действие и критерий успеха | Один запуск дочернего `powershell.exe` с `-NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File C:\Lab\Get-RowTotal.ps1`. Ожидаем ровно одну строку вывода `20` и код завершения `0`. |
| Ожидаемые целевые совпадения | `PS-01 = 0`, `ACCOUNT-01 = 0`, `TASK-01 = 0`. Версия SigmaHQ `698f0912f571d5fac3bf8c51f5421139834a011c`. |
| Свидетельства | Сохранить SHA-256 подготовленного скрипта до запуска. При измерении записать UTC-границы, PID родителя, вывод и код дочернего процесса. В Sysmon 1 сверить путь после `-File`, хост, пользователя и родительский PID, записать EventRecordID. В PowerShell 4104 проверить текст по PID ребёнка, для ACCOUNT-01 сохранить Security за окно. |

### Подготовка файла до измерения

В Windows PowerShell гостевой машины выполнить следующий блок. Он создаёт файл и выводит его имя. Подготовка завершается до начала измеряемого окна.

```powershell
$text = @'
$row = '12,8'
$left, $right = $row -split ','
[int]$left + [int]$right
'@
New-Item -Path 'C:\Lab\Get-RowTotal.ps1' -ItemType File -Value $text -ErrorAction Stop
```

### Измеряемый запуск

Выполнить блок один раз в Windows PowerShell 5.1 x64 под `labadmin` в виртуалке. Перед запуском блок сверяет SHA-256. Уникальный каталог сохраняет первый результат при повторной вставке. Время, PID родителя, путь к файлу, аргументы и фактический вывод сохраняются в `C:\Lab\evidence\ps-train-b05\action.json`.

```powershell
& {
    $ErrorActionPreference = 'Stop'
    $user = [Security.Principal.WindowsIdentity]::GetCurrent().Name
    if ($env:COMPUTERNAME -ine 'WIN-DETECT-LAB' -or $user -ine 'WIN-DETECT-LAB\labadmin' -or
        $PSVersionTable.PSVersion.ToString(2) -ne '5.1' -or ![Environment]::Is64BitProcess) {
        throw 'Use 64-bit Windows PowerShell 5.1 as labadmin in WIN-DETECT-LAB.'
    }
    $file = 'C:\Lab\Get-RowTotal.ps1'
    $hash = (Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash
    if ($hash -ne 'E8E471AE1EE8A374E9CEEBC86EC1AE736CB178441AE4C8C0F1DBB6C64F127947') {
        throw 'Script hash differs from the passport.'
    }
    $dir = 'C:\Lab\evidence\ps-train-b05'
    New-Item -Path $dir -ItemType Directory | Out-Null
    $exe = "$PSHOME\powershell.exe"
    $childArgs = @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'RemoteSigned', '-File', $file)

    $start = [datetime]::UtcNow.ToString('o')
    $lines = @(& $exe @childArgs)
    $code = $LASTEXITCODE
    $end = [datetime]::UtcNow.ToString('o')

    $record = [pscustomobject]@{
        run_id = 'ps-train-b05'
        host = $env:COMPUTERNAME
        user = $user
        parent_pid = $PID
        image = $exe
        arguments = $childArgs
        script_path = $file
        script_sha256 = $hash
        start_utc = $start
        end_utc = $end
        stdout = $lines
        action_exit_code = $code
        action_success = ($code -eq 0 -and $lines.Count -eq 1 -and $lines[0] -ceq '20')
    }
    $record | ConvertTo-Json | Set-Content -LiteralPath "$dir\action.json" -Encoding UTF8
    $record | Format-List stdout, action_exit_code, action_success
}
```

В виртуалке пользователь получил одну строку вывода `20`, код процесса `0` и `action_success = True`. Это подтверждает выполнение действия по критерию паспорта.

### Экспорт журналов запуска

В гостевом Windows PowerShell 5.1 от имени администратора выполнить [экспортёр](../../scripts/collect/Export-PsTrainB03.ps1), задав `$PsPlainRunId = 'ps-train-b05'` в вызывающей области. Экспортёр использует время из сохранённого `action.json` и печатает путь к отдельному каталогу `export-…` с EVTX, `source.json` и `sha256.txt`. Зафиксировать строку `Sysmon 1` и командную строку целевой записи. Для сценария `-File` в Sysmon виден путь к скрипту. Дополнительное свидетельство 4104 проверяется по дочернему PID, пути и тексту файла.

По выводу экспортёра из виртуалки запись Sysmon 1 с `EventRecordID = 6086` содержит запуск `-File C:\Lab\Get-RowTotal.ps1`. PID дочернего процесса — `9772`, родительского — `8360`. С этим запуском связана запись PowerShell 4104 с `EventRecordID = 967`. В Security есть записи за окно, число событий 4720 в интервале действия равно нулю. Для проверки исполнения ACCOUNT-01 экспортёр выбрал более раннюю контрольную запись 4720 с `EventRecordID = 23134`.

Каталог экспорта в виртуалке — `C:\Lab\evidence\ps-train-b05\export-d08ae3f5c1f64415aea9377b51177bf6`. Для проверки трёх правил передать этот путь в `$PsPlainExportPath` и идентификатор `ps-train-b05` в `$PsPlainRunId` в вызывающей области. Фактические совпадения взять из `comparison.json` после анализа. [Анализатор](../../scripts/validate/Test-PsTrainB03Rules.ps1)

### Результат по выводу из виртуалки

Проверка привязана к целевому событию Sysmon 1 с `EventRecordID = 6086` и PID `9772`. По таблице Zircolite из виртуалки фактический результат совпал с ожиданием для разрешённого запуска `Get-RowTotal.ps1`.

| Правило | Статус | TargetHits | OtherHits | ReferenceHits | ProcessedEvents |
|---|---|---:|---:|---:|---:|
| ACCOUNT-01 | PASS | 0 | 0 | 1 | 3 |
| PS-01 | PASS | 0 | 0 | 0 | 2 |
| TASK-01 | PASS | 0 | 0 | 0 | 2 |

PS-01 и TASK-01 обработали одни и те же два события Sysmon. Единственное совпадение ACCOUNT-01 соответствует добавленной контрольной записи Security 4720 с `EventRecordID = 23134`, созданной до измерения. Гостевой отчёт сохранён в `C:\Lab\results\ps-train-b05\analysis-191a0f683dab4a8d97846b5277865b44\comparison.json`.

После переноса SHA-256 архива `ps-train-b05-0685fcd214344d8b88b52d63c985eebb.zip` совпал с гостевым файлом `.sha256` и строкой из консоли виртуалки: `F3EADF28A22981053FEAD483D8218BBCD6D9F61FB59101991F309FAA8674A64C`. На хосте проверены 20 файлов и версии трёх правил. В EVTX подтверждены запись Sysmon № 6086 (PID 9772, родитель 8360), запись PowerShell 4104 № 967 с текстом архивной копии скрипта и более ранняя запись Security 4720 № 23134. Прогон зарегистрирован одной строкой как `train / benign / success`. [Сравнение правил](../../data/raw/ps-train-b05/analysis/comparison.json) · [Журнал прогонов](../../data/labels/runs.csv)

## ps-train-b06 · Чтение имени папки

| Поле паспорта | Значение до запуска |
|---|---|
| Набор и метка | `train / benign`, сценарий PS-01 |
| Подготовка | До начала измерения подготовить папку `C:\Lab\MonthlyReports` и файл `C:\Lab\Get-ReportFolder.ps1`. SHA-256 файла — `9DCDE5C0B6B3BA3899C7868E2784DB3EA08829D94756A8A7F297AE3F4EB7E5B8`. |
| Действие | В WIN-DETECT-LAB под `labadmin` дочерний Windows PowerShell 5.1 открывает скрипт с параметром `-File`. Скрипт читает имя папки и выводит его. |
| Успех действия | Код завершения 0 и одна строка вывода `MonthlyReports`. |
| Свидетельство | В исходном EVTX найти событие Sysmon 1 по времени действия, имени пользователя, образу, родительскому PID и командной строке. Записать EventRecordID и PID дочернего процесса. Дополнительная запись PowerShell 4104 связывается с дочерним PID, путём и текстом скрипта. |
| Ожидание до измерения | Для исходных ACCOUNT-01, PS-01 и TASK-01 ожидается по 0 целевых совпадений. Более ранняя контрольная запись Security 4720 учитывается отдельно. Фактические результаты берутся из отчёта Zircolite. |

### Один файл для виртуалки

В File Manager перенести `Run-Lab.ps1` из папки проекта `data\raw\transfer-train` в `C:\Lab` виртуалки. В гостевом Windows PowerShell 5.1 от имени администратора выполнить одну команду.

```powershell
powershell -NoProfile -ExecutionPolicy RemoteSigned -File C:\Lab\Run-Lab.ps1
```

По умолчанию выбран B06. Скрипт готовит входные данные, измеряет действие, экспортирует журналы, запускает три правила и сохраняет ZIP и `.zip.sha256` в `C:\Lab\transfer`. Итог печатается в строке `Rules`. При повторном запуске с сохранённым `action.json` скрипт продолжает обработку исходного действия. Если архив готов, повторный запуск сверяет его хеш и показывает путь. Для B03–B05 тот же файл с параметром `-RunId` обрабатывает ранее сохранённое действие.

Архив и его файл с хешем перенести из виртуалки в `data\raw\transfer-train` на хосте. Для проверки перенесённых пар и регистрации завершённых результатов в `runs.csv` выполнить команду в корне проекта на хосте. Несколько пар можно переносить вместе. Если для результата нужна ручная разметка, импортёр сообщит об этом.

```powershell
.\scripts\collect\Import-TrainInbox.ps1 -Inbox .\data\raw\transfer-train
```

Готовый гостевой файл можно заново собрать в корне проекта командой `.\scripts\setup\New-TrainKit.ps1`. [Сборщик файла](../../scripts/setup/New-TrainKit.ps1) · [Сценарий запуска](../../scripts/collect/Invoke-TrainRun.ps1) · [Импорт архивов](../../scripts/collect/Import-TrainInbox.ps1)

### Результат B06

Скрипт вывел `MonthlyReports` и завершился с кодом 0. Запуск виден в Sysmon 1, запись № 6367, PID 2192, родительский PID 6764. Событие PowerShell 4104 № 1050 содержит текст скрипта. [Паспорт действия](../../data/raw/ps-train-b06/action.json) · [Данные из журналов](../../data/raw/ps-train-b06/export/source.json)

Все три правила дали `PASS`. Целевых и фоновых совпадений по каждому правилу — 0. Единственное совпадение ACCOUNT-01 пришлось на добавленную для контроля запись Security 4720 № 23134, созданную до измерения. В этом разрешённом сценарии ложного срабатывания на запуск файла не было. [Сравнение правил](../../data/raw/ps-train-b06/analysis/comparison.json)

SHA-256 архива на хосте совпал с выводом виртуалки и файлом `.zip.sha256` — `CA6E8A65D666B362F79766747C1ED65735431864D405E4B7DEF5ADA3CE5A6AE8`. Импортёр проверил 20 файлов и версии трёх правил. Прогон зарегистрирован один раз как `train / benign / success`. [Журнал прогонов](../../data/labels/runs.csv)

## Пять кодированных запусков PowerShell в train

В каждом прогоне новый локальный процесс Windows PowerShell 5.1 выполняет заранее определённое вычисление. Успех действия требует кода 0 и одной строки ожидаемого вывода. На целевой записи ожидаем одно совпадение PS-01 и ноль у ACCOUNT-01 и TASK-01. Метка описывает контекст сценария и задана до запуска. [Матрица](../../docs/scenario-matrix.md) · [Точные команды и ожидаемые строки](../../scripts/collect/LocalCalculationProfiles.ps1)

| Прогон | Метка | Вычисление | Ожидаемый вывод |
|---|---|---|---|
| ps-train-a01 | attack, имитация | Сложить 18 и 7 | `25` |
| ps-train-a02 | attack, имитация | Соединить два слова | `Morning Brief` |
| ps-train-a03 | attack, имитация | Посчитать элементы массива 3, 6, 9 | `3` |
| ps-train-b01 | benign | Сложить контрольные значения 24 и 8 | `32` |
| ps-train-b02 | benign | Собрать заголовок из двух слов | `Service Summary` |

В WIN-DETECT-LAB выполнить из Windows PowerShell от администратора одну команду. Файл для переноса — `data/raw/transfer-train/Run-Reports.ps1` на хосте. Он собирается вместе с `Run-Lab.ps1` командой `.\scripts\setup\New-TrainKit.ps1` из корня проекта.

```powershell
powershell -NoProfile -ExecutionPolicy RemoteSigned -File C:\Lab\Run-Reports.ps1
```

Каждое действие получает собственный интервал UTC, исходные EVTX, сравнение трёх правил и ZIP. После пятого действия выводится таблица с фактическими результатами. `PASS 1` означает одно целевое совпадение при одном ожидаемом, `PASS 0` — ноль при ожидаемом нуле. Попадание PS-01 на разрешённую автоматизацию учитывается при оценке ложных тревог по метке сценария. Более ранняя контрольная запись Security учитывается в `reference_hits`. [Пакетный запуск](../../scripts/collect/Invoke-CalculationBatch.ps1)

Сводка последнего вызова сохраняется в `C:\Lab\results\ps-calculations\latest.json`, отдельная копия — в соседнем `batch-<id>.json`. Поля `archive` и `sha256` указывают на пакет каждого прогона. Статусы `review` и `error` требуют просмотра поля `error` или примечания к правилу. При повторной команде готовые прогоны восстанавливаются из сохранённых архивов. Сохранённое действие повторно не выполняется.

### Результаты пяти прогонов

| Прогон | Фактический вывод | Sysmon 1, № записи | PowerShell 4104, № записи | Целевые совпадения ACCOUNT-01 / PS-01 / TASK-01 |
|---|---|---:|---:|---|
| ps-train-a01 | `25` | 6397 | 1102 | 0 / 1 / 0 |
| ps-train-a02 | `Morning Brief` | 6415 | 1139 | 0 / 1 / 0 |
| ps-train-a03 | `3` | 6435 | 1149 | 0 / 1 / 0 |
| ps-train-b01 | `32` | 6453 | 1159 | 0 / 1 / 0 |
| ps-train-b02 | `Service Summary` | 6471 | 1169 | 0 / 1 / 0 |

Все 15 проверок дали ожидаемые целевые счётчики и ноль фоновых совпадений. В каждом анализе ACCOUNT-01 совпала одна и та же более ранняя контрольная запись Security 4720 № 23134. На хосте сверены SHA-256 всех пяти архивов, по 19 файлов в каждом и версии трёх правил. Все пять действий зарегистрированы по одному разу. [Сводка пакета](../../data/raw/transfer-train/batch-ca68b642bdd24735b220345a6b3fdd29.json) · [Журнал прогонов](../../data/labels/runs.csv)

Во всей PowerShell-части train правило PS-01 сработало на трёх из трёх имитаций, на двух из двух разрешённых кодированных запусков и на нуле из четырёх обычных разрешённых запусков. Для оценки по намерению исполнителя это даёт два ложных срабатывания на шесть разрешённых сценариев. Эти числа описывают выбранные девять лабораторных действий.

## Девять прогонов ACCOUNT-01 в train

В WIN-DETECT-LAB под `labadmin` открыть Windows PowerShell 5.1 x64 от имени администратора. Пакет открывает отдельное окно для каждого интерактивного действия. Подсказка с именем записи и точной командой появляется в основном окне. После действия закрыть дочернее окно, чтобы пакет зафиксировал время окончания и проверил результат.

```powershell
powershell -NoProfile -ExecutionPolicy RemoteSigned -File C:\Lab\Run-Accounts.ps1
```

| Прогон | Контекст до запуска | Действие | Ожидаемые целевые совпадения ACCOUNT-01 |
|---|---|---|---:|
| A01 | Имитация создания без заявки | Интерактивный cmd, отключённая `Office-4186` | 1 |
| A02 | Имитация создания без заявки | Оснастка «Локальные пользователи и группы», отключённая `Office-7023` | 1 |
| A03 | Имитация создания без заявки | Интерактивный PowerShell, отключённая `Office-3659`, описание `Monthly reports` | 1 |
| B01 | Учебная заявка на подготовку учётки | Интерактивный cmd, отключённая `Office-5917` | 1 |
| B02 | Плановая подготовка учётки | Та же оснастка, отключённая `Office-2468` | 1 |
| B03 | Плановая подготовка учётки | Интерактивный PowerShell, отключённая `Office-8372` | 1 |
| B04 | Разрешённая инвентаризация | Пакет запускает `net user` и находит `labadmin` в выводе | 0 |
| B05 | Разрешённая сверка SID | Новый процесс PowerShell получает SID `labadmin` и сверяет с исходным | 0 |
| B06 | Разрешённая сверка имени | Открыть список Users в оснастке и ввести увиденное имя в основном окне | 0 |

У PS-01 и TASK-01 во всех девяти строках ожидается по нулю целевых совпадений. Для создаваемых записей в оснастке установить **Account is disabled** до нажатия **Create**. В cmd при запросе пароля вводить его только в скрытом приглашении. Пакет проверяет исходное отсутствие имени, новый SID, отключённое состояние и принадлежность к группам. После экспорта он удаляет созданную запись по проверенному SID при совпадении имени и исполнителя в Security 4720. Статус очистки `review` указывает на необходимость проверить оставшийся объект.

В отчёт попадают раздельные числа целевых, фоновых и контрольных совпадений. Предыдущая запись 4720, добавленная для проверки выполнения правила на пустом по 4720 интервале, попадает в `ReferenceHits`. Строка `PASS 1` означает одно ожидавшееся целевое совпадение. При повреждённом журнале, неполном аудите или неподтверждённом действии причина сохраняется в `Note` или `error`. Для интерпретации разрешённого создания используется метка заранее записанной заявки. [Матрица и доказательства](../../docs/scenario-matrix.md)

Общая таблица появляется в консоли. Сводка последнего вызова находится в `C:\Lab\results\account-train\latest.json`, отдельная копия — в `batch-<id>.json` рядом с ней. Пакет сохраняет один ZIP и файл SHA-256 в `C:\Lab\transfer`. Архив содержит сводку и отдельные каталоги девяти прогонов с результатами действий, экспортами и отчётами Zircolite по мере их появления. При повторной команде используются уже сохранённые действия. Для сборки гостевого файла на хосте служит `.\scripts\setup\New-TrainKit.ps1`. [Сценарий пакета](../../scripts/collect/Invoke-AccountTrainBatch.ps1)

После разбора исходных EVTX в журнале зарегистрированы B01, B03, B04 и B05. Для остальных пяти сохранены причины неполного измерения и доступные свидетельства. [Результаты по всем девяти действиям](../../reports/account-train-6434da165f2b4035861edff7386e1c61/README.md)

### Повтор A01, A02 и B06

В виртуалке запустить пакет из Windows PowerShell 5.1 от имени администратора под `labadmin`.

```powershell
powershell -NoProfile -ExecutionPolicy RemoteSigned -File C:\Lab\Run-Accounts-Retry.ps1
```

1. **A01.** При появлении `[1/3] acc-train-a01` нажать Enter. В открывшемся cmd выполнить `net user Office-4186 * /add /active:no`, ввести отдельный учебный пароль дважды и дождаться подтверждения успеха. Ввести `exit` в том же cmd.
2. **A02.** В оснастке создать `Office-7023`. Оставить Full name и Description пустыми. Включить Account is disabled до нажатия Create. После создания закрыть диалог и оснастку.
3. **B06.** Открыть список Users и прочитать в нём имя своей учётной записи. Закрыть оснастку и ввести увиденное имя, когда пакет его запросит.

Пакет проверяет три исходных правила для каждого действия. Доказательства второй попытки находятся в `C:\Lab\evidence\account-retry-02`, сводка — в `C:\Lab\results\account-train-retry-02\latest.json`. В итоговом ZIP записаны идентификатор и SHA-256 архива первой попытки.

При проверке второй попытки на хосте зарегистрированы A01 и B06. Для A02 подтверждено срабатывание ACCOUNT-01 при создании учётки, а формальная проверка условий прогона осталась незавершённой. [Результаты повтора и исходный архив](../../reports/account-train-4d584ecb499143879fd56b746acf4042/README.md)

### Два новых наблюдения за созданием учётки в оснастке

До начала пары `account-gui-pair-01` зафиксированы имена и уточнение методики. В A02 оператор создаёт отключённую `Office-4261` в рамках имитации, в B02 — отключённую `Office-7584` по учебной заявке. Для обеих ожидается одно целевое событие ACCOUNT-01 и ноль у PS-01 и TASK-01.

Ранее сборщик требовал пустое сохранённое значение Full name. В новой паре оператор отдельно подтверждает, что перед нажатием Create поля Full name и Description были пусты и был выбран Account is disabled. После создания он сверяет имя в списке Users, закрывает оснастку и вводит увиденное имя в основном окне. Если какое-либо условие он не наблюдал, вводит `?`. Окно измерения заканчивается при закрытии оснастки. Ввод подтверждения сохраняется с отдельной отметкой времени.

Сборщик независимо проверяет исходное отсутствие учётки, новый SID, отключённое состояние, пустое описание и членство в локальных группах. При подтверждённых пустых полях формы допускаются два сохранённых значения Full name — пустая строка и буквальное повторение имени входа. Фактическое значение сохраняется. Совпадение двух имён само по себе не устанавливает, кто заполнил поле. После Create оператор не редактирует свойства. При анализе сверяются целевое событие 4720 и процесс оснастки, а при очистке — SID. Записи о промежуточных изменениях состояния учитываются в разборе даже при отключённой учётке после действия.

Если результат зависит от уточнения, в отчёте указываются два результата — сколько позиций зачтено по первоначальной проверке сохранённого Full name и сколько — по уточнённой методике. Архивы прежних попыток и их статусы сохраняются. [Исходная матрица](../../docs/scenario-matrix.md)
