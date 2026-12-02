# Дополнительная проверка правил Sigma по сценариям Atomic Red Team

Для дополнительной серии выбраны три теста Atomic Red Team. До запуска для каждого записаны GUID, версия исходного YAML, проверяемое правило и ожидаемое число совпадений на событии действия. Эти запуски дополняют 58 основных измерений train и test. [Паспорт дополнительной серии](../lab/atomic/selected-tests.json) · [Основной эксперимент](validation.md)

**23 ноября 2026 года подтверждены все четыре наблюдения.** Стандартная команда PowerShell выполнилась и оставила запись в Sysmon, а PS-01 дало ноль целевых совпадений. При другом безвредном входе того же теста PS-01 обнаружило точный процесс. Во всех четырёх случаях `OtherHits` равнялось нулю. [Итоги Zircolite и идентификаторы событий](atomic-series-results.json)

| Наблюдение | Подтверждение в Windows | Событий на входе Zircolite | Целевых совпадений |
|---|---|---:|---:|
| Создание отключённой учётки | Security 4720 № 25226, SID оканчивается на `-1025`. Удаление проверено по имени и SID. | 47 | 1 |
| PowerShell, штатный вход | Sysmon 1 № 8663, текст команды в PowerShell 4104 № 2347, вывод `Hey, Atomic!` | 4 | 0 |
| PowerShell, положительный контроль | Sysmon 1 № 8669, PowerShell 4104 № 2376, тот же вывод | 3 | 1 |
| Регистрация одноразовой задачи | Sysmon 1 № 8678 и Security 4698 № 25274. Подтверждены имя `\spawn`, действие, пользователь и удаление. | 4 | 1 |

PS-01 распознаёт выбранные признаки в командной строке. Отсюда практическое ограничение: один подтверждённый кодированный запуск прошёл без тревоги. Успешные 9 из 9 имитаций основного test характеризуют его заранее заданные сценарии. В дополнительной серии все действия имеют известную лабораторную цель, поэтому эти четыре наблюдения исключены из расчёта recall и доли тревог основного набора.

В первом архиве два запуска PowerShell и задачу сборщик пометил `review`, когда поиск по времени не вернул ожидаемые события. Из исходных журналов отдельно экспортированы интервалы этих же запусков с явно указанным UTC. Хост сверил время, субъекта, команды, идентификаторы процессов и события. Для задачи сравнение команды учитывает разделительные пробелы после имени программы. В каждый итог вошло только собственное целевое событие. [Первый архив](../data/raw/atomic/inbox/atomic-series-4a9d9e4bcc9b4d96aa0ebd76a06bb6b3.zip) · [Дополнительный экспорт](../data/raw/atomic/inbox/atomic-logs-fa0d47df2af84436826124175f76ad61.zip)

## Условия тестов

| Правило | Тест Atomic | Что проверяется независимо от правила |
|---|---|---|
| ACCOUNT-01 | [Create a new user in PowerShell, T1136.001](https://github.com/redcanaryco/atomic-red-team/blob/a0e3f9bc69fed2fd711bd1f1aa87a40c33482fe6/atomics/T1136.001/T1136.001.yaml) | Отключённая учётка существует с отдельным SID. Security 4720 содержит тот же SID, имя и создателя. После очистки проверяются имя и SID. |
| PS-01 | [Execute base64-encoded PowerShell, T1027](https://github.com/redcanaryco/atomic-red-team/blob/a0e3f9bc69fed2fd711bd1f1aa87a40c33482fe6/atomics/T1027/T1027.yaml) | Два входа выводят одно приветствие. Для каждого связаны PID и GUID дочернего процесса, событие создания в Sysmon, текст команды в PowerShell 4104 и фактический вывод. |
| TASK-01 | [Scheduled task Local, T1053.005](https://github.com/redcanaryco/atomic-red-team/blob/a0e3f9bc69fed2fd711bd1f1aa87a40c33482fe6/atomics/T1053.005/T1053.005.yaml) | Запуск `schtasks.exe` в Sysmon 1, точное имя задачи и маркер в Security 4698, одноразовый триггер и учётная запись в определении задачи, затем очистка. |

Для учётной записи применена локальная адаптация. Исходная команда создаёт пользователя без пароля. Лабораторный вариант добавляет `-Disabled` в ту же операцию создания и использует возвращённый SID при удалении. Для PowerShell используются исходный шаблон выполнения и два разрешённых значения его параметра. Для задачи через параметры задаются время и безвредная команда вывода уникальной метки. Предмет измерения — регистрация задачи.

## Проверка модуля

В Windows PowerShell 5.1 на `WIN-DETECT-LAB` пользователь `labadmin` загрузил Invoke-AtomicRedTeam 2.3.0 и powershell-yaml 0.4.12. Из исходного файла T1027 с закреплённым SHA-256 для этой проверки выделили одно полное определение. Команда `Get-AtomicTechnique` прочитала его и вернула имя `Execute base64-encoded PowerShell` и GUID `a50d5a97-2531-499e-a1de-5544c74432c6`. В паспорте и у ранее измеренного `ps-positive` указан тот же GUID. Это проверка чтения определения. Четыре наблюдения в таблице выше получены при отдельных запусках. [YAML для проверки](../lab/atomic/ps-positive-definition.yaml) · [Версии, хеши и результат сверки](atomic-module-check.json)

При первом чтении PowerShell сообщил, что тип `AtomicTechnique` недоступен. В успешной проверке после импорта модулей в том же сеансе загрузили штатный файл с определениями классов. Проверку можно повторить внутри VM следующими командами.

```powershell
Import-Module powershell-yaml -RequiredVersion 0.4.12 -ErrorAction Stop
Import-Module Invoke-AtomicRedTeam -RequiredVersion 2.3.0 -ErrorAction Stop
$module = Get-Module Invoke-AtomicRedTeam
. (Join-Path $module.ModuleBase 'Private\AtomicClassSchema.ps1')
$technique = Get-AtomicTechnique -Path 'C:\Lab\ps-positive-definition-b4d70ca4.yaml' -ErrorAction Stop
$technique.atomic_tests | Select-Object name, auto_generated_guid
```

## Воспроизведение

На изолированной `WIN-DETECT-LAB` комплект состоит из паспорта и четырёх файлов Windows PowerShell в одной папке. Тесты исполняются напрямую через встроенные PowerShell и cmd. Каждый запуск создаёт собственный архив с паспортом, событиями EVTX, результатами проверок и SHA-256. Для чтения Security и создания отключённой учётки используется повышенная консоль `labadmin`. Версия `atomic-v2` задаёт границы времени явно в UTC. На стенде она доступна для следующих измерений. [Сборщик](../scripts/collect/Run-AtomicChecks.ps1) · [Исходный комплект первого запуска](../lab/atomic/capture-kit-4a9d9e4b.zip)

```powershell
powershell -NoProfile -ExecutionPolicy RemoteSigned -File C:\Lab\atomic-v2\Run-AtomicChecks.ps1
```

Для повторного анализа сохранённого измерения на хосте используется Windows PowerShell 5.1 из корня проекта. Команда создаёт собственный каталог результатов. [Проверка и выполнение правил](../scripts/validate/Measure-AtomicSeries.ps1)

```powershell
$inbox = 'data/raw/atomic/inbox'
$inputs = @{
    Archive = "$inbox/atomic-series-4a9d9e4bcc9b4d96aa0ebd76a06bb6b3.zip"
    ExpectedSHA256 = '4BA78FC6155CB10B36CF5F47EC050729DDDBD4817FC45EA984077C6594BD2032'
    SupplementArchive = "$inbox/atomic-logs-fa0d47df2af84436826124175f76ad61.zip"
    SupplementSHA256 = 'AB20A176D8E2B7A6061D2925BDBCDC239F5CDD7C1C10058461755BF67DF39641'
}
& .\scripts\validate\Measure-AtomicSeries.ps1 @inputs
```
