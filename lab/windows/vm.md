# Паспорт WIN-DETECT-LAB

Параметры работающей виртуальной машины проверены на хосте через VirtualBox 7.2.16r174877 22 ноября 2026 года в 21:46 UTC. Сетевые адаптеры и общие папки повторно проверены в 21:52 UTC (23 ноября в 00:52 по Москве). Сведения о выпуске гостевой Windows и времени внутри неё взяты из отдельной инвентаризации. [Наблюдение гостевой ОС](../vm-observation.json) · [Версии ПО](../versions.json)

| Параметр | Подтверждённое значение |
|---|---|
| Виртуальная машина | WIN-DETECT-LAB, Windows 11 (64-bit), EFI, Secure Boot включён |
| Гостевая ОС | EnterpriseEval 26H2, сборка 26300.9974 |
| Ресурсы | 4 vCPU, 6144 МБ RAM |
| Адаптер 1 | Internal Network `SIGMA-LAB-ISOLATED`, виртуальный кабель отключён |
| Адаптеры 2–8 | Отключены (`none`) |
| Буфер обмена | Двунаправленный, передача файлов через буфер выключена |
| Drag and Drop | Отключён |
| Общие папки | В 21:52 UTC зарегистрированных постоянных и временных папок — 0 |

Ранее оператор проверил отсутствие шлюза в госте и получил отрицательный результат теста внешнего TCP-соединения. При первой проверке в 21:46 UTC было 0 постоянных папок и 1 временная с правом записи и выключенным автоподключением. Её фактическое монтирование и состояние во время прежних прогонов не установлены. После отключения папки оператором в 21:52 UTC интерфейс VirtualBox COM и вывод VBoxManage показали по нулю в обеих категориях.

## Установочный образ

В инвентаризации от 22 ноября 2026 года проверка источника ISO оставалась открытой. 23 ноября SHA-256 сохранённого образа Windows 11 Enterprise Evaluation 26H2 x64 en-US сверили с Microsoft, а UUID носителя сопоставили с DVD-приводом снимка `01-clean-os`. [Файл, официальная сумма и привязка к снимку](installation-iso.md)

## Снимки

| Порядок | Снимок | UUID | Состояние по описанию снимка |
|---|---|---|---|
| 1 | 01-clean-os | `9c9e0fcd-9518-4b1e-a969-89a07e365eb3` | Установленная Windows, NAT |
| 2 | 02-telemetry-ready | `85fb71ba-4853-4ea8-962d-d07ec951d414` | Аудит, Sysmon и PowerShell, NAT |
| 3 | 03-sigma-ready | `9eb2be42-8a6c-4257-a855-9aa4d7bd5207` | Zircolite и Internal Network. Текущий снимок при инвентаризации |

Оператор проверил восстановление `01-clean-os` контрольной папкой. После создания снимка он добавил папку, восстановил снимок, вошёл под `labadmin` и проверил, что папка исчезла. На отдельной полной копии подготовленного `03-sigma-ready` повторили один положительный контроль PS-01. На копии правило обнаружило целевой процесс в записи Sysmon № 4949. [Снимки и результат повтора](../../reports/snapshot-reproducibility/README.md)

## Повторная проверка на хосте

В PowerShell с установленной VirtualBox можно прочитать сетевые параметры и имена снимков командами ниже. Фильтр выводит режимы и типы общих папок без путей хоста.

```powershell
$vbox = Join-Path $env:ProgramFiles 'Oracle\VirtualBox\VBoxManage.exe'
$info = & $vbox showvminfo WIN-DETECT-LAB --machinereadable
$info | Select-String '^(nic[1-8]|intnet1|cableconnected1|clipboard|clipboard_file_transfers|draganddrop)='
foreach ($type in 'Machine','Transient') {
    $count = @($info | Select-String "^SharedFolderName${type}Mapping\d+=").Count
    "$type = $count"
}
& $vbox snapshot WIN-DETECT-LAB list --machinereadable |
    Select-String '^(Snapshot(Name|UUID)(-[0-9-]+)?|CurrentSnapshot(Name|UUID))='
```
