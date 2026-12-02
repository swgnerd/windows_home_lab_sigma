# Независимые проверки PowerShell и работы за компьютером

## Серия PowerShell

В реестр внесены все девять действий серии `PowerShellTest`. PS-01 обнаружило три имитации из трёх и сработало на двух из шести разрешённых действий. При повторном исполнении трёх правил не возникло фоновых совпадений. ACCOUNT-01 нашло одну и ту же историческую запись Security № 24234 в девяти входных файлах. В каждом из них она служила контролем работы поискового запроса. [Архив](../data/raw/transfer-train/workstation-PowerShellTest-329d326f82574b8f835cb42f5945ff4a.zip) · [Реестр](../data/labels/runs.csv)

| Прогоны | RecordID целевого процесса Sysmon в порядке прогонов | Целевые совпадения PS-01 |
|---|---|---:|
| A01, A02, A03 | 7334, 7350, 7366 | 3 |
| B01, B02 | 7382, 7398 | 2 |
| B03, B04, B05, B06 | 7414, 7430, 7446, 7462 | 0 |

## Настольные действия

В серии `DesktopTest` подтверждены оба разрешённых действия по двум исходным архивам. Исходный импортёр зарегистрировал `desk-test-b02`: команда `whoami` вернула имя `win-detect-lab\labadmin`, целевой Sysmon RecordID 8466 относится к `whoami.exe`. Во всех трёх правилах целевых и фоновых совпадений — ноль. У ACCOUNT-01 зафиксирована одна историческая запись Security № 24559. [Сравнение](../data/raw/desk-test-b02/analysis/comparison.json) · [Исходный журнал и идентификация](../data/raw/desk-test-b02/export/source.json)

В `desk-test-b01` ожидались два отдельных имени, `Maple` и `River`. В `action.json` сохранён один элемент `Maple River`: имена разделены пробелом. Сборщик записал `action_success=false` и статус `review`, до экспорта журналов этот шаг не дошёл. Для него отсутствует контрольное измерение правил. В архиве сохранены первоначальный ввод и паспорт. SHA-256 архива на хосте совпал с гостевым значением `200219BB99B51E3222B0E31633DAEC5C017B04541DE495D1D635244AB9B074A8`. [Архив DesktopTest](../data/raw/transfer-train/workstation-DesktopTest-30a1ded7755c40dc8c358ad4bdb8c079.zip) · [Контрольная сумма](../data/raw/transfer-train/workstation-DesktopTest-30a1ded7755c40dc8c358ad4bdb8c079.zip.sha256)

Второй исходный архив `a9c7753b…` уже содержал успешный B01. Оператор ввёл два отдельных имени, `Maple` и `River`, в исходной форме с запятой. Нативный Sysmon № 8482 привязан к `explorer.exe` с целью `C:\Lab\WorkstationInputs\test\ReadingRoom`. Три правила вернули ноль целевых и фоновых совпадений, у ACCOUNT-01 — одну историческую запись Security № 24559. SHA-256 архива совпал с гостевой контрольной суммой `5BF1B630126F418CB02EEFE0193C6DC7F0C801E170A75929E571CEE209898279`. [Исходный архив](../data/raw/transfer-train/workstation-DesktopTest-a9c7753ba53c4c69a2d4944760fe8144.zip) · [Сравнение B01](../data/raw/desk-test-b01/analysis/comparison.json)

Замороженный импортёр подтвердил обе строки второго архива в режиме `VerifyOnly`. При регистрации дополнительный скрипт выполнил тот же набор проверок и опубликовал единственную строку B01. В реестре B02 остаётся связан с первой записью № 8466. Повтор B02 № 8497 сохранён во втором архиве и исключён из знаменателя. Подготовленный позднее сборщик с двумя отдельными подсказками не использовался для зарегистрированного B01. [Скрипт выборочной регистрации](../scripts/collect/Import-DesktopB01FromPair.ps1) · [Контрольная сумма второго архива](../data/raw/transfer-train/workstation-DesktopTest-a9c7753ba53c4c69a2d4944760fe8144.zip.sha256)

## Уточнение проверки GUID после заморозки

Первичный импорт остановился на записи № 7334. В исходном Sysmon GUID процесса записан как `{c92827ea-6367-6b03-4805-000000001200}`, а результат Zircolite содержит `C92827EA-6367-6B03-4805-000000001200`. Замороженный импортёр сравнивал эти поля как строки. Имя образа, командная строка и RecordID совпали. [Исходная идентификация процесса](../data/raw/ps-test-a01/export/source.json) · [Результат первого прогона](../data/raw/ps-test-a01/analysis/comparison.json)

При повторной проверке отдельный скрипт загрузил исходный импортёр с проверкой его SHA-256 по манифесту. Единственное заменённое условие приводит два значения ProcessGuid к типу GUID и требует, чтобы они совпадали и отличались от нулевого GUID. Проверки происхождения файла, совпадений правил, имени процесса, командной строки и RecordID выполнены исходным кодом. Дата заморозки относится к первоначальной реализации. Уточнение проверки GUID внесено после получения независимого архива. [Скрипт уточнения](../scripts/collect/Import-WorkstationGuidReview.ps1) · [Исходный импортёр](../scripts/collect/Import-WorkstationWindows.ps1) · [Манифест](../lab/freeze.json)

| Объект | SHA-256 |
|---|---|
| Архив PowerShellTest | `901440817C87DFAFD4F3422A3408BB4EA102A257E333D4EA70B8FEB1B1E6BDAF` |
| Манифест | `0347F4E6D19CB67DF518D01A16CA8A4FBD58AE1E8D5FF831FCCF7523B0A98686` |
| Замороженный импортёр | `66FF4DA8CCA3844EFAAFEFAAE6DFCFEB53043E4F25A50679CEA84A4EE90F5C3A` |
| Скрипт уточнения | `6A40E218EEC23C758CF5E7EB496E159CF2090CD8AA0FCA3B881C83CB73584B13` |

Повторить проверку из корня проекта на хосте можно в Windows PowerShell.

```powershell
$archive = 'data/raw/transfer-train/workstation-PowerShellTest-329d326f82574b8f835cb42f5945ff4a.zip'
$replay = @{
    Archive = $archive
    ExpectedSHA256 = '901440817C87DFAFD4F3422A3408BB4EA102A257E333D4EA70B8FEB1B1E6BDAF'
    FreezeFile = 'lab/freeze.json'
    FreezeSHA256 = '0347F4E6D19CB67DF518D01A16CA8A4FBD58AE1E8D5FF831FCCF7523B0A98686'
    VerifyOnly = $true
}
& .\scripts\collect\Import-WorkstationGuidReview.ps1 @replay
```
