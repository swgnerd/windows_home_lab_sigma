# Преобразование событий и SQL

В лаборатории Zircolite читает EVTX и записывает события в таблицу SQLite `logs`. Набор столбцов строится по полям входного файла. Имена полей задаёт конфигурация из поставки с SHA-256 `E4EE6B0695EEAD8D5DF82FB020C8EB2D34A3E54F46D1DA2E2075F5C449ECA9D0`. [Конфигурация](../vendor/Zircolite-4.7.1-windows-x64/config/config.yaml)

| Исходное поле Windows | Поле в SQLite | Применение |
|---|---|---|
| System / Channel, EventID | `Channel`, `EventID` | Выбор источника и типа события |
| System / Computer, EventRecordID | `Computer`, `EventRecordID` | Привязка к конкретной строке экспортированного журнала |
| System / Provider / Name, TimeCreated / SystemTime | `Provider_Name`, `SystemTime` | Проверка поставщика и времени |
| System / Execution / ProcessID | `Execution_ProcessID` | Процесс, зарегистрировавший событие |
| EventData / ProcessId, ParentProcessId, ProcessGuid | `ProcessId`, `ParentProcessId`, `ProcessGuid` | Идентификаторы измеренного процесса Sysmon и его родителя |
| EventData / Image, OriginalFileName, CommandLine, ParentImage, User | Одноимённые столбцы | Выбор процесса, аргументов, родителя и пользователя |
| EventData / SubjectUserSid, TargetSid, TargetUserName | Одноимённые столбцы | Сверка исполнителя и созданной учётки в событии 4720 |

SQL ниже получен из поля `rule[0]` результата Zircolite `--save-ruleset` для закреплённых YAML. Конечные запросы содержат условия для канала и номера события. Для PS-01 и TASK-01 сначала применяется `sysmon`, затем `windows-logsources`.

| Правило | Конвейер | Полученный SQL |
|---|---|---|
| ACCOUNT-01 | `windows-logsources` | [Local User Creation](ACCOUNT-01.sql) |
| PS-01 | `sysmon`, `windows-logsources` | [Suspicious Encoded PowerShell Command Line](PS-01.sql) |
| TASK-01 | `sysmon`, `windows-logsources` | [Scheduled Task Creation Via Schtasks.EXE](TASK-01.sql) |

В отдельной проверке Zircolite сохранил рабочие базы с параметром `--dbfile`. Запрос `PRAGMA table_info(logs)` вернул 50 столбцов для Security A01 и 43 для Sysmon из PowerShell A01. Прямое выполнение сохранённого SQL дало следующие результаты.

| Вход из train | Строк в `logs` | SQL | Значения `EventRecordID` в ответе |
|---|---:|---|---|
| [Security A01](../data/raw/acc-train-a01/export/security.evtx) | 49 | ACCOUNT-01 | 23832 |
| [Sysmon PowerShell A01](../data/raw/ps-train-a01/export/sysmon.evtx) | 5 | PS-01 | 6397 |
| Тот же Sysmon | 5 | TASK-01 | 0 совпадений |

`row_id` — номер строки в конкретной рабочей базе. Для сверки с просмотрщиком событий используются исходный экспорт, канал, компьютер и `EventRecordID`. Версии компонентов и способ повторить проверку приведены в описании движка. [Исполнение и проверка](../docs/detection-engine.md)
