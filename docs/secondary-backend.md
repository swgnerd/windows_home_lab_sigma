# Проверка Sigma через sigma-cli и SQLite

Три закреплённых YAML из SigmaHQ преобразованы утилитой sigma-cli в SQL и выполнены через модуль Python `sqlite3`. Затем Zircolite 4.7.1 обработал те же 11 учебных записей. Для каждого правила наборы совпавших EventRecordID у обоих способов совпали с заранее заданными ожиданиями. [Исполняемый пример](../scripts/validate/check_sqlite_fixtures.py) · [SQL, версии и фактические результаты](../reports/sqlite-fixtures.json)

| Правило | Конвейеры | Совпавшие EventRecordID | Проверенное условие |
|---|---|---|---|
| ACCOUNT-01 | windows-logsources | 301 | Security с 4720. Запись 4726 в Security и 4720 в Application дали ноль совпадений |
| PS-01 | sysmon, windows-logsources | 101, 105, 106 | Кодированный маркер и варианты полей. Обычная команда, другой префикс закодированных данных и отсутствующее поле CommandLine дали ноль |
| TASK-01 | sysmon, windows-logsources | 201 | Создание задачи дало одно совпадение, просмотр задачи дал ноль |

В таблице SQLite `logs` у полей EventID и EventRecordID тип INTEGER, у остальных полей тип TEXT. Для отсутствующего поля записывается SQL NULL. Программа сохраняет таблицу в `data/normalized/secondary-backend/controls.sqlite`, исходные строки в `controls.json`, а SQL, ответ и журнал Zircolite для каждого правила рядом с ними. Прогоны на независимом наборе в этом примере отсутствуют. Результаты контролей не входят в знаменатели метрик. [Контроли PowerShell](../tests/fixtures/ps-01-boundary/events.json) · [Контроли планировщика](../tests/fixtures/task-01-controls/events.json)

## Сверка на исходных train EVTX

В сверку вошли 29 основных train-действий и отдельная проверка границы планировщика. Из реальных журналов извлечены 904 строки, включая отдельные экспорты с контрольным событием. `Get-WinEvent` разбирает XML, сохраняет канал, провайдера, UTC-время, PID, TID, именованные поля EventData и SHA-256 файла. В SQLite запись идентифицируется по сочетанию run_id, имени экспорта, канала и EventRecordID. Представление `script_blocks` соединяет части события PowerShell 4104 по коду процесса и идентификатору блока в порядке MessageNumber. Текст выдаётся только для полной последовательности без дублей. В этой копии полны все 94 блока. [Извлечение JSONL](../scripts/collect/Export-RegisteredTrainJsonl.ps1) · [Загрузка SQLite и проверка](../scripts/validate/check_train_sqlite.py)

Для каждой пары «прогон и правило» SQL выполнен на строках того же экспортированного файла, который обрабатывал Zircolite. Списки EventRecordID совпали для всех проверенных пар (**90 из 90**), включая случаи с пустым результатом. Для ACCOUNT-01 совпали также включённые в файл контрольные записи. В сводке train они учитываются в отдельном счётчике. [Результаты и хеши входных данных](../reports/sqlite-train.json)

## Повторение

На Windows использованы Python 3.12.14, SQLite 3.53.1, sigma-cli 4.0.1, pySigma 2.1.1, pysigma-backend-sqlite 2.2.0, pysigma-pipeline-sysmon 3.0.0 и pysigma-pipeline-windows 3.0.0. Зависимости установлены в отдельную `.venv` на машине анализа. Пакеты для виртуалки не требуются. [Закреплённые версии](../lab/sigma-cli-requirements.txt) · [Документация SQLite-бэкенда SigmaHQ](https://github.com/SigmaHQ/pySigma-backend-sqlite)

Команды из корня проекта для Windows с Python 3.12 и уже размещённым в `vendor` бинарным файлом Zircolite:

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install --index-url https://pypi.org/simple -r .\lab\sigma-cli-requirements.txt
.\.venv\Scripts\python.exe .\scripts\validate\check_sqlite_fixtures.py
```

Для сверки по архивным EVTX из корня проекта выполнить следующие команды. Для первой требуется возможность читать сохранённые журналы Windows. Результат сохраняется в `data/normalized/secondary-backend/train.sqlite`.

```powershell
powershell -NoProfile -ExecutionPolicy RemoteSigned -File .\scripts\collect\Export-RegisteredTrainJsonl.ps1
.\.venv\Scripts\python.exe .\scripts\validate\check_train_sqlite.py
```
