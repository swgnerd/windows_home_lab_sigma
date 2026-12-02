# Реестр правил

Три основные группы остаются ACCOUNT-01, PS-01 и TASK-01. NET — дополнительное правило внутри ACCOUNT-01 для сравнения наблюдаемой попытки с результатом действия.

## ACCOUNT-01-SECURITY — основное правило

- Название: Local User Creation.
- UUID: 66b6be3d-55d0-4f47-9855-d69df21740ea.
- Автор Patrick Bareiss. Статус в SigmaHQ — `test`, уровень — `low`. Правило обновлено 2021-01-17.
- Commit SigmaHQ — `698f0912f571d5fac3bf8c51f5421139834a011c`. [Исходный YAML на этом коммите](https://raw.githubusercontent.com/SigmaHQ/sigma/698f0912f571d5fac3bf8c51f5421139834a011c/rules/windows/builtin/security/win_security_user_creation.yml).
- В проекте сохранён файл размером 747 байт. Его SHA-256 `07E4A4B8899F265946A0F17B524526E3350FB64E0A6751975272DF84EF96DF85` совпал с хешем, который пользователь вычислил в VM. [Локальная копия](../rules/windows/upstream/win_security_user_creation.yml).
- Исходное правило распространяется по Detection Rule License 1.1. [Уведомление SigmaHQ](../rules/windows/upstream/SigmaHQ-LICENSE.txt).
- VM: C:\Lab\rules\upstream\win_security_user_creation.yml; соседние .source.txt и .sha256.
- Logsource: product windows, service security; условие EventID = 4720.
- В `falsepositives` автор перечисляет события с контроллеров домена и учётные записи, которыми управляют системы управления привилегированным доступом. В условии отбора этих исключений нет.
- Исполнение: Zircolite 4.7.1, pipeline windows-logsources.
- Граница: событие создания, без определения разрешённости действия. Авторский контекст — локальные пользователи серверов AD, исключая DC; наша отдельная Windows VM проверяет только доступную часть поведения. Роль машины самим условием не проверяется.
- Train: первые GUI-benign и net-attack прогоны дали по одному совпадению. Дополнительный успешный net-benign прогон также обнаружен; RecordId и TargetSid сверены пользователем, сравнение с net-attack сохранено, учётка удалена. Точное число совпадений нового прогона ещё не прочитано из JSON на хосте. Положительный и отрицательный технические контроли Security пройдены.
- Неуспешная попытка account-net-denied-01: Security EVTX пуст; исполнение Sigma на нём не выполнялось. Это не результат «правило успешно выполнено с нулём совпадений».

## ACCOUNT-01-NET — дополнительное правило

- Название: New User Created Via Net.EXE.
- UUID: cd219ff3-fa99-45d4-8380-a7d15116c6dc.
- Авторы: Endgame, JHasenbusch (adapted to Sigma for oscd.community).
- Commit: 698f0912f571d5fac3bf8c51f5421139834a011c.
- Источник: https://raw.githubusercontent.com/SigmaHQ/sigma/698f0912f571d5fac3bf8c51f5421139834a011c/rules/windows/process_creation/proc_creation_win_net_user_add.yml.
- Локальный файл: rules/windows/upstream/proc_creation_win_net_user_add.yml; рядом сохранены URL, metadata, SHA-256 и исходное уведомление SigmaHQ о лицензиях.
- SHA-256: 6E9C5D7EF5EAAB2ECC8064D6F4176B22D9CD31676AD190CE554414212B7A4206.
- Лицензия согласно уведомлению репозитория: Detection Rule License (DRL) 1.1; https://github.com/SigmaHQ/Detection-Rule-License.
- Upstream status: test; level: medium; modified: 2023-02-21.
- Logsource: category process_creation, product windows.
- Поля условий: Image, OriginalFileName, CommandLine.
- Условия: (Image оканчивается на \net.exe или \net1.exe ИЛИ OriginalFileName равен net.exe или net1.exe) И CommandLine содержит обе подстроки user и add.
- Поля для проверки результата: Channel, EventID, EventRecordID, Computer, SystemTime, Image, CommandLine, ParentImage, User, IntegrityLevel, OriginalLogfile.
- Pipeline: sysmon, затем windows-logsources. Проверить итоговый SQL: EventID = 1 и Channel = Microsoft-Windows-Sysmon/Operational вместе с исходными условиями.
- Граница: совпадение условий запуска процесса; правило не проверяет код завершения net.exe, появление пользователя, намерение исполнителя или Medium/High. Название правила не является подтверждением успешного создания.
- Известные FP upstream: разрешённое создание пользователей. Авторы также рекомендуют использовать события создания пользователей, когда нужен этот факт.
- Ограничение строковых условий: user и add — подстроки, не полноценный разбор аргументов; правило не требует точного токена /add. При наличии осмысленных вариантов проверить это на train.
- Первая проверка: сохранённый C:\Lab\evidence\account-net-denied-01-sysmon.evtx. Пользователь подтвердил Zircolite exit 0, срабатывание New User Created Via Net.EXE, совпадение EventRecordID и сохранение отчёта с пятью хешами. Точные count, EventRecordID и SQL из файлов ещё не прочитаны на хосте. Возможный net1.exe считать отдельным совпавшим событием того же прогона.
- Вывод по первой проверке: обнаружен запуск команды создания пользователя при фактическом отказе ОС. Успешное создание учётки этим совпадением не подтверждается; прогон учитывается отдельно от основной оценки успешных действий.
- Проверка account-net-benign-01: пользователь подтвердил совпадение на разрешённом успешном создании, exit 0, сверку EventRecordID и сохранение результатов/хешей. Точный count остаётся в JSON внутри VM.
- Отрицательный контроль account-net-list-benign-01 завершён по подтверждению пользователя: net.exe user без add вывел список учёток, действие exit 0; Zircolite Detections: None, exit 0, JSON []. Отчёт и пять хешей сохранены в VM под префиксом C:\Lab\results\account-net-list-benign-01-net-rule. Исходный экспорт: C:\Lab\evidence\account-net-list-benign-01-sysmon.evtx. Файлы на хост не перенесены; независимой проверки ещё нет.
- Подготовлен offline-импорт scripts/setup/Import-NetUserSigmaRule.ps1. Пользователь подтвердил перенос в VM и совпадение SHA-256. Импорт переносит исходный YAML без изменения байтов и проверяет его хеш; действий создания пользователя не выполняет.

## PS-01 — основное правило PowerShell

- Название: Suspicious Encoded PowerShell Command Line.
- UUID: ca2092a1-c273-4878-9b4b-0d60115bf5ea.
- Авторы: Florian Roth (Nextron Systems), Markus Neis, Jonhnathan Ribeiro, Daniil Yugoslavskiy, Anton Kutepov, oscd.community.
- Upstream status: test; level: high; modified: 2023-04-06.
- Commit: 698f0912f571d5fac3bf8c51f5421139834a011c — тот же фиксированный baseline репозитория, что у NET; не утверждение о новейшей версии.
- Источник: https://raw.githubusercontent.com/SigmaHQ/sigma/698f0912f571d5fac3bf8c51f5421139834a011c/rules/windows/process_creation/proc_creation_win_powershell_base64_encoded_cmd.yml.
- Локальный файл: rules/windows/upstream/proc_creation_win_powershell_base64_encoded_cmd.yml; рядом .source.txt, .sha256 и .metadata.json.
- SHA-256: AAA77A412C21E6E98226E130B58F552C9E1A758BB0AE16822225B2FBC284B10C.
- Лицензия: DRL 1.1; исходное уведомление сохранено в SigmaHQ-LICENSE.txt, https://github.com/SigmaHQ/Detection-Rule-License.
- Logsource: category process_creation, product windows. Поля условий: Image, OriginalFileName, CommandLine. ATT&CK: T1059.001.
- Логика: процесс определяется через Image (powershell.exe/pwsh.exe) ИЛИ OriginalFileName. Затем нужна либо пара признаков «подстрока ` -e` и один из перечисленных фрагментов Base64», либо отдельный шаблон из selection_standalone. Из результата исключается CommandLine с подстрокой ` -ExecutionPolicy remotesigned `.
- Граница: не универсальный детект всех -EncodedCommand. Правило не декодирует команду, не подтверждает её успешное выполнение и не устанавливает намерение пользователя. Исключение RemoteSigned — строковое условие, не подтверждение безопасности содержимого.
- Причина выбора: наблюдаемая командная строка уже доступна в Sysmon; можно проверить положительный пример, близкий отрицательный пример, легитимное кодирование и зависимость обнаружения от формы команды.
- Возможные легитимные совпадения: административная автоматизация с подходящей кодированной командой. Это гипотеза лаборатории; раздел falsepositives в выбранном YAML отсутствует.
- План исполнения: Zircolite 4.7.1, sysmon → windows-logsources; основной вход — Sysmon Event ID 1. Проверить SQL, канал, поля и целевой EventRecordID. PowerShell 4104 — дополнительный источник текста, не вход этого правила. Выполнение подтверждать отдельным выводом/результатом команды.
- Оба VM-контроля PS-01 подтверждены повторным чтением исходных EVTX. Кодированный запуск дал одно совпадение на Sysmon № 5728 и дочерний блок 4104 № 765. В обычном запуске Sysmon № 5757 и дочерний блок 4104 № 783 подтверждены, совпадений правила — ноль. [Сверка исходников](../reports/pilot-audit.md)
- Подготовлены scripts/setup/Import-PowerShellSigmaRule.ps1 и scripts/validate/Test-PowerShellEncodedPositiveControl.ps1. Проверены синтаксис, совпадение встроенных байтов YAML и преобразование безвредной строки UTF-16LE/Base64. Первый скрипт переносит правило через буфер без сети, второй проводит положительный технический контроль (benign/train), экспортирует Sysmon/PowerShell, сверяет целевое событие с JSON Zircolite и сохраняет отчёт с семью хешами. Наличие 4104 отражается отдельно и не подменяет результат Sysmon-правила. Скрипты требуют WIN-DETECT-LAB; контроль не перезаписывает прежние материалы с тем же run_id.
- В `ps-plain-negative-01` та же операция вывода текста выполнялась через `-Command`. Скрипт проверяет целевую запись Sysmon 1 и обработку непустого экспорта. Пользователь подтвердил `Processing status: complete`, `Detections: None`, JSON `[]` и сохранение отчёта с восемью хешами. Для оценки частоты срабатываний на легитимные команды требуется более широкая выборка.

## TASK-01 — основное правило планировщика

- Название: Scheduled Task Creation Via Schtasks.EXE.
- UUID: 92626ddd-662c-49e3-ac59-f6535f12d189.
- Автор: Florian Roth (Nextron Systems). Upstream status: test; level: low; modified: 2025-10-22.
- Commit: 698f0912f571d5fac3bf8c51f5421139834a011c.
- Источник: https://raw.githubusercontent.com/SigmaHQ/sigma/698f0912f571d5fac3bf8c51f5421139834a011c/rules/windows/process_creation/proc_creation_win_schtasks_creation.yml.
- Локальный файл: rules/windows/upstream/proc_creation_win_schtasks_creation.yml; рядом .source.txt, .sha256 и .metadata.json.
- SHA-256: 2F8CA8539179E6851171DD23F0D2E5A690E59B30D949AA6E29D04E7B33F82227.
- Лицензия: DRL 1.1; SigmaHQ-LICENSE.txt, https://github.com/SigmaHQ/Detection-Rule-License.
- Logsource: category process_creation, product windows. Поля условий: Image, CommandLine, User, ParentImage. ATT&CK: T1053.005; также тег инструмента S0111.
- Логика: Image заканчивается на `\schtasks.exe`, CommandLine содержит ` /create `. Исключаются User с подстроками AUTHORI/AUTORI и конкретное сочетание родительского процесса Office, пути schtasks.exe и названия Office Performance Monitor в командной строке. Для ветви Office должны выполняться все её условия.
- Граница: обнаруживается подходящий запуск schtasks.exe. Успешная регистрация, последующий запуск задачи и вредоносность не следуют из совпадения. Создание через Register-ScheduledTask без schtasks.exe выходит за область этого правила. Нельзя подменять точные условия исключений утверждением «пропускает только SYSTEM».
- Причина выбора: простой проверяемый признак создания, разрешённый аналог и отрицательный контроль `/Query`; можно отдельно показать разницу между запросом на создание и зарегистрированной задачей.
- Известные FP upstream: Administrative activity, Software installation.
- План исполнения: Zircolite 4.7.1, sysmon → windows-logsources; основной вход — Sysmon Event ID 1. Проверить SQL и целевое событие. Security 4698 и наличие задачи через Get-ScheduledTask — отдельные подтверждения регистрации; выполнение действия задачи в этот тест не входит.
- Статус: конвертация и исполнение проверены на хосте на паре искусственных записей. В виртуалке пользователь подтвердил оба контроля. Для разрешённого создания через schtasks.exe зарегистрированы одно целевое совпадение и один Security 4698 с именем задачи. Для просмотра той же задачи оба показателя равны нулю. SysmonRecordId есть в обоих прогонах. Гостевое сравнение сохранено в comparison.json. [Результат на хосте](../reports/task-01-fixtures/README.md) · [Матрица и скрипты для VM](scenario-matrix.md)

Для трёх основных правил зафиксированы варианты действий v1 и независимый набор test. Ожидания связаны с будущими прогонами по run_id. Фактические метрики будут рассчитаны после сбора. [Матрица сценариев](scenario-matrix.md) · [План прогонов](../data/labels/run-plan-v1.json)
