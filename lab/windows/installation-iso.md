# Установочный ISO WIN-DETECT-LAB

23 ноября 2026 года на хосте вычислен SHA-256 сохранённого образа Windows 11 Enterprise Evaluation 26H2 x64, English (United States). Полученная сумма полностью совпала со значением Microsoft для «Enterprise Eval x64 Eval EN-US DVD9». [Microsoft Support, KB5130867](https://support.microsoft.com/en-us/servicing/os/windows/docs/2026/09/verify-the-authenticity-of-a-windows-11-enterprise-evaluation-iso-file)

| Проверено | Значение |
|---|---|
| Файл на хосте | `C:\Users\Werzz\Downloads\26300.9457.260913-1737.26h2_ge_release_svc_refresh_CLIENTENTERPRISEEVAL_OEMRET_x64FRE_en-us.iso` |
| Длина в байтах | `8225329152` |
| SHA-256 файла и эталон Microsoft | `BC3F24086EBADC94489066B5AD78089E2CF5C3491E90E790BB81A2B199C10E38` |
| Метаданные загрузки NTFS `Zone.Identifier` | Домен `HostUrl` — `software-static.download.prss.microsoft.com`, домен `ReferrerUrl` — `www.microsoft.com` |
| Конфигурация VirtualBox | `C:\Users\Werzz\VirtualBox VMs\WIN-DETECT-LAB\WIN-DETECT-LAB.vbox` |
| DVD в реестре носителей | UUID `7afe0919-0bba-4803-b07d-942b69e00c87`, путь указывает на проверенный файл |
| Подключение в снимке | `01-clean-os`, UUID `9c9e0fcd-9518-4b1e-a969-89a07e365eb3`, `2026-11-17T18:42:56Z`, DVD на SATA-порту 2 |

В сохранённой конфигурации снимка оптический привод ссылается на тот же UUID, который связывает запись DVD с файлом в загрузках. Это подтверждает подключение образа на момент снимка. Подтверждение самой загрузки установщика потребовало бы журнала установки. При проверке 23 ноября в текущем приводе находился образ Guest Additions.

Для повторной сверки файла на хосте выполните в PowerShell

```powershell
$iso = 'C:\Users\Werzz\Downloads\26300.9457.260913-1737.26h2_ge_release_svc_refresh_CLIENTENTERPRISEEVAL_OEMRET_x64FRE_en-us.iso'
(Get-FileHash -LiteralPath $iso -Algorithm SHA256).Hash -eq 'BC3F24086EBADC94489066B5AD78089E2CF5C3491E90E790BB81A2B199C10E38'
```
