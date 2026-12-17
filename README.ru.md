[English](README.md) | Русский

# rawauth

Обёртка над системными утилитами для аудита Wi-Fi: адаптеры, сканирование, IP, захват handshake/PMKID и конвертация в hashcat 22000.

## Правовая оговорка

Используйте инструмент только на собственных сетях или на сетях, на аудит которых есть письменное разрешение владельца.
Захват WPA handshake/PMKID без разрешения может нарушать законодательство вашей страны.
Автор кода не несёт ответственности за неправомерное использование.

Архитектура, capture flow и failure modes — см. [HOW_IT_WORKS.ru.md](HOW_IT_WORKS.ru.md) ([EN](HOW_IT_WORKS.md)).

## Требования

- Linux; `systemctl` или `service` используется для остановки NetworkManager/wpa_supplicant во время capture; если нет ни того, ни другого, capture продолжается с предупреждением.
- Права root, запуск через `sudo`.
- Wi-Fi адаптер с monitor mode, injection и active monitor.
- Утилиты: `nmcli`, `iw`, `lspci`, `lsusb`, `hcxdumptool`, `hcxpcapngtool`.

## Установка

Пользовательская установка через pipx:

```bash
pipx install .
pipx install git+https://github.com/d0xex/rawauth
```

Системная установка:

```bash
sudo pipx install --global .
sudo pip install .
```

При пользовательской установке `~/.local/bin` не входит в PATH для `sudo`. Используйте один из вариантов:

```bash
sudo $(command -v rawauth) info
```

Либо создайте симлинк в `/usr/local/bin`.

Без установки:

```bash
sudo python3 main.py info
```

## Адаптер

| Чипсет | Драйвер | Пример модели |
|---|---|---|
| MediaTek MT7612U | mt76x2u | Alfa AWUS036ACM |
| MediaTek MT7610U | mt76x0u | Alfa AWUS036ACHM |
| Atheros AR9271 | ath9k_htc | TP-Link TL-WN722N v1 |

Не подходят: Intel, Broadcom, Qualcomm, MT7921U.

## Команды

### info

```bash
sudo rawauth info
```

### scan

```bash
sudo rawauth scan
```

Вендор определяется по локальному файлу `data/oui.csv`; при отсутствии OUI выводится `unknown`, а для locally administered (рандомизированных) MAC — `randomized`.

База OUI со временем устаревает, поэтому периодически обновляйте её из базы Wireshark `manuf`:

```bash
python3 scripts/update_oui.py
```

Для установки через pip/pipx используйте установленную команду:

```bash
rawauth-update-oui
```

Скрипт скачивает `manuf`, оставляет только записи с 24-битным OUI, сортирует их и атомарно заменяет `data/oui.csv`.

### ip

```bash
sudo rawauth ip
sudo rawauth ip --interface wlan0
```

### capture

```bash
sudo rawauth capture --interface wlan0 --bssid AA:BB:CC:DD:EE:FF --channel 6 --output capture.pcapng --duration 60
sudo rawauth capture -i wlan0 -b AA:BB:CC:DD:EE:FF -c 6 -o test.pcapng -d 120
```

Проверить команду без остановки служб и без запуска захвата: `--dry-run`.

Случайный MAC интерфейса на время захвата с восстановлением после: `--random-mac`.

Использовать кэшированный канал nmcli, когда `--channel` не задан: `--use-cached-channel`.

Создать самодостаточную сессию флагом `--session`:

```bash
sudo rawauth capture --session -i wlan0 -b AA:BB:CC:DD:EE:FF -c 6 -d 60
```

Директория сессии — `./sessions/<YYYY-MM-DD>_<SSID>_<BSSID>/` (SSID берётся из кэша nmcli, очищается или заменяется на `unknown-ssid`; BSSID без двоеточий). Без явного `--output` захват сохраняется в `<session_dir>/capture.pcapng`; с `--output` pcapng остаётся по указанному пути, а метаданные и логи всё равно пишутся в директорию сессии. `capture.log` дублирует вывод захвата, а `metadata.json` хранит время начала/окончания, цель, вендора, интерфейс, длительность, путь к файлу, признак успеха и ошибку. Повторный запуск по той же точке в тот же день переиспользует директорию.

### convert

```bash
sudo rawauth convert --input capture.pcapng --output capture.hc22000
```

На выходе `.hc22000` со строками `WPA*01*` (PMKID) и `WPA*02*` (EAPOL).

Если `--input` находится внутри `./sessions/<session>/`, `--output` можно не указывать: результат будет записан в `<session>/capture.hc22000`, а `metadata.json` дополнится полями `converted`, `hashes_pmkid`, `hashes_eapol` и `converted_output`.

Оставить только authorized EAPOL-пары (через `hcxhashtool --authorized`):

```bash
sudo rawauth convert --input capture.pcapng --output capture.hc22000 --authorized-only
```

Если `hcxhashtool` отсутствует, опция пропускается с предупреждением, а неотфильтрованный файл сохраняется.

### recover

```bash
sudo rawauth recover
```

Восстанавливает исходный MAC интерфейса и запускает NetworkManager/wpa_supplicant с повторными попытками после сбоя, OOM kill, `kill -9` или другого прерванного захвата. Состояние хранится в `/run/rawauth/` (права 0600). Такое же восстановление устаревшего состояния автоматически выполняется при старте `capture`, `scan`, `info` и `ip`.

## Брутфорс

```bash
hashcat -m 22000 capture.hc22000 /path/to/wordlist.txt
```

## Словарь

Словарь не входит в репозиторий. Используйте словари Kali (`/usr/share/wordlists`) или SecLists (<https://github.com/danielmiessler/SecLists>), заменив `/path/to/wordlist.txt` в примере на фактический путь.

## Ограничения

- `scan` требует NetworkManager; при недоступном `nmcli` используется fallback на `iw scan`.
- `capture` останавливает службы через `systemctl`, с fallback на `service`; если нет ни того, ни другого, службы автоматически не останавливаются.
- На время `capture` останавливаются активные `NetworkManager` и `wpa_supplicant`.
- Если сеть удерживает `iwd` / `connman` / `dhcpcd`, `hcxdumptool` может упасть с `interface busy`. `iwd` и `connman` скрипт проверяет и предупреждает, но не останавливает; `dhcpcd` не проверяется.
- `convert` не перезаписывает существующий выходной файл.

Полная справка по всем командам: `rawauth <команда> --help`.

## Локальный тест (без железа)

![rawauth e2e test](assets/e2e_hwsim.png)

End-to-end тест на `mac80211_hwsim` (виртуальный Wi-Fi). Реальное Wi-Fi-железо не затрагивается.

    sudo ./tests/e2e_hwsim.sh

При ошибке артефакты (логи, захват, `.hc22000`) сохраняются в `/tmp/rawauth-e2e.*`.

Если тест был убит (kill -9) и остались артефакты/модуль:
`sudo ./tests/e2e_hwsim.sh --cleanup`.

См. [HOW_IT_WORKS.ru.md](HOW_IT_WORKS.ru.md) ([EN](HOW_IT_WORKS.md)) — схема pipeline и capture flow.
