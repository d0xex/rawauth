# rawauth

Обёртка над системными утилитами для аудита Wi-Fi: адаптеры, сканирование, IP, захват handshake/PMKID и конвертация в hashcat 22000.

## Правовая оговорка

Используйте инструмент только на собственных сетях или на сетях, на аудит которых есть письменное разрешение владельца.
Захват WPA handshake/PMKID без разрешения может нарушать законодательство вашей страны.
Автор кода не несёт ответственности за неправомерное использование.

## Требования

- Linux с systemd (для `systemctl`).
- Права root, запуск через `sudo`.
- Wi-Fi адаптер с monitor mode, injection и active monitor.
- Утилиты: `nmcli`, `iw`, `lspci`, `lsusb`, `hcxdumptool`, `hcxpcapngtool`.

## Установка зависимостей

```bash
sudo apt update && sudo apt install network-manager iw pciutils usbutils hcxdumptool hcxtools
```

На Kali/Parrot уже установлено.

## Адаптер

| Чипсет | Драйвер | Пример модели |
|---|---|---|
| Atheros AR9271 | ath9k_htc | TP-Link TL-WN722N v1 |
| Ralink RT3070 | rt2800usb | Alfa AWUS036NH |
| Realtek RTL8812AU | rtl8812au | Alfa AWUS036ACH |
| MediaTek MT7612U | mt76x2u | Alfa AWUS036ACM |

Не подходят: Intel, Broadcom, Qualcomm, MT7921U.

## Команды

### info

```bash
sudo python3 main.py info
```

### scan

```bash
sudo python3 main.py scan
```

### ip

```bash
sudo python3 main.py ip
sudo python3 main.py ip --interface wlan0
```

### capture

```bash
sudo python3 main.py capture --interface wlan0 --bssid AA:BB:CC:DD:EE:FF --channel 6 --output capture.pcapng --duration 60
sudo python3 main.py capture -i wlan0 -b AA:BB:CC:DD:EE:FF -c 6 -o test.pcapng -d 120
```

Проверить команду без остановки служб и без запуска захвата: `--dry-run`.

Флаги: `-i` интерфейс, `-b` BSSID, `-c` канал, `-o` файл, `-d` секунды. При hcxdumptool 7+ суффикс `6a`/`36b` подставляется автоматически.

### convert

```bash
sudo python3 main.py convert --input capture.pcapng --output capture.hc22000
```

На выходе `.hc22000` со строками `WPA*01*` (PMKID) и `WPA*02*` (EAPOL).

Полная справка по флагам: `python3 main.py <команда> --help`.

## Брутфорс

```bash
hashcat -m 22000 capture.hc22000 wordlist.txt
```

## Известные ограничения

- `systemd` обязателен: без `systemctl` команда `capture` завершится ошибкой.
- На время `capture` останавливаются активные `NetworkManager` и `wpa_supplicant`.
- Если сеть удерживает `iwd` / `connman` / `dhcpcd`, `hcxdumptool` может
  упасть с `interface busy`. `iwd` и `connman` скрипт проверяет и
  предупреждает, но не останавливает; `dhcpcd` не проверяется.
- `convert` не перезаписывает существующий выходной файл.
