[English](HOW_IT_WORKS.md) | Русский

# Как работает rawauth

rawauth — оркестрационный слой на стандартной библиотеке Python поверх сетевых
утилит Linux. Он проверяет аргументы, собирает командные строки, запускает и
останавливает процессы и восстанавливает состояние хоста. Захват и разбор
кадров выполняют hcxdumptool и hcxpcapngtool; перебор паролей выполняет
hashcat. rawauth не парсит кадры 802.11, не выводит ключи и не работает с
кандидатами паролей.

## 1. Архитектура и границы доверия

```
+----------------------------------------------------------------+
| CLI: rawauth                                                   |
| validate arguments, build argv, manage process and host state  |
+----------------------------------------------------------------+
        | subprocess, no shell
        v
+----------------------------------------------------------------+
| OS utilities                                                   |
| nmcli  iw  ip  lspci  lsusb  systemctl  service  rfkill        |
+----------------------------------------------------------------+
        | netlink, sysfs, ioctl
        v
+----------------------------------------------------------------+
| kernel: cfg80211, mac80211, nl80211                            |
| monitor mode, channel control, frame injection                 |
+----------------------------------------------------------------+
        | radiotap frames
        v
   hcxdumptool --> capture.pcapng --> hcxpcapngtool --> out.hc22000
                                                              |
                                                              v
                                        hashcat -m 22000 + wordlist
```

У каждой границы свой владелец:

- rawauth отвечает за проверку ввода, сборку argv, переключение состояния
  служб, обработку сигналов, временные файлы и путь восстановления в `finally`.
- Ядро и драйверы отвечают за состояние радио, monitor mode и инъекцию.
- hcxdumptool отвечает за политику захвата: выбор канала, триггеры кадров,
  разбор кадров и запись radiotap в pcapng.
- hcxpcapngtool отвечает за валидацию EAPOL/PMKID и генерацию строк хешей.
- hashcat отвечает за генерацию кандидатов, вывод ключей и проверку MIC.

rawauth не хранит ключи или рукопожатия сверх путей, которые передаёт дальше.
Он не держит разобранные кадры: `capture` передаёт интерфейс hcxdumptool, а
`convert` передаёт путь к файлу hcxpcapngtool.

## 2. Что захватывается: 4-way WPA2 и PMKID

4-way рукопожатие WPA2 доказывает, что обе стороны владеют PMK, выведенным из
парольной фразы и SSID. Обе стороны дают nonce, и каждое сообщение после M1
несёт MIC, вычисленный ключом из этих nonce.

```
 STA (supplicant)                              AP (authenticator)
        |                                                |
        |<-------------- M1: ANONCE, RSN IE ------------|
        |--------------- M2: SNONCE, MIC -------------->|
        |<-------------- M3: ANONCE, GTK, MIC ----------|
        |--------------- M4: MIC ---------------------->|
```

- M1 несёт nonce AP (ANONCE) и информационный элемент RSN.
- M2 несёт nonce STA (SNONCE) и MIC.
- M3 повторяет ANONCE, передаёт групповой ключ и несёт MIC.
- M4 подтверждает рукопожатие MIC.
- Валидной пары с MIC достаточно для офлайн-проверки: M1+M2 или M2+M3.
- Полезные поля — MAC AP, MAC STA, оба nonce, кадр EAPOL и MIC; зашифрованная
  нагрузка не нужна.

PMKID — второй путь, без клиента:

```
 PMKID = HMAC-SHA1-128(PMK, "PMK Name" || AP_MAC || STA_MAC)
```

- Может прийти в RSN IE сообщения M1.
- Не требует, чтобы клиент завершил рукопожатие, но не каждая AP его отдаёт,
  а часть прошивок его не вычисляет.
- SSID всё равно нужен, потому что PMK зависит от него.

hashcat `-m 22000` восстанавливает проверку:

```
 PMK  = PBKDF2-HMAC-SHA1(passphrase, SSID, 4096, 32 bytes)
 PTK  = PRF-512(PMK, "Pairwise key expansion",
                 min/max(AP_MAC, STA_MAC) || min/max(ANONCE, SNONCE))
 MIC  = HMAC-SHA1 or AES-CMAC over the EAPOL frame, selected by the cipher
```

Nonce и MAC-адреса фиксируют вход PTK; MIC фиксирует ожидаемый выход. Кандидатная
парольная фраза принимается, когда выведенный MIC совпадает с захваченным.
Поэтому для захвата не нужен ciphertext и поэтому SSID должен сохраняться в
строке хеша.

hcxpcapngtool выполняет извлечение и оставляет только пригодный материал:

```
 pcapng (radiotap + 802.11)
        |
        v
 identify EAPOL frames and RSN information elements
        |
        v
 pair M1/M2 or M2/M3, verify replay counter, nonce consistency, and MIC presence
        |
        +--> WPA*01*  PMKID
        +--> WPA*02*  EAPOL (nonces, EAPOL frame, MIC, SSID)
```

hcxpcapngtool не проверяет валидность MIC: для этого нужен PMK и кандидатная
парольная фраза. Он проверяет replay counter, согласованность nonce, EAPOLTIME
и то, что MIC не равен нулю.

## 3. Стек Wi-Fi Linux и почему останавливаются службы

Интерфейсом управляют через nl80211 — netlink-интерфейс, который экспортирует
cfg80211. mac80211 реализует softMAC-поведение над драйвером. monitor mode,
выбор канала и инъекция кадров — операции nl80211.

Управляемый интерфейс не может захватывать произвольные кадры. hcxdumptool
нужны monitor mode, инъекция кадров и поведение active monitor; он также
использует libpcap, когда передан скомпилированный BPF-фильтр. rawauth передаёт
всё это hcxdumptool и лишь проверяет, что выбранный интерфейс беспроводной,
через `/sys/class/net/<if>/wireless` или `phy80211`.

NetworkManager и wpa_supplicant держат интерфейс в managed mode и шлют команды
nl80211 через собственные пути управления. Во время захвата они могут:

- вернуть интерфейс в managed mode;
- сменить канал или запустить сканирование;
- удержать интерфейс, из-за чего hcxdumptool падает с `interface busy`.

Поэтому `cmd_capture` останавливает обе службы до старта захвата. Порядок:
`systemctl is-active`, затем `systemctl stop`; если это не удалось и есть
`service`, то `service <name> stop`; если нет ни одного инструмента, остановка
пропускается с предупреждением. Остановленные службы записываются и запускаются
в обратном порядке в `finally`. `systemctl` (systemd) используется при наличии;
`service` — как fallback; если нет ни того, ни другого, службы не
останавливаются.

Проверки preflight выполняются до касания служб:

- `os.access` для выходного каталога проверяет право записи.
- `rfkill list` разбирается; `Soft blocked: yes` или `Hard blocked: yes` даёт
  предупреждение с подсказкой `rfkill unblock wifi`.
- `iwd` и `connman` опрашиваются через `systemctl is-active`. rawauth их не
  останавливает; он предупреждает, что они всё ещё могут удерживать интерфейс.

`lookup_bssid_details` вызывается до `stop_network_services` намеренно. Он
читает `nmcli -t -f BSSID,CHAN,FREQ device wifi list` — кэш NetworkManager.
После остановки NetworkManager демона, который ответит nmcli, уже нет, поэтому
канал и частоту нужно прочитать, пока демон работает. Поиск никогда не
запускает сканирование; он читает только кэшированные записи.

## 4. Ветки hcxdumptool: 6.3.x vs 7+/8+

Обработка версий основана на возможностях. rawauth запускает
`hcxdumptool --version` и `hcxdumptool -h`, затем разбирает
`hcxdumptool <major>.` из вывода версии. Если это не удаётся, ветка выводится
из текста справки.

```
 hcxdumptool --version  and  hcxdumptool -h
        |
        +-- major < 7 and "--filterlist_ap" present
        |      -> --filterlist_ap=<tmp.txt> --filtermode=2
        |
        +-- "--bpfc" present
        |      -> --bpfc="wlan addr3 <hex>" -> <tmp.bpf> -> --bpf=<tmp.bpf>
        |
        +-- neither
               -> AuditError: no BSSID filtering support in this build
```

| Ветка | Аргументы фильтра | Аргумент канала |
| --- | --- | --- |
| 6.3.x | `--filterlist_ap=<file> --filtermode=2` | обычный `N` |
| 7+/8+ | `--bpfc=...` компилируется в файл, затем `--bpf=<file>` | `N` + буква диапазона |
| neither | `AuditError` с подсказками по установке и запуску | не достигается |

Детали для 6.3.x:

- BSSID сокращается до 12 hex-символов и пишется в файл `mkstemp`.
- Файл передаётся через `--filterlist_ap=<file>`.
- `--filtermode=2` выбирает список целей; режим 1 был бы списком игнорирования.
- Файл удаляется в `finally` после захвата.

Детали для 7+/8+:

- `hcxdumptool --bpfc="wlan addr3 <hex>"` компилирует синтаксис pcap-фильтра в
  инструкции BPF и пишет их байтами в stdout.
- rawauth сохраняет эти байты в файл `mkstemp` с суффиксом `.bpf` и передаёт
  его как `--bpf=<file>`.
- Программа BPF сопоставляет кадры, у которых поле address 3 равно целевому
  BSSID.
- Каналу на 7+ нужна буква диапазона: 2.4 GHz — `a`, 5 GHz — `b`, 6 GHz — `c`,
  60 GHz — `d`, как в `6a`, `36b`, `5c`, `2d`.
- Когда частота известна, rawauth выбирает диапазон по ней: 2400-2499 MHz — `a`,
  4900-5924 MHz — `b`, 5925-44999 MHz — `c`, 45000 MHz и выше — `d`. Без
  частоты он откатывается к диапазонам каналов: 1-14 — `a`, 32-196 — `b`,
  остальное — `c`.

Если в справке нет ни одного флага, `AuditError` объясняет, что сборке не
хватает фильтрации по BSSID и что захват может идти без `--bssid` ценой влияния
на все ближайшие сети.

Политика канала:

- `--channel` проверяется на диапазон 1-233.
- Если `--channel` опущен, `lookup_bssid_details` может найти кэшированный
  канал. Он используется только при `--use-cached-channel`; иначе канал не
  пиннится, и лог сообщает, что hcxdumptool будет перебирать каналы.
- Пиннинг канала из устаревшего кэша может указать на пустой канал, когда AP
  использует auto-channel или DFS. Перебор стоит времени, но избегает этой
  ошибки.
- Если `--channel` задан и отличается от кэшированного значения, печатается
  предупреждение, но значение пользователя побеждает.
- Отсутствие `--channel` и отсутствие `--use-cached-channel` означают
  отсутствие аргумента `-c`.

`--random-mac` меняет адрес интерфейса перед захватом:

- Исходный адрес читается из `/sys/class/net/<if>/address`.
- Шесть случайных байт берутся из `os.urandom(6)`; первый байт маскируется
  `0xfe`, чтобы сбросить multicast-бит, и объединяется по ИЛИ с `0x02`, чтобы
  установить бит locally-administered.
- Интерфейс переводится в down, адрес применяется через `ip link set`, а
  исходный адрес восстанавливается в `finally` через down/set/up.
- Если `ip` отсутствует или исходный адрес не читается, изменение пропускается
  с предупреждением.

## 5. Жизненный цикл захвата, сигналы и очистка

```
 validate bssid, channel 1..233, output directory and existing file
        |
        v
 read nmcli cache for channel/frequency (before services stop)
        |
        v
 detect hcxdumptool branch and build the filter file
        |
        v
 --dry-run: print command and return (finally removes temp files)
        |
        v
 preflight: output W_OK, rfkill, iwd/connman warnings
        |
        v
 stop NetworkManager and wpa_supplicant
        |
        v
 optional --random-mac: ip link down, set address, remember original
        |
        v
 Popen hcxdumptool, stdout pumped by a reader thread
        |
        v
 deadline | SIGTERM flag | Ctrl+C
        |
        v
 SIGINT to child -> 10 s grace -> SIGKILL
        |
        v
 finally: stop proc, join reader, close stdout, restore MAC,
          unlink temp files, start services, restore SIGTERM handler
```

`--dry-run` вычисляется после сборки argv, поэтому печатает точную команду
вместе с аргументом фильтра. Он возвращает управление до preflight и до любого
изменения служб или MAC. Временные файлы фильтра к этому моменту могут уже
существовать, и блок `finally` их удаляет.

Процесс захвата запускается через `Popen`, а не `run`, потому что для SIGINT
нужен PID. `stdout=subprocess.PIPE`, `stderr=subprocess.STDOUT`, `text=True` и
`bufsize=1` позволяют демоническому потоку читать строки и печатать их с
префиксом `    | `, пока основной поток следит за дедлайном.

С `--session` `cmd_capture` оборачивает захват в `./sessions/<YYYY-MM-DD>_<SSID>_<BSSID>/`:
SSID ищется в кэше nmcli, очищается до `[A-Za-z0-9_-]` и обрезается до 32
символов (fallback `unknown-ssid`), а BSSID сохраняется без двоеточий. Директория
создаётся с режимом 0700; при повторном использовании существующей директории
лог дописывается, а метаданные перезаписываются для нового запуска. Без явного
`--output` файл `capture.pcapng` создаётся внутри директории сессии (последующие
запуски используют `capture-1.pcapng` и т. д., не перезаписывая старый). Явный
`--output` оставляет pcapng по указанному пути, но сессия всё равно получает
метаданные. Лог и метаданные создаются с режимом 0600: `capture.log` дублирует
stdout/stderr через stdlib-обёртку потока, а `metadata.json` хранит
`timestamp_start`, `timestamp_end`, `ssid`, `bssid`, `channel`, `vendor`,
`interface`, `duration_requested`, `output_file`, `capture_success` и `error`
даже при сбое или прерывании захвата.

Пути завершения:

- Дедлайн считается через `time.monotonic()` и проверяется каждые 0.5 с.
- SIGTERM не вызывает исключение. Обработчик ставит флаг; основной цикл и
  проверка перед `Popen` превращают его в контролируемую остановку или
  `KeyboardInterrupt`.
- Ctrl+C вызывает `KeyboardInterrupt`, который перехватывается и направляется
  в тот же путь очистки.
- `_stop_process` посылает SIGINT, ждёт 10 с, затем посылает SIGKILL и ждёт 5 с.

Обработчик сигнала, который бы вызывал исключение, выполнялся бы между
байткодами и мог бы прервать саму очистку. Флаг откладывает решение до
известной точки в цикле.

Блок `finally` упорядочен по причине:

- `signal.signal(SIGTERM, SIG_IGN)` выполняется первым, чтобы второй SIGTERM не
  мог прервать восстановление.
- Дочерний процесс останавливается и присоединяется до касания сети, поэтому он
  больше не держит интерфейс.
- MAC восстанавливается до запуска служб, чтобы NetworkManager видел нормальный
  интерфейс во время собственного подъёма.
- Временные файлы фильтра удаляются следующими; остановленному процессу они
  больше не нужны.
- Записанные службы запускаются последними и проверяются через
  `systemctl is-active` после двухсекундной паузы.
- Внутренний `finally` восстанавливает предыдущий обработчик SIGTERM, даже если
  восстановление сорвётся на полпути.

Временные файлы используют `tempfile.mkstemp`, который открывает их с
`O_CREAT|O_EXCL` и режимом 0600 под случайным именем. Существующую
символическую ссылку пройти нельзя, поэтому гонка symlink к этим файлам не
применима.

## 6. Конвертация и формат hashcat 22000

`cmd_convert` проверяет входной файл, его ненулевой размер, выходной каталог и
отсутствие выходного файла, затем запускает:

```
 hcxpcapngtool -o <out.hc22000> <in.pcapng>
```

hcxpcapngtool читает pcapng (radiotap плюс 802.11), валидирует пары EAPOL
(согласованность nonce, проверка MIC, обнаружение rogue и challenge) и пишет
строки хешей:

| Префикс | Содержимое |
| --- | --- |
| `WPA*01*` | PMKID: MAC AP, MAC STA, PMKID, SSID |
| `WPA*02*` | EAPOL: MAC AP, MAC STA, ANONCE, кадр EAPOL, MIC, SSID |

rawauth фильтрует вывод утилиты по строкам, совпадающим с EAPOL, PMKID, hashcat,
22000, written, packet, processed, error, warning или failed, печатает их, а
затем сам исследует созданный файл:

- Файл должен существовать и быть непустым, иначе `AuditError`.
- `count_hashes_in_file` считает строки, начинающиеся с `WPA*01*` и `WPA*02*`.
- Разобранный отчёт `PMKID`/`EAPOL` от утилиты логируется, если присутствует.
- Ноль подсчитанных хешей даёт предупреждение и `return 1`, потому что пустой
  набор хешей нельзя атаковать, а pcapng следует проверить.
- Успех печатает подсказку `hashcat -m 22000 <file> <wordlist>`.

При `--authorized-only` rawauth запускает `hcxhashtool --authorized` для
созданного файла. Отфильтрованный результат заменяет выходной файл, только если
hcxhashtool завершился успешно и результат непуст; иначе печатается
предупреждение и сохраняется неотфильтрованный файл. Если hcxhashtool не
установлен, опция пропускается с предупреждением.

Если входной файл находится внутри `./sessions/<session>/`, `--output` можно
не указывать — по умолчанию используется `<session>/capture.hc22000`. После
успешной конвертации rawauth обновляет существующий
`<session>/metadata.json` полями `converted`, `hashes_pmkid`, `hashes_eapol` и
`converted_output`. Если файла метаданных сессии нет, поведение конвертации не
меняется.

`-m 22000` принимает оба префикса в одном файле, поэтому один прогон по словарю
покрывает записи PMKID и EAPOL. Каждая строка словаря пробуется как парольная
фраза; режим выводит PMK и PTK и сравнивает MIC или PMKID. Запись PMKID дешевле
на кандидата, потому что пропускает шаг PTK.

## 7. Локальный e2e-тест с mac80211_hwsim

`mac80211_hwsim` создаёт виртуальные радио в ядре. Физический адаптер не
открывается, поэтому устройство Intel или MediaTek в ноутбуке не затрагивается.
Тест загружает три радио и строит небольшую сеть в виртуальном эфире.

```
 mac80211_hwsim radios=3
 +------------------+    +------------------+    +-------------------+
 | wlanX (AP)       |    | wlanY (CLI)      |    | wlanZ (MON)       |
 | hostapd          |<---| wpa_supplicant   |    | rawauth capture   |
 | SSID rawauth-e2e |    | 4-way handshake  |    | hcxdumptool       |
 | ch 6, WPA2-PSK   |    | M1..M4           |    | -> test.pcapng    |
 +------------------+    +------------------+    +-------------------+
                                                          |
                                                          v
                                                rawauth convert
                                                          |
                                                          v
                                       test.hc22000 (WPA*02* expected)
```

Три роли:

- AP: hostapd с `driver=nl80211`, `hw_mode=g`, канал 6, `wpa=2`,
  `wpa_key_mgmt=WPA-PSK`, `rsn_pairwise=CCMP`, SSID `rawauth-e2e`.
- CLI: wpa_supplicant с `-D nl80211`, тот же SSID и парольная фраза; выполняет
  реальное 4-way рукопожатие с hostapd.
- MON: `rawauth capture -i <mon> -c 6 -o test.pcapng -d 15`, который передаёт
  интерфейс hcxdumptool.

`nmcli device set <if> managed no` применяется ко всем трём интерфейсам до
старта hostapd. Иначе NetworkManager может вернуть интерфейс в managed mode,
запустить сканирование или иначе нарушить роли AP и monitor.

Обнаружение интерфейсов использует `comm -13` для отсортированных списков
`iw dev`, снятых до и после `modprobe`. У интерфейсов hwsim нет узла
`/sys/class/net/<if>/device`, а нумерация `wlanX` может смещаться; разность
множеств точно определяет интерфейсы, созданные этой загрузкой модуля.

Тест ждёт `pgrep -x hcxdumptool` вместо фиксированной паузы. rawauth
собирает фильтр, выполняет preflight-проверки, останавливает службы и только
затем запускает hcxdumptool, поэтому процесс появляется позже самой обёртки.

Проверка:

- `test.pcapng` должен существовать и быть непустым.
- `rawauth convert` должен создать непустой `test.hc22000`.
- `grep -c '^WPA\*01\*'` и `grep -c '^WPA\*02\*'` суммируются; требуется хотя
  бы одна строка, обычно одна `WPA*02*`.
- PMKID может быть нулём; hostapd не всегда его отдаёт, и это допустимо.

Очистка выполняется из trap на EXIT, INT и TERM:

- TERM, затем KILL для capture, supplicant и hostapd.
- `modprobe -r mac80211_hwsim`.
- `systemctl start NetworkManager` и `systemctl start wpa_supplicant`.
- Рабочий каталог удаляется при успехе; при ошибке он сохраняется, если любой
  из hostapd.log, wpa.log, capture.log, test.pcapng или test.hc22000 непуст.
- Полный лог пишется в `/tmp/rawauth-e2e.log`.

## 8. Эксплуатационные ограничения и режимы отказа

| Условие | Поведение |
| --- | --- |
| Нет `systemctl`, есть `service` | службы останавливаются через `service` |
| Нет `systemctl` и нет `service` | остановка пропускается с предупреждением; вероятен `interface busy` |
| `iwd` или `connman` активны | только предупреждение; не останавливаются |
| rfkill soft/hard block | предупреждение с подсказкой разблокировки, захват продолжается |
| Нет `--filterlist_ap` и нет `--bpfc` | `AuditError`, захват не начинается |
| Выходной файл уже существует | `AuditError`, кроме `--dry-run` |
| Выходного каталога нет | `AuditError` |
| Канал вне 1-233 | `AuditError` |
| Неверный BSSID | `AuditError` из `normalize_bssid` |
| Интерфейс не беспроводной | `AuditError` |
| `hcxdumptool` завершился раньше | предупреждение с кодом выхода, проверки файла всё равно выполняются |
| Пустой или отсутствующий pcapng | `AuditError` после очистки |
| Ноль `WPA*01*` и `WPA*02*` | предупреждение, `return 1` |
| `hcxpcapngtool` завершился с ненулевым кодом | предупреждение, проверки выходного файла всё равно выполняются |
| SIGINT во время захвата | SIGINT дочернему процессу, очистка, `return 130` |
| `--dry-run` | команда напечатана, службы и MAC не затронуты |

Root-права требуются для каждой подкоманды: `require_root` проверяет
`os.geteuid()`. `check_prerequisites` проверяет nmcli, iw, lspci, lsusb,
hcxdumptool и hcxpcapngtool через `shutil.which` до диспетчеризации.
