#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Wi-Fi security audit CLI for Linux.

===========================================================================
  ВНИМАНИЕ / WARNING
  Используйте этот инструмент ТОЛЬКО на собственных сетях или на сетях,
  на аудит которых у вас есть ПИСЬМЕННОЕ разрешение владельца. Захват
  WPA handshake / PMKID без разрешения может нарушать законодательство
  вашей страны. Автор кода не несёт ответственности за неправомерное
  использование.
===========================================================================

Инструмент является обёрткой над системными утилитами:
  * nmcli / iw          — интерфейсы, сканирование эфира, IP-адреса;
  * lspci / lsusb       — определение модели Wi-Fi адаптера;
  * hcxdumptool         — захват WPA handshake / PMKID (pcapng);
  * hcxpcapngtool       — конвертация pcapng в hashcat 22000.

Подразумеваются:
  * hcxdumptool >= 6.3.0: поддерживаются обе ветки синтаксиса —
    6.3.x (--filterlist_ap/--filtermode) и 7.x/8.x (--bpfc/--bpf,
    канал с суффиксом диапазона 6a/36b); версия определяется кодом;
  * hcxtools   >= 6.3.0 (hcxpcapngtool);
  * NetworkManager + systemd (для временной остановки служб на время
    захвата).

Запуск только от root (или через sudo):
    sudo python3 main.py info
    sudo python3 main.py scan
    sudo python3 main.py ip
    sudo python3 main.py capture --interface wlan0 --bssid AA:BB:CC:DD:EE:FF \
        --channel 6 --output capture.pcapng --duration 60
    sudo python3 main.py convert --input capture.pcapng --output capture.hc22000

Только стандартная библиотека Python 3.8+.
"""

from __future__ import annotations

import argparse
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple

# ---------------------------------------------------------------------------
# Константы
# ---------------------------------------------------------------------------

# Утилиты, наличие которых проверяется при каждом запуске (требование ТЗ).
# Формат: (имя команды, имя пакета для подсказки).
REQUIRED_TOOLS: Tuple[Tuple[str, str], ...] = (
    ("nmcli", "network-manager (Debian/Ubuntu) / NetworkManager (Fedora/RHEL)"),
    ("iw", "iw"),
    ("lspci", "pciutils"),
    ("lsusb", "usbutils"),
    ("hcxdumptool", "hcxdumptool"),
    ("hcxpcapngtool", "hcxtools"),
)

BSSID_RE = re.compile(r"^(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$")
PCI_SLOT_RE = re.compile(
    r"^(?:[0-9a-fA-F]{4}:)?[0-9a-fA-F]{2}:[0-9a-fA-F]{2}\.[0-9a-fA-F]$"
)
IPV4_RE = re.compile(r"\binet\s+(\d{1,3}(?:\.\d{1,3}){3})(?:/(\d{1,2}))?")
DEFAULT_ROUTE_DEV_RE = re.compile(r"\bdev\s+(\S+)")
DEFAULT_ROUTE_GW_RE = re.compile(r"\bdefault\s+via\s+(\S+)")

SERVICE_NETWORK_MANAGER = "NetworkManager"
SERVICE_WPA_SUPPLICANT = "wpa_supplicant"

# Тип для описания одной сети, полученной при сканировании.
Network = Dict[str, object]

# ---------------------------------------------------------------------------
# Логирование и ошибки
# ---------------------------------------------------------------------------


class AuditError(Exception):
    """Ошибка выполнения аудита, которую нужно показать пользователю."""


def log_info(message: str) -> None:
    """Вывести информационное сообщение с префиксом [*]."""
    print(f"[*] {message}", flush=True)


def log_ok(message: str) -> None:
    """Вывести сообщение об успехе с префиксом [+]."""
    print(f"[+] {message}", flush=True)


def log_warn(message: str) -> None:
    """Вывести предупреждение с префиксом [!] в stderr."""
    print(f"[!] {message}", file=sys.stderr, flush=True)


def log_error(message: str) -> None:
    """Вывести сообщение об ошибке с префиксом [-] в stderr."""
    print(f"[-] {message}", file=sys.stderr, flush=True)


def cli_invocation() -> str:
    """Команда для подсказок: rawauth при установке, иначе python3 main.py."""
    name = Path(sys.argv[0]).name
    if name == "rawauth":
        return "rawauth"
    return f"python3 {name}"


# ---------------------------------------------------------------------------
# Обёртка над subprocess
# ---------------------------------------------------------------------------


def run_command(
    cmd: Sequence[str],
    check: bool = True,
    timeout: Optional[int] = None,
) -> subprocess.CompletedProcess:
    """
    Запустить внешнюю команду без shell и вернуть CompletedProcess.

    :param cmd: список аргументов команды (shell=True не используется).
    :param check: если True — при ненулевом returncode возбуждается AuditError.
    :param timeout: таймаут в секундах (None — без таймаута).
    :raises AuditError: если команда не найдена, завершилась ошибкой или
        не уложилась в таймаут.
    """
    printable = " ".join(cmd)
    try:
        result = subprocess.run(
            list(cmd),
            capture_output=True,
            text=True,
            errors="replace",
            timeout=timeout,
        )
    except FileNotFoundError as exc:
        raise AuditError(f"Команда не найдена: {cmd[0]}") from exc
    except subprocess.TimeoutExpired as exc:
        raise AuditError(f"Истёк таймаут ({timeout} c): {printable}") from exc

    if check and result.returncode != 0:
        details = (result.stderr or result.stdout or "").strip()
        message = f"Команда завершилась с кодом {result.returncode}: {printable}"
        if details:
            message += f"\n    {details}"
        raise AuditError(message)
    return result


def require_root() -> None:
    """Проверить, что процесс запущен с правами root."""
    if os.geteuid() != 0:
        raise AuditError(
            "Требуются права root. Запустите через sudo, например:\n"
            "    sudo python3 main.py info"
        )


def check_prerequisites() -> None:
    """Проверить наличие всех обязательных утилит через shutil.which."""
    missing: List[Tuple[str, str]] = []
    for tool, package in REQUIRED_TOOLS:
        if shutil.which(tool) is None:
            missing.append((tool, package))

    if missing:
        log_error("Не найдены обязательные утилиты:")
        for tool, package in missing:
            print(f"      - {tool:<16} (пакет: {package})", file=sys.stderr)
        raise AuditError("Установите отсутствующие утилиты и повторите запуск.")

    log_ok("Все обязательные утилиты найдены: "
           + ", ".join(tool for tool, _ in REQUIRED_TOOLS))


# ---------------------------------------------------------------------------
# Парсинг nmcli
# ---------------------------------------------------------------------------


def split_nmcli_line(line: str) -> List[str]:
    """
    Разбить строку terse-вывода nmcli по двоеточиям с учётом экранирования.

    nmcli в режиме -t экранирует ':' и '\\' обратным слэшем. Например,
    BSSID выводится как ``AA\\:BB\\:CC\\:DD\\:EE\\:FF``. Функция корректно
    снимает экранирование и не разрезает такие поля.

    :param line: одна строка вывода ``nmcli -t``.
    :return: список полей без экранирующих обратных слэшей.
    """
    fields: List[str] = []
    buffer: List[str] = []
    escaped = False

    for char in line:
        if escaped:
            buffer.append(char)
            escaped = False
        elif char == "\\":
            escaped = True
        elif char == ":":
            fields.append("".join(buffer))
            buffer = []
        else:
            buffer.append(char)

    # Одиночный trailing backslash не должен «съесть» конец строки.
    if escaped:
        buffer.append("\\")

    fields.append("".join(buffer))
    return fields


def get_nmcli_device_states() -> Dict[str, Dict[str, str]]:
    """
    Получить состояния устройств из NetworkManager.

    :return: словарь ``device -> {"type": ..., "state": ..., "connection": ...}``.
        Если nmcli недоступен или завершился ошибкой, возвращается пустой
        словарь (причина логируется).
    """
    result = run_command(
        ["nmcli", "-t", "-f", "DEVICE,TYPE,STATE,CONNECTION", "device", "status"],
        check=False,
    )
    states: Dict[str, Dict[str, str]] = {}
    if result.returncode != 0:
        log_warn(
            "nmcli не смог получить состояние устройств: "
            + ((result.stderr or result.stdout).strip() or "неизвестная ошибка")
        )
        return states

    for line in result.stdout.splitlines():
        if not line.strip():
            continue
        parts = split_nmcli_line(line)
        if len(parts) < 3:
            continue
        states[parts[0]] = {
            "type": parts[1],
            "state": parts[2],
            "connection": parts[3] if len(parts) > 3 else "",
        }
    return states


# ---------------------------------------------------------------------------
# Wi-Fi интерфейсы
# ---------------------------------------------------------------------------


def parse_iw_dev(output: str) -> List[Dict[str, str]]:
    """
    Разобрать вывод ``iw dev``.

    :param output: stdout команды ``iw dev``.
    :return: список словарей с ключами iface, type, mac, channel.
    """
    interfaces: List[Dict[str, str]] = []
    current: Optional[Dict[str, str]] = None

    for raw_line in output.splitlines():
        line = raw_line.strip()

        match = re.match(r"^Interface\s+(\S+)$", line)
        if match:
            current = {
                "iface": match.group(1),
                "type": "?",
                "mac": "?",
                "channel": "?",
            }
            interfaces.append(current)
            continue

        if current is None:
            continue

        match = re.match(r"^type\s+(\S+)$", line)
        if match:
            current["type"] = match.group(1)
            continue

        match = re.match(r"^addr\s+(\S+)$", line)
        if match:
            current["mac"] = match.group(1)
            continue

        match = re.match(r"^channel\s+(\d+)\s+\((\d+)\s*MHz\)", line)
        if match:
            current["channel"] = f"{match.group(1)} ({match.group(2)} MHz)"

    return interfaces


def is_wireless_interface(iface: str) -> bool:
    """Проверить по sysfs, является ли интерфейс беспроводным."""
    base = Path("/sys/class/net") / iface
    return (base / "wireless").exists() or (base / "phy80211").exists()


def get_wifi_interfaces() -> List[Dict[str, str]]:
    """
    Получить список Wi-Fi интерфейсов.

    Основной источник — ``iw dev``; при неудаче используется sysfs
    (``/sys/class/net/*/wireless`` или ``phy80211``), затем nmcli.

    :return: список словарей с ключами iface, type, mac, channel.
    """
    result = run_command(["iw", "dev"], check=False)
    if result.returncode == 0:
        interfaces = parse_iw_dev(result.stdout)
        if interfaces:
            return interfaces

    log_warn("iw dev не вернул интерфейсы, пробую sysfs...")
    interfaces = []
    net_dir = Path("/sys/class/net")
    if net_dir.is_dir():
        for entry in sorted(net_dir.iterdir()):
            try:
                name = entry.name
            except OSError:
                continue
            if name == "lo" or not is_wireless_interface(name):
                continue
            interfaces.append(
                {
                    "iface": name,
                    "type": "?",
                    "mac": read_sysfs_text(entry / "address") or "?",
                    "channel": "?",
                }
            )
    if interfaces:
        return interfaces

    log_warn("Не удалось определить интерфейсы через sysfs, пробую nmcli...")
    result = run_command(
        ["nmcli", "-t", "-f", "DEVICE,TYPE", "device", "status"], check=False
    )
    if result.returncode == 0:
        for line in result.stdout.splitlines():
            parts = split_nmcli_line(line)
            if len(parts) >= 2 and parts[1] == "wifi":
                interfaces.append(
                    {"iface": parts[0], "type": "?", "mac": "?", "channel": "?"}
                )
    return interfaces


def pick_interface(preferred: Optional[str]) -> str:
    """
    Выбрать Wi-Fi интерфейс: указанный пользователем или первый найденный.

    :param preferred: имя интерфейса из аргументов (может быть None).
    :raises AuditError: если интерфейс не существует или не найден ни один
        беспроводной интерфейс.
    """
    if preferred:
        if not (Path("/sys/class/net") / preferred).exists():
            raise AuditError(f"Интерфейс не найден: {preferred}")
        if not is_wireless_interface(preferred):
            log_warn(f"{preferred} не выглядит как Wi-Fi интерфейс, продолжаю.")
        return preferred

    interfaces = get_wifi_interfaces()
    if not interfaces:
        raise AuditError(
            "Wi-Fi интерфейсы не найдены. Подключите адаптер и проверьте драйвер "
            "(iw dev, nmcli device status)."
        )
    chosen = interfaces[0]["iface"]
    log_info(f"Интерфейс не указан, выбран автоматически: {chosen}")
    return chosen


def get_default_route_interface() -> Optional[str]:
    """Вернуть интерфейс маршрута по умолчанию (если доступна утилита ip)."""
    if shutil.which("ip") is None:
        return None
    result = run_command(["ip", "-4", "route", "show", "default"], check=False)
    if result.returncode != 0:
        return None
    match = DEFAULT_ROUTE_DEV_RE.search(result.stdout)
    return match.group(1) if match else None


# ---------------------------------------------------------------------------
# Определение модели адаптера
# ---------------------------------------------------------------------------


def read_sysfs_text(path: Path) -> str:
    """Прочитать небольшой sysfs-файл, вернуть пустую строку при ошибке."""
    try:
        return path.read_text(encoding="utf-8", errors="replace").strip()
    except OSError:
        return ""


def _driver_name(device_dir: Path) -> str:
    """Получить имя драйвера из sysfs-ссылки device/driver."""
    driver_link = device_dir / "driver"
    try:
        if driver_link.exists():
            return driver_link.resolve().name
    except OSError:
        pass
    return "неизвестно"


def get_adapter_info(iface: str) -> Dict[str, str]:
    """
    Определить модель, драйвер и шину Wi-Fi адаптера.

    Для PCI-устройств используется ``lspci -nnk -s <slot>``, для USB —
    данные sysfs и ``lsusb -s <bus>:<dev>``.

    :param iface: имя сетевого интерфейса (например, wlan0).
    :return: словарь с ключами iface, model, driver, bus, ids.
    """
    info: Dict[str, str] = {
        "iface": iface,
        "model": "неизвестно",
        "driver": "неизвестно",
        "bus": "неизвестно",
        "ids": "",
    }

    device_link = Path("/sys/class/net") / iface / "device"
    if not device_link.exists():
        return info

    try:
        device_dir = device_link.resolve()
    except OSError:
        return info

    info["driver"] = _driver_name(device_link)

    # --- PCI / PCIe --------------------------------------------------------
    pci_slots = [part for part in device_dir.parts if PCI_SLOT_RE.match(part)]
    if pci_slots:
        slot = pci_slots[-1]
        info["bus"] = f"PCI {slot}"
        result = run_command(["lspci", "-nnk", "-s", slot], check=False)
        output = result.stdout.strip()
        if output:
            first_line = output.splitlines()[0].strip()
            match = re.match(
                r"^[0-9a-fA-F]{4}:[0-9a-fA-F]{2}:[0-9a-fA-F]{2}\.[0-9a-fA-F]"
                r"\s+[^:]+:\s*(.+)$",
                first_line,
            )
            if match:
                model = match.group(1).strip()
                id_match = re.search(r"\[([0-9a-fA-F]{4}:[0-9a-fA-F]{4})\]", model)
                if id_match:
                    info["ids"] = id_match.group(1).lower()
                    model = model[: id_match.start()].strip()
                info["model"] = model or info["model"]

            driver_match = re.search(
                r"Kernel driver in use:\s*(\S+)", output, re.IGNORECASE
            )
            if driver_match:
                info["driver"] = driver_match.group(1)
        return info

    # --- USB ---------------------------------------------------------------
    # Поднимаемся от каталога интерфейса (1-3:1.0) к каталогу устройства
    # (1-3), где лежат idVendor / idProduct / busnum / devnum.
    current = device_dir
    usb_device: Optional[Path] = None
    for _ in range(6):
        if (current / "idVendor").is_file() and (current / "idProduct").is_file():
            usb_device = current
            break
        if current == current.parent:
            break
        current = current.parent

    if usb_device is not None:
        vendor_id = read_sysfs_text(usb_device / "idVendor").lower()
        product_id = read_sysfs_text(usb_device / "idProduct").lower()
        busnum = read_sysfs_text(usb_device / "busnum")
        devnum = read_sysfs_text(usb_device / "devnum")
        info["ids"] = f"{vendor_id}:{product_id}" if vendor_id and product_id else ""
        info["bus"] = (
            f"USB {info['ids']} (Bus {busnum or '?'} Device {devnum or '?'})"
            if info["ids"]
            else "USB"
        )

        # sysfs даёт базовые строки, lsusb — человекочитаемое имя из usb.ids.
        manufacturer = read_sysfs_text(usb_device / "manufacturer")
        product = read_sysfs_text(usb_device / "product")
        fallback = " ".join(part for part in (manufacturer, product) if part)
        info["model"] = fallback or info["model"]

        if busnum.isdigit() and devnum.isdigit():
            result = run_command(
                ["lsusb", "-s", f"{int(busnum)}:{int(devnum)}"], check=False
            )
            match = re.search(
                r"ID\s+([0-9a-fA-F]{4}:[0-9a-fA-F]{4})\s*(.*)",
                result.stdout,
                re.IGNORECASE,
            )
            if match:
                description = match.group(2).strip()
                if description:
                    info["model"] = description
                info["ids"] = match.group(1).lower()
        return info

    # --- Прочее (SDIO, virtio и т.п.) -------------------------------------
    if "usb" in device_dir.parts:
        info["bus"] = "USB (модель не определена)"
    return info


# ---------------------------------------------------------------------------
# Сканирование сетей
# ---------------------------------------------------------------------------


def scan_networks(rescan: bool = True) -> List[Network]:
    """
    Просканировать эфир через nmcli и вернуть список сетей.

    :param rescan: запросить свежее сканирование (--rescan yes).
    :return: список словарей с ключами ssid, bssid, channel, signal,
        security; отсортирован по убыванию сигнала.
    :raises AuditError: если nmcli не смог получить список сетей.
    """
    cmd = [
        "nmcli",
        "-t",
        "-f",
        "SSID,BSSID,CHAN,SIGNAL,SECURITY",
        "device",
        "wifi",
        "list",
    ]
    if rescan:
        cmd.extend(["--rescan", "yes"])

    result = run_command(cmd, check=False)
    if result.returncode != 0 and rescan:
        log_warn(
            "Не удалось выполнить rescan через nmcli, использую кэш "
            "NetworkManager."
        )
        result = run_command(cmd[:-2], check=False)
    if result.returncode != 0:
        hint = ""
        stderr_lower = (result.stderr or "").lower()
        if "radio" in stderr_lower or "disabled" in stderr_lower:
            hint = "\n    Подсказка: включите Wi-Fi командой 'nmcli radio wifi on'."
        raise AuditError(
            "Не удалось получить список сетей через nmcli:\n    "
            + ((result.stderr or result.stdout).strip() or "неизвестная ошибка")
            + hint
        )

    networks: List[Network] = []
    for line in result.stdout.splitlines():
        if not line.strip():
            continue
        parts = split_nmcli_line(line)
        if len(parts) < 5:
            log_warn(f"Пропускаю неожиданную строку nmcli: {line!r}")
            continue

        ssid = parts[0]
        bssid = parts[1].strip()
        channel = parts[2].strip() or "?"
        signal_text = parts[3].strip()
        # В SECURITY теоретически может встретиться ':' — склеиваем хвост.
        security = ":".join(parts[4:]).strip()

        if not BSSID_RE.match(bssid):
            log_warn(f"Пропускаю запись с некорректным BSSID: {bssid!r}")
            continue

        try:
            signal_value = int(signal_text)
        except ValueError:
            signal_value = 0

        networks.append(
            {
                "ssid": ssid,
                "bssid": bssid.lower(),
                "channel": channel,
                "signal": signal_value,
                "security": security,
            }
        )

    networks.sort(key=lambda item: int(item["signal"]), reverse=True)
    return networks


def print_network_table(networks: List[Network]) -> None:
    """Напечатать список сетей в виде аккуратной таблицы."""
    headers = ("SSID", "BSSID", "CH", "SIGNAL", "SECURITY")
    rows: List[Tuple[str, str, str, str, str]] = []

    for network in networks:
        ssid = str(network["ssid"]) or "<hidden>"
        if len(ssid) > 32:
            ssid = ssid[:29] + "..."
        rows.append(
            (
                ssid,
                str(network["bssid"]),
                str(network["channel"]),
                f"{network['signal']}%",
                str(network["security"]) or "--",
            )
        )

    widths = [len(header) for header in headers]
    for row in rows:
        for index, value in enumerate(row):
            widths[index] = max(widths[index], len(value))

    def format_row(row: Tuple[str, str, str, str, str]) -> str:
        return "  ".join(value.ljust(widths[index]) for index, value in enumerate(row))

    print("  " + format_row(headers))
    print("  " + "  ".join("-" * width for width in widths))
    for row in rows:
        print("  " + format_row(row))


def lookup_bssid_details(bssid: str) -> Tuple[Optional[int], Optional[int]]:
    """
    Найти канал и частоту точки доступа по BSSID в кэше nmcli.

    Новое сканирование не запускается: используется уже собранный кэш
    NetworkManager (поэтому вызывать функцию нужно ДО остановки NM).

    :param bssid: нормализованный MAC в виде AA:BB:CC:DD:EE:FF.
    :return: (канал, частота в МГц); None для неизвестных значений.
    """
    result = run_command(
        ["nmcli", "-t", "-f", "BSSID,CHAN,FREQ", "device", "wifi", "list"],
        check=False,
    )
    if result.returncode != 0:
        return None, None

    target = bssid.lower()
    for line in result.stdout.splitlines():
        parts = split_nmcli_line(line)
        if len(parts) < 3:
            continue
        if parts[0].strip().lower() != target:
            continue

        channel_text = parts[1].strip()
        channel = int(channel_text) if channel_text.isdigit() else None

        frequency_match = re.search(r"(\d{4,5})", parts[2])
        frequency = int(frequency_match.group(1)) if frequency_match else None
        return channel, frequency
    return None, None


# ---------------------------------------------------------------------------
# IP-адреса интерфейса и шлюза
# ---------------------------------------------------------------------------


def get_ip_info(iface: str) -> Tuple[List[str], str]:
    """
    Получить IPv4-адреса интерфейса и адрес шлюза.

    Сначала используется nmcli; если он недоступен/не сконфигурирован —
    fallback на ``ip addr`` и ``ip route``.

    :param iface: имя интерфейса.
    :return: (список адресов вида "192.168.1.5/24", шлюз или "").
    """
    addresses: List[str] = []
    gateway = ""

    result = run_command(
        ["nmcli", "-t", "-f", "IP4.ADDRESS,IP4.GATEWAY", "device", "show", iface],
        check=False,
    )
    if result.returncode == 0:
        for line in result.stdout.splitlines():
            key, separator, value = line.partition(":")
            if not separator:
                continue
            value = value.strip()
            if key.startswith("IP4.ADDRESS") and value:
                addresses.append(value)
            elif key == "IP4.GATEWAY" and value:
                gateway = value

    if not addresses and shutil.which("ip") is not None:
        result = run_command(
            ["ip", "-4", "-o", "addr", "show", "dev", iface], check=False
        )
        if result.returncode == 0:
            for match in IPV4_RE.finditer(result.stdout):
                address = match.group(1)
                prefix = match.group(2)
                addresses.append(f"{address}/{prefix}" if prefix else address)

    if not gateway and shutil.which("ip") is not None:
        result = run_command(["ip", "-4", "route", "show", "default"], check=False)
        if result.returncode == 0:
            match = DEFAULT_ROUTE_GW_RE.search(result.stdout)
            if match:
                gateway = match.group(1)

    return addresses, gateway


# ---------------------------------------------------------------------------
# Управление службами на время захвата
# ---------------------------------------------------------------------------


def _is_service_active(service: str) -> bool:
    """Проверить, активна ли systemd-служба."""
    result = run_command(["systemctl", "is-active", service], check=False)
    return result.stdout.strip() == "active"


def stop_network_services() -> List[str]:
    """
    Остановить NetworkManager и wpa_supplicant, чтобы освободить адаптер.

    :return: список служб, которые действительно были остановлены
        (именно их нужно запустить обратно).
    """
    stopped: List[str] = []

    for service in (SERVICE_NETWORK_MANAGER, SERVICE_WPA_SUPPLICANT):
        if not _is_service_active(service):
            log_info(f"Служба {service} не активна — пропускаю остановку.")
            continue

        log_info(f"Останавливаю {service} ...")
        result = run_command(["systemctl", "stop", service], check=False)
        if result.returncode != 0:
            details = (result.stderr or result.stdout).strip()
            log_error(f"Не удалось остановить {service}: {details or 'неизвестная ошибка'}")
            continue
        stopped.append(service)
        log_ok(f"Служба {service} остановлена.")

    if not stopped:
        log_warn(
            "NetworkManager/wpa_supplicant не были активны. Убедитесь, что "
            "интерфейс не удерживается другим менеджером сети."
        )
    time.sleep(1)
    return stopped


def start_network_services(services: Sequence[str]) -> None:
    """
    Запустить обратно службы, остановленные перед захватом.

    :param services: список имён служб (в порядке остановки).
    """
    if not services:
        return

    log_info("Восстанавливаю сетевые службы...")
    for service in reversed(list(services)):
        result = run_command(["systemctl", "start", service], check=False)
        if result.returncode != 0:
            details = (result.stderr or result.stdout).strip()
            log_error(f"Не удалось запустить {service}: {details or 'неизвестная ошибка'}")
        else:
            log_ok(f"Служба {service} запущена.")

    # Дадим NetworkManager время поднять соединение и проверим состояние.
    time.sleep(2)
    for service in services:
        if _is_service_active(service):
            log_ok(f"{service}: active")
        else:
            log_warn(f"{service} не перешла в состояние active — проверьте вручную: "
                     f"systemctl status {service}")


# ---------------------------------------------------------------------------
# Захват (hcxdumptool)
# ---------------------------------------------------------------------------


def get_hcxdumptool_capabilities() -> Tuple[int, str]:
    """
    Определить основную версию hcxdumptool и получить текст справки.

    Версия важна, потому что синтаксис сильно отличается:
      * 6.3.x: ``--filterlist_ap`` + ``--filtermode=2``, канал ``-c 6``;
      * 7.x:   фильтрация через ``--bpfc``/``--bpf``, канал ``-c 6a``/``36b``.

    :return: (major_version, help_text). major_version == 0, если версию
        определить не удалось.
    """
    version_result = run_command(["hcxdumptool", "--version"], check=False)
    help_result = run_command(["hcxdumptool", "-h"], check=False)

    version_text = "\n".join(
        part for part in (version_result.stdout, version_result.stderr) if part
    )
    help_text = "\n".join(
        part for part in (help_result.stdout, help_result.stderr) if part
    )

    major = 0
    match = re.search(r"hcxdumptool\s+(\d+)\.", version_text, re.IGNORECASE)
    if match:
        major = int(match.group(1))
    elif "--filterlist_ap" in help_text:
        major = 6
    elif "1a,2a,36b" in help_text or "--bpfc" in help_text:
        major = 7
    return major, help_text


def format_hcxdumptool_channel(
    channel: int,
    frequency_mhz: Optional[int],
    major: int,
) -> str:
    """
    Отформатировать канал для флага ``-c`` с учётом версии hcxdumptool.

    hcxdumptool 7.x требует указывать диапазон: ``6a`` (2.4 ГГц),
    ``36b`` (5 ГГц), ``5c`` (6 ГГц), ``2d`` (60 ГГц). Без суффикса
    версия 7.x канал не распознаёт. Версия 6.x принимает просто число.

    :param channel: номер канала.
    :param frequency_mhz: частота из nmcli (если известна) — помогает
        однозначно определить диапазон для 6 ГГц.
    :param major: основная версия hcxdumptool.
    :return: строка для ``-c``.
    """
    if major < 7:
        return str(channel)

    band = "a"
    if frequency_mhz is not None:
        if 2400 <= frequency_mhz < 2500:
            band = "a"
        elif 4900 <= frequency_mhz < 5925:
            band = "b"
        elif 5925 <= frequency_mhz < 45000:
            band = "c"
        elif frequency_mhz >= 45000:
            band = "d"
    else:
        # Эвристика, если частота неизвестна (6 ГГц каналы пересекаются
        # по номерам с 2.4/5 ГГц, поэтому возможна неточность).
        if channel <= 14:
            band = "a"
        elif 32 <= channel <= 196:
            band = "b"
        else:
            band = "c"
    return f"{channel}{band}"


def prepare_target_filter(
    bssid: str,
    help_text: str,
    major: int,
    temp_files: List[str],
) -> List[str]:
    """
    Подготовить фильтр hcxdumptool по BSSID для актуальной версии утилиты.

    * hcxdumptool 6.3.x: используется ``--filterlist_ap`` с файлом в
      hashcat-совместимом формате (12 hex-символов без разделителей) и
      ``--filtermode=2`` (список целей; режим 1 — защитный список).
    * hcxdumptool 7.x: ``--filterlist_ap`` удалён. Фильтр компилируется
      самим hcxdumptool: ``--bpfc="wlan addr3 AABBCCDDEEFF"``, результат
      сохраняется в файл и передаётся через ``--bpf=<file>``. Это работает,
      если hcxdumptool собран с libpcap (флаг ``--bpfc`` есть в справке).

    :param bssid: нормализованный MAC AA:BB:CC:DD:EE:FF.
    :param help_text: вывод ``hcxdumptool -h``.
    :param major: основная версия hcxdumptool.
    :param temp_files: список временных файлов для последующей очистки
        (функция добавляет в него созданные файлы).
    :return: дополнительные аргументы для командной строки hcxdumptool.
    :raises AuditError: если фильтрация по BSSID невозможна.
    """
    hex_bssid = bssid.replace(":", "")

    # --- hcxdumptool 6.3.x -------------------------------------------------
    if major < 7 and "--filterlist_ap" in help_text:
        file_descriptor, filter_path = tempfile.mkstemp(
            prefix="hcxdumptool-filter-", suffix=".txt"
        )
        with os.fdopen(file_descriptor, "w", encoding="utf-8") as handle:
            handle.write(hex_bssid + "\n")
        temp_files.append(filter_path)
        log_info(f"Фильтр hcxdumptool 6.x: BSSID {bssid} -> {filter_path}")
        return [f"--filterlist_ap={filter_path}", "--filtermode=2"]

    # --- hcxdumptool 7.x ---------------------------------------------------
    if "--bpfc" in help_text:
        compile_result = subprocess.run(
            ["hcxdumptool", f"--bpfc=wlan addr3 {hex_bssid}"],
            capture_output=True,
        )
        if compile_result.returncode != 0 or not compile_result.stdout.strip():
            raw = compile_result.stderr or compile_result.stdout
            details = raw.decode("utf-8", errors="replace").strip()
            raise AuditError(
                "Не удалось скомпилировать BPF-фильтр через "
                f"'hcxdumptool --bpfc': {details or 'пустой ответ'}"
            )
        file_descriptor, bpf_path = tempfile.mkstemp(
            prefix="hcxdumptool-filter-", suffix=".bpf"
        )
        with os.fdopen(file_descriptor, "wb") as handle:
            handle.write(compile_result.stdout)
        temp_files.append(bpf_path)
        log_info(
            f"Фильтр hcxdumptool 7.x: BPF 'wlan addr3 {hex_bssid}' -> {bpf_path}"
        )
        return [f"--bpf={bpf_path}"]

    raise AuditError(
        "Эта сборка hcxdumptool не поддерживает фильтр по BSSID: в справке "
        "нет ни '--filterlist_ap', ни '--bpfc'. Установите hcxdumptool с "
        "поддержкой libpcap (пакет обычно уже собран с ней) или версию 6.3.x, "
        "либо запустите capture без --bssid, осознанно принимая, что "
        "hcxdumptool будет воздействовать на все окрестные сети."
    )


def normalize_bssid(value: str) -> str:
    """
    Нормализовать MAC-адрес к виду aa:bb:cc:dd:ee:ff.

    Принимает двоеточия, дефисы, точки или 12 hex-символов подряд.

    :raises AuditError: если после очистки не 12 hex-символов.
    """
    cleaned = re.sub(r"[^0-9a-fA-F]", "", value)
    if len(cleaned) != 12:
        raise AuditError(
            f"Некорректный BSSID: {value!r}. Ожидается MAC вида AA:BB:CC:DD:EE:FF."
        )
    return ":".join(cleaned[index:index + 2] for index in range(0, 12, 2)).lower()


def _stop_process(process: subprocess.Popen, grace: int = 10) -> None:
    """
    Корректно остановить дочерний процесс: SIGINT, ожидание, затем SIGKILL.

    :param process: запущенный процесс hcxdumptool.
    :param grace: сколько секунд ждать завершения после SIGINT.
    """
    if process.poll() is not None:
        return

    log_info(f"Отправляю SIGINT процессу hcxdumptool (pid={process.pid}) ...")
    try:
        process.send_signal(signal.SIGINT)
    except ProcessLookupError:
        return

    try:
        process.wait(timeout=grace)
        log_ok("hcxdumptool корректно завершился.")
        return
    except subprocess.TimeoutExpired:
        log_warn(f"Процесс не завершился за {grace} c, отправляю SIGKILL.")

    process.kill()
    try:
        process.wait(timeout=5)
    except subprocess.TimeoutExpired:
        log_error("Не удалось завершить процесс hcxdumptool даже через SIGKILL.")


def _pump_output(process: subprocess.Popen) -> None:
    """Поток-читатель: построчно выводит stdout hcxdumptool с отступом."""
    if process.stdout is None:
        return
    try:
        for line in process.stdout:
            text = line.rstrip("\n")
            if text:
                print(f"    | {text}", flush=True)
    except (ValueError, OSError):
        # Пайп закрылся при завершении процесса — это нормально.
        pass


def cmd_capture(args: argparse.Namespace) -> int:
    """
    Захватить WPA handshake / PMKID с выбранной сети через hcxdumptool.

    Поддерживаются две ветки синтаксиса (определяются автоматически по
    выводу ``hcxdumptool --version`` и ``hcxdumptool -h``):

    * hcxdumptool 6.3.x:
        - ``--filterlist_ap=<file>`` — файл со списком MAC точек доступа
          в hashcat-совместимом формате: 12 hex-символов без разделителей,
          по одному в строке (в версиях < 6.3.0 формат другой);
        - ``--filtermode=2`` — использовать список как список ЦЕЛЕЙ
          (режим 1 = защитный список, т.е. «игнорировать эти AP»);
        - канал: ``-c 6``.
    * hcxdumptool 7.x/8.x:
        - ``--filterlist_ap`` и ``--filtermode`` удалены; фильтр задаётся
          как ``--bpfc="wlan addr3 <MAC>"`` (компиляция libpcap) и
          ``--bpf=<file>`` с готовым BPF;
        - канал требует суффикс диапазона: ``6a`` (2.4 ГГц), ``36b``
          (5 ГГц), ``5c`` (6 ГГц), ``2d`` (60 ГГц).

    :param args: argparse-аргументы capture.
    :return: код возврата процесса.
    """
    if shutil.which("systemctl") is None:
        raise AuditError(
            "Не найден systemctl. Для capture необходима система с systemd."
        )

    iface = pick_interface(args.interface)
    if not is_wireless_interface(iface):
        raise AuditError(f"Интерфейс {iface} не является Wi-Fi интерфейсом.")

    bssid: Optional[str] = normalize_bssid(args.bssid) if args.bssid else None
    channel: Optional[int] = args.channel
    if channel is not None and not 1 <= channel <= 233:
        raise AuditError(f"Некорректный канал: {channel} (допустимо 1..233).")

    output = Path(args.output).expanduser()
    if output.exists() and not args.dry_run:
        raise AuditError(
            f"Файл уже существует: {output}. Удалите его или выберите другое имя "
            "(например, с меткой времени)."
        )
    if not output.parent.exists():
        raise AuditError(f"Каталог для результата не существует: {output.parent}")

    # Канал и частота из кэша nmcli нужны до остановки NetworkManager.
    target_frequency: Optional[int] = None
    if bssid is not None:
        found_channel, target_frequency = lookup_bssid_details(bssid)
        if found_channel is not None:
            if channel is None:
                channel = found_channel
                log_ok(
                    f"Канал не указан, найден в кэше nmcli: {channel} "
                    f"({target_frequency or '?'} МГц) для {bssid}."
                )
            elif found_channel != channel:
                log_warn(
                    f"Указан канал {channel}, но nmcli видит {bssid} "
                    f"на канале {found_channel}."
                )

    temp_files: List[str] = []
    process: Optional[subprocess.Popen] = None
    reader: Optional[threading.Thread] = None
    stopped_services: List[str] = []
    interrupted = False
    sigterm_received = False
    duration: int = args.duration
    prev_handler = signal.getsignal(signal.SIGTERM)

    def _handle_sigterm(signum: int, frame: object) -> None:
        nonlocal sigterm_received
        sigterm_received = True

    signal.signal(signal.SIGTERM, _handle_sigterm)

    try:
        major, help_text = get_hcxdumptool_capabilities()
        if major:
            log_info(f"Обнаружен hcxdumptool {major}.x.")
        else:
            log_warn("Не удалось определить версию hcxdumptool по --version/-h.")

        filter_args: List[str] = []
        if bssid is not None:
            filter_args = prepare_target_filter(bssid, help_text, major, temp_files)
        else:
            log_warn(
                "BSSID не указан: фильтра нет, hcxdumptool будет воздействовать "
                "на все окрестные сети. Для точечного захвата укажите --bssid."
            )

        command: List[str] = ["hcxdumptool", "-i", iface, "-w", str(output)]
        if channel is not None:
            channel_argument = format_hcxdumptool_channel(
                channel, target_frequency, major
            )
            command.extend(["-c", channel_argument])
        command.extend(filter_args)

        if args.dry_run:
            log_info("Dry-run. Команда: " + " ".join(command))
            return 0

        # Pre-flight проверки выполняются до остановки служб.
        if not os.access(str(output.parent), os.W_OK):
            raise AuditError(f"Нет прав на запись в каталог: {output.parent}")

        if shutil.which("rfkill") is not None:
            rfkill_result = run_command(["rfkill", "list"], check=False)
            rfkill_output = rfkill_result.stdout or ""
            if ("Soft blocked: yes" in rfkill_output
                    or "Hard blocked: yes" in rfkill_output):
                log_warn(
                    "Обнаружена блокировка rfkill (Soft/Hard blocked: yes). "
                    "Выполните: sudo rfkill unblock wifi"
                )

        for svc in ("iwd", "connman"):
            if _is_service_active(svc):
                log_warn(
                    f"Служба {svc} активна. rawauth останавливает только "
                    "NetworkManager и wpa_supplicant; hcxdumptool может упасть "
                    "с 'interface busy'."
                )

        stopped_services = stop_network_services()

        log_info("Запуск: " + " ".join(command))
        if channel is None:
            log_warn("Канал не задан — hcxdumptool будет перебирать каналы, "
                     "захват может занять больше времени.")

        if sigterm_received:
            raise KeyboardInterrupt

        # Для длительного процесса используем Popen: нужен PID, чтобы
        # отправить SIGINT. Все короткие команды идут через run_command()
        # (subprocess.run с capture_output=True).
        process = subprocess.Popen(
            command,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            errors="replace",
            bufsize=1,
        )
        reader = threading.Thread(
            target=_pump_output, args=(process,), daemon=True
        )
        reader.start()

        log_info(f"Захват до {duration} c. Для досрочной остановки нажмите Ctrl+C.")
        deadline = time.monotonic() + duration
        while process.poll() is None:
            if sigterm_received:
                interrupted = True
                log_warn("Получен SIGTERM — прерываю захват и восстанавливаю сеть...")
                break
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                log_info(f"Время захвата ({duration} c) истекло.")
                break
            time.sleep(min(0.5, remaining))

        if process.poll() is None:
            _stop_process(process)
        else:
            log_warn(
                f"hcxdumptool завершился самостоятельно "
                f"(код {process.returncode}) до истечения таймаута."
            )
    except KeyboardInterrupt:
        interrupted = True
        log_warn("Получен Ctrl+C — прерываю захват и восстанавливаю сеть...")
    finally:
        # SIGTERM во время cleanup не должен прерывать восстановление.
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        try:
            # Порядок важен: сначала останавливаем процесс, потом возвращаем сеть.
            if process is not None:
                _stop_process(process)
                if reader is not None:
                    reader.join(timeout=3)
                try:
                    if process.stdout is not None:
                        process.stdout.close()
                except OSError:
                    pass
            for temp_path in temp_files:
                try:
                    os.unlink(temp_path)
                except OSError as exc:
                    log_warn(f"Не удалось удалить временный файл {temp_path}: {exc}")
            if stopped_services:
                start_network_services(stopped_services)
        finally:
            signal.signal(signal.SIGTERM, prev_handler)

    if interrupted:
        log_warn("Захват прерван пользователем.")
        return 130

    if not output.exists():
        raise AuditError(
            f"hcxdumptool не создал файл {output}. Проверьте вывод выше: "
            "возможно, адаптер не поддерживает monitor mode или занят."
        )
    size = output.stat().st_size
    if size == 0:
        raise AuditError(
            f"Файл {output} пуст. Вероятно, за время захвата не было пакетов."
        )

    log_ok(f"Захват сохранён: {output} ({size} байт).")
    log_info(
        "Дальше выполните конвертацию:\n"
        f"    sudo {cli_invocation()} convert --input {output} "
        f"--output {output.with_suffix('.hc22000')}"
    )
    return 0


# ---------------------------------------------------------------------------
# Конвертация (hcxpcapngtool)
# ---------------------------------------------------------------------------


def _extract_count(text: str, pattern: str) -> Optional[int]:
    """Найти число по регулярному выражению (регистронезависимо)."""
    match = re.search(pattern, text, re.IGNORECASE)
    if not match:
        return None
    try:
        return int(match.group(1))
    except (ValueError, IndexError):
        return None


def count_hashes_in_file(path: Path) -> Tuple[int, int]:
    """
    Посчитать строки hashcat 22000 в файле.

    :return: (количество PMKID, количество EAPOL-пар). Строки формата
        hashcat 22000 начинаются с ``WPA*01*`` (PMKID) или ``WPA*02*``
        (EAPOL).
    """
    pmkid = 0
    eapol = 0
    try:
        with path.open("r", encoding="utf-8", errors="replace") as handle:
            for line in handle:
                if line.startswith("WPA*01*"):
                    pmkid += 1
                elif line.startswith("WPA*02*"):
                    eapol += 1
    except OSError as exc:
        log_warn(f"Не удалось прочитать {path}: {exc}")
    return pmkid, eapol


def cmd_convert(args: argparse.Namespace) -> int:
    """
    Конвертировать pcapng в hashcat 22000 через hcxpcapngtool.

    :param args: argparse-аргументы convert.
    :return: код возврата процесса.
    """
    input_path = Path(args.input).expanduser()
    output_path = Path(args.output).expanduser()

    if not input_path.is_file():
        raise AuditError(f"Входной файл не найден: {input_path}")
    if input_path.stat().st_size == 0:
        raise AuditError(f"Входной файл пуст: {input_path}")
    if not output_path.parent.exists():
        raise AuditError(f"Каталог для результата не существует: {output_path.parent}")
    if output_path.exists():
        raise AuditError(
            f"Файл уже существует: {output_path}. Удалите его или выберите другое "
            "имя (например, с меткой времени)."
        )

    log_info(f"Конвертирую {input_path} -> {output_path} ...")
    result = run_command(
        ["hcxpcapngtool", "-o", str(output_path), str(input_path)],
        check=False,
    )
    combined = "\n".join(part for part in (result.stdout, result.stderr) if part)

    # Печатаем только содержательные строки, чтобы не засорять вывод.
    summary_pattern = re.compile(
        r"(EAPOL|PMKID|hashcat|22000|written|packet|processed|error|warning|failed)",
        re.IGNORECASE,
    )
    printed = False
    for line in combined.splitlines():
        stripped = line.strip()
        if stripped and summary_pattern.search(stripped):
            print(f"    | {stripped}")
            printed = True
    if not printed and result.returncode != 0:
        log_error("hcxpcapngtool не вывел диагностику, код "
                  f"{result.returncode}.")

    if result.returncode != 0:
        log_warn(f"hcxpcapngtool завершился с кодом {result.returncode}.")

    if not output_path.exists():
        raise AuditError(
            f"hcxpcapngtool не создал файл {output_path}. "
            "Проверьте, что входной pcapng содержит handshake/PMKID."
        )
    size = output_path.stat().st_size
    if size == 0:
        raise AuditError(
            f"Файл {output_path} пуст — в pcapng не найдено ни одного "
            "handshake/PMKID."
        )

    pmkid_total, eapol_total = count_hashes_in_file(output_path)
    tool_pmkid = _extract_count(combined, r"PMKID[^\n]*?:\s*(\d+)")
    tool_eapol = _extract_count(combined, r"EAPOL[^\n]*?:\s*(\d+)")

    if tool_pmkid is not None or tool_eapol is not None:
        log_info(
            "Отчёт hcxpcapngtool: "
            f"PMKID={tool_pmkid if tool_pmkid is not None else '?'}, "
            f"EAPOL={tool_eapol if tool_eapol is not None else '?'}"
        )

    log_ok(f"Готово: {output_path} ({size} байт).")
    log_ok(
        f"Хешей в файле: PMKID={pmkid_total}, EAPOL={eapol_total} "
        f"(всего {pmkid_total + eapol_total})."
    )
    if pmkid_total + eapol_total == 0:
        log_warn("В выходном файле нет строк WPA* — проверьте исходный pcapng.")
        return 1
    log_info(
        "Проверка пароля:\n"
        f"    hashcat -m 22000 {output_path} /path/to/wordlist.txt"
    )
    return 0


# ---------------------------------------------------------------------------
# Подкоманды: info / scan / ip
# ---------------------------------------------------------------------------


def cmd_info(args: argparse.Namespace) -> int:
    """Показать модель адаптера и состояние Wi-Fi интерфейсов."""
    log_info("Собираю сведения об адаптерах и интерфейсах...")
    interfaces = get_wifi_interfaces()
    if not interfaces:
        raise AuditError(
            "Wi-Fi интерфейсы не найдены. Проверьте, что адаптер подключён, "
            "драйвер загружен и Wi-Fi не отключён через rfkill."
        )

    states = get_nmcli_device_states()

    for entry in interfaces:
        name = entry["iface"]
        state_info = states.get(name, {})
        state = state_info.get("state", "?")
        connection = state_info.get("connection", "") or "--"
        mac = entry.get("mac", "?")

        adapter = get_adapter_info(name)

        print()
        print(f"[+] Интерфейс: {name}")
        print(f"    Состояние : {state} (подключение: {connection})")
        print(f"    Тип       : {entry.get('type', '?')}")
        print(f"    MAC       : {mac}")
        print(f"    Канал     : {entry.get('channel', '?')}")
        print(f"    Модель    : {adapter['model']}")
        print(f"    Драйвер   : {adapter['driver']}")
        print(f"    Шина      : {adapter['bus']}")
        if adapter["ids"]:
            print(f"    ID        : {adapter['ids']}")

    log_ok(f"Найдено Wi-Fi интерфейсов: {len(interfaces)}")
    return 0


def cmd_scan(args: argparse.Namespace) -> int:
    """Просканировать эфир и показать таблицу сетей."""
    log_info("Сканирую эфир через NetworkManager (это может занять несколько секунд)...")
    networks = scan_networks(rescan=True)

    interface_names = [entry["iface"] for entry in get_wifi_interfaces()]
    if interface_names:
        log_info("Wi-Fi интерфейсы: " + ", ".join(interface_names))

    if not networks:
        log_warn("Сети не найдены. Проверьте, что Wi-Fi включён: nmcli radio wifi on")
        return 0

    print()
    print_network_table(networks)
    print()
    log_ok(f"Найдено сетей: {len(networks)}")
    return 0


def cmd_ip(args: argparse.Namespace) -> int:
    """Показать IPv4-адрес интерфейса и IP-адрес шлюза."""
    iface = args.interface
    if iface is None:
        default_iface = get_default_route_interface()
        if default_iface and is_wireless_interface(default_iface):
            iface = default_iface
            log_info(f"Использую интерфейс маршрута по умолчанию: {iface}")
        else:
            iface = pick_interface(None)

    if not (Path("/sys/class/net") / iface).exists():
        raise AuditError(f"Интерфейс не найден: {iface}")

    log_info(f"Получаю IP-адреса для {iface} ...")
    addresses, gateway = get_ip_info(iface)

    states = get_nmcli_device_states()
    state = states.get(iface, {}).get("state", "?")
    mac = read_sysfs_text(Path("/sys/class/net") / iface / "address") or "?"

    print()
    print(f"[+] Интерфейс : {iface}")
    print(f"    Состояние : {state}")
    print(f"    MAC       : {mac}")
    if addresses:
        for address in addresses:
            print(f"    IPv4      : {address}")
    else:
        log_warn("У интерфейса нет IPv4-адреса (возможно, он не подключён).")
    if gateway:
        print(f"    Шлюз      : {gateway}")
    else:
        log_warn("Не удалось определить IP-адрес шлюза по умолчанию.")
    return 0


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def positive_int(value: str) -> int:
    """argparse-тип: целое число больше нуля."""
    try:
        number = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"ожидается целое число, получено {value!r}") from exc
    if number <= 0:
        raise argparse.ArgumentTypeError("значение должно быть больше нуля")
    return number


def build_parser() -> argparse.ArgumentParser:
    """Создать argparse-парсер со всеми подкомандами."""
    parser = argparse.ArgumentParser(
        prog="main.py",
        description="Аудит Wi-Fi сети: информация об адаптере, сканирование, "
                    "IP, захват handshake/PMKID и конвертация в hashcat 22000.",
        epilog="Используйте только на своих сетях или с письменным разрешением.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    info_parser = subparsers.add_parser(
        "info", help="показать модель Wi-Fi адаптера и интерфейсы"
    )
    info_parser.set_defaults(func=cmd_info)

    scan_parser = subparsers.add_parser(
        "scan", help="просканировать эфир и показать список сетей"
    )
    scan_parser.set_defaults(func=cmd_scan)

    ip_parser = subparsers.add_parser(
        "ip", help="показать IP-адрес интерфейса и шлюза"
    )
    ip_parser.add_argument(
        "--interface", "-i", metavar="IFACE",
        help="Wi-Fi интерфейс (по умолчанию — маршрут по умолчанию или первый Wi-Fi)"
    )
    ip_parser.set_defaults(func=cmd_ip)

    capture_parser = subparsers.add_parser(
        "capture", help="захватить WPA handshake / PMKID через hcxdumptool"
    )
    capture_parser.add_argument(
        "--interface", "-i", metavar="IFACE",
        help="Wi-Fi интерфейс (по умолчанию — первый найденный)"
    )
    capture_parser.add_argument(
        "--bssid", "-b", metavar="MAC",
        help="BSSID целевой точки доступа (AA:BB:CC:DD:EE:FF)"
    )
    capture_parser.add_argument(
        "--channel", "-c", type=int, metavar="N",
        help="канал (диапазон 6a/36b для hcxdumptool 7+ подставляется "
             "автоматически; если не указан — берётся из кэша nmcli "
             "или перебираются все каналы)"
    )
    capture_parser.add_argument(
        "--output", "-o", metavar="FILE", default="capture.pcapng",
        help="выходной pcapng (по умолчанию capture.pcapng)"
    )
    capture_parser.add_argument(
        "--duration", "-d", type=positive_int, metavar="SEC", default=60,
        help="длительность захвата в секундах (по умолчанию 60)"
    )
    capture_parser.add_argument(
        "--dry-run", action="store_true",
        help="показать команду hcxdumptool и выйти без остановки служб"
    )
    capture_parser.set_defaults(func=cmd_capture)

    convert_parser = subparsers.add_parser(
        "convert", help="конвертировать pcapng в hashcat 22000"
    )
    convert_parser.add_argument(
        "--input", "-i", metavar="FILE.pcapng", required=True,
        help="входной pcapng от hcxdumptool"
    )
    convert_parser.add_argument(
        "--output", "-o", metavar="FILE.hc22000", required=True,
        help="выходной файл hashcat 22000"
    )
    convert_parser.set_defaults(func=cmd_convert)

    return parser


def main(argv: Optional[List[str]] = None) -> int:
    """Точка входа: разобрать аргументы, проверить окружение, выполнить команду."""
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")

    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        require_root()
        check_prerequisites()
        return int(args.func(args))
    except AuditError as exc:
        log_error(str(exc))
        return 1
    except KeyboardInterrupt:
        log_warn("Операция прервана пользователем (Ctrl+C).")
        return 130
    except Exception as exc:  # noqa: BLE001
        log_error(f"Непредвиденная ошибка: {exc}")
        return 1


if __name__ == "__main__":
    sys.exit(main())
