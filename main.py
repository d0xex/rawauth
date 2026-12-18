#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Wi-Fi security audit CLI wrapping hcxdumptool and hcxpcapngtool.

Use only on your own networks or on networks for which you have written
permission from the owner. Capturing a WPA handshake/PMKID without
permission may violate the law. The author is not responsible for misuse.

systemctl or service is used to stop NetworkManager and wpa_supplicant during
capture; if neither is available, capture continues with a warning. hcxdumptool
must support --filterlist_ap (6.3.x) or
--bpfc/--bpf (7+); hcxpcapngtool comes from hcxtools.

Run with sudo, for example:
    sudo python3 main.py capture -i wlan0 -b AA:BB:CC:DD:EE:FF -c 6 -o out.pcapng -d 60

Standard library only, Python 3.8+.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import threading
import time
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple

# Constants

# Utilities checked on every run.
REQUIRED_TOOLS: Tuple[Tuple[str, str], ...] = (
    ("nmcli", "network-manager (Debian/Ubuntu) / NetworkManager (Fedora/RHEL)"),
    ("iw", "iw"),
    ("lspci", "pciutils"),
    ("lsusb", "usbutils"),
    ("hcxdumptool", "hcxdumptool"),
    ("hcxpcapngtool", "hcxtools"),
)

# Drivers verified for monitor mode/injection, and drivers known to lack it.
_SUPPORTED_DRIVERS = {"mt76x2u", "mt76x0u", "ath9k_htc"}
_KNOWN_INCOMPATIBLE_DRIVERS = {
    "iwlwifi",
    "brcmfmac",
    "ath10k",
    "ath10k_pci",
    "ath11k",
    "ath11k_pci",
    "ath12k",
    "rtl8xxxu",
    "rtw88",
    "rtw89",
    "mt7921u",
    "mt7921e",
    "mt7925u",
    "mt7925e",
}

BSSID_RE = re.compile(r"^(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$")
PCI_SLOT_RE = re.compile(
    r"^(?:[0-9a-fA-F]{4}:)?[0-9a-fA-F]{2}:[0-9a-fA-F]{2}\.[0-9a-fA-F]$"
)
IPV4_RE = re.compile(r"\binet\s+(\d{1,3}(?:\.\d{1,3}){3})(?:/(\d{1,2}))?")
DEFAULT_ROUTE_DEV_RE = re.compile(r"\bdev\s+(\S+)")
DEFAULT_ROUTE_GW_RE = re.compile(r"\bdefault\s+via\s+(\S+)")

SERVICE_NETWORK_MANAGER = "NetworkManager"
SERVICE_WPA_SUPPLICANT = "wpa_supplicant"

# Resolved absolute paths of required tools populated by check_prerequisites.
TOOL_PATHS: Dict[str, str] = {}

# Persistent runtime state used to recover after SIGKILL/crash.
_RUNTIME_DIR = Path("/run/rawauth")

# Type describing a single network obtained during scanning.
Network = Dict[str, object]


class AuditError(Exception):
    """Audit execution error to show to the user."""


def log_info(message: str) -> None:
    print(f"[*] {message}", flush=True)


def log_ok(message: str) -> None:
    print(f"[+] {message}", flush=True)


def log_warn(message: str) -> None:
    print(f"[!] {message}", file=sys.stderr, flush=True)


def log_error(message: str) -> None:
    print(f"[-] {message}", file=sys.stderr, flush=True)


def cli_invocation() -> str:
    """Command for hints: rawauth when installed, otherwise python3 main.py."""
    name = Path(sys.argv[0]).name
    if name == "rawauth":
        return "rawauth"
    return f"python3 {name}"


# subprocess wrapper


def run_command(
    cmd: Sequence[str],
    check: bool = True,
    timeout: Optional[int] = None,
) -> subprocess.CompletedProcess:
    """Run an external command without a shell.

    With check=True a non-zero returncode raises AuditError.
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
        raise AuditError(f"Command not found: {cmd[0]}") from exc
    except subprocess.TimeoutExpired as exc:
        raise AuditError(f"Timeout expired ({timeout} s): {printable}") from exc

    if check and result.returncode != 0:
        details = (result.stderr or result.stdout or "").strip()
        message = f"Command exited with code {result.returncode}: {printable}"
        if details:
            message += f"\n    {details}"
        raise AuditError(message)
    return result


def require_root() -> None:
    """Check that the process is running with root privileges."""
    if os.geteuid() != 0:
        raise AuditError(
            "Root privileges required. Run via sudo, for example:\n"
            "    sudo python3 main.py info"
        )


def resolve_tool(name: str) -> str:
    """Return a safe absolute path for an external tool, or raise AuditError."""
    found = shutil.which(name)
    if found is None:
        raise AuditError(f"Utility not found: {name}")
    tool_path = Path(found).resolve()
    if not tool_path.is_file():
        raise AuditError(f"Utility is not a regular file: {tool_path}")
    if tool_path.stat().st_mode & 0o022:
        raise AuditError(f"Utility is group/world writable: {tool_path}")
    for parent in tool_path.parents:
        try:
            parent_mode = parent.stat().st_mode
        except OSError as exc:
            raise AuditError(f"Cannot stat directory {parent}: {exc}") from exc
        if parent_mode & 0o002:
            raise AuditError(
                f"Utility {name} is in a world-writable directory: {parent}"
            )
    return str(tool_path)


def check_prerequisites() -> None:
    """Check that all required utilities are present via shutil.which."""
    missing: List[Tuple[str, str]] = []
    for tool, package in REQUIRED_TOOLS:
        if shutil.which(tool) is None:
            missing.append((tool, package))
        else:
            TOOL_PATHS[tool] = resolve_tool(tool)

    if missing:
        log_error("Required utilities not found:")
        for tool, package in missing:
            print(f"      - {tool:<16} (package: {package})", file=sys.stderr)
        raise AuditError("Install the missing utilities and try again.")

    log_ok("All required utilities found: "
           + ", ".join(tool for tool, _ in REQUIRED_TOOLS))


def audit_log(event: str, **fields: object) -> None:
    """Append an audit record to /var/log/rawauth/audit.log."""
    try:
        log_dir = Path("/var/log/rawauth")
        log_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        os.chmod(log_dir, 0o700)
        log_path = log_dir / "audit.log"
        descriptor = os.open(
            str(log_path),
            os.O_WRONLY | os.O_CREAT | os.O_APPEND,
            0o600,
        )
        try:
            os.fchmod(descriptor, 0o600)
        except OSError:
            pass
        with os.fdopen(descriptor, "a", encoding="utf-8") as handle:
            parts = [
                datetime.now(timezone.utc).isoformat(),
                f"uid={os.geteuid()}",
                f"event={event}",
            ]
            for key, value in fields.items():
                parts.append(f"{key}={value}")
            handle.write(" ".join(parts) + "\n")
    except OSError as exc:
        log_warn(f"Failed to write audit log: {exc}")


# nmcli parsing


def split_nmcli_line(line: str) -> List[str]:
    """Split nmcli -t output by unescaped colons.

    nmcli escapes ':' and '\\' with a backslash; such fields must not split.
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

    # A single trailing backslash must not "eat" the end of the line.
    if escaped:
        buffer.append("\\")

    fields.append("".join(buffer))
    return fields


def get_nmcli_device_states() -> Dict[str, Dict[str, str]]:
    """Return device -> {"type", "state", "connection"} from NetworkManager.

    An empty dict is returned if nmcli fails.
    """
    states: Dict[str, Dict[str, str]] = {}
    try:
        result = run_command(
            ["nmcli", "-t", "-f", "DEVICE,TYPE,STATE,CONNECTION", "device", "status"],
            check=False,
        )
    except AuditError as exc:
        log_warn(f"nmcli failed to get device states: {exc}")
        return states
    if result.returncode != 0:
        log_warn(
            "nmcli failed to get device states: "
            + ((result.stderr or result.stdout).strip() or "unknown error")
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


# Wi-Fi interfaces


def parse_iw_dev(output: str) -> List[Dict[str, str]]:
    """Parse ``iw dev`` output into iface/type/mac/channel dicts."""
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


def validate_iface_name(name: str) -> str:
    """Validate an interface name to prevent path traversal."""
    if name in (".", "..") or "/" in name:
        raise AuditError(f"Invalid interface name: {name!r}")
    if re.fullmatch(r"[A-Za-z0-9_.-]{1,15}", name) is None:
        raise AuditError(f"Invalid interface name: {name!r}")
    return name


def is_wireless_interface(iface: str) -> bool:
    """Check via sysfs whether the interface is wireless."""
    base = Path("/sys/class/net") / iface
    return (base / "wireless").exists() or (base / "phy80211").exists()


def get_wifi_interfaces() -> List[Dict[str, str]]:
    """Return Wi-Fi interfaces, falling back from ``iw dev`` to sysfs then nmcli."""
    try:
        result = run_command(["iw", "dev"], check=False)
    except AuditError as exc:
        log_warn(f"iw dev failed: {exc}; trying sysfs...")
        result = subprocess.CompletedProcess(["iw", "dev"], 127, "", "")
    if result.returncode == 0:
        interfaces = parse_iw_dev(result.stdout)
        if interfaces:
            return interfaces

    log_warn("iw dev returned no interfaces, trying sysfs...")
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

    log_warn("Could not detect interfaces via sysfs, trying nmcli...")
    try:
        result = run_command(
            ["nmcli", "-t", "-f", "DEVICE,TYPE", "device", "status"], check=False
        )
    except AuditError as exc:
        log_warn(f"nmcli failed to detect interfaces: {exc}")
        return interfaces
    if result.returncode == 0:
        for line in result.stdout.splitlines():
            parts = split_nmcli_line(line)
            if len(parts) >= 2 and parts[1] == "wifi":
                interfaces.append(
                    {"iface": parts[0], "type": "?", "mac": "?", "channel": "?"}
                )
    return interfaces


def pick_interface(preferred: Optional[str]) -> str:
    """Pick the given Wi-Fi interface or the first one found."""
    if preferred:
        validate_iface_name(preferred)
        if not (Path("/sys/class/net") / preferred).exists():
            raise AuditError(f"Interface not found: {preferred}")
        if not is_wireless_interface(preferred):
            log_warn(f"{preferred} does not look like a Wi-Fi interface, continuing.")
        return preferred

    interfaces = get_wifi_interfaces()
    if not interfaces:
        raise AuditError(
            "Wi-Fi interfaces not found. Connect an adapter and check the driver "
            "(iw dev, nmcli device status)."
        )
    chosen = interfaces[0]["iface"]
    log_info(f"Interface not specified, selected automatically: {chosen}")
    return chosen


def get_default_route_interface() -> Optional[str]:
    """Return the default route interface (if the ip utility is available)."""
    if shutil.which("ip") is None:
        return None
    result = run_command(["ip", "-4", "route", "show", "default"], check=False)
    if result.returncode != 0:
        return None
    match = DEFAULT_ROUTE_DEV_RE.search(result.stdout)
    return match.group(1) if match else None


# Adapter model detection


def read_sysfs_text(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8", errors="replace").strip()
    except OSError:
        return ""


def _driver_name(device_dir: Path) -> str:
    driver_link = device_dir / "driver"
    try:
        if driver_link.exists():
            return driver_link.resolve().name
    except OSError:
        pass
    return "unknown"


def get_adapter_info(iface: str) -> Dict[str, str]:
    """Detect model, driver and bus; PCI uses lspci, USB uses sysfs and lsusb."""
    info: Dict[str, str] = {
        "iface": iface,
        "model": "unknown",
        "driver": "unknown",
        "bus": "unknown",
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

    # PCI / PCIe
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

    # Walk up to the USB device node holding idVendor/idProduct.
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

        # sysfs gives basic strings; lsusb adds names from usb.ids.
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

    # Other buses (SDIO, virtio, etc.).
    if "usb" in device_dir.parts:
        info["bus"] = "USB (model not detected)"
    return info


def check_adapter_compatibility(iface: str) -> None:
    """Warn or fail depending on whether the adapter driver is known to work."""
    info = get_adapter_info(iface)
    driver = info.get("driver") or "unknown"
    model = info.get("model") or "unknown model"

    if driver in _SUPPORTED_DRIVERS:
        log_ok(
            f"Adapter {model} ({driver}) is in the verified compatibility list."
        )
        return

    if driver in _KNOWN_INCOMPATIBLE_DRIVERS:
        raise AuditError(
            f"Adapter {model} uses driver '{driver}', which is known to be "
            "incompatible with monitor mode/injection. See the Adapter table "
            "in README.md for supported chipsets. Use --force only if you "
            "know what you are doing."
        )

    log_warn(
        f"adapter driver '{driver}' is not in the list of verified adapters; "
        "monitor mode/injection may not work"
    )


# Network scanning

_OUI_CACHE: Optional[Dict[str, str]] = None
_OUI_PATH = Path(__file__).resolve().parent / "data" / "oui.csv"


def _load_oui() -> Dict[str, str]:
    """Load the local OUI database once and cache it."""
    global _OUI_CACHE
    if _OUI_CACHE is not None:
        return _OUI_CACHE
    vendors: Dict[str, str] = {}
    try:
        with _OUI_PATH.open("r", encoding="utf-8", errors="replace") as handle:
            for raw_line in handle:
                line = raw_line.strip()
                if not line or line.startswith("#"):
                    continue
                if "," not in line:
                    continue
                prefix, vendor = line.split(",", 1)
                prefix = prefix.strip().replace(":", "").upper()
                vendor = vendor.strip()
                if len(prefix) == 6 and vendor:
                    vendors[prefix] = vendor
    except OSError as exc:
        log_warn(f"Failed to load OUI data from {_OUI_PATH}: {exc}")
    _OUI_CACHE = vendors
    return _OUI_CACHE


def lookup_vendor(bssid: str) -> str:
    """Return the vendor for a BSSID by its 24-bit OUI prefix."""
    prefix = re.sub(r"[^0-9A-Fa-f]", "", bssid)[:6].upper()
    if len(prefix) != 6:
        return "unknown"
    if int(prefix[:2], 16) & 0x02:
        return "randomized"
    return _load_oui().get(prefix, "unknown")


def scan_networks(rescan: bool = True) -> List[Network]:
    """Scan via nmcli, falling back to iw scan, and return networks sorted by signal."""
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

    try:
        result = run_command(cmd, check=False)
    except AuditError as exc:
        result = subprocess.CompletedProcess(cmd, 127, "", str(exc))
    if result.returncode != 0 and rescan:
        log_warn(
            "Failed to rescan via nmcli, using the NetworkManager "
            "cache."
        )
        try:
            result = run_command(cmd[:-2], check=False)
        except AuditError as exc:
            result = subprocess.CompletedProcess(cmd[:-2], 127, "", str(exc))
    if result.returncode != 0:
        stderr_lower = (result.stderr or "").lower()
        interfaces = get_wifi_interfaces()
        iw_iface = interfaces[0]["iface"] if interfaces else None
        if iw_iface is not None:
            log_info(f"nmcli unavailable; using iw scan on {iw_iface}.")
            if shutil.which("ip") is not None:
                try:
                    run_command(
                        ["ip", "link", "set", "dev", iw_iface, "up"], check=False
                    )
                except AuditError as exc:
                    log_warn(f"Failed to bring up {iw_iface}: {exc}")
            try:
                iw_result = run_command(
                    ["iw", "dev", iw_iface, "scan"], check=False
                )
            except AuditError as exc:
                log_warn(f"iw scan failed: {exc}")
                iw_result = subprocess.CompletedProcess(
                    ["iw", "dev", iw_iface, "scan"], 127, "", str(exc)
                )
            if iw_result.returncode == 0:
                iw_networks: List[Network] = []
                current: Optional[Dict[str, object]] = None
                for raw_line in iw_result.stdout.splitlines():
                    line = raw_line.strip()
                    bss_match = re.match(
                        r"^BSS\s+([0-9a-fA-F:]{17})", line
                    )
                    if bss_match:
                        if current is not None:
                            iw_networks.append(current)
                        current = {
                            "ssid": "",
                            "bssid": bss_match.group(1).lower(),
                            "channel": "?",
                            "signal": 0,
                            "security": "open",
                            "vendor": lookup_vendor(bss_match.group(1)),
                        }
                        continue
                    if current is None:
                        continue
                    if line.startswith("SSID:"):
                        current["ssid"] = line.split(":", 1)[1].strip()
                    elif "DS Parameter set: channel" in line:
                        channel_match = re.search(r"channel\s+(\d+)", line)
                        if channel_match:
                            current["channel"] = channel_match.group(1)
                    elif line.startswith("signal:"):
                        signal_match = re.search(
                            r"signal:\s*(-?\d+(?:\.\d+)?)\s*dBm", line
                        )
                        if signal_match:
                            dbm = float(signal_match.group(1))
                            current["signal"] = max(
                                0, min(100, int(2 * (dbm + 100)))
                            )
                    elif line.startswith("RSN:"):
                        current["security"] = "WPA2"
                    elif line.startswith("WPA:"):
                        if current["security"] != "WPA2":
                            current["security"] = "WPA"
                if current is not None:
                    iw_networks.append(current)
                if iw_networks:
                    iw_networks.sort(
                        key=lambda item: int(item["signal"]), reverse=True
                    )
                    return iw_networks
        hint = ""
        if "radio" in stderr_lower or "disabled" in stderr_lower:
            hint = "\n    Hint: enable Wi-Fi with 'nmcli radio wifi on'."
        raise AuditError(
            "Failed to get the network list via nmcli:\n    "
            + ((result.stderr or result.stdout).strip() or "unknown error")
            + hint
        )

    networks: List[Network] = []
    for line in result.stdout.splitlines():
        if not line.strip():
            continue
        parts = split_nmcli_line(line)
        if len(parts) < 5:
            log_warn(f"Skipping unexpected nmcli line: {line!r}")
            continue

        ssid = parts[0]
        bssid = parts[1].strip()
        channel = parts[2].strip() or "?"
        signal_text = parts[3].strip()
        # SECURITY could theoretically contain ':' - join the tail.
        security = ":".join(parts[4:]).strip()

        if not BSSID_RE.match(bssid):
            log_warn(f"Skipping entry with invalid BSSID: {bssid!r}")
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
                "vendor": lookup_vendor(bssid),
            }
        )

    networks.sort(key=lambda item: int(item["signal"]), reverse=True)
    return networks


def print_network_table(networks: List[Network]) -> None:
    """Print the list of networks as a neat table."""
    headers = ("SSID", "BSSID", "CH", "SIGNAL", "SECURITY", "VENDOR")
    rows: List[Tuple[str, str, str, str, str, str]] = []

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
                str(network.get("vendor", "unknown")),
            )
        )

    widths = [len(header) for header in headers]
    for row in rows:
        for index, value in enumerate(row):
            widths[index] = max(widths[index], len(value))

    def format_row(row: Tuple[str, str, str, str, str, str]) -> str:
        return "  ".join(value.ljust(widths[index]) for index, value in enumerate(row))

    print("  " + format_row(headers))
    print("  " + "  ".join("-" * width for width in widths))
    for row in rows:
        print("  " + format_row(row))


def lookup_bssid_details(bssid: str) -> Tuple[Optional[int], Optional[int]]:
    """Find AP channel/frequency by BSSID in the nmcli cache (no new scan)."""
    try:
        result = run_command(
            ["nmcli", "-t", "-f", "BSSID,CHAN,FREQ", "device", "wifi", "list"],
            check=False,
        )
    except AuditError:
        return None, None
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


# Interface and gateway IP addresses


def get_ip_info(iface: str) -> Tuple[List[str], str]:
    """Return IPv4 addresses and the gateway, falling back from nmcli to ip."""
    addresses: List[str] = []
    gateway = ""

    try:
        result = run_command(
            ["nmcli", "-t", "-f", "IP4.ADDRESS,IP4.GATEWAY",
             "device", "show", iface],
            check=False,
        )
    except AuditError:
        result = subprocess.CompletedProcess(
            ["nmcli", "device", "show", iface], 127, "", ""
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


# Service management during capture


def _is_service_active(service: str) -> bool:
    result = run_command(["systemctl", "is-active", service], check=False)
    return result.stdout.strip() == "active"


def stop_network_services() -> List[str]:
    """Stop active NetworkManager/wpa_supplicant; return what was stopped."""
    stopped: List[str] = []
    has_systemctl = shutil.which("systemctl") is not None
    has_service = shutil.which("service") is not None

    for service in (SERVICE_NETWORK_MANAGER, SERVICE_WPA_SUPPLICANT):
        if has_systemctl and not _is_service_active(service):
            log_info(f"Service {service} is not active - skipping stop.")
            continue

        log_info(f"Stopping {service} ...")
        if has_systemctl:
            result = run_command(["systemctl", "stop", service], check=False)
        elif has_service:
            result = run_command(["service", service, "stop"], check=False)
        else:
            log_warn(
                f"Neither systemctl nor service found; skipping {service}."
            )
            continue
        if result.returncode != 0:
            details = (result.stderr or result.stdout).strip()
            if has_systemctl and has_service:
                fallback = run_command(
                    ["service", service, "stop"], check=False
                )
                if fallback.returncode == 0:
                    stopped.append(service)
                    log_ok(f"Service {service} stopped.")
                    continue
            log_warn(f"Failed to stop {service}: {details or 'unknown error'}")
            continue
        stopped.append(service)
        log_ok(f"Service {service} stopped.")

    if not stopped:
        log_warn(
            "NetworkManager/wpa_supplicant were not active. Make sure the "
            "interface is not held by another network manager."
        )
    time.sleep(1)
    return stopped


def _start_service_once(
    service: str, has_systemctl: bool, has_service: bool
) -> Tuple[bool, str]:
    """Try to start one service with systemctl and/or service fallback."""
    details = ""
    if has_systemctl:
        try:
            result = run_command(["systemctl", "start", service], check=False)
        except AuditError as exc:
            result = subprocess.CompletedProcess(
                ["systemctl", "start", service], 127, "", str(exc)
            )
        if result.returncode == 0:
            return True, ""
        details = (result.stderr or result.stdout).strip()
    if has_service and has_systemctl:
        try:
            fallback = run_command(["service", service, "start"], check=False)
        except AuditError as exc:
            fallback = subprocess.CompletedProcess(
                ["service", service, "start"], 127, "", str(exc)
            )
        if fallback.returncode == 0:
            return True, ""
        details = details or (fallback.stderr or fallback.stdout).strip()
    elif has_service and not has_systemctl:
        try:
            result = run_command(["service", service, "start"], check=False)
        except AuditError as exc:
            result = subprocess.CompletedProcess(
                ["service", service, "start"], 127, "", str(exc)
            )
        if result.returncode == 0:
            return True, ""
        details = (result.stderr or result.stdout).strip()
    return False, details or "unknown error"


def start_network_services(services: Sequence[str]) -> bool:
    """Start back services stopped before capture; retry failures."""
    if not services:
        return True

    has_systemctl = shutil.which("systemctl") is not None
    has_service = shutil.which("service") is not None
    log_info("Restoring network services...")
    all_ok = True
    attempts = 3
    if not has_systemctl and not has_service:
        log_warn("Neither systemctl nor service found; cannot restore services.")
        return False
    for service in reversed(list(services)):
        started = False
        details = ""
        for attempt in range(1, attempts + 1):
            started, details = _start_service_once(
                service, has_systemctl, has_service
            )
            if started:
                break
            if attempt < attempts:
                log_warn(
                    f"Failed to start {service} "
                    f"(attempt {attempt}/{attempts}): {details}; retrying..."
                )
                time.sleep(1)
        if started:
            log_ok(f"Service {service} started.")
        else:
            all_ok = False
            log_warn(
                f"Failed to start {service} after {attempts} attempts: {details}"
            )

    # Give NetworkManager time to bring up the connection and check the state.
    time.sleep(2)
    if has_systemctl:
        for service in services:
            if _is_service_active(service):
                log_ok(f"{service}: active")
            else:
                # One more recovery round if start returned success but the
                # service did not become active.
                retry_ok, retry_details = _start_service_once(
                    service, has_systemctl, has_service
                )
                if retry_ok:
                    time.sleep(1)
                    retry_ok = _is_service_active(service)
                if retry_ok:
                    log_ok(f"{service}: active")
                else:
                    all_ok = False
                    log_warn(
                        f"{service} did not reach the active state "
                        f"({retry_details or 'check systemctl status'}); "
                        "state kept for recovery."
                    )
    else:
        log_warn("systemctl not found; cannot verify service state.")
    return all_ok


# Capture (hcxdumptool)


def get_hcxdumptool_capabilities() -> Tuple[int, str]:
    """Return (major version, help text); major is 0 if undetectable."""
    version_result = run_command(
        [TOOL_PATHS["hcxdumptool"], "--version"], check=False
    )
    help_result = run_command([TOOL_PATHS["hcxdumptool"], "-h"], check=False)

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
    """Format the ``-c`` value; 7+ needs a band suffix such as 6a/36b.

    Version 6.x takes a plain channel number.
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
        # Without a frequency, guess the band from the channel number.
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
    """Build the BSSID filter for hcxdumptool.

    6.3.x uses --filterlist_ap with a hashcat-format file; 7+ compiles
    --bpfc into a BPF file passed via --bpf.
    """
    hex_bssid = bssid.replace(":", "")

    # hcxdumptool 6.3.x
    if major < 7 and "--filterlist_ap" in help_text:
        file_descriptor, filter_path = tempfile.mkstemp(
            prefix="hcxdumptool-filter-", suffix=".txt"
        )
        with os.fdopen(file_descriptor, "w", encoding="utf-8") as handle:
            handle.write(hex_bssid + "\n")
        temp_files.append(filter_path)
        log_info(f"hcxdumptool 6.x filter: BSSID {bssid} -> {filter_path}")
        return [f"--filterlist_ap={filter_path}", "--filtermode=2"]

    # hcxdumptool 7.x
    if "--bpfc" in help_text:
        compile_result = subprocess.run(
            [TOOL_PATHS["hcxdumptool"], f"--bpfc=wlan addr3 {hex_bssid}"],
            capture_output=True,
        )
        if compile_result.returncode != 0 or not compile_result.stdout.strip():
            raw = compile_result.stderr or compile_result.stdout
            details = raw.decode("utf-8", errors="replace").strip()
            raise AuditError(
                "Failed to compile the BPF filter via "
                f"'hcxdumptool --bpfc': {details or 'empty response'}"
            )
        file_descriptor, bpf_path = tempfile.mkstemp(
            prefix="hcxdumptool-filter-", suffix=".bpf"
        )
        with os.fdopen(file_descriptor, "wb") as handle:
            handle.write(compile_result.stdout)
        temp_files.append(bpf_path)
        log_info(
            f"hcxdumptool 7.x filter: BPF 'wlan addr3 {hex_bssid}' -> {bpf_path}"
        )
        return [f"--bpf={bpf_path}"]

    raise AuditError(
        "This hcxdumptool build does not support BSSID filtering: the help "
        "has neither '--filterlist_ap' nor '--bpfc'. Install hcxdumptool with "
        "libpcap support (the package is usually built with it) or version "
        "6.3.x, or run capture without --bssid, consciously accepting that "
        "hcxdumptool will affect all nearby networks."
    )


def normalize_bssid(value: str) -> str:
    """Normalize a MAC to aa:bb:cc:dd:ee:ff; accepts 12 hex chars anywhere."""
    cleaned = re.sub(r"[^0-9a-fA-F]", "", value)
    if len(cleaned) != 12:
        raise AuditError(
            f"Invalid BSSID: {value!r}. Expected a MAC like AA:BB:CC:DD:EE:FF."
        )
    return ":".join(cleaned[index:index + 2] for index in range(0, 12, 2)).lower()


def _stop_process(process: subprocess.Popen, grace: int = 10) -> None:
    if process.poll() is not None:
        return

    log_info(f"Sending SIGINT to hcxdumptool (pid={process.pid}) ...")
    try:
        process.send_signal(signal.SIGINT)
    except ProcessLookupError:
        return

    try:
        process.wait(timeout=grace)
        log_ok("hcxdumptool exited gracefully.")
        return
    except subprocess.TimeoutExpired:
        log_warn(f"Process did not exit within {grace} s, sending SIGKILL.")

    process.kill()
    try:
        process.wait(timeout=5)
    except subprocess.TimeoutExpired:
        log_error("Failed to terminate hcxdumptool even with SIGKILL.")


def _pump_output(process: subprocess.Popen) -> None:
    if process.stdout is None:
        return
    try:
        for line in process.stdout:
            text = line.rstrip("\n")
            if text:
                print(f"    | {text}", flush=True)
    except (ValueError, OSError):
        # The pipe closed when the process ended - this is normal.
        pass


class _TeeStream:
    """Duplicate writes to the original stream and a session log file."""

    def __init__(self, primary: object, log_handle: object) -> None:
        self._primary = primary
        self._log = log_handle
        self._lock = threading.Lock()

    def write(self, data: str) -> int:
        if not isinstance(data, str):
            data = str(data)
        with self._lock:
            result = self._primary.write(data)  # type: ignore[attr-defined]
            self._log.write(data)  # type: ignore[attr-defined]
            self._log.flush()  # type: ignore[attr-defined]
        return result

    def flush(self) -> None:
        with self._lock:
            self._primary.flush()  # type: ignore[attr-defined]
            self._log.flush()  # type: ignore[attr-defined]

    def __getattr__(self, name: str) -> object:
        return getattr(self._primary, name)


@contextmanager
def _tee_output_to_file(path: Path):
    """Append stdout/stderr output to a 0600 file without hiding the console."""
    flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        fd = os.open(str(path), flags, 0o600)
    except OSError as exc:
        raise AuditError(f"Cannot open session log {path}: {exc}") from exc
    try:
        os.fchmod(fd, 0o600)
    except OSError:
        pass
    try:
        handle = os.fdopen(fd, "a", encoding="utf-8", errors="replace")
    except BaseException:
        os.close(fd)
        raise
    old_stdout = sys.stdout
    old_stderr = sys.stderr
    sys.stdout = _TeeStream(old_stdout, handle)
    sys.stderr = _TeeStream(old_stderr, handle)
    try:
        yield
    finally:
        try:
            sys.stdout.flush()
            sys.stderr.flush()
        except Exception:
            pass
        sys.stdout = old_stdout
        sys.stderr = old_stderr
        try:
            handle.flush()
        finally:
            handle.close()


def _ensure_private_dir(path: Path) -> None:
    try:
        path.mkdir(mode=0o700, parents=True, exist_ok=True)
        info = os.lstat(str(path))
    except OSError as exc:
        raise AuditError(f"Cannot create private directory {path}: {exc}") from exc
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
        raise AuditError(f"Refusing to use non-directory or symlink: {path}")
    try:
        os.chmod(path, 0o700)
    except OSError as exc:
        raise AuditError(f"Cannot set permissions on {path}: {exc}") from exc


def _clean_session_ssid(ssid: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9_-]", "_", ssid or "")
    cleaned = cleaned[:32]
    return cleaned or "unknown-ssid"


def _clean_session_bssid(bssid: str) -> str:
    cleaned = re.sub(r"[^0-9A-Fa-f]", "", bssid or "").upper()
    return cleaned or "UNKNOWNBSSID"


def session_directory_name(
    ssid: str, bssid: str, date: Optional[datetime] = None
) -> str:
    """Build <YYYY-MM-DD>_<sanitized-ssid>_<BSSID> directory name."""
    day = (date or datetime.now()).strftime("%Y-%m-%d")
    return f"{day}_{_clean_session_ssid(ssid)}_{_clean_session_bssid(bssid)}"


def build_session_dir(
    ssid: str,
    bssid: str,
    date: Optional[datetime] = None,
    base_dir: Optional[Path] = None,
) -> Path:
    base = Path(base_dir) if base_dir is not None else Path("sessions")
    return base / session_directory_name(ssid, bssid, date)


def lookup_bssid_ssid(bssid: str) -> str:
    """Try to find the SSID for a BSSID in the cached nmcli scan list."""
    try:
        result = run_command(
            ["nmcli", "-t", "-f", "BSSID,SSID", "device", "wifi", "list"],
            check=False,
        )
    except AuditError:
        return ""
    if result.returncode != 0:
        return ""
    target = bssid.lower()
    for line in result.stdout.splitlines():
        parts = split_nmcli_line(line)
        if len(parts) < 2:
            continue
        if parts[0].strip().lower() == target:
            return parts[1].strip()
    return ""


def _write_json_private(path: Path, data: Dict[str, object]) -> None:
    fd, tmp_name = tempfile.mkstemp(
        prefix=path.name + ".", suffix=".tmp", dir=str(path.parent)
    )
    try:
        try:
            os.fchmod(fd, 0o600)
        except OSError:
            pass
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(data, handle, ensure_ascii=False, indent=2)
            handle.write("\n")
        os.replace(tmp_name, str(path))
    except BaseException:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def write_session_metadata(
    session_dir: Path, metadata: Dict[str, object]
) -> None:
    _ensure_private_dir(session_dir)
    _write_json_private(session_dir / "metadata.json", metadata)


def read_session_metadata(session_dir: Path) -> Optional[Dict[str, object]]:
    meta_path = session_dir / "metadata.json"
    try:
        with meta_path.open("r", encoding="utf-8") as handle:
            data = json.load(handle)
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def update_session_metadata(
    session_dir: Path, updates: Dict[str, object]
) -> None:
    meta_path = session_dir / "metadata.json"
    if not meta_path.is_file():
        return
    data = read_session_metadata(session_dir)
    if data is None:
        log_warn(f"Failed to read session metadata: {meta_path}")
        return
    data.update(updates)
    try:
        write_session_metadata(session_dir, data)
    except OSError as exc:
        log_warn(f"Failed to update session metadata: {exc}")


def _pid_is_alive(pid: object) -> bool:
    if not isinstance(pid, int) or pid <= 0:
        return False
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False
    return True


def save_recovery_state(
    interface: str, original_mac: str, stopped_services: Sequence[str]
) -> None:
    """Persist what must be restored if capture is killed/crashes."""
    if not original_mac and not stopped_services:
        return
    _ensure_private_dir(_RUNTIME_DIR)
    _write_json_private(
        _RUNTIME_DIR / "recovery.json",
        {
            "pid": os.getpid(),
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "interface": interface,
            "original_mac": original_mac,
            "stopped_services": list(stopped_services),
        },
    )


def clear_recovery_state() -> None:
    try:
        (_RUNTIME_DIR / "recovery.json").unlink()
    except FileNotFoundError:
        pass
    except OSError as exc:
        log_warn(f"Failed to remove recovery state: {exc}")


def recover_runtime_state(explicit: bool = False) -> bool:
    """Restore MAC and services left behind after SIGKILL/crash/reboot."""
    state_path = _RUNTIME_DIR / "recovery.json"
    state: Optional[Dict[str, object]] = None
    had_state = False
    if state_path.exists() or state_path.is_symlink():
        had_state = True
        if state_path.is_symlink() or not state_path.is_file():
            log_warn(f"Refusing to read recovery state: {state_path}")
            return False
        try:
            with state_path.open("r", encoding="utf-8") as handle:
                loaded = json.load(handle)
            if not isinstance(loaded, dict):
                raise ValueError("not a JSON object")
            state = loaded
        except (OSError, ValueError) as exc:
            log_warn(f"Failed to read recovery state {state_path}: {exc}")
            return False
        pid = state.get("pid")
        if _pid_is_alive(pid):
            if explicit:
                log_warn(
                    f"Active capture process (pid={pid}) is still running; "
                    "stop it before running recover."
                )
                return False
            log_info("Active capture in progress; skipping automatic recovery.")
            return True

    mac_targets: Dict[str, str] = {}
    try:
        if _RUNTIME_DIR.is_dir():
            for path in sorted(_RUNTIME_DIR.glob("*.mac")):
                if path.is_symlink():
                    log_warn(f"Refusing to read symlinked MAC state: {path}")
                    continue
                iface_name = path.stem
                try:
                    validate_iface_name(iface_name)
                except AuditError:
                    log_warn(f"Skipping invalid MAC state file: {path}")
                    continue
                saved_mac = read_sysfs_text(path)
                if saved_mac:
                    mac_targets[iface_name] = saved_mac
    except OSError as exc:
        log_warn(f"Failed to scan runtime state directory: {exc}")

    if state is not None:
        iface_value = state.get("interface")
        mac_value = state.get("original_mac")
        if (
            isinstance(iface_value, str)
            and iface_value
            and isinstance(mac_value, str)
            and mac_value
        ):
            mac_targets.setdefault(iface_value, mac_value)

    if not mac_targets and not had_state:
        if explicit:
            log_ok("Nothing to recover.")
        return True

    all_ok = True
    ip_available = shutil.which("ip") is not None
    for iface_name, original_mac in mac_targets.items():
        if not (Path("/sys/class/net") / iface_name).exists():
            log_warn(f"Cannot restore MAC: interface {iface_name} not found.")
            all_ok = False
            continue
        if not ip_available:
            log_warn(f"Cannot restore MAC of {iface_name}: ip utility not found.")
            all_ok = False
            continue
        down_result = run_command(
            ["ip", "link", "set", "dev", iface_name, "down"], check=False
        )
        address_result = run_command(
            ["ip", "link", "set", "dev", iface_name, "address", original_mac],
            check=False,
        )
        up_result = run_command(
            ["ip", "link", "set", "dev", iface_name, "up"], check=False
        )
        if (down_result.returncode == 0
                and address_result.returncode == 0
                and up_result.returncode == 0):
            log_ok(f"Restored MAC of {iface_name} to {original_mac}.")
            mac_state_file = _RUNTIME_DIR / f"{iface_name}.mac"
            try:
                mac_state_file.unlink()
            except FileNotFoundError:
                pass
            except OSError as exc:
                log_warn(f"Failed to remove {mac_state_file}: {exc}")
        else:
            log_warn(f"Failed to restore MAC {original_mac} on {iface_name}.")
            all_ok = False

    services: List[str] = []
    if state is not None:
        raw_services = state.get("stopped_services")
        if isinstance(raw_services, list):
            services = [str(item) for item in raw_services if str(item)]
    if services:
        try:
            if not start_network_services(services):
                all_ok = False
        except Exception as exc:
            log_warn(f"Failed to restore network services: {exc}")
            all_ok = False

    if all_ok:
        clear_recovery_state()
        if explicit:
            log_ok("Recovery complete.")
    return all_ok


def cmd_recover(args: argparse.Namespace) -> int:
    """Restore Wi-Fi services and MAC after an interrupted capture."""
    return 0 if recover_runtime_state(explicit=True) else 1


def find_session_dir(input_path: Path) -> Optional[Path]:
    """Return ./sessions/<session> if input_path is inside such a session."""
    try:
        resolved_input = input_path.resolve()
        sessions_root = Path("sessions").resolve()
        relative = resolved_input.relative_to(sessions_root)
    except (OSError, ValueError):
        return None
    if len(relative.parts) < 2:
        return None
    return sessions_root / relative.parts[0]


def _next_session_output(session_dir: Path) -> Path:
    candidate = session_dir / "capture.pcapng"
    if not candidate.exists() and not candidate.is_symlink():
        return candidate
    index = 1
    while True:
        candidate = session_dir / f"capture-{index}.pcapng"
        if not candidate.exists() and not candidate.is_symlink():
            return candidate
        index += 1


def _capture_with_session(args: argparse.Namespace) -> int:
    started_at = datetime.now(timezone.utc)
    raw_bssid = getattr(args, "bssid", None)
    bssid: Optional[str] = normalize_bssid(raw_bssid) if raw_bssid else None
    ssid = "unknown-ssid"
    if bssid is not None:
        found_ssid = lookup_bssid_ssid(bssid)
        if found_ssid:
            ssid = found_ssid

    session_dir = build_session_dir(ssid, bssid or "")
    explicit_output = getattr(args, "output", None)
    if getattr(args, "dry_run", False):
        if explicit_output is None:
            args.output = str(session_dir / "capture.pcapng")
        return _cmd_capture_impl(args)

    _ensure_private_dir(session_dir.parent)
    _ensure_private_dir(session_dir)

    if explicit_output is not None:
        output_path = Path(str(explicit_output)).expanduser()
    else:
        output_path = _next_session_output(session_dir)
        args.output = str(output_path)

    metadata: Dict[str, object] = {
        "timestamp_start": started_at.isoformat(),
        "timestamp_end": None,
        "ssid": ssid,
        "bssid": bssid,
        "channel": getattr(args, "channel", None),
        "vendor": lookup_vendor(bssid) if bssid else "unknown",
        "interface": getattr(args, "interface", None) or "",
        "duration_requested": getattr(args, "duration", None),
        "output_file": str(output_path),
        "capture_success": False,
        "error": None,
    }
    success = False
    error: Optional[str] = None
    rc = 1
    log_path = session_dir / "capture.log"
    try:
        with _tee_output_to_file(log_path):
            try:
                rc = _cmd_capture_impl(args)
                if rc == 0:
                    success = True
                elif rc == 130:
                    error = "Operation interrupted"
                else:
                    error = f"Capture exited with code {rc}"
            except AuditError as exc:
                error = str(exc)
                raise
            except KeyboardInterrupt:
                error = "Operation interrupted"
                raise
            except BaseException as exc:
                error = str(exc) or exc.__class__.__name__
                raise
    finally:
        if hasattr(args, "_rawauth_channel"):
            metadata["channel"] = getattr(args, "_rawauth_channel")
        if hasattr(args, "_rawauth_interface"):
            metadata["interface"] = getattr(args, "_rawauth_interface")
        metadata["timestamp_end"] = datetime.now(timezone.utc).isoformat()
        metadata["capture_success"] = success and error is None
        metadata["error"] = error
        try:
            write_session_metadata(session_dir, metadata)
        except OSError as exc:
            log_warn(f"Failed to write session metadata: {exc}")
    return rc


def _check_capture_adapter(args: argparse.Namespace, iface: str) -> None:
    """Run the adapter compatibility check with --force handling."""
    try:
        check_adapter_compatibility(iface)
    except AuditError as exc:
        if getattr(args, "force", False):
            log_warn(
                f"proceeding despite incompatible adapter due to --force: {exc}"
            )
            return
        raise


def cmd_capture(args: argparse.Namespace) -> int:
    """Capture a WPA handshake/PMKID via hcxdumptool.

    6.3.x uses --filterlist_ap/--filtermode=2; 7+ uses --bpfc/--bpf.
    Channels on 7+ need a band suffix (6a/36b).
    """
    iface = getattr(args, "interface", None)
    if iface is not None and not getattr(args, "skip_adapter_check", False):
        _check_capture_adapter(args, iface)
        setattr(args, "_rawauth_adapter_checked", True)
    if not getattr(args, "dry_run", False):
        try:
            recover_runtime_state()
        except Exception as exc:
            log_warn(f"Automatic recovery failed: {exc}")
    if getattr(args, "session", False):
        return _capture_with_session(args)
    if getattr(args, "output", None) is None:
        args.output = "capture.pcapng"
    return _cmd_capture_impl(args)


def _cmd_capture_impl(args: argparse.Namespace) -> int:
    """Capture a WPA handshake/PMKID via hcxdumptool.

    6.3.x uses --filterlist_ap/--filtermode=2; 7+ uses --bpfc/--bpf.
    Channels on 7+ need a band suffix (6a/36b).
    """
    if shutil.which("systemctl") is None and shutil.which("service") is None:
        log_warn(
            "Neither systemctl nor service found; automatic stop/start of "
            "NetworkManager/wpa_supplicant is skipped. If hcxdumptool fails "
            "with 'interface busy', stop the network manager manually."
        )
    elif shutil.which("systemctl") is None:
        log_info(
            "systemctl not found; will use service fallback for "
            "NetworkManager/wpa_supplicant."
        )

    if args.interface is not None:
        validate_iface_name(args.interface)
    iface = pick_interface(args.interface)
    if not is_wireless_interface(iface):
        raise AuditError(f"Interface {iface} is not a Wi-Fi interface.")
    if (not getattr(args, "skip_adapter_check", False)
            and not getattr(args, "_rawauth_adapter_checked", False)):
        _check_capture_adapter(args, iface)
        setattr(args, "_rawauth_adapter_checked", True)
    setattr(args, "_rawauth_interface", iface)

    mac_state_dir = _RUNTIME_DIR
    mac_state_file = mac_state_dir / f"{iface}.mac"
    if mac_state_file.is_file():
        saved_mac = read_sysfs_text(mac_state_file)
        if saved_mac:
            if shutil.which("ip") is None:
                log_warn(
                    f"Saved MAC file {mac_state_file} exists but ip not found."
                )
            else:
                down_result = run_command(
                    ["ip", "link", "set", "dev", iface, "down"], check=False
                )
                address_result = run_command(
                    ["ip", "link", "set", "dev", iface, "address",
                     saved_mac],
                    check=False,
                )
                up_result = run_command(
                    ["ip", "link", "set", "dev", iface, "up"], check=False
                )
                if (down_result.returncode == 0
                        and address_result.returncode == 0
                        and up_result.returncode == 0):
                    try:
                        mac_state_file.unlink()
                    except OSError as exc:
                        log_warn(
                            f"Failed to remove {mac_state_file}: {exc}"
                        )
                    log_ok(f"Restored MAC of {iface} from {mac_state_file}.")
                else:
                    log_warn(
                        f"Failed to restore saved MAC for {iface}; "
                        f"state kept in {mac_state_file}."
                    )

    bssid: Optional[str] = normalize_bssid(args.bssid) if args.bssid else None
    channel: Optional[int] = args.channel
    if channel is not None and not 1 <= channel <= 233:
        raise AuditError(f"Invalid channel: {channel} (allowed 1..233).")

    output = Path(args.output).expanduser()
    if (output.exists() or output.is_symlink()) and not args.dry_run:
        raise AuditError(
            f"File already exists: {output}. Delete it or choose another name "
            "(for example, with a timestamp)."
        )
    if not output.parent.exists() and not args.dry_run:
        raise AuditError(f"Output directory does not exist: {output.parent}")

    # The channel and frequency from the nmcli cache are needed before stop.
    target_frequency: Optional[int] = None
    if bssid is not None:
        found_channel, target_frequency = lookup_bssid_details(bssid)
        if found_channel is not None:
            if channel is None:
                if getattr(args, "use_cached_channel", False):
                    channel = found_channel
                    log_ok(
                        f"Channel not specified, using cached channel "
                        f"{channel} ({target_frequency or '?'} MHz) "
                        f"for {bssid}."
                    )
                else:
                    log_info(
                        f"nmcli cache reports channel {found_channel} for "
                        f"{bssid}; not pinning -c, letting hcxdumptool hop "
                        "channels"
                    )
            elif found_channel != channel:
                log_warn(
                    f"Channel {channel} specified, but nmcli sees {bssid} "
                    f"on channel {found_channel}."
                )

    setattr(args, "_rawauth_channel", channel)

    temp_files: List[str] = []
    process: Optional[subprocess.Popen] = None
    reader: Optional[threading.Thread] = None
    stopped_services: List[str] = []
    interrupted = False
    sigterm_received = False
    mac_changed = False
    original_mac = ""
    duration: int = args.duration
    prev_handler = signal.getsignal(signal.SIGTERM)

    def _handle_sigterm(signum: int, frame: object) -> None:
        nonlocal sigterm_received
        sigterm_received = True

    signal.signal(signal.SIGTERM, _handle_sigterm)
    capture_audit_started = False
    recovery_ok = True

    try:
        major, help_text = get_hcxdumptool_capabilities()
        if major:
            log_info(f"Detected hcxdumptool {major}.x.")
        else:
            log_warn("Could not determine the hcxdumptool version via --version/-h.")

        filter_args: List[str] = []
        if bssid is not None:
            filter_args = prepare_target_filter(bssid, help_text, major, temp_files)
        else:
            log_warn(
                "BSSID not specified: no filter, hcxdumptool will affect "
                "all nearby networks. For targeted capture specify --bssid."
            )

        command: List[str] = [
            TOOL_PATHS["hcxdumptool"], "-i", iface, "-w", str(output)
        ]
        if channel is not None:
            channel_argument = format_hcxdumptool_channel(
                channel, target_frequency, major
            )
            command.extend(["-c", channel_argument])
        command.extend(filter_args)

        if args.dry_run:
            log_info("Dry-run. Command: " + " ".join(command))
            return 0

        audit_log(
            "capture_start",
            iface=iface,
            bssid=bssid if bssid is not None else "",
            channel=channel if channel is not None else "",
            output=str(output),
        )
        capture_audit_started = True

        # Pre-flight checks run before stopping services.
        if not os.access(str(output.parent), os.W_OK):
            raise AuditError(f"No write permission for directory: {output.parent}")

        if shutil.which("rfkill") is not None:
            rfkill_result = run_command(["rfkill", "list"], check=False)
            rfkill_output = rfkill_result.stdout or ""
            if ("Soft blocked: yes" in rfkill_output
                    or "Hard blocked: yes" in rfkill_output):
                log_warn(
                    "rfkill block detected (Soft/Hard blocked: yes). "
                    "Run: sudo rfkill unblock wifi"
                )

        if shutil.which("systemctl") is not None:
            for svc in ("iwd", "connman"):
                if _is_service_active(svc):
                    log_warn(
                        f"Service {svc} is active. rawauth only stops "
                        "NetworkManager and wpa_supplicant; hcxdumptool may "
                        "fail with 'interface busy'."
                    )

        stopped_services = stop_network_services()
        if stopped_services:
            try:
                save_recovery_state(iface, "", stopped_services)
            except Exception as exc:
                log_warn(f"Failed to save recovery state: {exc}")

        if args.random_mac and not args.dry_run:
            if shutil.which("ip") is None:
                log_warn("ip not found; --random-mac skipped")
            else:
                original_mac = read_sysfs_text(
                    Path("/sys/class/net") / iface / "address"
                )
                if original_mac:
                    _ensure_private_dir(mac_state_dir)
                    flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY
                    if hasattr(os, "O_NOFOLLOW"):
                        flags |= os.O_NOFOLLOW
                    try:
                        state_fd = os.open(str(mac_state_file), flags, 0o600)
                        with os.fdopen(state_fd, "w", encoding="utf-8") as handle:
                            handle.write(original_mac + "\n")
                    except OSError as exc:
                        raise AuditError(
                            f"Failed to persist original MAC to "
                            f"{mac_state_file}: {exc}"
                        ) from exc
                    mac_bytes = bytearray(os.urandom(6))
                    mac_bytes[0] = (mac_bytes[0] & 0xfe) | 0x02
                    random_mac = ":".join(
                        f"{byte:02x}" for byte in mac_bytes
                    )
                    run_command(
                        ["ip", "link", "set", "dev", iface, "down"],
                        check=False,
                    )
                    address_result = run_command(
                        ["ip", "link", "set", "dev", iface, "address",
                         random_mac],
                        check=False,
                    )
                    if address_result.returncode == 0:
                        mac_changed = True
                        log_info(f"Changed MAC of {iface} to {random_mac}.")
                    else:
                        details = (
                            address_result.stderr
                            or address_result.stdout
                            or ""
                        ).strip()
                        log_warn(
                            f"Failed to change MAC of {iface}: "
                            f"{details or 'unknown error'}"
                        )
                else:
                    log_warn(
                        f"Could not read MAC of {iface}; --random-mac skipped"
                    )
        if mac_changed and original_mac:
            try:
                save_recovery_state(iface, original_mac, stopped_services)
            except Exception as exc:
                log_warn(f"Failed to save recovery state: {exc}")

        log_info("Starting: " + " ".join(command))
        if channel is None:
            log_warn("Channel not set - hcxdumptool will iterate over "
                     "channels, capture may take longer.")

        if sigterm_received:
            raise KeyboardInterrupt

        # Popen is needed to get a PID for SIGINT.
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

        log_info(f"Capturing for up to {duration} s. Press Ctrl+C to stop early.")
        deadline = time.monotonic() + duration
        while process.poll() is None:
            if sigterm_received:
                interrupted = True
                log_warn("Received SIGTERM - stopping capture, restoring network...")
                break
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                log_info(f"Capture time ({duration} s) expired.")
                break
            time.sleep(min(0.5, remaining))

        if process.poll() is None:
            _stop_process(process)
        else:
            log_warn(
                f"hcxdumptool exited by itself "
                f"(code {process.returncode}) before the timeout."
            )
    except KeyboardInterrupt:
        interrupted = True
        log_warn("Received Ctrl+C - interrupting capture and restoring network...")
    except BaseException:
        if capture_audit_started:
            audit_log("capture_done", iface=iface, rc=1, size=0)
        raise
    finally:
        # SIGTERM during cleanup must not interrupt restoration.
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        try:
            # Order matters: stop the process first, then restore the network.
            if process is not None:
                try:
                    _stop_process(process)
                except Exception as exc:
                    recovery_ok = False
                    log_warn(f"Failed to stop hcxdumptool cleanly: {exc}")
                if process.poll() is None:
                    recovery_ok = False
                if reader is not None:
                    try:
                        reader.join(timeout=3)
                    except Exception as exc:
                        log_warn(f"Failed to join output reader: {exc}")
                try:
                    if process.stdout is not None:
                        process.stdout.close()
                except OSError:
                    pass
            if mac_changed and original_mac:
                try:
                    down_result = run_command(
                        ["ip", "link", "set", "dev", iface, "down"], check=False
                    )
                    address_result = run_command(
                        ["ip", "link", "set", "dev", iface, "address",
                         original_mac],
                        check=False,
                    )
                    up_result = run_command(
                        ["ip", "link", "set", "dev", iface, "up"], check=False
                    )
                    if (down_result.returncode != 0
                            or address_result.returncode != 0
                            or up_result.returncode != 0):
                        recovery_ok = False
                        log_warn(
                            f"Failed to restore MAC {original_mac} on {iface}."
                        )
                    else:
                        log_ok(f"Restored MAC of {iface} to {original_mac}.")
                        try:
                            mac_state_file.unlink()
                        except OSError as exc:
                            log_warn(
                                f"Failed to remove {mac_state_file}: {exc}"
                            )
                except Exception as exc:
                    recovery_ok = False
                    log_warn(f"Failed to restore MAC {original_mac} on {iface}: {exc}")
            for temp_path in temp_files:
                try:
                    os.unlink(temp_path)
                except OSError as exc:
                    log_warn(f"Failed to remove temporary file {temp_path}: {exc}")
            if stopped_services:
                try:
                    if not start_network_services(stopped_services):
                        recovery_ok = False
                except Exception as exc:
                    recovery_ok = False
                    log_warn(
                        "Failed to restore network services "
                        f"{', '.join(stopped_services)}: {exc}"
                    )
            if recovery_ok:
                clear_recovery_state()
        finally:
            signal.signal(signal.SIGTERM, prev_handler)

    if interrupted:
        log_warn("Capture interrupted by the user.")
        audit_log("capture_done", iface=iface, rc=130, size=0)
        return 130

    if not output.is_file() or output.is_symlink():
        if capture_audit_started:
            audit_log("capture_done", iface=iface, rc=1, size=0)
        raise AuditError(
            f"hcxdumptool did not create a regular file {output}. "
            "Check the output above: the adapter may not support monitor "
            "mode or may be busy."
        )
    size = output.stat().st_size
    if size == 0:
        if capture_audit_started:
            audit_log("capture_done", iface=iface, rc=1, size=0)
        raise AuditError(
            f"File {output} is empty. Probably no packets during capture."
        )
    os.chmod(output, 0o600)
    audit_log("capture_done", iface=iface, rc=0, size=size)

    log_ok(f"Capture saved: {output} ({size} bytes).")
    log_info(
        "Next, run the conversion:\n"
        f"    sudo {cli_invocation()} convert --input {output} "
        f"--output {output.with_suffix('.hc22000')}"
    )
    return 0


# Conversion (hcxpcapngtool)


def _extract_count(text: str, pattern: str) -> Optional[int]:
    """Find a number by regular expression (case-insensitive)."""
    match = re.search(pattern, text, re.IGNORECASE)
    if not match:
        return None
    try:
        return int(match.group(1))
    except (ValueError, IndexError):
        return None


def count_hashes_in_file(path: Path) -> Tuple[int, int]:
    """Return (PMKID, EAPOL) counts of WPA*01*/WPA*02* lines."""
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
        log_warn(f"Failed to read {path}: {exc}")
    return pmkid, eapol


def cmd_convert(args: argparse.Namespace) -> int:
    """Convert pcapng to hashcat 22000 via hcxpcapngtool."""
    hcxhashtool_path: Optional[str] = None
    input_path = Path(args.input).expanduser()

    if not input_path.is_file():
        raise AuditError(f"Input file not found: {input_path}")
    if input_path.stat().st_size == 0:
        raise AuditError(f"Input file is empty: {input_path}")

    session_dir = find_session_dir(input_path)
    explicit_output = getattr(args, "output", None)
    if explicit_output is not None:
        output_path = Path(str(explicit_output)).expanduser()
    elif session_dir is not None:
        output_path = session_dir / "capture.hc22000"
    else:
        raise AuditError(
            "Output file not specified. Use --output or convert a file from "
            "sessions/<date>_<ssid>_<bssid>/."
        )

    if not output_path.parent.exists():
        raise AuditError(f"Output directory does not exist: {output_path.parent}")
    if output_path.exists() or output_path.is_symlink():
        raise AuditError(
            f"File already exists: {output_path}. Delete it or choose another "
            "name (for example, with a timestamp)."
        )

    log_info(f"Converting {input_path} -> {output_path} ...")
    result = run_command(
        [TOOL_PATHS["hcxpcapngtool"], "-o", str(output_path), str(input_path)],
        check=False,
    )
    combined = "\n".join(part for part in (result.stdout, result.stderr) if part)

    # Print only meaningful lines to avoid cluttering the output.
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
        log_error("hcxpcapngtool produced no diagnostics, code "
                  f"{result.returncode}.")

    if result.returncode != 0:
        log_warn(f"hcxpcapngtool exited with code {result.returncode}.")

    if not output_path.is_file() or output_path.is_symlink():
        raise AuditError(
            f"hcxpcapngtool did not create a regular file {output_path}. "
            "Check that the input pcapng contains a handshake/PMKID."
        )
    size = output_path.stat().st_size
    if size == 0:
        raise AuditError(
            f"File {output_path} is empty - no handshake/PMKID "
            "found in the pcapng."
        )

    if args.authorized_only:
        if shutil.which("hcxhashtool") is None:
            log_warn("hcxhashtool not found; --authorized-only skipped")
        else:
            hcxhashtool_path = resolve_tool("hcxhashtool")
            temp_dir = tempfile.mkdtemp(
                prefix=f"{output_path.name}.authorized-",
                dir=str(output_path.parent),
            )
            temp_path = Path(temp_dir) / "authorized.hc22000"
            log_info("Filtering authorized EAPOL pairs via hcxhashtool ...")
            filter_result = run_command(
                [
                    hcxhashtool_path, "-i", str(output_path),
                    "--authorized", "-o", str(temp_path),
                ],
                check=False,
            )
            if (filter_result.returncode == 0
                    and temp_path.is_file()
                    and not temp_path.is_symlink()
                    and temp_path.stat().st_size > 0):
                os.replace(temp_path, output_path)
                os.chmod(output_path, 0o600)
                shutil.rmtree(temp_dir, ignore_errors=True)
                size = output_path.stat().st_size
                log_ok(f"Filtered to authorized EAPOL pairs: {output_path}")
            else:
                shutil.rmtree(temp_dir, ignore_errors=True)
                details = (
                    filter_result.stderr or filter_result.stdout or ""
                ).strip()
                log_warn(
                    "hcxhashtool --authorized failed or produced an empty "
                    "file; keeping the unfiltered output"
                    + (f": {details}" if details else ".")
                )

    os.chmod(output_path, 0o600)
    pmkid_total, eapol_total = count_hashes_in_file(output_path)
    tool_pmkid = _extract_count(combined, r"PMKID[^\n]*?:\s*(\d+)")
    tool_eapol = _extract_count(combined, r"EAPOL[^\n]*?:\s*(\d+)")

    if tool_pmkid is not None or tool_eapol is not None:
        log_info(
            "hcxpcapngtool report: "
            f"PMKID={tool_pmkid if tool_pmkid is not None else '?'}, "
            f"EAPOL={tool_eapol if tool_eapol is not None else '?'}"
        )

    if session_dir is not None:
        update_session_metadata(
            session_dir,
            {
                "converted": True,
                "hashes_pmkid": pmkid_total,
                "hashes_eapol": eapol_total,
                "converted_output": str(output_path),
            },
        )

    audit_log(
        "convert_done",
        **{
            "in": str(input_path),
            "out": str(output_path),
            "pmkid": pmkid_total,
            "eapol": eapol_total,
        },
    )
    log_ok(f"Done: {output_path} ({size} bytes).")
    log_ok(
        f"Hashes in file: PMKID={pmkid_total}, EAPOL={eapol_total} "
        f"(total {pmkid_total + eapol_total})."
    )
    if pmkid_total + eapol_total == 0:
        log_warn("No WPA* lines in the output file - check the source pcapng.")
        return 1
    log_info(
        "Password check:\n"
        f"    hashcat -m 22000 {output_path} /path/to/wordlist.txt"
    )
    return 0


# Session report export


def _write_text_private(path: Path, text: str) -> None:
    """Write text atomically with mode 0600."""
    if path.exists() and path.is_dir():
        raise AuditError(f"Report output is a directory: {path}")
    if not path.parent.exists():
        raise AuditError(f"Report output directory does not exist: {path.parent}")
    fd, tmp_name = tempfile.mkstemp(
        prefix=path.name + ".", suffix=".tmp", dir=str(path.parent)
    )
    try:
        try:
            os.fchmod(fd, 0o600)
        except OSError:
            pass
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            fd = -1
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_name, str(path))
    except BaseException as exc:
        if fd != -1:
            try:
                os.close(fd)
            except OSError:
                pass
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        if isinstance(exc, OSError):
            raise AuditError(f"Cannot write report {path}: {exc}") from exc
        raise


def _session_has_content(directory: Path) -> bool:
    if (directory / "metadata.json").is_file():
        return True
    if (directory / "capture.log").is_file():
        return True
    if any(directory.glob("capture*.pcapng")):
        return True
    if any(directory.glob("*.hc22000")):
        return True
    return False


def _session_sort_key(directory: Path) -> Tuple[str, str]:
    metadata = read_session_metadata(directory) or {}
    started = metadata.get("timestamp_start")
    return (str(started) if started else "", directory.name)


def _discover_session_dirs(path: Path) -> List[Path]:
    """Resolve a session directory, a session file, or a sessions root."""
    if not path.exists():
        raise AuditError(f"Report path not found: {path}")
    if path.is_file():
        directory = path.parent
        if not _session_has_content(directory):
            raise AuditError(f"Not a session directory: {directory}")
        return [directory]
    if not path.is_dir():
        raise AuditError(f"Report path is not a directory: {path}")
    if _session_has_content(path):
        return [path]

    found = set()
    for pattern in ("metadata.json", "capture.log", "capture*.pcapng", "*.hc22000"):
        for entry in path.rglob(pattern):
            if entry.parent == path or not entry.is_file():
                continue
            found.add(entry.parent)
    if not found:
        raise AuditError(f"No sessions found in: {path}")
    return sorted(found, key=_session_sort_key)


def _fallback_session_target(session_dir: Path) -> Tuple[str, str]:
    match = re.match(
        r"^\d{4}-\d{2}-\d{2}_(.*)_([0-9A-Fa-f]{12})$", session_dir.name
    )
    if not match:
        return "unknown-ssid", ""
    raw_bssid = match.group(2).upper()
    bssid = ":".join(
        raw_bssid[index:index + 2] for index in range(0, len(raw_bssid), 2)
    )
    return match.group(1) or "unknown-ssid", bssid


def _nonnegative_int(value: object) -> int:
    if isinstance(value, int) and not isinstance(value, bool) and value >= 0:
        return value
    return 0


def _build_report_point(session_dir: Path) -> Dict[str, object]:
    metadata = read_session_metadata(session_dir)
    present = metadata is not None
    meta = metadata or {}
    fallback_ssid, fallback_bssid = _fallback_session_target(session_dir)

    capture_files: List[Dict[str, object]] = []
    for path in sorted(session_dir.glob("capture*.pcapng")):
        if path.is_file() and not path.is_symlink():
            capture_files.append(
                {
                    "name": path.name,
                    "path": str(path),
                    "size": path.stat().st_size,
                }
            )

    hash_files: List[Dict[str, object]] = []
    for path in sorted(session_dir.glob("*.hc22000")):
        if path.is_file() and not path.is_symlink():
            pmkid, eapol = count_hashes_in_file(path)
            hash_files.append(
                {
                    "name": path.name,
                    "path": str(path),
                    "size": path.stat().st_size,
                    "hashes_pmkid": pmkid,
                    "hashes_eapol": eapol,
                    "hashes_total": pmkid + eapol,
                }
            )

    if hash_files:
        hashes_pmkid = sum(int(item["hashes_pmkid"]) for item in hash_files)
        hashes_eapol = sum(int(item["hashes_eapol"]) for item in hash_files)
    else:
        hashes_pmkid = _nonnegative_int(meta.get("hashes_pmkid"))
        hashes_eapol = _nonnegative_int(meta.get("hashes_eapol"))

    return {
        "session": session_dir.name,
        "path": str(session_dir),
        "ssid": meta.get("ssid") or fallback_ssid,
        "bssid": meta.get("bssid") or fallback_bssid,
        "vendor": meta.get("vendor") or "unknown",
        "channel": meta.get("channel"),
        "interface": meta.get("interface") or "",
        "timestamp_start": meta.get("timestamp_start"),
        "timestamp_end": meta.get("timestamp_end"),
        "duration_requested": meta.get("duration_requested"),
        "capture_success": bool(meta.get("capture_success", False)),
        "error": meta.get("error"),
        "converted": bool(meta.get("converted", False)) or bool(hash_files),
        "hashes_pmkid": hashes_pmkid,
        "hashes_eapol": hashes_eapol,
        "hashes_total": hashes_pmkid + hashes_eapol,
        "output_file": meta.get("output_file"),
        "converted_output": meta.get("converted_output"),
        "metadata_present": present,
        "capture_files": capture_files,
        "hash_files": hash_files,
    }


def build_session_report(
    source: Path, session_dirs: Sequence[Path]
) -> Dict[str, object]:
    points = [_build_report_point(directory) for directory in session_dirs]
    success = sum(1 for point in points if point["capture_success"])
    converted = sum(1 for point in points if point["converted"])
    total_pmkid = sum(int(point["hashes_pmkid"]) for point in points)
    total_eapol = sum(int(point["hashes_eapol"]) for point in points)
    unique_bssids = {
        str(point["bssid"]).lower()
        for point in points
        if point.get("bssid")
    }
    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "source": str(source),
        "total_points": len(points),
        "unique_bssids": len(unique_bssids),
        "capture_success": success,
        "capture_failed": len(points) - success,
        "converted": converted,
        "total_hashes_pmkid": total_pmkid,
        "total_hashes_eapol": total_eapol,
        "total_hashes": total_pmkid + total_eapol,
        "points": points,
    }


def _md_text(value: object, default: str = "—") -> str:
    if value is None or value == "":
        return default
    return (
        str(value)
        .replace("\r", " ")
        .replace("\n", " ")
    )


def _md_code(value: object) -> str:
    return _md_text(value).replace("`", "'")


def _md_cell(value: object, default: str = "—") -> str:
    return _md_text(value, default).replace("|", "\\|")


def format_session_report_markdown(report: Dict[str, object]) -> str:
    lines = [
        "# rawauth session report",
        "",
        f"- Source: `{_md_code(report['source'])}`",
        f"- Generated: {_md_text(report['generated_at'])}",
        (
            f"- Audited points: {report['total_points']} "
            f"(capture success: {report['capture_success']}, "
            f"failed: {report['capture_failed']})"
        ),
        f"- Unique BSSIDs: {report['unique_bssids']}",
        f"- Converted: {report['converted']}",
        (
            f"- Hashes: PMKID={report['total_hashes_pmkid']}, "
            f"EAPOL={report['total_hashes_eapol']}, "
            f"total={report['total_hashes']}"
        ),
        "",
        "## Points",
        "",
        "| SSID | BSSID | Vendor | Channel | Interface | Capture | PMKID | EAPOL | Total |",
        "| --- | --- | --- | --- | --- | --- | ---: | ---: | ---: |",
    ]
    for point in report["points"]:
        capture = "OK" if point["capture_success"] else "FAILED"
        lines.append(
            "| "
            + " | ".join(
                [
                    _md_cell(point["ssid"]),
                    _md_cell(point["bssid"]),
                    _md_cell(point["vendor"]),
                    _md_cell(point["channel"]),
                    _md_cell(point["interface"]),
                    capture,
                    str(point["hashes_pmkid"]),
                    str(point["hashes_eapol"]),
                    str(point["hashes_total"]),
                ]
            )
            + " |"
        )

    lines.extend(["", "## Details", ""])
    for point in report["points"]:
        lines.append(
            f"### {_md_text(point['ssid'])} ({_md_text(point['bssid'])})"
        )
        lines.append("")
        lines.append(f"- Session: `{_md_code(point['session'])}`")
        lines.append(
            f"- Vendor: {_md_text(point['vendor'])}; "
            f"channel: {_md_cell(point['channel'])}; "
            f"interface: {_md_text(point['interface'])}"
        )
        lines.append(
            f"- Started: {_md_text(point['timestamp_start'])}; "
            f"ended: {_md_text(point['timestamp_end'])}; "
            f"duration requested: {_md_cell(point['duration_requested'])} s"
        )
        if point["capture_success"]:
            lines.append("- Capture: OK")
        else:
            lines.append(
                f"- Capture: FAILED ({_md_text(point['error'], 'unknown error')})"
            )
        lines.append(
            f"- Converted: {'yes' if point['converted'] else 'no'}; "
            f"hashes: PMKID={point['hashes_pmkid']}, "
            f"EAPOL={point['hashes_eapol']}, total={point['hashes_total']}"
        )
        if point["converted_output"]:
            lines.append(
                f"- Converted output: `{_md_code(point['converted_output'])}`"
            )
        capture_files = point["capture_files"]
        if capture_files:
            lines.append(
                "- Capture files: "
                + ", ".join(
                    f"`{_md_code(item['name'])}` ({item['size']} bytes)"
                    for item in capture_files
                )
            )
        else:
            lines.append("- Capture files: —")
        hash_files = point["hash_files"]
        if hash_files:
            lines.append(
                "- Hash files: "
                + ", ".join(
                    f"`{_md_code(item['name'])}` "
                    f"(PMKID={item['hashes_pmkid']}, "
                    f"EAPOL={item['hashes_eapol']}, "
                    f"total={item['hashes_total']})"
                    for item in hash_files
                )
            )
        else:
            lines.append("- Hash files: —")
        if not point["metadata_present"]:
            lines.append("- Metadata: missing (target parsed from directory name)")
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def cmd_report(args: argparse.Namespace) -> int:
    """Export a readable report for a session or a sessions root."""
    source = Path(args.path).expanduser()
    session_dirs = _discover_session_dirs(source)
    report = build_session_report(source, session_dirs)
    report_format = getattr(args, "format", "markdown") or "markdown"
    if report_format == "json":
        text = json.dumps(report, ensure_ascii=False, indent=2) + "\n"
    elif report_format in ("markdown", "md"):
        text = format_session_report_markdown(report)
    else:
        raise AuditError(f"Unsupported report format: {report_format}")

    output = getattr(args, "output", None)
    if output:
        output_path = Path(str(output)).expanduser()
        _write_text_private(output_path, text)
        log_ok(f"Report written: {output_path}")
    else:
        sys.stdout.write(text)
    return 0


# Sessions management: list / prune


def _parse_session_timestamp(value: object) -> Optional[datetime]:
    """Parse an ISO 8601 timestamp into a timezone-aware UTC datetime."""
    if not isinstance(value, str):
        return None
    text = value.strip()
    if not text:
        return None
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _fallback_session_date(session_dir: Path) -> Optional[datetime]:
    """Parse the YYYY-MM-DD prefix of a session directory name as UTC midnight."""
    match = re.match(r"^(\d{4}-\d{2}-\d{2})_", session_dir.name)
    if not match:
        return None
    try:
        day = datetime.strptime(match.group(1), "%Y-%m-%d")
    except ValueError:
        return None
    return day.replace(tzinfo=timezone.utc)


def _resolve_session_started(session_dir: Path) -> Optional[datetime]:
    """Return session start time from metadata, falling back to directory name."""
    metadata = read_session_metadata(session_dir)
    if metadata is not None:
        started = _parse_session_timestamp(metadata.get("timestamp_start"))
        if started is not None:
            return started
    return _fallback_session_date(session_dir)


def _session_size_bytes(directory: Path) -> int:
    """Recursively sum file sizes inside a directory, ignoring symlinks."""
    total = 0
    try:
        for root, _dirs, files in os.walk(str(directory), followlinks=False):
            for name in files:
                entry = Path(root) / name
                try:
                    if entry.is_symlink():
                        continue
                    total += entry.stat().st_size
                except OSError:
                    continue
    except OSError:
        return total
    return total


def _format_size_bytes(size: int) -> str:
    value = float(size)
    for unit in ("B", "KiB", "MiB", "GiB"):
        if value < 1024 or unit == "GiB":
            if unit == "B":
                return f"{int(value)} B"
            return f"{value:.1f} {unit}"
        value /= 1024
    return f"{int(size)} B"


def _print_sessions_table(
    headers: Sequence[str], rows: Sequence[Sequence[str]]
) -> None:
    widths = [len(header) for header in headers]
    for row in rows:
        for index, value in enumerate(row):
            widths[index] = max(widths[index], len(value))

    def format_row(row: Sequence[str]) -> str:
        return "  ".join(
            value.ljust(widths[index]) for index, value in enumerate(row)
        )

    print("  " + format_row(headers))
    print("  " + "  ".join("-" * width for width in widths))
    for row in rows:
        print("  " + format_row(row))


def _collect_session_dirs(root: Path) -> List[Path]:
    if not root.exists():
        raise AuditError(f"Sessions path not found: {root}")
    if not root.is_dir():
        raise AuditError(f"Sessions path is not a directory: {root}")
    try:
        return _discover_session_dirs(root)
    except AuditError as exc:
        if str(exc).startswith("No sessions found in:"):
            return []
        raise


def _path_is_inside_root(directory: Path, root_resolved: Path) -> bool:
    try:
        resolved = directory.resolve()
        resolved.relative_to(root_resolved)
    except (OSError, ValueError):
        return False
    return resolved != root_resolved


def cmd_sessions_list(args: argparse.Namespace) -> int:
    """Show a table of stored sessions without modifying anything."""
    root = Path(str(getattr(args, "path", "sessions"))).expanduser()
    session_dirs = _collect_session_dirs(root)
    now = datetime.now(timezone.utc)
    rows: List[Tuple[str, str, str, str, str, str, str]] = []
    for directory in session_dirs:
        metadata = read_session_metadata(directory)
        meta = metadata or {}
        fallback_ssid, fallback_bssid = _fallback_session_target(directory)
        started = _resolve_session_started(directory)
        date_text = started.strftime("%Y-%m-%d %H:%M") if started else "?"
        ssid = str(meta.get("ssid") or fallback_ssid)
        bssid = str(meta.get("bssid") or fallback_bssid or "?")
        if metadata is None:
            status = "unknown"
        elif bool(meta.get("capture_success", False)):
            status = "OK"
        else:
            status = "FAILED"
        size = _session_size_bytes(directory)
        age_text = (
            f"{(now - started).total_seconds() / 86400:.1f}"
            if started is not None
            else "?"
        )
        rows.append(
            (
                str(directory),
                date_text,
                ssid,
                bssid,
                status,
                _format_size_bytes(size),
                age_text,
            )
        )

    headers = ("DIRECTORY", "DATE", "SSID", "BSSID", "STATUS", "SIZE", "AGE(d)")
    _print_sessions_table(headers, rows)
    log_ok(f"Sessions found: {len(rows)}")
    return 0


def cmd_sessions_prune(args: argparse.Namespace) -> int:
    """Delete sessions older than a threshold with strict safety checks."""
    root = Path(str(getattr(args, "path", "sessions"))).expanduser()
    older_than_value = getattr(args, "older_than", None)
    if isinstance(older_than_value, str):
        older_than_days = parse_older_than(older_than_value)
    else:
        older_than_days = int(older_than_value)
        if older_than_days <= 0:
            raise AuditError("--older-than value must be greater than zero")
    dry_run = bool(getattr(args, "dry_run", False))
    assume_yes = bool(getattr(args, "yes", False))

    session_dirs = _collect_session_dirs(root)
    root_resolved = root.resolve()
    now = datetime.now(timezone.utc)
    candidates: List[Dict[str, object]] = []

    for directory in session_dirs:
        started = _resolve_session_started(directory)
        if started is None:
            log_warn(
                f"Skipping session with unparseable or missing date: {directory}"
            )
            continue
        age_days = (now - started).total_seconds() / 86400
        if age_days <= older_than_days:
            continue
        if not _session_has_content(directory):
            log_warn(f"Skipping non-session directory: {directory}")
            continue
        if not _path_is_inside_root(directory, root_resolved):
            log_warn(
                f"Skipping session outside sessions root: {directory}"
            )
            continue
        candidates.append(
            {
                "dir": directory,
                "started": started,
                "age_days": age_days,
                "size": _session_size_bytes(directory),
            }
        )

    if not candidates:
        log_ok(
            f"No sessions older than {older_than_days}d in: {root}"
        )
        return 0

    rows = [
        (
            str(item["dir"]),
            item["started"].strftime("%Y-%m-%d %H:%M UTC"),
            f"{item['age_days']:.1f}",
            _format_size_bytes(int(item["size"])),
        )
        for item in candidates
    ]
    _print_sessions_table(("PATH", "DATE", "AGE(d)", "SIZE"), rows)

    if dry_run:
        log_info(
            f"Dry run: {len(candidates)} session(s) would be deleted "
            f"(older than {older_than_days}d); nothing removed."
        )
        return 0

    if not assume_yes:
        if not _stdin_is_interactive():
            raise AuditError(
                "Refusing to delete sessions non-interactively: "
                "use --yes for non-interactive confirmation"
            )
        try:
            answer = input(
                f"Delete {len(candidates)} session(s) older than "
                f"{older_than_days}d? Type 'yes' to confirm: "
            )
        except EOFError as exc:
            raise AuditError(
                "Refusing to delete sessions without confirmation: "
                "use --yes for non-interactive confirmation"
            ) from exc
        if answer.strip().lower() not in ("yes", "y"):
            log_info("Prune cancelled; no sessions deleted.")
            return 0

    deleted = 0
    for item in candidates:
        directory = item["dir"]
        age_days = float(item["age_days"])
        if not _path_is_inside_root(directory, root_resolved):
            log_warn(f"Skipping session outside sessions root: {directory}")
            continue
        if not _session_has_content(directory):
            log_warn(f"Skipping non-session directory: {directory}")
            continue
        if directory.is_symlink():
            log_warn(f"Skipping symlink session path: {directory}")
            continue
        try:
            shutil.rmtree(str(directory))
        except OSError as exc:
            log_error(f"Failed to delete session {directory}: {exc}")
            continue
        audit_log(
            "session_prune",
            session=directory.name,
            path=str(directory),
            age_days=round(age_days, 2),
            reason="prune",
        )
        log_ok(f"Deleted session: {directory}")
        deleted += 1
    log_ok(f"Sessions deleted: {deleted}")
    return 0


def _stdin_is_interactive() -> bool:
    try:
        return bool(sys.stdin.isatty())
    except (AttributeError, OSError, ValueError):
        return False


# Subcommands: info / scan / ip


def cmd_info(args: argparse.Namespace) -> int:
    """Show the adapter model and Wi-Fi interface states."""
    try:
        recover_runtime_state()
    except Exception as exc:
        log_warn(f"Automatic recovery failed: {exc}")
    log_info("Collecting adapter and interface information...")
    interfaces = get_wifi_interfaces()
    if not interfaces:
        raise AuditError(
            "Wi-Fi interfaces not found. Check that the adapter is connected, "
            "the driver is loaded and Wi-Fi is not disabled via rfkill."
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
        print(f"[+] Interface: {name}")
        print(f"    State     : {state} (connection: {connection})")
        print(f"    Type      : {entry.get('type', '?')}")
        print(f"    MAC       : {mac}")
        print(f"    Channel   : {entry.get('channel', '?')}")
        print(f"    Model     : {adapter['model']}")
        print(f"    Driver    : {adapter['driver']}")
        print(f"    Bus       : {adapter['bus']}")
        if adapter["ids"]:
            print(f"    ID        : {adapter['ids']}")

    log_ok(f"Wi-Fi interfaces found: {len(interfaces)}")
    return 0


def cmd_scan(args: argparse.Namespace) -> int:
    """Scan the air and show a table of networks."""
    try:
        recover_runtime_state()
    except Exception as exc:
        log_warn(f"Automatic recovery failed: {exc}")
    log_info("Scanning the air via NetworkManager (this may take a few seconds)...")
    networks = scan_networks(rescan=True)

    interface_names = [entry["iface"] for entry in get_wifi_interfaces()]
    if interface_names:
        log_info("Wi-Fi interfaces: " + ", ".join(interface_names))

    if not networks:
        log_warn("No networks found. Check that Wi-Fi is enabled: nmcli radio wifi on")
        return 0

    print()
    print_network_table(networks)
    print()
    log_ok(f"Networks found: {len(networks)}")
    return 0


def cmd_ip(args: argparse.Namespace) -> int:
    """Show the interface IPv4 address and the gateway IP address."""
    try:
        recover_runtime_state()
    except Exception as exc:
        log_warn(f"Automatic recovery failed: {exc}")
    iface = args.interface
    if iface is not None:
        validate_iface_name(iface)
    if iface is None:
        default_iface = get_default_route_interface()
        if default_iface and is_wireless_interface(default_iface):
            validate_iface_name(default_iface)
            iface = default_iface
            log_info(f"Using the default route interface: {iface}")
        else:
            iface = pick_interface(None)

    if not (Path("/sys/class/net") / iface).exists():
        raise AuditError(f"Interface not found: {iface}")

    log_info(f"Getting IP addresses for {iface} ...")
    addresses, gateway = get_ip_info(iface)

    states = get_nmcli_device_states()
    state = states.get(iface, {}).get("state", "?")
    mac = read_sysfs_text(Path("/sys/class/net") / iface / "address") or "?"

    print()
    print(f"[+] Interface : {iface}")
    print(f"    State     : {state}")
    print(f"    MAC       : {mac}")
    if addresses:
        for address in addresses:
            print(f"    IPv4      : {address}")
    else:
        log_warn("The interface has no IPv4 address (it may not be connected).")
    if gateway:
        print(f"    Gateway   : {gateway}")
    else:
        log_warn("Could not determine the default gateway IP address.")
    return 0


# CLI


def positive_int(value: str) -> int:
    try:
        number = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"expected an integer, got {value!r}") from exc
    if number <= 0:
        raise argparse.ArgumentTypeError("value must be greater than zero")
    return number


def parse_older_than(value: str) -> int:
    """Parse an --older-than value in days, e.g. 30d, into an int."""
    if not isinstance(value, str) or not re.fullmatch(r"\d+d", value):
        raise argparse.ArgumentTypeError(
            f"expected <days>d, for example 30d, got {value!r}"
        )
    days = int(value[:-1])
    if days <= 0:
        raise argparse.ArgumentTypeError("value must be greater than zero")
    return days


def build_parser() -> argparse.ArgumentParser:
    """Create the argparse parser with all subcommands."""
    parser = argparse.ArgumentParser(
        prog="main.py",
        description="Wi-Fi network audit: adapter info, scanning, "
                    "IP, handshake/PMKID capture and conversion to hashcat 22000.",
        epilog="Use only on your own networks or with written permission.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    info_parser = subparsers.add_parser(
        "info", help="show the Wi-Fi adapter model and interfaces"
    )
    info_parser.set_defaults(func=cmd_info)

    scan_parser = subparsers.add_parser(
        "scan", help="scan the air and show the network list"
    )
    scan_parser.set_defaults(func=cmd_scan)

    recover_parser = subparsers.add_parser(
        "recover", help="restore Wi-Fi services and MAC after interrupted capture"
    )
    recover_parser.set_defaults(func=cmd_recover)

    ip_parser = subparsers.add_parser(
        "ip", help="show the interface and gateway IP address"
    )
    ip_parser.add_argument(
        "--interface", "-i", metavar="IFACE",
        help="Wi-Fi interface (default - default route or first Wi-Fi)"
    )
    ip_parser.set_defaults(func=cmd_ip)

    capture_parser = subparsers.add_parser(
        "capture", help="capture a WPA handshake / PMKID via hcxdumptool"
    )
    capture_parser.add_argument(
        "--interface", "-i", metavar="IFACE",
        help="Wi-Fi interface (default - first found)"
    )
    capture_parser.add_argument(
        "--bssid", "-b", metavar="MAC",
        help="target access point BSSID (AA:BB:CC:DD:EE:FF)"
    )
    capture_parser.add_argument(
        "--channel", "-c", type=int, metavar="N",
        help="channel (the 6a/36b band for hcxdumptool 7+ is added "
             "automatically; if not set and --use-cached-channel is given - "
             "taken from the nmcli cache; otherwise all channels are scanned)"
    )
    capture_parser.add_argument(
        "--output", "-o", metavar="FILE", default=None,
        help="output pcapng (default capture.pcapng or "
             "sessions/<date>_<ssid>_<bssid>/capture.pcapng with --session)"
    )
    capture_parser.add_argument(
        "--session", action="store_true",
        help="create ./sessions/<date>_<ssid>_<bssid>/ with log and metadata"
    )
    capture_parser.add_argument(
        "--duration", "-d", type=positive_int, metavar="SEC", default=60,
        help="capture duration in seconds (default 60)"
    )
    capture_parser.add_argument(
        "--dry-run", action="store_true",
        help="show the hcxdumptool command and exit without stopping services"
    )
    capture_parser.add_argument(
        "--use-cached-channel", action="store_true",
        help="pin the nmcli cached channel when --channel is omitted"
    )
    capture_parser.add_argument(
        "--random-mac", action="store_true",
        help="randomize interface MAC before capture and restore after"
    )
    capture_parser.add_argument(
        "--force", action="store_true",
        help="proceed despite a known incompatible adapter driver (logs a warning)"
    )
    capture_parser.add_argument(
        "--skip-adapter-check", action="store_true",
        help="skip the adapter driver compatibility check entirely"
    )
    capture_parser.set_defaults(func=cmd_capture)

    convert_parser = subparsers.add_parser(
        "convert", help="convert pcapng to hashcat 22000"
    )
    convert_parser.add_argument(
        "--input", "-i", metavar="FILE.pcapng", required=True,
        help="input pcapng from hcxdumptool"
    )
    convert_parser.add_argument(
        "--output", "-o", metavar="FILE.hc22000", default=None,
        help="output hashcat 22000 file (for sessions/* input defaults to "
             "<session>/capture.hc22000)"
    )
    convert_parser.add_argument(
        "--authorized-only", action="store_true",
        help="filter the output to authorized EAPOL pairs only "
             "(via hcxhashtool --authorized)"
    )
    convert_parser.set_defaults(func=cmd_convert)

    report_parser = subparsers.add_parser(
        "report", help="export a readable report for audited session points"
    )
    report_parser.add_argument(
        "path", nargs="?", default="sessions", metavar="PATH",
        help="session directory or sessions root (default: sessions)"
    )
    report_parser.add_argument(
        "--format", "-f", choices=("markdown", "json"), default="markdown",
        help="report format: markdown (default) or json"
    )
    report_parser.add_argument(
        "--output", "-o", metavar="FILE", default=None,
        help="write report to FILE instead of stdout"
    )
    report_parser.set_defaults(func=cmd_report)

    sessions_parser = subparsers.add_parser(
        "sessions", help="list and prune stored audit sessions"
    )
    sessions_subparsers = sessions_parser.add_subparsers(
        dest="sessions_command", required=True
    )

    sessions_list_parser = sessions_subparsers.add_parser(
        "list", help="show stored sessions with size and age"
    )
    sessions_list_parser.add_argument(
        "path", nargs="?", default="sessions", metavar="PATH",
        help="sessions root (default: sessions)"
    )
    sessions_list_parser.set_defaults(func=cmd_sessions_list)

    sessions_prune_parser = sessions_subparsers.add_parser(
        "prune", help="delete stored sessions older than --older-than"
    )
    sessions_prune_parser.add_argument(
        "path", nargs="?", default="sessions", metavar="PATH",
        help="sessions root (default: sessions)"
    )
    sessions_prune_parser.add_argument(
        "--older-than", required=True, type=parse_older_than, metavar="ND",
        help="minimum session age in days, e.g. 30d"
    )
    sessions_prune_parser.add_argument(
        "--dry-run", action="store_true",
        help="show sessions that would be deleted without deleting anything"
    )
    sessions_prune_parser.add_argument(
        "--yes", action="store_true",
        help="confirm deletion without an interactive prompt"
    )
    sessions_prune_parser.set_defaults(func=cmd_sessions_prune)

    return parser


def main(argv: Optional[List[str]] = None) -> int:
    """Entry point: parse arguments, check the environment, run the command."""
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")

    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        command = getattr(args, "command", None)
        if command not in ("report", "sessions"):
            require_root()
        if command not in ("recover", "report", "sessions"):
            check_prerequisites()
        return int(args.func(args))
    except AuditError as exc:
        log_error(str(exc))
        return 1
    except KeyboardInterrupt:
        log_warn("Operation interrupted by the user (Ctrl+C).")
        return 130
    except Exception as exc:  # noqa: BLE001
        log_error(f"Unexpected error: {exc}")
        return 1


if __name__ == "__main__":
    sys.exit(main())
