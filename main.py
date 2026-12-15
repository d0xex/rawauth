#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Wi-Fi security audit CLI for Linux.

===========================================================================
  WARNING
  Use this tool ONLY on your own networks or on networks for which you
  have WRITTEN permission from the owner. Capturing a WPA handshake /
  PMKID without permission may violate the laws of your country. The
  author is not responsible for any misuse.
===========================================================================

The tool is a wrapper around system utilities:
  * nmcli / iw          - interfaces, air scanning, IP addresses;
  * lspci / lsusb       - Wi-Fi adapter model detection;
  * hcxdumptool         - WPA handshake / PMKID capture (pcapng);
  * hcxpcapngtool       - pcapng to hashcat 22000 conversion.

Assumes:
  * hcxdumptool >= 6.3.0: both syntax branches are supported -
    6.3.x (--filterlist_ap/--filtermode) and 7.x/8.x (--bpfc/--bpf,
    channel with a band suffix 6a/36b); the version is detected by code;
  * hcxtools   >= 6.3.0 (hcxpcapngtool);
  * NetworkManager + systemd (to temporarily stop services during
    capture).

Run as root only (or via sudo):
    sudo python3 main.py info
    sudo python3 main.py scan
    sudo python3 main.py ip
    sudo python3 main.py capture --interface wlan0 --bssid AA:BB:CC:DD:EE:FF \
        --channel 6 --output capture.pcapng --duration 60
    sudo python3 main.py convert --input capture.pcapng --output capture.hc22000

Standard library only, Python 3.8+.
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
# Constants
# ---------------------------------------------------------------------------

# Utilities checked on every run (spec requirement).
# Format: (command name, package name for the hint).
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

# Type describing a single network obtained during scanning.
Network = Dict[str, object]

# ---------------------------------------------------------------------------
# Logging and errors
# ---------------------------------------------------------------------------


class AuditError(Exception):
    """Audit execution error to show to the user."""


def log_info(message: str) -> None:
    """Print an informational message with the [*] prefix."""
    print(f"[*] {message}", flush=True)


def log_ok(message: str) -> None:
    """Print a success message with the [+] prefix."""
    print(f"[+] {message}", flush=True)


def log_warn(message: str) -> None:
    """Print a warning with the [!] prefix to stderr."""
    print(f"[!] {message}", file=sys.stderr, flush=True)


def log_error(message: str) -> None:
    """Print an error message with the [-] prefix to stderr."""
    print(f"[-] {message}", file=sys.stderr, flush=True)


def cli_invocation() -> str:
    """Command for hints: rawauth when installed, otherwise python3 main.py."""
    name = Path(sys.argv[0]).name
    if name == "rawauth":
        return "rawauth"
    return f"python3 {name}"


# ---------------------------------------------------------------------------
# subprocess wrapper
# ---------------------------------------------------------------------------


def run_command(
    cmd: Sequence[str],
    check: bool = True,
    timeout: Optional[int] = None,
) -> subprocess.CompletedProcess:
    """
    Run an external command without a shell and return CompletedProcess.

    :param cmd: list of command arguments (shell=True is not used).
    :param check: if True, a non-zero returncode raises AuditError.
    :param timeout: timeout in seconds (None - no timeout).
    :raises AuditError: if the command is not found, fails, or misses
        the timeout.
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


def check_prerequisites() -> None:
    """Check that all required utilities are present via shutil.which."""
    missing: List[Tuple[str, str]] = []
    for tool, package in REQUIRED_TOOLS:
        if shutil.which(tool) is None:
            missing.append((tool, package))

    if missing:
        log_error("Required utilities not found:")
        for tool, package in missing:
            print(f"      - {tool:<16} (package: {package})", file=sys.stderr)
        raise AuditError("Install the missing utilities and try again.")

    log_ok("All required utilities found: "
           + ", ".join(tool for tool, _ in REQUIRED_TOOLS))


# ---------------------------------------------------------------------------
# nmcli parsing
# ---------------------------------------------------------------------------


def split_nmcli_line(line: str) -> List[str]:
    """
    Split a line of nmcli terse output by colons, respecting escaping.

    nmcli in -t mode escapes ':' and '\\' with a backslash. For example,
    BSSID is printed as ``AA\\:BB\\:CC\\:DD\\:EE\\:FF``. The function
    correctly removes escaping and does not split such fields.

    :param line: one line of ``nmcli -t`` output.
    :return: list of fields without escaping backslashes.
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
    """
    Get device states from NetworkManager.

    :return: ``device -> {"type": ..., "state": ..., "connection": ...}`` dict.
        If nmcli is unavailable or fails, an empty dict is returned (the
        reason is logged).
    """
    result = run_command(
        ["nmcli", "-t", "-f", "DEVICE,TYPE,STATE,CONNECTION", "device", "status"],
        check=False,
    )
    states: Dict[str, Dict[str, str]] = {}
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


# ---------------------------------------------------------------------------
# Wi-Fi interfaces
# ---------------------------------------------------------------------------


def parse_iw_dev(output: str) -> List[Dict[str, str]]:
    """
    Parse ``iw dev`` output.

    :param output: stdout of the ``iw dev`` command.
    :return: list of dicts with iface, type, mac, channel keys.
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
    """Check via sysfs whether the interface is wireless."""
    base = Path("/sys/class/net") / iface
    return (base / "wireless").exists() or (base / "phy80211").exists()


def get_wifi_interfaces() -> List[Dict[str, str]]:
    """
    Get the list of Wi-Fi interfaces.

    The primary source is ``iw dev``; on failure sysfs is used
    (``/sys/class/net/*/wireless`` or ``phy80211``), then nmcli.

    :return: list of dicts with iface, type, mac, channel keys.
    """
    result = run_command(["iw", "dev"], check=False)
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
    Pick a Wi-Fi interface: user-specified or the first found.

    :param preferred: interface name from arguments (may be None).
    :raises AuditError: if the interface does not exist or no wireless
        interface is found.
    """
    if preferred:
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


# ---------------------------------------------------------------------------
# Adapter model detection
# ---------------------------------------------------------------------------


def read_sysfs_text(path: Path) -> str:
    """Read a small sysfs file, return an empty string on error."""
    try:
        return path.read_text(encoding="utf-8", errors="replace").strip()
    except OSError:
        return ""


def _driver_name(device_dir: Path) -> str:
    """Get the driver name from the device/driver sysfs link."""
    driver_link = device_dir / "driver"
    try:
        if driver_link.exists():
            return driver_link.resolve().name
    except OSError:
        pass
    return "unknown"


def get_adapter_info(iface: str) -> Dict[str, str]:
    """
    Detect the model, driver and bus of the Wi-Fi adapter.

    For PCI devices ``lspci -nnk -s <slot>`` is used, for USB -
    sysfs data and ``lsusb -s <bus>:<dev>``.

    :param iface: network interface name (for example, wlan0).
    :return: dict with iface, model, driver, bus, ids keys.
    """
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
    # Walk up from the interface directory (1-3:1.0) to the device
    # directory (1-3) containing idVendor / idProduct / busnum / devnum.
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

        # sysfs gives basic strings, lsusb gives a human-readable name from usb.ids.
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

    # --- Other (SDIO, virtio, etc.) -------------------------------------
    if "usb" in device_dir.parts:
        info["bus"] = "USB (model not detected)"
    return info


# ---------------------------------------------------------------------------
# Network scanning
# ---------------------------------------------------------------------------


def scan_networks(rescan: bool = True) -> List[Network]:
    """
    Scan the air via nmcli and return a list of networks.

    :param rescan: request a fresh scan (--rescan yes).
    :return: list of dicts with ssid, bssid, channel, signal,
        security keys; sorted by descending signal.
    :raises AuditError: if nmcli could not get the network list.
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
            "Failed to rescan via nmcli, using the NetworkManager "
            "cache."
        )
        result = run_command(cmd[:-2], check=False)
    if result.returncode != 0:
        hint = ""
        stderr_lower = (result.stderr or "").lower()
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
            }
        )

    networks.sort(key=lambda item: int(item["signal"]), reverse=True)
    return networks


def print_network_table(networks: List[Network]) -> None:
    """Print the list of networks as a neat table."""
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
    Find the AP channel and frequency by BSSID in the nmcli cache.

    No new scan is started: the already collected NetworkManager
    cache is used (so the function must be called BEFORE stopping NM).

    :param bssid: normalized MAC in AA:BB:CC:DD:EE:FF form.
    :return: (channel, frequency in MHz); None for unknown values.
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
# Interface and gateway IP addresses
# ---------------------------------------------------------------------------


def get_ip_info(iface: str) -> Tuple[List[str], str]:
    """
    Get the IPv4 addresses of the interface and the gateway address.

    nmcli is used first; if it is unavailable/not configured -
    fallback to ``ip addr`` and ``ip route``.

    :param iface: interface name.
    :return: (list of addresses like "192.168.1.5/24", gateway or "").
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
# Service management during capture
# ---------------------------------------------------------------------------


def _is_service_active(service: str) -> bool:
    """Check whether a systemd service is active."""
    result = run_command(["systemctl", "is-active", service], check=False)
    return result.stdout.strip() == "active"


def stop_network_services() -> List[str]:
    """
    Stop NetworkManager and wpa_supplicant to free the adapter.

    :return: list of services that were actually stopped
        (these are the ones to start back).
    """
    stopped: List[str] = []

    for service in (SERVICE_NETWORK_MANAGER, SERVICE_WPA_SUPPLICANT):
        if not _is_service_active(service):
            log_info(f"Service {service} is not active - skipping stop.")
            continue

        log_info(f"Stopping {service} ...")
        result = run_command(["systemctl", "stop", service], check=False)
        if result.returncode != 0:
            details = (result.stderr or result.stdout).strip()
            log_error(f"Failed to stop {service}: {details or 'unknown error'}")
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


def start_network_services(services: Sequence[str]) -> None:
    """
    Start back the services stopped before capture.

    :param services: list of service names (in stop order).
    """
    if not services:
        return

    log_info("Restoring network services...")
    for service in reversed(list(services)):
        result = run_command(["systemctl", "start", service], check=False)
        if result.returncode != 0:
            details = (result.stderr or result.stdout).strip()
            log_error(f"Failed to start {service}: {details or 'unknown error'}")
        else:
            log_ok(f"Service {service} started.")

    # Give NetworkManager time to bring up the connection and check the state.
    time.sleep(2)
    for service in services:
        if _is_service_active(service):
            log_ok(f"{service}: active")
        else:
            log_warn(f"{service} did not reach the active state - check "
                     f"manually: systemctl status {service}")


# ---------------------------------------------------------------------------
# Capture (hcxdumptool)
# ---------------------------------------------------------------------------


def get_hcxdumptool_capabilities() -> Tuple[int, str]:
    """
    Detect the hcxdumptool major version and get the help text.

    The version matters because the syntax differs greatly:
      * 6.3.x: ``--filterlist_ap`` + ``--filtermode=2``, channel ``-c 6``;
      * 7.x:   filtering via ``--bpfc``/``--bpf``, channel ``-c 6a``/``36b``.

    :return: (major_version, help_text). major_version == 0 if the version
        could not be determined.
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
    Format the channel for the ``-c`` flag based on the hcxdumptool version.

    hcxdumptool 7.x requires a band suffix: ``6a`` (2.4 GHz),
    ``36b`` (5 GHz), ``5c`` (6 GHz), ``2d`` (60 GHz). Without a suffix
    version 7.x does not recognize the channel. Version 6.x takes a number.

    :param channel: channel number.
    :param frequency_mhz: frequency from nmcli (if known) - helps
        determine the band for 6 GHz unambiguously.
    :param major: hcxdumptool major version.
    :return: string for ``-c``.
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
        # Heuristic if the frequency is unknown (6 GHz channels overlap
        # in numbers with 2.4/5 GHz, so an inaccuracy is possible).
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
    Prepare the hcxdumptool BSSID filter for the current tool version.

    * hcxdumptool 6.3.x: ``--filterlist_ap`` is used with a file in
      hashcat-compatible format (12 hex chars without separators) and
      ``--filtermode=2`` (target list; mode 1 is a protection list).
    * hcxdumptool 7.x: ``--filterlist_ap`` was removed. The filter is
      compiled by hcxdumptool itself: ``--bpfc="wlan addr3 AABBCCDDEEFF"``,
      the result is saved to a file and passed via ``--bpf=<file>``. This
      works if hcxdumptool is built with libpcap (``--bpfc`` is in the help).

    :param bssid: normalized MAC AA:BB:CC:DD:EE:FF.
    :param help_text: output of ``hcxdumptool -h``.
    :param major: hcxdumptool major version.
    :param temp_files: list of temporary files for later cleanup
        (the function appends created files to it).
    :return: extra command line arguments for hcxdumptool.
    :raises AuditError: if BSSID filtering is not possible.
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
        log_info(f"hcxdumptool 6.x filter: BSSID {bssid} -> {filter_path}")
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
    """
    Normalize a MAC address to aa:bb:cc:dd:ee:ff form.

    Accepts colons, hyphens, dots or 12 hex characters in a row.

    :raises AuditError: if there are not 12 hex chars after cleaning.
    """
    cleaned = re.sub(r"[^0-9a-fA-F]", "", value)
    if len(cleaned) != 12:
        raise AuditError(
            f"Invalid BSSID: {value!r}. Expected a MAC like AA:BB:CC:DD:EE:FF."
        )
    return ":".join(cleaned[index:index + 2] for index in range(0, 12, 2)).lower()


def _stop_process(process: subprocess.Popen, grace: int = 10) -> None:
    """
    Stop the child process gracefully: SIGINT, wait, then SIGKILL.

    :param process: the running hcxdumptool process.
    :param grace: how many seconds to wait for exit after SIGINT.
    """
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
    """Reader thread: prints hcxdumptool stdout line by line with an indent."""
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


def cmd_capture(args: argparse.Namespace) -> int:
    """
    Capture a WPA handshake / PMKID from the selected network via hcxdumptool.

    Two syntax branches are supported (detected automatically from
    ``hcxdumptool --version`` and ``hcxdumptool -h`` output):

    * hcxdumptool 6.3.x:
        - ``--filterlist_ap=<file>`` - a file with a list of AP MACs
          in hashcat-compatible format: 12 hex chars without separators,
          one per line (the format differs in versions < 6.3.0);
        - ``--filtermode=2`` - use the list as a TARGET list
          (mode 1 = protection list, i.e. "ignore these APs");
        - channel: ``-c 6``.
    * hcxdumptool 7.x/8.x:
        - ``--filterlist_ap`` and ``--filtermode`` were removed; the filter
          is set as ``--bpfc="wlan addr3 <MAC>"`` (libpcap compilation) and
          ``--bpf=<file>`` with a ready BPF;
        - the channel requires a band suffix: ``6a`` (2.4 GHz), ``36b``
          (5 GHz), ``5c`` (6 GHz), ``2d`` (60 GHz).

    :param args: capture argparse arguments.
    :return: process return code.
    """
    if shutil.which("systemctl") is None:
        raise AuditError(
            "systemctl not found. capture requires a systemd-based system."
        )

    iface = pick_interface(args.interface)
    if not is_wireless_interface(iface):
        raise AuditError(f"Interface {iface} is not a Wi-Fi interface.")

    bssid: Optional[str] = normalize_bssid(args.bssid) if args.bssid else None
    channel: Optional[int] = args.channel
    if channel is not None and not 1 <= channel <= 233:
        raise AuditError(f"Invalid channel: {channel} (allowed 1..233).")

    output = Path(args.output).expanduser()
    if output.exists() and not args.dry_run:
        raise AuditError(
            f"File already exists: {output}. Delete it or choose another name "
            "(for example, with a timestamp)."
        )
    if not output.parent.exists():
        raise AuditError(f"Output directory does not exist: {output.parent}")

    # The channel and frequency from the nmcli cache are needed before stop.
    target_frequency: Optional[int] = None
    if bssid is not None:
        found_channel, target_frequency = lookup_bssid_details(bssid)
        if found_channel is not None:
            if channel is None:
                channel = found_channel
                log_ok(
                    f"Channel not specified, found in the nmcli cache: {channel} "
                    f"({target_frequency or '?'} MHz) for {bssid}."
                )
            elif found_channel != channel:
                log_warn(
                    f"Channel {channel} specified, but nmcli sees {bssid} "
                    f"on channel {found_channel}."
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

        command: List[str] = ["hcxdumptool", "-i", iface, "-w", str(output)]
        if channel is not None:
            channel_argument = format_hcxdumptool_channel(
                channel, target_frequency, major
            )
            command.extend(["-c", channel_argument])
        command.extend(filter_args)

        if args.dry_run:
            log_info("Dry-run. Command: " + " ".join(command))
            return 0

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

        for svc in ("iwd", "connman"):
            if _is_service_active(svc):
                log_warn(
                    f"Service {svc} is active. rawauth only stops "
                    "NetworkManager and wpa_supplicant; hcxdumptool may fail "
                    "with 'interface busy'."
                )

        stopped_services = stop_network_services()

        log_info("Starting: " + " ".join(command))
        if channel is None:
            log_warn("Channel not set - hcxdumptool will iterate over "
                     "channels, capture may take longer.")

        if sigterm_received:
            raise KeyboardInterrupt

        # For a long-running process use Popen: the PID is needed to
        # send SIGINT. All short commands go through run_command()
        # (subprocess.run with capture_output=True).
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
    finally:
        # SIGTERM during cleanup must not interrupt restoration.
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        try:
            # Order matters: stop the process first, then restore the network.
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
                    log_warn(f"Failed to remove temporary file {temp_path}: {exc}")
            if stopped_services:
                start_network_services(stopped_services)
        finally:
            signal.signal(signal.SIGTERM, prev_handler)

    if interrupted:
        log_warn("Capture interrupted by the user.")
        return 130

    if not output.exists():
        raise AuditError(
            f"hcxdumptool did not create file {output}. Check the output above: "
            "the adapter may not support monitor mode or may be busy."
        )
    size = output.stat().st_size
    if size == 0:
        raise AuditError(
            f"File {output} is empty. Probably no packets during capture."
        )

    log_ok(f"Capture saved: {output} ({size} bytes).")
    log_info(
        "Next, run the conversion:\n"
        f"    sudo {cli_invocation()} convert --input {output} "
        f"--output {output.with_suffix('.hc22000')}"
    )
    return 0


# ---------------------------------------------------------------------------
# Conversion (hcxpcapngtool)
# ---------------------------------------------------------------------------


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
    """
    Count hashcat 22000 lines in a file.

    :return: (PMKID count, EAPOL pair count). hashcat 22000 lines
        start with ``WPA*01*`` (PMKID) or ``WPA*02*`` (EAPOL).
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
        log_warn(f"Failed to read {path}: {exc}")
    return pmkid, eapol


def cmd_convert(args: argparse.Namespace) -> int:
    """
    Convert pcapng to hashcat 22000 via hcxpcapngtool.

    :param args: convert argparse arguments.
    :return: process return code.
    """
    input_path = Path(args.input).expanduser()
    output_path = Path(args.output).expanduser()

    if not input_path.is_file():
        raise AuditError(f"Input file not found: {input_path}")
    if input_path.stat().st_size == 0:
        raise AuditError(f"Input file is empty: {input_path}")
    if not output_path.parent.exists():
        raise AuditError(f"Output directory does not exist: {output_path.parent}")
    if output_path.exists():
        raise AuditError(
            f"File already exists: {output_path}. Delete it or choose another "
            "name (for example, with a timestamp)."
        )

    log_info(f"Converting {input_path} -> {output_path} ...")
    result = run_command(
        ["hcxpcapngtool", "-o", str(output_path), str(input_path)],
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

    if not output_path.exists():
        raise AuditError(
            f"hcxpcapngtool did not create file {output_path}. "
            "Check that the input pcapng contains a handshake/PMKID."
        )
    size = output_path.stat().st_size
    if size == 0:
        raise AuditError(
            f"File {output_path} is empty - no handshake/PMKID "
            "found in the pcapng."
        )

    pmkid_total, eapol_total = count_hashes_in_file(output_path)
    tool_pmkid = _extract_count(combined, r"PMKID[^\n]*?:\s*(\d+)")
    tool_eapol = _extract_count(combined, r"EAPOL[^\n]*?:\s*(\d+)")

    if tool_pmkid is not None or tool_eapol is not None:
        log_info(
            "hcxpcapngtool report: "
            f"PMKID={tool_pmkid if tool_pmkid is not None else '?'}, "
            f"EAPOL={tool_eapol if tool_eapol is not None else '?'}"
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


# ---------------------------------------------------------------------------
# Subcommands: info / scan / ip
# ---------------------------------------------------------------------------


def cmd_info(args: argparse.Namespace) -> int:
    """Show the adapter model and Wi-Fi interface states."""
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
    iface = args.interface
    if iface is None:
        default_iface = get_default_route_interface()
        if default_iface and is_wireless_interface(default_iface):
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


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def positive_int(value: str) -> int:
    """argparse type: an integer greater than zero."""
    try:
        number = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"expected an integer, got {value!r}") from exc
    if number <= 0:
        raise argparse.ArgumentTypeError("value must be greater than zero")
    return number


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
             "automatically; if not set - taken from the nmcli cache "
             "or all channels are scanned)"
    )
    capture_parser.add_argument(
        "--output", "-o", metavar="FILE", default="capture.pcapng",
        help="output pcapng (default capture.pcapng)"
    )
    capture_parser.add_argument(
        "--duration", "-d", type=positive_int, metavar="SEC", default=60,
        help="capture duration in seconds (default 60)"
    )
    capture_parser.add_argument(
        "--dry-run", action="store_true",
        help="show the hcxdumptool command and exit without stopping services"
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
        "--output", "-o", metavar="FILE.hc22000", required=True,
        help="output hashcat 22000 file"
    )
    convert_parser.set_defaults(func=cmd_convert)

    return parser


def main(argv: Optional[List[str]] = None) -> int:
    """Entry point: parse arguments, check the environment, run the command."""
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
        log_warn("Operation interrupted by the user (Ctrl+C).")
        return 130
    except Exception as exc:  # noqa: BLE001
        log_error(f"Unexpected error: {exc}")
        return 1


if __name__ == "__main__":
    sys.exit(main())
