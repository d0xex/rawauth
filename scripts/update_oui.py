#!/usr/bin/env python3
"""Download the Wireshark manuf database and convert it to data/oui.csv."""

import os
import tempfile
import urllib.request
from pathlib import Path

MANUF_URL = "https://www.wireshark.org/download/automated/data/manuf"
REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_OUTPUT = REPO_ROOT / "data" / "oui.csv"


def parse_manuf(text):
    """Return a sorted list of (oui, vendor) for 24-bit OUI entries."""
    vendors = {}
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split("\t")
        if len(parts) < 2:
            continue
        raw_prefix = parts[0].strip()
        if "/" in raw_prefix:
            # Entries longer than /24 (e.g. /28 or /36).
            continue
        oui = raw_prefix.replace(":", "").replace("-", "").upper()
        if len(oui) != 6 or any(ch not in "0123456789ABCDEF" for ch in oui):
            continue
        vendor = parts[2].strip() if len(parts) >= 3 else ""
        if not vendor:
            vendor = parts[1].strip()
        if not vendor:
            continue
        vendors[oui] = vendor
    return sorted(vendors.items())


def write_atomic(path, entries):
    """Write entries to path atomically via tempfile + os.replace."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(
        dir=str(path.parent), prefix=path.name + ".", suffix=".tmp"
    )
    try:
        os.fchmod(fd, 0o644)
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
            for oui, vendor in entries:
                handle.write(f"{oui},{vendor}\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_name, str(path))
    except BaseException:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def main():
    with urllib.request.urlopen(MANUF_URL, timeout=60) as response:
        text = response.read().decode("utf-8", errors="replace")
    entries = parse_manuf(text)
    if len(entries) < 1000:
        raise SystemExit(
            "Refusing to overwrite OUI database: downloaded manuf data "
            f"contains only {len(entries)} valid 24-bit OUI entries."
        )
    write_atomic(DEFAULT_OUTPUT, entries)
    print(f"Wrote {len(entries)} OUI entries to {DEFAULT_OUTPUT}")


if __name__ == "__main__":
    main()
