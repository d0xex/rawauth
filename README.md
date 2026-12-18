English | [Русский](README.ru.md)

# rawauth

Wrapper around system utilities for Wi-Fi auditing: adapters, scanning, IP, handshake/PMKID capture, conversion to hashcat 22000 and session reports.

## Legal notice

Use this tool only on your own networks or on networks for which you have written permission from the owner.
Capturing a WPA handshake/PMKID without permission may violate the laws of your country.
The author is not responsible for any misuse.

For architecture, capture flow and failure modes see [HOW_IT_WORKS.md](HOW_IT_WORKS.md) ([RU](HOW_IT_WORKS.ru.md)).

## Requirements

- Linux; `systemctl` or `service` is used to stop NetworkManager/wpa_supplicant during capture; capture continues with a warning if neither is present.
- Root privileges, run via `sudo`.
- Wi-Fi adapter with monitor mode, injection and active monitor support.
- Utilities: `nmcli`, `iw`, `lspci`, `lsusb`, `hcxdumptool`, `hcxpcapngtool`.

## Install

User installation with pipx:

```bash
pipx install .
pipx install git+https://github.com/d0xex/rawauth
```

System-wide installation:

```bash
sudo pipx install --global .
sudo pip install .
```

When installed as a user, `~/.local/bin` is not in `sudo`'s PATH. Use one of these forms:

```bash
sudo $(command -v rawauth) info
```

Alternatively, create a symlink in `/usr/local/bin`.

Without installation:

```bash
sudo python3 main.py info
```

## Adapter

| Chipset | Driver | Example model |
|---|---|---|
| MediaTek MT7612U | mt76x2u | Alfa AWUS036ACM |
| MediaTek MT7610U | mt76x0u | Alfa AWUS036ACHM |
| Atheros AR9271 | ath9k_htc | TP-Link TL-WN722N v1 |

Not suitable: Intel, Broadcom, Qualcomm, MT7921U.

Before capture the adapter driver is checked: verified drivers pass, known-incompatible drivers (for example `iwlwifi`, `brcmfmac`, `ath10k`, `ath11k`, `ath12k`, `rtw88`, `rtw89`, `mt7921u`) abort with an error. `--force` logs a warning and proceeds anyway; unknown drivers only warn; `--skip-adapter-check` disables the check entirely.

## Commands

### info

```bash
sudo rawauth info
```

### scan

```bash
sudo rawauth scan
```

The vendor column comes from local `data/oui.csv`; missing OUIs show `unknown`, and locally administered (randomized) MACs show `randomized`.

The OUI database ages over time. Refresh it periodically from the Wireshark `manuf` database:

```bash
python3 scripts/update_oui.py
```

For a pip/pipx installation use the installed command:

```bash
rawauth-update-oui
```

The script downloads `manuf`, keeps only 24-bit OUI entries, sorts them and atomically replaces `data/oui.csv`.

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

Check the command without stopping services and without starting capture: `--dry-run`.

Randomize the interface MAC for the capture and restore it afterwards: `--random-mac`.

Use the cached nmcli channel when `--channel` is omitted: `--use-cached-channel`.

Create a self-contained session with `--session`:

```bash
sudo rawauth capture --session -i wlan0 -b AA:BB:CC:DD:EE:FF -c 6 -d 60
```

The session directory is `./sessions/<YYYY-MM-DD>_<SSID>_<BSSID>/` (the SSID is resolved from the nmcli cache, sanitized, or replaced with `unknown-ssid`; the BSSID has no colons). Without an explicit `--output`, the capture is saved as `<session_dir>/capture.pcapng`; with `--output` the pcapng stays at the given path while metadata and logs still go to the session directory. `capture.log` duplicates the capture output, and `metadata.json` records timestamps, target, vendor, interface, duration, output path, success flag and error. Re-running the same target on the same day reuses the directory.

### convert

```bash
sudo rawauth convert --input capture.pcapng --output capture.hc22000
```

The output is `.hc22000` with `WPA*01*` (PMKID) and `WPA*02*` (EAPOL) lines.

If `--input` points inside `./sessions/<session>/`, `--output` can be omitted: the result is written to `<session>/capture.hc22000`, and `metadata.json` is updated with `converted`, `hashes_pmkid`, `hashes_eapol` and `converted_output`.

Keep only authorized EAPOL pairs (via `hcxhashtool --authorized`):

```bash
sudo rawauth convert --input capture.pcapng --output capture.hc22000 --authorized-only
```

If `hcxhashtool` is missing, the flag is skipped with a warning and the unfiltered output is kept.

### recover

```bash
sudo rawauth recover
```

Restores the original interface MAC and starts NetworkManager/wpa_supplicant with retries after a crash, OOM kill, `kill -9` or another interrupted capture. The recovery state is stored in `/run/rawauth/` (0600). The same stale-state recovery runs automatically at the start of `capture`, `scan`, `info` and `ip`.

### report

```bash
rawauth report ./sessions/2026-12-17_My_AP_AABBCCDDEEFF/
rawauth report ./sessions/ --format json --output report.json
```

Builds a readable summary (Markdown by default, JSON with `--format json`) for all audited points in a session directory or in all sessions under a sessions root. Each point includes SSID/BSSID, vendor, channel, interface, timestamps, capture status and error, converted output, capture files and PMKID/EAPOL hash counts from `.hc22000` files. Without `--output` the report is printed to stdout; with `--output FILE` it is written atomically with mode 0600. `report` does not require root or the audit utilities.

### sessions

```bash
rawauth sessions list
rawauth sessions prune --older-than 30d --dry-run
rawauth sessions prune --older-than 30d
rawauth sessions prune --older-than 30d --yes
```

`list` shows stored sessions with directory, date, SSID, BSSID, capture status, size on disk and age in days. `prune --older-than <N>d` deletes only valid sessions older than the threshold (by `timestamp_start` from `metadata.json`, falling back to the `YYYY-MM-DD` date in the directory name). Without `--yes` it prints candidates and asks for interactive `yes`/`y` confirmation; when stdin is not a terminal it fails with a message to use `--yes`. `--dry-run` only shows what would be deleted. Junk directories, symlinks, paths outside the sessions root and sessions with an unparseable date are skipped with a warning. `sessions` does not require root or the audit utilities, and every deletion is recorded via the audit log.

## Brute

```bash
hashcat -m 22000 capture.hc22000 /path/to/wordlist.txt
```

## Wordlist

The wordlist is not included in this repository. Use the Kali wordlists (`/usr/share/wordlists`) or SecLists (<https://github.com/danielmiessler/SecLists>), and replace `/path/to/wordlist.txt` in the example with the actual path.

## Limitations

- `scan` requires NetworkManager; falls back to `iw scan` if `nmcli` is unavailable.
- `capture` stops services via `systemctl`, falling back to `service`; if neither is available, services are not stopped automatically.
- Active `NetworkManager` and `wpa_supplicant` are stopped during `capture`.
- If the network is held by `iwd` / `connman` / `dhcpcd`, `hcxdumptool` may fail with `interface busy`. `iwd` and `connman` are checked and warned about but not stopped; `dhcpcd` is not checked.
- `convert` does not overwrite an existing output file.

Full help for all commands: `rawauth <command> --help`.

## Local test (no hardware)

![rawauth e2e test](assets/e2e_hwsim.png)

End-to-end test using `mac80211_hwsim` (virtual Wi-Fi). Real Wi-Fi hardware is not touched.

    sudo ./tests/e2e_hwsim.sh

On failure artifacts (logs, capture, `.hc22000`) are kept in `/tmp/rawauth-e2e.*`.

If the test was killed (kill -9) and leftovers remain (module, temp files):
`sudo ./tests/e2e_hwsim.sh --cleanup`.

See [HOW_IT_WORKS.md](HOW_IT_WORKS.md) ([RU](HOW_IT_WORKS.ru.md)) for pipeline and capture flow details.
