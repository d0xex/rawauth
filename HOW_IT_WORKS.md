# How rawauth works

English | [Русский](HOW_IT_WORKS.ru.md)

rawauth is a Python standard-library orchestration layer over Linux networking
utilities. It validates arguments, assembles command lines, starts and stops
processes, and restores the host state. Frame capture and parsing are performed
by hcxdumptool and hcxpcapngtool; password recovery is performed by hashcat.
rawauth does not parse 802.11 frames, does not derive keys and does not handle
password candidates.

## 1. Architecture and trust boundaries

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

Each boundary has a distinct owner:

- rawauth owns input validation, argv construction, service state transitions,
  signal handling, temporary files and the `finally` restoration path.
- The kernel and the drivers own radio state, monitor mode and injection.
- hcxdumptool owns the capture policy: channel selection, frame triggering,
  frame parsing and radiotap-to-pcapng writing.
- hcxpcapngtool owns EAPOL/PMKID validation and hash line generation.
- hashcat owns candidate generation, key derivation and MIC verification.

rawauth does not store keys or handshakes beyond the paths it passes on. It
holds no parsed frame data: `capture` hands the interface to hcxdumptool and
`convert` hands a file path to hcxpcapngtool.

## 2. What is captured: WPA2 4-way and PMKID

The WPA2 4-way handshake proves that both sides hold the PMK derived from the
passphrase and SSID. Both sides contribute a nonce and each message after M1
carries a MIC computed with a key derived from those nonces.

```
 STA (supplicant)                              AP (authenticator)
        |                                                |
        |<-------------- M1: ANONCE, RSN IE ------------|
        |--------------- M2: SNONCE, MIC -------------->|
        |<-------------- M3: ANONCE, GTK, MIC ----------|
        |--------------- M4: MIC ---------------------->|
```

- M1 carries the AP nonce (ANONCE) and the RSN information element.
- M2 carries the STA nonce (SNONCE) and a MIC.
- M3 repeats ANONCE, delivers the group key and carries a MIC.
- M4 confirms the handshake with a MIC.
- A valid pair with a MIC is enough for an offline check: M1+M2 or M2+M3.
- The AP MAC, STA MAC, both nonces, the EAPOL frame and the MIC are the useful
  fields; the encrypted payload is not needed.

PMKID is a second, clientless path:

```
 PMKID = HMAC-SHA1-128(PMK, "PMK Name" || AP_MAC || STA_MAC)
```

- It can arrive in the RSN IE of M1.
- It does not require a client to complete a handshake, but not every AP emits
  it, and some firmware never computes it.
- The SSID is still required, because the PMK depends on it.

hashcat `-m 22000` reconstructs the check:

```
 PMK  = PBKDF2-HMAC-SHA1(passphrase, SSID, 4096, 32 bytes)
 PTK  = PRF-512(PMK, "Pairwise key expansion",
                 min/max(AP_MAC, STA_MAC) || min/max(ANONCE, SNONCE))
 MIC  = HMAC-SHA1 or AES-CMAC over the EAPOL frame, selected by the cipher
```

The nonces and MAC addresses fix the PTK input; the MIC fixes the expected
output. A candidate passphrase is accepted when the derived MIC matches the
captured one. This is why the capture needs no ciphertext and why the SSID must
be preserved in the hash line.

hcxpcapngtool performs the extraction and keeps only usable material:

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

hcxpcapngtool does not verify that the MIC is valid: that requires the PMK and
a candidate passphrase. It checks the replay counter, nonce consistency,
EAPOLTIME and that the MIC is non-zero.

## 3. Linux Wi-Fi stack and why services are stopped

An interface is controlled through nl80211, the netlink interface exported by
cfg80211. mac80211 implements the softMAC behavior above the driver. Monitor
mode, channel selection and frame injection are nl80211 operations.

A managed interface cannot capture arbitrary frames. hcxdumptool needs monitor
mode, frame injection and active monitor behavior; it also uses libpcap when a
compiled BPF filter is supplied. rawauth delegates all of that to hcxdumptool
and only checks that the chosen interface is wireless, using
`/sys/class/net/<if>/wireless` or `phy80211`.

NetworkManager and wpa_supplicant keep the interface in managed mode and send
nl80211 commands through their own control paths. During a capture they can:

- switch the interface back to managed mode;
- change the channel or trigger scans;
- hold the interface, so hcxdumptool fails with `interface busy`.

`cmd_capture` therefore stops both services before starting the capture. The
order is: `systemctl is-active`, then `systemctl stop`; if that fails and
`service` exists, `service <name> stop`; if neither tool exists, the stop is
skipped with a warning. Started services are recorded and restarted in reverse
order in `finally`. `systemctl` (systemd) is used when present; `service` is
used as a fallback; if neither is available, services are not stopped.

Preflight checks run before services are touched:

- `os.access` on the output directory checks write permission.
- `rfkill list` is parsed; `Soft blocked: yes` or `Hard blocked: yes` produces a
  warning with the `rfkill unblock wifi` hint.
- `iwd` and `connman` are queried with `systemctl is-active`. rawauth does not
  stop them; it warns that they can still hold the interface.

`lookup_bssid_details` runs before `stop_network_services` on purpose. It reads
`nmcli -t -f BSSID,CHAN,FREQ device wifi list`, which is the NetworkManager
cache. Once NetworkManager is stopped there is no daemon to answer nmcli, so the
channel and frequency must be read while the daemon is still running. The
lookup never triggers a scan; it only reads cached entries.

## 4. hcxdumptool branches: 6.3.x vs 7+/8+

Version handling is capability-driven. rawauth runs `hcxdumptool --version` and
`hcxdumptool -h`, then parses `hcxdumptool <major>.` from the version output.
If that fails it infers a branch from the help text.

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

| Branch | Filter arguments | Channel argument |
| --- | --- | --- |
| 6.3.x | `--filterlist_ap=<file> --filtermode=2` | plain `N` |
| 7+/8+ | `--bpfc=...` compiled to a file, then `--bpf=<file>` | `N` + band letter |
| neither | `AuditError` with install/run hints | not reached |

Details for 6.3.x:

- The BSSID is reduced to 12 hex characters and written to a `mkstemp` file.
- The file is passed with `--filterlist_ap=<file>`.
- `--filtermode=2` selects the target list; mode 1 would be an ignore list.
- The file is removed in `finally` after the capture.

Details for 7+/8+:

- `hcxdumptool --bpfc="wlan addr3 <hex>"` compiles pcap filter syntax into BPF
  instructions and writes them as bytes to stdout.
- rawauth stores those bytes in a `mkstemp` file with the `.bpf` suffix and
  passes it as `--bpf=<file>`.
- The BPF program matches frames whose address 3 field is the target BSSID.
- A channel on 7+ needs a band letter: 2.4 GHz uses `a`, 5 GHz uses `b`,
  6 GHz uses `c`, 60 GHz uses `d`, as in `6a`, `36b`, `5c`, `2d`.
- When the frequency is known, rawauth selects the band from it: 2400-2499
  MHz is `a`, 4900-5924 MHz is `b`, 5925-44999 MHz is `c`, 45000 MHz and above
  is `d`. Without a frequency it falls back to channel ranges: 1-14 is `a`,
  32-196 is `b`, anything else is `c`.

If neither flag appears in the help output, `AuditError` explains that the
build lacks BSSID filtering and that capture can run without `--bssid` at the
cost of affecting all nearby networks.

Channel policy:

- `--channel` is validated to the range 1-233.
- If `--channel` is omitted, `lookup_bssid_details` may find a cached channel.
  It is used only when `--use-cached-channel` is set; otherwise the channel is
  not pinned, and the log says hcxdumptool will hop channels.
- A pinned channel from a stale cache can point at an empty channel when the AP
  uses auto-channel or DFS. Hopping costs time but avoids that failure.
- If `--channel` is given and differs from the cached value, a warning is
  printed, but the user's value wins.
- `--channel` absent and `--use-cached-channel` absent means no `-c` argument.

`--random-mac` changes the interface address before capture:

- The original address is read from `/sys/class/net/<if>/address`.
- Six random bytes come from `os.urandom(6)`; the first byte is masked with
  `0xfe` to clear the multicast bit and OR-ed with `0x02` to set the
  locally-administered bit.
- The interface is set down, the address is applied with `ip link set`, and the
  original address is restored in `finally` with down/set/up.
- If `ip` is missing or the original address cannot be read, the change is
  skipped with a warning.

## 5. Capture lifecycle, signals and cleanup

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

`--dry-run` is evaluated after argv construction, so it prints the exact
command including the filter argument. It returns before preflight and before
any service or MAC change. Temporary filter files may already exist at that
point, and the `finally` block removes them.

The capture process is started with `Popen`, not `run`, because a PID is needed
for SIGINT. `stdout=subprocess.PIPE`, `stderr=subprocess.STDOUT`, `text=True`
and `bufsize=1` let a daemon thread read lines and print them with a `    | `
prefix while the main thread keeps the deadline.

Recovery state is persisted in `/run/rawauth/recovery.json` (0600) together with
`<iface>.mac` files. The state records the capture PID, interface, original MAC
and stopped services. On normal cleanup it is removed. After `kill -9`, OOM kill
or any crash where `finally` did not run, `rawauth recover` restores the MAC and
starts NetworkManager/wpa_supplicant with retries; the same stale-state recovery
runs automatically at the start of `capture`, `scan`, `info` and `ip`. A state
owned by a still-running capture PID is not touched.

With `--session`, `cmd_capture` wraps the capture in `./sessions/<YYYY-MM-DD>_<SSID>_<BSSID>/`:
the SSID is looked up in the nmcli cache, sanitized to `[A-Za-z0-9_-]` and
truncated to 32 characters (fallback `unknown-ssid`), and the BSSID is stored
without colons. The directory is created with mode 0700; reusing an existing
session directory appends to its log and overwrites metadata for the new run.
Without an explicit `--output`, `capture.pcapng` is placed inside the session
directory (later runs use `capture-1.pcapng`, etc. instead of overwriting).
An explicit `--output` keeps the pcapng at that path while the session still
receives metadata. Both log and metadata are created with mode 0600:
`capture.log` tees stdout/stderr via a stdlib stream wrapper, and
`metadata.json` records `timestamp_start`, `timestamp_end`, `ssid`, `bssid`,
`channel`, `vendor`, `interface`, `duration_requested`, `output_file`,
`capture_success` and `error` even when the capture fails or is interrupted.

Termination paths:

- The deadline is computed with `time.monotonic()` and checked every 0.5 s.
- SIGTERM does not raise. The handler sets a flag; the main loop and a check
  before `Popen` convert it to a controlled stop or `KeyboardInterrupt`.
- Ctrl+C raises `KeyboardInterrupt`, which is caught and turned into the same
  cleanup path.
- `_stop_process` sends SIGINT, waits 10 s, then sends SIGKILL and waits 5 s.

A signal handler that raised would run between bytecodes and could interrupt
the cleanup itself. A flag defers the decision to a known point in the loop.

The `finally` block is ordered for a reason:

- `signal.signal(SIGTERM, SIG_IGN)` runs first, so a second SIGTERM cannot
  interrupt restoration.
- The child is stopped and joined before the network is touched, so it no
  longer holds the interface.
- The MAC is restored before services start, so NetworkManager sees a normal
  interface during its own bring-up.
- Temporary filter files are unlinked next; they are no longer needed by the
  stopped process.
- Recorded services are started last and verified with `systemctl is-active`
  after a two-second settle.
- An inner `finally` restores the previous SIGTERM handler even if restoration
  fails partway.

Temporary files use `tempfile.mkstemp`, which opens with `O_CREAT|O_EXCL` and
mode 0600 under a random name. A pre-existing symlink cannot be followed, so a
symlink race does not apply to these files.

## 6. Conversion and hashcat 22000 format

`cmd_convert` validates the input file, its non-zero size, the output directory
and the absence of the output file, then runs:

```
 hcxpcapngtool -o <out.hc22000> <in.pcapng>
```

hcxpcapngtool reads pcapng (radiotap plus 802.11), validates EAPOL pairs
(nonce consistency, MIC check, rogue and challenge detection) and writes hash
lines:

| Prefix | Content |
| --- | --- |
| `WPA*01*` | PMKID: AP MAC, STA MAC, PMKID, SSID |
| `WPA*02*` | EAPOL: AP MAC, STA MAC, ANONCE, EAPOL frame, MIC, SSID |

rawauth filters the tool output for lines matching EAPOL, PMKID, hashcat,
22000, written, packet, processed, error, warning or failed, prints them, and
then examines the produced file itself:

- The file must exist and be non-empty, otherwise `AuditError`.
- `count_hashes_in_file` counts lines starting with `WPA*01*` and `WPA*02*`.
- A parsed `PMKID`/`EAPOL` report from the tool is logged when present.
- Zero counted hashes produce a warning and `return 1`, because an empty hash
  set cannot be attacked and the pcapng should be checked.
- Success prints the `hashcat -m 22000 <file> <wordlist>` hint.

With `--authorized-only`, rawauth runs `hcxhashtool --authorized` on the
produced file. The filtered result replaces the output only when hcxhashtool
succeeds and the result is non-empty; otherwise a warning is printed and the
unfiltered file is kept. If hcxhashtool is not installed, the flag is skipped
with a warning.

If the input file lies inside `./sessions/<session>/`, `--output` is optional
and defaults to `<session>/capture.hc22000`. After a successful conversion,
rawauth updates the existing `<session>/metadata.json` with `converted`,
`hashes_pmkid`, `hashes_eapol` and `converted_output`. Without a session
metadata file, conversion behavior is unchanged.

`-m 22000` accepts both prefixes in one file, so a single wordlist run covers
PMKID and EAPOL entries. Each wordlist line is tried as a passphrase; the mode
derives PMK and PTK and compares the MIC or PMKID. A PMKID entry is cheaper per
candidate because it skips the PTK step.

## 7. Session report export

`cmd_report` accepts a single session directory, a file inside a session
directory, or a sessions root, and discovers the included session directories.
For each point it reads `metadata.json` when present (falling back to the
`<date>_<ssid>_<bssid>` directory name), lists `capture*.pcapng` files with
sizes, and counts `WPA*01*`/`WPA*02*` lines in `*.hc22000` files via
`count_hashes_in_file`. When hash files are absent, hash totals fall back to
`hashes_pmkid`/`hashes_eapol` from metadata.

The report aggregates total points, capture successes/failures, unique BSSIDs,
converted points and PMKID/EAPOL totals. Markdown (`--format markdown`, default)
prints a summary table plus details per point; JSON (`--format json`) emits the
same data as one object. `--output FILE` writes the report atomically with mode
0600; otherwise it goes to stdout. `report` runs without root and without
`check_prerequisites`, because it only reads local artifacts.

## 8. Local e2e test with mac80211_hwsim

`mac80211_hwsim` creates virtual radios inside the kernel. No physical adapter
is opened, so a laptop's Intel or MediaTek device is not touched. The test
loads three radios and builds a small network in virtual air.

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

The three roles:

- AP: hostapd with `driver=nl80211`, `hw_mode=g`, channel 6, `wpa=2`,
  `wpa_key_mgmt=WPA-PSK`, `rsn_pairwise=CCMP`, SSID `rawauth-e2e`.
- CLI: wpa_supplicant with `-D nl80211`, the same SSID and passphrase, which
  performs a real 4-way handshake against hostapd.
- MON: `rawauth capture -i <mon> -c 6 -o test.pcapng -d 15`, which hands the
  interface to hcxdumptool.

`nmcli device set <if> managed no` is applied to all three interfaces before
hostapd starts. Otherwise NetworkManager can put an interface back into managed
mode, start scans, or otherwise disturb the AP and monitor roles.

Interface discovery uses `comm -13` on the sorted `iw dev` lists taken before
and after `modprobe`. hwsim interfaces have no `/sys/class/net/<if>/device`
node, and `wlanX` numbering can shift; the set difference identifies exactly
the interfaces created by this module load.

The test waits for `pgrep -x hcxdumptool` instead of sleeping a fixed time.
rawauth builds the filter, runs preflight checks, stops services and only then
starts hcxdumptool, so the process appears later than the wrapper itself.

Verification:

- `test.pcapng` must exist and be non-empty.
- `rawauth convert` must create a non-empty `test.hc22000`.
- `grep -c '^WPA\*01\*'` and `grep -c '^WPA\*02\*'` are summed; at least one
  line is required, typically one `WPA*02*`.
- PMKID may be zero; hostapd does not always emit one, and that is acceptable.

Cleanup runs from a trap on EXIT, INT and TERM:

- TERM then KILL for capture, supplicant and hostapd.
- `modprobe -r mac80211_hwsim`.
- `systemctl start NetworkManager` and `systemctl start wpa_supplicant`.
- The work directory is removed on success; on failure it is kept when any of
  hostapd.log, wpa.log, capture.log, test.pcapng or test.hc22000 is non-empty.
- The full log is written to `/tmp/rawauth-e2e.log`.

## 9. Operational constraints and failure modes

| Condition | Behavior |
| --- | --- |
| No `systemctl`, `service` present | services stopped with `service` |
| No `systemctl` and no `service` | stop skipped with a warning; `interface busy` likely |
| `iwd` or `connman` active | warning only; not stopped |
| rfkill soft/hard block | warning with the unblock hint, capture continues |
| No `--filterlist_ap` and no `--bpfc` | `AuditError`, no capture started |
| Output file already exists | `AuditError`, except under `--dry-run` |
| Output directory missing | `AuditError` |
| Channel outside 1-233 | `AuditError` |
| Invalid BSSID | `AuditError` from `normalize_bssid` |
| Non-wireless interface | `AuditError` |
| `hcxdumptool` exits early | warning with its exit code, file checks still run |
| Empty or missing pcapng | `AuditError` after cleanup |
| Zero `WPA*01*` and `WPA*02*` | warning, `return 1` |
| `hcxpcapngtool` non-zero exit | warning, output file checks still run |
| SIGINT during capture | SIGINT to child, cleanup, `return 130` |
| `--dry-run` | command printed, no services or MAC touched |

Root privileges are required for every subcommand: `require_root` checks
`os.geteuid()`. `check_prerequisites` verifies nmcli, iw, lspci, lsusb,
hcxdumptool and hcxpcapngtool with `shutil.which` before dispatch.
