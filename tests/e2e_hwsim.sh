#!/usr/bin/env bash
set -euo pipefail

DURATION=15
CHANNEL=6
AP_PID=""
CLI_PID=""
CAP_PID=""

say()  { printf "[*] %s\n" "$*"; }
ok()   { printf "[+] %s\n" "$*"; }
warn() { printf "[!] %s\n" "$*" >&2; }
fail() { printf "[-] %s\n" "$*" >&2; }

if [[ "$(id -u)" -ne 0 ]]; then
    fail "Run via sudo: sudo $0"
    exit 1
fi

LOG="/tmp/rawauth-e2e.log"
exec > >(tee "$LOG") 2>&1
say "log: $LOG"

if [[ "${1:-}" == "--cleanup" ]]; then
    pkill -x hcxdumptool || true
    pkill -x hostapd || true
    pkill -x wpa_supplicant || true
    modprobe -r mac80211_hwsim 2>/dev/null || true
    systemctl start NetworkManager wpa_supplicant 2>/dev/null || true
    find /tmp -maxdepth 1 -type d -name 'rawauth-e2e.*' -exec rm -rf {} + 2>/dev/null || true
    ok "cleanup done"
    exit 0
fi

for tool in iw nmcli systemctl modprobe hostapd wpa_supplicant; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        fail "Utility not found: $tool"
        exit 1
    fi
done

if command -v rawauth >/dev/null 2>&1; then
    RAWAUTH="rawauth"
elif [[ -f ./main.py ]]; then
    RAWAUTH="python3 ./main.py"
else
    fail "rawauth not found and ./main.py is missing"
    exit 1
fi

WORKDIR=$(mktemp -d /tmp/rawauth-e2e.XXXXXX)

cleanup() {
    local code=$?
    trap - EXIT INT TERM
    say "Cleaning up..."
    for pid in "$CAP_PID" "$CLI_PID" "$AP_PID"; do
        [[ -n "$pid" ]] && kill -TERM "$pid" 2>/dev/null || true
    done
    sleep 1
    for pid in "$CAP_PID" "$CLI_PID" "$AP_PID"; do
        [[ -n "$pid" ]] && kill -KILL "$pid" 2>/dev/null || true
    done
    modprobe -r mac80211_hwsim 2>/dev/null || true
    systemctl start NetworkManager 2>/dev/null || true
    systemctl start wpa_supplicant 2>/dev/null || true
    if [[ "$code" -ne 0 ]]; then
        local has_artifacts=0
        local name
        for name in hostapd.log wpa.log capture.log test.pcapng test.hc22000; do
            if [[ -s "$WORKDIR/$name" ]]; then
                has_artifacts=1
                break
            fi
        done
        if [[ "$has_artifacts" -eq 1 ]]; then
            warn "Artifacts kept: $WORKDIR"
        else
            rm -rf "$WORKDIR"
            say "No artifacts, removing $WORKDIR"
        fi
    else
        rm -rf "$WORKDIR"
        ok "Cleaned up"
    fi
    warn "Log: $LOG"
    exit "$code"
}
trap cleanup EXIT INT TERM

say "Step 1/6: loading mac80211_hwsim radios=3"
BEFORE=$(iw dev 2>&1 | awk '/Interface/{print $2}' | sort)
if lsmod 2>/dev/null | grep -q '^mac80211_hwsim'; then
    say "mac80211_hwsim already loaded, unloading..."
    if ! modprobe -r mac80211_hwsim 2>&1; then
        warn "modprobe -r failed (module busy?)"
    fi
fi
sleep 0.5
if ! modprobe mac80211_hwsim radios=3 2>&1; then
    fail "modprobe mac80211_hwsim radios=3 failed"
    exit 1
fi
sleep 1

HWSIM=()
for _ in $(seq 1 20); do
    AFTER=$(iw dev 2>&1 | awk '/Interface/{print $2}' | sort)
    mapfile -t HWSIM < <(comm -13 <(printf '%s\n' "$BEFORE") <(printf '%s\n' "$AFTER"))
    [[ "${#HWSIM[@]}" -ge 3 ]] && break
    sleep 0.5
done
if [[ "${#HWSIM[@]}" -lt 3 ]]; then
    fail "Expected >=3 hwsim interfaces, found: ${#HWSIM[@]}"
    warn "diagnostics:"
    { echo "--- BEFORE ---"; printf '%s\n' "$BEFORE"; } | sed 's/^/  | /' || true
    { echo "--- AFTER ---";  printf '%s\n' "$AFTER";  } | sed 's/^/  | /' || true
    { lsmod 2>/dev/null | grep mac80211_hwsim || echo "mac80211_hwsim not loaded"; } | sed 's/^/  | /' || true
    { cat /sys/module/mac80211_hwsim/parameters/radios 2>/dev/null || echo "radios param: n/a"; } | sed 's/^/  | /' || true
    { echo "--- iw dev ---"; iw dev 2>&1 || echo "(iw dev failed)"; } | sed 's/^/  | /' || true
    { echo "--- dmesg tail ---"; dmesg 2>/dev/null | tail -20 || echo "(dmesg failed)"; } | sed 's/^/  | /' || true
    warn "Full log: $LOG"
    exit 1
fi
AP_IF="${HWSIM[0]}"
CLI_IF="${HWSIM[1]}"
MON_IF="${HWSIM[2]}"
ok "AP=$AP_IF CLI=$CLI_IF MON=$MON_IF"

for i in "$AP_IF" "$CLI_IF" "$MON_IF"; do
    nmcli device set "$i" managed no 2>/dev/null || true
done

say "Step 2/6: starting hostapd on $AP_IF (channel $CHANNEL)"
cat > "$WORKDIR/hostapd.conf" <<EOF
interface=$AP_IF
driver=nl80211
ssid=rawauth-e2e
hw_mode=g
channel=$CHANNEL
wpa=2
wpa_passphrase=rawauth-e2e-pass
wpa_key_mgmt=WPA-PSK
rsn_pairwise=CCMP
auth_algs=1
ignore_broadcast_ssid=0
ieee80211n=0
EOF
hostapd "$WORKDIR/hostapd.conf" > "$WORKDIR/hostapd.log" 2>&1 &
AP_PID=$!
sleep 2
if ! iw dev "$AP_IF" info 2>/dev/null | grep -q "type AP"; then
    fail "AP did not start; tail hostapd.log:"
    tail -20 "$WORKDIR/hostapd.log" >&2 || true
    exit 1
fi
ok "AP is up"

say "Step 3/6: starting capture on $MON_IF"
$RAWAUTH capture -i "$MON_IF" -c "$CHANNEL" -o "$WORKDIR/test.pcapng" -d "$DURATION" > "$WORKDIR/capture.log" 2>&1 &
CAP_PID=$!
for _ in $(seq 1 60); do
    pgrep -x hcxdumptool >/dev/null 2>&1 && break
    kill -0 "$CAP_PID" 2>/dev/null || break
    sleep 0.5
done

say "Step 4/6: starting wpa_supplicant on $CLI_IF"
mkdir -p "$WORKDIR/wpa_ctrl"
cat > "$WORKDIR/wpa.conf" <<EOF
ctrl_interface=$WORKDIR/wpa_ctrl
network={
    ssid="rawauth-e2e"
    psk="rawauth-e2e-pass"
    key_mgmt=WPA-PSK
    pairwise=CCMP
}
EOF
wpa_supplicant -i "$CLI_IF" -c "$WORKDIR/wpa.conf" -D nl80211 > "$WORKDIR/wpa.log" 2>&1 &
CLI_PID=$!
sleep 3

say "Waiting for capture to finish..."
wait "$CAP_PID" || true
CAP_PID=""

say "Step 5/6: conversion and verification"
if [[ ! -s "$WORKDIR/test.pcapng" ]]; then
    fail "test.pcapng missing or empty; tail capture.log:"
    tail -20 "$WORKDIR/capture.log" >&2 || true
    exit 1
fi
$RAWAUTH convert -i "$WORKDIR/test.pcapng" -o "$WORKDIR/test.hc22000" > "$WORKDIR/convert.log" 2>&1 || true
cat "$WORKDIR/convert.log"
if [[ ! -s "$WORKDIR/test.hc22000" ]]; then
    fail "test.hc22000 not created or empty"
    exit 1
fi
PMKID=$(grep -c '^WPA\*01\*' "$WORKDIR/test.hc22000" 2>/dev/null || true)
EAPOL=$(grep -c '^WPA\*02\*' "$WORKDIR/test.hc22000" 2>/dev/null || true)
TOTAL=$((PMKID + EAPOL))
if [[ "$TOTAL" -gt 0 ]]; then
    ok "Hashes found: total=$TOTAL PMKID=$PMKID EAPOL=$EAPOL"
    say "Step 6/6: success"
    exit 0
else
    fail "No WPA* lines (PMKID=$PMKID EAPOL=$EAPOL)"
    if command -v tcpdump >/dev/null 2>&1; then
        say "Checking EAPOL in the dump:"
        tcpdump -r "$WORKDIR/test.pcapng" -nn 'eapol' 2>/dev/null | head -5 >&2 || true
    fi
    exit 1
fi
