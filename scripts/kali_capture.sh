#!/usr/bin/env bash
# kali_capture.sh - passive 802.11 radiotap capture helper for WIDS-AI Phase 8.
#
# Runs on Kali/Linux only. It verifies monitor mode, captures with dumpcap,
# computes SHA-256, and writes a PLAN.md-compatible sidecar JSON next to the PCAPNG.
# The WIDS runtime remains passive; this script never injects/deauths/cracks.

set -euo pipefail

usage() {
  cat <<'USAGE'
Usage:
  sudo ./scripts/kali_capture.sh --iface wlan0 --channel 6 --duration 120 \
    --scenario deauth --label deauth --outdir /tmp/wids-captures \
    --bssid AA:BB:CC:DD:EE:FF --ssid WIDS-LAB --client-mac 11:22:33:44:55:66 \
    --attack-tool esp32-marauder --tool-version 1.20.0 \
    --attack-start 60 --attack-end 120 --operator "operator-name"

Required:
  --iface IFACE           Monitor-mode interface (e.g. wlan0, wlan1mon)
  --channel N             2.4 GHz channel (1, 6, 11 recommended for ESP32 lab)
  --duration SEC          Capture duration in seconds
  --scenario NAME         Scenario name used in filename/capture_id (e.g. deauth)
  --label LABEL           Ground-truth label for sidecar (e.g. deauth, normal)

Common options:
  --outdir DIR            Output directory (default: /tmp/wids-captures)
  --band BAND             Band string for sidecar (default: 2.4ghz)
  --bssid MAC             Target BSSID (optional, recorded in sidecar)
  --ssid NAME             Target SSID (optional)
  --client-mac MAC        Client MAC (optional)
  --attack-tool NAME      Generator/tool name (default: none)
  --tool-version VER      Tool version (default: "")
  --attack-start SEC      Attack start offset from capture start (optional)
  --attack-end SEC        Attack end offset from capture start (optional)
  --operator NAME          Operator name (default: $USER)
  --authorization TEXT    Authorization note (default: own lab AP, isolated channel, no third-party clients)
  --notes TEXT            Free-form notes (default: "")
  --capture-id ID         Override capture_id (default: lab-YYYYMMDD-<scenario>-ch<ch>-runNN)
  --no-set-channel        Do not run iw to set channel; just verify/capture
  --dry-run               Print planned actions and exit before capture
  -h, --help              Show this help

Outputs:
  <outdir>/lab-YYYYMMDD/<scenario>_ch<channel>_run<nn>.pcapng
  <outdir>/lab-YYYYMMDD/<scenario>_ch<channel>_run<nn>.json

After capture, copy both files to Windows: D:\wids-ai-data\pcaps\
Then ingest with scripts/ingest_pcap.py.
USAGE
}

die() { echo "ERROR: $*" >&2; exit 1; }
info() { echo "[*] $*"; }
ok() { echo "[ok] $*"; }

need_cmd() {
  command -v "$1" >/dev/null 2>&1 || die "missing required command: $1"
}

IFACE=""
CHANNEL=""
DURATION=""
SCENARIO=""
LABEL=""
OUTDIR="/tmp/wids-captures"
BAND="2.4ghz"
BSSID=""
SSID=""
CLIENT_MAC=""
ATTACK_TOOL="none"
TOOL_VERSION=""
ATTACK_START=""
ATTACK_END=""
OPERATOR="${USER:-operator}"
AUTHORIZATION="own lab AP, isolated channel, no third-party clients"
NOTES=""
CAPTURE_ID=""
SET_CHANNEL=1
DRY_RUN=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --iface) IFACE="${2:-}"; shift 2 ;;
    --channel) CHANNEL="${2:-}"; shift 2 ;;
    --duration) DURATION="${2:-}"; shift 2 ;;
    --scenario) SCENARIO="${2:-}"; shift 2 ;;
    --label) LABEL="${2:-}"; shift 2 ;;
    --outdir) OUTDIR="${2:-}"; shift 2 ;;
    --band) BAND="${2:-}"; shift 2 ;;
    --bssid) BSSID="${2:-}"; shift 2 ;;
    --ssid) SSID="${2:-}"; shift 2 ;;
    --client-mac) CLIENT_MAC="${2:-}"; shift 2 ;;
    --attack-tool) ATTACK_TOOL="${2:-}"; shift 2 ;;
    --tool-version) TOOL_VERSION="${2:-}"; shift 2 ;;
    --attack-start) ATTACK_START="${2:-}"; shift 2 ;;
    --attack-end) ATTACK_END="${2:-}"; shift 2 ;;
    --operator) OPERATOR="${2:-}"; shift 2 ;;
    --authorization) AUTHORIZATION="${2:-}"; shift 2 ;;
    --notes) NOTES="${2:-}"; shift 2 ;;
    --capture-id) CAPTURE_ID="${2:-}"; shift 2 ;;
    --no-set-channel) SET_CHANNEL=0; shift ;;
    --dry-run) DRY_RUN=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) die "unknown argument: $1 (use --help)" ;;
  esac
done

[[ -n "$IFACE" ]] || die "--iface is required"
[[ -n "$CHANNEL" ]] || die "--channel is required"
[[ -n "$DURATION" ]] || die "--duration is required"
[[ -n "$SCENARIO" ]] || die "--scenario is required"
[[ -n "$LABEL" ]] || die "--label is required"
[[ "$CHANNEL" =~ ^[0-9]+$ ]] || die "--channel must be an integer"
[[ "$DURATION" =~ ^[0-9]+$ ]] || die "--duration must be an integer (seconds)"
[[ "$DURATION" -gt 0 ]] || die "--duration must be > 0"

if [[ -n "$ATTACK_START" || -n "$ATTACK_END" ]]; then
  [[ -n "$ATTACK_START" && -n "$ATTACK_END" ]] || die "--attack-start and --attack-end must be provided together"
  [[ "$ATTACK_START" =~ ^[0-9]+$ ]] || die "--attack-start must be integer seconds"
  [[ "$ATTACK_END" =~ ^[0-9]+$ ]] || die "--attack-end must be integer seconds"
  [[ "$ATTACK_END" -ge "$ATTACK_START" ]] || die "--attack-end must be >= --attack-start"
  [[ "$ATTACK_END" -le "$DURATION" ]] || die "--attack-end must be <= --duration"
fi

need_cmd iw
need_cmd ip
need_cmd dumpcap
need_cmd sha256sum
need_cmd python3

HAS_CAPINFOS=0
HAS_TSHARK=0
command -v capinfos >/dev/null 2>&1 && HAS_CAPINFOS=1
command -v tshark >/dev/null 2>&1 && HAS_TSHARK=1
[[ $HAS_CAPINFOS -eq 1 || $HAS_TSHARK -eq 1 ]] || die "need capinfos or tshark for frame count"

if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
  die "run as root (sudo). dumpcap/iw usually require root on Kali."
fi

info "Checking interface: $IFACE"
ip link show "$IFACE" >/dev/null 2>&1 || die "interface not found: $IFACE (check: ip link)"

info "Checking monitor mode support (iw list)"
if iw list 2>/dev/null | grep -A12 "Supported interface modes" | grep -q '* monitor'; then
  ok "driver reports monitor mode support"
else
  echo "WARN: could not confirm '* monitor' in iw list; continuing if interface is already in monitor mode" >&2
fi

CURRENT_TYPE="$(iw dev "$IFACE" info 2>/dev/null | awk '/type/{print $2; exit}')"
info "Current interface type: ${CURRENT_TYPE:-unknown}"

if [[ "$CURRENT_TYPE" != "monitor" ]]; then
  if [[ $SET_CHANNEL -eq 1 ]]; then
    info "Setting $IFACE to monitor mode"
    ip link set "$IFACE" down
    iw dev "$IFACE" set type monitor
    ip link set "$IFACE" up
    CURRENT_TYPE="$(iw dev "$IFACE" info 2>/dev/null | awk '/type/{print $2; exit}')"
  fi
fi
[[ "$CURRENT_TYPE" == "monitor" ]] || die "$IFACE is not in monitor mode (type=${CURRENT_TYPE:-unknown}). Set it manually or rerun without --no-set-channel."

if [[ $SET_CHANNEL -eq 1 ]]; then
  info "Setting channel $CHANNEL on $IFACE"
  iw dev "$IFACE" set channel "$CHANNEL" || die "failed to set channel $CHANNEL on $IFACE"
fi

ACTUAL_CH="$(iw dev "$IFACE" info 2>/dev/null | awk '/channel/{print $2; exit}')"
if [[ -n "$ACTUAL_CH" && "$ACTUAL_CH" != "$CHANNEL" ]]; then
  echo "WARN: interface reports channel $ACTUAL_CH, requested $CHANNEL" >&2
fi

DAY="$(date +%Y%m%d)"
DAY_DIR="$OUTDIR/lab-$DAY"
mkdir -p "$DAY_DIR"

safe_scenario="$(echo "$SCENARIO" | tr '[:upper:] ' '[:lower:]-' | tr -cd 'a-z0-9_-')"
[[ -n "$safe_scenario" ]] || die "scenario becomes empty after sanitization"

# Pick next run number for this scenario/channel/day.
run_n=1
while :; do
  run_tag="$(printf 'run%02d' "$run_n")"
  base="${safe_scenario}_ch${CHANNEL}_${run_tag}"
  pcap_path="$DAY_DIR/${base}.pcapng"
  json_path="$DAY_DIR/${base}.json"
  [[ ! -e "$pcap_path" && ! -e "$json_path" ]] && break
  run_n=$((run_n + 1))
  [[ $run_n -le 99 ]] || die "run number exceeded 99 in $DAY_DIR for $safe_scenario ch$CHANNEL"
done

if [[ -z "$CAPTURE_ID" ]]; then
  CAPTURE_ID="lab-${DAY}-${safe_scenario}-ch${CHANNEL}-${run_tag}"
fi

STARTED_AT="$(date -Iseconds)"

cat <<INFO
[plan]
  iface        : $IFACE
  type         : $(iw dev "$IFACE" info 2>/dev/null | awk '/type/{print $2; exit}')
  channel      : $CHANNEL (reported: ${ACTUAL_CH:-unknown})
  duration_s   : $DURATION
  scenario     : $safe_scenario
  label        : $LABEL
  capture_id   : $CAPTURE_ID
  pcap         : $pcap_path
  sidecar      : $json_path
  attack_window: ${ATTACK_START:+[$ATTACK_START,$ATTACK_END]}
INFO

if [[ $DRY_RUN -eq 1 ]]; then
  ok "dry-run: no capture performed"
  exit 0
fi

info "Starting dumpcap capture ($DURATION s). Start the attack inside the window you record."
# -n: no name resolution; no promiscuous-mode toggles here; interface should already be monitor.
dumpcap -i "$IFACE" -w "$pcap_path" -a "duration:$DURATION"
ok "capture written: $pcap_path"

info "Computing SHA-256"
SHA256="$(sha256sum "$pcap_path" | awk '{print $1}')"
ok "sha256: $SHA256"

FRAME_COUNT=0
if [[ $HAS_CAPINFOS -eq 1 ]]; then
  # capinfos -M outputs machine-readable; count line: "Number of packets = N" in normal mode.
  FRAME_COUNT="$(capinfos -c "$pcap_path" | awk -F: '/Number of packets/{gsub(/ /,"",$2); print $2; exit}')"
elif [[ $HAS_TSHARK -eq 1 ]]; then
  FRAME_COUNT="$(tshark -n -r "$pcap_path" -T fields -e frame.number | wc -l | awk '{print $1}')"
fi
[[ "$FRAME_COUNT" =~ ^[0-9]+$ ]] || FRAME_COUNT=0
ok "frame_count: $FRAME_COUNT"

info "Writing sidecar JSON"
python3 - "$json_path" <<'PY' \
  "$CAPTURE_ID" "$safe_scenario" "$LABEL" "$BAND" "$CHANNEL" "$BSSID" "$SSID" \
  "$CLIENT_MAC" "$ATTACK_TOOL" "$TOOL_VERSION" "$STARTED_AT" "$DURATION" \
  "$ATTACK_START" "$ATTACK_END" "$OPERATOR" "$AUTHORIZATION" "$SHA256" "$FRAME_COUNT" "$NOTES"
import json, sys
out = sys.argv[1]
vals = sys.argv[2:]
(
 capture_id, scenario, label, band, channel, bssid, ssid, client_mac,
 attack_tool, tool_version, started_at, duration_s, attack_start, attack_end,
 operator, authorization, sha256, frame_count, notes
) = vals

obj = {
  "capture_id": capture_id,
  "scenario": scenario,
  "label": label,
  "band": band,
  "channel": int(channel),
  "bssid": bssid,
  "ssid": ssid,
  "client_mac": client_mac,
  "attack_tool": attack_tool,
  "tool_version": tool_version,
  "started_at": started_at,
  "duration_s": int(duration_s),
  "operator": operator,
  "authorization": authorization,
  "sha256": sha256,
  "frame_count": int(frame_count),
  "notes": notes,
}
if attack_start != "" and attack_end != "":
  obj["attack_window_s"] = [int(attack_start), int(attack_end)]

with open(out, "w", encoding="utf-8", newline="\n") as f:
  json.dump(obj, f, indent=2, ensure_ascii=False)
  f.write("\n")
PY
ok "sidecar written: $json_path"

info "Quick sanity checks"
if [[ $HAS_TSHARK -eq 1 ]]; then
  tshark -n -r "$pcap_path" -c 1 -T fields -e frame.number >/dev/null 2>&1 && ok "tshark can read capture" || echo "WARN: tshark could not read capture" >&2
  if tshark -n -r "$pcap_path" -c 5 -V 2>/dev/null | grep -qi radiotap; then
    ok "radiotap header present"
  else
    echo "WARN: radiotap not detected in first frames; verify monitor mode/capture setup" >&2
  fi
fi

cat <<NEXT

Done. Copy both files to Windows:
  $pcap_path
  $json_path
  -> D:\wids-ai-data\pcaps\

Then ingest on Windows:
  cd "C:\Users\GENERAL\Documents\New folder\wids-ai"
  .\.venv\Scripts\python.exe scripts\ingest_pcap.py "D:\wids-ai-data\pcaps\$(basename "$pcap_path")"
  # or post+analyze:
  .\.venv\Scripts\python.exe scripts\ingest_pcap.py "D:\wids-ai-data\pcaps\$(basename "$pcap_path")" --post --analyze --api http://127.0.0.1:8010

Notes:
  - WIDS is passive. This script captures only; it does not inject/deauth.
  - Keep captures/sidecars out of Git (they may contain MACs/SSIDs).
NEXT
