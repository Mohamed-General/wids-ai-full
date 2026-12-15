#!/usr/bin/env bash
# Start the whole WIDS stack on Kali with one command.
#
#   sudo wids-up
#
# Starts wids-api (dashboard + SQLite), the capture service (monitor mode +
# detector + live alerts), and Ollama when that unit exists. It verifies the
# capture interface first, so a missing USB adapter fails with a clear message
# instead of a systemd restart loop.
set -uo pipefail

DEFAULTS=/etc/default/wids
IFACE=wlan0
PORT=8000

if [[ -r $DEFAULTS ]]; then
  # shellcheck disable=SC1090
  . "$DEFAULTS"
  IFACE="${WIDS_CAPTURE_IFACE:-$IFACE}"
  PORT="${WIDS_API_PORT:-$PORT}"
fi

if [[ $(id -u) -ne 0 ]]; then
  echo "wids-up: run with sudo (monitor mode and services need root)." >&2
  exit 1
fi

if ! command -v systemctl >/dev/null 2>&1; then
  echo "wids-up: systemd is required." >&2
  exit 1
fi

if ! ip link show "$IFACE" >/dev/null 2>&1; then
  echo "wids-up: interface '$IFACE' not found." >&2
  echo "Attach the ALFA adapter to the VM (VM > Removable Devices > MediaTek > Connect)," >&2
  echo "wait for it to appear, then run this command again." >&2
  ip -br link >&2 || true
  exit 2
fi

# A previous failed start leaves systemd's rate limit in place.
systemctl reset-failed wids-monitor >/dev/null 2>&1 || true

echo "starting wids-api ..."
if ! systemctl start wids-api; then
  echo "wids-up: wids-api failed; recent status:" >&2
  systemctl --no-pager --lines=20 status wids-api >&2 || true
  exit 3
fi

if systemctl list-unit-files ollama.service 2>/dev/null | grep -q '^ollama\.service'; then
  systemctl start ollama >/dev/null 2>&1 || true
elif systemctl list-unit-files wids-ollama.service 2>/dev/null | grep -q '^wids-ollama\.service'; then
  systemctl start wids-ollama >/dev/null 2>&1 || true
fi

echo "starting wids-monitor ..."
if ! systemctl start wids-monitor; then
  echo "wids-up: wids-monitor failed; recent log:" >&2
  journalctl -u wids-monitor -n 25 --no-pager >&2 || true
  exit 4
fi

health=""
if command -v curl >/dev/null 2>&1; then
  for _ in 1 2 3 4 5 6 7 8 9 10; do
    health=$(curl -fsS "http://127.0.0.1:${PORT}/api/health" 2>/dev/null) || health=""
    [[ -n $health ]] && break
    sleep 0.5
  done
  if [[ -n $health ]]; then
    echo "health: $health"
  else
    echo "warning: API did not answer /api/health yet; check: journalctl -u wids-api -n 30" >&2
  fi
fi

addr=$(hostname -I 2>/dev/null | awk '{print $1}')
echo
echo "WIDS is starting."
echo "  dashboard: http://${addr:-127.0.0.1}:${PORT}/"
echo "  capture  : ${IFACE} (monitor mode)"
echo "  logs     : journalctl -u wids-monitor -f"
echo "  stop     : sudo wids-down"
