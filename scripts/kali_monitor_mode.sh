#!/usr/bin/env bash
# Put the capture interface into monitor mode and tune the channel.
# Called by wids-monitor.service before TShark starts. Passive only: this script
# changes interface state, never transmits.
set -euo pipefail

IFACE="${WIDS_CAPTURE_IFACE:-wlan0}"
CHANNEL="${WIDS_CAPTURE_CHANNEL:-}"

if ! command -v iw >/dev/null 2>&1; then
  echo "wids-monitor-mode: 'iw' is not installed (apt install iw)" >&2
  exit 1
fi

if ! ip link show "$IFACE" >/dev/null 2>&1; then
  echo "wids-monitor-mode: interface '$IFACE' does not exist" >&2
  ip -brief link >&2 || true
  exit 1
fi

# NetworkManager will fight a manual monitor-mode change unless it lets go.
if command -v nmcli >/dev/null 2>&1; then
  nmcli device set "$IFACE" managed no >/dev/null 2>&1 || true
fi

rfkill unblock wifi >/dev/null 2>&1 || true

ip link set "$IFACE" down
iw dev "$IFACE" set type monitor
ip link set "$IFACE" up

if [[ -n "$CHANNEL" ]]; then
  iw dev "$IFACE" set channel "$CHANNEL"
fi

echo "wids-monitor-mode: $IFACE is now:"
iw dev "$IFACE" info | sed -n '1,12p'
