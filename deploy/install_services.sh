#!/usr/bin/env bash
# Install WIDS AI as boot services on Kali (or any systemd host).
#
# Run from the project root as root:
#   sudo ./deploy/install_services.sh
#
# It installs: wids-api (API + dashboard), wids-monitor (passive capture),
# the monitor-mode helper, and enables Ollama when it is present.
set -euo pipefail

if [[ ${EUID} -ne 0 ]]; then
  echo "run as root: sudo $0" >&2
  exit 1
fi

APP_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
if [[ ! -x "${APP_DIR}/.venv/bin/python" ]]; then
  echo "error: ${APP_DIR}/.venv/bin/python not found; create the venv first" >&2
  exit 1
fi

echo "project : ${APP_DIR}"

install -m 755 "${APP_DIR}/scripts/kali_monitor_mode.sh" /usr/local/sbin/wids-monitor-mode
install -m 755 "${APP_DIR}/deploy/wids-up.sh" /usr/local/sbin/wids-up
install -m 755 "${APP_DIR}/deploy/wids-down.sh" /usr/local/sbin/wids-down

for unit in wids-api wids-monitor; do
  sed "s|__APP_DIR__|${APP_DIR}|g" "${APP_DIR}/deploy/systemd/${unit}.service" \
    > "/etc/systemd/system/${unit}.service"
  chmod 644 "/etc/systemd/system/${unit}.service"
done

if [[ ! -f /etc/default/wids ]]; then
  cat > /etc/default/wids <<'EOF'
# WIDS AI runtime configuration (systemd EnvironmentFile)
WIDS_DATA_DIR=/var/lib/wids
WIDS_API_HOST=0.0.0.0
WIDS_API_PORT=8000
WIDS_CAPTURE_IFACE=wlan0
WIDS_CAPTURE_CHANNEL=6
WIDS_OLLAMA_BASE_URL=http://127.0.0.1:11434
# Uncomment to allow start/stop from a non-loopback browser:
# WIDS_CONTROL_TOKEN=change-me-to-a-long-random-string
EOF
  echo "config  : /etc/default/wids (edit the interface/channel there)"
else
  echo "config  : /etc/default/wids already exists, left untouched"
fi

# Ollama: keep the official unit if the installer created one.
if systemctl list-unit-files --no-legend ollama.service 2>/dev/null | grep -q '^ollama\.service'; then
  echo "ollama  : official unit found"
elif command -v ollama >/dev/null 2>&1; then
  OLLAMA_USER=root
  if id ollama >/dev/null 2>&1; then OLLAMA_USER=ollama; fi
  sed "s|__OLLAMA_USER__|${OLLAMA_USER}|g; s|User=ollama|User=${OLLAMA_USER}|g; s|Group=ollama|Group=${OLLAMA_USER}|g" \
    "${APP_DIR}/deploy/systemd/wids-ollama.service" > /etc/systemd/system/wids-ollama.service
  systemctl enable wids-ollama.service
  echo "ollama  : installed wids-ollama.service (User=${OLLAMA_USER})"
else
  echo "ollama  : not installed; AI reports will use the template fallback"
fi

mkdir -p /var/lib/wids
systemctl daemon-reload
systemctl enable wids-api.service wids-monitor.service

cat <<'EOF'

Enabled:
  wids-api      -> API + dashboard on the configured port
  wids-monitor  -> passive capture (root, monitor mode)

Start now:
  systemctl start wids-api wids-monitor

Check:
  systemctl status wids-api wids-monitor --no-pager
  journalctl -u wids-monitor -f
  curl -s http://127.0.0.1:8000/api/control/status

The dashboard has Start/Stop/Restart buttons. If you access it from another
machine, set WIDS_CONTROL_TOKEN in /etc/default/wids; otherwise control is
loopback-only.
EOF
