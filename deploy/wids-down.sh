#!/usr/bin/env bash
# Stop the whole WIDS stack on Kali.
#
#   sudo wids-down
set -uo pipefail

if [[ $(id -u) -ne 0 ]]; then
  echo "wids-down: run with sudo." >&2
  exit 1
fi

systemctl stop wids-monitor 2>/dev/null || true
systemctl stop wids-api 2>/dev/null || true
echo "WIDS stopped (wids-monitor, wids-api)."
echo "Ollama was left running; stop it with: sudo systemctl stop ollama"
