# Running the whole stack on Kali (real-time alerts)

This is the deployment used when the ALFA adapter is on the Kali host and alerts
must appear while the attack is still running. Windows is not involved in the
capture path.

```
ALFA (monitor) -> tshark stream -> RandomForest -> 5 s window
      -> POST /api/alerts -> SQLite -> dashboard (API LIVE)
      -> optional AI report (Ollama on Kali or on the Windows host)
```

Latency is one window: an attack that starts at `t` raises its alert around
`t + 5 s`, as soon as the first frame of the next window arrives. If the burst is
the last traffic on the channel, a 1 s idle timeout flushes and classifies it.
The AI report, when requested, adds 1–5 s.

## 1. What Kali needs

| Item | Check |
|---|---|
| ALFA AWUS036AXM visible as USB | `lsusb \| grep -i media` → MediaTek 7961 |
| Driver exposes monitor mode | `iw list \| grep -A8 "Supported interface modes"` → `* monitor` |
| Interface name | `ip link` (usually `wlan0`; never assume `wlan1`) |
| TShark | `tshark -v` (install: `sudo apt install tshark`) |
| Python | `python3 -V` (3.11+; project targets 3.13) |
| Disk | ~500 MB for code + model + DB (datasets are not needed to run) |

If the adapter is passed into a VMware/VirtualBox Kali VM, connect it from the
VM menu first (**Removable Devices → ALFA → Connect**). A VM without USB
passthrough cannot see the radio at all.

## 2. Copy the project and install

On the Windows host, from the project root:

```powershell
# code + trained model; no datasets, no .venv, no logs
scp -r config detection backend ai_agent scripts models requirements*.txt dashboard docs kali@<kali-ip>:~/wids-ai/
```

On Kali:

```bash
cd ~/wids-ai
python3 -m venv .venv
. .venv/bin/activate
python -m pip install --upgrade pip
pip install -r requirements.txt
sudo apt install -y tshark
```

Create `.env` (never committed):

```dotenv
WIDS_DATA_DIR=/home/kali/wids-data
WIDS_API_HOST=0.0.0.0
WIDS_API_PORT=8000
# only if Ollama runs on the Windows host and is exposed on the LAN:
# WIDS_OLLAMA_BASE_URL=http://192.168.1.10:11434
```

`WIDS_DATA_DIR` must be writable by the user that runs the API; SQLite lives at
`$WIDS_DATA_DIR/wids.db`.

## 3. Put the adapter in monitor mode

```bash
sudo ip link set wlan0 down
sudo iw dev wlan0 set type monitor
sudo ip link set wlan0 up
sudo iw dev wlan0 set channel 6     # match the lab AP; ESP32 Marauder is 2.4 GHz only
iw dev wlan0 info                    # type: monitor, channel: 6
```

Sanity check before starting the app:

```bash
sudo tshark -i wlan0 -c 10
```

You should see beacon/probe frames. No frames usually means wrong channel, a
5 GHz-only target, or the adapter is not really in monitor mode.

## 4. Start the API and the live monitor

Terminal 1 (normal user, serves the dashboard and stores alerts):

```bash
cd ~/wids-ai
. .venv/bin/activate
uvicorn backend.main:app --host 0.0.0.0 --port 8000
```

Dashboard: `http://<kali-ip>:8000/` — the page calls the same origin, so no
`?api=` is needed. The chip shows **API LIVE** when alerts are not demo rows.

Terminal 2 (root, because raw capture needs privileges):

```bash
cd ~/wids-ai
sudo .venv/bin/python scripts/live_monitor.py \
  --iface wlan0 \
  --api http://127.0.0.1:8000 \
  --post --analyze
```

Useful flags:

| Flag | Meaning |
|---|---|
| `--window 5` | aggregation window (default 5 s) |
| `--min-confidence 0.5` | ignore low-confidence frame predictions |
| `--duration 120` | stop after 120 s (default: until Ctrl-C) |
| `--max-alerts 5` | stop after 5 alerts |
| `--jsonl alerts.jsonl` | append every alert payload as JSON lines |
| `--model PATH` | use another artifact |

The monitor does **not** change interface state and does **not** transmit. If
you prefer not to run it as root:

```bash
sudo setcap cap_net_raw,cap_net_admin=eip "$(readlink -f .venv/bin/python)"
```

## 5. Install as boot services (recommended)

```bash
sudo ./deploy/install_services.sh
```

The installer writes the units, puts the monitor-mode helper in
`/usr/local/sbin/wids-monitor-mode`, creates `/etc/default/wids`, and enables
`wids-api` and `wids-monitor` (plus Ollama when it is installed).

`/etc/default/wids`:

```dotenv
WIDS_DATA_DIR=/var/lib/wids
WIDS_API_HOST=0.0.0.0
WIDS_API_PORT=8000
WIDS_CAPTURE_IFACE=wlan0
WIDS_CAPTURE_CHANNEL=6
WIDS_OLLAMA_BASE_URL=http://127.0.0.1:11434
# WIDS_CONTROL_TOKEN=change-me-to-a-long-random-string
```

Start and inspect:

```bash
sudo systemctl start wids-api wids-monitor
systemctl status wids-api wids-monitor --no-pager
journalctl -u wids-monitor -f
curl -s http://127.0.0.1:8000/api/control/status
```

Monitor mode does not survive a reboot; `wids-monitor` runs
`wids-monitor-mode` as `ExecStartPre`, so the interface is reconfigured before
TShark starts. The helper also tells NetworkManager to leave the adapter alone.

### Browser control

The dashboard now has a **Capture** bar: Start / Stop / Restart, the live unit
state, interface, channel and whether the AI backend is reachable. It calls:

| Endpoint | Purpose |
|---|---|
| `GET /api/control/status` | read-only state, safe to poll |
| `POST /api/control/start` | start `wids-monitor` |
| `POST /api/control/stop` | stop capture, API keeps running |
| `POST /api/control/restart` | restart after a channel change |

Access rules:

- From `127.0.0.1` control works without configuration.
- From another machine you must set `WIDS_CONTROL_TOKEN` in
  `/etc/default/wids`, restart `wids-api`, and paste the token into the field in
  the Capture bar (kept in `sessionStorage`, never written to disk).

### Security note for running as root

The units run the API as `root` because the operator chose `sudo` for the whole
stack. That is convenient but broader than necessary: the API serves a web page
and can start/stop a root unit. If the dashboard is reachable from the LAN,
always set `WIDS_CONTROL_TOKEN`, or switch `wids-api.service` to `User=kali` and
grant only:

```sudoers
kali ALL=(root) NOPASSWD: /usr/bin/systemctl start wids-monitor, /usr/bin/systemctl stop wids-monitor, /usr/bin/systemctl restart wids-monitor
```

The API itself never captures; only `wids-monitor` needs root.

## 6. Verify end to end

1. `curl -s http://127.0.0.1:8000/api/health` → `{"status":"ok",...}`.
2. Start the monitor, confirm it prints `interface : wlan0` and receives frames.
3. Run the ESP32 Marauder deauth scenario against the isolated lab AP.
4. Within ~10 s the monitor prints a `deauth` alert and the dashboard row appears.
5. With `--analyze`, open the alert: the report must cite only MACs/BSSIDs from
   the evidence. If Ollama is down the report is generated by the template and
   labelled as such.

A quiet capture that produces no alert is a valid result — it is not a failure
and it must not be "fixed" by lowering thresholds without new measurements.

## 7. Troubleshooting

| Symptom | Likely cause |
|---|---|
| `tshark: There are no interfaces on which a capture can be done` | not root / no `CAP_NET_RAW` |
| `iw ... set type monitor` fails | driver or USB passthrough missing |
| 0 frames, interface up | wrong channel or 5 GHz target on a 2.4 GHz radio |
| Alerts never appear | channel mismatch, thresholds not reached, or monitor posting to the wrong `--api` |
| `HTTP 409 exists` | the same window was posted twice (deterministic alert id) — not an error |
| Dashboard shows DEMO DATA | API unreachable from the browser; check host/port |
| `port 8000 busy` | another service; change `WIDS_API_PORT` and `--api` together |

### Diagnosing "frames arrive but no alert"

The monitor prints one line per window with `--explain`, showing what the model
predicted and whether the window crossed a threshold:

```bash
sudo systemctl stop wids-monitor
sudo .venv/bin/python scripts/live_monitor.py --iface wlan0 --explain --duration 60
```

```
  window 11:52:10Z frames=1,204 Normal:1196 Deauth:8 alerts=0 skipped=0 types[0:96,2:1108] mgmt[8:90,12:6] deauth_reason[7:6]
  window 11:52:15Z frames=  986 Normal:  11 Deauth:975 alerts=1 skipped=0 types[0:986] mgmt[12:975] deauth_reason[7:975]
```

The `types[...]` part splits management (0), control (1) and data (2)
frames; `mgmt[...]` counts management subtypes (`12` is deauthentication, `8` is
beacon) and `deauth_reason[...]` counts reason codes on subtype 12. These counts
come from the frames, not the model:

- `types[2:...]` dominating a burst means the flood is data traffic, not deauth.
- No `12:` in `mgmt` during the attack means the deauth frames never reached this
  channel/adapter — fix the channel or the ESP32 target first.
- `12:` is present but the model says `Normal` means the model does not recognise
  the hardware's frames; do not lower thresholds before checking this.
- `%CPU` near zero in `ps` means no frames are arriving (channel/adapter).
- `alerts=1` with no row in the dashboard means the POST failed; check
  `journalctl -u wids-monitor` and the `--api` value.
- `Late frames` in the summary counts frames that arrived after their window was
  already classified. They are counted, never used to raise a second alert for the
  same window start (one window = one deterministic alert id).

## 8. Safety rules

- Passive capture only. The Kali side never injects, deauths, or cracks.
- The ESP32 is the only transmitter, on an isolated lab AP you own.
- PCAPs, MAC addresses, and the database stay out of Git.
- A model probability is not proof; the AI report must not invent evidence.
