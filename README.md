# WIDS AI — WiFi Intrusion Detection System

> Passive 802.11 intrusion detection with deterministic rules, a RandomForest
> classifier trained on AWID3, an LLM analyst, and a live dashboard.

![python](https://img.shields.io/badge/python-3.13-blue)
![tests](https://img.shields.io/badge/tests-passing-brightgreen)
![platform](https://img.shields.io/badge/platform-Linux%20%7C%20Windows-lightgrey)
![status](https://img.shields.io/badge/status-lab--ready-orange)

WIDS AI listens to Wi-Fi management frames in monitor mode, turns them into
5-second windows, and raises evidence-backed alerts. Nothing is injected and
nothing is cracked: the sensor only reads the air.

## Features

- **Six alert families**: deauth, auth anomaly, evil twin, rogue AP, beacon
  flood, suspicious scanning.
- **Two independent detectors**: deterministic protocol rules (work on any
  hardware) and a RandomForest model trained on AWID3.
- **Evidence discipline**: every alert carries the BSSID, MACs, channel, RSSI
  and frame counts taken from the capture — never invented.
- **LLM analyst** (Ollama, local): writes the report, never the facts.
- **Telegram notifications** with per-source throttling (60 s).
- **Dashboard** with live alerts, filters, charts and HTML export.

## Architecture

```
wlan0 (monitor) ──► tshark ──► 5 s windows ──┬─► protocol rules ─┐
                                             └─► RandomForest ───┤
                                                                 ▼
                                                     POST /api/alerts
                                                                 │
                        ┌────────────────────────────────────────┤
                        ▼                                        ▼
                 SQLite (evidence)                      Telegram (throttled)
                        │
                        ▼
            LLM analyst (Ollama) ──► report ──► dashboard
```

## Detection matrix

| Alert | Source | Trigger | Confidence |
|---|---|---|---|
| `deauth` | rule | ≥ 50 subtype-12 frames / 5 s | 0.00 |
| `deauth` | model | ≥ 60 frames, p ≥ 0.50 | model |
| `auth_anomaly` | rule | ≥ 50 subtype-10 frames / 5 s | 0.00 |
| `auth_anomaly` | model | Disas/(Re)Assoc ≥ 60 frames | model |
| `scanning` | rule | ≥ 100 probe requests / 5 s from one MAC | 0.00 |
| `evil_twin` | rule | one SSID, two vendors, ≥ 20 beacons | 0.00 |
| `evil_twin` | rule | clone: repeated seq + TSF regressions | 0.00 |
| `beacon_flood` | rule | ≥ 60 BSSIDs and ≥ 150 beacons | 0.00 |
| `rogue_ap` | model | ≥ 30 frames, p ≥ 0.50, RSSI ≥ -80 dBm | model |

## Quick start

### Linux (live capture)

```bash
python3.13 -m venv .venv && ./.venv/bin/pip install -r requirements.txt
sudo ./deploy/install.sh            # systemd units + /etc/default/wids
sudo systemctl start wids-api wids-monitor
xdg-open http://127.0.0.1:8000
```

### Windows (API, dashboard, pcap analysis)

```powershell
py -3.13 -m venv .venv
.\.venv\Scripts\pip install -r requirements.txt
.\.venv\Scripts\python.exe -m uvicorn --app-dir src backend.main:app
```

Windows has no monitor mode: use `scripts\ingest_pcap.py` on a capture taken
elsewhere.

## Repository layout

```
src/
├── ai_agent/     LLM analyst, prompt templates, guardrails
├── backend/      FastAPI app, alert service, Telegram notifier
├── config/       typed settings + logging
└── detection/    model, windows, protocol rules, tshark ingest
dashboard/        single-page UI
scripts/          capture, replay, ingest, verification, maintenance
tests/            166 pytest cases
docs/             architecture, deployment, checklists
models/           trained RandomForest artifacts
```

## Verify it works

```bash
./.venv/bin/python -m pytest tests -q            # unit + API tests
./.venv/bin/python scripts/verify_detection.py   # 7/7 attack families
```

`verify_detection.py` builds synthetic frames and asserts that each family
raises its alert. It needs no adapter and no capture.

## API

| Route | Purpose |
|---|---|
| `GET /api/health` | service + database status |
| `GET /api/stats` | alert and report counters |
| `GET /api/alerts` | list with type/severity filters |
| `POST /api/alerts` | ingest an alert from the sensor |
| `GET /api/alerts/{id}/report` | LLM report |
| `POST /api/alerts/{id}/analyze` | generate the report |

## Documentation

- [`docs/PROJECT_GUIDE.md`](docs/PROJECT_GUIDE.md) — full project guide
- [`docs/SCANNING_DETECTION.md`](docs/SCANNING_DETECTION.md) — probe-flood rule
- [`docs/KALI_DEPLOY.md`](docs/KALI_DEPLOY.md) — Kali deployment
- [`docs/VM_TEST_CHECKLIST.md`](docs/VM_TEST_CHECKLIST.md) — lab checklist

## Limitations

- Passive only: the sensor observes, it never blocks or injects.
- One channel at a time; multi-channel needs a hopping scheduler.
- Hidden SSIDs stay hidden (`ssid = null`).
- A model probability is a score, not proof of an attack.
- Deterministic rules are thresholds: tuning is environment-specific.

## License

Academic / educational use. AWID3 data remains under its original license.








