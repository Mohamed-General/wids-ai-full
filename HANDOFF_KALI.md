# HANDOFF — continue this project on Kali

This file is the authoritative handoff from the previous session. Read it fully
before changing anything. It records what is built, what is verified, what is
broken right now, and the exact next steps.

Project: **WIDS AI** — passive Wi-Fi intrusion detection with a local LLM
analyst. Backend + detector + dashboard run on Kali; the ALFA adapter is the
only sensor.

---

## 1. Where everything is on Kali

| Item | Path |
|---|---|
| Code | `~/wids-ai-full/wids-ai` |
| Data (datasets, pcaps) | `~/wids-ai-full/data` |
| AWID3 CSV chunks | `~/wids-ai-full/data/datasets/awid3` (105 files, 6.36 GB) |
| Model | `~/wids-ai-full/wids-ai/models/awid3_rf_v1_temporal.joblib` (59 MB) |
| Service DB | `/var/lib/wids/wids.db` |
| Service config | `/etc/default/wids` |
| Units | `/etc/systemd/system/wids-api.service`, `wids-monitor.service`, `wids-ollama.service` |
| Monitor-mode helper | `/usr/local/sbin/wids-monitor-mode` |
| venv | `~/wids-ai-full/wids-ai/.venv` |

Earlier copy of a manual-run DB exists at `~/wids-ai-full/data/wids.db`.
The export source is on the Windows host:
`D:\wids-ai-data\export\wids-ai-full-20261130` (208 files, `MANIFEST.sha256`).

---

## 2. What the system does

```
ALFA (monitor mode, one channel) -> tshark -l -> 15 features -> RandomForest
    -> 5 s windows -> POST /api/alerts -> SQLite -> dashboard (API LIVE)
    -> optional AI report (Ollama qwen2.5:1.5b, or template fallback)
```

- Detector: Random Forest, 300 trees, 15 features, temporal split.
  Selected artifact: `awid3_rf_v1_temporal` (macro F1 0.927, accuracy 0.978).
  Deauth recall is the weak spot (0.583) — frame-level, not incident-level.
- Classes: Normal, Deauth, Disas, (Re)Assoc, RogueAP, Evil_Twin.
- Windows: 5 s; alert thresholds per window: deauth 60, auth_anomaly 60,
  evil_twin 15, rogue_ap 10 predicted frames.
- Window closes when a frame from a later window arrives; 1 s idle grace.
  Latency ≈ 5 s after the burst starts, plus AI report time.
- Deterministic alert ids: repeat ingestion returns HTTP 409 `exists`.
- Evidence (MAC/BSSID/SSID/channel/RSSI) is taken verbatim from flagged frames;
  if there is no usable BSSID the window is skipped, never invented.

### In-scope attacks
Deauthentication, Evil Twin, Rogue AP, suspicious scanning, authentication
anomalies. No DoS, brute force, port scanning, cracking. Passive capture only;
the ESP32 Marauder is the only transmitter, on an AP the operator owns.

---

## 3. Verified state

- Full test suite: **140 passed** on Windows and **137 passed** on Kali before
  the last 3 live-monitor tests were added (run `pytest` again to confirm 140).
- AWID3 corpus verified: 105 chunks, all containing attack rows.
  Attack rows: Deauth 30,101 (official 38,942 — 8,841 missing in short chunks),
  Disas 75,131, (Re)Assoc 5,502, Rogue_AP 1,310, Evil_Twin 104,827.
- Held-out replay (real numbers, reproducible):
  `Deauth_31.csv` → 5 deauth alerts, frames 574/734/593/638/237, actual
  1,019/1,271/981/1,068/399, conf 0.97, BSSID `0C:9D:92:54:FE:34`.
- API live on Kali: `wids-api.service` active, uvicorn `0.0.0.0:8000`,
  health DB `/var/lib/wids/wids.db`, 27 alerts / 2 reports (11 demo + 16 replay).
- Control API: `GET /api/control/status`, `POST /api/control/{start|stop|restart}`
  for unit `wids-monitor`. Loopback allowed without token; remote requires
  `WIDS_CONTROL_TOKEN` and header `X-WIDS-Token`.
- Dashboard: real rows only, **live-only by default**; SOURCE filter
  (`live only` / `live + replay`) is the explicit opt-in. No demo fixtures,
  no fallback data. Chips: API LIVE / API · REPLAY / API · NO LIVE /
  API · NO ALERTS / API OFFLINE.

Useful commands:

```bash
curl -s http://127.0.0.1:8000/api/health
curl -s http://127.0.0.1:8000/api/control/status
curl -s http://127.0.0.1:8000/api/stats
systemctl status wids-api wids-monitor --no-pager
journalctl -u wids-monitor -n 40 --no-pager
```

---

## 4. CURRENT BLOCKER (start here)

**The ALFA adapter disappeared from the VM.**

Last working state: `wlan0`, monitor mode, channel 11, addr
`00:c0:ca:b9:b8:af`. Then:

```
iw dev wlan0 info  ->  command failed: No such device (-19)
```

This is not caused by `systemctl stop wids-monitor`. It is USB passthrough or
adapter power/reset.

### Recover the adapter

```bash
lsusb | grep -Ei '0e8d|mediatek|alfa'
ip -br link
iw dev
rfkill list
sudo dmesg -T | tail -60
```

- No `0e8d:7961` in `lsusb` → reconnect it in VMware:
  **VM → Removable Devices → MediaTek Wireless_Device → Disconnect → Connect**,
  or unplug/replug. Check the interface name; it may return as `wlan1`.
- Present in `lsusb` but no netdev → reload driver:

```bash
sudo modprobe -r mt7921u
sudo modprobe mt7921u
sleep 3
ip -br link
```

- `dmesg` errors `-71` / `device descriptor read` → USB power/VM arbitration.
  Use a USB 3.x port, avoid a hub, reconnect after VM suspend/snapshot.

### Then set monitor mode + channel

```bash
sudo systemctl stop wids-monitor
sudo WIDS_CAPTURE_IFACE=wlan0 WIDS_CAPTURE_CHANNEL=11 ./scripts/kali_monitor_mode.sh
iw dev wlan0 info          # must say type monitor, channel 11
```

Channel 11 was chosen because `airodump-ng` showed the owned/visible APs there
(ETISALAT ch 11, HONER X6 ch 11); there was **no AP on channel 6**.

---

## 5. The detection gap that remains after the adapter is back

Three live runs captured 9,129 / 5,255 / 9,971 frames. Every window classified
**Normal**; `--explain` showed management subtypes only 8 (beacon), 13 (action),
5 (probe response), 4 (probe request) — **subtype 12 (deauthentication) never
appeared**. A later burst was dominated by `type=2` data frames
(`types[2:5837]`), not deauth.

Conclusion: capture and model are healthy; the ESP32 was not delivering deauth
frames to the listened channel. Do not lower thresholds to "fix" this.

### Confirm with raw TShark

```bash
sudo systemctl stop wids-monitor
iw dev wlan0 info
sudo timeout 15 tshark -i wlan0 -Y "wlan.fc.type_subtype == 0x0c" -c 5
sudo timeout 10 tshark -i wlan0 -T fields -e wlan.fc.type -e wlan.fc.subtype \
  | sort | uniq -c | sort -rn | head
```

- `0 12` must appear while the ESP32 is firing. If it does not, the problem is
  the transmitter, its mode, its channel, or the target AP — not the detector.
- ESP32 Marauder must be in **Deauth** mode, targeting an AP you own on the
  **same channel** the adapter is tuned to.
- A single monitor radio sees one channel at a time. Options: fix the AP to one
  channel (recommended), channel hopping (misses frames; offered as `--hop` but
  not implemented), or multiple adapters.

### Diagnostic mode (already implemented)

```bash
sudo .venv/bin/python scripts/live_monitor.py --iface wlan0 --explain --duration 60
```

One line per window:

```
window 22:07:40Z frames=697 Normal:697 alerts=0 skipped=0 types[0:135,2:562] mgmt[8:96]
```

- `types[...]` = frame types (0 management, 1 control, 2 data).
- `mgmt[...]` = management subtypes; **`12:` is deauthentication**.
- `deauth_reason[...]` = reason codes on subtype 12 frames.
- No `12:` during the attack → fix capture/transmitter.
- `12:` present but model says Normal → model/hardware domain gap; next step is a
  deterministic deauth rule fallback (type 0 + subtype 12 + measured rate +
  reason code), kept separate from model probability, then recalibration with
  live-like frames.

---

## 6. Run the full stack

```bash
cd ~/wids-ai-full/wids-ai
. .venv/bin/activate

# API + dashboard (systemd)
sudo systemctl start wids-api
# live capture (systemd; runs monitor-mode helper first)
sudo systemctl start wids-monitor

# or manually, monitor side:
sudo .venv/bin/python scripts/live_monitor.py --iface wlan0 \
  --api http://127.0.0.1:8000 --post --analyze
```

- Dashboard: `http://127.0.0.1:8000/` (or `http://<kali-ip>:8000` with token).
- `/etc/default/wids` controls iface, channel, port, data dir, Ollama URL.
  After editing: `sudo systemctl restart wids-api wids-monitor`.
- `wids-monitor` was disabled at boot until the adapter is stable:
  `sudo systemctl enable wids-monitor` when ready.

### AI (optional, not installed on Kali yet)

```bash
curl -fsSL https://ollama.com/install.sh | sh
ollama pull qwen2.5:1.5b
```

Chip flips to online within 5 s; DB reports then use `generated_by=model`.
Without Ollama, reports are `generated_by=template` and that is labelled.
Alternative: point `WIDS_OLLAMA_BASE_URL` at the Windows host's Ollama
(`OLLAMA_HOST=0.0.0.0` there), lab network only.

### Useful CLIs

```bash
python scripts/replay_awid_alerts.py ../data/datasets/awid3/Deauth_31.csv
python scripts/ingest_pcap.py <capture.pcapng>            # dry run
python scripts/scan_awid_chunks.py ../data/datasets/awid3
python scripts/classify_awid_chunk.py ../data/datasets/awid3/Deauth_31.csv
python -m pytest -q -o addopts=""
```

Expected replay for `Deauth_31.csv`: 5 alerts, frames 574/734/593/638/237.

---

## 7. Safety rules (non-negotiable)

- Passive capture only. Never inject, deauth, or crack from Kali.
- Only transmit (ESP32) against an AP you own, on an isolated lab network.
- Do not attack, probe, or deauth networks you do not own.
- No fake data: the dashboard shows real rows only; demo rows are filtered.
- Model probability is evidence, not proof. AI reports must not invent MACs or
  evidence; the backend verifies this (`verified=true` only then).
- PCAPs, MACs, `.env`, `kaggle.json`, and the DB stay out of Git.
- Do not lower detection thresholds without measured data.

---

## 8. Open items

1. Recover `wlan0` (USB passthrough) — section 4.
2. Confirm subtype 12 with raw TShark while ESP32 fires — section 5.
3. First real live alert end to end (dashboard API LIVE) and AI report.
4. If subtype 12 present but missed: add deterministic deauth rule fallback.
5. Optional: install Ollama on Kali; enable `wids-monitor` at boot.
6. Security: the Kaggle API token used earlier was pasted into chat and must be
   revoked/rotated on kaggle.com.
7. Optional cleanup: purge `source='demo'` alerts from `/var/lib/wids/wids.db`.

---

## 9. Key files

```
backend/main.py, backend/routes.py, backend/control.py, backend/db.py
detection/features.py     # 15 features, class/label mapping
detection/awid.py         # chunk reading, sampling, splits
detection/model.py        # train/evaluate/save/load bundle
detection/windows.py      # frame predictions -> alert windows + evidence
detection/pcap.py         # TShark batch + live stream, record mapping
detection/live.py         # real-time buffer, run_live, --explain summaries
scripts/train_detection_model.py
scripts/replay_awid_alerts.py
scripts/ingest_pcap.py
scripts/live_monitor.py
scripts/kali_monitor_mode.sh
ai_agent/                 # schema-constrained analyst (Ollama)
dashboard/index.html      # real rows only, live-only default, control bar
deploy/install_services.sh
deploy/systemd/*.service
docs/KALI_DEPLOY.md       # deployment + troubleshooting
docs/VM_TEST_CHECKLIST.md # 14-phase VM checklist
docs/PLAN.md              # protocol and phase acceptance criteria
README.md                 # current status and metrics
```

Read `README.md`, `docs/KALI_DEPLOY.md`, and `docs/PLAN.md` before modifying
code. Run `pytest` before and after changes.

---

## 10. Update — 2026-12-02 (Kali, after the blocker)

**The adapter is back.** `0e8d:7961` is enumerated and `wlan0` exists again after
the VM reboot; `wids-monitor` had failed only because it started before USB was
ready. Monitor mode is applied by the unit helper: `addr 00:c0:ca:b9:b8:af`,
`type monitor`, **channel 6** — `/etc/default/wids` says 6 and the strongest
2.4 GHz AP (`ETISALAT`, BSSID `40:86:CB:CA:79:4B`, signal 100) is on 6, not 11.
The 11 in section 4 is stale for the current environment.

**Transmitter still not confirmed.** Two raw captures with the ESP32 Marauder in
Deauth mode against `ETISALAT` 2.4 GHz on channel 6 produced **zero** subtype 12
frames:

- 45 s, service running: 86,199 frames; `1:12` = 22,060 (CTS), `2:12` = 1,421
  (null data), `0:12` = **0**.
- 60 s, `wids-monitor` stopped: 195,965 frames; `0:12` = **0**, 785+ beacons
  received. (`1:12`/`2:12` are not deauth — only `0` + `12` is.)

So the capture/adapter side hears the channel, and the missing piece is still the
transmitter/target: attack not actually running, no associated client to deauth,
wrong channel on the device, or antenna/power. Do not lower thresholds.

**Live-window bug fixed while testing.** A slow classifier made the 1 s idle-grace
flush the next window after its first frame, so one window was emitted twice
(seen live: 20 windows in 60 s, mostly `1 frame` + `rest`, same start). Now the
reader refreshes the idle clock (`LiveWindowBuffer.touch()`), an emitted window
start is never emitted again, and late frames are counted (`Late frames` in the
summary). Validated live: 35 s → 8 windows, no duplicate starts.

**Tests:** 145 passed (14 live-monitor tests, 3 new evil-twin evidence tests).
`README.md` and `docs/KALI_DEPLOY.md` updated; the export share was re-synced.

**False-positive `evil_twin` fixed (2026-12-02).** The first live alert
(`ALT-1796252060-eviltwin-565f5a75`) was a model false positive: the operator
ran **deauth only**, no evil twin. The anchored frames were a client
reconnection (`src D6:06:B5:C2:72:45`, no SSID); only one BSSID advertised
ETISALAT. The model labelled 15 of 6,132 frames `Evil_Twin` at mean confidence
0.55, and the count-only rule fired. **Thresholds were not changed.** Instead
`detection/windows.py` now requires deterministic twin evidence before an
`evil_twin` alert: the anchored frames must carry an SSID that at least two
distinct unicast BSSIDs advertise in the same window. Single-AP predictions are
skipped and counted as `Skipped windows ... (no usable evidence)`. Tests cover
the observed false positive, a single-BSSID prediction, and a true two-BSSID
case. The false alert row and its exported HTML are not valid evidence and
should be removed from the live database before quoting counts.

**Standalone alert export.** `scripts/export_alert_html.py` renders one stored
alert (and its report) to a self-contained HTML file, e.g.
`--latest --type evil_twin` -> `reports/evil-twin-<id>.html`. It reads only
`/api/alerts/{id}` and `/api/alerts/{id}/report`, so the page cannot contain
demo or invented evidence.

