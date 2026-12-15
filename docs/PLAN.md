# WIDS AI — Revised Plan (2026-11-22)

This plan replaces the AWID-first path with a **local, labelled capture corpus**
produced on the lab hardware. AWID stays available as an optional external
benchmark, but it is no longer on the critical path.

Nothing here is marked complete until it has been executed and verified on the
project machines. The hardware status below is **operator-reported** as of
2026-11-22; the verification checklist turns it into evidence.

---

## 1. Where the project stands

| Area | State |
|---|---|
| AI agent (Phase 5) | **Done** — `ai_agent/`, 26 tests, template-grounded reports, schema-constrained model selection, English-only |
| Full test suite | **131 passed** on 2026-11-30 (26 agent, 6 dataset, 48 radar, 9 API, 9 detection model, 14 windows, 10 PCAP ingest, 9 live monitor) |
| Detection model (Phase 4) | **Done** - `models/awid3_rf_v1_temporal.joblib`; temporal split, accuracy 0.978, macro F1 0.927; replay wired to `/api/alerts` |
| Data (Phase 3) | **Partly done** — 105 AWID3 chunks (6.36 GB) verified; live capture corpus not ingested yet |
| Backend (Phase 6) | **Done** — FastAPI + SQLite, 9 API tests |
| Dashboard (Phase 7) | **Prototype wired to the API** — API-first, fixtures only as offline fallback |
| Radar (independent) | Code and 48 tests done; live serial path unverified |

Hardware:

| Device | Role | Constraints |
|---|---|---|
| Kali laptop | Live capture host (`dumpcap` / `tshark`) | Capture only for now; analysis stays on Windows |
| ALFA AWUS036AXM | Passive 802.11 sensor with radiotap headers | No injection required; tri-band adapter, but scenarios are 2.4 GHz |
| ESP32-WROOM | Controlled attack generator (ESP32 Marauder v1.20.0) | 2.4 GHz only; isolated lab AP; never part of the runtime |

The firmware backup and restore command are in `firmware_backup/README.md`
(4 MB full-flash image, SHA-256 recorded there).

---

## 2. Split deployment

```
Kali laptop                         Windows host
-----------                         ------------
ALFA (monitor mode)                 WIDS_DATA_DIR\pcaps
  -> dumpcap/tshark        copy      -> ingest / feature extraction
  -> .pcapng + .json  -------------> -> detector -> AI agent -> API/dashboard
ESP32 (attack generator)            Ollama (qwen2.5:1.5b)
  -> 2.4 GHz test traffic
```

- Kali is the sensor. It must not run the WIDS detector or modify frames.
- Windows keeps the existing venv, Ollama and tests.
- A shared folder or explicit copy step is acceptable for Phase 3; live
  streaming is a later concern.
- All captures land under `%WIDS_DATA_DIR%\pcaps\` (default
  `D:\wids-ai-data\pcaps`), never in the repository.

---

## 3. Hardware verification checklist

Run these before recording the corpus. Record the command output as evidence.

### ALFA / monitor mode

```bash
iw dev                                  # find the ALFA interface (e.g. wlan1)
iw list | grep -A8 "Supported interface modes"   # must include * monitor
sudo ip link set wlan1 down
sudo iw dev wlan1 set type monitor
sudo ip link set wlan1 up
iw dev wlan1 info                       # type monitor
sudo iw dev wlan1 set channel 6
```

### Capture and radiotap

```bash
sudo dumpcap -i wlan1 -w /tmp/pilot.pcapng -a duration:30
capinfos /tmp/pilot.pcapng
tshark -r /tmp/pilot.pcapng -c 5 -V | head -40      # radiotap present
tshark -r /tmp/pilot.pcapng -Y "wlan.fc.type_subtype == 0x000c" | head
```

Acceptance: the file opens on Windows with the existing TShark 4.6.8, radiotap
fields are present, and management frames (beacon, probe, auth, deauth) are
visible.

### ESP32

- Serial console at `115200 8N1`; confirm Marauder v1.20.0 boots.
- Confirm the selected mode is 2.4 GHz and the target BSSID/channel match the
  lab AP.
- Power the ESP32 off for every baseline capture.

### Pipeline

- Copy one pilot `.pcapng` to `D:\wids-ai-data\pcaps\`.
- Ingest it with the project's reader (to be added in Phase 3a) and confirm the
  frame counts match `capinfos`.
- Only then change the README status from "operator-reported" to "verified".

---

## 4. Capture protocol

### Directory and naming

```
D:\wids-ai-data\pcaps\lab-YYYYMMDD\
  <scenario>_ch<channel>_run<nn>.pcapng
  <scenario>_ch<channel>_run<nn>.json
```

Example: `deauth_ch6_run01.pcapng` + `deauth_ch6_run01.json`.

### Sidecar metadata

```json
{
  "capture_id": "lab-20261122-deauth-ch6-run01",
  "scenario": "deauth",
  "label": "deauth",
  "band": "2.4ghz",
  "channel": 6,
  "bssid": "AA:BB:CC:DD:EE:FF",
  "ssid": "WIDS-LAB",
  "client_mac": "11:22:33:44:55:66",
  "attack_tool": "esp32-marauder",
  "tool_version": "1.20.0",
  "started_at": "2026-11-22T20:00:00+02:00",
  "duration_s": 300,
  "attack_window_s": [60, 120],
  "operator": "operator-name",
  "authorization": "own lab AP, isolated channel, no third-party clients",
  "sha256": "…",
  "frame_count": 0,
  "notes": ""
}
```

`attack_window_s` is optional but strongly preferred: it tells the feature
extractor which part of the capture contains the attack.

### Rules

1. One scenario per capture; never mix two attacks in one file.
2. Baseline captures only with the ESP32 powered off.
3. Record the attack start/end relative to the capture start.
4. Keep the channel fixed during a capture; record it in the sidecar.
5. Discard captures with unrelated heavy traffic or a channel change.
6. Compute SHA-256 at write time; re-check on ingest.
7. Do not commit PCAPs, MAC addresses or sidecars to Git.

---

## 5. Scenario matrix

| # | Scenario | Label | Generator | Capture | Repeats | Channel |
|---|---|---|---|---|---|---|
| 1 | Idle baseline | `normal` | none (ESP32 off) | 10 min | 3 | 1 / 6 / 11 |
| 2 | Browse / video baseline | `normal` | none (ESP32 off) | 10 min | 3 | 6 |
| 3 | Deauthentication flood | `deauth` | Marauder Deauth | 5 min, 30–60 s attack | 3 | 6 |
| 4 | Disassociation flood | `disassoc` | Marauder, if supported | 5 min | 3 | 6 |
| 5 | Beacon flood | `beacon_flood` | Marauder Beacon Spam | 5 min | 3 | 6 |
| 6 | Evil twin | `evil_twin` | Marauder Evil Portal | 10 min | 3 | 6 |
| 7 | Rogue AP | `rogue_ap` | Marauder AP mode | 10 min | 3 | 6 |
| 8 | Probe / scan flood | `scanning` | Marauder Probe Flood | 5 min | 3 | 6 |
| 9 | Authentication anomaly | `auth_anomaly` | Kali injection **if verified**, else not covered | 5 min | 3 | 6 |

Notes:

- Marauder menu names vary by version; confirm on the device before recording.
- The ALFA AXM is a good passive sensor, but injection support is not assumed.
  If `aireplay-ng --test` fails, mark `auth_anomaly` as **not covered** and do
  not fabricate it.
- 5 GHz is out of scope for the ESP32. If 5 GHz coverage is required, a
  separate 5 GHz transmitter must be added and documented.
- Target: at least 10 captures per class and at least 3 separate sessions per
  scenario before training.

---

## 6. Labelling and split policy

- The label comes from the scenario metadata, never from the detector output.
- A capture is one label. Windows inside an attack capture may be labelled from
  `attack_window_s`; the rest of the file is context, not a negative sample.
- Split by **capture session**, not by random rows: all runs from one day and
  scenario go to either train or test, never both.
- Keep a held-out "unseen session" set for the final report.
- Report per-class precision/recall, false-positive rate and the confusion
  matrix; store them in `models/*.metrics.json`, not by hand.
- If a class has too few independent sessions, report it as insufficient rather
  than training on leakage.

---

## 7. Detection plan (Phase 4)

Start with a rule baseline, then the model:

1. **Rules** (needed for the first demo): deauth/disassoc rate, beacon count per
   SSID/BSSID, SSID/BSSID mismatch, probe-request rate, auth/assoc failure
   ratio, channel anomalies.
2. **Features** per window (1 s / 5 s / 60 s): counts by type and subtype,
   unique source/destination counts, RSSI mean/std, IE fingerprint changes,
   retry/sequence anomalies, channel, frame rate.
3. **Model**: Random Forest first; XGBoost only if the RF baseline is
   insufficient. Class weights for imbalance.
4. **No leakage**: no raw MAC addresses as features, no timestamps, no capture
   filename, no row-level random split.
5. **Output**: probability + rule name + evidence bundle for `ai_agent`; the
   probability is evidence, never proof.

### Implemented (AWID3, 2026-11-27)

The model works at **frame level** on AWID3 and is aggregated into 5-second
windows before it reaches the API; no live capture has been ingested yet.

- Code: `detection/features.py`, `detection/awid.py`, `detection/model.py`,
  `detection/windows.py`, `scripts/train_detection_model.py`,
  `scripts/classify_awid_chunk.py`, `scripts/replay_awid_alerts.py`.
- 15 features (v1 temporal): frame length, inter-frame deltas, radiotap signal and
  rate, 802.11 duration/type/subtype/flags, `wlan_radio` duration/rate/signal/phy.
  MAC/BSSID/SSID, frame numbers, timestamps and sequence numbers are excluded.
- Split: temporal hold-out of the latest quarter of every attack capture, so the
  result measures forward generalisation; no row-level shuffling.
- Selected artifact: `models/awid3_rf_v1_temporal.joblib` — accuracy 0.978,
  balanced accuracy 0.914, macro F1 0.927 (majority baseline 0.900).
- Weakest class: Deauth, recall 0.583 at frame level; the rule layer (subtype 12 +
  reason code + rate) remains the primary deauth detector.
- A 16-feature variant with `wlan.fixed.reason_code` (`awid3_rf_v2_temporal`) did
  not improve the temporal metrics and is kept only as an experiment.
- Window layer (`detection/windows.py`): absolute thresholds per 5 s — deauth 60,
  auth anomaly 60, evil twin 15, rogue AP 10. One alert per window (strongest
  rule wins), evidence addresses copied verbatim from flagged frames, and a
  window without a unicast BSSID is skipped instead of guessed.
- End-to-end replay (`scripts/replay_awid_alerts.py`): 16 alerts from five
  held-out chunks, all inside windows that truly contained the labelled attack
  (5 deauth, 7 auth anomaly, 2 evil twin, 2 rogue AP). Payloads carry
  `source=replay`; the CSV label is only printed for verification, never sent.
- Live ingest (`detection/pcap.py`, `scripts/ingest_pcap.py`): streams a radiotap
  PCAP through TShark, normalises hex fields to the AWID3 decimal form, and reuses
  the same model and window rules. Covered by 10 tests and exercised on a
  synthetic 300-frame capture (no alert, correctly reported as a negative). No
  real capture has been ingested yet, so Phase 8 is not complete.
- Real-time monitor (`detection/live.py`, `scripts/live_monitor.py`): reads a
  monitor-mode interface with `tshark -l`, closes a window when a frame from the
  next window arrives and flushes the last one after a 1 s idle timeout, so a
  burst that stops still alerts. Posts live alerts to the API. Covered by 9 tests
  with injected frames; deployment, systemd units and troubleshooting are in
  `docs/KALI_DEPLOY.md`. Real hardware run still pending.
- AI path verified with the real local model on 2026-11-28: Ollama 0.40.10,
  `qwen2.5:1.5b`, `POST /api/alerts/{id}/analyze?use_model=true` returned
  `generated_by=model`, `verified=true` in 3.5 s; the template remains the
  fallback when Ollama is unreachable.

---

## 8. Phases and acceptance criteria

| Phase | Work | Done when |
|---|---|---|
| 3a | Hardware verification + one pilot capture per scenario | Checklist passes; pilot PCAPs ingest on Windows; sidecars validate |
| 3b | Corpus collection | ≥ 10 captures/class, ≥ 3 sessions/scenario, hashes recorded |
| 4 | Feature extraction + RF training/evaluation | Session-level split, metrics JSON produced by code, no leakage |
| 5 | AI agent | **Done** (26 tests) |
| 6 | FastAPI + SQLite (alerts, reports, status) | API tests pass; agent report stored and retrievable |
| 7 | Dashboard wired to API | Real alerts replace fixtures; guardrail state shown |
| 8 | End-to-end demo | ESP32 attack → live capture → alert → AI report → dashboard |

Phase 6 can start before the corpus is complete by replaying fixture alerts, but
the demo is not "done" until Phase 8 runs on real captures.

---

## 9. Open decisions

1. **Analysis host**: Windows (existing venv/Ollama) vs moving the stack to
   Kali. Recommendation: Windows for now, Kali captures only.
2. **5 GHz**: skip, or add a 5 GHz transmitter. The ESP32 cannot cover it.
3. **AWID**: keep as an optional benchmark, or drop it once the local corpus is
   large enough.
4. **Authentication anomalies**: verify ALFA injection; otherwise mark the
   class not covered.
5. **Live streaming**: file-based ingest first; a pipe/socket can come after the
   corpus exists.

---

## 10. Safety and ethics

- Test only against an access point and clients the operator owns, in an
  isolated lab.
- The ESP32 attack generator is a test tool, not part of the passive WIDS.
- The WIDS never injects, deauthenticates or attacks.
- Do not run deauthentication tests against neighbouring or public networks.
- Do not publish PCAPs, MAC addresses or sidecars; keep them in `WIDS_DATA_DIR`.
- Record the authorization note in every sidecar.

---

## 11. Immediate next actions

1. Run the hardware verification checklist on Kali and save the outputs.
2. Record one pilot per scenario (ESP32 off for baselines).
3. Copy the pilots to `D:\wids-ai-data\pcaps\lab-YYYYMMDD\` and verify they
   open with the Windows TShark.
4. Only after that, add the capture/ingest code and start Phase 3b.
