# Human-presence radar — HLK-LD2420 on ESP32

A 24 GHz mmWave radar that reports **whether a body is in the room and how far
away it is**, not who it is. It is a separate sensor from the Wi-Fi capture
path: no 802.11 traffic is involved, and nothing here transmits radio energy
beyond the radar's own low-power FMCW sweep.

| Piece | Status |
|---|---|
| `radar/protocol.py`, `presence.py`, `simulator.py`, `serial_source.py`, `recorder.py` | done |
| Tests (`tests/test_radar_protocol.py`, `tests/test_radar_presence.py`) | 42 passing, no hardware needed |
| Simulated end-to-end run (`scripts/radar_monitor.py --sim`) | verified on this machine |
| Live serial path (real LD2420 frame stream) | **not yet verified** — sensor not purchased at the time of writing |
| Firmware (`firmware/ld2420_bridge`, `firmware/esphome-radar.yaml`) | written, not flashed |

## Buying

| Part | Notes |
|---|---|
| **HLK-LD2420** module | 24 GHz, 5 V supply, 3.3 V UART, 16 gates × 70 cm. The target part. |
| 4 × dupont wires | 5V, GND, TX, RX |
| *(alternative)* LD2410C | Cheaper, smaller, far better documented, 0.75 m gates. Protocol is **different** (`fd fc fb fa` + type byte), so `radar/protocol.py` would need a second parser. |
| *(alternative)* LD2450 | Gives **x/y tracking of up to 3 targets**, not just presence + range. Buy this if you want a moving dot on a floor plan; the code here would need a new parser and a 2D model. |

If privacy is the selling point, mention it explicitly: no camera, no
microphone, and the output is a distance in centimetres. Note that 24 GHz does
penetrate drywall, so the sensor can react to a person in the next room — mount
it with that in mind.

## Wiring

| LD2420 | ESP32 devkit | Why |
|---|---|---|
| VCC | 5V / VIN | the module has its own regulator; 3.3 V is out of spec |
| GND | GND | common ground is mandatory |
| TX | GPIO16 (RX2) | sensor → ESP32 |
| RX | GPIO17 (TX2) | ESP32 → sensor (configuration) |

Leave the ESP32's UART0 (the USB port) alone — it is the bridge to the PC.

## Two ways to run it

### A. Bridge firmware + Python (all logic on the PC)

```powershell
# once: flash the passthrough sketch (see firmware/ld2420_bridge/ld2420_bridge.ino)
arduino-cli compile --fqbn esp32:esp32:esp32 firmware/ld2420_bridge
arduino-cli upload  --fqbn esp32:esp32:esp32 -p COM17 firmware/ld2420_bridge

# configure gate window + energy mode, then stream
.\.venv\Scripts\python.exe scripts\radar_monitor.py --port COM17 --configure
```

The bridge copies bytes between UART0 and UART2 at 256000 baud, so the PC talks
to the radar directly. Marauder's 4 MB dump in `firmware_backup/` restores the
old firmware at any time.

As a USB-TTL adapter also works if you skip the ESP32 entirely: wire the
adapter's TX/RX crosswise to the module and use the same command with
`--port COM<n>`.

### B. ESPHome, no PC attached

```powershell
esphome run firmware/esphome-radar.yaml   # needs secrets.yaml: wifi + api key
```

The ESP32 parses the frames itself and exposes presence/distance to Home
Assistant over the native API. Use this when the radar must run standalone.
The Python reader in this repo is then not involved.

## What the numbers mean

* Every reading carries `present`, `distance_cm` and the 16 gate energies.
* `presence` is exposed raw (`presence_raw`); any non-zero value counts as
  presence, because firmware revisions differ on whether it is a boolean or a
  bit field.
* Gates are **70 cm** wide: gate 3 ≈ 210–280 cm. Useful for mapping the field
  of view to a room: gate 0–2 = doorway, 3–8 = room, 9+ = corridor.
* The module keeps reporting presence for `timeout` seconds (default 120) after
  the target leaves. That is a *hold time*, not a detection range.

## Turning readings into events

`PresenceTracker` debounces the raw flag:

| Event | Emitted when |
|---|---|
| `enter` | presence has been continuous for `min_present_s` (default 0.6 s) |
| `dwell` | every `dwell_report_s` (default 30 s) while presence continues |
| `exit` | absence has been continuous for `min_absent_s` (default 2.0 s) |

This is what filters fans, curtains and pets: a 0.3 s energy spike never becomes
an `enter`, and a cat that keeps re-triggering near the sensor is rejected by
raising `min_present_s` and by narrowing the gate window to gates 1+ (`--min-gate 1`).

```powershell
# what the filters do to a pet-sized target, and to a person walking past
.\.venv\Scripts\python.exe scripts\radar_monitor.py --sim pet --duration 30
.\.venv\Scripts\python.exe scripts\radar_monitor.py --sim walk_by --duration 30

# record everything for later replay / dashboards
.\.venv\Scripts\python.exe scripts\radar_monitor.py --port COM17 --jsonl logs\radar.jsonl
```

`--jsonl` writes one JSON object per line: every sample, then every event with
`kind`, `zone` and cumulative `dwell_s`. Replay it with
`radar.recorder.iter_jsonl` — no serial port required.

## Calibrating a real room

1. Point the module at the area of interest, keep it away from a fan or a
   curtain (moving fabric is a classic false positive).
2. Narrow the window: `--min-gate 1 --max-gate 8 --timeout 30`.
3. Walk the room and watch `--verbose` output; note which gate peaks where.
   Gate *n* covers roughly `70·n` to `70·(n+1)` cm.
4. If a static person is dropped, raise the still threshold for that gate with
   `set_gate_threshold(gate, move, still)` while in config mode (see
   `radar/serial_source.py`); if the room is too sensitive, raise both.
5. Keep `min_present_s` at 0.5–1.0 s in a home, 1.5–2.0 s in a corridor.

Factory thresholds are high on gates 0–1 (60000 move / 40000 still) and low from
gate 2 on (250/200), which is why the first gates are the noisiest.

## Protocol in one screen

```
command   FD FC FB FA | len u16 | cmd u16 | data... | 04 03 02 01
energy    F1 F2 F3 F4 | len u16 | presence u8 | dist u16 | 16 × u16 | F8 F7 F6 F5
```

Commands used here: `0x00FF` enable config, `0x00FE` disable config (commits
writes), `0x0007` write gate params (registers `0x0000` min gate, `0x0001` max
gate, `0x0004` timeout, `0x0010+n` move threshold, `0x0020+n` still threshold),
`0x0012` system mode (`0x04` energy, `0x64` simple text, `0x00` debug),
`0x0000` firmware version, `0x0068` restart.

Replies echo only the command's low byte, then a status byte, then a 16-bit
error word: `FD FC FB FA 06 00 FF 01 00 00 02 00 04 03 02 01` is a successful
enable-config reply. Byte-exact vectors are asserted in
`tests/test_radar_protocol.py`.

Firmware older than **v1.5.4** reports only in simple text mode (`ON 123`),
which is why `parse_simple_report` exists; energy mode needs an upgrade with the
vendor tool.

## Troubleshooting

| Symptom | Likely cause |
|---|---|
| `LD2420 did not acknowledge config mode` | TX/RX swapped, ESP32 still running Marauder (not the bridge), or wrong baud (not 256000) |
| Frames arrive but distances are all 0 | module in simple/debug mode → run with `--configure` |
| Presence sticks forever | `timeout` too long (factory 120 s) |
| Presence flaps | fan/curtain in view, or `min_present_s` below 0.5 s |
| `pyserial` missing | `pip install pyserial` — only live mode needs it |
| Port busy | vendor GUI tool still has COM17 open |

## Where this connects to WIDS AI

The radar has no relation to 802.11 detection beyond correlation at the report
layer. The intended join, once the API phase exists:

1. API ingests `PresenceEvent` rows (SQLite) next to `alerts`.
2. Dashboard shows a presence timeline under the Wi-Fi alert feed.
3. The analyst receives presence as *context*: “deauth flood at 02:13 while the
   room was empty for 6 h” is a different story from the same flood with a
   person present — and the guardrails already forbid the model from inventing
   facts, so presence would arrive as a structured field, not prose.
