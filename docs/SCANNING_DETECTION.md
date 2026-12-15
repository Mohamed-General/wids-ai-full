# Suspicious scanning (`scanning`) — detection design

## What it is

A device that sends an unusually high number of **probe requests** (802.11
management subtype 4) in a short window is enumerating nearby networks. Phones
and laptops probe constantly at a low rate; scanning tools, wardriving rigs and
misbehaving clients flood the channel with probe requests.

In this project the alert type is `scanning`. Payload example:

```json
{
  "type": "scanning",
  "severity": "high",
  "bssid": "FF:FF:FF:FF:FF:FF",
  "src": "AA:BB:CC:00:11:22",
  "frames": 150,
  "window_s": 5,
  "conf": 0.0,
  "rule": "Protocol: 150 probe requests (subtype 4) from aa:bb:cc:00:11:22 of 412 in 5s (threshold 100; deterministic rule, no model probability)"
}
```

`bssid` is the broadcast address because a probe request is not addressed to any
access point. The meaningful identifier is `src` (the transmitter).

## Why a rule and not the classifier

AWID3 has no "suspicious scanning" class, so the RandomForest model cannot
produce this alert. The rule is deterministic:

```python
# detection/windows.py
MIN_PROTOCOL_PROBE_FRAMES: Final[int] = 100
build_protocol_scan_alerts(frame, window_seconds=5)
```

A window fires when one transmitter sends **at least 100 probe requests in
5 seconds** (20/s). Grouping is per `(window, transmitter)`: two phones probing
slowly are not one scanner, and the alert must name a single source.

## Evidence used

| Field | Source | Notes |
|---|---|---|
| `src` | `wlan.ta` (fallback `wlan.sa`) | unicast only; broadcast transmitters are ignored |
| `frames` | count of subtype-4 frames from that source in the window | must be ≥ 100 |
| `channel` | modal `wlan_radio.channel` | |
| `rssi` | median `wlan_radio.signal_dbm` (fallback `radiotap.dbm_antsignal`) | |
| `ssid` | modal `wlan.ssid` among the probes | usually empty; probes often carry wildcard SSID |

`confidence` is always `0.0` and the rule text states "deterministic rule, no
model probability". A rule hit is evidence of a frame rate, never proof of
malicious intent.

## Limitations (must appear in reports)

- A probe flood shows **behaviour**, not intent. A diagnostics tool, a faulty
  client and a wardriving rig look identical at the frame level.
- One 5-second window only. A slow scanner below 20 probe/s is not detected.
- The rule cannot tell which SSIDs were probed if the frames carry wildcard
  SSIDs.
- The transmitter MAC may be randomised (locally administered bit set), so it
  cannot be tied to a vendor or a person.

## Tuning

| Environment | Suggested threshold |
|---|---|
| Quiet home lab | 100 / 5 s (default) |
| Office with many phones | 150–200 / 5 s |
| Dense public venue | 250+ / 5 s, or require two consecutive windows |

Raise the threshold in `MIN_PROTOCOL_PROBE_FRAMES`; do not lower it below 100
without measuring a baseline first.

## Testing without a radio

`scripts/make_test_pcap.py` writes an inert PCAP (no transmission) containing
probe requests:

```bash
python scripts/make_test_pcap.py --kind probe --count 150 --out /tmp/wids_probe.pcap
python scripts/ingest_pcap.py /tmp/wids_probe.pcap --post --analyze
```

Expected: one `scanning` alert with `frames = 150`, `conf = 0.0`, and a rule
string starting with `Protocol:`.

Unit tests live in `tests/test_detection_windows.py`:

- `test_probe_flood_is_one_alert_per_transmitter`
- `test_probe_flood_below_threshold_is_silent`
- `test_probe_flood_ignores_broadcast_transmitter`

## Related alert types

| Type | Source | Trigger |
|---|---|---|
| `deauth` | rule + model | subtype 12 ≥ 50 / 5 s, or model ≥ 60 frames at 0.5 |
| `auth_anomaly` | rule + model | subtype 10 ≥ 50 / 5 s, or model `Disas`/`(Re)Assoc` ≥ 60 frames |
| `rogue_ap` | model | ≥ 30 frames, confidence ≥ 0.5, RSSI ≥ -80 dBm |
| `evil_twin` | model | ≥ 15 frames, confidence ≥ 0.5 |
