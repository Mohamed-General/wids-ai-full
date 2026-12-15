"""Cloned-BSSID detection from beacon sequence numbers and TSF clocks."""

from __future__ import annotations

import pandas as pd

from detection.windows import build_protocol_bssid_clone_alerts

TS = 1_600_000_000
BSSID = "1C:3B:F3:AA:72:42"


def _frame(beacons: list[tuple[int, int]]) -> pd.DataFrame:
    """``beacons`` is (sequence, tsf) in capture order."""
    return pd.DataFrame(
        {
            "frame.time_epoch": [str(TS)] * len(beacons),
            "wlan.fc.type": ["0"] * len(beacons),
            "wlan.fc.subtype": ["8"] * len(beacons),
            "wlan.bssid": [BSSID] * len(beacons),
            "wlan.ssid": ["HomeNet-5G"] * len(beacons),
            "wlan.seq": [str(seq) for seq, _ in beacons],
            "wlan.fixed.timestamp": [str(tsf) for _, tsf in beacons],
            "wlan_radio.channel": ["11"] * len(beacons),
            "wlan_radio.signal_dbm": ["-50"] * len(beacons),
        }
    )


def test_one_ap_with_monotonic_counters_is_not_flagged() -> None:
    beacons = [(100 + i, 1_000_000 + i * 100_000) for i in range(40)]

    assert build_protocol_bssid_clone_alerts(_frame(beacons)) == []


def test_two_sequence_streams_with_one_bssid_are_flagged() -> None:
    # Two radios beacon with the same BSSID and independent sequence counters.
    beacons: list[tuple[int, int]] = []
    for i in range(40):
        beacons.append((100 + i, 1_000_000 + i * 100_000))
        beacons.append((100 + i, 9_000_000 + i * 100_000))

    alerts = build_protocol_bssid_clone_alerts(_frame(beacons), source_file="clone.pcap")

    assert len(alerts) == 1
    alert = alerts[0]
    assert alert.attack_type == "evil_twin"
    assert alert.bssid == BSSID
    assert alert.frames == 80
    assert "repeated sequence numbers" in alert.rule
    assert alert.confidence == 0.0


def test_tsf_regressions_alone_are_enough() -> None:
    # Unique sequence numbers but the clock jumps backwards: two TSF sources.
    beacons = [(i, 1_000_000 + (i % 10) * 100_000) for i in range(40)]

    alerts = build_protocol_bssid_clone_alerts(_frame(beacons))

    assert len(alerts) == 1
    assert "non-monotonic TSF" in alerts[0].rule


def test_too_few_beacons_are_ignored() -> None:
    beacons = [(100, 1_000_000), (100, 9_000_000)] * 2

    assert build_protocol_bssid_clone_alerts(_frame(beacons)) == []


def test_missing_counter_fields_produce_no_alert() -> None:
    frame = _frame([(100 + i, 1_000_000 + i) for i in range(40)])
    frame = frame.drop(columns=["wlan.seq"])

    assert build_protocol_bssid_clone_alerts(frame) == []
