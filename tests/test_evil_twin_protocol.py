"""Deterministic evil-twin rule: one SSID from two vendors' BSSIDs."""

from __future__ import annotations

import pandas as pd

from detection.windows import build_protocol_evil_twin_alerts

TS = 1_600_000_000


def _beacons(pairs: list[tuple[str, str]], frames: int = 10) -> pd.DataFrame:
    """``pairs`` is (bssid, ssid); each pair is beaconed ``frames`` times."""
    rows: list[dict[str, object]] = []
    for bssid, ssid in pairs:
        for _ in range(frames):
            rows.append(
                {
                    "frame.time_epoch": str(TS),
                    "wlan.fc.type": "0",
                    "wlan.fc.subtype": "8",
                    "wlan.bssid": bssid,
                    "wlan.ssid": ssid,
                    "wlan_radio.channel": "11",
                    "wlan_radio.signal_dbm": "-50",
                }
            )
    return pd.DataFrame(rows)


def test_same_ssid_from_two_vendors_is_a_twin() -> None:
    frame = _beacons([("24:0A:C4:11:22:33", "HomeNet-5G"), ("1C:3B:F3:AA:72:42", "HomeNet-5G")])

    alerts = build_protocol_evil_twin_alerts(frame, source_file="twin.pcapng")

    assert len(alerts) == 1
    alert = alerts[0]
    assert alert.attack_type == "evil_twin"
    assert alert.ssid == "HomeNet-5G"
    assert alert.bssid in {"24:0A:C4:11:22:33", "1C:3B:F3:AA:72:42"}
    assert alert.frames == 10
    assert "different OUI" in alert.rule
    assert alert.confidence == 0.0


def test_dual_band_same_vendor_is_not_a_twin() -> None:
    # 2.4 and 5 GHz radios of one product share the first three octets.
    frame = _beacons([("1C:3B:F3:AA:72:42", "ASUS_5G"), ("1C:3B:F3:AA:72:43", "ASUS_5G")])

    assert build_protocol_evil_twin_alerts(frame) == []


def test_single_bssid_is_not_a_twin() -> None:
    assert build_protocol_evil_twin_alerts(_beacons([("1C:3B:F3:AA:72:42", "ASUS_5G")])) == []


def test_hidden_ssid_is_not_compared() -> None:
    frame = _beacons([("24:0A:C4:11:22:33", "<MISSING>"), ("1C:3B:F3:AA:72:42", "<MISSING>")])

    assert build_protocol_evil_twin_alerts(frame) == []


def test_beacon_flood_is_left_to_the_beacon_rule() -> None:
    bssids = [f"02:00:00:00:{i // 256:02X}:{i % 256:02X}" for i in range(60)]
    frame = _beacons([(bssid, "FloodNet") for bssid in bssids])

    assert build_protocol_evil_twin_alerts(frame) == []


def test_too_few_frames_do_not_alert() -> None:
    frame = _beacons(
        [("24:0A:C4:11:22:33", "HomeNet-5G"), ("1C:3B:F3:AA:72:42", "HomeNet-5G")],
        frames=5,
    )

    assert build_protocol_evil_twin_alerts(frame) == []
