"""Beacon-flood detection: many BSSIDs advertising the same SSID."""

from __future__ import annotations

import pandas as pd

from detection.windows import build_protocol_beacon_alerts

TS = 1_600_000_000


def _beacons(
    bssids: list[str],
    *,
    ssids: list[str] | None = None,
    frames_each: int = 1,
) -> pd.DataFrame:
    rows: list[dict[str, object]] = []
    names = ssids or ["FloodNet"] * len(bssids)
    for index, bssid in enumerate(bssids):
        for _ in range(frames_each):
            rows.append(
                {
                    "frame.time_epoch": str(TS),
                    "wlan.fc.type": "0",
                    "wlan.fc.subtype": "8",
                    "wlan.bssid": bssid,
                    "wlan.ssid": names[index % len(names)],
                    "wlan_radio.channel": "11",
                    "wlan_radio.signal_dbm": "-45",
                }
            )
    return pd.DataFrame(rows)


def _mac(index: int) -> str:
    return f"02:00:00:{index // 65536 % 256:02X}:{index // 256 % 256:02X}:{index % 256:02X}"


def test_one_ssid_from_many_bssids_is_a_beacon_flood() -> None:
    frame = _beacons([_mac(i) for i in range(60)], frames_each=5)

    alerts = build_protocol_beacon_alerts(frame, source_file="flood.pcapng")

    assert len(alerts) == 1
    alert = alerts[0]
    assert alert.attack_type == "beacon_flood"
    assert alert.ssid == "FloodNet"
    assert alert.frames == 300
    assert alert.destination_mac == "FF:FF:FF:FF:FF:FF"
    assert alert.bssid in {_mac(i) for i in range(60)}
    assert "deterministic rule" in alert.rule
    assert alert.confidence == 0.0


def test_many_unique_ssids_still_fire() -> None:
    bssids = [_mac(i) for i in range(250)]
    frame = _beacons(bssids, ssids=[f"Net-{i}" for i in range(250)])

    alerts = build_protocol_beacon_alerts(frame)

    assert len(alerts) == 1
    assert alerts[0].attack_type == "beacon_flood"


def test_normal_ap_density_does_not_fire() -> None:
    # Twenty real APs, each with its own SSID: dense, but not a flood.
    bssids = [_mac(i) for i in range(20)]
    frame = _beacons(bssids, ssids=[f"Home-{i}" for i in range(20)], frames_each=5)

    assert build_protocol_beacon_alerts(frame) == []


def test_few_bssids_per_ssid_does_not_fire() -> None:
    # 60 BSSIDs but 40 different SSIDs: a real multi-AP deployment, not a flood.
    bssids = [_mac(i) for i in range(60)]
    ssids = [f"Corp-{i % 40}" for i in range(60)]
    frame = _beacons(bssids, ssids=ssids, frames_each=3)

    assert build_protocol_beacon_alerts(frame) == []


def test_non_beacon_frames_are_ignored() -> None:
    frame = _beacons([_mac(1)], frames_each=400)
    frame["wlan.fc.subtype"] = "4"  # probe request, not a beacon

    assert build_protocol_beacon_alerts(frame) == []
