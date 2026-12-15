"""SSID normalization: hidden names and TShark's hex encoding."""

from __future__ import annotations

import pytest

from detection.ssid import MAX_SSID_BYTES, normalize_ssid


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("<MISSING>", None),
        ("<missing>", None),
        ("<none>", None),
        ("", None),
        ("nan", None),
        (None, None),
        ("00000000000000000000000000000000", None),
        ("HomeNet-5G", "HomeNet-5G"),
        ("شبكة البيت", "شبكة البيت"),
        ("1234", "1234"),
        ("47616c617879204a362b44334239", "Galaxy J6+D3B9"),
        ("54502d4c696e6b5f43313745", "TP-Link_C17E"),
        ("45544953414c4154", "ETISALAT"),
        ("fffe0000", "fffe0000"),  # not UTF-8: keep the literal value
    ],
)
def test_normalize_ssid(raw: object, expected: str | None) -> None:
    assert normalize_ssid(raw) == expected


def test_normalize_ssid_trims_to_the_802_11_limit() -> None:
    long_name = "A" * 40
    assert normalize_ssid(long_name) == long_name[:MAX_SSID_BYTES]


def test_normalize_ssid_accepts_raw_bytes() -> None:
    assert normalize_ssid(b"LabNet\x00\x00") == "LabNet"
    assert normalize_ssid(b"\x00\x00\x00") is None
