"""Normalize the ``wlan.ssid`` values TShark reports.

TShark 4.x emits the SSID as an even-length hex string when the raw field is not
valid UTF-8, and prints the literal ``<MISSING>`` when the field is absent (every
data frame, and beacons from a network that hides its name). Neither is a network
name, so both are converted here before they reach an alert:

* hex is decoded back to text when it is a plausible UTF-8 SSID;
* a missing/zero-length SSID becomes ``None`` (a hidden network);
* everything else is kept, trimmed to the 802.11 limit of 32 bytes.

The function never invents a name: a hidden network stays hidden, and a value
that cannot be decoded is returned unchanged rather than guessed.
"""

from __future__ import annotations

import re

#: 802.11 SSIDs are at most 32 bytes.
MAX_SSID_BYTES: int = 32

#: Values TShark (or a CSV export) uses to say "this field is absent".
_PLACEHOLDERS: frozenset[str] = frozenset(
    {"", "<missing>", "<none>", "missing", "nan", "none", "null", "-"}
)

_HEX: re.Pattern[str] = re.compile(r"\A[0-9a-fA-F]+\Z")


def _decode_hex_ssid(text: str) -> str | None:
    """Decode a TShark hex SSID; return ``None`` when it is not usable text.

    An empty string means the bytes were all NUL padding: a hidden SSID.
    """
    if len(text) < 8 or len(text) % 2 != 0:
        return None
    try:
        raw = bytes.fromhex(text)
    except ValueError:
        return None

    raw = raw.rstrip(b"\x00")
    if not raw:
        return ""

    try:
        decoded = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if any(not character.isprintable() for character in decoded):
        return None
    return decoded


def normalize_ssid(value: object) -> str | None:
    """Return a displayable SSID, or ``None`` for a missing/hidden one."""
    if value is None:
        return None

    if isinstance(value, (bytes, bytearray)):
        raw = bytes(value).rstrip(b"\x00")
        if not raw:
            return None
        return raw.decode("utf-8", "replace")[:MAX_SSID_BYTES] or None

    text = str(value)
    if text.strip().lower() in _PLACEHOLDERS:
        return None

    decoded = _decode_hex_ssid(text)
    if decoded is not None:
        return decoded[:MAX_SSID_BYTES] or None

    return text[:MAX_SSID_BYTES] or None
