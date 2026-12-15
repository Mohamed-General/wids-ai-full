"""Write an inert 802.11 PCAP for testing the detector without any radio.

The file is data only: nothing here can transmit. It contains management
frames with a chosen subtype so the full pipeline can be exercised offline:

    PCAP -> TShark fields -> protocol rules -> POST /api/alerts -> Telegram

Kinds (802.11 subtype in brackets):

* ``disassoc`` (10) -> expected alert ``auth_anomaly``
* ``deauth``   (12) -> expected alert ``deauth``
* ``probe``    (4)  -> expected alert ``scanning``

Examples::

    python scripts/make_test_pcap.py --kind disassoc --bssid 0C:9D:92:54:FE:34
    python scripts/ingest_pcap.py /tmp/wids_disassoc.pcap

Use it only with a BSSID you own: the frames name it, they never reach it.
"""

from __future__ import annotations

import argparse
import sys
import time
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))
    if str(PROJECT_ROOT / "src") not in sys.path:
        sys.path.insert(0, str(PROJECT_ROOT / "src"))

from scapy.all import (  # noqa: E402  (import after the path fix)
    Dot11,
    Dot11Deauth,
    Dot11Disas,
    Dot11ProbeReq,
    RadioTap,
    wrpcap,
)

KINDS = {"disassoc": 10, "deauth": 12, "probe": 4}


def build_packets(kind: str, bssid: str, source: str, count: int, channel: int) -> list:
    """Return ``count`` management frames spread over five seconds."""
    subtype = KINDS[kind]
    now = time.time()
    frames = []
    for index in range(count):
        if subtype == 10:
            layer = Dot11(type=0, subtype=10, addr1=bssid, addr2=bssid, addr3=bssid) / Dot11Disas(
                reason=7
            )
        elif subtype == 12:
            layer = Dot11(type=0, subtype=12, addr1="ff:ff:ff:ff:ff:ff", addr2=bssid, addr3=bssid) / Dot11Deauth(
                reason=7
            )
        else:
            layer = Dot11(type=0, subtype=4, addr1="ff:ff:ff:ff:ff:ff", addr2=source, addr3="ff:ff:ff:ff:ff:ff") / Dot11ProbeReq() / b"\x00\x03test"
        packet = RadioTap() / layer
        packet.time = now + index * (5.0 / max(count, 1))
        frames.append(packet)
    return frames


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Write an inert 802.11 PCAP for detector tests.")
    parser.add_argument("--kind", choices=sorted(KINDS), default="disassoc")
    parser.add_argument("--bssid", default="0C:9D:92:54:FE:34", help="access point to name in the frames")
    parser.add_argument("--source", default="AA:BB:CC:00:11:22", help="transmitter for probe frames")
    parser.add_argument("--count", type=int, default=120, help="frames to write (default 120)")
    parser.add_argument("--channel", type=int, default=11)
    parser.add_argument("--out", help="output path (default /tmp/wids_<kind>.pcap)")
    args = parser.parse_args(argv)

    if args.count < 1:
        parser.error("--count must be positive")

    packets = build_packets(args.kind, args.bssid, args.source, args.count, args.channel)
    out = Path(args.out) if args.out else Path("/tmp") / f"wids_{args.kind}.pcap"
    out.parent.mkdir(parents=True, exist_ok=True)
    wrpcap(str(out), packets)
    print(f"wrote {len(packets)} subtype-{KINDS[args.kind]} frames to {out}")
    print(f"next: ./.venv/bin/python scripts/ingest_pcap.py {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
