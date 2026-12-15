"""Human-presence radar (HLK-LD2420, 24 GHz) for WIDS AI.

Pipeline: ``protocol`` (frames) -> ``serial_source`` (live UART) or
``simulator`` (no hardware) -> ``presence`` (debounced events) -> ``recorder``
(JSON Lines) -> API/dashboard/AI agent.

The radar is a separate physical sensor from the Wi-Fi capture path: it does not
see 802.11 traffic, it sees bodies in a room. It is only combined with WIDS
output at the reporting layer.
"""

from radar.presence import PresenceEvent, PresenceTracker, RadarReading, zone_for
from radar.protocol import (
    EnergyFrame,
    FrameBuffer,
    build_command,
    parse_ack,
    parse_energy_frame,
)
from radar.recorder import JsonlRecorder, iter_jsonl
from radar.simulator import SCENARIOS, simulate

__all__ = [
    "EnergyFrame",
    "FrameBuffer",
    "JsonlRecorder",
    "PresenceEvent",
    "PresenceTracker",
    "RadarReading",
    "SCENARIOS",
    "build_command",
    "iter_jsonl",
    "parse_ack",
    "parse_energy_frame",
    "simulate",
    "zone_for",
]
