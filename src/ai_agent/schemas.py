"""Typed contracts for the AI analyst.

Two models matter:

* :class:`AlertEvidence` — the only thing the model is allowed to see. It is
  built by the detector/backend, never by the model.
* :class:`AnalysisReport` — the only thing the model's output can become. Every
  field is validated before it reaches the API or the dashboard.

Keeping these separate is what makes the guardrails possible: the report is
checked against the evidence, not against the model's own claims.
"""

from __future__ import annotations

import re
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

MAC_RE = re.compile(r"^[0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5}$")

AttackType = Literal[
    "deauth", "evil_twin", "rogue_ap", "beacon_flood", "scanning", "auth_anomaly"
]
Severity = Literal["critical", "high", "medium", "low"]


def normalize_mac(value: str) -> str:
    """Return an upper-case, colon-separated MAC or raise ``ValueError``."""
    cleaned = value.strip().replace("-", ":").upper()
    if not MAC_RE.match(cleaned):
        raise ValueError(f"not a MAC address: {value!r}")
    return cleaned


class AlertEvidence(BaseModel):
    """Structured facts a detector hands to the analyst."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    alert_id: str = Field(min_length=3, max_length=64)
    timestamp: datetime | None = None
    attack_type: AttackType
    severity: Severity | None = None

    ssid: str | None = Field(default=None, max_length=32)
    bssid: str
    source_mac: str
    destination_mac: str

    channel: int | None = Field(default=None, ge=0, le=300)
    rssi_dbm: int | None = Field(default=None, ge=-120, le=0)
    frames: int = Field(ge=0)
    window_seconds: int = Field(gt=0)

    rule: str = Field(min_length=1, max_length=200)
    model_name: str = "detector"
    model_probability: float = Field(ge=0.0, le=1.0)

    @field_validator("bssid", "source_mac", "destination_mac")
    @classmethod
    def _validate_mac(cls, value: str) -> str:
        return normalize_mac(value)

    @field_validator("alert_id")
    @classmethod
    def _validate_alert_id(cls, value: str) -> str:
        if not re.match(r"^[A-Za-z0-9\-_.]+$", value):
            raise ValueError("alert_id contains unexpected characters")
        return value

    def macs(self) -> set[str]:
        """All MAC addresses present in the evidence."""
        return {self.bssid, self.source_mac, self.destination_mac}

    def numbers(self) -> set[str]:
        """Numeric tokens the report is allowed to mention."""
        values: list[object] = [self.frames, self.window_seconds, self.model_probability]
        values.extend([self.channel, self.rssi_dbm])
        tokens = {str(value) for value in values if value is not None}
        tokens.add(f"{self.model_probability:.2f}")
        tokens.add(f"{self.model_probability:.1f}")
        # Digits embedded in identifiers are part of the identifier, not a claim:
        # "HomeNet-5G" and "-47 dBm" must not look like invented measurements.
        for source in (self.rule, self.alert_id, self.ssid or "", str(self.rssi_dbm)):
            tokens.update(re.findall(r"\d+(?:\.\d+)?", source))
        return tokens


class AnalysisReport(BaseModel):
    """Validated, display-ready analysis of one alert."""

    model_config = ConfigDict(extra="ignore")

    alert_id: str
    lang: Literal["en"] = "en"
    summary: str = Field(min_length=10, max_length=400)
    why: list[str] = Field(min_length=1, max_length=4)
    limits: list[str] = Field(min_length=1, max_length=4)
    severity: Severity
    probability: float = Field(ge=0.0, le=1.0)
    generated_by: Literal["model", "template"] = "template"
    model: str = "none"
    verified: bool = False
    notes: list[str] = Field(default_factory=list)
