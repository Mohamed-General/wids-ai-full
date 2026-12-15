"""Deterministic report text.

The model is not trusted to restate facts: on this machine it turned "412
frames" into "412 clients" and invented a 50% rate from a rule string. So the
factual summary, the default reasons and the default limits are generated here
from validated evidence, and the model may only add interpreted bullets that
pass the guardrails.

Everything is English-only by decision (see README, ``Local LLM measurement``).
"""

from __future__ import annotations

from ai_agent.schemas import AlertEvidence, Severity


def _where(evidence: AlertEvidence) -> str:
    parts = [f"SSID {evidence.ssid}" if evidence.ssid else "hidden SSID", f"BSSID {evidence.bssid}"]
    if evidence.channel is not None:
        parts.append(f"channel {evidence.channel}")
    if evidence.rssi_dbm is not None:
        parts.append(f"RSSI {evidence.rssi_dbm} dBm")
    return ", ".join(parts)


def _score(evidence: AlertEvidence) -> str:
    return f"model probability {evidence.model_probability:.2f}"


def summary_for(evidence: AlertEvidence) -> str:
    """One factual sentence derived only from the evidence bundle."""
    frames = evidence.frames
    window = evidence.window_seconds
    where = _where(evidence)
    score = _score(evidence)

    if evidence.attack_type == "deauth":
        return (
            f"{frames} deauthentication frames in {window}s from {evidence.source_mac} "
            f"to {evidence.destination_mac} on {where} ({score})."
        )
    if evidence.attack_type == "evil_twin":
        ssid = f"SSID {evidence.ssid}" if evidence.ssid else "a hidden SSID"
        extra = f", channel {evidence.channel}" if evidence.channel is not None else ""
        return (
            f"The detector flagged BSSID {evidence.bssid} as a second access point for "
            f"{ssid}{extra}, with {frames} frames in {window}s ({score})."
        )
    if evidence.attack_type == "rogue_ap":
        return (
            f"The detector classified {where} as a rogue access point, with "
            f"{frames} frames in {window}s ({score})."
        )
    if evidence.attack_type == "beacon_flood":
        return (
            f"{frames} beacon frames in {window}s advertising SSID "
            f"{evidence.ssid or 'hidden'} across many different BSSIDs, consistent "
            f"with a beacon/SSID flood ({score})."
        )
    if evidence.attack_type == "scanning":
        return (
            f"{frames} probe/scan frames from {evidence.source_mac} in {window}s on "
            f"{where}, consistent with active network discovery ({score})."
        )
    return (
        f"{frames} authentication/association anomalies from {evidence.source_mac} in "
        f"{window}s on {where} ({score})."
    )


def default_why(evidence: AlertEvidence) -> list[str]:
    """Reasons that are true by construction for each attack type."""
    frames = f"{evidence.frames} frames in {evidence.window_seconds}s"
    if evidence.attack_type == "deauth":
        return [
            f"Rule matched: {evidence.rule}.",
            f"{frames} from a single source {evidence.source_mac}.",
        ]
    if evidence.attack_type == "evil_twin":
        return [
            "Two different BSSIDs advertise the same SSID.",
            f"{frames} observed on {evidence.bssid}.",
        ]
    if evidence.attack_type == "rogue_ap":
        return [
            f"Model classified {evidence.bssid} as a rogue access point "
            f"(probability {evidence.model_probability:.2f}).",
            "No access-point inventory is configured, so this is not an "
            "inventory comparison.",
            f"{frames} observed on {evidence.bssid}.",
        ]
    if evidence.attack_type == "beacon_flood":
        return [
            f"Rule matched: {evidence.rule}.",
            "Hundreds of beacon frames advertise the same SSID from many "
            "different BSSIDs in one window.",
            f"{frames} observed on {evidence.bssid}.",
        ]
    if evidence.attack_type == "scanning":
        return [
            "Probe/scan frame rate is above the baseline.",
            f"{frames} from {evidence.source_mac}.",
        ]
    return [
        "Authentication or association behaviour deviates from the baseline.",
        f"{frames} from {evidence.source_mac}.",
    ]


def default_limits(evidence: AlertEvidence) -> list[str]:
    """What passive frames cannot establish, regardless of the model's opinion."""
    return [
        f"Evidence covers one {evidence.window_seconds}s window only.",
        "Passive frames cannot identify the actor or their intent.",
        f"Probability {evidence.model_probability:.2f} is a model score, not proof.",
    ]


def severity_for(evidence: AlertEvidence) -> Severity:
    """Prefer the detector's severity; otherwise derive it from the score."""
    if evidence.severity is not None:
        return evidence.severity
    probability = evidence.model_probability
    if probability >= 0.9:
        return "critical"
    if probability >= 0.75:
        return "high"
    if probability >= 0.5:
        return "medium"
    return "low"


def why_candidates(evidence: AlertEvidence) -> list[str]:
    """Grounded sentences the model may select as reasons.

    The model never writes these strings, so a selected sentence cannot contain
    an invented MAC or number. Its only job is relevance ranking.

    The list is attack-type aware on purpose: a generic "source MAC accounted for
    the burst" is misleading for an AP-level alert such as an evil twin, where
    the interesting fact is the duplicate BSSID, not a frame source.
    """
    frames = f"{evidence.frames} frames were observed within {evidence.window_seconds}s."
    channel = (
        [f"The burst was observed on channel {evidence.channel}."]
        if evidence.channel is not None
        else []
    )
    ssid = f"SSID {evidence.ssid}" if evidence.ssid else "a hidden SSID"

    if evidence.attack_type == "evil_twin":
        return [
            f"Rule matched: {evidence.rule}.",
            f"BSSID {evidence.bssid} was flagged as a second access point for {ssid}.",
            frames,
            f"The suspicious BSSID is {evidence.bssid}.",
            *channel,
        ]
    if evidence.attack_type == "rogue_ap":
        return [
            f"Rule matched: {evidence.rule}.",
            f"BSSID {evidence.bssid} was classified as a rogue access point.",
            frames,
            f"The suspicious BSSID is {evidence.bssid}.",
            f"Classifier probability for {evidence.bssid} is "
            f"{evidence.model_probability:.2f}.",
            *channel,
        ]
    if evidence.attack_type == "beacon_flood":
        return [
            f"Rule matched: {evidence.rule}.",
            f"{ssid} was advertised by many different BSSIDs in one window.",
            frames,
            f"A representative BSSID for the flood is {evidence.bssid}.",
            *channel,
        ]
    if evidence.attack_type == "scanning":
        return [
            f"Rule matched: {evidence.rule}.",
            f"Probe/scan rate from {evidence.source_mac} exceeded the baseline.",
            frames,
            f"The scanning source is {evidence.source_mac}.",
            *channel,
        ]
    if evidence.attack_type == "auth_anomaly":
        return [
            f"Rule matched: {evidence.rule}.",
            f"Authentication/association behaviour from {evidence.source_mac} deviated from the baseline.",
            frames,
            f"The affected SSID is {ssid} on {evidence.bssid}.",
            *channel,
        ]
    return [
        f"Rule matched: {evidence.rule}.",
        frames,
        f"Source MAC {evidence.source_mac} accounted for the burst.",
        f"Traffic was addressed to {evidence.destination_mac}.",
        f"{ssid} on BSSID {evidence.bssid} was affected.",
        *channel,
    ]


def limit_candidates(evidence: AlertEvidence) -> list[str]:
    """Grounded statements about what the evidence cannot establish."""
    return [
        f"Evidence covers one {evidence.window_seconds}s window only.",
        "Passive frames cannot identify the actor behind the traffic.",
        "Passive frames cannot establish intent.",
        "The capture does not show whether the client reconnected.",
        "This evidence cannot prove other access points were affected.",
        f"Probability {evidence.model_probability:.2f} is a model score, not proof.",
    ]
