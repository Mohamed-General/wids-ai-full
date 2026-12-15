"""Post-generation checks the model cannot bypass.

Two separate jobs:

* :func:`check_selection` validates the model's answer when it picks sentences
  from evidence-derived candidate lists. Indices must be in range, unique and of
  the right count; the model cannot inject text.
* :func:`verify_text` re-checks the finished report for MACs and numbers that do
  not exist in the evidence. It is a belt-and-braces check: every sentence is
  generated from evidence, so a failure means a bug, not a creative model.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from ai_agent.schemas import AlertEvidence

NUMBER_RE = re.compile(r"\d+(?:\.\d+)?")
MAC_HINT_RE = re.compile(r"\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b")

# Counts like "2 different BSSIDs" or "1 source" are structural, not measurements.
STRUCTURAL_NUMBERS = {"1", "2", "3", "4"}

MIN_PICKS = 2
MAX_PICKS = 3


@dataclass
class SelectionResult:
    """Outcome of validating the model's index selection."""

    ok: bool
    why: list[int] = field(default_factory=list)
    limits: list[int] = field(default_factory=list)
    reasons: list[str] = field(default_factory=list)


def _as_indices(value: Any) -> list[int] | None:
    """Accept ``[0, 2]`` or ``["0", "2"]``; reject anything else."""
    if not isinstance(value, list):
        return None
    indices: list[int] = []
    for item in value:
        if isinstance(item, bool):
            return None
        if isinstance(item, int):
            indices.append(item)
        elif isinstance(item, str) and item.strip().isdigit():
            indices.append(int(item.strip()))
        else:
            return None
    return indices


def _check_field(name: str, value: Any, upper_bound: int, reasons: list[str]) -> list[int]:
    indices = _as_indices(value)
    if indices is None:
        reasons.append(f"'{name}' is not a list of integers")
        return []
    if not MIN_PICKS <= len(indices) <= MAX_PICKS:
        reasons.append(f"'{name}' has {len(indices)} picks, expected {MIN_PICKS}-{MAX_PICKS}")
    if len(set(indices)) != len(indices):
        reasons.append(f"'{name}' repeats an index")
    out_of_range = sorted({index for index in indices if index < 0 or index >= upper_bound})
    if out_of_range:
        reasons.append(f"'{name}' index out of range: {out_of_range}")
    return indices


def check_selection(payload: Any, reason_count: int, limit_count: int) -> SelectionResult:
    """Validate ``{"why": [i, j], "limits": [i, j]}`` against the candidate lists."""
    result = SelectionResult(ok=False)
    if not isinstance(payload, dict):
        result.reasons.append("model output is not a JSON object")
        return result

    if "why" not in payload:
        result.reasons.append("missing 'why'")
    if "limits" not in payload:
        result.reasons.append("missing 'limits'")
    if result.reasons:
        return result

    result.why = _check_field("why", payload["why"], reason_count, result.reasons)
    result.limits = _check_field("limits", payload["limits"], limit_count, result.reasons)
    result.ok = not result.reasons
    return result


def _numbers_in(text: str) -> set[str]:
    # MAC octets are not measurements; strip addresses before extracting digits.
    return set(NUMBER_RE.findall(MAC_HINT_RE.sub(" ", text)))


def verify_text(text: str, evidence: AlertEvidence) -> list[str]:
    """Return grounding problems in finished report text."""
    problems: list[str] = []
    allowed_macs = evidence.macs()
    found = {match.upper().replace("-", ":") for match in MAC_HINT_RE.findall(text)}
    if found - allowed_macs:
        problems.append(f"invented MAC addresses: {', '.join(sorted(found - allowed_macs))}")
    allowed_numbers = evidence.numbers() | STRUCTURAL_NUMBERS
    stray = sorted(_numbers_in(text) - allowed_numbers)
    if stray:
        problems.append(f"numbers not in evidence: {', '.join(stray)}")
    return problems


__all__ = ["SelectionResult", "check_selection", "verify_text", "MIN_PICKS", "MAX_PICKS"]
