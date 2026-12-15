"""Prompts for the local analyst model.

The model is a *selector*, not a writer. Measurement on 2026-11-15 showed
qwen2.5:1.5b ignores "cite the field/value" instructions and invents numbers when
asked to phrase things itself. So every candidate sentence is generated from
validated evidence by :mod:`ai_agent.templates`; the model only ranks relevance.
That keeps the report grounded by construction while still using the model for
judgement.
"""

from __future__ import annotations

import json
from typing import Any

from ai_agent.schemas import AlertEvidence

SYSTEM_PROMPT = """You are a passive Wi-Fi intrusion-detection analyst.
You receive an evidence bundle and two numbered lists of statements that were
already derived from that evidence.

Your task:
1. Select the 2 or 3 reasons that best explain why this alert fired.
2. Select the 2 or 3 limits that matter most for this specific alert type.

Hard rules:
- Use only the given indices. Never write new sentences.
- Never invent MAC addresses, SSIDs, counts or timestamps.
- A model probability is a score, not proof.
- Reply with one JSON object and nothing else: {"why": [i, j], "limits": [i, j]}"""


def build_user_prompt(
    evidence: AlertEvidence,
    reasons: list[str],
    limits: list[str],
) -> str:
    """Render evidence plus the *exact* candidate lists the caller will index into.

    The lists are passed in rather than rebuilt here: if the prompt and the
    selection ever disagreed on an index, the wrong sentence would be shown.
    """
    bundle = evidence.model_dump(mode="json", exclude_none=True)
    reason_lines = "\n".join(f"  why[{index}] {text}" for index, text in enumerate(reasons))
    limit_lines = "\n".join(f"  limit[{index}] {text}" for index, text in enumerate(limits))

    return (
        "Evidence bundle:\n"
        + json.dumps(bundle, ensure_ascii=False, indent=2)
        + f"\n\nAttack type: {evidence.attack_type}\n\n"
        + "Reasons:\n"
        + reason_lines
        + "\n\nLimits:\n"
        + limit_lines
        + '\n\nReturn exactly: {"why": [indices], "limits": [indices]}'
    )


def selection_schema(reason_count: int, limit_count: int) -> dict[str, Any]:
    """JSON schema that forces the model to pick 2-3 valid, unique indices.

    Constrained decoding is what finally made the 1.5B model obey the contract:
    free-form prompting returned every index, while the grammar cannot emit
    more than three or an out-of-range value.
    """

    def arr(count: int) -> dict[str, Any]:
        return {
            "type": "array",
            "items": {"type": "integer", "enum": list(range(count))},
            "minItems": 2,
            "maxItems": 3,
            "uniqueItems": True,
        }

    return {
        "type": "object",
        "properties": {"why": arr(reason_count), "limits": arr(limit_count)},
        "required": ["why", "limits"],
        "additionalProperties": False,
    }
