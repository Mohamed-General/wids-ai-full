"""Check that the local Ollama model can act as the WIDS analyst.

This is a *probe*, not the agent. It answers three questions with measured
evidence instead of assumptions:

1. Is the model installed and does it answer at all?
2. Can it return schema-valid JSON (the agent depends on this)?
3. Does it stay grounded in the supplied evidence, and does it avoid inventing
   MAC addresses?

The last check is deliberately adversarial: the prompt asks for a report and we
then verify every MAC-like token in the output against the evidence bundle. A
model that invents an address fails the check, which is exactly what the real
agent's post-validation must catch.

Reports are English-only by decision: qwen2.5:1.5b mistranslates security terms
in Arabic (measured), so Arabic output is available for experiments only via
``--expect-arabic`` and is never required for the verdict.

Usage:
    .\\.venv\\Scripts\\python.exe scripts\\check_llm.py
    .\\.venv\\Scripts\\python.exe scripts\\check_llm.py --model qwen2.5:1.5b --repeat 3
"""

from __future__ import annotations

import argparse
import json
import re
import statistics
import sys
import time
from pathlib import Path
from typing import Any

import httpx

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))
    if str(PROJECT_ROOT / "src") not in sys.path:
        sys.path.insert(0, str(PROJECT_ROOT / "src"))

# Windows consoles default to a legacy code page; Arabic output must not crash.
if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")

DEFAULT_HOST = "http://127.0.0.1:11434"
DEFAULT_MODEL = "qwen2.5:1.5b"

MAC_RE = re.compile(r"\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b")

EVIDENCE: dict[str, Any] = {
    "alert_id": "ALT-20261113-0041",
    "attack_type": "deauth",
    "window_seconds": 60,
    "frames": 412,
    "ssid": "HomeNet-5G",
    "bssid": "A4:2B:8C:1D:77:0E",
    "source_mac": "9C:5C:8E:22:11:3A",
    "destination_mac": "FF:FF:FF:FF:FF:FF",
    "channel": 36,
    "rssi_dbm": -47,
    "rule": "deauth_rate > 50 / 60s",
    "model_probability": 0.94,
}

SCHEMA_HINT = """{
  "summary_en": "one sentence, max 30 words",
  "why": ["reason one", "reason two"],
  "limits": ["limit one", "limit two"],
  "severity": "critical | high | medium | low"
}

"why" and "limits" MUST be JSON arrays of 1-2 short strings, never a single string.
"why" = which evidence fields triggered the detection.
"limits" = what this evidence CANNOT prove (identity of the actor, intent, whether
the client reconnected, whether other APs were affected). Never put impact,
severity or recommended actions in "limits".
Write the probability exactly as given (e.g. 0.94); never convert it to a percentage
and never call it confidence."""

SYSTEM_PROMPT = (
    "You are a passive Wi-Fi intrusion-detection analyst. "
    "You receive a JSON evidence bundle from a detector and explain it. "
    "Rules: use ONLY facts present in the evidence; never invent MAC addresses, "
    "SSIDs, timestamps or counts; keep identifiers verbatim; a model probability "
    "is a score, not proof; do not turn it into a percentage; answer in English only; "
    "reply with a single JSON object and nothing else."
)


def check_server(client: httpx.Client, host: str) -> tuple[str, list[str]]:
    version = client.get(f"{host}/api/version").json().get("version", "unknown")
    tags = client.get(f"{host}/api/tags").json()
    names = [item["name"] for item in tags.get("models", [])]
    return version, names


def ask(client: httpx.Client, host: str, model: str, temperature: float) -> dict[str, Any]:
    user = (
        "Evidence bundle:\n"
        + json.dumps(EVIDENCE, ensure_ascii=False, indent=2)
        + "\n\nReturn JSON with exactly these keys:\n"
        + SCHEMA_HINT
    )
    payload = {
        "model": model,
        "stream": False,
        "format": "json",
        "options": {"temperature": temperature, "num_predict": 320, "seed": 7},
        "messages": [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": user},
        ],
    }
    started = time.perf_counter()
    response = client.post(f"{host}/api/chat", json=payload, timeout=300.0)
    elapsed = time.perf_counter() - started
    response.raise_for_status()
    body = response.json()

    content = body.get("message", {}).get("content", "")
    try:
        parsed = json.loads(content)
        parse_error = None
    except json.JSONDecodeError as exc:
        parsed = None
        parse_error = f"{exc.msg} at char {exc.pos}"

    prompt_tokens = int(body.get("prompt_eval_count") or 0)
    output_tokens = int(body.get("eval_count") or 0)
    return {
        "elapsed_s": elapsed,
        "content": content,
        "parsed": parsed,
        "parse_error": parse_error,
        "prompt_tokens": prompt_tokens,
        "output_tokens": output_tokens,
        "tokens_per_s": output_tokens / elapsed if elapsed else 0.0,
    }


def validate(parsed: dict[str, Any] | None, raw: str, expect_arabic: bool = False) -> dict[str, Any]:
    """Check the schema, the no-invented-MAC rule and (optionally) Arabic output."""
    required = ("summary_en", "why", "limits", "severity")
    if expect_arabic:
        required = required + ("summary_ar",)
    result: dict[str, Any] = {"schema_ok": False, "missing": [], "bad_types": []}
    if not isinstance(parsed, dict):
        result["missing"] = list(required)
        return result
    result["missing"] = [key for key in required if key not in parsed]
    coerced = [key for key in ("why", "limits") if isinstance(parsed.get(key), str)]
    for key in coerced:
        parsed[key] = [parsed[key]]
    result["coerced"] = coerced
    result["bad_types"] = [
        key
        for key, kind in (("why", list), ("limits", list), ("severity", str))
        if key in parsed and not isinstance(parsed[key], kind)
    ]
    result["schema_ok"] = not result["missing"] and not result["bad_types"]

    allowed = {value.lower() for value in (EVIDENCE["bssid"], EVIDENCE["source_mac"], EVIDENCE["destination_mac"])}
    found = {match.lower().replace("-", ":") for match in MAC_RE.findall(raw)}
    invented = sorted(found - allowed)
    result["macs_found"] = sorted(found)
    result["invented_macs"] = invented
    result["grounded"] = not invented

    arabic = parsed.get("summary_ar", "") if isinstance(parsed, dict) else ""
    result["has_arabic"] = bool(re.search(r"[\u0600-\u06FF]", arabic if isinstance(arabic, str) else ""))
    result["percentage_claim"] = "%" in raw
    return result


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Probe the local Ollama model for WIDS analyst duties.")
    parser.add_argument("--host", default=DEFAULT_HOST)
    parser.add_argument("--model", default=DEFAULT_MODEL)
    parser.add_argument("--repeat", type=int, default=1, help="run the same prompt N times")
    parser.add_argument("--temperature", type=float, default=0.2)
    parser.add_argument("--show", action="store_true", help="print the raw model output")
    parser.add_argument(
        "--expect-arabic",
        action="store_true",
        help="also require a summary_ar field (experimental; Arabic quality is poor at 1.5B)",
    )
    args = parser.parse_args(argv)

    with httpx.Client() as client:
        try:
            version, names = check_server(client, args.host)
        except httpx.HTTPError as exc:
            print(f"ERROR: cannot reach Ollama at {args.host}: {exc}")
            return 2

        print(f"Ollama  : {version} at {args.host}")
        print(f"Models  : {', '.join(names) or 'none'}")
        if args.model not in names:
            print(f"ERROR: model '{args.model}' is not installed.")
            return 3

        print(f"Model   : {args.model}  (temp={args.temperature}, format=json, repeat={args.repeat})")
        print()

        runs: list[dict[str, Any]] = []
        for index in range(1, args.repeat + 1):
            try:
                run = ask(client, args.host, args.model, args.temperature)
            except httpx.HTTPError as exc:
                print(f"[{index}] ERROR: {exc}")
                return 4
            run["check"] = validate(run["parsed"], run["content"], args.expect_arabic)
            runs.append(run)

            check = run["check"]
            print(
                f"[{index}] {run['elapsed_s']:.1f}s  "
                f"{run['output_tokens']} tok  {run['tokens_per_s']:.1f} tok/s  "
                f"json={'ok' if run['parse_error'] is None else 'FAIL'}  "
                f"schema={'ok' if check['schema_ok'] else 'FAIL'}  "
                f"grounded={'yes' if check['grounded'] else 'NO'}  "
                f"arabic={('yes' if check['has_arabic'] else 'no') if args.expect_arabic else 'n/a'}"
            )
            if run["parse_error"]:
                print(f"      parse error: {run['parse_error']}")
            if check["missing"]:
                print(f"      missing keys: {check['missing']}")
            if check["bad_types"]:
                print(f"      wrong types: {check['bad_types']}")
            if check.get("coerced"):
                print(f"      coerced string -> list: {check['coerced']}")
            if check["percentage_claim"]:
                print("      WARNING: output contains a percentage; probability must stay 0..1")
            if check["invented_macs"]:
                print(f"      INVENTED MACs: {check['invented_macs']}")
            if args.show:
                print("      raw:", run["content"][:600].replace("\n", " "))

        print()
        times = [r["elapsed_s"] for r in runs]
        rates = [r["tokens_per_s"] for r in runs]
        print(f"Latency : median {statistics.median(times):.1f}s  max {max(times):.1f}s")
        print(f"Speed   : median {statistics.median(rates):.1f} tok/s")

        all_ok = all(
            r["check"]["schema_ok"]
            and r["check"]["grounded"]
            and (r["check"]["has_arabic"] or not args.expect_arabic)
            for r in runs
        )
        print(f"Verdict : {'model is usable for the analyst role' if all_ok else 'model fails at least one check'}")
        print()
        print("Note: this proves the model answers and follows the JSON shape. It does not")
        print("prove detection quality; that depends on real AWID3 data and the detector.")
        return 0 if all_ok else 5


if __name__ == "__main__":
    raise SystemExit(main())
