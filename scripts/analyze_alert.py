"""Analyse one alert with the WIDS analyst.

Examples:
    .\\.venv\\Scripts\\python.exe scripts\\analyze_alert.py
    .\\.venv\\Scripts\\python.exe scripts\\analyze_alert.py --backend template
    .\\.venv\\Scripts\\python.exe scripts\\analyze_alert.py --file alert.json --json out.json

The built-in sample is a *documentation fixture*, not captured traffic. It is
labelled as such in the output so nobody mistakes it for a real detection.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))
    if str(PROJECT_ROOT / "src") not in sys.path:
        sys.path.insert(0, str(PROJECT_ROOT / "src"))

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")

from pydantic import ValidationError

from ai_agent.analyst import Analyst  # noqa: E402
from ai_agent.ollama_client import OllamaClient  # noqa: E402
from ai_agent.schemas import AlertEvidence, AnalysisReport  # noqa: E402
from config.settings import get_settings  # noqa: E402

DEMO_ALERT = {
    "alert_id": "DEMO-0001",
    "attack_type": "deauth",
    "ssid": "HomeNet-5G",
    "bssid": "A4:2B:8C:1D:77:0E",
    "source_mac": "9C:5C:8E:22:11:3A",
    "destination_mac": "FF:FF:FF:FF:FF:FF",
    "channel": 36,
    "rssi_dbm": -47,
    "frames": 412,
    "window_seconds": 60,
    "rule": "deauth_rate > 50 / 60s",
    "model_name": "rule-engine",
    "model_probability": 0.94,
}


def render(report: AnalysisReport) -> str:
    """Plain-text rendering for the terminal."""
    lines = [
        f"Alert      : {report.alert_id}",
        f"Severity   : {report.severity.upper()}   probability {report.probability:.2f}",
        f"Generated  : {report.generated_by} (model: {report.model})",
        f"Verified   : {'yes' if report.verified else 'NO'}",
        "",
        "Summary",
        f"  {report.summary}",
        "",
        "Why",
        *(f"  - {item}" for item in report.why),
        "",
        "Limits",
        *(f"  - {item}" for item in report.limits),
    ]
    if report.notes:
        lines.extend(["", "Notes", *(f"  - {item}" for item in report.notes)])
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run the WIDS analyst on one alert.")
    parser.add_argument("--file", help="alert JSON file (default: built-in fixture)")
    parser.add_argument("--json", help="write the validated report to this file")
    parser.add_argument("--backend", choices=("ollama", "template"), default="ollama")
    parser.add_argument("--model", default=None, help="override the configured model")
    parser.add_argument("--host", default=None, help="override the Ollama base URL")
    args = parser.parse_args(argv)

    settings = get_settings()

    if args.file:
        raw = json.loads(Path(args.file).read_text(encoding="utf-8"))
        source = args.file
    else:
        raw = DEMO_ALERT
        source = "built-in fixture (not captured traffic)"

    try:
        evidence = AlertEvidence(**raw)
    except (ValidationError, TypeError) as exc:
        print(f"ERROR: invalid evidence: {exc}")
        return 2

    llm: OllamaClient | None = None
    try:
        if args.backend == "ollama":
            llm = OllamaClient(
                base_url=args.host or settings.ollama_base_url,
                model=args.model or settings.ollama_model,
                timeout_seconds=float(settings.ollama_timeout_seconds),
            )
            if not llm.is_available():
                print(f"WARNING: {llm.model} is not available at {llm.base_url}; template only.")
                llm.close()
                llm = None

        analyst = Analyst(llm=llm)
        report = analyst.analyze(evidence, use_model=llm is not None)

        print(f"Source     : {source}")
        print(render(report))
        print()

        if args.json:
            out = Path(args.json)
            try:
                out.parent.mkdir(parents=True, exist_ok=True)
                out.write_text(report.model_dump_json(indent=2), encoding="utf-8")
            except OSError as exc:
                print(f"ERROR: cannot write {out}: {exc}")
                return 3
            print(f"JSON report written to {out}")
    finally:
        if llm is not None:
            llm.close()

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
