"""Generate one hand-off document per project task."""
from __future__ import annotations

from pathlib import Path

OUT = Path(__file__).resolve().parent

TASKS = {
    "cyber-02": ("Hardware & Kali Setup", "Cyber", [
        "docs/KALI_DEPLOY.md", "scripts/check_env.py", "deploy/"],
        "python scripts/check_env.py"),
    "cyber-03": ("Wi-Fi Packet Capture", "Cyber", [
        "src/detection/pcap.py", "scripts/live_monitor.py",
        "scripts/kali_monitor_mode.sh"], "sudo systemctl start wids-monitor"),
    "cyber-04": ("Dataset & Preprocessing", "Cyber", [
        "src/detection/awid.py", "src/detection/features.py",
        "scripts/download_awid3.py", "scripts/scan_awid_chunks.py"],
        "python scripts/scan_awid_chunks.py <dir>"),
    "cyber-05": ("Detection Rules", "Cyber", [
        "src/detection/windows.py", "scripts/verify_detection.py"],
        "python scripts/verify_detection.py"),
    "cyber-06": ("Backend & Database", "Cyber", [
        "src/backend/", "data/wids.db"],
        "uvicorn --app-dir src backend.main:app"),
    "cyber-07": ("Dashboard & Reports", "Cyber", [
        "dashboard/index.html", "scripts/export_alert_html.py"],
        "open http://127.0.0.1:8000"),
    "cyber-08": ("Testing & Documentation", "Cyber", [
        "tests/", "docs/", "README.md"], "python -m pytest tests -q"),
}

AI_TASKS = {
    "ai-01": ("Model Training & Evaluation", "AI", [
        "scripts/train_detection_model.py",
        "models/awid3_rf_v1_temporal.metrics.json"],
        "python scripts/train_detection_model.py"),
    "ai-02": ("LLM Agent (Ollama + Qwen2.5 1.5B)", "AI", [
        "src/ai_agent/analyst.py", "src/ai_agent/ollama_client.py",
        "scripts/check_llm.py"], "python scripts/check_llm.py"),
    "ai-03": ("Alert Explanation", "AI", [
        "src/ai_agent/templates.py", "src/ai_agent/guardrails.py"],
        "POST /api/alerts/{id}/analyze"),
    "ai-04": ("LLM to Detection Link", "AI", [
        "src/backend/api/routes.py", "src/ai_agent/schemas.py"],
        "POST /api/alerts/{id}/analyze"),
    "ai-05": ("Event Correlation", "AI", [
        "src/backend/services/correlation.py",
        "src/backend/services/incident_analysis.py",
        "tests/test_correlation.py", "tests/test_incident_analysis.py",
        "dashboard/index.html (Incidents panel + Analyze incident)"],
        "curl -X POST http://127.0.0.1:8000/api/incidents/analyze -H 'Content-Type: application/json' -d '{\"alert_ids\": [\"<id>\"]}'"),
    "ai-06": ("Evidence-based Recommendations", "AI", [
        "src/ai_agent/templates.py", "src/ai_agent/prompts.py"],
        "review the report limits section"),
}

TEMPLATE = """# {title}

**Team:** {team} | **Task ID:** `{task_id}`

## What is delivered

{files}

## How to run / verify

```bash
{command}
```

## Acceptance criteria

- The command above completes without errors.
- Behaviour matches `docs/PROJECT_GUIDE.md`.
- Limitations are stated, never hidden.
"""


def main() -> int:
    tasks = {**TASKS, **AI_TASKS}
    for task_id, (title, team, files, command) in tasks.items():
        bullets = "\n".join(f"- `{item}`" for item in files)
        body = TEMPLATE.format(
            title=title, team=team, task_id=task_id,
            files=bullets, command=command,
        )
        (OUT / f"{task_id}.md").write_text(body, encoding="utf-8")
        print("wrote", f"{task_id}.md")
    print("total:", len(tasks))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
