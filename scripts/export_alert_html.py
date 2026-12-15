"""Export one stored alert (and its analyst report) as a standalone HTML page.

The page is built from the API, so it contains exactly what the database holds:
no demo values and no invented evidence. It is meant for sharing a single alert
with someone who does not have the dashboard open, or for attaching to a report.

Usage:
    .venv/bin/python scripts/export_alert_html.py --alert-id ALT-...
    .venv/bin/python scripts/export_alert_html.py --alert-id ALT-... --out reports/twin.html
    .venv/bin/python scripts/export_alert_html.py --latest --type evil_twin

The output is self-contained: no scripts, no remote fonts, no network access.
"""

from __future__ import annotations

import argparse
import html
import json
import sys
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_API = "http://127.0.0.1:8000"
DEFAULT_OUT_DIR = PROJECT_ROOT / "reports"

TYPE_LABELS = {
    "evil_twin": ("Evil Twin", "توأم خبيث"),
    "deauth": ("Deauthentication", "إلغاء مصادقة"),
    "rogue_ap": ("Rogue AP", "نقطة وصول دخيلة"),
    "beacon_flood": ("Beacon flood", "إغراق البيكونات"),
    "scanning": ("Scanning", "مسح / استكشاف"),
    "auth_anomaly": ("Auth anomaly", "شذوذ مصادقة"),
}

SEVERITY_COLORS = {
    "critical": "#ff5c6c",
    "high": "#ff8f4d",
    "medium": "#ffb020",
    "low": "#4cc9f0",
}


def _get_json(url: str) -> dict:
    request = urllib.request.Request(url, headers={"Accept": "application/json"})
    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            return json.load(response)
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", "replace")[:300]
        raise SystemExit(f"GET {url} failed: HTTP {exc.code} {detail}") from exc
    except urllib.error.URLError as exc:
        raise SystemExit(
            f"GET {url} failed: {exc.reason}. Is the API running? Try --api."
        ) from exc


def _latest_alert_id(api: str, attack_type: str | None) -> str:
    query = {"limit": 50}
    page = _get_json(f"{api.rstrip('/')}/api/alerts?{urllib.parse.urlencode(query)}")
    for item in page.get("items", []):
        if attack_type is None or item.get("type") == attack_type:
            return str(item["id"])
    suffix = f" of type {attack_type}" if attack_type else ""
    raise SystemExit(f"no alert{suffix} found in the API")


def _report_for(api: str, alert: dict) -> dict:
    try:
        return _get_json(f"{api.rstrip('/')}/api/alerts/{alert['id']}/report")
    except SystemExit:
        # The alert endpoint already embeds the English template report; fall
        # back to it when no report row exists yet.
        ai = alert.get("ai") or {}
        english = ai.get("en") or {}
        return {
            "summary": english.get("summary", ""),
            "why": english.get("why", []),
            "limits": english.get("limits", []),
            "generated_by": ai.get("generated_by", "none"),
            "model": ai.get("model", "none"),
            "verified": ai.get("verified", alert.get("verified", False)),
            "created_at": "",
        }


def _escape(value: object) -> str:
    if value is None or value == "":
        return "—"
    return html.escape(str(value))


def _list_items(values: object) -> str:
    if not isinstance(values, list) or not values:
        return "<li>—</li>"
    return "".join(f"<li>{_escape(item)}</li>" for item in values)


def _evidence_rows(alert: dict) -> str:
    fields = [
        ("Alert ID", "معرّف التنبيه", alert.get("id")),
        ("Type", "النوع", alert.get("type")),
        ("Severity", "الخطورة", alert.get("severity")),
        ("SSID", "اسم الشبكة", alert.get("ssid")),
        ("BSSID", "عنوان الشبكة", alert.get("bssid")),
        ("Source MAC", "عنوان المرسل", alert.get("src")),
        ("Destination MAC", "عنوان الهدف", alert.get("dst")),
        ("Channel", "القناة", alert.get("channel")),
        ("RSSI", "قوة الإشارة", f'{alert["rssi"]} dBm' if alert.get("rssi") is not None else None),
        ("Frames", "عدد الإطارات", alert.get("frames")),
        ("Window", "النافذة الزمنية", f'{alert["window_s"]} s' if alert.get("window_s") else None),
        ("Model", "الموديل", alert.get("model")),
        ("Source", "المصدر", alert.get("source")),
        ("Verified", "مُتحقَّق", "yes" if alert.get("verified") else "no"),
        ("Recorded at", "وقت التسجيل", alert.get("ts")),
    ]
    return "".join(
        f'<tr><th>{html.escape(en)}<span class="ar">{html.escape(ar)}</span></th>'
        f"<td>{_escape(value)}</td></tr>"
        for en, ar, value in fields
    )


def render_html(alert: dict, report: dict, *, generated_at: datetime | None = None) -> str:
    generated_at = generated_at or datetime.now(timezone.utc)
    attack = str(alert.get("type", "unknown"))
    name_en, name_ar = TYPE_LABELS.get(attack, (attack.replace("_", " ").title(), attack))
    severity = str(alert.get("severity", "unknown")).lower()
    color = SEVERITY_COLORS.get(severity, "#a78bfa")
    confidence = alert.get("conf")
    confidence_text = f"{float(confidence):.2f}" if confidence is not None else "—"
    probability = report.get("probability", confidence)
    probability_text = f"{float(probability):.2f}" if probability is not None else "—"
    title = f"{name_en} — {alert.get('id', 'alert')}"
    note = "الاحتمال درجة من الموديل وليس دليلًا. الالتقاط سلبي: لا نرسل إطارات."

    return f"""<!doctype html>
<html lang="ar" dir="rtl">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<meta name="description" content="WIDS-AI standalone alert report: {html.escape(title)}" />
<title>{html.escape(title)}</title>
<style>
  :root {{
    --bg: #14141c;
    --surface: #1b1b26;
    --surface-2: #20202e;
    --border: #33334a;
    --text: #e8e8f2;
    --text-dim: #a9a9c4;
    --mono: "Cascadia Mono", "JetBrains Mono", "Fira Code", Consolas, "DejaVu Sans Mono", monospace;
  }}
  * {{ box-sizing: border-box; }}
  body {{
    margin: 0;
    padding: 24px;
    background: radial-gradient(1200px 600px at 15% -10%, #1c1c2a 0%, transparent 60%), var(--bg);
    color: var(--text);
    font-family: var(--mono);
    font-size: 14px;
    line-height: 1.6;
  }}
  .sheet {{ max-width: 980px; margin: 0 auto; display: flex; flex-direction: column; gap: 14px; }}
  header {{ display: flex; flex-wrap: wrap; align-items: baseline; gap: 10px; border-bottom: 1px solid var(--border); padding-bottom: 12px; }}
  .brand {{ font-size: 20px; font-weight: 700; letter-spacing: .04em; }}
  .brand span {{ color: #a78bfa; }}
  .sub {{ color: var(--text-dim); font-size: 12px; }}
  .badges {{ display: flex; flex-wrap: wrap; gap: 6px; margin-inline-start: auto; }}
  .badge {{
    border: 1px solid var(--border); border-radius: 3px; padding: 2px 8px;
    font-size: 11px; letter-spacing: .05em; text-transform: uppercase;
  }}
  .badge.sev {{ border-color: {color}; color: {color}; }}
  .badge.live {{ border-color: #2ee66b; color: #2ee66b; }}
  .panel {{ background: var(--surface); border: 1px solid var(--border); border-radius: 5px; }}
  .panel h2 {{
    margin: 0; padding: 8px 12px; font-size: 11px; letter-spacing: .12em;
    text-transform: uppercase; color: var(--text-dim); border-bottom: 1px solid var(--border);
  }}
  .panel .body {{ padding: 12px; }}
  h1 {{ font-size: 22px; margin: 0; line-height: 1.35; }}
  h1 small {{ display: block; font-size: 13px; color: var(--text-dim); font-weight: 400; margin-top: 4px; }}
  .summary {{ font-size: 15px; }}
  .metric {{ display: flex; flex-wrap: wrap; gap: 8px; }}
  .metric div {{ flex: 1 1 150px; background: var(--surface-2); border: 1px solid var(--border); border-radius: 4px; padding: 10px; }}
  .metric b {{ display: block; font-size: 20px; color: #a78bfa; }}
  .metric small {{ color: var(--text-dim); font-size: 11px; letter-spacing: .06em; text-transform: uppercase; }}
  table {{ width: 100%; border-collapse: collapse; }}
  th, td {{ text-align: start; padding: 7px 10px; border-bottom: 1px solid var(--border); vertical-align: top; }}
  th {{ color: var(--text-dim); font-weight: 400; width: 42%; }}
  th .ar {{ display: block; font-size: 11px; color: #7f7f9c; }}
  tr:last-child th, tr:last-child td {{ border-bottom: 0; }}
  code {{ color: #e8e8f2; word-break: break-all; }}
  ul {{ margin: 0; padding-inline-start: 20px; }}
  li {{ margin: 5px 0; }}
  .limits li {{ color: var(--text-dim); }}
  .rule {{ background: var(--surface-2); border: 1px dashed var(--border); border-radius: 4px; padding: 10px; color: var(--text-dim); }}
  footer {{ color: #7f7f9c; font-size: 11px; border-top: 1px solid var(--border); padding-top: 10px; }}
  @media print {{
    body {{ background: #fff; color: #111; padding: 0; }}
    .panel, .metric div, .rule {{ background: #fff; border-color: #bbb; }}
    .panel h2, .sub, th, .limits li, footer {{ color: #444; }}
    .badge.sev {{ color: #111; border-color: #111; }}
  }}
</style>
</head>
<body>
<div class="sheet">
  <header>
    <div class="brand">wids<span>-ai</span></div>
    <div class="sub">تقرير تنبيه · standalone alert report</div>
    <div class="badges">
      <span class="badge sev">{_escape(severity)}</span>
      <span class="badge live">{_escape(alert.get("source", "unknown"))}</span>
      <span class="badge">{_escape(alert.get("verified") and "verified" or "unverified")}</span>
    </div>
  </header>

  <section class="panel">
    <div class="body">
      <h1>{html.escape(name_en)}<small>{html.escape(name_ar)} · {_escape(alert.get("id"))}</small></h1>
    </div>
  </section>

  <section class="panel">
    <h2>Summary · الملخص</h2>
    <div class="body summary">{_escape(report.get("summary") or "—")}</div>
  </section>

  <section class="metric" aria-label="Key figures">
    <div><small>Confidence · الثقة</small><b>{confidence_text}</b></div>
    <div><small>Report probability · الاحتمال</small><b>{probability_text}</b></div>
    <div><small>Frames · الإطارات</small><b>{_escape(alert.get("frames"))}</b></div>
    <div><small>Channel · القناة</small><b>{_escape(alert.get("channel"))}</b></div>
  </section>

  <section class="panel">
    <h2>Why it fired · لماذا أُنشئ التنبيه</h2>
    <div class="body"><ul>{_list_items(report.get("why"))}</ul></div>
  </section>

  <section class="panel">
    <h2>Evidence · الأدلة</h2>
    <div class="body" style="padding:0">
      <table>{_evidence_rows(alert)}</table>
    </div>
  </section>

  <section class="panel">
    <h2>Rule · القاعدة</h2>
    <div class="body"><div class="rule">{_escape(alert.get("rule"))}</div></div>
  </section>

  <section class="panel">
    <h2>Limits · حدود الاستنتاج</h2>
    <div class="body limits"><ul>{_list_items(report.get("limits"))}</ul></div>
  </section>

  <footer>
    {html.escape(note)}<br />
    generated_by={_escape(report.get("generated_by"))} · model={_escape(report.get("model"))}
    · exported {generated_at.strftime("%Y-%m-%d %H:%M:%SZ")} · wids-ai v0.1.0
  </footer>
</div>
</body>
</html>
"""


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Export one alert as standalone HTML.")
    parser.add_argument("--alert-id", help="alert id to export")
    parser.add_argument("--latest", action="store_true", help="export the newest alert")
    parser.add_argument("--type", help="with --latest: restrict to this attack type")
    parser.add_argument("--api", default=DEFAULT_API, help=f"API base URL (default {DEFAULT_API})")
    parser.add_argument("--out", type=Path, help="output file (default reports/<type>-<id>.html)")
    args = parser.parse_args(argv)

    if not args.alert_id and not args.latest:
        parser.error("pass --alert-id or --latest")

    alert_id = args.alert_id or _latest_alert_id(args.api, args.type)
    alert = _get_json(f"{args.api.rstrip('/')}/api/alerts/{urllib.parse.quote(alert_id)}")
    report = _report_for(args.api, alert)
    page = render_html(alert, report)

    out = args.out
    if out is None:
        stem = str(alert.get("type", "alert")).replace("_", "-")
        out = DEFAULT_OUT_DIR / f"{stem}-{alert_id}.html"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(page, encoding="utf-8")
    print(f"wrote {out} ({out.stat().st_size:,} bytes)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
