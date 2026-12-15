# Dashboard (prototype)

Single-page, dependency-free console for the WIDS AI detector and its analyst
agent. The visual language is borrowed from [`derv82/wifit3`](https://github.com/derv82/wifit3):
dense monospace layout, dark surface, titled panel borders, purple row
selection, a footer of keybindings.

Open it directly:

```
dashboard/index.html
```

or serve it locally:

```powershell
cd dashboard
..\.venv\Scripts\python.exe -m http.server 8899 --bind 127.0.0.1
# http://127.0.0.1:8899/index.html
```

There is no build step and no CDN dependency: every style and the SVG charts are
inline, so the page works offline.

## Data status — read this first

The page loads alerts from the local API (`GET /api/alerts?limit=200`) and shows
**only real rows**: anything with `source=demo` is filtered out in the browser.
There is no fixture fallback — if the API is unreachable the table is empty and
the banner says so. The **SOURCE** filter defaults to `live only`; recorded
`source=replay` detections are shown only when the operator selects
`live + replay`. Chips:

| Chip | Meaning |
|---|---|
| **API LIVE** | at least one `source=live` alert from a real capture |
| **API · REPLAY** | only `source=replay` rows, after selecting `live + replay` |
| **API · NO LIVE** | the API answered, but only hidden replay rows exist |
| **API · NO ALERTS** | the API answered, but has no real alerts |
| **API OFFLINE** | the API could not be reached; no data is shown |

`scripts/seed_demo.py` still exists for layout work, but its rows are never
displayed and must not be screenshotted as a detection result.

## Running it

```powershell
cd "C:\Users\GENERAL\Documents\New folder\wids-ai"
.\.venv\Scripts\python.exe -m uvicorn backend.main:app --host 127.0.0.1 --port 8000
# http://127.0.0.1:8000/
```

`scripts/seed_demo.py` is only for layout work; its rows are filtered out of the
page and never shown as detections.

The backend mounts this folder at `/`, so the API and the page share an origin
and the page uses `location.origin` automatically, whatever port the server runs
on. Opening `dashboard/index.html` directly as a file still falls back to
`http://127.0.0.1:8000` (CORS is restricted to the configured origins). Override
the API base with `?api=http://host:port`.

## What the page contains

| Region | Content |
|---|---|
| Top bar | interface, capture mode (`replay`), detector state, LLM model, clock |
| KPI strip | alerts/24h, critical count, affected SSIDs, top type, AI reports, median confidence |
| Charts | alerts per hour, 802.11 frame-rate lines (beacon/data/deauth), distribution by attack type |
| Alerts table | time, severity, type, SSID, BSSID, frames, confidence, AI badge |
| Filters | severity, attack type, time window, free-text search (SSID/BSSID/MAC/type), clear |
| Detail pane | evidence key/value grid, model probability bar, rule name, guardrail check, actions |
| AI report | tabs: `English`, `JSON` |
| Footer | keyboard shortcuts |

Keyboard: `j`/`k` move, `Enter` open, `/` focus search, `r` reset filters,
`1`/`2` switch between the English report and its JSON payload, `Esc` leave the input.

Severity is never conveyed by colour alone: each row also carries a glyph
(`▲ ▲ ■ ▽`) and the severity word.

## Wiring notes

`loadFromApi()` maps the API record to the shape the renderers already use:
`rssi_dbm → rssi`, `window_seconds → window_s`, `model_probability → conf`, and
wraps the stored report into `ai.en` plus `ai.confidence`. Records without a
report get an explicit "No AI report has been generated" panel instead of an
empty area, so a missing analysis is visible rather than implied.

Expected API alert object (trimmed):

```json
{
  "id": "ALT-20261113-0041",
  "ts": "2026-11-13T21:12:44+00:00",
  "type": "deauth | evil_twin | rogue_ap | scanning | auth_anomaly",
  "severity": "critical | high | medium | low",
  "ssid": "HomeNet-5G",
  "bssid": "A4:2B:8C:1D:77:0E",
  "channel": 36,
  "rssi": -47,
  "src": "9C:5C:8E:22:11:3A",
  "dst": "FF:FF:FF:FF:FF:FF",
  "frames": 412,
  "window_s": 60,
  "conf": 0.94,
  "rule": "deauth_rate > 50 / 60s",
  "model": "lgbm-v0.1",
  "source": "demo | replay | live",
  "verified": true,
  "ai": {
    "en": { "summary": "...", "why": ["..."], "limits": ["..."] },
    "generated_by": "template | ollama",
    "verified": true
  }
}
```

`verified` must come from the agent's post-generation check: every MAC/BSSID in
the report has to exist in the evidence bundle. When it is `false` the guardrail
panel turns red.

Reports are **English only**. An Arabic tab existed in an earlier iteration and
was removed after measurement: `qwen2.5:1.5b` mistranslated security terms
(deauthentication → "bombing attack") and invented numbers, which is unacceptable
for incident text. See `scripts/check_llm.py` for the probe that produced this
decision.

## Known limitations

- The page shows the 200 newest rows; older alerts need the API directly.
- The 24-hour histogram is bucketed client-side from those rows, not from a
  server aggregate.
- `replay` timestamps are the original capture times (AWID3 is from 2020), so
  "Alerts / 24h" is legitimately 0 until live alerts exist.
- The detail pane scrolls internally below ~900 px viewport height; the AI
  report starts around the fold on a 768 px-high screen.
