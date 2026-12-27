"""Local report viewer for ``lasr xss-scan`` JSON reports.

``lasr xss-gui --report <report.json>`` serves a single self-contained
page on 127.0.0.1: findings grouped by status, evidence (payload,
signals, negative control, filter profile, cleanup), screenshots
embedded as data URIs when the file sits next to the report, and
client-side filtering by status, type, and free text. No external
assets, no network calls from the page, loopback bind enforced.
"""
from __future__ import annotations

import argparse
import base64
import html
import json
import mimetypes
import sys
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

MAX_SCREENSHOT_BYTES = 4_000_000
STATUS_ORDER = ("confirmed", "suspect", "reflected")
_LOOPBACK = {"127.0.0.1", "localhost", "::1"}


def load_report(path: str | Path) -> dict[str, Any]:
    report_path = Path(path)
    try:
        data = json.loads(report_path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        raise ValueError(f"report not found: {report_path}") from None
    except ValueError as exc:
        raise ValueError(f"report is not valid JSON: {exc}") from None
    if not isinstance(data, dict):
        raise ValueError("report JSON must be an object")
    return data


def report_findings(report: dict[str, Any]) -> list[dict[str, Any]]:
    """All findings, confirmed first, from either report shape."""
    findings: list[dict[str, Any]] = []
    seen: set[int] = set()
    for status in STATUS_ORDER:
        for finding in report.get(status) or []:
            if isinstance(finding, dict) and id(finding) not in seen:
                seen.add(id(finding))
                findings.append({**finding,
                                 "status": finding.get("status") or status})
    for finding in report.get("findings") or []:
        if isinstance(finding, dict) and id(finding) not in seen:
            seen.add(id(finding))
            findings.append(finding)
    return findings


def _esc(value: Any) -> str:
    return html.escape("" if value is None else str(value), quote=True)


def _screenshot_html(finding: dict[str, Any],
                     report_dir: Path | None) -> str:
    shot = finding.get("screenshot")
    if not shot:
        return ""
    shot = str(shot)
    if shot.startswith("data:image/"):
        return (f'<figure><img alt="confirmation screenshot" '
                f'src="{_esc(shot)}"></figure>')
    if report_dir is not None and not urlsplit(shot).scheme:
        candidate: Path | None = (report_dir / shot).resolve()
        try:
            assert candidate is not None
            candidate.relative_to(report_dir.resolve())
        except ValueError:
            candidate = None
        if candidate is not None and candidate.is_file() \
                and candidate.stat().st_size <= MAX_SCREENSHOT_BYTES:
            mime = mimetypes.guess_type(candidate.name)[0] or "image/png"
            if mime.startswith("image/"):
                encoded = base64.b64encode(
                    candidate.read_bytes()).decode("ascii")
                return (f'<figure><img alt="confirmation screenshot" '
                        f'src="data:{mime};base64,{encoded}">'
                        f'<figcaption>{_esc(shot)}</figcaption></figure>')
    return f'<p class="muted">Screenshot: {_esc(shot)}</p>'


def _evidence_rows(finding: dict[str, Any]) -> str:
    rows: list[tuple[str, Any]] = [
        ("Type", finding.get("type")),
        ("URL", finding.get("url")),
        ("Render URL", finding.get("render_url")),
        ("Parameter", finding.get("parameter")),
        ("Location", finding.get("location")),
        ("Contexts", ", ".join(map(str, finding.get("contexts") or []))),
        ("Payload name", finding.get("payload_name")),
        ("Nonce", finding.get("nonce")),
        ("Planter / viewer",
         f"{finding.get('planter_identity') or ''} / "
         f"{finding.get('viewer_identity') or ''}".strip(" /")),
        ("Cleanup", finding.get("cleanup_status")),
        ("Timestamp", finding.get("timestamp")),
    ]
    out = []
    for label, value in rows:
        if value not in (None, ""):
            out.append(f"<tr><th>{_esc(label)}</th>"
                       f"<td>{_esc(value)}</td></tr>")
    if finding.get("payload"):
        out.append(f"<tr><th>Payload</th><td><code>"
                   f"{_esc(finding['payload'])}</code></td></tr>")
    for label, key in (("Signals", "signals"),
                       ("Negative control", "negative_control"),
                       ("Filter profile", "filter_profile"),
                       ("Probe chars", "chars")):
        if finding.get(key) is not None:
            pretty = json.dumps(finding[key], indent=2, sort_keys=True,
                                default=str)
            out.append(f"<tr><th>{label}</th><td><pre>{_esc(pretty)}"
                       f"</pre></td></tr>")
    return "".join(out)


def render_gui_html(report: dict[str, Any],
                    report_dir: Path | None = None) -> str:
    """One self-contained HTML page; inline CSS/JS only."""
    findings = report_findings(report)
    stats = report.get("stats") or {}
    types = sorted({str(f.get("type") or "xss") for f in findings})
    counts = {status: sum(1 for f in findings
                          if f.get("status") == status)
              for status in STATUS_ORDER}
    cards = []
    for finding in findings:
        status = str(finding.get("status") or "reflected")
        ftype = str(finding.get("type") or "xss")
        search = " ".join(str(finding.get(k) or "") for k in (
            "url", "render_url", "parameter", "payload_name", "nonce",
            "type", "location")).lower()
        cards.append(
            f'<article class="card" data-status="{_esc(status)}" '
            f'data-type="{_esc(ftype)}" data-search="{_esc(search)}">'
            f'<header><span class="badge {_esc(status)}">'
            f'{_esc(status)}</span> <span class="badge type">'
            f'{_esc(ftype)}</span> <strong>'
            f'{_esc(finding.get("parameter") or "")}</strong> '
            f'<span class="muted">'
            f'{_esc(finding.get("render_url") or finding.get("url") or "")}'
            f'</span></header>'
            f'<table>{_evidence_rows(finding)}</table>'
            f'{_screenshot_html(finding, report_dir)}</article>')
    type_options = "".join(
        f'<option value="{_esc(t)}">{_esc(t)}</option>' for t in types)
    seeds = ", ".join(map(str, report.get("seeds") or []))
    scope = ", ".join(map(str, report.get("scope") or []))
    summary = (
        f"Confirmed {counts['confirmed']} · Suspect {counts['suspect']}"
        f" · Reflected {counts['reflected']}"
        f" · Pages {stats.get('pages_crawled', '?')}"
        f" · Requests {stats.get('requests', '?')}"
        f" · Browser confirms {stats.get('browser_confirms', '?')}")
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>LASR XSS report</title>
<style>
body{{font-family:system-ui,sans-serif;margin:0;background:#111827;
color:#e5e7eb}}
main{{max-width:1100px;margin:0 auto;padding:24px}}
h1{{font-size:22px;margin:0 0 4px}} .muted{{color:#9ca3af}}
.controls{{display:flex;gap:8px;flex-wrap:wrap;margin:16px 0}}
select,input{{background:#1f2937;color:#e5e7eb;border:1px solid #374151;
border-radius:6px;padding:8px}}
.card{{background:#1f2937;border:1px solid #374151;border-radius:10px;
padding:16px;margin:12px 0}}
.badge{{border-radius:999px;padding:2px 10px;font-size:12px;
background:#374151}}
.badge.confirmed{{background:#065f46}} .badge.suspect{{background:#92400e}}
.badge.reflected{{background:#1e3a5f}}
table{{border-collapse:collapse;width:100%;margin-top:10px}}
th{{text-align:left;color:#9ca3af;font-weight:600;padding:4px 12px 4px 0;
vertical-align:top;white-space:nowrap}}
td{{padding:4px 0;word-break:break-all}}
code,pre{{background:#111827;border-radius:6px;padding:2px 6px;
white-space:pre-wrap;word-break:break-all}}
figure{{margin:12px 0 0}} img{{max-width:100%;border-radius:8px;
border:1px solid #374151}}
</style></head><body><main>
<h1>LASR XSS report</h1>
<p class="muted">{_esc(summary)}</p>
<p class="muted">Seeds: {_esc(seeds)}<br>Scope: {_esc(scope)}<br>
Started: {_esc(report.get('started_at') or '')} ·
Finished: {_esc(report.get('finished_at') or '')}</p>
<div class="controls">
<select id="status"><option value="">all statuses</option>
<option>confirmed</option><option>suspect</option>
<option>reflected</option></select>
<select id="type"><option value="">all types</option>{type_options}</select>
<input id="q" type="search" placeholder="filter text (url, parameter, nonce)">
<span class="muted" id="shown"></span></div>
<div id="cards">{''.join(cards) or '<p class="muted">No findings.</p>'}</div>
<script>
const cards=[...document.querySelectorAll('.card')];
function apply(){{
  const s=document.getElementById('status').value;
  const t=document.getElementById('type').value;
  const q=document.getElementById('q').value.toLowerCase();
  let shown=0;
  for(const card of cards){{
    const ok=(!s||card.dataset.status===s)&&(!t||card.dataset.type===t)
      &&(!q||card.dataset.search.includes(q));
    card.style.display=ok?'':'none'; if(ok)shown++;
  }}
  document.getElementById('shown').textContent=shown+' / '+cards.length+' findings';
}}
for(const id of ['status','type','q'])
  document.getElementById(id).addEventListener('input',apply);
apply();
</script></main></body></html>"""


def make_gui_server(report: dict[str, Any], report_dir: Path | None,
                    host: str = "127.0.0.1",
                    port: int = 8765) -> ThreadingHTTPServer:
    if host not in _LOOPBACK:
        raise ValueError(
            "xss-gui binds loopback only (127.0.0.1); the report can "
            "contain payloads and screenshots")
    page = render_gui_html(report, report_dir).encode("utf-8")
    raw = json.dumps(report, indent=2, sort_keys=True,
                     default=str).encode("utf-8")

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args: Any) -> None:
            pass

        def _send(self, body: bytes, content_type: str) -> None:
            self.send_response(200)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header(
                "Content-Security-Policy",
                "default-src 'none'; style-src 'unsafe-inline'; "
                "script-src 'unsafe-inline'; img-src data:")
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:  # noqa: N802 (http.server API)
            path = urlsplit(self.path).path
            if path in ("/", "/index.html"):
                self._send(page, "text/html; charset=utf-8")
            elif path == "/api/report.json":
                self._send(raw, "application/json")
            elif path == "/healthz":
                self._send(b"ok", "text/plain")
            else:
                self.send_response(404)
                self.end_headers()

    return ThreadingHTTPServer((host, port), Handler)


def serve_gui(report_path: str | Path, host: str = "127.0.0.1",
              port: int = 8765, open_browser: bool = False) -> int:
    path = Path(report_path)
    report = load_report(path)
    server = make_gui_server(report, path.resolve().parent, host, port)
    url = f"http://{host}:{server.server_address[1]}/"
    print(f"LASR XSS report viewer: {url} (Ctrl-C to stop)")
    if open_browser:
        webbrowser.open(url)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("stopped")
    finally:
        server.server_close()
    return 0


# ---------------------------------------------------------------------------
# CLI (wired in cli.py: add_xss_gui_parser + cmd_xss_gui dispatch)
# ---------------------------------------------------------------------------

def add_xss_gui_parser(sub: argparse._SubParsersAction) -> None:
    gui = sub.add_parser(
        "xss-gui",
        help="serve a local viewer for an xss-scan JSON report",
        description="Serve findings, evidence, filter profiles, and "
                    "screenshots from an xss-scan report on "
                    "127.0.0.1. No external assets.")
    gui.add_argument("--report", required=True,
                     help="path to an xss-scan JSON report")
    gui.add_argument("--host", default="127.0.0.1",
                     help="bind host (loopback only)")
    gui.add_argument("--port", type=int, default=8765)
    gui.add_argument("--open", action="store_true",
                     help="open the viewer in the default browser")


def cmd_xss_gui(args: argparse.Namespace) -> int:
    try:
        return serve_gui(args.report, host=args.host, port=args.port,
                         open_browser=bool(getattr(args, "open", False)))
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 2
