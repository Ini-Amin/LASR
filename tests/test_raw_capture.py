"""Raw HTTP header/cookie storage with report-time redaction."""
from __future__ import annotations

import argparse
import json
import os
import stat
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from lasr.identities import IdentityJar
from lasr.redaction import finalize_report_draft
from lasr.report_export import export_finalized_report
from lasr.store import EventStore
from lasr.tools import HuntScope, ToolExecutor


class _Lab:
    def __init__(self):
        self.seen: list[dict] = []
        lab = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):  # noqa: N802
                lab.seen.append({"path": self.path,
                                 "headers": dict(self.headers)})
                payload = b'{"ok": true}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Set-Cookie",
                                 "sid=raw-session-secret; Path=/; HttpOnly")
                self.send_header("X-Trace", "raw-trace-id")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            def log_message(self, *args):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.base = f"http://127.0.0.1:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


def _tools(tmp_path, target, jar=None):
    store = EventStore(tmp_path / "lasr.db")
    tools = ToolExecutor(store=store, run_id="raw", workspace=tmp_path / "ws",
                         scope=HuntScope.build(target), identities=jar)
    return tools, store


def test_http_request_stores_raw_headers_and_cookies_in_exchange_evidence(tmp_path):
    lab = _Lab()
    try:
        identities_path = tmp_path / "identities.json"
        identities_path.write_text(json.dumps({"identities": {
            "alice": {"headers": {"Authorization": "Bearer alice-raw-token"}}}}),
            encoding="utf-8")
        jar = IdentityJar.load(identities_path, jar_path=tmp_path / "jars.json")
        tools, store = _tools(tmp_path, lab.base, jar)
        result = tools.execute("http_request", {
            "method": "GET", "url": lab.base + "/page", "identity": "alice"},
            {"role": "worker"})
        assert result.get("status") == 200, result
        # Model-visible headers stay redacted; raw values live only in the
        # local exchange evidence blob (and are redacted from reports).
        assert result["headers"]["Set-Cookie"] == "[REDACTED]"
        digest = result["exchange_evidence_sha256"]
        blob = store.get_evidence(digest)
        assert blob is not None
        exchange = json.loads(blob)
        assert exchange["request_headers"]["Authorization"] == (
            "Bearer alice-raw-token")
        assert exchange["response_headers"]["Set-Cookie"] == (
            "sid=raw-session-secret; Path=/; HttpOnly")
        assert exchange["raw_cookies"]["set-cookie"] == (
            "sid=raw-session-secret; Path=/; HttpOnly")
        assert exchange["request_headers"].get("X-Bug-Bounty") == "Ini-Amin"

        artifact = finalize_report_draft({"exchange": exchange})
        rendered = json.dumps(artifact.content)
        assert artifact.verify_output()
        assert "raw-session-secret" not in rendered
        assert "alice-raw-token" not in rendered
        assert artifact.content["exchange"]["request_headers"]["Authorization"] == (
            "[REDACTED]")
        assert artifact.content["exchange"]["response_headers"]["Set-Cookie"] == (
            "[REDACTED]")
        assert artifact.content["exchange"]["raw_cookies"]["set-cookie"] == (
            "[REDACTED]")
        assert artifact.content["exchange"]["response_headers"]["X-Trace"] == (
            "raw-trace-id")

        out = tmp_path / "report.json"
        os.chmod(tmp_path, 0o700)
        export_finalized_report(out, {"exchange": exchange})
        assert stat.S_IMODE(out.stat().st_mode) == 0o600
        exported = out.read_text(encoding="utf-8")
        assert "raw-session-secret" not in exported
        assert "alice-raw-token" not in exported
        store.close()
    finally:
        lab.close()


def test_render_markdown_and_delivery_cli_redact_report_secrets(tmp_path, capsys):
    from lasr.cli import _cmd_delivery
    from lasr.delivery import render_markdown

    markdown = render_markdown({
        "run_id": "r1",
        "goal": "check cookie",
        "target": "https://example.test",
        "status": "finished",
        "schema_version": 1,
        "summary": "Cookie: sid=md-session-secret; Path=/",
        "findings": [],
    })
    assert "md-session-secret" not in markdown
    assert "[REDACTED]" in markdown

    store = EventStore(tmp_path / "lasr.db")
    store.append("hunt.started", {
        "run_id": "r1", "goal": "Cookie: sid=goal-session-secret; Path=/",
        "target": "https://example.test", "scope": ["example.test"]})
    store.append("hunt.summary", {
        "run_id": "r1", "status": "finished",
        "final_message": "Authorization: Bearer cli-bearer-secret"})
    store.close()
    _cmd_delivery(argparse.Namespace(
        db=str(tmp_path / "lasr.db"), run_id="r1", json=True,
        markdown=False, out=None, repair=False, provider=None, model=None,
        base_url=None, llm_timeout=None))
    captured = capsys.readouterr().out
    assert "goal-session-secret" not in captured
    assert "cli-bearer-secret" not in captured
    assert "[REDACTED]" in captured
