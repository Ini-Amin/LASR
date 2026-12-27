import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from lasr.tools import HuntScope, ToolExecutor
from lasr.waf_evasion import probe_evasion
from lasr.waf_profiling import classify_waf_response, reconcile_waf_verdict
from lasr.store import EventStore


class _Handler(BaseHTTPRequestHandler):
    mode = "403"

    def log_message(self, *a):
        pass

    def do_GET(self):
        if self.mode == "403":
            self.send_response(403)
            self.send_header("Content-Type", "text/html")
            self.send_header("Server", "cloudflare")
            self.end_headers()
            self.wfile.write(b"<html>Access denied: checking your browser</html>")
        elif self.mode == "challenge":
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(b"<html>captcha challenge platform</html>")
        else:
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            self.wfile.write(b"OK-" + self.path.encode())


def _server(mode):
    class H(_Handler):
        pass
    H.mode = mode
    srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def test_classify_waf_response_never_marks_block_as_safe():
    blocked = classify_waf_response(403, {"Server": "cloudflare"}, "Access denied")
    assert blocked["blocked_by_waf"] is True
    assert blocked["verdict"] == "BLOCKED_BY_WAF"
    assert blocked["safe"] is False and blocked["undetermined"] is True
    challenge = classify_waf_response(200, {}, "captcha challenge platform")
    assert challenge["blocked_by_waf"] is True
    assert challenge["safe"] is False
    clean = classify_waf_response(200, {"Server": "nginx"}, "hello")
    assert clean["blocked_by_waf"] is False
    assert clean["safe"] is False and clean["undetermined"] is True
    merged = reconcile_waf_verdict(blocked, finding_status="held")
    assert merged["blocks_confirmation"] is True
    assert merged["safe"] is False


def test_probe_evasion_reports_waf_profile_on_blocked_baseline(tmp_path):
    srv = _server("403")
    try:
        base = f"http://127.0.0.1:{srv.server_address[1]}"
        store = EventStore(tmp_path / "e.db")
        try:
            tools = ToolExecutor(store=store, run_id="waf",
                                 workspace=tmp_path / "ws",
                                 scope=HuntScope.build(base),
                                 approval_mode="allow")
            report = probe_evasion(tools, base + "/admin.php", max_variants=3)
            profile = report["waf_profile"]
            assert profile["blocked_by_waf"] is True
            assert profile["verdict"] == "BLOCKED_BY_WAF"
            assert profile["safe"] is False
            assert profile["blocked_probes"] >= 1
        finally:
            store.close()
    finally:
        srv.shutdown()


def test_probe_evasion_challenge_page_also_profiles_as_blocked(tmp_path):
    srv = _server("challenge")
    try:
        base = f"http://127.0.0.1:{srv.server_address[1]}"
        store = EventStore(tmp_path / "e.db")
        try:
            tools = ToolExecutor(store=store, run_id="waf2",
                                 workspace=tmp_path / "ws",
                                 scope=HuntScope.build(base),
                                 approval_mode="allow")
            report = probe_evasion(tools, base + "/admin", max_variants=2)
            assert report["waf_profile"]["blocked_by_waf"] is True
            assert report["waf_profile"]["safe"] is False
        finally:
            store.close()
    finally:
        srv.shutdown()
