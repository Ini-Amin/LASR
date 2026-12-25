"""External blind-XSS OOB polling (xss_oob) plus scanner wiring."""
from __future__ import annotations

import http.server
import json
import re
import threading
import time
import urllib.parse
import urllib.request

import pytest

from lasr.xss_oob import (OobPollClient, OobPollConfig, OobPollError,
                          default_poll_url, match_callbacks)
from lasr.xss_scan import XssScanConfig, XssScanner


def test_default_poll_url_and_config():
    assert default_poll_url("https://oob.example.com/") == \
        "https://oob.example.com/__lasr/callbacks"
    cfg = OobPollConfig(oob_url="https://oob.example.com")
    assert cfg.poll_url.endswith("/__lasr/callbacks")
    assert "token" not in cfg.public_dict()
    with pytest.raises(ValueError, match="must not embed credentials"):
        OobPollConfig(poll_url="https://user:pass@oob.example.com/x")


def test_match_callbacks_formats_and_unknown_nonce():
    body = json.dumps({"callbacks": [
        {"nonce": "lasrblindaaa111", "d": "victim.example",
         "l": "https://victim.example/admin", "ip": "203.0.113.9",
         "ua": "VictimBrowser/1", "secret_field": "dropped"},
        {"path": "/lasrblindzzz999?d=other.example"},
    ]}).encode()
    matched = match_callbacks(body, ["lasrblindaaa111"])
    assert list(matched) == ["lasrblindaaa111"]
    record = matched["lasrblindaaa111"]
    assert record["domain"] == "victim.example"
    assert record["source_ip"] == "203.0.113.9"
    assert "secret_field" not in record

    ndjson = b'{"url": "https://oob.example.com/lasrblindbbb222.js"}\n'
    assert "lasrblindbbb222" in match_callbacks(
        ndjson, ["lasrblindbbb222"])
    assert match_callbacks(b"not json", ["lasrblindbbb222"]) == {}


def test_poll_retries_until_match_and_redacts_token():
    calls = {"n": 0}

    def transport(url, headers, timeout):
        calls["n"] += 1
        assert headers["Authorization"] == "Bearer test-token-value"
        if calls["n"] < 3:
            return 200, {}, b'{"callbacks": []}'
        return 200, {}, json.dumps(
            [{"nonce": "lasrblindccc333"}]).encode()

    client = OobPollClient(
        OobPollConfig(oob_url="https://oob.example.com",
                      token="test-token-value", interval=0.05),
        transport=transport)
    result = client.poll(["lasrblindccc333"], wait_seconds=5)
    assert result.polls == 3
    assert "lasrblindccc333" in result.matched
    assert "test-token-value" not in json.dumps(result.to_dict())


def test_poll_failure_is_pending_not_confirmed():
    def transport(url, headers, timeout):
        return 503, {}, b"down"

    client = OobPollClient(
        OobPollConfig(oob_url="https://oob.example.com",
                      interval=0.05),
        transport=transport)
    result = client.poll(["lasrblindddd444"], wait_seconds=0.12)
    assert result.matched == {}
    assert "HTTP 503" in result.error
    with pytest.raises(OobPollError, match="not configured"):
        OobPollClient(OobPollConfig()).fetch_once(["lasrblindddd444"])


class _Lab(http.server.ThreadingHTTPServer):
    daemon_threads = True


def _serve(handler):
    server = _Lab(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, f"http://127.0.0.1:{server.server_address[1]}"


def test_external_oob_blind_lane_second_origin(tmp_path):
    """Plant on origin A, callback log on origin B, confirm by poll.

    The victim visit is simulated by requesting the callback URL the
    planted onerror JS would request (nonce plus context only). This
    proves the external polling path on loopback; a public internet
    callback host is operator-supplied and not proven here.
    """
    comments: list[str] = []
    callbacks: list[dict] = []

    class OobHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            parts = urllib.parse.urlsplit(self.path)
            if parts.path == "/__lasr/callbacks":
                body = json.dumps({"callbacks": callbacks}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            params = dict(urllib.parse.parse_qsl(parts.query))
            callbacks.append({
                "nonce": parts.path.strip("/"),
                "domain": params.get("d", ""),
                "location": params.get("l", ""),
                "source_ip": self.client_address[0],
                "user_agent": self.headers.get("User-Agent", ""),
            })
            body = b"/* ok */"
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_args):
            pass

    class TargetHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            body = ("<html><body><form method='post' "
                    "action='/comment'><input name='comment'>"
                    "<input type='submit'></form>"
                    + "".join(f"<div>{c}</div>" for c in comments)
                    + "</body></html>").encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self):
            length = int(self.headers.get("Content-Length") or 0)
            fields = dict(urllib.parse.parse_qsl(
                self.rfile.read(length).decode()))
            comments.append(fields.get("comment", ""))
            self.send_response(200)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"ok")

        def log_message(self, *_args):
            pass

    oob_server, oob_base = _serve(OobHandler)
    target_server, target_base = _serve(TargetHandler)
    try:
        def victim():
            deadline = time.time() + 10
            seen: set[str] = set()
            while time.time() < deadline:
                for comment in list(comments):
                    for url in re.findall(
                            re.escape(oob_base) + r"/lasrblind\w+",
                            comment):
                        if url in seen or "lasrblindctl" in url:
                            continue
                        seen.add(url)
                        query = urllib.parse.urlencode({
                            "d": "127.0.0.1",
                            "l": target_base + "/admin",
                            "t": "admin", "r": ""})
                        try:
                            urllib.request.urlopen(
                                url + "?" + query, timeout=5).read()
                        except Exception:
                            pass
                time.sleep(0.1)

        threading.Thread(target=victim, daemon=True).start()
        config = XssScanConfig(
            seeds=[target_base + "/"], out_dir=tmp_path, rate=0,
            browser=False, dom_lane=False, postmessage=False,
            headers=False, bypass=False, blind=True,
            oob_url=oob_base, oob_poll_interval=0.1,
            blind_wait=5.0, max_blind_plants=3, max_pages=3)
        report = XssScanner(config).run()
        assert report["stats"]["blind_confirmed"] >= 1, \
            report["blind_plants"]
        assert report["stats"]["blind_poll_polls"] >= 1
        assert report["blind_poll_error"] == ""
        blind = [f for f in report["confirmed"]
                 if f["type"] == "blind"]
        assert blind and blind[0]["callback"]["source"] == "oob-poll"
        assert blind[0]["callback"]["location"].endswith("/admin")
        assert "document.cookie" not in blind[0]["payload"]
        control = [p for p in report["blind_plants"]
                   if p["kind"] == "control"]
        assert control and control[0]["status"] == "control-clean"
        state = (tmp_path / "blind-state.jsonl").read_text()
        assert '"kind": "callback"' in state
    finally:
        oob_server.shutdown()
        target_server.shutdown()


def test_ai_provider_profiles_base_url_only():
    from lasr.xss_ai import XssAiConfig
    cfg = XssAiConfig.from_env({
        "LASR_LLM_PROVIDER": "openrouter",
        "LASR_LLM_MODEL": "some/model:free"})
    assert cfg.base_url == "https://openrouter.ai/api/v1"
    assert cfg.model == "some/model:free"
    # Explicit base URL wins over the profile; unknown profile and
    # missing model stay unconfigured, never a hardcoded model.
    cfg2 = XssAiConfig.from_env({
        "LASR_LLM_PROVIDER": "openrouter",
        "LASR_LLM_BASE_URL": "http://127.0.0.1:9/v1"})
    assert cfg2.base_url == "http://127.0.0.1:9/v1"
    assert not XssAiConfig.from_env(
        {"LASR_LLM_PROVIDER": "nope"}).configured
