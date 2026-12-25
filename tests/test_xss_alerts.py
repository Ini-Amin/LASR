"""Tests for Telegram/webhook alerts (xss_alerts) with a fake server."""
from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from lasr.xss_alerts import (
    AlertConfig,
    confirmed_findings,
    format_telegram_message,
    send_confirmed_alerts,
)

TOKEN = "123456:fake-token-value"
CHAT = "987654321"

REPORT = {
    "tool": "lasr xss-scan",
    "seeds": ["https://example.com/"],
    "confirmed": [{
        "status": "confirmed", "type": "stored",
        "url": "https://example.com/post",
        "render_url": "https://example.com/feed",
        "parameter": "body", "location": "stored",
        "payload_name": "img-onerror", "nonce": "lasr0123456789ab",
        "cleanup_status": "cleaned",
        "cookie": "session=should-not-leak",
    }],
    "suspect": [{"status": "suspect", "url": "https://example.com/s"}],
    "reflected": [{"status": "reflected",
                   "url": "https://example.com/r"}],
}


class FakeServer:
    def __init__(self):
        self.requests: list[tuple[str, dict]] = []
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_POST(self):  # noqa: N802
                length = int(self.headers.get("Content-Length") or 0)
                body = json.loads(self.rfile.read(length) or b"{}")
                outer.requests.append((self.path, body))
                payload = b'{"ok": true}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(
            target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()


def _config(server: FakeServer, **overrides) -> AlertConfig:
    config = AlertConfig(
        telegram=True, webhook=True,
        telegram_token=TOKEN, telegram_chat_id=CHAT,
        telegram_api_base=f"http://127.0.0.1:{server.port}",
        webhook_url=f"http://127.0.0.1:{server.port}/hook/secret-path")
    for key, value in overrides.items():
        setattr(config, key, value)
    return config


def test_confirmed_only_filter():
    findings = confirmed_findings(REPORT)
    assert len(findings) == 1
    assert findings[0]["nonce"] == "lasr0123456789ab"
    assert confirmed_findings(REPORT["reflected"]) == []


def test_telegram_and_webhook_sent_confirmed_only():
    server = FakeServer()
    try:
        results = send_confirmed_alerts(REPORT, _config(server))
    finally:
        server.close()
    assert [r["status"] for r in results] == ["sent", "sent"]
    assert len(server.requests) == 2
    telegram_path, telegram_body = server.requests[0]
    assert telegram_path == f"/bot{TOKEN}/sendMessage"
    assert telegram_body["chat_id"] == CHAT
    assert "LASR XSS confirmed" in telegram_body["text"]
    assert "https://example.com/feed" in telegram_body["text"]
    webhook_path, webhook_body = server.requests[1]
    assert webhook_path == "/hook/secret-path"
    assert webhook_body["event"] == "lasr.xss.confirmed"
    assert webhook_body["finding"]["nonce"] == "lasr0123456789ab"
    # Whitelist: stray finding keys never leave.
    assert "cookie" not in json.dumps(webhook_body)
    assert "should-not-leak" not in json.dumps(server.requests)
    # Secrets never in results.
    blob = json.dumps(results)
    assert TOKEN not in blob and CHAT not in blob
    assert "secret-path" not in blob


def test_dry_run_sends_nothing():
    server = FakeServer()
    try:
        results = send_confirmed_alerts(
            REPORT, _config(server, dry_run=True))
    finally:
        server.close()
    assert server.requests == []
    assert [r["status"] for r in results] == ["dry-run", "dry-run"]
    assert "LASR XSS confirmed" in results[0]["detail"]
    assert TOKEN not in json.dumps(results)


def test_missing_config_skipped_not_raised():
    config = AlertConfig(telegram=True, webhook=True)
    results = send_confirmed_alerts(REPORT, config)
    assert [r["status"] for r in results] == ["skipped", "skipped"]
    assert "LASR_TELEGRAM_BOT_TOKEN" in results[0]["detail"]


def test_no_channels_no_results():
    assert send_confirmed_alerts(REPORT, AlertConfig()) == []


def test_error_scrubs_secrets():
    def failing_opener(request, timeout=None):
        raise RuntimeError(f"boom {request.full_url} chat {CHAT}")

    config = AlertConfig(
        telegram=True, telegram_token=TOKEN, telegram_chat_id=CHAT)
    results = send_confirmed_alerts(REPORT, config,
                                    opener=failing_opener)
    assert results[0]["status"] == "error"
    assert TOKEN not in results[0]["detail"]
    assert CHAT not in results[0]["detail"]
    assert "<redacted>" in results[0]["detail"]


def test_config_repr_and_public_hide_secrets():
    config = AlertConfig(
        telegram=True, webhook=True, telegram_token=TOKEN,
        telegram_chat_id=CHAT,
        webhook_url="https://hooks.example.com/secret-path")
    assert TOKEN not in repr(config)
    assert CHAT not in repr(config)
    public = config.public()
    assert public["telegram_configured"] is True
    assert public["webhook_host"] == "hooks.example.com"
    assert "secret-path" not in json.dumps(public)


def test_env_config():
    config = AlertConfig.from_env(
        telegram=True,
        environ={"LASR_TELEGRAM_BOT_TOKEN": TOKEN,
                 "LASR_TELEGRAM_CHAT_ID": CHAT})
    assert config.telegram_token == TOKEN
    assert config.telegram_chat_id == CHAT


def test_telegram_message_truncated():
    finding = dict(REPORT["confirmed"][0], url="https://e.com/" + "a" * 5000)
    assert len(format_telegram_message(finding)) <= 4096
