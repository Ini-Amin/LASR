"""Tests for the local XSS report viewer (xss_gui)."""
from __future__ import annotations

import base64
import json
import threading
import urllib.request

import pytest

from lasr.xss_gui import (
    load_report,
    make_gui_server,
    render_gui_html,
    report_findings,
)

# 1x1 transparent PNG.
PNG = base64.b64decode(
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8"
    "Xw8AAwMCAO+ip1sAAAAASUVORK5CYII=")

REPORT = {
    "tool": "lasr xss-scan",
    "started_at": "2026-12-26T00:00:00+00:00",
    "finished_at": "2026-12-26T00:01:00+00:00",
    "seeds": ["https://example.com/"],
    "scope": ["example.com"],
    "stats": {"pages_crawled": 3, "requests": 42,
              "browser_confirms": 2, "confirmed": 1},
    "confirmed": [{
        "status": "confirmed", "type": "stored",
        "url": "https://example.com/post",
        "render_url": "https://example.com/feed",
        "parameter": "body", "location": "stored",
        "contexts": ["html"],
        "payload": '<img src=x onerror="alert(1)">',
        "payload_name": "img-onerror",
        "nonce": "lasr0123456789ab",
        "signals": {"dialog": True},
        "negative_control": {"executed": False},
        "filter_profile": {"tags": "raw", "waf_blocked": False},
        "screenshot": "shot.png",
        "cleanup_status": "cleaned",
        "timestamp": "2026-12-26T00:00:30+00:00",
    }],
    "suspect": [],
    "reflected": [{
        "status": "reflected", "type": "reflected",
        "url": "https://example.com/search?q=x",
        "parameter": "q", "location": "query",
        "contexts": ["html"], "chars": {"<": "raw"},
    }],
}


def test_report_findings_order_and_status():
    findings = report_findings(REPORT)
    assert [f["status"] for f in findings] == ["confirmed", "reflected"]


def test_render_html_evidence_filters_and_screenshot(tmp_path):
    (tmp_path / "shot.png").write_bytes(PNG)
    page = render_gui_html(REPORT, tmp_path)
    assert "LASR XSS report" in page
    assert "Confirmed 1" in page
    assert 'id="status"' in page and 'id="type"' in page
    assert 'id="q"' in page  # free-text filter
    assert "filter_profile" not in page  # label is human readable
    assert "Filter profile" in page
    assert "waf_blocked" in page
    assert "Negative control" in page
    assert "data:image/png;base64," in page
    # Payload is escaped, never live markup.
    assert '<img src=x onerror="alert(1)">' not in page
    assert "&lt;img" in page
    # No external assets.
    assert 'src="http' not in page
    assert 'href="http' not in page
    assert "@import" not in page


def test_render_html_missing_screenshot_shows_path(tmp_path):
    page = render_gui_html(REPORT, tmp_path)
    assert "Screenshot: shot.png" in page
    assert "data:image" not in page


def test_screenshot_path_escape_refused(tmp_path):
    outside = tmp_path.parent / "outside.png"
    outside.write_bytes(PNG)
    report = json.loads(json.dumps(REPORT))
    report["confirmed"][0]["screenshot"] = "../outside.png"
    page = render_gui_html(report, tmp_path)
    assert "data:image" not in page


def test_load_report_errors(tmp_path):
    with pytest.raises(ValueError, match="not found"):
        load_report(tmp_path / "missing.json")
    bad = tmp_path / "bad.json"
    bad.write_text("{nope")
    with pytest.raises(ValueError, match="not valid JSON"):
        load_report(bad)
    good = tmp_path / "report.json"
    good.write_text(json.dumps(REPORT))
    assert load_report(good)["seeds"] == ["https://example.com/"]


def test_server_serves_page_and_json_loopback_only(tmp_path):
    (tmp_path / "shot.png").write_bytes(PNG)
    with pytest.raises(ValueError, match="loopback"):
        make_gui_server(REPORT, tmp_path, host="0.0.0.0", port=0)
    server = make_gui_server(REPORT, tmp_path, port=0)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        with urllib.request.urlopen(
                f"http://127.0.0.1:{port}/", timeout=5) as response:
            page = response.read().decode()
            assert response.headers.get_content_type() == "text/html"
        assert "LASR XSS report" in page
        with urllib.request.urlopen(
                f"http://127.0.0.1:{port}/api/report.json",
                timeout=5) as response:
            data = json.loads(response.read())
        assert data["confirmed"][0]["nonce"] == "lasr0123456789ab"
        with urllib.request.urlopen(
                f"http://127.0.0.1:{port}/healthz", timeout=5) as response:
            assert response.read() == b"ok"
    finally:
        server.shutdown()
        server.server_close()
