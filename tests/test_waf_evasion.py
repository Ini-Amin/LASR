"""Tests for path/dotfile obfuscation variants and WAF signature-diff probing."""
from __future__ import annotations

import json
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from lasr.pacing import ProgramGuidelines
from lasr.store import EventStore
from lasr.tools import HuntScope, ToolExecutor
from lasr.waf_evasion import (classify_differential,
                              encode_path_segment,
                              path_obfuscation_variants,
                              probe_evasion, response_signature,
                              variant_url)

ROOT = Path(__file__).resolve().parents[1]


def test_path_obfuscation_variants_cover_classic_families():
    variants = path_obfuscation_variants("/.env")
    names = {item["name"]: item for item in variants}
    assert names["plain"]["path"] == "/.env"
    assert names["dot-segment"]["path"] == "/./.env"
    assert names["semicolon-dotdot"]["path"] == "/..;/.env"
    assert names["percent-dot"]["path"] == "/%2eenv"
    assert names["double-percent-dot"]["path"] == "/%252eenv"
    assert names["null-byte-txt"]["path"] == "/.env%00.txt"
    assert names["trailing-space"]["path"] == "/.env%20"
    assert names["extension-json"]["path"] == "/.env.json"
    assert names["query-debug"]["path"] == "/.env?debug=true"
    assert len({item["path"] for item in variants}) == len(variants)
    assert all(item["path"].startswith("/") for item in variants)
    limited = path_obfuscation_variants("/.env", max_variants=3)
    assert [item["name"] for item in limited] == ["plain", "dot-segment",
                                                  "double-slash"]


def test_path_obfuscation_handles_nested_paths():
    variants = path_obfuscation_variants("/app/config/.env")
    names = {item["name"]: item for item in variants}
    assert names["plain"]["path"] == "/app/config/.env"
    assert names["percent-dot"]["path"] == "/app/config/%2eenv"
    assert names["dot-segment"]["path"] == "/app/config/./.env"
    assert names["semicolon-dotdot"]["path"] == "/app/config/..;/.env"


@pytest.mark.parametrize("segment,mode,expected", [
    (".env", "plain", ".env"),
    (".env", "percent", "%2eenv"),
    (".env", "double-percent", "%252eenv"),
    (".env", "percent-first", "%2eenv"),
    (".env", "percent-last", ".en%76"),
    (".env", "mixed-case", ".eNv"),
    (".env", "upper", ".ENV"),
])
def test_encode_path_segment_modes(segment, mode, expected):
    assert encode_path_segment(segment, mode) == expected


def test_encode_path_segment_rejects_unknown_mode():
    with pytest.raises(ValueError):
        encode_path_segment(".env", "rot13")


def test_variant_url_uses_origin_only():
    assert variant_url("http://127.0.0.1:8080/old?x=1", "/.env") == (
        "http://127.0.0.1:8080/.env")


def test_response_signature_and_classification():
    baseline = response_signature({
        "status": 403, "body": "Attention Required! | Cloudflare",
        "headers": {"Server": "cloudflare",
                     "CF-Mitigated": "challenge"},
        "_canary": [{"signal": "waf_blocking"}],
        "_waf": {"vendor": "cloudflare", "blocked": True,
                 "action": "reduce_rate"},
        "evidence_sha256": "a" * 64,
    })
    assert baseline["status"] == 403
    assert baseline["waf_blocked"] is True
    assert baseline["waf_signals"] == ["waf_blocking"]
    assert baseline["server"] == "cloudflare"
    bypass = response_signature({
        "status": 200, "body": "SECRET=1",
        "headers": {"Server": "nginx"},
        "evidence_sha256": "b" * 64})
    diff = classify_differential(baseline, bypass)
    assert diff["verdict"] == "bypass_candidate"
    blocked = response_signature({
        "status": 403, "body": "Attention Required! | Cloudflare",
        "headers": {"Server": "cloudflare"},
        "_canary": [{"signal": "waf_blocking"}],
        "_waf": {"vendor": "cloudflare", "blocked": True,
                 "action": "reduce_rate"}})
    same = classify_differential(baseline, blocked)
    assert same["verdict"] == "blocked"
    changed = response_signature({
        "status": 403, "body": "different block page",
        "headers": {"Server": "cloudflare"}})
    assert classify_differential(baseline, changed)["verdict"] == (
        "waf_signature_changed")
    error = classify_differential(baseline, {"error": "out_of_scope"})
    assert error["verdict"] == "error"
    clean = response_signature({"status": 200, "body": "ok"})
    assert classify_differential(clean, response_signature(
        {"status": 200, "body": "ok"}))["verdict"] == "same"
    assert classify_differential(clean, response_signature(
        {"status": 301, "body": "ok"}))["verdict"] == "different_status"
    assert classify_differential(clean, response_signature(
        {"status": 200, "body": "other"}))["verdict"] == "different_body"
    assert classify_differential(clean, response_signature(
        {"status": 403, "body": "blocked"}))["verdict"] == "blocked"


class _WafLab:
    """Tiny HTTP server that blocks /.env but exposes /%2eenv."""

    def __init__(self):
        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):  # noqa: N802
                path = self.path.split("?", 1)[0]
                if path == "/%2eenv":
                    body = b"SECRET=1"
                    self.send_response(200)
                    self.send_header("Server", "nginx")
                else:
                    body = b"Attention Required! | Cloudflare"
                    self.send_response(403)
                    self.send_header("Server", "cloudflare")
                    self.send_header("cf-mitigated", "challenge")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever,
                                        daemon=True)
        self.thread.start()

    @property
    def base(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


def test_probe_evasion_scope_checked_and_finds_bypass_candidate(tmp_path):
    lab = _WafLab()
    try:
        store = EventStore(tmp_path / "lasr.db")
        tools = ToolExecutor(
            store=store, run_id="waf-evasion",
            workspace=tmp_path / "ws", scope=HuntScope.build(lab.base),
            approval_mode="ask", approver=lambda _request: True,
            pacing_guidelines=ProgramGuidelines(
                name="waf-evasion-test", max_rps=100.0, burst=100,
                max_retries=0, pause_on_block=False,
                dedupe_window_seconds=0.0))
        report = probe_evasion(tools, lab.base, max_variants=16,
                                timeout=10.0)
        assert report["summary"]["probes"] >= 3
        candidates = [item for item in report["probes"]
                       if item["verdict"] == "bypass_candidate"]
        assert any(item["name"] == "percent-dot" for item in candidates)
        assert report["candidates"]
        # every probe was recorded through the gate in the event ledger
        decisions = [e for e in store.list_events(limit=500)
                      if e.event_type == "gate.decision"]
        assert len(decisions) >= report["summary"]["probes"]
        # out-of-scope host is denied by the gate
        denied = tools.execute("waf_evasion_probe", {
            "url": "http://localhost:9/", "max_variants": 2})
        assert denied.get("error") == "out_of_scope"
        # the tool result is flagged untrusted
        allowed = tools.execute("waf_evasion_probe", {
            "url": lab.base, "max_variants": 2})
        assert allowed.get("_untrusted") is True
        store.close()
    finally:
        lab.close()


def test_waf_evasion_cli_json(tmp_path):
    lab = _WafLab()
    try:
        env = {"PYTHONPATH": str(ROOT / "src"), "PATH": "/usr/bin:/bin",
               "HOME": str(tmp_path)}
        proc = subprocess.run(
            [sys.executable, "-m", "lasr", "waf-evasion", "--url", lab.base,
             "--max-variants", "16", "--json"],
            capture_output=True, text=True, timeout=120, env=env,
            cwd=str(ROOT))
        assert proc.returncode == 1, proc.stderr
        report = json.loads(proc.stdout)
        assert report["summary"]["candidates"] >= 1
        assert any(item["name"] == "percent-dot"
                   for item in report["candidates"])
    finally:
        lab.close()
