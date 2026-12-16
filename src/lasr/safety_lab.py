"""Loopback safety lab: deterministic, harmless endpoints for first hunts.

The lab binds loopback only and never touches external networks. It is a
practice target, not a vulnerability benchmark: endpoints deliberately echo
input and expose simple fixtures so a new operator can watch scope checks,
evidence recording, and findings without pointing LASR at a real system.
"""
from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

from .engine import HuntConfig
from .llm import ScriptedProvider, text_response, tool_call_response
from .store import EventStore
from .team import TeamEngine

LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})

SCENARIOS: tuple[dict[str, Any], ...] = (
    {"name": "root", "method": "GET", "path": "/",
     "note": "plain root page for first recon"},
    {"name": "health", "method": "GET", "path": "/health",
     "note": "JSON health check"},
    {"name": "robots", "method": "GET", "path": "/robots.txt",
     "note": "robots file pointing at /admin"},
    {"name": "reflected_search", "method": "GET", "path": "/search?q=lasr",
     "note": "query value reflected in HTML"},
    {"name": "redirect", "method": "GET", "path": "/redirect?next=/health",
     "note": "302 redirect to a relative target"},
    {"name": "user_fixture", "method": "GET", "path": "/api/users?id=1",
     "note": "JSON user fixture; id=2 is a second fixture"},
    {"name": "admin_fixture", "method": "GET", "path": "/admin",
     "note": "admin page with no login fixture"},
    {"name": "header_echo", "method": "GET", "path": "/headers",
     "note": "echoes request headers as JSON"},
    {"name": "post_echo", "method": "POST", "path": "/echo",
     "note": "echoes POST body"},
)


class SafetyLab:
    """Small loopback HTTP target with deterministic safe fixtures."""

    def __init__(self, host: str = "127.0.0.1", port: int = 0):
        if host not in LOOPBACK_HOSTS:
            raise ValueError("safety lab binds loopback only (127.0.0.1, localhost, or ::1)")
        self.host = "127.0.0.1" if host == "localhost" else host
        self.requests: list[dict[str, Any]] = []
        lab = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def _send(self, status: int, body: bytes, content_type: str = "text/plain",
                      extra_headers: dict[str, str] | None = None) -> None:
                self.send_response(status)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(body)))
                for key, value in (extra_headers or {}).items():
                    self.send_header(key, value)
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(body)

            def _handle(self) -> None:
                length = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(length) if length else b""
                parsed = urlsplit(self.path)
                query = parse_qs(parsed.query, keep_blank_values=True)
                lab.requests.append({
                    "method": self.command, "path": self.path,
                    "headers": dict(self.headers), "body": raw})
                if parsed.path == "/health":
                    self._send(200, json.dumps({"ok": True, "lab": "safety"}).encode(),
                               "application/json")
                elif parsed.path == "/robots.txt":
                    self._send(200, b"User-agent: *\nDisallow: /admin\n")
                elif parsed.path == "/search":
                    value = (query.get("q") or [""])[0]
                    body = (f"<html><title>Search</title><p>Results for: {value}</p></html>"
                            ).encode("utf-8", "replace")
                    self._send(200, body, "text/html; charset=utf-8")
                elif parsed.path == "/redirect":
                    target = (query.get("next") or ["/"])[0] or "/"
                    self._send(302, b"", extra_headers={"Location": target})
                elif parsed.path == "/api/users":
                    user_id = (query.get("id") or ["1"])[0]
                    if user_id in {"1", "2"}:
                        payload = {"id": user_id, "name": f"Lab User {user_id}",
                                   "role": "admin" if user_id == "2" else "user"}
                        self._send(200, json.dumps(payload).encode(), "application/json")
                    else:
                        self._send(404, json.dumps({"error": "not_found"}).encode(),
                                   "application/json")
                elif parsed.path == "/admin":
                    self._send(200, b"<html><title>Admin</title>"
                                    b"admin panel no login required</html>",
                               "text/html; charset=utf-8")
                elif parsed.path == "/headers":
                    self._send(200, json.dumps(dict(self.headers)).encode(),
                               "application/json")
                elif parsed.path == "/echo":
                    self._send(200, raw, "text/plain; charset=utf-8")
                else:
                    self._send(200, b"LASR safety lab root")

            do_GET = _handle
            do_HEAD = _handle
            do_POST = _handle

            def log_message(self, *args: Any) -> None:
                pass

        self.server = ThreadingHTTPServer((self.host, port), Handler)
        self.server.daemon_threads = True
        self.port = int(self.server.server_address[1])

    @property
    def base_url(self) -> str:
        host = f"[{self.host}]" if ":" in self.host else self.host
        return f"http://{host}:{self.port}"

    def start(self) -> "SafetyLab":
        threading.Thread(target=self.server.serve_forever, daemon=True,
                         name="lasr-safety-lab").start()
        return self

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()

    def __enter__(self) -> "SafetyLab":
        return self.start()

    def __exit__(self, *exc: Any) -> None:
        self.close()

    @staticmethod
    def scenarios() -> list[dict[str, Any]]:
        return [dict(item) for item in SCENARIOS]


def run_safety_demo(db_path: str | Path | None = None,
                    workspace: str | Path | None = None) -> dict[str, Any]:
    """Offline scripted hunt against the safety lab; no API key or network."""
    lab = SafetyLab().start()
    try:
        base = lab.base_url
        planner = ScriptedProvider(responses=[
            tool_call_response("add_intent", {
                "title": "Recon safety lab root",
                "instruction": f"GET {base}/ and {base}/search?q=lasr, then record one fact",
                "reason": "practice the scope, evidence, and blackboard path safely",
                "skill": "api-recon"}, call_id="p1"),
            text_response("queued safety lab recon"),
            tool_call_response("conclude", {"summary": "safety lab recon complete",
                                            "goal_proven": True}, call_id="p2"),
        ], model="offline-planner")
        worker = ScriptedProvider(responses=[
            tool_call_response("http_request", {"method": "GET", "url": base + "/"},
                               call_id="w1"),
            tool_call_response("http_request", {
                "method": "GET", "url": base + "/search?q=lasr"}, call_id="w2"),
            tool_call_response("add_note", {
                "text": "safety lab root answered 200", "category": "fact",
                "kind": "fact", "source": "tool_output",
                "confidence": "observed"}, call_id="w3"),
            text_response("recorded safety lab fact"),
        ], model="offline-worker")
        db = Path(db_path) if db_path else Path("lasr-safety-demo.db")
        ws = Path(workspace) if workspace else Path("lasr-safety-demo-workspace")
        store = EventStore(db)
        try:
            config = HuntConfig(
                goal="Recon the safety lab and record one fact", target=base,
                workspace=ws, mode="team", workers=1, max_rounds=2,
                max_llm_calls=10, max_tool_calls=10, timeout_seconds=60)
            summary = TeamEngine(planner, worker, store, config).run()
            payload = summary.to_dict()
            payload["lab_requests"] = len(lab.requests)
            payload["offline"] = True
            payload["safety_lab"] = True
            payload["scenarios"] = SafetyLab.scenarios()
            return payload
        finally:
            store.close()
    finally:
        lab.close()


def serve_safety_lab(host: str = "127.0.0.1", port: int = 8766) -> None:
    lab = SafetyLab(host=host, port=port)
    print(f"LASR safety lab listening on {lab.base_url}")
    print("Safe endpoints:")
    for scenario in SafetyLab.scenarios():
        print(f"  {scenario['method']:4} {scenario['path']}  {scenario['note']}")
    print(f"Try: lasr hunt --target {lab.base_url} --goal \"Recon the safety lab\"")
    try:
        lab.server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        lab.close()
