"""Loopback local lab and offline smoke hunt for first-run onboarding."""
from __future__ import annotations

import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from .engine import HuntConfig
from .llm import ScriptedProvider, text_response, tool_call_response
from .store import EventStore
from .team import TeamEngine


class LocalLab:
    """Small loopback HTTP target used by `lasr lab` and offline demos."""

    def __init__(self, host: str = "127.0.0.1", port: int = 0):
        self.host = host
        self.requests: list[dict[str, Any]] = []
        lab = self

        class Handler(BaseHTTPRequestHandler):
            def _reply(self) -> None:
                lab.requests.append({"method": self.command, "path": self.path,
                                     "headers": dict(self.headers)})
                if self.path.startswith("/admin"):
                    body = b"<html><title>Admin</title>admin panel no login required</html>"
                    status = 200
                elif self.path.startswith("/api"):
                    body = json.dumps({"ok": True, "path": self.path}).encode()
                    status = 200
                elif self.path.startswith("/login"):
                    body = b"<form action='/login' method='post'><input name='user'></form>"
                    status = 200
                else:
                    body = b"LASR local lab root"
                    status = 200
                self.send_response(status)
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            do_GET = _reply
            do_POST = _reply

            def log_message(self, *args: Any) -> None:
                pass

        self.server = ThreadingHTTPServer((host, port), Handler)
        self.port = int(self.server.server_address[1])

    @property
    def base_url(self) -> str:
        return f"http://{self.host}:{self.port}"

    def start(self) -> "LocalLab":
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        return self

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


def serve_lab(host: str = "127.0.0.1", port: int = 8765) -> None:
    if host not in {"127.0.0.1", "localhost", "::1"}:
        raise SystemExit("lasr lab binds loopback only (127.0.0.1 or ::1)")
    lab = LocalLab(host="127.0.0.1" if host == "localhost" else host, port=port)
    print(f"LASR local lab listening on {lab.base_url}")
    print(f"Try: lasr hunt --target {lab.base_url} --goal \"Recon the lab and record one fact\"")
    try:
        lab.server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        lab.close()


def run_offline_hunt(db_path: str | Path | None = None,
                     workspace: str | Path | None = None) -> dict[str, Any]:
    """Full planner/worker hunt against the local lab with a scripted provider.

    No API key and no external network are needed. The lab is loopback only.
    """
    lab = LocalLab().start()
    try:
        base = lab.base_url
        planner = ScriptedProvider(responses=[
            tool_call_response("add_intent", {
                "title": "Recon lab root",
                "instruction": f"GET {base}/ and record what answers",
                "reason": "map the local lab root before any deeper test",
                "skill": "api-recon"}, call_id="p1"),
            text_response("queued recon"),
            tool_call_response("conclude", {"summary": "local lab recon complete",
                                            "goal_proven": True}, call_id="p2"),
        ], model="offline-planner")
        worker = ScriptedProvider(responses=[
            tool_call_response("http_request", {"method": "GET", "url": base + "/"},
                               call_id="w1"),
            tool_call_response("add_note", {"text": "local lab root answered 200",
                                            "category": "fact"}, call_id="w2"),
            text_response("recorded lab root fact"),
        ], model="offline-worker")
        db = Path(db_path) if db_path else Path("lasr-offline-demo.db")
        ws = Path(workspace) if workspace else Path("lasr-offline-demo-workspace")
        store = EventStore(db)
        try:
            config = HuntConfig(goal="Recon the local lab and record one fact",
                                target=base, workspace=ws, mode="team",
                                workers=1, max_rounds=2, max_llm_calls=10,
                                max_tool_calls=10, timeout_seconds=60)
            summary = TeamEngine(planner, worker, store, config).run()
            payload = summary.to_dict()
            payload["lab_requests"] = len(lab.requests)
            payload["offline"] = True
            return payload
        finally:
            store.close()
    finally:
        lab.close()
