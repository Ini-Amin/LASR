"""Local out-of-band (OOB) HTTP callback server for blind SSRF proof.

Use it when a suspected SSRF sink does not reflect anything in the response:
point the probe at ``OOBServer.url`` and watch for a callback. Binds to a
local interface only by default (no public exposure) and records bounded,
non-secret request metadata (method, path, headers excluding
Authorization/Cookie, body prefix).
"""
from __future__ import annotations

import json
import secrets
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

_MAX_HEADERS_BODY = 4096
_MAX_BODY_BYTES = 65536


class OOBServer:
    """Threaded local HTTP callback sink."""

    def __init__(self, *, host: str = "127.0.0.1", port: int = 0,
                 token: str | None = None,
                 log_path: str | Path | None = None):
        self.host = str(host or "127.0.0.1")
        self.port = int(port or 0)
        self.token = str(token or secrets.token_urlsafe(16))
        self.log_path = Path(log_path) if log_path else None
        self._events: list[dict[str, Any]] = []
        self._lock = threading.Lock()
        self._cond = threading.Condition(self._lock)
        self._httpd: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    # -- lifecycle ---------------------------------------------------------
    def start(self) -> "OOBServer":
        if self._httpd is not None:
            return self
        outer = self

        class Handler(BaseHTTPRequestHandler):
            server_version = "LASR-OOB/1.0"

            def log_message(self, *_: Any, **__: Any) -> None:
                return  # keep CLI/stderr clean

            def _handle(self) -> None:
                try:
                    length = int(self.headers.get("Content-Length") or 0)
                except ValueError:
                    length = 0
                body = self.rfile.read(min(length, _MAX_BODY_BYTES)) if length else b""
                parts = urlsplit(self.path)
                event = {
                    "timestamp": time.time(),
                    "method": self.command,
                    "path": self.path,
                    "query": parts.query,
                    "remote": self.client_address[0],
                    "headers": {
                        k: v for k, v in self.headers.items()
                        if k.lower() not in ("authorization", "cookie",
                                             "proxy-authorization")
                    },
                    "body": body[:_MAX_HEADERS_BODY].decode(
                        "utf-8", "replace"),
                    "body_bytes": len(body),
                }
                outer._append(event)
                try:
                    self.send_response(200)
                    self.send_header("Content-Type", "text/plain")
                    self.send_header("Content-Length", "3")
                    self.end_headers()
                    self.wfile.write(b"OK\n")
                except OSError:
                    pass

            do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = do_HEAD = _handle
            do_OPTIONS = _handle

        self._httpd = ThreadingHTTPServer((self.host, self.port), Handler)
        if self.port == 0:
            self.port = self._httpd.server_address[1]
        self._thread = threading.Thread(
            target=self._httpd.serve_forever, name="lasr-oob", daemon=True)
        self._thread.start()
        return self

    def close(self) -> None:
        if self._httpd is not None:
            try:
                self._httpd.shutdown()
                self._httpd.server_close()
            except OSError:
                pass
            self._httpd = None
        if self._thread is not None and self._thread.is_alive():
            self._thread.join(timeout=2)
        self._thread = None

    def __enter__(self) -> "OOBServer":
        return self.start()

    def __exit__(self, *exc: Any) -> None:
        self.close()

    # -- access ------------------------------------------------------------
    @property
    def url(self) -> str:
        return f"http://{self.host}:{self.port}/t/{self.token}"

    @property
    def base_url(self) -> str:
        return f"http://{self.host}:{self.port}/"

    def _append(self, event: dict[str, Any]) -> None:
        with self._cond:
            self._events.append(event)
            self._cond.notify_all()
        if self.log_path is not None:
            try:
                self.log_path.parent.mkdir(parents=True, exist_ok=True)
                with self.log_path.open("a", encoding="utf-8") as f:
                    f.write(json.dumps(event, sort_keys=True) + "\n")
            except OSError:
                pass

    def events(self) -> list[dict[str, Any]]:
        with self._cond:
            return list(self._events)

    def wait_for_hit(self, timeout: float = 10.0) -> dict[str, Any] | None:
        deadline = time.monotonic() + max(0.0, float(timeout))
        with self._cond:
            while not self._events:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return None
                self._cond.wait(timeout=min(remaining, 1.0))
            return self._events[0]


def read_oob_log(path: str | Path) -> list[dict[str, Any]]:
    """Read events persisted by an OOBServer JSONL log (tolerant parser)."""
    events: list[dict[str, Any]] = []
    p = Path(path)
    if not p.exists():
        return events
    try:
        for line in p.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except ValueError:
                continue
            if isinstance(obj, dict):
                events.append(obj)
    except OSError:
        return events
    return events


# ---------------------------------------------------------------------- CLI
def add_oob_parser(sub: Any) -> None:
    """Register ``lasr oob`` subcommands."""
    parser = sub.add_parser(
        "oob", help="local out-of-band HTTP callback server for blind SSRF")
    osub = parser.add_subparsers(dest="oob_command", required=True)
    start = osub.add_parser("start", help="start a callback sink and wait for a hit")
    start.add_argument("--host", default="127.0.0.1",
                       help="bind interface (default: 127.0.0.1)")
    start.add_argument("--port", type=int, default=0,
                       help="listen port (default: ephemeral)")
    start.add_argument("--token", default=None,
                       help="callback token (default: random)")
    start.add_argument("--out", default=None,
                       help="optional JSONL log path for callback events")
    start.add_argument("--timeout", type=float, default=60.0,
                       help="seconds to wait for the first hit (default: 60)")
    start.add_argument("--no-wait", action="store_true",
                       help="print the callback URL and exit immediately")
    poll = osub.add_parser("poll", help="read recorded events from a JSONL log")
    poll.add_argument("--out", required=True, help="JSONL log path used by 'oob start'")


def cmd_oob(args: Any) -> None:
    if args.oob_command == "poll":
        events = read_oob_log(args.out)
        print(json.dumps({"events": events}, indent=2, sort_keys=True))
        return
    sink = OOBServer(host=args.host, port=args.port, token=args.token,
                     log_path=args.out).start()
    try:
        summary = {"url": sink.url, "token": sink.token,
                   "port": sink.port, "log_path": str(sink.log_path or "")}
        print(json.dumps(summary, sort_keys=True))
        if args.no_wait:
            return
        event = sink.wait_for_hit(float(args.timeout or 60.0))
        print(json.dumps({"hit": event}, indent=2, sort_keys=True))
    finally:
        sink.close()
