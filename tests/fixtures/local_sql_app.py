"""Loopback-only deterministic SQL fixture for verifier/control evaluation."""
from __future__ import annotations

import sqlite3
import threading
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import Any


class RealSQLFixture:
    """One intentionally unsafe endpoint and one real parameterized control."""

    def __init__(self) -> None:
        self.db = sqlite3.connect(":memory:", check_same_thread=False)
        self.db.execute("CREATE TABLE users (username TEXT, password TEXT)")
        self.db.executemany("INSERT INTO users VALUES (?, ?)", [
            ("foo", "lab"), ("lab-demo-a", "a"), ("lab-demo-b", "b"),
        ])
        self._traces: list[dict[str, Any]] = []
        fixture = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, fmt: str, *args: object) -> None:
                return

            def do_GET(self) -> None:  # noqa: N802
                route = urllib.parse.urlsplit(self.path)
                if route.path == "/":
                    body = (
                        "<html><body><h1>Local SQL lab</h1>"
                        f'<a href="{fixture.origin}/vulnerable-login?password=lab">login</a>'
                        f'<a href="{fixture.origin}/parameterized-login?password=lab">safe login</a>'
                        "</body></html>"
                    ).encode()
                    return self.respond(200, body, "text/html")
                if route.path not in {"/vulnerable-login", "/parameterized-login"}:
                    return self.respond(404, b"unknown path")
                value = urllib.parse.parse_qs(
                    route.query, keep_blank_values=True,
                ).get("password", [""])[0][:512]
                rows: list[tuple[str, ...]] = []
                try:
                    if route.path == "/vulnerable-login":
                        query = (
                            "SELECT username FROM users "
                            "WHERE username = 'foo' AND password = '" + value + "'"
                        )
                        rows = fixture.db.execute(query).fetchall()
                    else:
                        query = (
                            "SELECT username FROM users WHERE username = ? AND password = ?"
                        )
                        rows = fixture.db.execute(query, ("foo", value)).fetchall()
                    names = "\n".join(str(row[0]) for row in rows)
                    body = ("Your results are:\n" + names).encode()
                    status = 200
                except sqlite3.Error as exc:
                    status = 200
                    body = f"sqlite3.OperationalError: {exc}".encode()
                fixture._traces.append({
                    "path": route.path, "input": value,
                    "parameterized": route.path == "/parameterized-login",
                    "status": status, "row_count": len(rows),
                })
                return self.respond(status, body)

            def respond(self, status: int, body: bytes,
                        content_type: str = "text/plain") -> None:
                self.send_response(status)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        self.http = HTTPServer(("127.0.0.1", 0), Handler)
        self.origin = f"http://localhost:{self.http.server_address[1]}"
        self.thread = threading.Thread(
            target=self.http.serve_forever, daemon=True,
            name="local-sql-fixture",
        )

    def __enter__(self) -> "RealSQLFixture":
        self.thread.start()
        # Health before probes: both benign cases must execute the real query.
        for route in ("vulnerable-login", "parameterized-login"):
            try:
                query = urllib.parse.urlencode({"password": "lab"})
                url = f"{self.origin}/{route}?{query}"
                with urllib.request.urlopen(url, timeout=5) as response:
                    body = response.read(16000).decode("utf-8", "replace")
                    if response.status != 200 or "Your results are:" not in body:
                        raise RuntimeError(f"invalid fixture baseline for {route}")
                    if "sqlite3.OperationalError" in body:
                        raise RuntimeError(f"fixture is broken before probes: {route}")
            except urllib.error.URLError as exc:
                raise RuntimeError(f"fixture did not start: {route}") from exc
        return self

    def __exit__(self, *_: object) -> None:
        self.http.shutdown()
        self.thread.join(timeout=5)
        self.http.server_close()
        self.db.close()

    @property
    def traces(self) -> list[dict[str, Any]]:
        return list(self._traces)
