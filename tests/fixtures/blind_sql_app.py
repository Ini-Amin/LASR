"""A small loopback SQL app with genuinely blind errors and multiple input channels."""
from __future__ import annotations

import http.cookies
import json
import sqlite3
import threading
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import Any


class BlindSQLFixture:
    """Real SQL backing, not payload-text-based mock responses."""

    def __init__(self, *, hide_errors: bool = True) -> None:
        self.hide_errors = hide_errors
        self.db = sqlite3.connect(":memory:", check_same_thread=False)
        self.db.execute("CREATE TABLE users (username TEXT, password TEXT)")
        self.db.executemany("INSERT INTO users VALUES (?, ?)", [
            ("foo", "lab"), ("demo-a", "a"), ("demo-b", "b"),
        ])
        self.trace: list[dict[str, Any]] = []
        fixture = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, fmt: str, *args: object) -> None:
                return

            def do_GET(self) -> None:  # noqa: N802
                self.process_request()

            def do_POST(self) -> None:  # noqa: N802
                self.process_request()

            def process_request(self) -> None:
                parsed = urllib.parse.urlsplit(self.path)
                jar = http.cookies.SimpleCookie()
                jar.load(self.headers.get("Cookie", ""))
                cookie_source = jar["source"].value if "source" in jar else None
                cookie_theme = jar["theme"].value if "theme" in jar else None
                channel = parsed.path.removeprefix("/blind-").removeprefix("/bound-")
                if parsed.path == "/":
                    body = (
                        "<html><body>"
                        f'<a href="{fixture.origin}/blind-query?password=lab">query</a>'
                        f'<form action="{fixture.origin}/blind-form" method="post">'
                        '<input name="password" value="lab"></form>'
                        "</body></html>"
                    ).encode()
                    return self.reply(200, body, "text/html")
                if channel not in {"query", "header", "cookie", "form"}:
                    return self.reply(404, b"unknown channel")
                parameterized = parsed.path.startswith("/bound-")
                if channel == "form":
                    if self.command != "POST":
                        return self.reply(405, b"POST required")
                    raw_body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
                    supplied = dict(urllib.parse.parse_qsl(
                        raw_body.decode("utf-8", "replace"),
                        keep_blank_values=True))
                elif channel == "header":
                    supplied = dict(self.headers.items())
                else:
                    supplied = dict(urllib.parse.parse_qsl(
                        parsed.query, keep_blank_values=True))
                if channel == "cookie":
                    value = jar["password"].value if "password" in jar else ""
                elif channel == "header":
                    value = self.headers.get("X-Lab-Password", "")
                else:
                    value = supplied.get("password", "")
                error_type = ""
                try:
                    rows: list[tuple[str, ...]] = []
                    if parameterized:
                        rows = fixture.db.execute(
                            "SELECT username FROM users WHERE username = ? AND password = ?",
                            ("foo", value),
                        ).fetchall()
                    else:
                        query = (
                            "SELECT username FROM users WHERE username = 'foo' "
                            "AND password = '" + value + "'"
                        )
                        rows = fixture.db.execute(query).fetchall()
                    body = json.dumps({"users": [row[0] for row in rows]}).encode()
                except sqlite3.Error as exc:
                    error_type = type(exc).__name__
                    body = (
                        json.dumps({"users": []}).encode()
                        if fixture.hide_errors
                        else f"sqlite3.OperationalError: {exc}".encode()
                    )
                fixture.trace.append({
                    "payload": value[:512],
                    "channel": channel,
                    "parameterized": parameterized, "query_was_executed": not error_type,
                    "error_type": error_type,
                    "row_count": len(rows),
                    "cookie_source": cookie_source,
                    "cookie_theme": cookie_theme,
                    "unrelated_header": self.headers.get("X-Lab-Unrelated"),
                })
                return self.reply(200, body)

            def reply(self, status: int, body: bytes, content_type: str = "application/json") -> None:
                self.send_response(status)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        self.http = HTTPServer(("127.0.0.1", 0), Handler)
        self.origin = f"http://localhost:{self.http.server_address[1]}"
        self.thread = threading.Thread(target=self.http.serve_forever, daemon=True)

    def __enter__(self) -> "BlindSQLFixture":
        self.thread.start()
        url = f"{self.origin}/blind-query?password=lab"
        with urllib.request.urlopen(url, timeout=5) as response:
            data = json.loads(response.read().decode())
        if data.get("users") != ["foo"]:
            raise RuntimeError("blind fixture health check failed")
        return self

    def __exit__(self, *_: object) -> None:
        self.http.shutdown()
        self.thread.join(timeout=5)
        self.http.server_close()
        self.db.close()
