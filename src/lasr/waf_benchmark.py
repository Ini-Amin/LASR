"""Local WAF and pentest benchmark exercising real LASR runtime paths.

Six loopback scenarios cover a Camoufox browser challenge handoff through
``BrowserTool``, the full WAF fallback ladder with real clearance TTL expiry,
wall-clock retry pacing, multi-document recon, every builtin playbook plus
attack-chain derivation, and real HTTPS ``curl_cffi`` traffic through two
loopback recording proxies. The default benchmark is deterministic and uses
no external network access; ``probe_live_waf`` is an optional live URL probe.
"""
from __future__ import annotations

import hashlib
import json
import os
import ssl
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

from .browser import BrowserTool, CamoufoxBackend
from .identities import Identity, IdentityJar, identity_fingerprint
from .network_guard import NetworkGuard
from .pacing import HostPacer, ProgramGuidelines
from .proxy import RecordingProxy
from .proxy_pool import ProxyPool
from .store import EventStore
from .surface import project_surface
from .tools import HuntScope, ToolExecutor
from .waf import WafResilience

SCHEMA_VERSION = 2
BENCHMARK_LABEL = "local-waf-pentest-v2"
DEFAULT_SEED = 1234
RATE_LIMIT_RETRY_AFTER = "1"

LIMITATIONS: tuple[str, ...] = (
    ("Runs against the loopback LocalWafLab only; this is not a production "
     "vendor WAF or real traffic sample. Use waf-live --url for a real "
     "target probe."),
    ("Browser handoff launches real Camoufox against a loopback inline-JS "
     "cookie challenge, not a vendor Turnstile or hCaptcha challenge; "
     "optional CAPTCHA solving is not exercised."),
    ("Retry pacing waits on the real monotonic clock and real sleep against "
     "a loopback 429; long-run adaptive token-bucket behaviour is not "
     "measured."),
    ("Recon precision and recall use the bundled multi-document lab fixture "
     "only, not an external corpus."),
    ("Playbooks run against fixed loopback identities with no LLM planning "
     "or interactive approval prompts."),
    ("TLS fingerprint coherence uses real HTTPS curl_cffi traffic through "
     "loopback recording proxy servers, not residential regional egress or "
     "a vendor allowlist validation."),
)

_LAB_CERT_PEM = """-----BEGIN CERTIFICATE-----
MIIC+TCCAeGgAwIBAgIUArxg4Ctj8yo+kGsDdXIPrMbBifEwDQYJKoZIhvcNAQEL
BQAwFDESMBAGA1UEAwwJMTI3LjAuMC4xMB4XDTI2MTIyMTAwMzg1N1oXDTM2MTIx
ODAwMzg1N1owFDESMBAGA1UEAwwJMTI3LjAuMC4xMIIBIjANBgkqhkiG9w0BAQEF
AAOCAQ8AMIIBCgKCAQEAnzmfqqqax1UjxQE+k1M95+An0mx4UTOxJovAuuQ7PIrl
sEoXMtjCAfKFVWwdGDqjas23QbWus5p1WbHS7/QXsrNPCR86B5dCVMht2itDtRLD
a46c4DOfmt5vjugcqHTfbZDU2+qJvKKU55rcj4ZC8Cz9+W1uBsgwKu2w9K9GVUws
BOoCOk/hGY48clYJtEQqbcZ+U3Uo/imLdTvJ38Ci+3Yw8vj79/EjRpCfZIrc/pvu
TZtd2Q/5o/cfUn0FZuh1pwQFIjUq3uUDcv9AGn04LmOs7TIOZEXyvJFEtaY+ZU2z
h99aPzOc3ts3wJX0e5rCASm08tWShQmZi2+FBDFwmwIDAQABo0MwQTAdBgNVHQ4E
FgQUTtGkPaS5dOLRvmOAT/uFgCFEdbAwDwYDVR0TAQH/BAUwAwEB/zAPBgNVHREE
CDAGhwR/AAABMA0GCSqGSIb3DQEBCwUAA4IBAQBkieDo0JsGFGWaAPLODK2QhFnS
lXiYd8oZzoHpmJgaa5EbS9L85fx91zfgBWBtUQR1tN17ag4LxFt27lHi+iE58hKH
vjC3DJaIbf+OHRMAhO0vCTVzfWwkKfFnBujYWDgenjcylA78XWRN56WcgaRk/lbz
+YbdNd+YiPEKmLwEf8randWkhrgrIkN5ETH9YvDuBvcpwDSSDb3PcddyymI/JmFN
SUtG8iMj084FV9n5V65af2jLQ26bJqBpzUowyvymwouN0Mo5SgXQ4qFPeBP2qiOt
Qu15bLfVMRA/0cL1vn1LRFcq7vRjVnWla/wJIsujM5p+02Z5oQ8e/oQ6dYvT
-----END CERTIFICATE-----
"""

_LAB_KEY_PEM = """-----BEGIN PRIVATE KEY-----
MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQCfOZ+qqprHVSPF
AT6TUz3n4CfSbHhRM7Emi8C65Ds8iuWwShcy2MIB8oVVbB0YOqNqzbdBta6zmnVZ
sdLv9Beys08JHzoHl0JUyG3aK0O1EsNrjpzgM5+a3m+O6ByodN9tkNTb6om8opTn
mtyPhkLwLP35bW4GyDAq7bD0r0ZVTCwE6gI6T+EZjjxyVgm0RCptxn5TdSj+KYt1
O8nfwKL7djDy+Pv38SNGkJ9kitz+m+5Nm13ZD/mj9x9SfQVm6HWnBAUiNSre5QNy
/0AafTguY6ztMg5kRfK8kUS1pj5lTbOH31o/M5ze2zfAlfR7msIBKbTy1ZKFCZmL
b4UEMXCbAgMBAAECggEAJx48GOzjK9fB+vOMURuhWOdcQTk+8gw2GJc7GW9bEku5
lG8PdgGE4H+ZvFvcZgh5/5Jc1HrzWdK3w/qJLUSV0eR1pXMTiavisvuu6Wu5rbHX
awRVjEuCicTeOYjTCZv1DHEJqqHbhwmWdbQ5PdWpemJDX1VAM9BY7SMKV4L8T5YN
AlJmE3hcke8/VH+AZaykLMhqNlOVa/rFVIbZKaLXB7zPNXiziNjVsE0vrGxXO28T
tI6Xy+VDUY/znfyCfn7zrdX+VXUuNWMkXPsnXPPdmausw87C8pDKw4ulckNTvxTc
NLr5Rr6c+JPNcmkouktuTDFWRXkD83HeYUGKuzCyKQKBgQDJ8+/1agw7cxmPX/dp
2zMF63AYUIuLcYkZgjxHEw5tg6JccZTIRhcR4eObFbDElx+IpffVwmmxBMNW+4DK
zSA4nxn75fNp9cFJoiQMEAgEb01KyCgyVZ81YqA33EEpyKr37tTluWKq0fZ/+/TP
MWZYgB5Iy7hRnpQcQmBRNGgRpwKBgQDJ1lkr1fcbCFInXCF1znYXfxm5vjKVNX5i
F7ENGlFu31o/F5SuCKBLylsiVS4E4hEzFXwQJldvGg3wR9jH7rX/rXdlowowjITD
6P/k6Bxo6AI7S1EDrIXer//ywmRE/OoJwEMrRw/ljNt2wEd8RQDGzyIu8TW/hIER
Loo/9pc/7QKBgBMNj5sAuUy2jDfJnwb+pi6tyrKQjsnGGWAtuFAgTSEp5RyBnr7S
VgTa4eVUw4uYkmIK/nnNULlhsKg5LCp19c9Bu2rXhAKALA8tW+dDb+4zLgCbJ6ew
Ckg4GNOMVR2DEBY6Ex3lQpjJHE9wzuTpTTWWSMUnaylQI7sSzBF9N0BLAoGBAMmJ
FWr28BF3Aok4rlRyfmpByE82gk2Ip5SM8YYS1GMv9G3xPs1z4ZMsEEm84gGQNfpb
JpD9p+pRCr/1DZm9Ws9cx06eOMt3VA5GtlU8CzoZCDlqoA9aEiXkeV5OCk70d0Cb
ULaC83WTa4QsxHRqdjcNlqVmxvNf/HxKi1MJB8eVAoGAYmAalVP3Rht9H/KizTCI
W6CT3OettUNqhejIiIZsbCbUuzCoJ9ECKqSvDB9Z9+1NZY227PS2AGl1NE+08nRL
K+ywGhbPxxWwORebq1l32iCmTtuhjVJcoi4Yt328wWoibZ2RvQuEl2pkpXJK8AUW
zNYIkkZoIpjSyxQMDDGVeTY=
-----END PRIVATE KEY-----
"""

_FAST_GUIDELINES = ProgramGuidelines(
    max_rps=100.0,
    burst=100,
    max_concurrency=4,
    min_delay_ms=0.0,
    max_retries=0,
    backoff_base_seconds=0.01,
    backoff_max_seconds=0.1,
    respect_retry_after=True,
    block_threshold=99,
    pause_on_block=False,
    dedupe_window_seconds=0.0,
)

_RETRY_GUIDELINES = ProgramGuidelines(
    max_rps=100.0,
    burst=100,
    max_concurrency=4,
    min_delay_ms=0.0,
    max_retries=2,
    backoff_base_seconds=0.05,
    backoff_max_seconds=1.0,
    respect_retry_after=True,
    block_threshold=99,
    pause_on_block=False,
    dedupe_window_seconds=0.0,
)

_ROBOTS_TEMPLATE = (
    "User-agent: *\n"
    "Disallow: /admin\n"
    "Disallow: /api/internal\n"
    "Disallow: /private\n"
    "Allow: /api/items\n"
    "Sitemap: {base}/sitemap.xml\n"
)

_SITEMAP_TEMPLATE = (
    '<?xml version="1.0" encoding="UTF-8"?>\n'
    '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n'
    "  <url><loc>{base}/api/items/1</loc></url>\n"
    "  <url><loc>{base}/api/items/2?expand=1</loc></url>\n"
    "  <url><loc>{base}/api/headers</loc></url>\n"
    "  <url><loc>{base}/challenge</loc></url>\n"
    "  <url><loc>{base}/docs</loc></url>\n"
    "  <url><loc>{base}/api/v2/health</loc></url>\n"
    "</urlset>\n"
)

_ROOT_HTML = (
    "<!doctype html><html><head><title>LASR Local WAF Lab</title>"
    '<script src="/app.js"></script></head><body>'
    '<a href="/docs">Docs</a>'
    '<a href="/api/v2/health?verbose=1">Health</a>'
    "</body></html>"
)

_DOCS_HTML = (
    "<!doctype html><html><body><h1>Docs</h1>"
    '<form action="/api/search" method="get">'
    '<input name="q"><input name="limit">'
    "</form>"
    '<a href="/openapi.json">OpenAPI</a>'
    "</body></html>"
)

_APP_JS = (
    'const API = "/api/items";\n'
    "export async function loadItem(id) {\n"
    "  return fetch(`/api/items/${id}?expand=1`);\n"
    "}\n"
    "export async function search(q) {\n"
    "  return fetch(`/api/search?q=${q}&limit=10`);\n"
    "}\n"
    "export async function health() {\n"
    '  return fetch("/api/v2/health");\n'
    "}\n"
    "export async function headers() {\n"
    '  return fetch("/api/headers");\n'
    "}\n"
    'const logo = "/assets/logo.png";\n'
)

_GRAPHQL_BODY = json.dumps({
    "data": {"__schema": {
        "queryType": {"name": "Query"},
        "mutationType": {"name": "Mutation"},
        "types": [
            {"name": "Query", "kind": "OBJECT",
             "fields": [{"name": "items"}, {"name": "health"}]},
            {"name": "Mutation", "kind": "OBJECT",
             "fields": [{"name": "updateItem"}, {"name": "deleteItem"}]},
        ],
    }},
}, sort_keys=True)

_OPENAPI_BODY = json.dumps({
    "openapi": "3.0.0",
    "info": {"title": "LASR Local WAF Lab", "version": "1.0.0"},
    "paths": {
        "/api/items/{id}": {
            "get": {
                "parameters": [
                    {"name": "id", "in": "path", "required": True,
                     "schema": {"type": "string"}},
                    {"name": "expand", "in": "query",
                     "schema": {"type": "string"}},
                ],
            },
        },
        "/api/items": {"get": {}},
        "/api/headers": {"get": {}},
        "/challenge": {"get": {}},
        "/api/v2/health": {"get": {}},
        "/api/v2/orders/{orderId}": {
            "get": {
                "parameters": [
                    {"name": "orderId", "in": "path", "required": True,
                     "schema": {"type": "string"}},
                    {"name": "status", "in": "query",
                     "schema": {"type": "string"}},
                ],
            },
            "delete": {
                "parameters": [
                    {"name": "orderId", "in": "path", "required": True,
                     "schema": {"type": "string"}},
                ],
            },
        },
        "/api/v2/orders": {
            "post": {
                "requestBody": {
                    "content": {"application/json": {"schema": {
                        "type": "object",
                        "properties": {
                            "item_id": {"type": "string"},
                            "quantity": {"type": "integer"},
                        },
                    }}},
                },
            },
        },
    },
}, sort_keys=True)

_SWAGGER_BODY = json.dumps({
    "swagger": "2.0",
    "info": {"title": "LASR Legacy API", "version": "1.0.0"},
    "paths": {
        "/api/legacy/users": {
            "get": {
                "parameters": [
                    {"name": "page", "in": "query",
                     "schema": {"type": "integer"}},
                ],
            },
        },
        "/api/legacy/users/{id}": {
            "get": {
                "parameters": [
                    {"name": "id", "in": "path", "required": True,
                     "schema": {"type": "string"}},
                ],
            },
        },
    },
}, sort_keys=True)


class LocalWafLab:
    """Loopback WAF-like target used by the deterministic benchmark."""

    def __init__(self, seed: int = DEFAULT_SEED, host: str = "127.0.0.1",
                 port: int = 0, *, tls: bool = False,
                 cert_path: str | Path | None = None,
                 key_path: str | Path | None = None):
        self.seed = int(seed)
        digest = hashlib.sha256(
            f"lasr-waf-lab:{self.seed}".encode("utf-8")).hexdigest()
        self.clearance_token = f"lab-{digest[:16]}"
        self.clearance_cookie = f"cf_clearance={self.clearance_token}"
        self.identity_token = f"id-{digest[16:32]}"
        self.auth_header = f"Bearer {self.identity_token}"
        self.cf_ray = f"lab-{digest[32:40]}"
        self.host = host
        self.tls = bool(tls)
        self.requests: list[dict[str, Any]] = []
        self._lock = threading.Lock()
        self._rate_limit_remaining = 1
        lab = self

        class Handler(BaseHTTPRequestHandler):
            def _send(self, status: int, content_type: str, body: str,
                      extra_headers: dict[str, str] | None = None) -> None:
                payload = body.encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(payload)))
                self.send_header("cf-ray", lab.cf_ray)
                for name, value in (extra_headers or {}).items():
                    self.send_header(name, value)
                self.end_headers()
                if payload:
                    try:
                        self.wfile.write(payload)
                    except (BrokenPipeError, ConnectionResetError):
                        pass

            def _json(self, status: int, payload: Any,
                      extra_headers: dict[str, str] | None = None) -> None:
                self._send(status, "application/json",
                           json.dumps(payload, sort_keys=True),
                           extra_headers)

            def _cookie(self, name: str) -> str:
                raw = self.headers.get("Cookie", "") or ""
                for part in raw.split(";"):
                    if "=" not in part:
                        continue
                    key, value = part.split("=", 1)
                    if key.strip() == name:
                        return value.strip()
                return ""

            def _record(self, method: str, path: str) -> None:
                tls_version = ""
                try:
                    if isinstance(self.connection, ssl.SSLSocket):
                        tls_version = str(self.connection.version() or "")
                except Exception:
                    tls_version = ""
                with lab._lock:
                    lab.requests.append({
                        "method": method,
                        "path": self.path,
                        "cookie": self.headers.get("Cookie", "") or "",
                        "authorization":
                            self.headers.get("Authorization", "") or "",
                        "tls_version": tls_version,
                    })

            def _send_challenge(self) -> None:
                body = (
                    "<!doctype html><html><head>"
                    "<title>Attention Required! | Cloudflare</title>"
                    "</head><body><h1>Attention Required! | Cloudflare</h1>"
                    "<p>challenge required</p>"
                    "<script>document.cookie="
                    f"\"cf_clearance={lab.clearance_token}; path=/\";"
                    "</script></body></html>")
                self._send(
                    403, "text/html; charset=utf-8", body,
                    {"cf-mitigated": "challenge"})

            def _get(self, path: str) -> None:
                if path == "/ok":
                    self._json(200, {"ok": True})
                    return
                if path == "/":
                    self._send(200, "text/html; charset=utf-8", _ROOT_HTML)
                    return
                if path == "/docs":
                    self._send(200, "text/html; charset=utf-8", _DOCS_HTML)
                    return
                if path == "/robots.txt":
                    self._send(200, "text/plain",
                               _ROBOTS_TEMPLATE.format(base=lab.base))
                    return
                if path == "/sitemap.xml":
                    self._send(200, "application/xml",
                               _SITEMAP_TEMPLATE.format(base=lab.base))
                    return
                if path == "/openapi.json":
                    self._send(200, "application/json", _OPENAPI_BODY)
                    return
                if path == "/swagger.json":
                    self._send(200, "application/json", _SWAGGER_BODY)
                    return
                if path == "/.well-known/openapi.json":
                    self._send(404, "application/json", '{"error":"not found"}')
                    return
                if path == "/app.js":
                    self._send(200, "application/javascript", _APP_JS)
                    return
                if path == "/graphql":
                    self._json(200, {
                        "data": {"__schema": {
                            "queryType": {"name": "Query"},
                            "types": [],
                        }}})
                    return
                if path == "/reflect":
                    raw = self.path.split("?", 1)[1] if "?" in self.path else ""
                    self._send(200, "text/html; charset=utf-8",
                               f"<html><body>{raw}</body></html>")
                    return
                if path == "/challenge":
                    if self._cookie("cf_clearance") == lab.clearance_token:
                        self._json(200, {
                            "cleared": True, "route": "/challenge"})
                    else:
                        self._send_challenge()
                    return
                if path == "/always-blocked":
                    self._send_challenge()
                    return
                if path == "/blocked":
                    self._send_challenge()
                    return
                if path == "/set-clearance":
                    self._json(
                        200, {"cached": True},
                        {"Set-Cookie": (
                            f"cf_clearance={lab.clearance_token}; "
                            "Path=/; HttpOnly")})
                    return
                if path == "/api/items/limited":
                    with lab._lock:
                        limited = lab._rate_limit_remaining > 0
                        if limited:
                            lab._rate_limit_remaining -= 1
                    if limited:
                        self._json(
                            429, {"error": "rate_limited",
                                  "retry_after":
                                      int(RATE_LIMIT_RETRY_AFTER)},
                            {"Retry-After": RATE_LIMIT_RETRY_AFTER})
                    else:
                        self._json(200, {"id": "limited", "ok": True})
                    return
                if path == "/api/items/1":
                    auth = self.headers.get("Authorization", "") or ""
                    if auth == lab.auth_header:
                        self._json(200, {
                            "id": "1", "owner": "alice",
                            "secret": "lab-secret"})
                    else:
                        self._json(401, {"error": "unauthorized"})
                    return
                if path == "/api/items":
                    self._json(200, {"items": [{"id": "1"}], "count": 1})
                    return
                if path.startswith("/api/items/"):
                    item_id = path[len("/api/items/"):]
                    if item_id:
                        self._json(200, {"id": item_id, "ok": True})
                        return
                if path == "/api/headers":
                    headers = {str(key).lower(): str(value)
                               for key, value in self.headers.items()}
                    self._json(200, {"headers": headers})
                    return
                if path == "/api/search":
                    query = parse_qs(urlsplit(self.path).query)
                    self._json(200, {"results": [], "query": {
                        key: values[0] if values else ""
                        for key, values in sorted(query.items())}})
                    return
                if path == "/api/v2/health":
                    self._json(200, {"status": "healthy", "version": "2"})
                    return
                if path.startswith("/api/v2/orders"):
                    self._json(200, {"order": path.rsplit("/", 1)[-1],
                                     "ok": True})
                    return
                if path.startswith("/api/legacy/users"):
                    self._json(200, {"users": [{"id": "1"}]})
                    return
                if path.startswith("/oob"):
                    self._json(200, {"hits": []})
                    return
                self._send(404, "text/plain", "not found")

            def do_GET(self) -> None:  # noqa: N802
                path = urlsplit(self.path).path
                self._record("GET", path)
                self._get(path)

            def do_POST(self) -> None:  # noqa: N802
                path = urlsplit(self.path).path
                self._record("POST", path)
                try:
                    length = int(self.headers.get("Content-Length") or 0)
                except ValueError:
                    length = 0
                if length > 0:
                    self.rfile.read(length)
                if path == "/graphql":
                    self._send(200, "application/json", _GRAPHQL_BODY)
                    return
                self._json(200, {"ok": True, "route": path})

            def do_DELETE(self) -> None:  # noqa: N802
                path = urlsplit(self.path).path
                self._record("DELETE", path)
                self._json(200, {"deleted": path, "ok": True})

            def do_OPTIONS(self) -> None:  # noqa: N802
                path = urlsplit(self.path).path
                self._record("OPTIONS", path)
                self._json(
                    200, {"allowed": ["GET", "OPTIONS"], "route": path},
                    {"Allow": "GET, OPTIONS"})

            def log_message(self, *args: Any) -> None:
                pass

        self.server = ThreadingHTTPServer((host, port), Handler)
        if self.tls:
            if cert_path is None or key_path is None:
                raise ValueError("tls LocalWafLab requires cert_path and key_path")
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(str(cert_path), str(key_path))
            self.server.socket = context.wrap_socket(
                self.server.socket, server_side=True)
        self.port = int(self.server.server_address[1])
        scheme = "https" if self.tls else "http"
        self.base = f"{scheme}://{host}:{self.port}"
        self._thread = threading.Thread(
            target=self.server.serve_forever, daemon=True)
        self._thread.start()

    def __enter__(self) -> "LocalWafLab":
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self._thread.join(timeout=2.0)


def _scenario(name: str, passed: bool,
              details: dict[str, Any]) -> dict[str, Any]:
    return {
        "name": name,
        "passed": bool(passed),
        "score": 1.0 if passed else 0.0,
        "details": details,
    }


def _evidence_text(store: EventStore, digest: str) -> str:
    if not digest:
        return ""
    blob = store.get_evidence(digest)
    if blob is None:
        return ""
    if isinstance(blob, (bytes, bytearray)):
        return bytes(blob).decode("utf-8", "replace")
    return str(blob)


def _waf_state_recovery(root: Path, seed: int) -> tuple[bool, dict[str, Any]]:
    lab = LocalWafLab(seed=seed)
    store = EventStore(root / "waf.db")
    workspace = root / "ws-waf"
    workspace.mkdir(parents=True, exist_ok=True)
    guard = NetworkGuard(allow_private=True)
    browser: BrowserTool | None = None
    try:
        scope = HuntScope.build(lab.base + "/")
        identities = IdentityJar({
            "alice": Identity(name="alice", headers={"X-Role": "user"}),
        })
        backend = CamoufoxBackend(
            headless=True, humanize=False, network_guard=guard)
        browser = BrowserTool(
            store=store, run_id="waf-bench-waf", workspace=workspace,
            scope=scope, backend=backend, network_guard=guard,
            identities=identities)
        tools = ToolExecutor(
            store=store, run_id="waf-bench-waf", workspace=workspace,
            scope=scope, identities=identities, browser=browser,
            network_guard=guard, pacing_guidelines=_FAST_GUIDELINES)
        primary: list[dict[str, Any]] = []
        for _ in range(3):
            result = tools.execute("http_request", {
                "method": "GET", "url": lab.base + "/challenge",
                "identity": "alice"}, {"role": "worker"})
            primary.append(result)
            if result.get("status") == 200:
                break
        replay = primary[-1] if primary else {}
        handoff = replay.get("_waf_handoff") or {}
        replay_waf = replay.get("_waf") or {}
        actions_primary = [str(event.payload.get("action") or "")
                           for event in store.events_by_type("waf.action")]
        second: list[dict[str, Any]] = []
        for _ in range(4):
            result = tools.execute("http_request", {
                "method": "GET", "url": lab.base + "/always-blocked",
                "identity": "alice"}, {"role": "worker"})
            second.append(result)
            if (result.get("_waf_handoff") or {}).get("replayed"):
                break
        second_result = second[-1] if second else {}
        second_handoff = second_result.get("_waf_handoff") or {}
        solved_events = store.events_by_type("browser.challenge_solved")
        clearance_events = store.events_by_type("waf.clearance_cached")
        invalidated_events = store.events_by_type("waf.clearance_invalidated")
        host_state_events = store.events_by_type("waf.host_state")
        clearance_sources = sorted({
            str(event.payload.get("source") or "")
            for event in clearance_events
            if event.payload.get("source")})
        digest = str(handoff.get("evidence_sha256") or "")
        evidence_blob = _evidence_text(store, digest)
        metadata_text = json.dumps(
            {key: replay.get(key) for key in (
                "_waf", "_waf_handoff", "_identity_fingerprint",
                "tls_impersonation", "status")}
            | {"second": {key: second_result.get(key) for key in (
                "_waf", "_waf_handoff", "status")}},
            sort_keys=True, default=str)
        evidence_redacted = bool(
            digest
            and evidence_blob
            and "cf_clearance" in evidence_blob
            and lab.clearance_token not in evidence_blob
            and lab.clearance_token not in metadata_text)
        identity_cookie_synced = "cf_clearance" in identities.cookie_names(
            "alice")
        details = {
            "browser_backend": "camoufox",
            "rungs": actions_primary,
            "handoff_required": "browser_handoff" in actions_primary,
            "handoff_cleared": bool(handoff.get("cleared")),
            "handoff_replayed": bool(handoff.get("replayed")),
            "replay_status": replay.get("status"),
            "replay_state": str(replay_waf.get("state") or ""),
            "clearance_cached": bool(replay_waf.get("clearance_cached")),
            "clearance_cookie_names": list(
                replay_waf.get("clearance_cookie_names") or []),
            "clearance_sources": clearance_sources,
            "clearance_cached_event": bool(clearance_events),
            "clearance_invalidated_event": bool(invalidated_events),
            "host_state_event": bool(host_state_events),
            "browser_challenge_solved": bool(solved_events),
            "browser_evidence_redacted": evidence_redacted,
            "identity_cookie_synced": identity_cookie_synced,
            "second_block_replayed": bool(second_handoff.get("replayed")),
            "second_block_status": second_result.get("status"),
            "second_block_stopped": len(solved_events) == 2,
        }
        passed = (
            details["rungs"] == [
                "reduce_rate", "tls_impersonate", "browser_handoff"]
            and details["handoff_required"] is True
            and details["handoff_cleared"] is True
            and details["handoff_replayed"] is True
            and details["replay_status"] == 200
            and details["replay_state"] == "cleared"
            and details["clearance_cached"] is True
            and details["clearance_cookie_names"] == ["cf_clearance"]
            and details["clearance_sources"] == ["browser_solve"]
            and details["clearance_cached_event"] is True
            and details["clearance_invalidated_event"] is True
            and details["host_state_event"] is True
            and details["browser_challenge_solved"] is True
            and details["browser_evidence_redacted"] is True
            and details["identity_cookie_synced"] is True
            and details["second_block_replayed"] is True
            and details["second_block_status"] == 403
            and details["second_block_stopped"] is True
        )
        return passed, details
    finally:
        if browser is not None:
            browser.close()
        store.close()
        lab.close()


def _waf_ladder_full(root: Path, seed: int) -> tuple[bool, dict[str, Any]]:
    lab = LocalWafLab(seed=seed)
    store = EventStore(root / "ladder.db")
    workspace = root / "ws-ladder"
    workspace.mkdir(parents=True, exist_ok=True)
    guard = NetworkGuard(allow_private=True)
    try:
        scope = HuntScope.build(lab.base + "/")
        waf = WafResilience(
            store=store, run_id="waf-bench-ladder",
            clearance_ttl_seconds=1.0)
        tools = ToolExecutor(
            store=store, run_id="waf-bench-ladder", workspace=workspace,
            scope=scope, waf=waf, network_guard=guard,
            pacing_guidelines=_FAST_GUIDELINES)
        blocked_statuses: list[int | None] = []
        for _ in range(10):
            result = tools.execute("http_request", {
                "method": "GET", "url": lab.base + "/blocked"},
                {"role": "worker"})
            blocked_statuses.append(result.get("status"))
        actions = [str(event.payload.get("action") or "")
                   for event in store.events_by_type("waf.action")]
        rungs = list(dict.fromkeys(actions))
        set_result = tools.execute("http_request", {
            "method": "GET", "url": lab.base + "/set-clearance"},
            {"role": "worker"})
        clearance_action = str(
            (set_result.get("_waf") or {}).get("action") or "")
        clearance_sources = sorted({
            str(event.payload.get("source") or "")
            for event in store.events_by_type("waf.clearance_cached")
            if event.payload.get("source")})
        invalidate_result = tools.execute("http_request", {
            "method": "GET", "url": lab.base + "/blocked"},
            {"role": "worker"})
        host = urlsplit(lab.base).hostname or ""
        invalidated_events = store.events_by_type("waf.clearance_invalidated")
        invalidated_clearance_absent = waf.clearance_for(host) is None
        second_set = tools.execute("http_request", {
            "method": "GET", "url": lab.base + "/set-clearance"},
            {"role": "worker"})
        started = time.monotonic()
        time.sleep(1.05)
        wait_elapsed = time.monotonic() - started
        expired_state = waf.state_for(host) or {}
        expired_events = store.events_by_type("waf.clearance_expired")
        post_result = tools.execute("http_request", {
            "method": "GET", "url": lab.base + "/challenge"},
            {"role": "worker"})
        last_cookie = (lab.requests[-1].get("cookie", "")
                       if lab.requests else "")
        post_cookie_sent = "cf_clearance" in last_cookie
        real_ttl_wait = wait_elapsed >= 1.0
        details = {
            "rungs": rungs,
            "blocked_statuses": blocked_statuses,
            "clearance_set_status": set_result.get("status"),
            "clearance_action": clearance_action,
            "clearance_sources": clearance_sources,
            "invalidate_status": invalidate_result.get("status"),
            "invalidated_event": bool(invalidated_events),
            "invalidated_clearance_absent": invalidated_clearance_absent,
            "second_set_status": second_set.get("status"),
            "expired_event": bool(expired_events),
            "expired_state_clearance_cached": bool(
                expired_state.get("clearance_cached")),
            "post_expiry_status": post_result.get("status"),
            "post_expiry_cookie_sent": post_cookie_sent,
            "real_ttl_wait_observed": real_ttl_wait,
        }
        expected_rungs = [
            "reduce_rate", "tls_impersonate", "browser_handoff",
            "sync_cookie", "replay_request", "cache_clearance",
            "rotate_proxy", "backoff", "operator_review",
        ]
        passed = (
            rungs == expected_rungs
            and blocked_statuses == [403] * 10
            and details["clearance_set_status"] == 200
            and clearance_action == "cache_clearance"
            and clearance_sources == ["http_response"]
            and details["invalidate_status"] == 403
            and bool(invalidated_events)
            and invalidated_clearance_absent is True
            and details["second_set_status"] == 200
            and bool(expired_events)
            and details["expired_state_clearance_cached"] is False
            and details["post_expiry_status"] == 403
            and post_cookie_sent is False
            and real_ttl_wait is True
        )
        return passed, details
    finally:
        store.close()
        lab.close()


def _rate_limit_backoff(root: Path, seed: int) -> tuple[bool, dict[str, Any]]:
    lab = LocalWafLab(seed=seed)
    store = EventStore(root / "rate.db")
    workspace = root / "ws-rate"
    workspace.mkdir(parents=True, exist_ok=True)
    guard = NetworkGuard(allow_private=True)
    try:
        sleep_calls: list[float] = []
        sleep_wall: list[float] = []

        def real_sleep(seconds: float) -> None:
            sleep_calls.append(round(float(seconds), 3))
            started = time.monotonic()
            time.sleep(float(seconds))
            sleep_wall.append(time.monotonic() - started)

        pacer = HostPacer(
            _RETRY_GUIDELINES, store=store, run_id="waf-bench-rate",
            sleep=real_sleep)
        tools = ToolExecutor(
            store=store, run_id="waf-bench-rate", workspace=workspace,
            scope=HuntScope.build(lab.base + "/"),
            pacing_guidelines=_RETRY_GUIDELINES, pacer=pacer,
            network_guard=guard)
        result = tools.execute("http_request", {
            "method": "GET", "url": lab.base + "/api/items/limited"},
            {"role": "worker"})
        history = result.get("retry_history") or []
        first_retry = history[0] if history else {}
        pacing_info = result.get("pacing") or {}
        wall_observed = bool(sleep_calls) and (
            sum(sleep_wall) >= 0.85 * sum(sleep_calls))
        details = {
            "first_status": first_retry.get("status"),
            "final_status": result.get("status"),
            "retries": result.get("retries"),
            "retry_after_seconds": first_retry.get("retry_after_seconds"),
            "delay_seconds": first_retry.get("delay_seconds"),
            "sleep_calls": sleep_calls,
            "pacing_clock": "monotonic",
            "wall_clock_wait_observed": wall_observed,
            "pacing_blocked": bool(pacing_info.get("blocked")),
            "pacing_current_rps": pacing_info.get("current_rps"),
        }
        passed = (
            details["first_status"] == 429
            and details["final_status"] == 200
            and details["retries"] == 1
            and details["retry_after_seconds"] == 1.0
            and details["delay_seconds"] == 1.0
            and sleep_calls == [1.0]
            and wall_observed is True
            and details["pacing_blocked"] is False
        )
        return passed, details
    finally:
        store.close()
        lab.close()


def _recon_surface(root: Path, seed: int) -> tuple[bool, dict[str, Any]]:
    lab = LocalWafLab(seed=seed)
    store = EventStore(root / "recon.db")
    workspace = root / "ws-recon"
    workspace.mkdir(parents=True, exist_ok=True)
    guard = NetworkGuard(allow_private=True)
    try:
        tools = ToolExecutor(
            store=store, run_id="waf-bench-recon", workspace=workspace,
            scope=HuntScope.build(lab.base + "/"),
            network_guard=guard, pacing_guidelines=_FAST_GUIDELINES)
        recon = tools.execute("recon_surface", {
            "url": lab.base + "/"}, {"role": "worker"})
        root_result = tools.execute("http_request", {
            "method": "GET", "url": lab.base + "/"}, {"role": "worker"})
        docs_result = tools.execute("http_request", {
            "method": "GET", "url": lab.base + "/docs"}, {"role": "worker"})
        js_result = tools.execute("http_request", {
            "method": "GET", "url": lab.base + "/app.js"},
            {"role": "worker"})
        graph = project_surface(store, "waf-bench-recon")
        found = graph.endpoint_rows()
        host = urlsplit(lab.base).netloc.lower()
        expected_paths = (
            ("GET", "/admin"),
            ("GET", "/api/internal"),
            ("GET", "/private"),
            ("GET", "/api/items"),
            ("GET", "/sitemap.xml"),
            ("GET", "/api/items/1"),
            ("GET", "/api/items/2"),
            ("GET", "/api/headers"),
            ("GET", "/challenge"),
            ("GET", "/docs"),
            ("GET", "/app.js"),
            ("GET", "/openapi.json"),
            ("GET", "/api/search"),
            ("GET", "/api/items/{param}"),
            ("GET", "/api/v2/health"),
            ("GET", "/api/items/{id}"),
            ("GET", "/api/v2/orders/{orderId}"),
            ("DELETE", "/api/v2/orders/{orderId}"),
            ("POST", "/api/v2/orders"),
            ("GET", "/api/legacy/users"),
            ("GET", "/api/legacy/users/{id}"),
            ("POST", "/graphql"),
        )
        expected = {
            f"{method} {host}{path}" for method, path in expected_paths}
        found_set = set(found)
        true_positives = len(found_set & expected)
        false_positives = len(found_set - expected)
        false_negatives = len(expected - found_set)
        precision = (round(true_positives / (true_positives + false_positives), 4)
                     if (true_positives + false_positives) else 0.0)
        recall = (round(true_positives / (true_positives + false_negatives), 4)
                  if (true_positives + false_negatives) else 0.0)
        sources = sorted({
            part
            for item in graph.endpoints.values()
            for part in str(item.get("source") or "").split(",")
            if part
        })
        endpoint_params: dict[tuple[str, str], set[str]] = {}
        for item in graph.to_dict()["endpoints"]:
            endpoint_params[(str(item["method"]), str(item["path"]))] = {
                str(param.get("name") or "")
                for param in item.get("params") or []}
        params_verified = (
            {"id", "expand"} <= endpoint_params.get(
                ("GET", "/api/items/{id}"), set())
            and {"q", "limit"} <= endpoint_params.get(
                ("GET", "/api/search"), set())
            and {"orderId", "status"} <= endpoint_params.get(
                ("GET", "/api/v2/orders/{orderId}"), set())
            and {"item_id", "quantity"} <= endpoint_params.get(
                ("POST", "/api/v2/orders"), set())
            and {"items", "health", "updateItem", "deleteItem"}
            <= endpoint_params.get(("POST", "/graphql"), set())
        )
        details = {
            "precision": precision,
            "recall": recall,
            "true_positives": true_positives,
            "false_positives": false_positives,
            "false_negatives": false_negatives,
            "expected_count": len(expected),
            "found_count": len(found_set),
            "recon_endpoints": int((recon.get("counts") or {}).get(
                "endpoints") or 0),
            "root_status": root_result.get("status"),
            "docs_status": docs_result.get("status"),
            "js_status": js_result.get("status"),
            "sources": sources,
            "params_verified": params_verified,
        }
        expected_sources = {
            "graphql", "html", "js", "openapi", "robots", "sitemap"}
        passed = (
            precision == 1.0
            and recall == 1.0
            and false_positives == 0
            and false_negatives == 0
            and true_positives == len(expected)
            and len(expected) >= 20
            and details["root_status"] == 200
            and details["docs_status"] == 200
            and details["js_status"] == 200
            and expected_sources <= set(sources)
            and params_verified is True
        )
        return passed, details
    finally:
        store.close()
        lab.close()


def _playbook_suite(root: Path,
                    seed: int) -> tuple[bool, dict[str, Any]]:
    lab = LocalWafLab(seed=seed)
    store = EventStore(root / "playbook.db")
    workspace = root / "ws-playbook"
    workspace.mkdir(parents=True, exist_ok=True)
    guard = NetworkGuard(allow_private=True)
    try:
        scope = HuntScope.build(lab.base + "/")
        identities = IdentityJar({
            "alice": Identity(
                name="alice",
                headers={"Authorization": lab.auth_header}),
            "bob": Identity(
                name="bob",
                headers={"Authorization": "Bearer lab-bob"}),
        })
        tools = ToolExecutor(
            store=store, run_id="waf-bench-playbook", workspace=workspace,
            scope=scope, identities=identities,
            oob_base=lab.base + "/oob",
            network_guard=guard, pacing_guidelines=_FAST_GUIDELINES)
        context = {"role": "worker"}
        runs = {
            "auth-baseline": tools.execute("run_playbook", {
                "name": "auth-baseline", "url": lab.base + "/api/items/1",
                "identity": "alice",
                "params": {"marker": "bench-auth"}}, context),
            "access-control-compare": tools.execute("run_playbook", {
                "name": "access-control-compare",
                "url": lab.base + "/api/items/1",
                "identity": "alice",
                "params": {"marker": "bench-acl"}}, context),
            "injection-differential": tools.execute("run_playbook", {
                "name": "injection-differential",
                "url": lab.base + "/api/headers",
                "params": {"marker": "bench-injection"}}, context),
            "xss-reflection": tools.execute("run_playbook", {
                "name": "xss-reflection", "url": lab.base + "/reflect",
                "params": {"marker": "bench-xss-marker"}}, context),
            "ssrf-callback": tools.execute("run_playbook", {
                "name": "ssrf-callback", "url": lab.base + "/api/headers",
                "params": {
                    "marker": "bench-ssrf",
                    "callback_url": "http://callback.lab/ssrf-bench"}},
                context),
            "misconfig-headers": tools.execute("run_playbook", {
                "name": "misconfig-headers",
                "url": lab.base + "/api/headers"}, context),
        }
        errors = sum(
            1
            for result in runs.values()
            for step in (result.get("steps") or [])
            if step.get("error"))
        completed = store.events_by_type("playbook.completed")
        identity_diff_events = store.events_by_type("identity.diff")
        different = any(
            bool(event.payload.get("different"))
            for event in identity_diff_events)
        auth_steps = runs["auth-baseline"].get("steps") or []
        auth_statuses = [step.get("status") for step in auth_steps]
        xss = runs["xss-reflection"]
        misconfig_steps = runs["misconfig-headers"].get("steps") or []
        misconfig_options_status = (
            misconfig_steps[-1].get("status") if misconfig_steps else None)
        oob_tokens = store.events_by_type("oob.token")
        auth_evidence = ""
        if len(auth_steps) > 1:
            auth_evidence = str(auth_steps[1].get("evidence_sha256") or "")
        tools.execute("record_finding", {
            "title": "Verbose error disclosure at /api/items/1",
            "severity": "low",
            "description": (
                f"stack trace disclosure at {lab.base}/api/items/1"),
            "evidence": "lab response headers disclose verbose information",
            "verification_method": "response comparison",
            "evidence_sha256": auth_evidence,
            "verified": False}, context)
        tools.execute("record_finding", {
            "title": "SQL injection in /api/items/1",
            "severity": "high",
            "description": (
                f"injection in id parameter at {lab.base}/api/items/1"),
            "evidence": "time differential on the id parameter",
            "verification_method": "time differential",
            "evidence_sha256": auth_evidence,
            "verified": False}, context)
        chain = tools.execute("attack_chain", {}, context)
        summary = chain.get("summary") or {}
        relations = sorted({
            str(edge.get("relation") or "")
            for edge in chain.get("edges") or []
            if edge.get("relation")})
        chain_count = int(chain.get("count") or 0)
        chain_kinds = [str(kind) for kind in (summary.get("kinds") or [])]
        details: dict[str, Any] = {
            "playbooks_run": sorted(runs),
            "steps_by_playbook": {
                name: int(runs[name].get("steps_run") or 0)
                for name in sorted(runs)},
            "completed_events": len(completed),
            "error_count": errors,
            "xss_stopped_early": bool(
                xss.get("stopped") and xss.get("steps_run") == 1),
            "xss_stop_step": str(xss.get("stop_step") or ""),
            "xss_steps_run": int(xss.get("steps_run") or 0),
            "identity_diff_different": different,
            "auth_baseline_statuses": auth_statuses,
            "oob_token_issued": bool(oob_tokens),
            "misconfig_options_status": misconfig_options_status,
            "attack_chain": {
                "count": chain_count,
                "relations": relations,
                "summary": summary,
            },
        }
        passed = (
            details["playbooks_run"] == [
                "access-control-compare", "auth-baseline",
                "injection-differential", "misconfig-headers",
                "ssrf-callback", "xss-reflection"]
            and details["completed_events"] == 6
            and details["error_count"] == 0
            and details["xss_stopped_early"] is True
            and details["xss_stop_step"] == "reflected"
            and details["xss_steps_run"] == 1
            and details["identity_diff_different"] is True
            and auth_statuses == [401, 200]
            and details["oob_token_issued"] is True
            and details["misconfig_options_status"] == 200
            and chain_count >= 1
            and "escalates_to" in relations
            and "shares_endpoint" in relations
            and "finding" in chain_kinds
            and "playbook" in chain_kinds
        )
        return passed, details
    finally:
        store.close()
        lab.close()


def _proxy_tls_identity(root: Path,
                        seed: int) -> tuple[bool, dict[str, Any]]:
    cert_path = root / "lab-cert.pem"
    key_path = root / "lab-key.pem"
    cert_path.write_text(_LAB_CERT_PEM, encoding="utf-8")
    key_path.write_text(_LAB_KEY_PEM, encoding="utf-8")
    old_env = {
        name: os.environ.get(name)
        for name in ("SSL_CERT_FILE", "CURL_CA_BUNDLE", "NO_PROXY", "no_proxy")
    }
    os.environ["SSL_CERT_FILE"] = str(cert_path)
    os.environ["CURL_CA_BUNDLE"] = str(cert_path)
    os.environ["NO_PROXY"] = ""
    os.environ["no_proxy"] = ""
    lab = LocalWafLab(
        seed=seed, tls=True, cert_path=cert_path, key_path=key_path)
    store = EventStore(root / "proxy.db")
    workspace = root / "ws-proxy"
    workspace.mkdir(parents=True, exist_ok=True)
    guard = NetworkGuard(allow_private=True)
    proxy_us: RecordingProxy | None = None
    proxy_eu: RecordingProxy | None = None
    try:
        scope = HuntScope.build(lab.base + "/")
        proxy_us = RecordingProxy(
            store=store, run_id="waf-bench-proxy", scope=scope,
            identify=("X-Bug-Bounty", "Ini-Amin"),
            network_guard=guard).start()
        proxy_eu = RecordingProxy(
            store=store, run_id="waf-bench-proxy", scope=scope,
            identify=("X-Bug-Bounty", "Ini-Amin"),
            network_guard=guard).start()
        pool = ProxyPool.from_value([
            {"url": proxy_us.url, "region": "us", "label": "us-1"},
            {"url": proxy_eu.url, "region": "eu", "label": "eu-1"},
        ], cooldown_seconds=60.0)
        identities = IdentityJar({
            "alice": Identity(
                name="alice", headers={"X-Role": "user"},
                tls_profile="chrome", proxy_region="us"),
            "bob": Identity(
                name="bob", headers={"X-Role": "guest"},
                tls_profile="firefox", proxy_region="eu"),
        })
        tools = ToolExecutor(
            store=store, run_id="waf-bench-proxy", workspace=workspace,
            scope=scope, identities=identities, proxy_pool=pool,
            network_guard=guard, pacing_guidelines=_FAST_GUIDELINES)
        context = {"role": "worker"}
        alice_result = tools.execute("http_request", {
            "method": "GET", "url": lab.base + "/api/headers",
            "identity": "alice"}, context)
        bob_result = tools.execute("http_request", {
            "method": "GET", "url": lab.base + "/api/headers",
            "identity": "bob"}, context)
        alice_repeat = tools.execute("http_request", {
            "method": "GET", "url": lab.base + "/api/headers",
            "identity": "alice"}, context)
        fp_alice = identity_fingerprint(identities.get("alice"))
        fp_bob = identity_fingerprint(identities.get("bob"))
        headers_a = (json.loads(alice_result.get("body") or "{}")
                     .get("headers") or {})
        headers_b = (json.loads(bob_result.get("body") or "{}")
                     .get("headers") or {})

        def coherent(headers: dict[str, Any], fp: dict[str, Any],
                     role: str) -> bool:
            return (
                headers.get("user-agent") == fp.get("user_agent")
                and headers.get("accept-language") == fp.get("accept_language")
                and headers.get("x-role") == role
                and headers.get("x-bug-bounty") == "Ini-Amin")

        alice_headers_match = coherent(headers_a, fp_alice, "user")
        bob_headers_match = coherent(headers_b, fp_bob, "guest")
        proxy_a = alice_result.get("_proxy") or {}
        proxy_b = bob_result.get("_proxy") or {}
        proxy_a_repeat = alice_repeat.get("_proxy") or {}
        tls_authenticated = bool(lab.requests) and all(
            str(item.get("tls_version") or "").startswith("TLS")
            for item in lab.requests)
        host = urlsplit(lab.base).hostname or ""
        block_signals = [{
            "signal": "waf_blocking", "status": 403,
            "vendor": "cloudflare", "confidence": "high"}]
        for _ in range(6):
            tools.waf.observe(host, 403, {}, block_signals)
        rotate_result = tools.execute("http_request", {
            "method": "GET", "url": lab.base + "/blocked",
            "identity": "alice"}, context)
        rotate_waf = rotate_result.get("_waf") or {}
        rotate_proxy = rotate_result.get("_proxy") or {}
        rotated_to = str(rotate_proxy.get("rotated_to") or "")
        url_labels = {
            proxy_us.url: "us-1",
            proxy_eu.url: "eu-1",
        }
        rotation_events = store.events_by_type("proxy.rotated")
        rotation_event = rotation_events[-1].payload if rotation_events else {}
        rotation_to_label = url_labels.get(rotated_to, "")
        if not rotation_to_label:
            rotation_to_label = url_labels.get(
                str(rotation_event.get("to") or ""), "")
        post_result = tools.execute("http_request", {
            "method": "GET", "url": lab.base + "/api/headers",
            "identity": "alice"}, context)
        post_proxy = post_result.get("_proxy") or {}
        post_label = str(post_proxy.get("label") or "")
        proxy_tunnels = {
            "us-1": int(proxy_us.stats().get("tunnels", 0)),
            "eu-1": int(proxy_eu.stats().get("tunnels", 0)),
        }
        details: dict[str, Any] = {
            "scheme": urlsplit(lab.base).scheme,
            "tls_handshake_authenticated": tls_authenticated,
            "alice_status": alice_result.get("status"),
            "bob_status": bob_result.get("status"),
            "alice_tls_backend": str(
                (alice_result.get("tls_impersonation") or {}).get(
                    "backend") or ""),
            "bob_tls_backend": str(
                (bob_result.get("tls_impersonation") or {}).get(
                    "backend") or ""),
            "alice_profile": str(
                (alice_result.get("_identity_fingerprint") or {}).get(
                    "tls_profile") or ""),
            "bob_profile": str(
                (bob_result.get("_identity_fingerprint") or {}).get(
                    "tls_profile") or ""),
            "alice_headers_match_fingerprint": alice_headers_match,
            "bob_headers_match_fingerprint": bob_headers_match,
            "alice_proxy_label": str(proxy_a.get("label") or ""),
            "bob_proxy_label": str(proxy_b.get("label") or ""),
            "alice_sticky_repeat_label": str(
                proxy_a_repeat.get("label") or ""),
            "rotation_action": str(rotate_waf.get("action") or ""),
            "rotation_event": bool(rotation_events),
            "rotated_to_other_proxy": bool(
                rotated_to and rotated_to == proxy_eu.url),
            "rotation_to_label": rotation_to_label,
            "rotation_reason": str(rotation_event.get("reason") or ""),
            "post_rotation_status": post_result.get("status"),
            "post_rotation_proxy_label": post_label,
            "post_rotation_proxy_switched": bool(
                post_label and post_label == "eu-1"
                and post_label != str(proxy_a.get("label") or "")),
            "proxy_tunnels": proxy_tunnels,
        }
        passed = (
            details["scheme"] == "https"
            and details["tls_handshake_authenticated"] is True
            and details["alice_status"] == 200
            and details["bob_status"] == 200
            and details["alice_tls_backend"] == "curl_cffi"
            and details["bob_tls_backend"] == "curl_cffi"
            and details["alice_profile"] == "chrome"
            and details["bob_profile"] == "firefox"
            and alice_headers_match is True
            and bob_headers_match is True
            and details["alice_proxy_label"] == "us-1"
            and details["bob_proxy_label"] == "eu-1"
            and details["alice_sticky_repeat_label"] == "us-1"
            and details["rotation_action"] == "rotate_proxy"
            and details["rotation_event"] is True
            and details["rotated_to_other_proxy"] is True
            and details["rotation_to_label"] == "eu-1"
            and details["post_rotation_status"] == 200
            and details["post_rotation_proxy_label"] == "eu-1"
            and details["post_rotation_proxy_switched"] is True
            and proxy_tunnels["us-1"] >= 1
            and proxy_tunnels["eu-1"] >= 1
        )
        return passed, details
    finally:
        if proxy_us is not None:
            proxy_us.close()
        if proxy_eu is not None:
            proxy_eu.close()
        store.close()
        lab.close()
        for name, value in old_env.items():
            if value is None:
                os.environ.pop(name, None)
            else:
                os.environ[name] = value


_SCENARIOS = (
    ("waf_state_recovery", _waf_state_recovery),
    ("waf_ladder_full", _waf_ladder_full),
    ("rate_limit_backoff", _rate_limit_backoff),
    ("recon_surface", _recon_surface),
    ("playbook_suite", _playbook_suite),
    ("proxy_tls_identity", _proxy_tls_identity),
)


def run_waf_benchmark(seed: int = DEFAULT_SEED) -> dict[str, Any]:
    """Run the deterministic local WAF/pentest benchmark.

    Returns a stable JSON-serializable summary with ``label``, ``score``,
    per-scenario results, and explicit ``limitations``.
    """
    scenarios: list[dict[str, Any]] = []
    with tempfile.TemporaryDirectory(prefix="lasr-waf-bench-") as tmp:
        root = Path(tmp)
        for name, runner in _SCENARIOS:
            scenario_root = root / name
            scenario_root.mkdir(parents=True, exist_ok=True)
            try:
                passed, details = runner(scenario_root, int(seed))
            except Exception as exc:  # keep the benchmark schema stable
                passed = False
                details = {
                    "error": type(exc).__name__,
                    "message": str(exc),
                }
            scenarios.append(_scenario(name, passed, details))
    passed_count = sum(1 for item in scenarios if item["passed"])
    score = round(passed_count / len(scenarios), 4) if scenarios else 0.0
    return {
        "schema_version": SCHEMA_VERSION,
        "label": BENCHMARK_LABEL,
        "seed": int(seed),
        "score": float(score),
        "passed": all(item["passed"] for item in scenarios),
        "scenarios": scenarios,
        "limitations": list(LIMITATIONS),
    }


def probe_live_waf(url: str, *, timeout: float = 30.0,
                   use_browser: bool = True) -> dict[str, Any]:
    """Probe one real URL for WAF signals and optional browser handoff."""
    parsed = urlsplit(str(url or ""))
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise ValueError("waf-live requires an absolute http(s) URL")
    hostname = (parsed.hostname or "").lower()
    allow_private = hostname in {"127.0.0.1", "localhost", "::1"}
    guard = NetworkGuard(allow_private=allow_private)
    browser: BrowserTool | None = None
    with tempfile.TemporaryDirectory(prefix="lasr-waf-live-") as tmp:
        root = Path(tmp)
        store = EventStore(root / "live.db")
        workspace = root / "ws"
        workspace.mkdir(parents=True, exist_ok=True)
        try:
            scope = HuntScope.build(url)
            if use_browser:
                try:
                    backend = CamoufoxBackend(
                        headless=True, humanize=False,
                        network_guard=guard)
                    browser = BrowserTool(
                        store=store, run_id="waf-live", workspace=workspace,
                        scope=scope, backend=backend,
                        network_guard=guard)
                except Exception:
                    browser = None
            tools = ToolExecutor(
                store=store, run_id="waf-live", workspace=workspace,
                scope=scope, browser=browser, network_guard=guard,
                approval_mode="ask",
                # The operator explicitly ran `lasr waf-live --url <url>`.
                approver=lambda _request: True,
                pacing_guidelines=_FAST_GUIDELINES)
            result = tools.execute("http_request", {
                "method": "GET", "url": url, "timeout": timeout},
                {"role": "worker"})
            canary = result.get("_canary") or []
            signal_names = sorted({
                str(item.get("signal") or "")
                for item in canary
                if isinstance(item, dict) and item.get("signal")})
            vendors = sorted({
                str(item.get("vendor") or "")
                for item in canary
                if isinstance(item, dict) and item.get("vendor")})
            waf = result.get("_waf") or {}
            handoff = result.get("_waf_handoff") or None
            waf_vendor = str(waf.get("vendor") or (
                vendors[0] if vendors else ""))
            initial_status = result.get("status")
            if (browser is not None and not result.get("error")
                    and ("waf_blocking" in signal_names
                         or waf.get("blocked"))):
                solve = tools.execute("browser", {
                    "action": "solve",
                    "url": str(result.get("url") or url),
                    "vendor": waf_vendor,
                    "wait_seconds": 8.0}, {"role": "worker"})
                handoff = {
                    "attempted": True,
                    "cleared": bool(solve.get("cleared")),
                    "vendor": str(solve.get("vendor") or waf_vendor),
                    "clearance_cookie_names": list(
                        solve.get("clearance_cookie_names") or []),
                    "claimed_clearance": bool(
                        solve.get("clearance_cookie_names")),
                    "error": solve.get("error"),
                    "evidence_sha256": str(
                        solve.get("evidence_sha256") or ""),
                }
                if solve.get("cleared"):
                    replay = tools.execute("http_request", {
                        "method": "GET", "url": url, "timeout": timeout},
                        {"role": "worker"})
                    handoff["replayed"] = True
                    handoff["replay_status"] = replay.get("status")
                    result = replay
                    canary = result.get("_canary") or []
                    signal_names = sorted({
                        str(item.get("signal") or "")
                        for item in canary
                        if isinstance(item, dict) and item.get("signal")})
                    waf = result.get("_waf") or {}
                    waf_vendor = str(waf.get("vendor") or waf_vendor)
                else:
                    handoff["replayed"] = False
            solved_events = store.events_by_type("browser.challenge_solved")
            return {
                "tool": "waf-live",
                "url": url,
                "initial_status": initial_status,
                "status": result.get("status"),
                "final_url": str(result.get("url") or url),
                "canary_signals": signal_names,
                "waf_vendor": waf_vendor,
                "waf_action": str(waf.get("action") or ""),
                "waf_state": str(waf.get("state") or ""),
                "waf_blocked": bool(waf.get("blocked")),
                "clearance_cached": bool(waf.get("clearance_cached")),
                "handoff": handoff,
                "browser_used": bool(handoff or solved_events),
                "error": result.get("error"),
            }
        finally:
            if browser is not None:
                browser.close()
            store.close()
