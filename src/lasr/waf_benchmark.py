"""Deterministic local WAF and pentest benchmark.

The benchmark runs four scenarios against a loopback lab server that
simulates a WAF challenge, one rate-limited endpoint, a small recon fixture,
and identity-sensitive access control. It uses the real LASR gates, pacing,
WAF state machine, recon ingestion, and playbook tool paths, with no
external network access.
"""
from __future__ import annotations

import hashlib
import json
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from .identities import Identity, IdentityJar
from .pacing import HostPacer, ProgramGuidelines
from .store import EventStore
from .surface import project_surface
from .tools import HuntScope, ToolExecutor

SCHEMA_VERSION = 1
BENCHMARK_LABEL = "local-waf-pentest-v1"
DEFAULT_SEED = 1234
RATE_LIMIT_RETRY_AFTER = "2"

LIMITATIONS: tuple[str, ...] = (
    ("Runs only against the loopback LocalWafLab; this is not a real "
     "vendor WAF or production traffic sample."),
    ("Browser challenge handoff is simulated by a clearance-cookie handoff "
     "marker; Camoufox is not launched."),
    ("Rate-limit pacing uses a deterministic fake clock and injected sleep; "
     "no real wall-clock wait is measured."),
    ("Recon precision and recall are measured against the bundled lab "
     "fixture only, not external targets."),
    ("The playbook scenario uses fixed loopback identities and does not "
     "exercise LLM planning or approval prompts."),
    ("Proxy pool rotation and TLS fingerprint coherence are covered by unit "
     "tests but are not exercised end to end here."),
)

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
    backoff_base_seconds=1.0,
    backoff_max_seconds=30.0,
    respect_retry_after=True,
    block_threshold=99,
    pause_on_block=False,
    dedupe_window_seconds=0.0,
)

_ROBOTS_TEMPLATE = (
    "User-agent: *\n"
    "Disallow: /admin\n"
    "Disallow: /api/internal\n"
    "Allow: /api/items\n"
    "Sitemap: {base}/sitemap.xml\n"
)

_SITEMAP_TEMPLATE = (
    '<?xml version="1.0" encoding="UTF-8"?>\n'
    '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n'
    "  <url><loc>{base}/api/items/1</loc></url>\n"
    "  <url><loc>{base}/api/headers</loc></url>\n"
    "  <url><loc>{base}/challenge</loc></url>\n"
    "</urlset>\n"
)

_APP_JS = (
    'const API = "/api/items";\n'
    "export async function loadItem(id) {\n"
    "  return fetch(`/api/items/${id}?expand=1`);\n"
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
             "fields": [{"name": "items"}]},
            {"name": "Mutation", "kind": "OBJECT",
             "fields": [{"name": "updateItem"}]},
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
        "/api/headers": {"get": {}},
        "/challenge": {"get": {}},
    },
}, sort_keys=True)


class LocalWafLab:
    """Loopback WAF-like target used by the deterministic benchmark."""

    def __init__(self, seed: int = DEFAULT_SEED, host: str = "127.0.0.1",
                 port: int = 0):
        self.seed = int(seed)
        digest = hashlib.sha256(
            f"lasr-waf-lab:{self.seed}".encode("utf-8")).hexdigest()
        self.clearance_token = f"lab-{digest[:16]}"
        self.clearance_cookie = f"cf_clearance={self.clearance_token}"
        self.identity_token = f"id-{digest[16:32]}"
        self.auth_header = f"Bearer {self.identity_token}"
        self.host = host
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
                for name, value in (extra_headers or {}).items():
                    self.send_header(name, value)
                self.end_headers()
                self.wfile.write(payload)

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
                with lab._lock:
                    lab.requests.append({
                        "method": method,
                        "path": self.path,
                        "cookie": self.headers.get("Cookie", "") or "",
                        "authorization":
                            self.headers.get("Authorization", "") or "",
                    })

            def _send_challenge(self) -> None:
                body = (
                    "<!doctype html><html><head>"
                    "<title>Attention Required! | Cloudflare</title>"
                    "</head><body><h1>Attention Required! | Cloudflare</h1>"
                    "<p>challenge required</p></body></html>")
                self._send(
                    403, "text/html; charset=utf-8", body,
                    {"cf-mitigated": "challenge"})

            def _get(self, path: str) -> None:
                if path == "/ok":
                    self._json(200, {"ok": True})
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
                if path == "/challenge":
                    if self._cookie("cf_clearance") == lab.clearance_token:
                        self._json(200, {
                            "cleared": True, "route": "/challenge"})
                    else:
                        self._send_challenge()
                    return
                if path == "/api/items/limited":
                    with lab._lock:
                        limited = lab._rate_limit_remaining > 0
                        if limited:
                            lab._rate_limit_remaining -= 1
                    if limited:
                        self._json(
                            429, {"error": "rate_limited",
                                  "retry_after": int(RATE_LIMIT_RETRY_AFTER)},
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
                self._send(404, "text/plain", "not found")

            def log_message(self, *args: Any) -> None:
                pass

        self.server = ThreadingHTTPServer((host, port), Handler)
        self.port = int(self.server.server_address[1])
        self.base = f"http://{host}:{self.port}"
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


def _waf_state_recovery(root: Path, seed: int) -> tuple[bool, dict[str, Any]]:
    lab = LocalWafLab(seed=seed)
    store = EventStore(root / "waf.db")
    try:
        tools = ToolExecutor(
            store=store, run_id="waf-bench-waf",
            workspace=root / "ws-waf",
            scope=HuntScope.build(lab.base + "/"),
            pacing_guidelines=_FAST_GUIDELINES)
        actions: list[str] = []
        handoff = False
        for _ in range(3):
            result = tools.execute("http_request", {
                "method": "GET", "url": lab.base + "/challenge"},
                {"role": "worker"})
            if result.get("status") != 403:
                break
            decision = result.get("_waf") or {}
            actions.append(str(decision.get("action") or ""))
            if decision.get("should_handoff"):
                handoff = True
        host = urlsplit(lab.base).hostname or ""
        recorded = tools.waf.record_clearance(
            host,
            [{"name": "cf_clearance", "value": lab.clearance_token}],
            vendor="cloudflare", source="benchmark_handoff")
        replay = tools.execute("http_request", {
            "method": "GET", "url": lab.base + "/challenge"},
            {"role": "worker"})
        replay_waf = replay.get("_waf") or {}
        events = {event.event_type for event in store.events_by_type(
            ["waf.clearance_cached", "waf.host_state"])}
        details = {
            "rungs": actions,
            "handoff_required": handoff,
            "handoff_recorded": bool(recorded.get("recorded")),
            "clearance_cached": bool(replay_waf.get("clearance_cached")),
            "replay_status": replay.get("status"),
            "replay_state": str(replay_waf.get("state") or ""),
            "clearance_cached_event": "waf.clearance_cached" in events,
            "host_state_event": "waf.host_state" in events,
        }
        passed = (
            actions == ["reduce_rate", "tls_impersonate", "browser_handoff"]
            and handoff is True
            and details["handoff_recorded"] is True
            and details["clearance_cached"] is True
            and details["replay_status"] == 200
            and details["replay_state"] == "cleared"
            and details["clearance_cached_event"] is True
            and details["host_state_event"] is True
        )
        return passed, details
    finally:
        store.close()
        lab.close()


def _rate_limit_backoff(root: Path, seed: int) -> tuple[bool, dict[str, Any]]:
    lab = LocalWafLab(seed=seed)
    store = EventStore(root / "rate.db")
    try:
        clock_now = [1000.0]
        sleeps: list[float] = []

        def clock() -> float:
            return clock_now[0]

        def sleep(seconds: float) -> None:
            sleeps.append(round(float(seconds), 3))

        pacer = HostPacer(
            _RETRY_GUIDELINES, store=store, run_id="waf-bench-rate",
            clock=clock, sleep=sleep)
        tools = ToolExecutor(
            store=store, run_id="waf-bench-rate",
            workspace=root / "ws-rate",
            scope=HuntScope.build(lab.base + "/"),
            pacing_guidelines=_RETRY_GUIDELINES, pacer=pacer)
        result = tools.execute("http_request", {
            "method": "GET", "url": lab.base + "/api/items/limited"},
            {"role": "worker"})
        history = result.get("retry_history") or []
        first_retry = history[0] if history else {}
        retry_after = first_retry.get("retry_after_seconds")
        delay = first_retry.get("delay_seconds")
        pacing_info = result.get("pacing") or {}
        details = {
            "first_status": first_retry.get("status"),
            "final_status": result.get("status"),
            "retries": result.get("retries"),
            "retry_after_seconds": retry_after,
            "delay_seconds": delay,
            "sleep_calls": sleeps,
            "pacing_blocked": bool(pacing_info.get("blocked")),
            "pacing_current_rps": pacing_info.get("current_rps"),
        }
        passed = (
            first_retry.get("status") == 429
            and result.get("status") == 200
            and result.get("retries") == 1
            and retry_after == 2.0
            and delay == 2.0
            and sleeps == [2.0]
        )
        return passed, details
    finally:
        store.close()
        lab.close()


def _recon_surface(root: Path, seed: int) -> tuple[bool, dict[str, Any]]:
    lab = LocalWafLab(seed=seed)
    store = EventStore(root / "recon.db")
    try:
        tools = ToolExecutor(
            store=store, run_id="waf-bench-recon",
            workspace=root / "ws-recon",
            scope=HuntScope.build(lab.base + "/"),
            pacing_guidelines=_FAST_GUIDELINES)
        recon = tools.execute("recon_surface", {
            "url": lab.base + "/"}, {"role": "worker"})
        js_result = tools.execute("http_request", {
            "method": "GET", "url": lab.base + "/app.js"},
            {"role": "worker"})
        graph = project_surface(store, "waf-bench-recon")
        found = graph.endpoint_rows()
        host = urlsplit(lab.base).netloc.lower()
        expected_paths = (
            ("GET", "/admin"),
            ("GET", "/api/internal"),
            ("GET", "/api/items"),
            ("GET", "/sitemap.xml"),
            ("GET", "/api/items/1"),
            ("GET", "/api/headers"),
            ("GET", "/challenge"),
            ("GET", "/api/items/{id}"),
            ("GET", "/api/items/{param}"),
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
            "js_status": js_result.get("status"),
            "sources": sources,
        }
        passed = (
            precision == 1.0
            and recall == 1.0
            and false_positives == 0
            and false_negatives == 0
            and true_positives == len(expected)
            and js_result.get("status") == 200
            and "js" in sources
        )
        return passed, details
    finally:
        store.close()
        lab.close()


def _access_control_playbook(root: Path,
                             seed: int) -> tuple[bool, dict[str, Any]]:
    lab = LocalWafLab(seed=seed)
    store = EventStore(root / "playbook.db")
    try:
        identities = IdentityJar({
            "alice": Identity(
                name="alice",
                headers={"Authorization": lab.auth_header}),
            "bob": Identity(
                name="bob",
                headers={"Authorization": "Bearer lab-bob"}),
        })
        tools = ToolExecutor(
            store=store, run_id="waf-bench-playbook",
            workspace=root / "ws-playbook",
            scope=HuntScope.build(lab.base + "/"),
            identities=identities,
            pacing_guidelines=_FAST_GUIDELINES)
        result = tools.execute("run_playbook", {
            "name": "access-control-compare",
            "url": lab.base + "/api/items/1",
            "identity": "alice",
            "params": {"marker": "waf-bench-playbook"}},
            {"role": "worker"})
        steps = result.get("steps") or []
        anonymous_status = steps[0].get("status") if len(steps) > 0 else None
        authenticated_status = steps[1].get("status") if len(steps) > 1 else None
        diff_events = store.events_by_type("identity.diff")
        diff_different = any(
            bool(event.payload.get("different")) for event in diff_events)
        completed = store.events_by_type("playbook.completed")
        error_count = sum(1 for step in steps if step.get("error"))
        details = {
            "playbook": str(result.get("playbook") or ""),
            "steps_run": result.get("steps_run"),
            "anonymous_status": anonymous_status,
            "authenticated_status": authenticated_status,
            "identity_diff_different": diff_different,
            "completed_event": bool(completed),
            "stopped": bool(result.get("stopped")),
            "error_count": error_count,
        }
        passed = (
            details["playbook"] == "access-control-compare"
            and details["steps_run"] == 3
            and anonymous_status == 401
            and authenticated_status == 200
            and diff_different is True
            and details["completed_event"] is True
            and details["stopped"] is False
            and error_count == 0
        )
        return passed, details
    finally:
        store.close()
        lab.close()


_SCENARIOS = (
    ("waf_state_recovery", _waf_state_recovery),
    ("rate_limit_backoff", _rate_limit_backoff),
    ("recon_surface", _recon_surface),
    ("access_control_playbook", _access_control_playbook),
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
