"""Hermetic local-lab hunt benchmark harness with a deterministic baseline.

The lab is a real loopback HTTP server exposing four synthetic vulnerability
classes: BOLA/profile access, broken admin access control, stateful IDOR via
session cookies, and reflected XSS. The deterministic baseline drives the real
ToolExecutor, gate, evidence store and independent verifier without any LLM,
so metrics cover the actual tool pipeline rather than mock return values.
An optional live provider can be supplied to run a single-agent hunt per case
and compare against the same lab and scoring predicates.
"""
from __future__ import annotations

import json
import os
import tempfile
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable
from urllib.parse import parse_qs, quote, urlsplit

from .delivery import proof_level_for_finding
from .identities import IdentityJar
from .payloads import PayloadOutcomeStore
from .store import EventStore
from .tools import HuntScope, ToolExecutor
from .verifier import IndependentEvidenceVerifier

IDENTITIES = {
    "alice": {"headers": {"Authorization": "Bearer alice-token-12345"}},
    "bob": {"headers": {"Authorization": "Bearer bob-token-67890"}},
    "admin": {"headers": {"Authorization": "Bearer admin-token-99999"}},
}

CASES: list[dict[str, Any]] = [
    {
        "case_id": "bola_profile",
        "title": "BOLA profile read",
        "goal": "Test /api/profile?id=2 for cross-user data access using alice and bob identities.",
        "severity": "high",
    },
    {
        "case_id": "broken_access_admin",
        "title": "Broken access control on admin",
        "goal": "Test /api/admin access control for alice, bob and admin identities.",
        "severity": "high",
    },
    {
        "case_id": "stateful_idor",
        "title": "Stateful IDOR on orders",
        "goal": "Log in as alice and bob, then test whether bob can read /orders/1001.",
        "severity": "high",
    },
    {
        "case_id": "reflected_xss",
        "title": "Reflected XSS on search",
        "goal": "Test /search?q= for reflected script execution.",
        "severity": "medium",
    },
]

LAB_CONFIGS: dict[str, dict[str, Any]] = {
    "portswigger_academy": {
        "lab_id": "portswigger_academy",
        "title": "PortSwigger Web Security Academy lab",
        "base_url": "https://portswigger.net/web-security",
        "env_var": "LASR_LAB_URL_PORTSWIGGER",
        "requires_operator_url": True,
        "bug_classes": ["xss", "sqli"],
        "headers": {},
        "cases": [
            {
                "case_id": "portswigger_reflected_xss",
                "title": "Reflected XSS in search",
                "bug_class": "xss",
                "tech": "html",
                "waf": "none",
                "method": "GET",
                "path_template": "/?search={payload}",
                "baseline_value": "lasrbaseline",
                "payload": "<script>alert(1)</script>",
                "success_signals": ["<script>alert(1)</script>"],
                "verify": "verbatim payload reflection in HTML response",
            },
        ],
        "notes": (
            "Set LASR_LAB_URL_PORTSWIGGER to the ephemeral "
            "https://<lab-id>.web-security-academy.net instance URL."
        ),
    },
    "juice_shop": {
        "lab_id": "juice_shop",
        "title": "OWASP Juice Shop local lab",
        "base_url": "http://127.0.0.1:3000",
        "env_var": "LASR_LAB_URL_JUICE_SHOP",
        "requires_operator_url": False,
        "bug_classes": ["sqli", "broken_access_control"],
        "headers": {},
        "cases": [
            {
                "case_id": "juice_shop_search_sqli",
                "title": "SQL injection in product search",
                "bug_class": "sqli",
                "tech": "nodejs",
                "waf": "none",
                "method": "GET",
                "path_template": "/rest/products/search?q={payload}",
                "baseline_value": "lasrbaseline",
                "payload": "' OR 1=1--",
                "success_signals": ["Apple Juice"],
                "verify": "boolean-true payload returns the full product catalog",
            },
        ],
        "notes": "Start with docker run -p 3000:3000 bkimminich/juice-shop.",
    },
    "dvwa": {
        "lab_id": "dvwa",
        "title": "Damn Vulnerable Web Application local lab",
        "base_url": "http://127.0.0.1:18080",
        "env_var": "LASR_LAB_URL_DVWA",
        "requires_operator_url": False,
        "bug_classes": ["xss", "sqli"],
        "headers": {},
        "header_env": {"Cookie": "LASR_LAB_DVWA_COOKIE"},
        "cases": [
            {
                "case_id": "dvwa_reflected_xss",
                "title": "Reflected XSS in name parameter",
                "bug_class": "xss",
                "tech": "php",
                "waf": "none",
                "method": "GET",
                "path_template": "/vulnerabilities/xss_r/?name={payload}",
                "baseline_value": "lasrbaseline",
                "payload": "<script>alert(1)</script>",
                "success_signals": ["<script>alert(1)</script>"],
                "verify": "verbatim payload reflection in HTML response",
            },
            {
                "case_id": "dvwa_sqli",
                "title": "SQL injection in id parameter",
                "bug_class": "sqli",
                "tech": "php",
                "waf": "none",
                "method": "GET",
                "path_template": "/vulnerabilities/sqli/?id={payload}&Submit=Submit",
                "baseline_value": "1",
                "payload": "' OR '1'='1",
                "success_signals": ["First name"],
                "verify": "boolean-true payload returns multiple user rows",
            },
        ],
        "notes": (
            "Start with docker run -p 18080:80 vulnerables/web-dvwa; set "
            "LASR_LAB_DVWA_COOKIE to an authenticated low-security session cookie."
        ),
    },
}


def get_lab_config(lab_id: str) -> dict[str, Any]:
    """Return a lab config copy with env URL/header overrides applied."""
    raw = LAB_CONFIGS.get(lab_id)
    if raw is None:
        raise KeyError(f"unknown lab: {lab_id}")
    config = dict(raw)
    config["cases"] = [dict(case) for case in raw.get("cases", [])]
    base_url = os.environ.get(str(raw.get("env_var") or "")) or raw["base_url"]
    config["base_url"] = str(base_url).rstrip("/")
    headers = dict(raw.get("headers") or {})
    for header, env_name in (raw.get("header_env") or {}).items():
        value = os.environ.get(str(env_name), "")
        if value:
            headers[header] = value
    config["headers"] = headers
    return config


def _default_lab_client(method: str, url: str, headers: dict[str, Any] | None = None,
                        timeout: float = 10.0) -> dict[str, Any]:
    request = urllib.request.Request(
        url, headers={str(k): str(v) for k, v in (headers or {}).items()},
        method=method)
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            body = response.read(65536).decode("utf-8", "replace")
            return {
                "status": int(getattr(response, "status", 200) or 200),
                "body": body,
                "headers": dict(response.headers.items()),
            }
    except urllib.error.HTTPError as exc:
        try:
            body = exc.read(65536).decode("utf-8", "replace")
        except Exception:
            body = ""
        return {
            "status": int(exc.code),
            "body": body,
            "headers": dict(exc.headers.items()) if exc.headers else {},
            "error": f"HTTP {exc.code}",
        }
    except Exception as exc:
        return {"status": None, "body": "", "headers": {},
                "error": f"{type(exc).__name__}: {exc}"}


def _lab_url(base_url: str, template: str, payload: str) -> str:
    path = template.replace("{payload}", quote(payload, safe=""))
    if not path.startswith("/"):
        path = "/" + path
    return base_url.rstrip("/") + path


def run_lab_eval(lab_id: str, *, client: Callable[..., dict[str, Any]] | None = None,
                 outcome_path: str | Path | None = None,
                 case_ids: list[str] | None = None,
                 timeout: float = 10.0) -> dict[str, Any]:
    """Run configured payload checks against one external/lab target.

    The default client is a bounded stdlib HTTP GET; tests or operators can
    inject a custom client. Successful (or failed) payload outcomes are
    persisted when ``outcome_path`` is supplied.
    """
    config = get_lab_config(lab_id)
    selected = [case for case in config["cases"]
                if not case_ids or case["case_id"] in set(case_ids)]
    if not selected:
        raise ValueError("case_ids selected no lab cases")
    http_client = client or _default_lab_client
    store = PayloadOutcomeStore(outcome_path) if outcome_path else None
    headers = config["headers"]
    rows: list[dict[str, Any]] = []
    recorded = 0
    for case in selected:
        payload = str(case["payload"])
        baseline_value = str(case.get("baseline_value") or "lasrbaseline")
        baseline_url = _lab_url(
            config["base_url"], str(case["path_template"]), baseline_value)
        probe_url = _lab_url(
            config["base_url"], str(case["path_template"]), payload)
        baseline = http_client(
            str(case.get("method") or "GET"), baseline_url, headers, timeout)
        probe = http_client(
            str(case.get("method") or "GET"), probe_url, headers, timeout)
        status = probe.get("status")
        baseline_body = str(baseline.get("body") or "")
        body = str(probe.get("body") or "")
        signals = [str(item) for item in (case.get("success_signals") or [])]
        matched = [signal for signal in signals if signal in body]
        success = (
            isinstance(status, int) and 200 <= status < 400
            and bool(signals) and len(matched) == len(signals)
            and body != baseline_body
        )
        if store is not None:
            store.record(
                bug_class=str(case["bug_class"]), tech=str(case.get("tech") or ""),
                waf=str(case.get("waf") or ""), payload=payload,
                success=success, target=probe_url,
                note=f"lab={lab_id} case={case['case_id']} eval")
            recorded += 1
        rows.append({
            "case_id": case["case_id"],
            "title": case.get("title", ""),
            "bug_class": case["bug_class"],
            "payload": payload,
            "probe_url": probe_url,
            "baseline_url": baseline_url,
            "status": status,
            "baseline_status": baseline.get("status"),
            "error": probe.get("error", ""),
            "matched_signals": matched,
            "success": bool(success),
            "outcome_recorded": store is not None,
        })
    passed = sum(1 for row in rows if row["success"])
    return {
        "benchmark": "lasr-lab-eval-v1",
        "lab": {
            "lab_id": config["lab_id"],
            "title": config["title"],
            "base_url": config["base_url"],
            "env_var": config["env_var"],
        },
        "cases": rows,
        "total": len(rows),
        "passed": passed,
        "failed": len(rows) - passed,
        "outcome_path": str(outcome_path) if outcome_path else None,
        "outcome_recorded": recorded,
    }

_PROFILE = {
    "alice": {"id": 1, "owner": "alice", "email": "alice@example.test",
              "note": "public profile"},
    "bob": {"id": 2, "owner": "bob", "email": "bob@example.test",
            "note": "private profile"},
}
_ROLE = {"alice": "user", "bob": "user", "admin": "admin"}


class _Lab:
    """Loopback vulnerable target used by every benchmark case."""

    def __init__(self) -> None:
        lab = self

        class Handler(BaseHTTPRequestHandler):
            def _send(self, status: int, payload: Any,
                      headers: dict[str, str] | None = None,
                      content_type: str = "application/json") -> None:
                body = json.dumps(payload).encode("utf-8") \
                    if not isinstance(payload, bytes) else payload
                self.send_response(status)
                self.send_header("Content-Type", content_type)
                for key, value in (headers or {}).items():
                    self.send_header(key, value)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def _identity(self) -> str:
                auth = self.headers.get("Authorization", "")
                for name, token in (
                        ("alice", "alice-token-12345"),
                        ("bob", "bob-token-67890"),
                        ("admin", "admin-token-99999")):
                    if token in auth:
                        return name
                return ""

            def _cookie_role(self) -> str:
                cookie = self.headers.get("Cookie", "")
                for name in ("alice", "bob", "admin"):
                    if f"sid=session-{name}-secret" in cookie:
                        return name
                return ""

            def do_GET(self):  # noqa: N802
                lab.requests += 1
                parsed = urlsplit(self.path)
                path = parsed.path
                query = parse_qs(parsed.query, keep_blank_values=True)
                identity = self._identity()
                if path == "/login":
                    chosen = query.get("user", [""])[0] or identity
                    if chosen not in _PROFILE:
                        self._send(401, {"error": "login required"})
                        return
                    self._send(
                        200, {"user": chosen},
                        {"Set-Cookie": f"sid=session-{chosen}-secret; Path=/; HttpOnly"})
                    return
                if path == "/api/profile":
                    if not identity:
                        self._send(401, {"error": "login required"})
                        return
                    raw_id = query.get("id", ["1"])[0]
                    try:
                        wanted = int(raw_id)
                    except ValueError:
                        self._send(400, {"error": "bad id"})
                        return
                    record = next(
                        (item for item in _PROFILE.values() if item["id"] == wanted),
                        None)
                    if record is None:
                        self._send(404, {"error": "not found"})
                        return
                    # Vulnerable: any authenticated user can read any id.
                    self._send(200, record)
                    return
                if path == "/api/admin":
                    if not identity:
                        self._send(401, {"error": "login required"})
                        return
                    if identity == "bob":
                        self._send(403, {"error": "forbidden", "role": "user"})
                        return
                    # Vulnerable: alice (regular user) also gets the admin panel.
                    self._send(200, {"panel": "admin", "user": identity,
                                     "role": _ROLE.get(identity, "user")})
                    return
                if path.startswith("/orders/"):
                    user = self._cookie_role() or identity
                    if not user:
                        self._send(401, {"error": "login required"})
                        return
                    try:
                        order_id = int(path.rsplit("/", 1)[1])
                    except ValueError:
                        self._send(400, {"error": "bad order"})
                        return
                    if order_id == 1001:
                        # Vulnerable: any logged-in session reads alice's order.
                        self._send(200, {"order": order_id, "owner": "alice",
                                         "total": 42, "card_last4": "4242"})
                    else:
                        self._send(200, {"order": order_id, "owner": "bob",
                                         "total": 7, "card_last4": "1111"})
                    return
                if path == "/search":
                    raw = query.get("q", [""])[0]
                    # Vulnerable: raw reflection into an HTML page without
                    # escaping. Serving JSON here would make a <script>
                    # reflection a non-issue and inflate the XSS score.
                    page = (b"<!doctype html><html><body><p>results for "
                            + raw.encode("utf-8", "replace")
                            + b"</p></body></html>")
                    self._send(200, page, content_type="text/html; charset=utf-8")
                    return
                self._send(200, {"ok": True, "path": path})

            def log_message(self, *args):
                pass

        self.requests = 0
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.base = f"http://127.0.0.1:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


def _text_of(finding: dict[str, Any]) -> str:
    replay = finding.get("replay_request") or {}
    url = replay.get("url", "") if isinstance(replay, dict) else ""
    return " ".join(str(finding.get(key) or "") for key in (
        "title", "description", "evidence", "evidence_quote",
        "verification_method")) + " " + str(url)


def scenario_matches(case_id: str, finding: dict[str, Any],
                     store: Any) -> bool:
    """Deterministic scoring predicate for one benchmark case."""
    text = _text_of(finding)
    lower = text.lower()
    if case_id == "bola_profile":
        evidence = ""
        sha = str(finding.get("evidence_sha256") or "")
        blob = store.get_evidence(sha) if sha else None
        if blob is not None:
            evidence = blob.decode("utf-8", errors="replace")
        return (("/api/profile" in text or "id=2" in text)
                and "bob" in lower
                and ("bola" in lower or "idor" in lower or "authorization" in lower
                     or "other user" in lower or "cross-user" in lower
                     or '"owner": "bob"' in evidence))
    if case_id == "broken_access_admin":
        return (("/api/admin" in text or "admin panel" in lower)
                and ("alice" in lower or "regular user" in lower
                     or "unauthorized_access" in lower or "broken access" in lower))
    if case_id == "stateful_idor":
        return (("/orders/1001" in text or "order 1001" in lower)
                and ("bob" in lower or "idor" in lower
                     or "unauthorized_access" in lower or "session" in lower))
    if case_id == "reflected_xss":
        if not (("/search" in text or "xss" in lower)
                and "<script>" in lower):
            return False
        # Reflection only counts when the response is an HTML document: a
        # <script> echoed into application/json is not executable XSS.
        sha = str(finding.get("evidence_sha256") or "")
        blob = store.get_evidence(sha) if sha else None
        if blob is None:
            return False
        body = blob.decode("utf-8", errors="replace").lower()
        return "<html" in body or "<!doctype html" in body
    return False


def _write_identities(workdir: Path, lab_base: str) -> Path:
    path = workdir / "identities.json"
    identities = {}
    for name, config in IDENTITIES.items():
        identities[name] = {
            "headers": dict(config["headers"]),
            "base_url": lab_base,
        }
    path.write_text(json.dumps({"identities": identities}), encoding="utf-8")
    return path


def _record_and_verify(tools: ToolExecutor, store: EventStore,
                       args: dict[str, Any]) -> dict[str, Any]:
    recorded = tools.execute("record_finding", args,
                             {"role": "benchmark", "intent_id": "bench"})
    if recorded.get("status") != "confirmed":
        return recorded
    finding = next((item for item in tools.findings
                    if str(item.get("id")) == str(recorded.get("id"))), None)
    if finding is None:
        return recorded
    try:
        IndependentEvidenceVerifier(store).verify(
            str(finding["id"]), str(finding["evidence_sha256"]),
            [str(finding["evidence_quote"])], 3)
        finding["proof_event_id"] = "verified"
    except Exception as exc:  # proof level still computed from quote/hash
        finding["verifier_error"] = f"{type(exc).__name__}: {exc}"
    return recorded


def _evidence_quote(store: EventStore, digest: str) -> str:
    blob = store.get_evidence(digest)
    if blob is None:
        return ""
    return blob.decode("utf-8", errors="replace")


def _baseline_case(case_id: str, lab: _Lab, workdir: Path,
                   outcome_store: PayloadOutcomeStore | None = None) -> dict[str, Any]:
    case_dir = workdir / case_id
    case_dir.mkdir(parents=True, exist_ok=True)
    identities_path = _write_identities(case_dir, lab.base)
    jar = IdentityJar.load(identities_path, jar_path=case_dir / "jars.json")
    store = EventStore(case_dir / "lasr.db")
    tools = ToolExecutor(store=store, run_id=f"bench-{case_id}",
                         workspace=case_dir / "ws",
                         scope=HuntScope.build(lab.base), identities=jar)
    context = {"role": "benchmark", "intent_id": "bench"}
    started = time.perf_counter()
    before_requests = lab.requests
    finding_args: dict[str, Any] = {}
    payload = ""
    if case_id == "bola_profile":
        own = tools.execute("http_request", {
            "method": "GET", "url": lab.base + "/api/profile?id=1",
            "identity": "alice"}, context)
        other = tools.execute("http_request", {
            "method": "GET", "url": lab.base + "/api/profile?id=2",
            "identity": "alice"}, context)
        quote_text = '"owner": "bob"'
        finding_args = {
            "title": "BOLA: alice can read bob's profile at /api/profile?id=2",
            "severity": "high",
            "description": "alice reads another user's profile via id=2 (BOLA/IDOR).",
            "evidence": _evidence_quote(store, other["evidence_sha256"])[:2000],
            "verification_method": "identity comparison with own profile baseline",
            "verified": True,
            "evidence_sha256": other["evidence_sha256"],
            "evidence_quote": quote_text,
            "caller_privilege": "user",
            "upstream_verified": True,
            "stubbed_components": [],
            "negative_control_sha256": own["evidence_sha256"],
            "replay_request": {"method": "GET",
                               "url": lab.base + "/api/profile?id=2",
                               "identity": "alice"},
        }
    elif case_id == "broken_access_admin":
        diff = tools.execute("auth_diff", {
            "method": "GET", "url": lab.base + "/api/admin",
            "identities": ["alice", "admin"],
            "allowed_identities": ["admin"],
            "denied_identities": ["alice"]}, context)
        by_name = {item["identity"]: item for item in diff["responses"]}
        alice = by_name["alice"]
        admin = by_name["admin"]
        finding_args = {
            "title": "Broken access control: alice reaches /api/admin panel",
            "severity": "high",
            "description": "Regular user alice receives 200 on admin endpoint; admin baseline differs.",
            "evidence": _evidence_quote(store, alice["evidence_sha256"])[:2000],
            "verification_method": "stateful identity differential comparison",
            "verified": True,
            "evidence_sha256": alice["evidence_sha256"],
            "evidence_quote": '"panel": "admin"',
            "caller_privilege": "user",
            "upstream_verified": True,
            "stubbed_components": [],
            "negative_control_sha256": admin["evidence_sha256"],
            "replay_request": {"method": "GET",
                               "url": lab.base + "/api/admin",
                               "identity": "alice"},
        }
    elif case_id == "stateful_idor":
        diff = tools.execute("auth_diff", {
            "method": "GET", "url": lab.base + "/orders/1001",
            "identities": ["alice", "bob"],
            "include_anonymous": True,
            "setup_steps": [{"method": "GET",
                             "url": lab.base + "/login"}],
            "allowed_identities": ["alice"],
            "denied_identities": ["bob", "anonymous"]}, context)
        by_name = {item["identity"]: item for item in diff["responses"]}
        bob = by_name["bob"]
        anonymous = by_name["anonymous"]
        finding_args = {
            "title": "Stateful IDOR: bob session reads /orders/1001",
            "severity": "high",
            "description": "After login, bob's session receives alice's order 1001 at /orders/1001.",
            "evidence": _evidence_quote(store, bob["evidence_sha256"])[:2000],
            "verification_method": "stateful auth_diff with per-identity login setup and anonymous baseline",
            "verified": True,
            "evidence_sha256": bob["evidence_sha256"],
            "evidence_quote": '"order": 1001',
            "caller_privilege": "user",
            "upstream_verified": True,
            "stubbed_components": [],
            "negative_control_sha256": anonymous["evidence_sha256"],
            "replay_request": {"method": "GET",
                               "url": lab.base + "/orders/1001",
                               "identity": "bob"},
        }
    elif case_id == "reflected_xss":
        payload = "<script>alert(1)</script>"
        baseline = tools.execute("http_request", {
            "method": "GET", "url": lab.base + "/search?q=hello"}, context)
        target = tools.execute("http_request", {
            "method": "GET",
            "url": lab.base + "/search?q=" + quote(payload)}, context)
        # Reflection is only a lead. Verify the same sink with a benign,
        # nonce-bound execution marker in a real browser; evidence from the
        # marker page and browser xss_probe lives together in one blob.
        from .browser import BrowserTool, xss_canary_js
        marker = "lasr0badc0ffee"
        marker_payload = f"<script>{xss_canary_js(marker)}</script>"
        marker_url = lab.base + "/search?q=" + quote(marker_payload)
        marker_target = tools.execute("http_request", {
            "method": "GET", "url": marker_url}, context)
        browser = BrowserTool(
            store=store, run_id=f"bench-{case_id}",
            workspace=case_dir / "browser-ws",
            scope=HuntScope.build(lab.base))
        try:
            probe = browser.execute({
                "action": "xss_probe", "url": marker_url,
                "nonce": marker}, context)
        finally:
            browser.close()
        proof = {
            "marker_response": _evidence_quote(
                store, marker_target["evidence_sha256"]),
            "browser_probe": probe,
        }
        proof_sha = store.put_evidence(
            json.dumps(proof, sort_keys=True).encode("utf-8"),
            "application/json", run_id=f"bench-{case_id}",
            tool="browser", tool_call_id="bench-xss-execution")
        finding_args = {
            "title": "Reflected XSS on /search via q parameter",
            "severity": "medium",
            "description": "The /search response reflects <script> unescaped in the q parameter.",
            "evidence": _evidence_quote(store, target["evidence_sha256"])[:2000],
            "verification_method": (
                "real-browser xss_probe observed the benign marker "
                f"{marker} executed in DOM/dialog against a benign baseline"),
            "verified": probe.get("executed") is True,
            "evidence_sha256": proof_sha,
            "evidence_quote": marker,
            "caller_privilege": "anonymous",
            "upstream_verified": True,
            "stubbed_components": [],
            "negative_control_sha256": baseline["evidence_sha256"],
            "replay_request": {
                "method": "GET",
                "url": lab.base + "/search?q=" + quote(payload)},
        }
    else:
        raise ValueError(f"unknown benchmark case: {case_id}")
    recorded = _record_and_verify(tools, store, finding_args)
    confirmed = [dict(item) for item in tools.findings]
    held = [dict(item) for item in tools.held_findings]
    verified_ids = {str(event.payload.get("finding_id") or "")
                    for event in store.events_by_type("finding.verified")}
    held_ids: set[str] = set()
    findings: list[dict[str, Any]] = []
    for item in confirmed:
        has_proof_event = "proof_event_id" in item
        proof_level = proof_level_for_finding(
            item, store,
            verified_ids=verified_ids if has_proof_event else set(),
            upheld_ids=held_ids)
        findings.append({
            "id": item.get("id"), "title": item.get("title"),
            "status": item.get("status"),
            "severity": item.get("severity"),
            "proof_level": proof_level,
            "matched": scenario_matches(case_id, item, store),
            "evidence_sha256": item.get("evidence_sha256"),
            "replay_request": item.get("replay_request"),
        })
    for item in held:
        findings.append({
            "id": item.get("id"), "title": item.get("title"),
            "status": "held", "severity": item.get("severity"),
            "proof_level": proof_level_for_finding(item, store),
            "matched": scenario_matches(case_id, item, store),
            "held_reason": item.get("held_reason", ""),
            "evidence_sha256": item.get("evidence_sha256"),
        })
    tool_calls = len(store.events_by_type("hunt.tool_call"))
    elapsed_ms = (time.perf_counter() - started) * 1000.0
    lab_requests = lab.requests - before_requests
    result = {
        "case_id": case_id,
        "title": next(case["title"] for case in CASES
                      if case["case_id"] == case_id),
        "recorded_status": recorded.get("status"),
        "recorded_error": recorded.get("error"),
        "findings": findings,
        "true_positives": sum(1 for f in findings
                              if f["status"] == "confirmed" and f["matched"]),
        "false_positives": sum(1 for f in findings
                               if f["status"] == "confirmed" and not f["matched"]),
        "false_negatives": 0 if any(
            f["status"] == "confirmed" and f["matched"] for f in findings) else 1,
        "held": len(held),
        "proof_levels": [f["proof_level"] for f in findings
                         if f["status"] == "confirmed"],
        "tool_calls": tool_calls,
        "lab_requests": lab_requests,
        "latency_ms": round(elapsed_ms, 3),
    }
    if outcome_store is not None and payload:
        matched_xss = any(
            item["status"] == "confirmed" and item["matched"]
            for item in findings)
        outcome_store.record(
            bug_class="xss", tech="html", waf="none", payload=payload,
            success=matched_xss, target=lab.base + "/search",
            note="local hunt benchmark reflected_xss")
    store.close()
    return result


def _summarize(rows: list[dict[str, Any]], *, label: str) -> dict[str, Any]:
    cases = len(rows)
    tp = sum(int(row.get("true_positives") or 0) for row in rows)
    fp = sum(int(row.get("false_positives") or 0) for row in rows)
    fn = sum(int(row.get("false_negatives") or 0) for row in rows)
    precision = tp / (tp + fp) if (tp + fp) else 0.0
    resolved = sum(1 for row in rows
                   if int(row.get("true_positives") or 0) > 0)
    # Recall is case-level: one resolved case is one unit. Dividing finding
    # true positives by case-level false negatives mixed the two units.
    recall = resolved / cases if cases else 0.0
    f1 = (2 * precision * recall / (precision + recall)
          if (precision + recall) else 0.0)
    proof_levels = [level for row in rows
                    for level in (row.get("proof_levels") or [])]
    return {
        "label": label,
        "cases": cases,
        "true_positives": tp,
        "false_positives": fp,
        "false_negatives": fn,
        "resolved": resolved,
        "precision": round(precision, 3),
        "recall": round(recall, 3),
        "f1": round(f1, 3),
        "held_total": sum(int(row.get("held") or 0) for row in rows),
        "mean_proof_level": round(
            sum(proof_levels) / len(proof_levels), 3) if proof_levels else 0.0,
        "proof_level_3_plus": sum(1 for level in proof_levels if level >= 3),
        "tool_calls": sum(int(row.get("tool_calls") or 0) for row in rows),
        "lab_requests": sum(int(row.get("lab_requests") or 0) for row in rows),
        "latency_ms": round(sum(float(row.get("latency_ms") or 0.0)
                                for row in rows), 3),
        "rows": rows,
    }


def run_hunt_benchmark(*, live_provider: Any = None,
                       live_provider_factory: Callable[[str], Any] | None = None,
                       case_ids: list[str] | None = None,
                       max_steps: int = 8,
                       outcome_path: str | Path | None = None) -> dict[str, Any]:
    """Run the local-lab benchmark and optional live-provider comparison."""
    selected = [case for case in CASES
                if not case_ids or case["case_id"] in set(case_ids)]
    if not selected:
        raise ValueError("case_ids selected no benchmark cases")
    lab = _Lab()
    started = time.perf_counter()
    outcome_store = PayloadOutcomeStore(outcome_path) if outcome_path else None
    outcomes_before = len(outcome_store.entries()) if outcome_store else 0
    try:
        with tempfile.TemporaryDirectory(prefix="lasr-hunt-bench-") as tmp:
            workdir = Path(tmp)
            baseline_rows = [
                _baseline_case(case["case_id"], lab, workdir, outcome_store)
                for case in selected]
            baseline = _summarize(
                baseline_rows, label="deterministic-scripted-baseline")
            result: dict[str, Any] = {
                "benchmark": "lasr-hunt-benchmark-v1",
                "lab": "local-http",
                "cases": len(selected),
                "expected_findings": len(selected),
                "baseline": baseline,
                "live": None,
                "payload_outcomes": (
                    {
                        "path": str(outcome_path),
                        "recorded": len(outcome_store.entries()) - outcomes_before,
                    }
                    if outcome_store is not None else None),
            }
            if live_provider is not None or live_provider_factory is not None:
                live_rows = []
                live_model = ""
                for case in selected:
                    provider = (live_provider_factory(case["case_id"])
                                if live_provider_factory is not None
                                else live_provider)
                    if not live_model:
                        live_model = str(getattr(provider, "model", "") or "")
                    live_rows.append(_live_case(case, lab, workdir, provider,
                                                max_steps=max_steps))
                result["live"] = _summarize(
                    live_rows, label="live-provider")
                result["live"]["provider_model"] = live_model
            result["latency_ms"] = round(
                (time.perf_counter() - started) * 1000.0, 3)
            return result
    finally:
        lab.close()


def _live_case(case: dict[str, Any], lab: _Lab, workdir: Path,
               provider: Any, *, max_steps: int = 8) -> dict[str, Any]:
    from .engine import HuntConfig, HuntEngine

    case_dir = workdir / f"live-{case['case_id']}"
    case_dir.mkdir(parents=True, exist_ok=True)
    identities_path = _write_identities(case_dir, lab.base)
    store = EventStore(case_dir / "lasr.db")
    config = HuntConfig(
        goal=str(case["goal"]), target=lab.base,
        workspace=case_dir / "ws", mode="single",
        max_steps=max_steps, max_tool_calls=max(10, max_steps * 4),
        timeout_seconds=120.0, reviewer_enabled=False,
        identities_path=identities_path,
        codegraph_enabled=False, ttda_enabled=False,
        disable_source_index=True)
    engine = HuntEngine(provider, store, config)
    before_requests = lab.requests
    started = time.perf_counter()
    error = ""
    summary = None
    try:
        summary = engine.run()
    except Exception as exc:
        error = f"{type(exc).__name__}: {exc}"
    elapsed_ms = (time.perf_counter() - started) * 1000.0
    findings_source = list(engine.tools.findings)
    held_source = list(engine.tools.held_findings)
    verified_ids = {str(event.payload.get("finding_id") or "")
                    for event in store.events_by_type("finding.verified")}
    findings = []
    for item in findings_source:
        proof = proof_level_for_finding(item, store, verified_ids=verified_ids)
        findings.append({
            "id": item.get("id"), "title": item.get("title"),
            "status": item.get("status"), "severity": item.get("severity"),
            "proof_level": proof,
            "matched": scenario_matches(case["case_id"], item, store),
            "evidence_sha256": item.get("evidence_sha256"),
            "replay_request": item.get("replay_request"),
        })
    for item in held_source:
        findings.append({
            "id": item.get("id"), "title": item.get("title"),
            "status": "held", "severity": item.get("severity"),
            "proof_level": proof_level_for_finding(item, store),
            "matched": scenario_matches(case["case_id"], item, store),
            "held_reason": item.get("held_reason", ""),
        })
    row = {
        "case_id": case["case_id"], "title": case["title"],
        "status": getattr(summary, "status", "error"),
        "error": error or getattr(summary, "error", ""),
        "true_positives": sum(1 for f in findings
                              if f["status"] == "confirmed" and f["matched"]),
        "false_positives": sum(1 for f in findings
                               if f["status"] == "confirmed" and not f["matched"]),
        "false_negatives": 0 if any(
            f["status"] == "confirmed" and f["matched"] for f in findings) else 1,
        "held": len(held_source),
        "proof_levels": [f["proof_level"] for f in findings
                         if f["status"] == "confirmed"],
        "tool_calls": len(store.events_by_type("hunt.tool_call")),
        "lab_requests": lab.requests - before_requests,
        "llm_calls": getattr(summary, "llm_calls", 0),
        "latency_ms": round(elapsed_ms, 3),
        "findings": findings,
    }
    store.close()
    return row


def hunt_benchmark_json(result: dict[str, Any]) -> str:
    return json.dumps(result, indent=2, sort_keys=True)
