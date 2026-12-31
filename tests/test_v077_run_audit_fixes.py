"""Regression tests for all run-audit fixes (P0/P1 bugs, auth_hosts, DB compaction)."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

from lasr.browser import BrowserTool
from lasr.cli import build_parser
from lasr.finding_policy import validate_finding_controls
from lasr.harness import HarnessAdapter
from lasr.harness_mcp import HarnessMCPServer
from lasr.poc_packager import package_triager_submission
from lasr.redaction import finalize_report_draft, redact_text_for_model
from lasr.store import EventStore, compact_store_noise
from lasr.tools_base import HuntScope
from lasr.triage_gate import evaluate_finding_triage


class _StubBrowserBackend:
    def __init__(self) -> None:
        self.visited: list[str] = []
        self._current = "about:blank"
        self._network_queue: list[dict[str, Any]] = []
        self.raise_on_click = False

    def start(self, scope: Any, identify: Any, workspace: Any = None) -> None:
        return None

    def new_page(self, worker_key: str, actor: str = "default") -> dict[str, Any]:
        return {"worker": worker_key, "actor": actor}

    def close_page(self, page: Any) -> None:
        return None

    def page_alive(self, page: Any) -> bool:
        return True

    def goto(self, page: Any, url: str, **_kwargs: Any) -> dict[str, Any]:
        self.visited.append(url)
        self._current = url
        return {"url": url, "status": 200, "title": "Loaded"}

    def click(self, page: Any, selector: str, **_kwargs: Any) -> dict[str, Any]:
        if self.raise_on_click:
            raise TimeoutError(f"Timeout 30000ms waiting for selector {selector}")
        return {"url": self._current}

    def eval(self, page: Any, js: str) -> Any:
        return f"ran:{js}"

    def current_url(self, page: Any) -> str:
        return self._current

    def title(self, page: Any) -> str:
        return "Loaded"

    def drain_network(self, page: Any = None) -> list[dict[str, Any]]:
        out = list(self._network_queue)
        self._network_queue.clear()
        return out

    def drain_page_events(self, page: Any = None) -> list[dict[str, Any]]:
        return []

    def close(self) -> None:
        return None


def test_finding_policy_word_boundary_no_rce_false_positive() -> None:
    non_injection = {
        "title": "Cross-resource access policy issue",
        "description": "Enforce source validation for e-commerce resource endpoints.",
        "caller_privilege": "anonymous",
        "upstream_verified": True,
        "evidence_sha256": "a" * 64,
        "negative_control_sha256": "b" * 64,
    }
    assert validate_finding_controls(non_injection) == []

    real_xss = {**non_injection, "title": "Reflected XSS in search parameter"}
    reasons = validate_finding_controls(real_xss)
    assert any("benign-marker" in r for r in reasons)

    # Server-side SQLi is not gated on a browser DOM/dialog marker.
    sqli = {**non_injection, "title": "SQL injection in /api/items"}
    assert validate_finding_controls(sqli) == []


def test_triage_gate_flags_browser_rejected_cors_wildcard() -> None:
    finding = {
        "title": "Unauthenticated API exposes data with CORS wildcard",
        "description": (
            "Endpoint sends access-control-allow-origin: * with "
            "access-control-allow-credentials: true."
        ),
        "status": "confirmed",
        "evidence_sha256": "a" * 64,
        "negative_control_sha256": "b" * 64,
    }
    ev = evaluate_finding_triage(finding)
    assert "noise_cors_wildcard" in ev["failed_gates"]
    assert ev["verdict"] != "pass"
    assert ev["score"] < 100

    # Reflected origin with verified authenticated exfiltration remains exempt.
    real_cors = {
        "title": "CORS reflects arbitrary origin with credentials",
        "description": (
            "API reflects arbitrary origin and allows authenticated account "
            "exfiltration across users (ACAO: * fallback absent)."
        ),
        "status": "confirmed",
        "evidence_sha256": "a" * 64,
        "negative_control_sha256": "b" * 64,
    }
    ev_real = evaluate_finding_triage(real_cors)
    assert "noise_cors_wildcard" not in ev_real["failed_gates"]


def test_poc_packager_renders_actual_triage_verdict_and_non_duplicate_impact(
    tmp_path: Path,
) -> None:
    store = EventStore(tmp_path / "poc.db")
    try:
        ev_blob = json.dumps({
            "request_url": "https://app.example.test/api/data",
            "method": "GET",
            "status": 200,
            "identity_label": "anonymous",
            "request_headers": {},
            "response_headers": {
                "access-control-allow-origin": "*",
                "access-control-allow-credentials": "true",
            },
            "body": '{"ok":true}',
        }).encode("utf-8")
        neg_blob = json.dumps({
            "request_url": "https://app.example.test/api/missing",
            "method": "GET",
            "status": 403,
            "identity_label": "anonymous",
            "request_headers": {},
            "response_headers": {},
            "body": '{"error":"denied"}',
        }).encode("utf-8")
        ev_sha = store.put_evidence(ev_blob, "application/json", run_id="r1", tool="observe_http")
        neg_sha = store.put_evidence(neg_blob, "application/json", run_id="r1", tool="observe_http")
        desc = "Unique summary text mentioning access-control-allow-origin: * header."
        store.append("hunt.finding", {
            "run_id": "r1",
            "id": "F-1",
            "title": "CORS wildcard report",
            "severity": "medium",
            "status": "confirmed",
            "proof_level": 3,
            "proof_level_basis": "lasr_dual_observation",
            "description": desc,
            "evidence_sha256": ev_sha,
            "negative_control_sha256": neg_sha,
        })
        pkg = package_triager_submission(
            store,
            run_id="r1",
            platform="hackerone",
        )
        md = pkg["markdown"]
        assert "unknown (score=0)" not in md
        assert "`downgrade_info`" in md
        assert "Triage Warnings:" in md
        assert md.count(desc) == 1
    finally:
        store.close()


def test_redaction_preserves_prose_and_masks_reset_path_tokens() -> None:
    prose = (
        "Bearer JWT tokens expire in 15 min; authenticated SSO session: "
        "GET /v2/oauth/authorize 302 -> /v2/login"
    )
    assert redact_text_for_model(prose) == prose

    url_with_token = (
        "GET connect.example.test/login/reset-password/"
        "gFeT8EoY7H2NspzMHuMeIlDvAtgFioF0Yvc6F09RW0Q"
    )
    masked = redact_text_for_model(url_with_token)
    assert "gFeT8EoY7H2NspzMHuMeIlDvAtgFioF0Yvc6F09RW0Q" not in masked
    assert "/login/reset-password/[REDACTED]" in masked

    # Real Authorization headers and standalone long bearer tokens remain masked.
    art = finalize_report_draft({
        "h1": "Authorization: Bearer abc",
        "h2": "Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.payload.sig",
        "h3": "session=real-secret-sid-12345",
    })
    assert "abc" not in art.content["h1"]
    assert "eyJhbGci" not in art.content["h2"]
    assert "real-secret-sid-12345" not in art.content["h3"]


def test_browser_tool_slims_network_events_dedups_passive_canaries_and_aliases(
    tmp_path: Path,
) -> None:
    store = EventStore(tmp_path / "brw.db")
    backend = _StubBrowserBackend()
    backend._network_queue = [
        {
            "kind": "response",
            "url": f"https://app.example.test/static/img{i}.png",
            "status": 200,
            "headers": {"server": "cloudflare", "cf-ray": f"abc{i}-SIN"},
            "body_preview": "X" * 4000,
        }
        for i in range(10)
    ] + [
        {
            "kind": "response",
            "url": "https://app.example.test/api/blocked",
            "status": 403,
            "headers": {"server": "cloudflare", "cf-mitigated": "challenge"},
            "body_preview": "Just a moment...",
        }
    ]
    tool = BrowserTool(
        store=store,
        run_id="r-brw",
        workspace=tmp_path / "ws",
        scope=HuntScope.build("https://app.example.test"),
        backend=backend,
        auth_hosts=["auth.idp.example"],
    )
    try:
        # goto to in-scope drains 10 passive CF responses + 1 active challenge.
        res = tool.execute({"action": "goto", "url": "https://app.example.test/"}, {"intent_id": "i1"})
        assert res["status"] == 200
        net_evs = [e for e in store.list_events(limit=200) if e.event_type == "browser.network"]
        assert len(net_evs) == 1
        # Inline records omit body_preview and headers; full blob retains them.
        assert "body_preview" not in net_evs[0].payload["records"][0]
        assert "headers" not in net_evs[0].payload["records"][0]
        full_blob = json.loads(store.get_evidence(net_evs[0].payload["evidence_sha256"]).decode())
        assert full_blob[0]["body_preview"].startswith("XXXX")

        # Only 1 passive canary + 1 active challenge emitted (instead of 11).
        can_evs = [e for e in store.list_events(limit=200) if e.event_type == "canary.detected"]
        assert len(can_evs) == 2

        # Aliases: script for eval, actions for run_flow.
        ev_res = tool.execute({"action": "eval", "script": "1+1"})
        assert ev_res["result"] == "ran:1+1"
        flow_res = tool.execute({"action": "run_flow", "actions": [{"action": "eval", "code": "2+2"}]})
        assert len(flow_res["results"]) == 1
        assert flow_res["results"][0]["result"]["result"] == "ran:2+2"

        # Error message persisted on hunt.browser_action.
        backend.raise_on_click = True
        click_res = tool.execute({"action": "click", "selector": "#missing"})
        assert click_res["error"] == "browser_error"
        act_evs = [e for e in store.list_events(limit=200) if e.event_type == "hunt.browser_action"]
        assert "Timeout 30000ms" in act_evs[-1].payload.get("error_message", "")

        # auth_hosts allows login navigation goto, but blocks active fetch/xss_probe.
        idp_goto = tool.execute({"action": "goto", "url": "https://auth.idp.example/login"})
        assert idp_goto["status"] == 200
        idp_fetch = tool.execute({"action": "fetch", "url": "https://auth.idp.example/userinfo"})
        assert idp_fetch["error"] == "out_of_scope"
    finally:
        tool.close()
        store.close()


def test_harness_auth_hosts_report_dedup_and_superseded_findings(
    tmp_path: Path,
) -> None:
    store = EventStore(tmp_path / "h.db")
    backend = _StubBrowserBackend()
    adapter = HarnessAdapter(store, browser_backend_factory=lambda: backend)
    mcp = HarnessMCPServer(adapter, coordinator_token="tok", local_coordinator=True)
    try:
        created = mcp.handle({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": "create_run", "arguments": {
                "run_id": "r-auth",
                "target": "https://app.example.test",
                "scope": ["https://app.example.test"],
                "auth_hosts": ["auth.idp.example"],
                "auto_claim_worker": "w1",
            }},
        })
        assert created is not None
        assert created["result"]["structuredContent"]["auth_hosts"] == ["auth.idp.example"]

        # Browser goto to auth_hosts succeeds; browser fetch to auth_hosts is denied.
        ok_nav = mcp.handle({
            "jsonrpc": "2.0", "id": 2, "method": "tools/call",
            "params": {"name": "observe_browser", "arguments": {
                "run_id": "r-auth", "intent_id": "explore-1", "worker_id": "w1",
                "action": "goto", "action_args": {"url": "https://auth.idp.example/login"},
            }},
        })
        assert ok_nav is not None
        assert ok_nav["result"]["structuredContent"]["ok"] is True

        denied_fetch = mcp.handle({
            "jsonrpc": "2.0", "id": 3, "method": "tools/call",
            "params": {"name": "observe_browser", "arguments": {
                "run_id": "r-auth", "intent_id": "explore-1", "worker_id": "w1",
                "action": "fetch", "action_args": {"url": "https://auth.idp.example/api"},
            }},
        })
        assert denied_fetch is not None
        assert denied_fetch["result"]["structuredContent"]["error"] == "scope"

        # Seed duplicate endpoints (including a reset token path) + held/confirmed findings.
        for idx_s, status_code in enumerate((200, 200, None)):
            store.append("harness.evidence_recorded", {
                "run_id": "r-auth", "intent_id": "explore-1", "worker_id": "w1",
                "attempt": 1, "kind": "response", "media_type": "application/json",
                "byte_length": 10, "sha256": hashlib.sha256(f"{idx_s}:{status_code}".encode()).hexdigest(),
                "source": "http_observation", "identity_label": f"obs-{idx_s}",
                "tool": "harness_http_observation", "method": "GET",
                "url": "https://app.example.test/login/reset-password/gFeT8EoY7H2NspzMHuMeIlDvAtgFioF0Yvc6F09RW0Q",
                "http_status": status_code,
            })
        store.append("hunt.finding", {
            "run_id": "r-auth", "intent_id": "explore-1", "id": "demo-001",
            "status": "held", "severity": "medium", "title": "Older draft",
            "evidence_sha256": "a" * 64, "negative_control_sha256": "b" * 64,
        })
        store.append("hunt.finding", {
            "run_id": "r-auth", "intent_id": "explore-1", "id": "demo-002",
            "status": "confirmed", "severity": "medium", "title": "Confirmed final",
            "evidence_sha256": "c" * 64, "negative_control_sha256": "d" * 64,
        })
        rep = adapter.export_report("r-auth", format="markdown")
        md = rep["content"]
        assert "gFeT8EoY7H2NspzMHuMeIlDvAtgFioF0Yvc6F09RW0Q" not in md
        assert "/login/reset-password/[REDACTED]" in md
        assert "x2" in md
        assert "status=None" not in md
        assert "### [HELD] demo-001" not in md
        assert "### [CONFIRMED] demo-002" in md
        assert "superseded by confirmed findings omitted" in md
    finally:
        adapter.close()
        store.close()


def test_compact_store_noise_shrinks_db_and_preserves_verified_chain(
    tmp_path: Path,
) -> None:
    db = tmp_path / "noisy.db"
    store = EventStore(db)
    try:
        full_recs = [
            {
                "kind": "response",
                "url": "https://app.example.test/app.js",
                "status": 200,
                "headers": {"server": "cloudflare", "x-big": "A" * 500},
                "body_preview": "B" * 4000,
            }
        ]
        sha = store.put_evidence(
            json.dumps(full_recs).encode("utf-8"),
            "application/json", run_id="r1", tool="browser",
        )
        # Write bloated inline browser.network + 25 duplicate passive canaries + 1 active block.
        store.append("browser.network", {
            "run_id": "r1", "action": "goto", "count": 1,
            "evidence_sha256": sha, "records": full_recs,
        })
        for i in range(25):
            store.append("canary.detected", {
                "run_id": "r1", "source": "browser",
                "url": f"https://app.example.test/a{i}.png", "status": 200,
                "evidence_sha256": sha,
                "signals": [{"signal": "waf_detected", "vendor": "cloudflare"}],
            })
        store.append("canary.detected", {
            "run_id": "r1", "source": "browser",
            "url": "https://app.example.test/secret", "status": 403,
            "evidence_sha256": sha,
            "signals": [{"signal": "waf_blocking", "vendor": "cloudflare"}],
        })
    finally:
        store.close()

    preview = compact_store_noise(db, dry_run=True)
    assert preview["canary_dropped"] == 24
    assert preview["browser_network_slimmed"] == 1

    res = compact_store_noise(db, dry_run=False)
    assert res["chain_verified"] is True
    assert res["canary_dropped"] == 24
    assert res["browser_network_slimmed"] == 1

    reopened = EventStore(db)
    try:
        ok, _ = reopened.verify_chain()
        assert ok is True
        canaries = [e for e in reopened.list_events(limit=200) if e.event_type == "canary.detected"]
        assert len(canaries) == 2  # 1 passive + 1 active block kept
        # Full blob in evidence_blobs is untouched.
        blob = json.loads(reopened.get_evidence(sha).decode("utf-8"))
        assert blob[0]["body_preview"] == "B" * 4000
    finally:
        reopened.close()

    # CLI argument parser accepts cleanup --compact-db without positional workspace.
    parser = build_parser()
    ns = parser.parse_args(["cleanup", "--compact-db", str(db), "--dry-run", "--json"])
    assert ns.compact_db == str(db) and ns.dry_run is True
