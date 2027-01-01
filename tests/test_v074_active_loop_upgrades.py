"""Regression tests for v0.7.4 active-loop & intelligence upgrades:
1. Auto OWASP/CWE/WSTG & CVSS 3.1 taxonomy enrichment in record_finding,
   export_report, and export_poc.
2. Active component/stack fingerprinter & offline/local-KEV CVE matcher
   (EventStore observations + manifests -> match_components MCP & module).
3. Camoufox/BrowserTool HTTPS response-body capture -> search_evidence + export_har.
4. Closed-loop add_intents_batch(from_correlate_leads=True) and
   audit_schema(execute_recipes=True).
5. Correlation-aware passive TTDA honeypot quarantine wired into sitemap and
   add_intents_batch auto-skipping.
6. Cross-function and cross-file Python AST taint propagation in source_auditor.
7. 50-tool MCP surface + automated Claim-to-Evidence Matrix release_gate check.
"""
from __future__ import annotations

import http.server
import json
import socketserver
import threading
from pathlib import Path
from typing import Any

from lasr.browser import BrowserTool
from lasr.component_matcher import (
    extract_components_from_manifest,
    extract_components_from_run,
    match_components,
)
from lasr.harness import HarnessAdapter
from lasr.harness_mcp import TOOLSET_PROFILES, HarnessMCPServer
from lasr.release_gate import validate as validate_release_gate
from lasr.source_auditor import analyze_source_path
from lasr.store import EventStore


class _ActiveLabHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return

    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/orders/101":
            body = b'{"order_id":101,"owner":"alice@shop.invalid","total":99}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Server", "Apache/2.4.58")
            self.send_header("X-Powered-By", "PHP/8.2.15")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if self.path == "/orders/102":
            body = b'{"error":"forbidden_owner_mismatch"}'
            self.send_response(403)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if self.path == "/index.html":
            body = b"<html><script>/* jQuery v3.4.1 */</script></html>"
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if self.path == "/api/health":
            body = b'{"ok":true,"service":"demo"}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        body = b'{"status":"ok"}'
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def _start_lab() -> tuple[socketserver.TCPServer, str]:
    class _Reusable(socketserver.TCPServer):
        allow_reuse_address = True

    srv = _Reusable(("127.0.0.1", 0), _ActiveLabHandler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv, f"http://127.0.0.1:{port}"


def _setup_claimed(
    tmp_path: Path, base: str, *, run_id: str = "run-v074", intent_id: str = "intent-1",
) -> tuple[HarnessAdapter, str]:
    store = EventStore(tmp_path / "lasr.db")
    adapter = HarnessAdapter(store)
    adapter.create_run(run_id=run_id, target=base, scope=[base])
    adapter.add_intent({
        "schema_version": "0.1.0",
        "run_id": run_id,
        "intent_id": intent_id,
        "idempotency_key": f"add-{run_id}-{intent_id}",
        "target": base,
        "scope": [base],
        "objective": "Verify active loop upgrades",
        "constraints": [],
        "budget": {"tool_calls": 60, "minutes": 30, "tokens": None},
        "evidence_required": ["response", "negative_control"],
        "lease_seconds": 300,
    })
    claimed = adapter.claim(
        run_id=run_id, intent_id=intent_id, worker_id="worker-1",
        idempotency_key=f"claim-{run_id}-{intent_id}",
    )
    return adapter, str(claimed["claim_token"])


def test_finding_taxonomy_and_cvss_enrichment(tmp_path: Path) -> None:
    srv, base = _start_lab()
    try:
        adapter, token = _setup_claimed(tmp_path, base)
        ev_pos = adapter.observe_http(
            run_id="run-v074", intent_id="intent-1", worker_id="worker-1",
            claim_token=token, url=f"{base}/orders/101", method="GET",
            identity_label="bob", kind="response",
        )
        ev_neg = adapter.observe_http(
            run_id="run-v074", intent_id="intent-1", worker_id="worker-1",
            claim_token=token, url=f"{base}/orders/102", method="GET",
            identity_label="alice", kind="negative_control",
        )
        adapter.submit_result(
            {
                "schema_version": "0.1.0",
                "run_id": "run-v074",
                "intent_id": "intent-1",
                "idempotency_key": "submit-v074-001",
                "status": "confirmed",
                "summary": "Confirmed horizontal IDOR on /orders/101",
                "evidence_refs": [ev_pos["evidence_ref"]],
                "negative_control_ref": ev_neg["evidence_ref"],
                "coverage_delta": [],
                "blockers": [],
                "usage": {"tool_calls": 2, "minutes": 1, "tokens": None},
            },
            worker_id="worker-1",
            claim_token=token,
        )
        rec = adapter.record_finding(
            run_id="run-v074",
            intent_id="intent-1",
            finding={
                "finding_id": "f-idor-1",
                "title": "Horizontal IDOR / BOLA on GET /orders/101",
                "severity": "high",
                "description": "Actor bob can read alice's order object without authorization.",
                "verification_method": "cross_actor_replay",
                "evidence_ref": ev_pos["evidence_ref"],
                "evidence_quote": "alice@shop.invalid",
                "negative_control_ref": ev_neg["evidence_ref"],
                "proof_level": 3,
                "caller_privilege": "user",
                "upstream_verified": True,
                "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
            },
            idempotency_key="rec-finding-0001",
        )
        assert rec["status"] == "confirmed"
        assert "CWE-639" in rec["cwe_ids"]
        assert "A01" in rec["owasp_ids"]
        assert rec["cvss_score"] == 6.5

        md_rep = adapter.export_report("run-v074", format="markdown")
        assert "CWE-639" in md_rep["markdown"]
        assert "CVSS 3.1: 6.5" in md_rep["markdown"]

        poc = adapter.export_poc(run_id="run-v074", finding_id="f-idor-1")
        assert "CWE-639" in poc["packages"][0]["cwe_ids"]
        assert "A01" in poc["packages"][0]["owasp_ids"]
        assert "**Taxonomy:**" in poc["markdown"]
    finally:
        srv.shutdown()
        srv.server_close()


def test_component_fingerprinter_and_offline_cve_matcher(tmp_path: Path) -> None:
    srv, base = _start_lab()
    try:
        adapter, token = _setup_claimed(tmp_path, base)
        adapter.observe_http(
            run_id="run-v074", intent_id="intent-1", worker_id="worker-1",
            claim_token=token, url=f"{base}/orders/101", method="GET",
        )
        adapter.observe_http(
            run_id="run-v074", intent_id="intent-1", worker_id="worker-1",
            claim_token=token, url=f"{base}/index.html", method="GET",
        )

        pkg_json = tmp_path / "package.json"
        pkg_json.write_text(json.dumps({
            "dependencies": {
                "next": "^14.2.10",
                "dompurify": "3.0.8",
            }
        }), encoding="utf-8")
        kev_json = tmp_path / "kev.json"
        kev_json.write_text(json.dumps({
            "vulnerabilities": [{
                "cveID": "CVE-2024-4577",
                "vendorProject": "PHP",
                "product": "PHP",
                "vulnerabilityName": "PHP CGI Argument Injection",
                "dateAdded": "2024-06-12",
                "shortDescription": "Argument injection",
                "requiredAction": "Upgrade PHP",
                "dueDate": "2024-07-03",
                "knownRansomwareCampaignUse": "Known",
            }]
        }), encoding="utf-8")

        run_comps = extract_components_from_run(adapter.store, "run-v074")
        names = {(c["name"], c["version"]) for c in run_comps}
        assert ("apache", "2.4.58") in names
        assert ("php", "8.2.15") in names
        assert ("jquery", "3.4.1") in names

        man_comps = extract_components_from_manifest(pkg_json)
        res = match_components(run_comps + man_comps, kev_path=kev_json, allow_online=False)
        cves = {m["cve"]: m for m in res["matches"]}
        assert "CVE-2020-11022" in cves  # jquery 3.4.1
        assert "CVE-2025-29927" in cves  # next 14.2.10
        assert "CVE-2024-47875" in cves  # dompurify 3.0.8
        assert "CVE-2024-38476" in cves  # apache 2.4.58
        assert "CVE-2024-4577" in cves   # php 8.2.15
        assert cves["CVE-2024-4577"]["in_kev"] is True

        # Also test via HarnessAdapter.match_components
        h_res = adapter.match_components(
            run_id="run-v074",
            manifest_paths=[str(pkg_json)],
            kev_path=str(kev_json),
            allow_online=False,
        )
        assert h_res["match_count"] >= 5
    finally:
        srv.shutdown()
        srv.server_close()


def test_browser_network_response_body_capture_search_and_har(tmp_path: Path) -> None:
    store = EventStore(tmp_path / "lasr.db")
    adapter = HarnessAdapter(store)
    adapter.create_run(run_id="run-br", target="https://shop.invalid", scope=["https://shop.invalid"])

    class _FakeScope:
        allowed_hosts = ("shop.invalid",)

        @staticmethod
        def allows(host: str | None) -> bool:
            return host == "shop.invalid"

    class _FakeBackend:
        def __init__(self) -> None:
            self._drained = False

        def start(self, *args: Any, **kwargs: Any) -> None:
            return

        def new_page(self, worker_key: str, actor: str = "default") -> object:
            return object()

        def close_page(self, page: Any) -> None:
            return

        def page_alive(self, page: Any) -> bool:
            return True

        def goto(self, page: Any, url: str) -> dict[str, Any]:
            return {"url": url, "title": "Shop", "status": 200}

        def current_url(self, page: Any) -> str:
            return "https://shop.invalid/account"

        def drain_network(self, page: Any = None) -> list[dict[str, Any]]:
            if self._drained:
                return []
            self._drained = True
            return [
                {
                    "kind": "request",
                    "method": "GET",
                    "url": "https://shop.invalid/api/v1/profile",
                    "resource_type": "fetch",
                    "headers": {"Authorization": "Bearer supersecretvalue123"},
                },
                {
                    "kind": "response",
                    "url": "https://shop.invalid/api/v1/profile",
                    "status": 200,
                    "request_method": "GET",
                    "resource_type": "fetch",
                    "content_type": "application/json",
                    "headers": {"Content-Type": "application/json"},
                    "body_preview": '{"email":"captured-xhr-user@shop.invalid","api_key":"sk_live_0123456789abcdef"}',
                },
            ]

        def close(self) -> None:
            return

    btool = BrowserTool(
        store=store,
        run_id="run-br",
        workspace=tmp_path,
        scope=_FakeScope(),
        backend_factory=lambda **kw: _FakeBackend(),
    )
    try:
        btool.execute(
            {"action": "goto", "url": "https://shop.invalid/account"},
            {"worker_id": "w1", "intent_id": "i1", "role": "harness_worker"},
        )
    finally:
        btool.close()

    # Search finds the captured HTTPS XHR response body directly!
    hits = adapter.search_evidence(run_id="run-br", query="captured-xhr-user@shop.invalid")
    assert hits["match_count"] == 1
    assert hits["matches"][0]["tool"] == "browser_network"

    # HAR export includes the captured browser_network response body with zero raw Authorization
    har_res = adapter.export_har(run_id="run-br")
    assert har_res["entry_count"] == 1
    entry = har_res["har"]["log"]["entries"][0]
    assert "captured-xhr-user@shop.invalid" in entry["response"]["content"]["text"]
    assert "supersecretvalue123" not in json.dumps(entry)


def test_closed_loop_correlate_leads_and_schema_recipe_exec(tmp_path: Path) -> None:
    srv, base = _start_lab()
    try:
        adapter, token = _setup_claimed(tmp_path, base)
        # 1. Closed-loop audit_schema with execute_recipes=True runs GET and skips POST
        spec = {
            "openapi": "3.0.3",
            "info": {"title": "Demo", "version": "1.0"},
            "servers": [{"url": base}],
            "paths": {
                "/api/health": {"get": {"responses": {"200": {"description": "ok"}}}},
                "/api/orders": {"post": {"responses": {"201": {"description": "created"}}}},
            },
        }
        schema_res = adapter.audit_schema(
            run_id="run-v074",
            intent_id="intent-1",
            worker_id="worker-1",
            claim_token=token,
            spec=spec,
            execute_recipes=True,
        )
        ex = schema_res["recipe_execution"]
        assert ex["executed"] is True
        assert ex["steps_executed"] == 1
        assert ex["skipped_mutating"] == 1
        assert len(ex["step_evidence_refs"]) == 1

        # 2. Submit leads -> add_intents_batch(from_correlate_leads=True) auto-seeds follow-up intents
        adapter.submit_result(
            {
                "schema_version": "0.1.0",
                "run_id": "run-v074",
                "intent_id": "intent-1",
                "idempotency_key": "submit-leads-001",
                "status": "held",
                "summary": "Captured CORS and cache leads",
                "evidence_refs": [],
                "negative_control_ref": None,
                "coverage_delta": [],
                "blockers": ["needs follow-up chain check"],
                "leads": [
                    {
                        "title": "Permissive CORS reflection on /api/health",
                        "summary": "Origin reflection observed with credentials header",
                        "category": "cors",
                        "severity_hint": "medium",
                    },
                    {
                        "title": "Shared CDN cache hit on user profile",
                        "summary": "X-Cache HIT observed on authenticated endpoint",
                        "category": "cache",
                        "severity_hint": "medium",
                    },
                ],
                "usage": {"tool_calls": 3, "minutes": 1, "tokens": None},
            },
            worker_id="worker-1",
            claim_token=token,
        )
        seeded = adapter.add_intents_batch(
            run_id="run-v074",
            from_correlate_leads=True,
            max_intents=5,
        )
        assert seeded["from_correlate_leads"] is True
        assert seeded["created_count"] >= 1
    finally:
        srv.shutdown()
        srv.server_close()


def test_ttda_quarantine_annotates_sitemap_and_blocks_seeding(tmp_path: Path) -> None:
    store = EventStore(tmp_path / "lasr.db")
    adapter = HarnessAdapter(store)
    adapter.create_run(
        run_id="run-q",
        target="https://real.invalid",
        scope=["https://real.invalid", "https://decoy.invalid"],
    )
    # Seed passive TTDA block for decoy.invalid + coverage entries on both hosts
    store.append("ttda.blocked", {
        "run_id": "run-q",
        "host": "decoy.invalid",
        "action": "block",
        "reason": "opencanary_banner_detected",
    })
    store.append("harness.intent_heartbeat", {
        "run_id": "run-q",
        "intent_id": "recon-1",
        "coverage_delta": [
            {"host": "decoy.invalid", "method": "GET", "path": "/admin", "test_class": "recon"},
            {"host": "real.invalid", "method": "GET", "path": "/v1/orders", "test_class": "recon"},
        ],
    })

    q_status = adapter.quarantine_status(run_id="run-q")
    assert "decoy.invalid" in q_status["quarantined_hosts"]
    assert "real.invalid" not in q_status["quarantined_hosts"]

    smap = adapter.sitemap(run_id="run-q")
    assert smap["quarantined_count"] == 1
    by_host = {ep["host"]: ep for ep in smap["endpoints"]}
    assert by_host["decoy.invalid"]["quarantined"] is True
    assert by_host["real.invalid"]["quarantined"] is False

    seeded = adapter.add_intents_batch(
        run_id="run-q", from_sitemap_untested=True, max_intents=10,
    )
    assert seeded["skipped_quarantined_count"] == 1
    assert "decoy.invalid" in seeded["skipped_quarantined_hosts"]
    assert seeded["created_count"] == 1
    assert "real.invalid" in seeded["intents"][0]["packet"]["objective"]


def test_cross_file_python_ast_taint(tmp_path: Path) -> None:
    (tmp_path / "helpers").mkdir()
    (tmp_path / "routes").mkdir()
    (tmp_path / "helpers" / "__init__.py").write_text("", encoding="utf-8")
    (tmp_path / "helpers" / "db.py").write_text(
        "def run_user_query(cur, user_id):\n"
        "    sql = 'SELECT * FROM users WHERE id = ' + user_id\n"
        "    return cur.execute(sql)\n\n"
        "def get_untrusted_cmd():\n"
        "    return request.args.get('cmd')\n",
        encoding="utf-8",
    )
    (tmp_path / "routes" / "users.py").write_text(
        "import os\n"
        "from helpers.db import run_user_query, get_untrusted_cmd\n\n"
        "def handler(cur):\n"
        "    uid = request.args.get('id')\n"
        "    run_user_query(cur, uid)\n"
        "    c = get_untrusted_cmd()\n"
        "    os.system(c)\n",
        encoding="utf-8",
    )

    rep = analyze_source_path(tmp_path, languages=["python"])
    cross_sql = [f for f in rep["findings"] if f["rule_id"] == "ast_py_cross_file_sql_query"]
    assert len(cross_sql) == 1
    assert cross_sql[0]["engine"] == "python_ast_cross_file"
    assert cross_sql[0]["file"] == "routes/users.py"
    assert "helpers/db.py" in cross_sql[0]["taint_trace"][0]

    cmd_hits = [f for f in rep["findings"] if f["rule_id"] == "ast_py_tainted_command"]
    assert len(cmd_hits) == 1
    assert cmd_hits[0]["file"] == "routes/users.py"


def test_mcp_50_tools_and_claim_matrix_gate(tmp_path: Path) -> None:
    store = EventStore(tmp_path / "lasr.db")
    server = HarnessMCPServer(HarnessAdapter(store))
    resp = server.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}})
    assert resp is not None
    names = {t["name"] for t in resp["result"]["tools"]}
    assert len(names) == 58
    assert "match_components" in names
    assert "lessons" in names
    assert "verify_write_restore" in names
    assert "plan_next" in names
    assert "memory" in names
    assert "payload_lookup" in names
    assert "compose_payload" in names
    assert len(TOOLSET_PROFILES["recon"]) == 25
    assert len(TOOLSET_PROFILES["web"]) == 46
    assert len(TOOLSET_PROFILES["full"]) == 58

    repo_root = Path(__file__).resolve().parent.parent
    assert validate_release_gate(repo_root) == []
