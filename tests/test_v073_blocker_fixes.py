"""Regression tests for v0.7.3 field-blocker fixes:
- Identical operator-pinned header tolerance & TLS-impersonate UA preservation
- Edge WAF diagnostic hints (DataDome / Cloudflare) vs origin 403
- Minified JS column/offset tracking, single-letter redirect FP elimination,
  and SFCC/Demandware + app.urls route extraction
- SiteMap ingestion of harness_js_analysis api_paths & import_session(har=...)
- Transport options (tls_impersonate, include_lasr_headers) on replay_matrix,
  verify_workflow, run_probe_recipe, and analyze_js via MCP
- Upgraded MCP INSTRUCTIONS & offline SFCC/Demandware specialist pack
"""
from __future__ import annotations

import http.server
import json
import socketserver
import threading
from pathlib import Path
from typing import Any

import pytest

from lasr.harness import HarnessAdapter
from lasr.harness_mcp import HarnessMCPServer
from lasr.harness_observation import (
    ObservationError,
    _compose_send_headers,
    _detect_waf_block,
    perform_observation,
)
from lasr.js_analyzer import analyze_js_source
from lasr.network_guard import NetworkGuard
from lasr.packs import get_default_pack_library
from lasr.research_scraper import research_knowledge
from lasr.store import EventStore


class _LabHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return

    def do_GET(self) -> None:  # noqa: N802
        if self.path.startswith("/waf-datadome"):
            body = b"<html><script src='https://geo.captcha-delivery.com/c.js'></script></html>"
            self.send_response(403)
            self.send_header("Content-Type", "text/html")
            self.send_header("X-DataDome", "protected")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if self.path.startswith("/origin-403"):
            body = b'{"error":"forbidden_for_user"}'
            self.send_response(403)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if self.path.startswith("/bundle.js"):
            js = (
                b'app.urls={addToCart:"/on/demandware.store/Sites-JBL-Site/en_US/Cart-AddProduct",'
                b'ocapi:"/s/JBL-US/dw/shop/v23_2/baskets"};'
            )
            self.send_response(200)
            self.send_header("Content-Type", "application/javascript")
            self.send_header("Content-Length", str(len(js)))
            self.end_headers()
            self.wfile.write(js)
            return
        body = json.dumps({
            "path": self.path,
            "x_lasr": self.headers.get("X-LASR-Observation", ""),
            "x_bb": self.headers.get("X-Bug-Bounty", ""),
            "ua": self.headers.get("User-Agent", ""),
        }).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def _start_lab_server() -> tuple[socketserver.TCPServer, str]:
    class _Reusable(socketserver.TCPServer):
        allow_reuse_address = True

    srv = _Reusable(("127.0.0.1", 0), _LabHandler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv, f"http://127.0.0.1:{port}"


def _make_run_and_claim(tmp_path: Path) -> tuple[HarnessAdapter, str, str, str]:
    store = EventStore(tmp_path / "lasr.db")
    adapter = HarnessAdapter(store)
    run_id = "run-v073"
    intent_id = "intent-v073"
    return adapter, run_id, intent_id, "worker-1"


def test_pinned_header_allows_identical_value_and_rejects_conflict(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("LASR_HARNESS_IDENTIFY_HEADERS", '{"X-Bug-Bounty":"am_1_one"}')
    monkeypatch.delenv("LASR_HARNESS_USER_AGENT", raising=False)

    # Identical value passes cleanly without throwing
    composed = _compose_send_headers(
        {"X-Bug-Bounty": "am_1_one", "Accept": "application/json"},
        include_lasr_headers=False,
    )
    assert composed["X-Bug-Bounty"] == "am_1_one"
    assert "X-LASR-Observation" not in composed

    # Conflicting value is still rejected
    with pytest.raises(ObservationError, match="cannot override operator-pinned header"):
        _compose_send_headers(
            {"X-Bug-Bounty": "other_handle"},
            include_lasr_headers=False,
        )

    # When tls_impersonate is active and caller omits User-Agent, do NOT inject LASR-harness/0.1
    composed_tls = _compose_send_headers(
        {},
        include_lasr_headers=False,
        tls_impersonate="chrome",
    )
    assert "User-Agent" not in composed_tls


def test_waf_block_diagnostic_distinguishes_edge_from_origin() -> None:
    srv, base = _start_lab_server()
    try:
        from lasr.harness import _normalize_scope_path, _parse_scope_entry

        scope = [base]
        guard = NetworkGuard(allow_private=True)

        dd = perform_observation(
            method="GET",
            url=f"{base}/waf-datadome",
            headers={},
            timeout=5.0,
            max_bytes=16384,
            run_scope=scope,
            intent_scope=scope,
            parse_scope_entry=_parse_scope_entry,
            normalize_scope_path=_normalize_scope_path,
            network_guard=guard,
        )
        assert dd["status"] == 403
        assert dd.get("waf_blocked") is True
        assert dd.get("waf_vendor") == "datadome"
        assert "tls_impersonate" in str(dd.get("waf_hint") or "")
        assert "observe_browser" in str(dd.get("waf_hint") or "")

        origin = perform_observation(
            method="GET",
            url=f"{base}/origin-403",
            headers={},
            timeout=5.0,
            max_bytes=16384,
            run_scope=scope,
            intent_scope=scope,
            parse_scope_entry=_parse_scope_entry,
            normalize_scope_path=_normalize_scope_path,
            network_guard=guard,
        )
        assert origin["status"] == 403
        assert origin.get("waf_blocked") is None

        cf = _detect_waf_block(403, {"CF-Mitigated": "challenge", "Server": "cloudflare"}, "")
        assert cf is not None and cf["waf_vendor"] == "cloudflare"
    finally:
        srv.shutdown()
        srv.server_close()


def test_minified_js_no_single_letter_redirect_fp_and_sfcc_inventory() -> None:
    padding = "var noop=" + ("1+" * 1200) + "0;"
    # Function A uses minified single-letter `e` from URLSearchParams;
    # Function Z far away uses an unrelated parameter `e` in `location.href = e`.
    minified_bundle = (
        "function a(){var e=new URLSearchParams(location.search).get('x');console.log(e);}"
        + padding
        + "function z(e){if(e.startsWith('/safe')){location.href=e;}}"
        + 'app.urls={addProduct:"/on/demandware.store/Sites-JBL-Site/en_US/Cart-AddProduct",'
        + 'shipping:"/s/JBL-US/CheckoutShippingServices-SubmitShipping",'
        + 'ocapi:"/s/JBL-US/dw/shop/v23_2/customers/auth"};'
    )
    rep = analyze_js_source(minified_bundle, source_name="app.min.js")
    assert rep["minified_suspected"] is True
    redirects = [f for f in rep["findings"] if f["check"] == "client_redirect_from_url"]
    assert redirects == []

    inv_paths = set(rep["inventory"]["api_paths"])
    assert "/on/demandware.store/Sites-JBL-Site/en_US/Cart-AddProduct" in inv_paths
    assert "/s/JBL-US/CheckoutShippingServices-SubmitShipping" in inv_paths
    assert "/s/JBL-US/dw/shop/v23_2/customers/auth" in inv_paths

    # True local minified redirect SHOULD still be caught with column > 1 and offset > 0
    true_pos_min = padding + "function r(){var e=new URLSearchParams(location.search).get('next');location.href=e;}"
    rep2 = analyze_js_source(true_pos_min, source_name="app2.min.js")
    redirects2 = [f for f in rep2["findings"] if f["check"] == "client_redirect_from_url"]
    assert len(redirects2) == 1
    assert redirects2[0]["line"] == 1
    assert redirects2[0]["column"] > 500
    assert redirects2[0]["offset"] > 500


def test_sitemap_ingests_js_analysis_and_imported_har(tmp_path: Path) -> None:
    srv, base = _start_lab_server()
    try:
        adapter, run_id, intent_id, worker_id = _make_run_and_claim(tmp_path)
        adapter.create_run(run_id=run_id, target=base, scope=[base])
        adapter.add_intent({
            "schema_version": "0.1.0",
            "run_id": run_id,
            "intent_id": intent_id,
            "idempotency_key": "k-add-0001",
            "target": base,
            "scope": [base],
            "objective": "Verify JS and HAR sitemap ingestion",
            "constraints": [],
            "budget": {"tool_calls": 50, "minutes": 30, "tokens": None},
            "evidence_required": ["response"],
            "lease_seconds": 300,
        })
        claimed = adapter.claim(
            run_id=run_id, intent_id=intent_id, worker_id=worker_id,
            idempotency_key="k-claim-0001",
        )
        token = claimed["claim_token"]

        # 1. Online analyze_js -> sitemap js_bundle source
        js_res = adapter.analyze_js(
            run_id=run_id, intent_id=intent_id, worker_id=worker_id,
            claim_token=token, url=f"{base}/bundle.js",
            include_lasr_headers=False,
        )
        assert "/on/demandware.store/Sites-JBL-Site/en_US/Cart-AddProduct" in js_res["inventory"]["api_paths"]

        # 2. import_session(har=...) -> sitemap imported_traffic source
        har_doc = {
            "log": {
                "version": "1.2",
                "entries": [
                    {
                        "request": {
                            "method": "POST",
                            "url": f"{base}/s/JBL-US/Address-Save?token=secret123",
                            "headers": [{"name": "Cookie", "value": "sid=abc"}],
                        },
                        "response": {"status": 200, "headers": [], "content": {"text": "{}"}},
                    }
                ],
            }
        }
        imp = adapter.import_session(run_id=run_id, session_id="alice", har=har_doc)
        assert imp.get("sitemap_endpoints_recorded") == 1

        smap = adapter.sitemap(run_id=run_id)
        by_path = {(e["method"], e["path"]): e for e in smap["endpoints"]}
        assert ("GET", "/on/demandware.store/Sites-JBL-Site/en_US/Cart-AddProduct") in by_path
        assert "js_bundle" in by_path[("GET", "/on/demandware.store/Sites-JBL-Site/en_US/Cart-AddProduct")]["sources"]
        assert ("POST", "/s/JBL-US/Address-Save") in by_path
        addr_ep = by_path[("POST", "/s/JBL-US/Address-Save")]
        assert "imported_traffic" in addr_ep["sources"]
        assert addr_ep["observed_live"] is True
        assert addr_ep["last_status"] == 200
        assert "alice" in addr_ep["identities_seen"]
    finally:
        srv.shutdown()
        srv.server_close()


def test_mcp_instructions_transport_schemas_and_sfcc_pack(tmp_path: Path) -> None:
    store = EventStore(tmp_path / "lasr.db")
    adapter = HarnessAdapter(store)
    server = HarnessMCPServer(adapter)

    init = server.handle({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
    assert init is not None
    instr = init["result"]["instructions"]
    for keyword in (
        "waf_blocked",
        "tls_impersonate",
        "observe_browser",
        "follow_redirects",
        "add_intents_batch",
        "import_session",
    ):
        assert keyword in instr

    tools_resp = server.handle({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
    assert tools_resp is not None
    tools_by_name = {t["name"]: t for t in tools_resp["result"]["tools"]}
    for tname in ("replay_matrix", "verify_workflow", "run_probe_recipe", "analyze_js"):
        props = tools_by_name[tname]["inputSchema"]["properties"]
        assert "tls_impersonate" in props
        assert "include_lasr_headers" in props

    # Offline SFCC / Demandware pack search
    lib = get_default_pack_library()
    assert lib.verify()["ok"] is True
    assert len(lib.items()) == 1015
    rk = research_knowledge("OCAPI client_id SFCC Demandware Shop API", allow_online=False)
    hit_ids = [h.get("id") for h in rk.get("bundled_hits") or ()]
    assert hit_ids and hit_ids[0] == "lasr-specialists/playbooks/sfcc-ecommerce-audit.md"
