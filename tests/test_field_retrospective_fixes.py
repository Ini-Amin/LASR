"""End-to-end regression tests for all 3 real-hunt field retrospective fixes."""
from __future__ import annotations

import base64
import hashlib
import hmac
import http.server
import json
import socketserver
import threading
import time
import zlib
from pathlib import Path
from typing import Any

from lasr.auth_verifier import audit_oauth_authorize_url, audit_oauth_entry_url
from lasr.cli_ux import collect_doctor_report
from lasr.component_matcher import extract_components_from_run
from lasr.differential_oracle import compare_responses
from lasr.evidence_search import search_run_evidence
from lasr.harness import HarnessAdapter, HarnessError, SCHEMA_VERSION
from lasr.harness_mcp import HarnessMCPServer, TOOLS
from lasr.js_analyzer import analyze_js_source
from lasr.network_guard import NetworkGuard
from lasr.probe_recipe import run_probe_recipe
from lasr.schema_auditor import diff_spec_vs_coverage, parse_openapi_spec
from lasr.sessions import capture_interactive_session
from lasr.sitemap import build_run_sitemap
from lasr.store import EventStore
from lasr.traffic_replay import PersistentSessionStore, run_replay_matrix
from lasr.web_compliance import audit_client_path_resolution, audit_csrf_enforcement


def _make_jwt(payload: dict[str, Any]) -> str:
    hdr = base64.urlsafe_b64encode(json.dumps({"alg": "HS256", "typ": "JWT"}).encode()).rstrip(b"=").decode()
    body = base64.urlsafe_b64encode(json.dumps(payload).encode()).rstrip(b"=").decode()
    return f"{hdr}.{body}.fakesig"


class _ThreadedServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def test_cross_process_session_rehydration_replace_and_health(tmp_path: Path) -> None:
    db = tmp_path / "sess.db"
    store1 = EventStore(db)
    adapter1 = HarnessAdapter(store1)
    store2 = EventStore(db)
    adapter2 = HarnessAdapter(store2)
    try:
        adapter1.create_run(
            run_id="r-sess", target="https://app.example.test",
            scope=["https://app.example.test"],
        )
        past_exp = time.time() - 3600
        future_exp = time.time() + 7200
        adapter1.import_session(
            run_id="r-sess",
            session_id="alice",
            headers={"Authorization": f"Bearer {_make_jwt({'sub': '1', 'exp': int(past_exp)})}"},
            cookies=[{"name": "sid", "value": "old-v1", "domain": "app.example.test", "expires": future_exp}],
        )
        # Process 1 hydrates initial profile
        h1 = adapter1._hydrate_persisted_session("r-sess", "alice")
        assert "Bearer " in h1["Authorization"]
        jar1 = adapter1.sessions.get("r-sess", "alice")
        assert any(c.name == "sid" and c.value == "old-v1" for c in jar1)

        # Health detects expired JWT immediately in status
        st_old = adapter1.status("r-sess")
        health_old = {h["session_id"]: h for h in st_old["session_health"]}
        assert health_old["alice"]["expired"] is True
        assert health_old["alice"]["health_status"] == "expired"
        assert "app.example.test" in health_old["alice"]["hosts"]

        # Process 2 updates the SAME session_id with fresh cookie + fresh JWT (replace=True)
        adapter2.import_session(
            run_id="r-sess",
            session_id="alice",
            headers={"Authorization": f"Bearer {_make_jwt({'sub': '1', 'exp': int(future_exp)})}"},
            cookies=[{"name": "sid_new", "value": "fresh-v2", "domain": "app.example.test", "expires": future_exp}],
            replace=True,
        )
        # Process 1 automatically detects file fingerprint change & replaces stale jar!
        adapter1._hydrate_persisted_session("r-sess", "alice")
        jar1_after = adapter1.sessions.get("r-sess", "alice")
        names_vals = {(c.name, c.value) for c in jar1_after}
        assert ("sid_new", "fresh-v2") in names_vals
        assert ("sid", "old-v1") not in names_vals

        st_fresh = adapter1.status("r-sess")
        health_fresh = {h["session_id"]: h for h in st_fresh["session_health"]}
        assert health_fresh["alice"]["expired"] is False
        assert health_fresh["alice"]["health_status"] == "healthy"
    finally:
        adapter1.close()
        adapter2.close()
        store1.close()
        store2.close()


def test_capture_interactive_session_imports_spa_auth_headers(tmp_path: Path) -> None:
    db = tmp_path / "cap.db"
    store = EventStore(db)
    adapter = HarnessAdapter(store)
    adapter.create_run(
        run_id="r-cap", target="https://spa.example.test",
        scope=["https://spa.example.test"],
    )
    adapter.close()
    store.close()

    def _fake_capture(url: str, **_kwargs: Any) -> dict[str, Any]:
        return {
            "cookies": [{"name": "kc_sid", "value": "abc", "domain": "spa.example.test"}],
            "origins": [],
            "lasr_auth_headers": {"Authorization": "Bearer keycloak-in-memory-jwt"},
            "lasr_capture_meta": {"completed_reason": "condition_met", "final_url": "https://spa.example.test/dashboard"},
        }

    out_file = tmp_path / "state.json"
    res = capture_interactive_session(
        url="https://spa.example.test/login",
        session_id="kc-user",
        out_path=out_file,
        db_path=db,
        run_id="r-cap",
        capture_fn=_fake_capture,
    )
    assert res["captured_header_names"] == ["Authorization"]
    assert res["captured_header_count"] == 1
    assert res["completed_reason"] == "condition_met"
    assert res["final_url"] == "https://spa.example.test/dashboard"
    pstore = PersistentSessionStore(Path(f"{db}.sessions.r-cap.json"))
    prof = pstore.get_profile("kc-user")
    assert prof is not None
    assert prof["headers"]["Authorization"] == "Bearer keycloak-in-memory-jwt"


def test_multi_field_packet_validation_self_describing_mcp_and_restart_recovery(tmp_path: Path) -> None:
    db = tmp_path / "mcp.db"
    store = EventStore(db)
    adapter = HarnessAdapter(store)
    mcp = HarnessMCPServer(adapter, coordinator_token="ctok", local_coordinator=True)
    try:
        # 1. Self-describing tool schemas contain copy-pasteable hints
        tools_by_name = {t["name"]: t for t in TOOLS}
        assert "{{value}}" in tools_by_name["verify_write_restore"]["description"]
        assert "eval {js:" in tools_by_name["observe_browser"]["description"]
        assert "manual_login" in tools_by_name["observe_browser"]["description"]
        assert "actors:" in tools_by_name["replay_matrix"]["description"]

        # 2. create_run does NOT expose raw claim_token in MCP output
        created = mcp.handle({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": "create_run", "arguments": {
                "run_id": "r-mcp",
                "target": "https://app.example.test",
                "scope": ["https://app.example.test"],
                "auto_claim_worker": "w-restart",
            }},
        })
        assert created is not None
        sc = created["result"]["structuredContent"]
        assert sc["ok"] is True
        assert sc["auto_claimed"]["claim_token"] == "[CACHED_SERVER_SIDE]"
        assert sc["auto_claimed"]["claim_token_cached"] is True
        assert "remaining_budget" in sc["auto_claimed"]

        # 3. add_intents_batch reports ALL missing packet fields at once + example_packet
        bad_batch = mcp.handle({
            "jsonrpc": "2.0", "id": 2, "method": "tools/call",
            "params": {"name": "add_intents_batch", "arguments": {"packets": [{}]}},
        })
        assert bad_batch is not None
        b_sc = bad_batch["result"]["structuredContent"]
        assert b_sc["ok"] is False
        missing = set(b_sc["details"]["missing_fields"])
        assert {"schema_version", "run_id", "intent_id", "idempotency_key", "target", "scope", "budget", "lease_seconds"} <= missing
        assert "example_packet" in b_sc["details"]

        # 4. Missing top-level args on replay_matrix returns ALL missing + example_payload
        bad_rm = mcp.handle({
            "jsonrpc": "2.0", "id": 3, "method": "tools/call",
            "params": {"name": "replay_matrix", "arguments": {"run_id": "r-mcp"}},
        })
        assert bad_rm is not None
        rm_sc = bad_rm["result"]["structuredContent"]
        assert set(rm_sc["details"]["missing_arguments"]) == {"intent_id", "worker_id", "requests", "actors"}
        assert "example_payload" in rm_sc["details"]
    finally:
        adapter.close()
        store.close()

    # 5. Simulate MCP server restart (brand new EventStore + HarnessAdapter + HarnessMCPServer)
    store_restarted = EventStore(db)
    adapter_restarted = HarnessAdapter(store_restarted)
    mcp_restarted = HarnessMCPServer(adapter_restarted, coordinator_token="ctok", local_coordinator=True)
    try:
        hb = mcp_restarted.handle({
            "jsonrpc": "2.0", "id": 4, "method": "tools/call",
            "params": {"name": "heartbeat", "arguments": {
                "run_id": "r-mcp",
                "intent_id": "explore-1",
                "worker_id": "w-restart",
                "idempotency_key": "hb-after-restart",
                "usage_delta": {"tool_calls": 2, "minutes": 0.5},
            }},
        })
        assert hb is not None
        hb_sc = hb["result"]["structuredContent"]
        assert hb_sc["ok"] is True
        assert hb_sc["lease_seconds_remaining"] > 0
        assert hb_sc["remaining_budget"]["tool_calls"] == 198
        assert hb_sc["budget_summary"]["tool_calls_limit"] == 200
        assert hb_sc["budget_summary"]["tool_calls_used"] == 2

        # Unknown worker gets clear recovery error instead of opaque 'missing argument: claim_token'
        bad_w = mcp_restarted.handle({
            "jsonrpc": "2.0", "id": 5, "method": "tools/call",
            "params": {"name": "heartbeat", "arguments": {
                "run_id": "r-mcp",
                "intent_id": "explore-1",
                "worker_id": "other-worker",
                "idempotency_key": "hb-other",
            }},
        })
        assert bad_w is not None
        bw_sc = bad_w["result"]["structuredContent"]
        assert bw_sc["error"] == "claim_token_required"
        assert "recovery_actions" in bw_sc["details"]
    finally:
        adapter_restarted.close()
        store_restarted.close()


def test_observe_http_truncation_warning_and_get_evidence_disjoint_paging(tmp_path: Path) -> None:
    payload_body = ("A" * 300) + "MARKER_AT_END" + ("B" * 300)

    class _H(http.server.BaseHTTPRequestHandler):
        def log_message(self, *_a: Any) -> None:
            pass

        def do_GET(self) -> None:
            raw = payload_body.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

    srv = _ThreadedServer(("127.0.0.1", 0), _H)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    store = EventStore(tmp_path / "trunc.db")
    adapter = HarnessAdapter(store)
    try:
        base = f"http://127.0.0.1:{port}"
        created = adapter.create_run(
            run_id="r-trunc", target=base, scope=[base], auto_claim_worker="w1",
        )
        ctok = created["auto_claimed"]["claim_token"]
        obs = adapter.observe_http(
            run_id="r-trunc", intent_id="explore-1", worker_id="w1",
            claim_token=ctok, url=f"{base}/big", max_bytes=128,
        )
        assert obs["truncated"] is True
        assert obs["max_bytes"] == 128
        assert "truncation_warning" in obs
        assert obs["evidence_ref"] in obs["truncation_warning"]

        # Disjoint paging on get_evidence with consistent 'body' field
        p1 = adapter.get_evidence("r-trunc", obs["evidence_ref"], offset=0, max_bytes=50)
        p2 = adapter.get_evidence("r-trunc", obs["evidence_ref"], offset=p1["next_offset"], max_bytes=50)
        assert p1["body"] == p1["content_text"]
        assert p1["slice_start"] == 0 and p1["slice_end"] == 50
        assert p2["slice_start"] == 50 and p2["slice_end"] == 100
        assert p1["truncated"] is True and "truncation_warning" in p1
        assert p1["body"] + p2["body"] == payload_body[:100]
    finally:
        adapter.close()
        store.close()
        srv.shutdown()
        srv.server_close()


def test_replay_matrix_partial_scope_denied_dict_body_and_diff_redaction(tmp_path: Path) -> None:
    class _H(http.server.BaseHTTPRequestHandler):
        def log_message(self, *_a: Any) -> None:
            pass

        def do_GET(self) -> None:
            if self.path == "/redirect-oos":
                self.send_response(302)
                self.send_header("Location", "https://outside.invalid/login")
                self.end_headers()
                return
            body = json.dumps({
                "user": "alice" if self.headers.get("X-Actor") == "a" else "bob",
                "support_chat_token": "chat_tok_secret_a_999" if self.headers.get("X-Actor") == "a" else "chat_tok_secret_b_888",
            }).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self) -> None:
            ln = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(ln)
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(raw)

    srv = _ThreadedServer(("127.0.0.1", 0), _H)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        base = f"http://127.0.0.1:{port}"
        res = run_replay_matrix(
            requests=[
                {"label": "oos", "method": "GET", "url": f"{base}/redirect-oos"},
                {"label": "ok-get", "method": "GET", "url": f"{base}/api/profile"},
                {"label": "ok-post", "method": "POST", "url": f"{base}/api/echo", "body": {"k": "v"}},
            ],
            actors={
                "alice": {"headers": {"X-Actor": "a"}},
                "bob": {"headers": {"X-Actor": "b"}},
            },
            include_stripped_auth=False,
            run_scope=[base],
            network_guard=NetworkGuard(allow_private=True),
        )
        assert res["partial_results"] is True
        assert res["scope_denied_count"] == 1
        assert len(res["rows"]) == 3
        assert res["rows"][0]["scope_denied"] is True
        assert res["rows"][1]["baseline_status"] == 200
        assert res["rows"][2]["baseline_status"] == 200
        # Secret support_chat_token must NEVER appear raw in value_diffs
        dumped = json.dumps(res)
        assert "chat_tok_secret_a_999" not in dumped
        assert "chat_tok_secret_b_888" not in dumped
        assert "[REDACTED_FIELD:sha256:" in dumped

        # Direct compare_responses check
        diff = compare_responses(
            {"status": 200, "body": '{"intercom_token":"raw-secret-1"}'},
            {"status": 200, "body": '{"intercom_token":"raw-secret-2"}'},
        )
        assert "raw-secret-1" not in json.dumps(diff)
    finally:
        srv.shutdown()
        srv.server_close()


def test_csrf_readback_suppresses_fp_and_cspt_path_mode() -> None:
    state = {"bio": "original"}

    class _H(http.server.BaseHTTPRequestHandler):
        def log_message(self, *_a: Any) -> None:
            pass

        def do_GET(self) -> None:
            raw = json.dumps(state).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(raw)

        def do_POST(self) -> None:
            # Returns 200 even when CSRF missing, but ONLY mutates if X-CSRF-Token is present!
            ln = int(self.headers.get("Content-Length") or 0)
            body = json.loads(self.rfile.read(ln).decode() or "{}")
            if self.headers.get("X-CSRF-Token") == "valid-tok":
                state["bio"] = body.get("bio", state["bio"])
            raw = json.dumps({"ok": True}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(raw)

    srv = _ThreadedServer(("127.0.0.1", 0), _H)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        base = f"http://127.0.0.1:{port}"
        res = audit_csrf_enforcement(
            url=f"{base}/api/bio",
            method="POST",
            run_scope=[base],
            headers={"X-CSRF-Token": "valid-tok"},
            json_body={"bio": "mutated-val"},
            csrf_header="X-CSRF-Token",
            readback_url=f"{base}/api/bio",
            readback_marker="mutated-val",
            network_guard=NetworkGuard(allow_private=True),
        )
        assert res["checks"]["missing_csrf_token"]["state_changed"] is False
        assert res["checks"]["missing_csrf_token"]["false_positive_suppressed"] is True
        assert all(f["check"] != "csrf_missing_token_accepted" for f in res["findings"])
    finally:
        srv.shutdown()
        srv.server_close()

    # CSPT path-param mode
    seen_urls: list[str] = []

    def _fetcher(u: str) -> list[dict[str, Any]]:
        seen_urls.append(u)
        if "lasrpathcheck" in u:
            return [{"method": "GET", "url": "https://app.example/api/users/me/../../lasrpathcheck"}]
        return [{"method": "GET", "url": "https://app.example/api/users/me/lasrpathctrl"}]

    cspt = audit_client_path_resolution(
        base_url="https://app.example/users/{id}/settings",
        param_name="id",
        expected_api_prefix="/api/users/me/",
        browser_fetcher=_fetcher,
    )
    assert cspt["injection_mode"] == "path"
    assert seen_urls[0] == "https://app.example/users/lasrpathctrl/settings"
    assert "lasrpathctrl%2F..%2Flasrpathcheck" in seen_urls[1]
    assert cspt["finding_count"] == 1
    assert cspt["findings"][0]["check"] == "client_side_path_prefix_escape"


def test_recon_signal_quality_js_components_oauth_schema_and_sitemap(tmp_path: Path) -> None:
    # 1. JS analyzer downranks webpack shim & vendor chunks to info
    webpack_src = (
        'function __webpack_require__(e){for(var k in e){dst[k]=e[k];} '
        'return eval("require")(e);}'
    )
    js_res = analyze_js_source(webpack_src, source_name="chunk-vendors.abc123.js")
    assert js_res["vendor_findings_downranked"] >= 1
    assert js_res["application_finding_count"] == 0
    assert all(f["severity"] == "info" and f.get("vendor_library") is True for f in js_res["findings"])

    # 2. Component matcher auto-ingests JS chunk inventories & sourcemaps from EventStore
    store = EventStore(tmp_path / "recon.db")
    adapter = HarnessAdapter(store)
    try:
        adapter.create_run(
            run_id="r-rec", target="https://app.example.test",
            scope=["https://app.example.test"],
        )
        js_blob = json.dumps({
            "url": "https://app.example.test/_next/static/chunks/main.js",
            "inventory": {
                "script_sources": ["https://app.example.test/static/jquery-3.6.0.min.js"],
                "webpack_chunks": ["/_next/static/chunks/framework.js"],
                "source_maps": [],
                "next_actions": ["deadbeef" * 5],
            },
            "sourcemaps": [{"sources": ["webpack:///node_modules/axios/lib/axios.js"]}],
        }).encode()
        sha = store.put_evidence(js_blob, "application/json", run_id="r-rec", tool="harness_js_analysis")
        store.append("harness.evidence_recorded", {
            "run_id": "r-rec", "tool": "harness_js_analysis", "sha256": sha,
            "url": "https://app.example.test/_next/static/chunks/main.js",
        })
        comps = extract_components_from_run(store, "r-rec")
        comp_names = {c["name"] for c in comps}
        assert {"jquery", "next", "axios"} <= comp_names

        # 3. Sitemap separates out-of-scope third-party dependencies by default
        store.append("browser.network", {
            "run_id": "r-rec",
            "records": [
                {"url": "https://app.example.test/api/v1/me", "method": "GET", "status": 200},
                {"url": "https://dev.visualwebsiteoptimizer.com/j.php", "method": "GET", "status": 200},
                {"url": "https://www.google.com/recaptcha/api.js", "method": "GET", "status": 200},
            ],
        })
        smap = build_run_sitemap(store, "r-rec")
        assert smap["hosts"] == ["app.example.test"]
        assert smap["third_party_dependencies"]["host_count"] == 2
        assert "dev.visualwebsiteoptimizer.com" in smap["third_party_dependencies"]["hosts"]
    finally:
        adapter.close()
        store.close()

    # 4. Schema auditor restricts shadow endpoints to spec server hosts
    spec = parse_openapi_spec({
        "openapi": "3.0.3",
        "info": {"title": "API", "version": "1.0"},
        "servers": [{"url": "https://api.example.test"}],
        "paths": {"/v1/me": {"get": {"operationId": "getMe", "responses": {"200": {"description": "ok"}}}}},
    })
    diff = diff_spec_vs_coverage(spec, [
        {"method": "GET", "host": "api.example.test", "path": "/v1/me"},
        {"method": "GET", "host": "api.example.test", "path": "/v1/secret"},
        {"method": "GET", "host": "other-service.example.test", "path": "/health"},
    ])
    assert diff["shadow_endpoint_count"] == 1
    assert diff["shadow_endpoints"][0]["path"] == "/v1/secret"
    assert diff["ignored_cross_host_count"] == 1

    # 5. Auth audit follows BFF entry redirect to authorize URL without false 'missing state'
    class _BffH(http.server.BaseHTTPRequestHandler):
        def log_message(self, *_a: Any) -> None:
            pass

        def do_GET(self) -> None:
            self.send_response(302)
            self.send_header(
                "Location",
                "https://idp.external.invalid/oauth2/authorize?client_id=c1&response_type=code"
                "&state=longrandomstatevalue123456&redirect_uri=https://app.example/cb",
            )
            self.end_headers()

    srv = _ThreadedServer(("127.0.0.1", 0), _BffH)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        base = f"http://127.0.0.1:{port}"
        offline_warn = audit_oauth_authorize_url(f"{base}/auth/login")
        assert any("BFF/login entry URL" in w for w in offline_warn["url_warnings"])

        live = audit_oauth_entry_url(
            f"{base}/auth/login",
            run_scope=[base],
            network_guard=NetworkGuard(allow_private=True),
        )
        assert live["resolved_from_redirect"] is True
        assert live["has_state"] is True
        checks = {f["check"] for f in live["findings"]}
        assert "oauth_missing_state" not in checks
        assert "oauth_missing_pkce" in checks
    finally:
        srv.shutdown()
        srv.server_close()


def test_transparent_lessons_recall_target_filtering_and_doctor_checks(tmp_path: Path, monkeypatch: Any) -> None:
    db = tmp_path / "les.db"
    store = EventStore(db)
    adapter = HarnessAdapter(store)
    try:
        adapter.lessons(
            action="record",
            title="Linkplay OTA uppercase signing",
            lesson="Linkplay firmware OTA requests require uppercase MD5 signing.",
            tags=["linkplay", "ota"],
            stack=["firmware"],
            outcome="technique",
            target_hint="ota.linkplay.test",
        )
        # Recall with non-matching query must report count=0, total_stored=1, and explain why!
        miss = adapter.lessons(action="recall", query="unrelated_foobar_xyz")
        assert miss["count"] == 0
        assert miss["matched_count"] == 0
        assert miss["total_stored"] == 1
        assert "recall_note" in miss
        assert "available_facets" in miss
        assert "linkplay" in miss["available_facets"]["tags"]

        # create_run filters recalled lessons by target/scope
        other_run = adapter.create_run(
            run_id="r-other", target="https://shop.other.test", scope=["https://shop.other.test"]
        )
        assert "recalled_lessons" not in other_run
        matching_run = adapter.create_run(
            run_id="r-lp", target="https://ota.linkplay.test", scope=["https://ota.linkplay.test"]
        )
        assert matching_run.get("recalled_lessons")
    finally:
        adapter.close()
        store.close()

    # Doctor checks include camoufox_compat, mailbox_aliases, and headed_capture on Linux
    doc = collect_doctor_report(env={"LASR_CONFIG_DIR": str(tmp_path / "cfg")})
    ids = {c["id"] for c in doc["checks"]}
    assert {"camoufox_compat", "mailbox_aliases"} <= ids


def test_binary_ingest_offset_search_recipe_transforms_artifact_intent_and_ble(tmp_path: Path) -> None:
    # 1. Binary artifact ingest + binary-aware search_evidence with exact 0x byte offsets
    fw_dir = tmp_path / "firmware"
    fw_dir.mkdir()
    fw_bytes = (
        b"\x7fELF\x02\x01\x01\x00"
        + (b"\x00" * 56)
        + b"LINKPLAY_OTA_SECRET_KEY=abc123\x00"
        + b"\xde\xad\xbe\xef"
        + "WideToken".encode("utf-16le")
    )
    (fw_dir / "boot.elf").write_bytes(fw_bytes)

    store = EventStore(tmp_path / "iot.db")
    adapter = HarnessAdapter(store)
    try:
        adapter.create_run(
            run_id="r-iot",
            target="ble:AA:BB:CC:DD:EE:FF",
            scope=["ble:AA:BB:CC:DD:EE:FF", "https://ota.example.test"],
        )
        # Lightweight artifact intent (no short-TTL friction, 7-day lease allowed)
        art_intent = adapter.add_intent({
            "schema_version": SCHEMA_VERSION,
            "run_id": "r-iot",
            "intent_id": "re-1",
            "idempotency_key": "re-intent-k1",
            "target": "ble:AA:BB:CC:DD:EE:FF",
            "scope": ["ble:AA:BB:CC:DD:EE:FF"],
            "objective": "Disassemble boot.elf and probe BLE GATT",
            "budget": {"tool_calls": 100, "minutes": 240, "tokens": None},
            "intent_mode": "artifact",
            "lease_seconds": 172800,
        })
        assert art_intent["packet"]["intent_mode"] == "artifact"
        claimed = adapter.claim(
            run_id="r-iot", intent_id="re-1", worker_id="re-worker",
            idempotency_key="claim-re-1",
        )
        ctok = claimed["claim_token"]

        ing = adapter.ingest_artifacts(
            run_id="r-iot", path=str(fw_dir), intent_id="re-1",
            worker_id="re-worker", claim_token=ctok, label="fw",
        )
        assert ing["ingested_count"] == 1
        art0 = ing["artifacts"][0]
        assert art0["magic_type"] == "ELF binary"
        assert art0["strings_with_offsets"]

        # Binary search (ASCII, UTF-16LE, hex) returns exact byte offsets
        s_ascii = search_run_evidence(store, "r-iot", query="LINKPLAY_OTA_SECRET_KEY")
        assert s_ascii["match_count"] == 1
        assert s_ascii["matches"][0]["offsets"][0]["offset"] == 64
        assert s_ascii["matches"][0]["offsets"][0]["offset_hex"] == "0x40"

        s_hex = search_run_evidence(store, "r-iot", query="hex:deadbeef")
        assert s_hex["match_count"] == 1
        assert s_hex["matches"][0]["offsets"][0]["encoding"] == "hex"

        s_u16 = search_run_evidence(store, "r-iot", query="WideToken", encoding="utf16le")
        assert s_u16["match_count"] == 1
        assert s_u16["matches"][0]["offsets"][0]["encoding"] == "utf16le"

        # 2. Scope-checked observe_ble with injectable backend + sitemap projection
        def _fake_ble(**kwargs: Any) -> dict[str, Any]:
            if kwargs["action"] == "read":
                return {"frame": {"raw_hex": "4f4b", "raw_base64": "T0s=", "byte_length": 2, "ascii_preview": "OK"}}
            return {"services": [{"uuid": "180a", "characteristics": [{"uuid": "2a29", "properties": ["read"]}]}]}

        ble_res = adapter.observe_ble(
            run_id="r-iot", intent_id="re-1", worker_id="re-worker", claim_token=ctok,
            action="read", device_address="AA:BB:CC:DD:EE:FF",
            service_uuid="180a", char_uuid="2a29", ble_backend=_fake_ble,
        )
        assert ble_res["frame"]["ascii_preview"] == "OK"
        assert ble_res["evidence_ref"].startswith("sha256:")
        smap = adapter.sitemap(run_id="r-iot")
        assert any(ep["host"] == "ble:aa:bb:cc:dd:ee:ff" and ep["path"] == "/180a/2a29" for ep in smap["endpoints"])

        # Out-of-scope BLE device is rejected
        try:
            adapter.observe_ble(
                run_id="r-iot", intent_id="re-1", worker_id="re-worker", claim_token=ctok,
                action="read", device_address="11:22:33:44:55:66",
                char_uuid="2a29", ble_backend=_fake_ble,
            )
            raise AssertionError("expected HarnessScopeError for out-of-scope BLE MAC")
        except HarnessError as exc:
            assert "scope" in str(exc).lower()
    finally:
        adapter.close()
        store.close()

    # 3. Declarative pre_transforms & post_transforms in probe_recipe (e.g. Linkplay signing + CRC32)
    captured_req: dict[str, Any] = {}

    def _fake_observer(**kwargs: Any) -> dict[str, Any]:
        captured_req.update(kwargs)
        resp_body = json.dumps({"payload_b64": base64.b64encode(b"ota-ok").decode()})
        return {"evidence_ref": "sha256:" + ("a" * 64), "status": 200, "body": resp_body, "response_headers": {}}

    rec = run_probe_recipe(
        steps=[{
            "name": "ota-sign",
            "method": "POST",
            "url": "https://ota.example.test/check?sig={{sig}}&crc={{crc}}",
            "pre_transforms": [
                {"name": "sig", "op": "hmac_md5", "input": "{{device_id}}:v1", "key": "ksecret", "uppercase": True},
                {"name": "crc", "op": "crc32_hex", "input": "{{device_id}}:v1", "uppercase": True},
            ],
            "extract": {"raw_b64": "json:payload_b64"},
            "post_transforms": [
                {"name": "decoded_status", "op": "base64_decode", "input": "{{raw_b64}}"},
            ],
            "assert_status": 200,
        }],
        initial_vars={"device_id": "LP-100"},
        run_scope=["https://ota.example.test"],
        observer=_fake_observer,
    )
    expected_sig = hmac.new(b"ksecret", b"LP-100:v1", hashlib.md5).hexdigest().upper()
    expected_crc = f"{(zlib.crc32(b'LP-100:v1') & 0xFFFFFFFF):08X}"
    assert f"sig={expected_sig}" in captured_req["url"]
    assert f"crc={expected_crc}" in captured_req["url"]
    assert rec["extracted_vars"]["decoded_status"] == "ota-ok"
    assert rec["all_assertions_passed"] is True
