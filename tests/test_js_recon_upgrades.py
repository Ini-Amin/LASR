"""JS recon upgrades: webpack registry enumeration, orphaned sourcemap
recovery, backward auth-sink tracing, CVE->sink linkage, chunk diff,
and Next.js RSC forge workflow steps."""
from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path


from lasr.js_analyzer import (
    analyze_js_chunks,
    analyze_js_source,
    extract_webpack_chunk_candidates,
)
from lasr.network_guard import NetworkGuard
from lasr.store import EventStore


# --- 1. webpack registry -------------------------------------------------

def test_extract_webpack_chunk_candidates_next_runtime():
    src = (
        'var p="/_next/static/chunks/";'
        'f=e=>p+e+"."+{2934:"a1b2c3d4e5f6a7b8",3801:"0011223344556677",'
        '42:"deadbeefcafe1234"}[e]+".js"'
    )
    got = extract_webpack_chunk_candidates(
        src, base_url="https://shop.example/")
    assert got == [
        "https://shop.example/_next/static/chunks/2934.a1b2c3d4e5f6a7b8.js",
        "https://shop.example/_next/static/chunks/3801.0011223344556677.js",
        "https://shop.example/_next/static/chunks/42.deadbeefcafe1234.js",
    ]


def test_analyze_js_source_inventory_lists_webpack_chunks():
    src = ('x="/_next/static/chunks/";'
           'f=e=>x+e+"."+{7:"0123456789abcdef",8:"fedcba9876543210",'
           '9:"aaaaaaaaaaaaaaaa"}[e]+".js"')
    res = analyze_js_source(src)
    chunks = res["inventory"]["webpack_chunks"]
    assert any("7.0123456789abcdef.js" in c for c in chunks)
    assert len(chunks) >= 3


# --- 4. backward auth-sink tracing ---------------------------------------

def test_logic_defined_auth_sinks_detected():
    code = (
        'const k = createHmac("sha256", "super-secret-key-material-123");\n'
        'const h = {"Authorization": "Bearer " + token};\n'
        'crypto.subtle.importKey("raw", keyMaterial, {}, false, ["sign"]);\n'
        'if (user.role === "admin") { showAdmin(); }\n'
    )
    res = analyze_js_source(code)
    details = " ".join(
        f["detail"] for f in res["findings"]
        if f["check"] == "logic_defined_auth_sink")
    assert "[signing_key]" in details
    assert "[auth_header_construction]" in details
    assert "[webcrypto_key_material]" in details
    assert "[client_side_role_gate]" in details


# --- 1+2+5. chunk discovery + orphaned sourcemap + inventory -------------

_RUNTIME_JS = (
    'var p="/_next/static/chunks/";'
    'f=e=>p+e+"."+{42:"deadbeefcafe1234",43:"0011223344556677",'
    '44:"8899aabbccddeeff",45:"0123456789abcdef"}[e]+".js";'
)
_CHUNK42_JS = '$(el).html(userInput); fetch("/api/v2/orders");'
_ORPHAN_MAP = json.dumps({
    "version": 3,
    "sources": ["src/orders.ts"],
    "sourcesContent": [
        "fetch('/internal/orders'); el.innerHTML = q;"],
})


def _lab_server():
    routes = {
        "/_next/static/chunks/runtime.js": (_RUNTIME_JS, "application/javascript"),
        "/_next/static/chunks/42.deadbeefcafe1234.js": (_CHUNK42_JS, "application/javascript"),
        "/_next/static/chunks/42.deadbeefcafe1234.js.map": (_ORPHAN_MAP, "application/json"),
    }

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_GET(self):
            body, ctype = routes.get(
                self.path.split("?", 1)[0],
                ("not found", "text/plain"))
            status = 200 if self.path.split("?", 1)[0] in routes else 404
            payload = body.encode()
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def test_analyze_js_chunks_registry_orphan_map_and_inventory():
    server = _lab_server()
    try:
        port = server.server_address[1]
        base = f"http://127.0.0.1:{port}"
        report = analyze_js_chunks(
            url=f"{base}/_next/static/chunks/runtime.js",
            run_scope=[base], intent_scope=[base],
            network_guard=NetworkGuard(allow_private=True),
            timeout=5.0,
        )
    finally:
        server.shutdown()
        server.server_close()

    assert any("42.deadbeefcafe1234.js" in u for u in report["chunk_urls"])
    checks = {f["check"] for f in report["findings"]}
    assert "orphaned_source_map" in checks
    assert report["orphaned_sourcemap_count"] >= 1
    api_paths = set(report["inventory"]["api_paths"])
    assert "/api/v2/orders" in api_paths       # from fetched chunk
    assert "/internal/orders" in api_paths     # recovered from orphan map source
    inv = {e["url"]: e for e in report["chunk_inventory"]}
    chunk_entry = next(
        e for u, e in inv.items() if u.endswith("42.deadbeefcafe1234.js"))
    assert chunk_entry["sha256"]
    assert "/api/v2/orders" in chunk_entry["api_paths"]


def test_analyze_js_chunks_orphan_probe_can_be_disabled():
    server = _lab_server()
    try:
        port = server.server_address[1]
        base = f"http://127.0.0.1:{port}"
        report = analyze_js_chunks(
            url=f"{base}/_next/static/chunks/runtime.js",
            run_scope=[base], intent_scope=[base],
            network_guard=NetworkGuard(allow_private=True),
            timeout=5.0,
            probe_orphaned_sourcemaps=False,
        )
    finally:
        server.shutdown()
        server.server_close()
    assert all(f["check"] != "orphaned_source_map"
               for f in report["findings"])


# --- 5. chunk diff ---------------------------------------------------------

def test_diff_chunk_inventories_and_surface_snapshot():
    from lasr.surface_diff import diff_chunk_inventories, diff_surface_snapshots

    base_inv = {
        "https://x/_next/static/chunks/1.aaaa.js": {
            "sha256": "aaaa", "api_paths": ["/api/v1/items"]},
        "https://x/_next/static/chunks/2.bbbb.js": {
            "sha256": "bbbb", "api_paths": []},
    }
    curr_inv = {
        "https://x/_next/static/chunks/1.aaaa.js": {
            "sha256": "cccc", "api_paths": ["/api/v1/items", "/api/v2/orders"]},
        "https://x/_next/static/chunks/3.dddd.js": {
            "sha256": "dddd", "api_paths": ["/internal/new"]},
    }
    diff = diff_chunk_inventories(base_inv, curr_inv)
    assert diff["summary"]["changed_count"] == 1
    assert diff["summary"]["added_count"] == 1
    assert diff["summary"]["removed_count"] == 1
    assert "/api/v2/orders" in diff["new_api_paths"]
    assert "/internal/new" in diff["new_api_paths"]

    snap_base = {"spa_metadata": {"chunks": [
        {"url": "https://x/c1.js", "sha256": "a1", "api_paths": ["/a"]}]}}
    snap_curr = {"spa_metadata": {"chunks": [
        {"url": "https://x/c1.js", "sha256": "b2", "api_paths": ["/a", "/b"]}]}}
    snap_diff = diff_surface_snapshots(snap_base, snap_curr)
    assert snap_diff["chunk_diff"]["summary"]["changed_count"] == 1
    assert snap_diff["summary"]["changed_chunks"] == 1


def test_diff_run_chunk_inventories_from_store(tmp_path: Path):
    from lasr.harness import HarnessAdapter
    from lasr.surface_diff import diff_run_chunk_inventories

    store = EventStore(tmp_path / "lasr.db")
    try:
        adapter = HarnessAdapter(store)
        for run_id, sha in (("run-a", "aaaa1111"), ("run-b", "bbbb2222")):
            adapter.create_run(run_id=run_id, target="https://lab.invalid",
                               scope=["https://lab.invalid"])
            blob = {"chunk_inventory": [{
                "url": "https://lab.invalid/c1.js", "sha256": sha,
                "api_paths": ["/api/v1"] if sha.startswith("a") else ["/api/v2"],
            }]}
            digest = store.put_evidence(
                json.dumps(blob).encode(), "application/json",
                run_id=run_id, tool="harness_js_analysis")
            store.append("harness.evidence_recorded", {
                "run_id": run_id, "tool": "harness_js_analysis",
                "sha256": digest,
            })
        diff = diff_run_chunk_inventories(store, "run-a", "run-b")
    finally:
        adapter.close()
        store.close()
    assert diff["summary"]["changed_count"] == 1
    assert diff["new_api_paths"] == ["/api/v2"]


# --- 3. CVE -> sink linkage ------------------------------------------------

def test_link_advisories_to_js_sinks_pure():
    from lasr.component_matcher import link_advisories_to_js_sinks

    res = analyze_js_source("$(el).html(userInput);")
    matches = [{
        "component": "jquery", "version": "3.4.1",
        "cve": "CVE-2020-11022", "severity": "medium",
        "title": "jQuery HTML parsing XSS (< 3.5.0)",
    }]
    linked = link_advisories_to_js_sinks(matches, res["findings"])
    assert linked
    assert linked[0]["cve"] == "CVE-2020-11022"
    assert linked[0]["confidence"] == "advisory_plus_sink_candidate"


def test_match_components_harness_links_run_js_findings(tmp_path: Path):
    from lasr.harness import HarnessAdapter

    store = EventStore(tmp_path / "lasr.db")
    try:
        adapter = HarnessAdapter(store)
        adapter.create_run(run_id="run-cve", target="https://lab.invalid",
                           scope=["https://lab.invalid"])
        adapter.add_intent({
            "schema_version": "0.1.0", "run_id": "run-cve",
            "intent_id": "intent-cve", "idempotency_key": "task-cve-1",
            "target": "https://lab.invalid",
            "scope": ["https://lab.invalid"],
            "objective": "cve sink link", "constraints": [],
            "budget": {"tool_calls": 10, "minutes": 5},
            "evidence_required": ["response"], "lease_seconds": 60,
        })
        res = analyze_js_source("$(el).html(userInput);")
        _blob = json.dumps({"findings": res["findings"]}).encode()
        digest = store.put_evidence(
            _blob,
            "application/json", run_id="run-cve",
            tool="harness_js_analysis")
        store.append("harness.evidence_recorded", {
            "run_id": "run-cve", "intent_id": "intent-cve",
            "worker_id": "w1", "tool": "harness_js_analysis",
            "sha256": digest, "kind": "response",
            "media_type": "application/json", "source": "http_observation",
            "attempt": 0, "url": "https://lab.invalid/app.js",
            "byte_length": len(_blob),
            "finding_count": len(res["findings"]),
        })
        report = adapter.match_components(
            run_id="run-cve",
            components=[{"name": "jquery", "version": "3.4.1"}])
    finally:
        adapter.close()
        store.close()
    assert report["match_count"] >= 1
    assert report["sink_linked_count"] >= 1
    assert report["sink_linked_candidates"][0]["cve"] == "CVE-2020-11022"


# --- 6. RSC forge ------------------------------------------------------------

def test_workflow_rsc_forge_headers(monkeypatch):
    import lasr.workflow_verifier as wmod

    captured: dict = {}

    def fake_obs(**kwargs):
        captured.update(kwargs)
        return {"status": 200, "body": "protected-rsc", "body_sha256": "x",
                "auth_fingerprints": {}, "request_url": kwargs.get("url")}

    monkeypatch.setattr(wmod, "perform_observation", fake_obs)
    report = wmod.run_workflow_check(
        steps=[{"name": "admin", "method": "GET",
                "url": "https://lab.invalid/admin/settings",
                "rsc_forge": True}],
        run_scope=["https://lab.invalid"],
        intent_scope=["https://lab.invalid"])
    headers = captured["headers"]
    assert headers["RSC"] == "1"
    assert "%5B%22%22" in headers["Next-Router-State-Tree"]
    assert headers["Next-Url"] == "/admin/settings"
    assert report["step_traces"][0]["rsc_forge"] is True


def test_extract_webpack_candidates_modern_next_runtime_format():
    # Trimmed from a real Next.js webpack runtime (`__webpack_require__.u`):
    # ternary literal specials + default branch with id alias + public path.
    src = (
        'd.u=e=>3842===e?"static/chunks/3842-cc4f39fa50ab8b93.js":'
        '5815===e?"static/chunks/5815-d8031b63deff867d.js":'
        '"static/chunks/"+(3862===e?"1a258343":e)+"."+'
        '({124:"f7093180ce5afc9d",2435:"ba4458ea267950e1",'
        '3862:"4566613f982c0291"})[e]+".js",d.p="/_next/";'
    )
    got = extract_webpack_chunk_candidates(
        src, base_url="https://shop.example/_next/static/chunks/webpack-x.js")
    assert got == [
        "https://shop.example/_next/static/chunks/3842-cc4f39fa50ab8b93.js",
        "https://shop.example/_next/static/chunks/5815-d8031b63deff867d.js",
        "https://shop.example/_next/static/chunks/124.f7093180ce5afc9d.js",
        "https://shop.example/_next/static/chunks/2435.ba4458ea267950e1.js",
        "https://shop.example/_next/static/chunks/1a258343.4566613f982c0291.js",
    ]
