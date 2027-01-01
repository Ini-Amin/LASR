"""Field-friction fixes: derived subdomain scope, Firefox cookie import,
validate-result dry-run, compact status summary and imap folder search flags.
"""
from __future__ import annotations

import io
import json
import sqlite3
import sys
from pathlib import Path

import pytest

from lasr import cli
from lasr.harness import (
    HarnessAdapter,
    HarnessError,
    _normalize_scope_path,
    _parse_scope_entry,
    scope_entry_allowed,
)
from lasr.harness_cli import _summarize_status
from lasr.harness_observation import url_within_scope
from lasr.store import EventStore
from lasr.traffic_replay import TrafficReplayError, import_firefox_cookies
from lasr.url_policy import parse_strict_url


def _packet(intent_id: str, *, status: str = "rejected",
            test_class: str = "recon", host: str = "lab.invalid") -> dict:
    return {
        "schema_version": "0.1.0",
        "run_id": "run-1",
        "intent_id": intent_id,
        "idempotency_key": f"res-{intent_id}",
        "status": status,
        "summary": "dry-run validation packet",
        "evidence_refs": [],
        "coverage_delta": [{
            "host": host, "method": "GET", "path": "/api/status",
            "test_class": test_class, "status": "tested",
        }],
        "blockers": [],
        "next_intent": None,
        "usage": {"tool_calls": 2, "minutes": 1.0, "tokens": None},
    }


def _make_adapter(tmp_path: Path, *, scope: list[str] | None = None,
                  **kwargs) -> tuple[EventStore, HarnessAdapter]:
    store = EventStore(tmp_path / "lasr.db")
    adapter = HarnessAdapter(store)
    adapter.create_run(
        run_id="run-1", target="https://lab.invalid",
        scope=scope or ["https://lab.invalid"], **kwargs,
    )
    adapter.add_intent({
        "schema_version": "0.1.0",
        "run_id": "run-1",
        "intent_id": "intent-1",
        "idempotency_key": "task-v078-1",
        "target": "https://lab.invalid",
        "scope": ["https://lab.invalid"],
        "objective": "field fixes",
        "constraints": [],
        "budget": {"tool_calls": 20, "minutes": 10, "tokens": 50000},
        "evidence_required": ["response"],
        "lease_seconds": 60,
    })
    return store, adapter


# -- derived subdomain scope ---------------------------------------------------


def test_allow_subdomains_freezes_wildcard_entries(tmp_path: Path) -> None:
    store = EventStore(tmp_path / "lasr.db")
    adapter = HarnessAdapter(store)
    try:
        reply = adapter.create_run(
            run_id="run-1", target="https://www.vinted.com",
            scope=["www.vinted.com", "badger.it.vinted.com",
                   "*.integrations.vintedgo.com"],
            allow_subdomains=True,
        )
        scope = reply["scope"]
        assert "*.www.vinted.com" in scope
        assert "*.badger.it.vinted.com" in scope
        # existing wildcard entries are never re-derived
        assert "*.integrations.vintedgo.com" in scope
        assert not any(entry.startswith("*.*") for entry in scope)
        assert reply["derived_subdomain_bases"] == [
            "badger.it.vinted.com", "www.vinted.com"]
        # a frontend/API subdomain is now inside the frozen run scope
        parsed = parse_strict_url(
            "https://core.www.vinted.com/api/v2/users/current")
        assert url_within_scope(
            parsed, scope, _parse_scope_entry, _normalize_scope_path)
        # and an intent may narrow to that concrete subdomain
        assert scope_entry_allowed("core.www.vinted.com", scope)
    finally:
        adapter.close()
        store.close()


def test_allow_subdomains_preserves_scheme_path_port_and_skips_ip(tmp_path: Path) -> None:
    store = EventStore(tmp_path / "lasr.db")
    adapter = HarnessAdapter(store)
    try:
        reply = adapter.create_run(
            run_id="run-1", target="lab",
            scope=[
                "https://app.example.com/v1",
                "api.example.com:8443",
                "127.0.0.1",
                "localhost",
                "*.already-wild.com",
            ],
            allow_subdomains=True,
        )
        scope = reply["scope"]
        assert "https://*.app.example.com/v1" in scope
        assert "*.api.example.com:8443" in scope
        assert not any(e.startswith("*.127.0.0.1") for e in scope)
        assert not any(e.startswith("*.localhost") for e in scope)
        assert not any("already-wild" in e and e.startswith("*.*") for e in scope)
    finally:
        adapter.close()
        store.close()


def test_without_flag_exact_host_stays_exact(tmp_path: Path) -> None:
    store = EventStore(tmp_path / "lasr.db")
    adapter = HarnessAdapter(store)
    try:
        reply = adapter.create_run(
            run_id="run-1", target="https://www.vinted.com",
            scope=["www.vinted.com"],
        )
        assert reply["scope"] == ["www.vinted.com"]
        assert "derived_subdomains" not in reply
        parsed = parse_strict_url("https://core.www.vinted.com/")
        assert not url_within_scope(
            parsed, reply["scope"], _parse_scope_entry,
            _normalize_scope_path)
        assert not scope_entry_allowed("core.www.vinted.com", reply["scope"])
    finally:
        adapter.close()
        store.close()


# -- MCP allowed_scopes gates derived subdomains ------------------------------


def test_mcp_allowed_scopes_gates_derived_subdomains(tmp_path: Path) -> None:
    from lasr.harness_mcp import HarnessMCPServer

    store = EventStore(tmp_path / "lasr.db")
    adapter = HarnessAdapter(store)
    try:
        server = HarnessMCPServer(adapter, allowed_scopes=["www.example.com"])
        resp = server.handle({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": "create_run", "arguments": {
                "run_id": "run-x", "target": "example",
                "scope": ["www.example.com"], "allow_subdomains": True,
            }},
        })
        payload = resp["result"]["structuredContent"]
        assert payload["ok"] is False
        assert payload["error"] == "scope"
        assert "derived subdomain" in payload["message"]

        server2 = HarnessMCPServer(
            adapter, allowed_scopes=["www.example.com", "*.www.example.com"])
        resp2 = server2.handle({
            "jsonrpc": "2.0", "id": 2, "method": "tools/call",
            "params": {"name": "create_run", "arguments": {
                "run_id": "run-y", "target": "example",
                "scope": ["www.example.com"], "allow_subdomains": True,
            }},
        })
        payload2 = resp2["result"]["structuredContent"]
        assert payload2["ok"] is True
        assert "*.www.example.com" in payload2["scope"]
    finally:
        adapter.close()
        store.close()


# -- Firefox cookies.sqlite import ---------------------------------------------


def _write_cookie_db(profile: Path) -> Path:
    profile.mkdir(parents=True, exist_ok=True)
    db = profile / "cookies.sqlite"
    conn = sqlite3.connect(db)
    conn.execute(
        "CREATE TABLE moz_cookies ("
        "id INTEGER PRIMARY KEY, originAttributes TEXT, name TEXT, value TEXT,"
        "host TEXT, path TEXT, expiry INTEGER, lastAccessed INTEGER,"
        "creationTime INTEGER, isSecure INTEGER, isHttpOnly INTEGER,"
        "inBrowserElement INTEGER, sameSite INTEGER, rawSameSite INTEGER,"
        "schemeMap INTEGER, isPartitionedAttributeSet INTEGER)")
    conn.executemany(
        "INSERT INTO moz_cookies (name, value, host, path, expiry, isSecure,"
        " isHttpOnly, sameSite) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        [
            ("access_token_web", "jwt-value", ".www.vinted.com", "/",
             1799388981, 1, 1, 2),
            ("_vinted_fr_session", "sess", ".www.vinted.com", "/",
             0, 1, 1, 1),
            ("other_cookie", "nope", ".other.example", "/", 0, 0, 0, 0),
        ])
    conn.commit()
    conn.close()
    return db


def test_import_firefox_cookies_reads_and_filters(tmp_path: Path) -> None:
    profile = tmp_path / "camoufox-profile"
    _write_cookie_db(profile)
    out = import_firefox_cookies(profile, domains=["vinted.com"])
    assert out["count"] == 2
    names = sorted(c["name"] for c in out["cookies"])
    assert names == ["_vinted_fr_session", "access_token_web"]
    by_name = {c["name"]: c for c in out["cookies"]}
    assert by_name["access_token_web"]["expires"] == 1799388981.0
    assert "expires" not in by_name["_vinted_fr_session"]
    assert by_name["access_token_web"]["secure"] is True
    assert by_name["access_token_web"]["httpOnly"] is True
    assert out["domains"] == [".www.vinted.com"]

    # direct path to the sqlite file also works, no filter returns everything
    all_cookies = import_firefox_cookies(profile / "cookies.sqlite")
    assert all_cookies["count"] == 3
    # cookie values never leak in the returned domain summary
    assert "jwt-value" not in json.dumps(all_cookies["domains"])


def test_import_firefox_cookies_missing_db_raises(tmp_path: Path) -> None:
    with pytest.raises(TrafficReplayError):
        import_firefox_cookies(tmp_path / "nope")


def test_sessions_import_cookies_cli_imports_into_run(tmp_path: Path) -> None:
    store, adapter = _make_adapter(tmp_path)
    adapter.close()
    store.close()
    # default profile location: <db dir>/browser-<run_id>/browser-profile
    profile = tmp_path / "browser-run-1" / "browser-profile"
    _write_cookie_db(profile)
    db = tmp_path / "lasr.db"
    out_state = tmp_path / "state.json"
    argv = ["lasr", "sessions", "import-cookies", "vt1",
            "--db", str(db), "--run-id", "run-1",
            "--domains", "vinted.com",
            "--out", str(out_state), "--json"]
    old_argv = sys.argv
    sys.argv = argv
    try:
        cli.main()
    finally:
        sys.argv = old_argv
    # out storageState file is mode 0600 and contains the filtered cookies
    assert out_state.is_file()
    assert oct(out_state.stat().st_mode & 0o777) == "0o600"
    saved = json.loads(out_state.read_text(encoding="utf-8"))
    assert len(saved["cookies"]) == 2
    # persisted profile is hydrated with the cookies
    store = EventStore(db)
    try:
        adapter = HarnessAdapter(store)
        pstore = adapter._session_profile_store("run-1")
        prof = pstore.get_profile("vt1")
        assert prof is not None
        assert len(prof["cookies"]) == 2
        names = sorted(c["name"] for c in prof["cookies"])
        assert names == ["_vinted_fr_session", "access_token_web"]
        # a fresh adapter rehydrates the same cookies from the persisted profile
        pstore.hydrate_jar(adapter.sessions, "run-1", "vt1", "vt1")
        jar = adapter.sessions.get("run-1", "vt1")
        assert {c.name for c in jar} >= {"access_token_web", "_vinted_fr_session"}
    finally:
        adapter.close()
        store.close()


# -- validate-result + compact summary ----------------------------------------


def test_validate_result_dry_run_matches_complete_intent_rules(tmp_path: Path) -> None:
    store, adapter = _make_adapter(tmp_path)
    try:
        ok = adapter.validate_result(_packet("intent-1"))
        assert ok["valid"] is True
        assert ok["status"] == "rejected"
        assert ok["normalized"]["coverage_delta"][0]["test_class"] == "recon"

        with pytest.raises(HarnessError) as excinfo:
            adapter.validate_result(_packet("intent-1", test_class="cors"))
        message = str(excinfo.value)
        assert "unknown coverage test_class: cors" in message
        assert "access_control" in message and "misconfig" in message

        with pytest.raises(HarnessError) as excinfo2:
            adapter.validate_result(
                _packet("intent-1", test_class="recon",
                        host="out-of-scope.example"))
        assert "outside frozen run/intent scope" in str(excinfo2.value)
    finally:
        adapter.close()
        store.close()


def test_validate_result_cli_prints_validation_errors(tmp_path: Path) -> None:
    store, adapter = _make_adapter(tmp_path)
    adapter.close()
    store.close()
    db = tmp_path / "lasr.db"
    pkt = _packet("intent-1", test_class="cors")
    pkt_file = tmp_path / "pkt.json"
    pkt_file.write_text(json.dumps(pkt), encoding="utf-8")

    old_argv = sys.argv
    sys.argv = ["lasr", "harness", "validate-result", "--db", str(db),
                "--result", str(pkt_file)]
    try:
        with pytest.raises(SystemExit):
            cli.main()
    finally:
        sys.argv = old_argv

    pkt_file.write_text(json.dumps(_packet("intent-1")), encoding="utf-8")
    sys.argv = ["lasr", "harness", "validate-result", "--db", str(db),
                "--result", str(pkt_file)]
    try:
        cli.main()
    finally:
        sys.argv = old_argv


def test_status_summary_is_compact(tmp_path: Path) -> None:
    store, adapter = _make_adapter(tmp_path)
    try:
        summary = _summarize_status(adapter.status("run-1"))
        assert summary["run_id"] == "run-1"
        assert summary["counts"]
        assert summary["intents"][0]["intent_id"] == "intent-1"
        assert summary["scope_count"] >= 1
        assert summary["findings_confirmed"] == 0
        assert len(json.dumps(summary)) < 4000
    finally:
        adapter.close()
        store.close()


# -- imap verify folder flags ---------------------------------------------------


def test_imap_verify_parser_accepts_folder_flags() -> None:
    from lasr.cli import build_parser

    parser = build_parser()
    args = parser.parse_args([
        "imap", "verify", "--mailbox", "gmail_main",
        "--to", "research.user+testing@example.test",
        "--folders", "[Gmail]/All Mail,[Gmail]/Spam",
        "--include-spam",
    ])
    assert args.imap_command == "verify"
    assert args.folders == "[Gmail]/All Mail,[Gmail]/Spam"
    assert args.include_spam is True


def test_hydrated_session_cookies_attach_through_existing_jar(tmp_path: Path) -> None:
    """observe_http holds a jar ref before hydration; hydrate must not replace it."""
    import urllib.request

    store = EventStore(tmp_path / "lasr.db")
    adapter = HarnessAdapter(store)
    try:
        pstore = adapter._session_profile_store("run-1")
        pstore.save_profile("cp1", cookies=[{
            "name": "session_id", "value": "opaque-cookie-value",
            "domain": ".example.test", "path": "/", "secure": True,
            "httpOnly": True,
        }])
        jar = adapter.sessions.get("run-1", "cp1")
        adapter._hydrate_persisted_session("run-1", "cp1")
        assert {cookie.name for cookie in jar} == {"session_id"}
        request = urllib.request.Request("https://api.example.test/objects/")
        jar.add_cookie_header(request)
        assert "session_id=opaque-cookie-value" in request.get_header("Cookie")
    finally:
        adapter.close()
        store.close()
