"""End-to-end & unit tests for v0.7.1 upgrades:
1. poll_mailbox (read-only IMAP INBOX + Spam, OTP/activation links, scope filtering, alias)
2. Multi-actor isolated browser contexts (actor='alice' vs actor='bob' + per-actor sync_session)
3. Unified EventStore SiteMap (observe_http, browser fetch/network, analyze_js, audit_schema, coverage)
4. Granular role-based MCP toolset profiles (core, recon, authz, browser, web, full)
5. source_auditor upgrades (Python AST taint, NoSQLi/SSTI/XXE/Deser, --git-diff, SARIF 2.1.0)
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

from lasr.credential_broker import MailboxConfig, OperatorVault
from lasr.harness import HarnessAdapter
from lasr.harness_mcp import TOOLSET_PROFILES, HarnessMCPServer
from lasr.imap_client import ReadOnlyImapClient
from lasr.source_auditor import (
    analyze_source_path,
    analyze_source_text,
    to_sarif,
)
from lasr.store import EventStore

ROOT = Path(__file__).resolve().parents[1]


# ---------------------------------------------------------------------------
# 1. poll_mailbox (INBOX + [Gmail]/Spam + alias + scope filter)
# ---------------------------------------------------------------------------

class _FakeMultiFolderImap:
    """In-memory read-only IMAP server stub with INBOX and [Gmail]/Spam."""

    def __init__(self, folders: dict[str, list[bytes]]) -> None:
        self._folders = folders
        self._current: str = ""
        self.selected_readonly: list[tuple[str, bool]] = []

    def login(self, username: str, password: str) -> tuple[str, list[bytes]]:
        return ("OK", [b"Logged in"])

    def select(self, mailbox: str, readonly: bool = False) -> tuple[str, list[bytes]]:
        clean = mailbox.strip('"')
        self.selected_readonly.append((clean, readonly))
        if clean not in self._folders:
            return ("NO", [b"No such folder"])
        self._current = clean
        return ("OK", [str(len(self._folders[clean])).encode()])

    def search(self, charset: Any, *criteria: str) -> tuple[str, list[bytes]]:
        msgs = self._folders.get(self._current, [])
        if not msgs:
            return ("OK", [b""])
        ids = " ".join(str(i + 1) for i in range(len(msgs))).encode()
        return ("OK", [ids])

    def fetch(self, msg_id: Any, spec: str) -> tuple[str, list[Any]]:
        idx = int(msg_id.decode() if isinstance(msg_id, bytes) else msg_id) - 1
        raw = self._folders[self._current][idx]
        return ("OK", [(b"1 (BODY[] {100})", raw)])

    def logout(self) -> tuple[str, list[bytes]]:
        return ("BYE", [b"bye"])


def test_poll_mailbox_inbox_and_spam_via_mcp(tmp_path: Path) -> None:
    vault_path = tmp_path / "vault.json"
    vault = OperatorVault(vault_path)
    vault.set_mailbox(MailboxConfig(
        name="gmail_main",
        host="imap.gmail.invalid",
        port=993,
        username="qa@example.invalid",
        password="app-password-secret-xyz",
        folder="INBOX",
    ))

    inbox_msg = (
        b"From: newsletter@promo.invalid\r\n"
        b"To: qa+alice@example.invalid\r\n"
        b"Date: Tue, 29 Dec 2026 00:00:00 +0000\r\n"
        b"Subject: Weekly digest\r\n"
        b"Message-ID: <m1@promo.invalid>\r\n\r\n"
        b"Nothing sensitive here.\r\n"
    )
    spam_msg = (
        b"From: noreply@shop.invalid\r\n"
        b"To: qa+alice@example.invalid\r\n"
        b"Date: Tue, 29 Dec 2026 00:05:00 +0000\r\n"
        b"Subject: Activate your account\r\n"
        b"Message-ID: <m2@shop.invalid>\r\n\r\n"
        b"Your verification code is 849201.\r\n"
        b"Confirm here: https://www.shop.invalid/activate?token=abc123\r\n"
        b"Ignore out-of-scope link: https://evil.invalid/verify?token=bad\r\n"
    )
    fake_conn = _FakeMultiFolderImap({
        "INBOX": [inbox_msg],
        "[Gmail]/Spam": [spam_msg],
    })

    store = EventStore(str(tmp_path / "mb.db"))
    try:
        adapter = HarnessAdapter(
            store,
            imap_client_factory=lambda cfg: ReadOnlyImapClient(
                cfg, connection_factory=lambda _c, _t: fake_conn,
            ),
        )
        adapter.create_run(
            run_id="run-mb",
            target="www.shop.invalid",
            scope=["*.shop.invalid"],
        )
        server = HarnessMCPServer(adapter, coordinator_token="coord-mb", toolset="authz")

        # Verify alias mode
        alias = server.handle({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": "poll_mailbox", "arguments": {
                "mailbox": "gmail_main", "mode": "alias", "tag": "bob",
                "vault_path": str(vault_path),
            }},
        })["result"]["structuredContent"]
        assert alias["ok"] is True
        assert alias["alias"] == "qa+lasr-bob@example.invalid"

        # Verify INBOX + [Gmail]/Spam polling with run_id scope narrowing
        ver = server.handle({
            "jsonrpc": "2.0", "id": 2, "method": "tools/call",
            "params": {"name": "poll_mailbox", "arguments": {
                "mailbox": "gmail_main",
                "mode": "verify",
                "to_address": "qa+alice@example.invalid",
                "include_spam": True,
                "since_seconds": 0,
                "vault_path": str(vault_path),
                "run_id": "run-mb",
            }},
        })["result"]["structuredContent"]
        assert ver["ok"] is True
        assert ver["found"] is True
        assert ver["read_only"] is True
        match = ver["matches"][0]
        assert "849201" in match["otp_codes"]
        links_by_url = {item["url"]: item for item in match["verification_links"]}
        assert links_by_url["https://www.shop.invalid/activate?token=abc123"]["in_scope"] is True
        assert links_by_url["https://evil.invalid/verify?token=bad"]["in_scope"] is False
        # Password must never leak
        assert "app-password-secret-xyz" not in json.dumps(ver)
        # Every IMAP select used readonly=True
        assert all(ro for _, ro in fake_conn.selected_readonly)
    finally:
        store.close()


# ---------------------------------------------------------------------------
# 2. Multi-actor isolated browser contexts (actor='alice' vs actor='bob')
# ---------------------------------------------------------------------------

class _DualActorFakeBackend:
    """In-memory browser backend maintaining per-actor isolated cookie contexts."""

    def __init__(self) -> None:
        self._cookies_by_actor: dict[str, list[dict[str, Any]]] = {}
        self._page_actor: dict[int, str] = {}

    def start(self, scope: Any, identify: Any, workspace: Path) -> None:
        pass

    def new_page(self, worker_key: str, actor: str = "default") -> dict[str, Any]:
        page = {"url": "about:blank", "alive": True, "actor": actor}
        self._page_actor[id(page)] = actor
        self._cookies_by_actor.setdefault(actor, [])
        return page

    def close_page(self, page: dict[str, Any]) -> None:
        page["alive"] = False

    def page_alive(self, page: dict[str, Any]) -> bool:
        return bool(page.get("alive"))

    def goto(self, page: dict[str, Any], url: str) -> dict[str, Any]:
        actor = self._page_actor.get(id(page), "default")
        page["url"] = url
        if "/login/" in url:
            who = url.rsplit("/", 1)[-1]
            self._cookies_by_actor[actor] = [{
                "name": f"session_{who}",
                "value": f"secret_tok_{who}",
                "domain": "www.shop.invalid",
                "path": "/",
                "secure": True,
            }]
        return {"url": url, "title": f"{actor}:{url}", "status": 200}

    def browser_fetch(
        self, page: dict[str, Any], url: str, method: str,
        headers: dict[str, str], body: str | None, credentials: str,
    ) -> dict[str, Any]:
        actor = self._page_actor.get(id(page), "default")
        cookie_names = [c["name"] for c in self._cookies_by_actor.get(actor, [])]
        return {
            "status": 200,
            "ok": True,
            "final_url": url,
            "headers": {"Content-Type": "application/json"},
            "body": json.dumps({"actor": actor, "cookies": cookie_names}),
        }

    def current_url(self, page: dict[str, Any]) -> str:
        return str(page.get("url") or "")

    def cookies(
        self, page: Any = None, actor: str | None = None,
    ) -> list[dict[str, Any]]:
        key = actor or (self._page_actor.get(id(page), "default") if page else "default")
        return list(self._cookies_by_actor.get(key, []))

    def clear_cookies(self, actor: str | None = None) -> None:
        key = actor or "default"
        self._cookies_by_actor[key] = []

    def add_cookies(
        self, cookies: list[dict[str, Any]], actor: str | None = None,
    ) -> None:
        key = actor or "default"
        self._cookies_by_actor.setdefault(key, []).extend(dict(c) for c in cookies)

    def close(self) -> None:
        pass


def test_dual_actor_isolated_browser_contexts_and_sitemap(tmp_path: Path) -> None:
    store = EventStore(str(tmp_path / "dual_smap.db"))
    adapter = HarnessAdapter(store, browser_backend_factory=_DualActorFakeBackend)
    try:
        server = HarnessMCPServer(adapter, coordinator_token="coord-da")
        adapter.create_run(
            run_id="run-da",
            target="www.shop.invalid",
            scope=["*.shop.invalid"],
        )
        adapter.add_intent({
            "schema_version": "0.1.0", "run_id": "run-da",
            "intent_id": "int-da", "idempotency_key": "task-da-0001",
            "target": "www.shop.invalid", "scope": ["*.shop.invalid"],
            "objective": "Dual-actor browser isolation & sitemap",
            "constraints": [],
            "budget": {"minutes": 10, "tool_calls": 30, "tokens": None},
            "evidence_required": ["response"],
            "lease_seconds": 120,
        })
        tok = adapter.claim(
            run_id="run-da", intent_id="int-da",
            worker_id="w1", idempotency_key="claim-da-0001",
        )["claim_token"]

        # Login Alice and Bob into isolated actor contexts simultaneously
        for who in ("alice", "bob"):
            res = adapter.observe_browser(
                run_id="run-da", intent_id="int-da", worker_id="w1",
                claim_token=tok, action="goto",
                action_args={"actor": who, "url": f"https://www.shop.invalid/login/{who}"},
            )
            assert res["result"]["actor"] == who

        # Fetch as Alice and Bob — cookies stay completely isolated!
        f_alice = adapter.observe_browser(
            run_id="run-da", intent_id="int-da", worker_id="w1",
            claim_token=tok, action="fetch",
            action_args={"actor": "alice", "url": "https://www.shop.invalid/api/cart?region=eu"},
        )
        f_bob = adapter.observe_browser(
            run_id="run-da", intent_id="int-da", worker_id="w1",
            claim_token=tok, action="fetch",
            action_args={"actor": "bob", "url": "https://www.shop.invalid/api/cart?region=pl"},
        )
        assert json.loads(f_alice["result"]["body"]) == {
            "actor": "alice", "cookies": ["session_alice"],
        }
        assert json.loads(f_bob["result"]["body"]) == {
            "actor": "bob", "cookies": ["session_bob"],
        }

        # list_tabs reports both actors
        tabs = adapter.observe_browser(
            run_id="run-da", intent_id="int-da", worker_id="w1",
            claim_token=tok, action="list_tabs",
        )["result"]
        assert tabs["actors"] == ["alice", "bob"]

        # Per-actor sync_session exports ONLY Bob's cookie to HTTP session "bob"
        sync_bob = adapter.observe_browser(
            run_id="run-da", intent_id="int-da", worker_id="w1",
            claim_token=tok, action="sync_session",
            action_args={"actor": "bob", "session_id": "bob", "direction": "export"},
        )["result"]
        assert sync_bob["cookie_names"] == ["session_bob"]

        # Seed a JS bundle audit + OpenAPI schema audit + coverage heartbeat into the same run
        adapter.heartbeat(
            run_id="run-da", intent_id="int-da", worker_id="w1",
            claim_token=tok, idempotency_key="hb-smap-0001",
            coverage_delta=[{
                "host": "www.shop.invalid", "method": "GET",
                "path": "/api/cart", "test_class": "access_control",
                "status": "tested",
            }],
        )
        # Seed synthetic harness_js_audit & harness_schema_audit evidence to test multi-source sitemap
        js_blob = json.dumps({
            "url": "https://www.shop.invalid/app.js",
            "inventory": {"api_endpoints": ["/api/addresses/export"]},
        }).encode()
        js_sha = store.put_evidence(js_blob, "application/json", run_id="run-da", tool="harness_js_audit")
        store.append("harness.evidence_recorded", {
            "run_id": "run-da", "intent_id": "int-da", "worker_id": "w1",
            "kind": "response", "media_type": "application/json",
            "tool": "harness_js_audit", "sha256": js_sha,
            "url": "https://www.shop.invalid/app.js", "attempt": 1,
            "byte_length": len(js_blob), "source_sha256": js_sha,
        })
        sch_blob = json.dumps({
            "base_url": "https://api.shop.invalid",
            "operations": [
                {"method": "DELETE", "path": "/v1/orders/{id}", "requires_auth": True},
            ],
        }).encode()
        sch_sha = store.put_evidence(sch_blob, "application/json", run_id="run-da", tool="harness_schema_audit")
        store.append("harness.evidence_recorded", {
            "run_id": "run-da", "intent_id": "int-da", "worker_id": "w1",
            "kind": "response", "media_type": "application/json",
            "tool": "harness_schema_audit", "sha256": sch_sha,
            "url": "https://api.shop.invalid/openapi.json", "attempt": 1,
            "byte_length": len(sch_blob), "source_sha256": sch_sha,
        })

        # Query unified sitemap via MCP
        smap = server.handle({
            "jsonrpc": "2.0", "id": 9, "method": "tools/call",
            "params": {"name": "sitemap", "arguments": {"run_id": "run-da"}},
        })["result"]["structuredContent"]
        assert smap["ok"] is True
        by_path = {(e["host"], e["method"], e["path"]): e for e in smap["endpoints"]}
        cart_ep = by_path[("www.shop.invalid", "GET", "/api/cart")]
        assert "browser_fetch" in cart_ep["sources"]
        assert "coverage_delta" in cart_ep["sources"]
        assert cart_ep["query_params"] == ["region"]
        assert cart_ep["authz_tested"] is True
        assert cart_ep["observed_live"] is True

        # Undiscovered-live endpoints from JS & OpenAPI appear as untested
        js_ep = by_path[("www.shop.invalid", "GET", "/api/addresses/export")]
        assert js_ep["observed_live"] is False
        assert js_ep["sources"] == ["js_bundle"]
        sch_ep = by_path[("api.shop.invalid", "DELETE", "/v1/orders/{id}")]
        assert sch_ep["requires_auth"] is True
        assert sch_ep["observed_live"] is False

        # untested_only filter returns only JS/OpenAPI endpoints
        untested = adapter.sitemap(run_id="run-da", untested_only=True)
        assert all(not e["observed_live"] for e in untested["endpoints"])
        assert len(untested["endpoints"]) == 2
    finally:
        adapter.close()
        store.close()


# ---------------------------------------------------------------------------
# 3. Granular Role-Based Toolset Profiles (recon, authz, browser)
# ---------------------------------------------------------------------------

def test_role_based_toolset_profiles(tmp_path: Path) -> None:
    assert {"core", "recon", "authz", "browser", "web", "full"} == set(TOOLSET_PROFILES)
    assert len(TOOLSET_PROFILES["recon"]) == 25
    assert len(TOOLSET_PROFILES["authz"]) == 31
    assert len(TOOLSET_PROFILES["browser"]) == 25
    assert "sitemap" in TOOLSET_PROFILES["recon"]
    assert "poll_mailbox" in TOOLSET_PROFILES["authz"]
    assert "observe_browser" in TOOLSET_PROFILES["browser"]
    # Coordinator-only tools stay out of worker role profiles
    for role in ("recon", "authz", "browser"):
        assert "create_run" not in TOOLSET_PROFILES[role]
        assert "record_finding" not in TOOLSET_PROFILES[role]

    # CLI --toolset browser works over stdio
    db = tmp_path / "role.db"
    req = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}) + "\n"
    env = {
        k: v for k, v in os.environ.items()
        if not k.startswith("LASR_LLM") and k != "LASR_HARNESS_TOOLSET"
    }
    env["PYTHONPATH"] = str(ROOT / "src")
    proc = subprocess.run(
        [sys.executable, "-m", "lasr.cli", "harness", "mcp",
         "--db", str(db), "--toolset", "browser"],
        input=req, capture_output=True, text=True, timeout=60, env=env,
    )
    assert proc.returncode == 0, proc.stderr
    tools = json.loads(proc.stdout.strip())["result"]["tools"]
    assert {t["name"] for t in tools} == TOOLSET_PROFILES["browser"]


# ---------------------------------------------------------------------------
# 4. source_auditor v2: Python AST taint, NoSQLi/SSTI/XXE/Deser, git-diff, SARIF
# ---------------------------------------------------------------------------

def test_source_auditor_ast_taint_new_rules_git_diff_and_sarif(tmp_path: Path) -> None:
    # A. Multi-line Python AST taint tracking (not caught by single-line regex!)
    py_taint = "\n".join([
        "def handler(cursor):",
        "    user_q = request.args.get('name')",
        "    sql = 'SELECT * FROM users WHERE name = ' + user_q",
        "    cursor.execute(sql)",
        "    tpl = request.form['banner']",
        "    render_template_string(tpl)",
        "    target_url = request.args.get('next_api')",
        "    requests.get(target_url)",
        "    safe_sql = 'SELECT * FROM users WHERE id = %s'",
        "    cursor.execute(safe_sql, (1,))",
    ])
    py_rep = analyze_source_text(py_taint, filename="views.py")
    ast_rules = {f["rule_id"] for f in py_rep["findings"] if f.get("engine") == "python_ast"}
    assert {
        "ast_py_tainted_sql",
        "ast_py_tainted_template",
        "ast_py_tainted_outbound_http",
    } <= ast_rules
    # Line 10 uses untainted static SQL string and must NOT trigger ast_py_tainted_sql
    sql_lines = [f["line"] for f in py_rep["findings"] if f["rule_id"] == "ast_py_tainted_sql"]
    assert sql_lines == [4]

    # B. Cross-language NoSQLi, SSTI, XXE, Deserialization (JS, Ruby, C#, Java, PHP)
    js_nosql = "db.users.find(req.body);\nejs.render(req.query.tpl);\nlibxmljs.parseXml(x, {noent: true});\n"
    js_ids = {f["rule_id"] for f in analyze_source_text(js_nosql, filename="api.js")["findings"]}
    assert {"js_nosql_where_or_req_object", "js_template_render_req_input", "js_libxmljs_noent"} <= js_ids

    rb_ids = {
        f["rule_id"]
        for f in analyze_source_text("ERB.new(src)\nMarshal.load(blob)\n", filename="app.rb")["findings"]
    }
    assert rb_ids == {"rb_erb_dynamic_template", "rb_marshal_or_yaml_load"}

    cs_ids = {
        f["rule_id"]
        for f in analyze_source_text("var bf = new BinaryFormatter();\n", filename="Auth.cs")["findings"]
    }
    assert cs_ids == {"cs_binary_formatter"}

    # C. SARIF 2.1.0 output
    sarif = to_sarif(py_rep)
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"][0]["results"]) == py_rep["finding_count"]
    assert sarif["runs"][0]["tool"]["driver"]["name"] == "LASR source_auditor"

    # D. --git-diff filtering on a real temporary git repo
    repo = tmp_path / "diff_repo"
    repo.mkdir()
    subprocess.run(["git", "-C", str(repo), "init", "-q"], check=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.email", "qa@example.invalid"], check=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.name", "QA"], check=True)
    app_file = repo / "app.py"
    app_file.write_text("import os\nos.system(old_cmd)\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "add", "app.py"], check=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-q", "-m", "initial"], check=True)
    # Add a new finding on line 3 without changing line 2
    app_file.write_text(
        "import os, pickle\nos.system(old_cmd)\npickle.loads(new_blob)\n",
        encoding="utf-8",
    )
    diff_rep = analyze_source_path(repo, git_diff_ref="HEAD")
    assert diff_rep["git_diff_ref"] == "HEAD"
    # Only line 3 (newly added) is reported; pre-existing line 2 is filtered out!
    assert [f["rule_id"] for f in diff_rep["findings"]] == ["py_pickle_loads"]
    assert [f["line"] for f in diff_rep["findings"]] == [3]
