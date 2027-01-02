"""Host-agnostic harness packs and MCP handshake compatibility tests."""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from lasr.harness import HarnessAdapter, HarnessError
from lasr.harness_mcp import TOOLSET_PROFILES, HarnessMCPServer
from lasr.store import EventStore

ROOT = Path(__file__).resolve().parents[1]


def _frontmatter(path: Path) -> dict[str, str]:
    text = path.read_text(encoding="utf-8")
    assert text.startswith("---\n"), f"{path} missing frontmatter"
    block = text.split("---\n", 2)[1]
    data: dict[str, str] = {}
    for line in block.splitlines():
        if ":" in line:
            key, _, value = line.partition(":")
            data[key.strip()] = value.strip()
    return data


def test_claude_code_pack_files():
    pack = ROOT / "claude_code"
    mcp = json.loads((pack / ".mcp.json").read_text(encoding="utf-8"))
    server = mcp["mcpServers"]["lasr"]
    assert server["type"] == "stdio"
    assert server["command"] == "lasr"
    assert server["args"][:3] == ["harness", "mcp", "--db"]
    agent = pack / "agents" / "lasr-hunter.md"
    front = _frontmatter(agent)
    assert front["name"] == "lasr-hunter"
    assert "description" in front
    body = agent.read_text(encoding="utf-8").lower()
    for keyword in ("scope", "negative control", "two-judge", "human-only",
                    "create_run", "record_finding", "coordinator_token"):
        assert keyword in body, keyword
    for name in ("lasr-hunt.md", "lasr-xss.md", "lasr-status.md"):
        text = (pack / "commands" / name).read_text(encoding="utf-8")
        front = _frontmatter(pack / "commands" / name)
        assert "description" in front
        assert "$ARGUMENTS" in text
    assert (pack / "README.md").is_file()


def test_antigravity_pack_files():
    pack = ROOT / "antigravity"
    mcp = json.loads((pack / "mcp_config.json").read_text(encoding="utf-8"))
    server = mcp["mcpServers"]["lasr"]
    assert server["command"] == "lasr"
    assert server["args"][:3] == ["harness", "mcp", "--db"]
    assert server["disabled"] is False
    agents = (pack / "AGENTS.md").read_text(encoding="utf-8").lower()
    for keyword in ("scope", "negative control", "human-only", "create_run",
                    "coordinator_token"):
        assert keyword in agents, keyword
    skill = pack / "skills" / "lasr-hunter" / "SKILL.md"
    front = _frontmatter(skill)
    assert front["name"] == "lasr-hunter"
    assert "description" in front
    assert (pack / "README.md").is_file()


def test_opencode_pack_documents_coordinator_token():
    text = (ROOT / "opencode" / "README.md").read_text(encoding="utf-8")
    assert "coordinator_token" in text
    assert "LASR_HARNESS_ALLOWED_SCOPES" in text


def test_docs_list_all_hosts():
    doc = (ROOT / "docs" / "harness.md").read_text(encoding="utf-8")
    for host in ("OpenCode", "Claude Code", "Antigravity"):
        assert host in doc, host
    assert "coordinator_token" in doc
    assert "LASR_HARNESS_ALLOWED_SCOPES" in doc


HOST_CLIENTS = [
    ("opencode", "2025-06-18"),
    ("claude-code", "2025-06-18"),
    ("antigravity", "2025-03-26"),
    ("generic-old-client", "2024-11-05"),
]


@pytest.mark.parametrize("client_name,version", HOST_CLIENTS)
def test_mcp_handshake_works_for_host_clients(tmp_path, client_name, version):
    store = EventStore(tmp_path / "lasr.db")
    try:
        adapter = HarnessAdapter(store)
        adapter.create_run(run_id="run-1", target="example.invalid",
                           scope=["example.invalid"])
        server = HarnessMCPServer(adapter, coordinator_token="test-token")
        reply = server.handle({
            "jsonrpc": "2.0", "id": 0, "method": "initialize",
            "params": {"protocolVersion": version,
                        "capabilities": {"roots": {"listChanged": True},
                                          "sampling": {},
                                          "elicitation": {}},
                        "clientInfo": {"name": client_name, "version": "1.0"}}})
        result = reply["result"]
        assert result["protocolVersion"] == version
        assert result["capabilities"] == {"tools": {}}
        assert result["serverInfo"]["name"] == "lasr-harness"
        assert "coordinator_token" in result["instructions"]
        assert server.handle({"jsonrpc": "2.0",
                               "method": "notifications/initialized"}) is None
        assert server.handle({"jsonrpc": "2.0", "id": 1,
                               "method": "ping"})["result"] == {}
        tools = server.handle({"jsonrpc": "2.0", "id": 2,
                                "method": "tools/list"})["result"]["tools"]
        assert {tool["name"] for tool in tools} == {
            "create_run", "add_intent", "claim", "release_claim",
            "heartbeat", "record_evidence", "observe_http", "observe_batch",
            "submit_result",
            "complete_intent", "reopen", "record_finding", "status",
            "coverage", "list_runs", "get_evidence", "export_report",
            "export_bundle", "create_campaign", "campaign_status",
            "research_knowledge", "race_check", "verify_workflow",
            "diff_evidence", "surface_diff", "track_marker",
            "import_session", "replay_matrix", "auth_audit",
            "audit_graphql", "audit_cache",
            "observe_websocket", "oob_issue", "oob_poll",
            "observe_browser", "export_poc",
            "analyze_js", "run_probe_recipe", "correlate_leads",
            "audit_schema", "audit_compliance",
            "audit_web_hygiene", "analyze_source",
            "exploit_payloads", "exploit_verify",
            "poll_mailbox", "sitemap",
            "search_evidence", "export_har", "add_intents_batch",
            "match_components", "lessons", "verify_write_restore",
            "ingest_artifacts", "observe_ble", "plan_next", "memory",
            "payload_lookup", "compose_payload"}
        assert server.handle({"jsonrpc": "2.0", "id": 3,
                               "method": "resources/list"})["result"] == {
            "resources": []}
        assert server.handle({"jsonrpc": "2.0", "id": 4,
                               "method": "resources/templates/list"}
                              )["result"] == {"resourceTemplates": []}
        assert server.handle({"jsonrpc": "2.0", "id": 5,
                               "method": "prompts/list"})["result"] == {
            "prompts": []}
        assert server.handle({"jsonrpc": "2.0", "id": 6,
                               "method": "logging/setLevel",
                               "params": {"level": "debug"}})[
            "result"] == {}
        assert server.handle({"jsonrpc": "2.0",
                               "method": "notifications/cancelled"}) is None
        unknown = server.handle({"jsonrpc": "2.0", "id": 7,
                                  "method": "nope/unknown"})
        assert unknown["error"]["code"] == -32601
    finally:
        store.close()


def test_coordinator_token_required_for_coordinator_tools(tmp_path):
    store = EventStore(tmp_path / "lasr.db")
    try:
        adapter = HarnessAdapter(store)
        server = HarnessMCPServer(adapter, coordinator_token="secret-token")
        args = {"run_id": "run-1", "target": "example.invalid",
                "scope": ["example.invalid"]}
        denied = server.handle({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": "create_run", "arguments": args}})
        assert denied["result"]["isError"] is True
        assert denied["result"]["structuredContent"]["error"] == (
            "coordinator_auth")
        allowed = server.handle({
            "jsonrpc": "2.0", "id": 2, "method": "tools/call",
            "params": {"name": "create_run",
                        "arguments": {**args,
                                       "coordinator_token": "secret-token"}}})
        assert allowed["result"]["isError"] is False
        # claim does not require the coordinator token
        denied_claim = server.handle({
            "jsonrpc": "2.0", "id": 3, "method": "tools/call",
            "params": {"name": "claim", "arguments": {
                "run_id": "run-1", "intent_id": "i1", "worker_id": "w1",
                "idempotency_key": "claim-key-0001"}}})
        assert denied_claim["result"]["structuredContent"]["error"] != (
            "coordinator_auth")
    finally:
        store.close()


def test_allowed_scopes_restrict_create_run(tmp_path):
    store = EventStore(tmp_path / "lasr.db")
    try:
        adapter = HarnessAdapter(store)
        server = HarnessMCPServer(adapter, coordinator_token="t",
                                  allowed_scopes=["example.invalid",
                                                   "*.example.invalid"])
        denied = server.handle({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": "create_run", "arguments": {
                "run_id": "run-1", "target": "evil.invalid",
                "scope": ["evil.invalid"], "coordinator_token": "t"}}})
        assert denied["result"]["structuredContent"]["error"] == "scope"
        allowed = server.handle({
            "jsonrpc": "2.0", "id": 2, "method": "tools/call",
            "params": {"name": "create_run", "arguments": {
                "run_id": "run-1", "target": "api.example.invalid",
                "scope": ["*.example.invalid"], "coordinator_token": "t"}}})
        assert allowed["result"]["isError"] is False
    finally:
        store.close()


def test_bound_server_restricts_calls_to_bound_run_intent_worker(tmp_path):
    store = EventStore(tmp_path / "lasr.db")
    try:
        adapter = HarnessAdapter(store)
        for run_id in ("run-1", "run-2"):
            adapter.create_run(run_id=run_id, target="example.invalid",
                               scope=["example.invalid"])
        adapter.add_intent({
            "schema_version": "0.1.0", "run_id": "run-1",
            "intent_id": "intent-1", "idempotency_key": "task-key-0001",
            "target": "example.invalid", "scope": ["example.invalid"],
            "objective": "check", "constraints": [],
            "budget": {"tool_calls": 5, "minutes": 5, "tokens": 100},
            "evidence_required": ["response", "negative_control"],
            "lease_seconds": 60,
        })
        server = HarnessMCPServer(
            adapter, coordinator_token="t", bound_run="run-1",
            bound_intent="intent-1", bound_worker="worker-1")

        def call(request_id, name, arguments):
            reply = server.handle({
                "jsonrpc": "2.0", "id": request_id, "method": "tools/call",
                "params": {"name": name, "arguments": arguments}})
            return reply["result"]["structuredContent"]

        assert call(1, "status", {"run_id": "run-1"})["ok"] is True
        assert call(2, "status", {"run_id": "run-2"})["error"] == "scope"
        assert call(3, "claim", {
            "run_id": "run-1", "intent_id": "intent-1",
            "worker_id": "worker-2",
            "idempotency_key": "claim-key-0002"})["error"] == "scope"
        assert call(4, "claim", {
            "run_id": "run-1", "intent_id": "other-intent",
            "worker_id": "worker-1",
            "idempotency_key": "claim-key-0003"})["error"] == "scope"
        assert call(5, "add_intent", {
            "coordinator_token": "t", "packet": {
                "run_id": "run-2", "intent_id": "intent-2"}
        })["error"] == "scope"
        claimed = call(6, "claim", {
            "run_id": "run-1", "intent_id": "intent-1",
            "worker_id": "worker-1",
            "idempotency_key": "claim-key-0001"})
        assert claimed["ok"] is True
        assert claimed["claim_token"]
    finally:
        store.close()


def test_module_cli_accepts_binding_flags(tmp_path):
    db = tmp_path / "lasr.db"
    store = EventStore(db)
    try:
        adapter = HarnessAdapter(store)
        for run_id in ("run-1", "run-2"):
            adapter.create_run(run_id=run_id, target="example.invalid",
                               scope=["example.invalid"])
    finally:
        store.close()
    requests = "\n".join(json.dumps(r) for r in (
        {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
         "params": {"name": "status", "arguments": {"run_id": "run-2"}}},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/call",
         "params": {"name": "status", "arguments": {"run_id": "run-1"}}},
    )) + "\n"
    env = {key: value for key, value in os.environ.items()
           if not key.startswith("LASR_LLM")
           and key not in {"LASR_EVIDENCE_KEY", "LASR_HARNESS_ALLOWED_SCOPES",
                            "LASR_HARNESS_BOUND_RUN",
                            "LASR_HARNESS_BOUND_INTENT",
                            "LASR_HARNESS_BOUND_WORKER"}}
    env["PYTHONPATH"] = str(ROOT / "src")
    env["HOME"] = str(tmp_path / "home")
    proc = subprocess.run(
        [sys.executable, "-m", "lasr.harness_mcp", "--db", str(db),
         "--bound-run", "run-1"],
        input=requests, capture_output=True, text=True, timeout=60, env=env)
    assert proc.returncode == 0, proc.stderr
    replies = {reply["id"]: reply
               for reply in (json.loads(line)
                              for line in proc.stdout.splitlines() if line)}
    assert replies[1]["result"]["structuredContent"]["error"] == "scope"
    assert replies[2]["result"]["structuredContent"]["ok"] is True


def test_stdio_server_runs_without_lasr_llm_env(tmp_path):
    db = tmp_path / "lasr.db"
    requests = "\n".join(json.dumps(r) for r in (
        {"jsonrpc": "2.0", "id": 1, "method": "initialize",
         "params": {"protocolVersion": "2025-06-18", "capabilities": {},
                    "clientInfo": {"name": "claude-code", "version": "2"}}},
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
        {"jsonrpc": "2.0", "id": 3, "method": "tools/call",
         "params": {"name": "create_run", "arguments": {
             "run_id": "run-1", "target": "example.invalid",
             "scope": ["example.invalid"]}}},
    )) + "\n"
    env = {key: value for key, value in os.environ.items()
           if not key.startswith("LASR_LLM")
           and key not in {"LASR_EVIDENCE_KEY", "LASR_HARNESS_ALLOWED_SCOPES",
                            "LASR_HARNESS_TOOLSET"}}
    env["PYTHONPATH"] = str(ROOT / "src")
    env["HOME"] = str(tmp_path / "home")
    proc = subprocess.run(
        [sys.executable, "-m", "lasr.harness_mcp", "--db", str(db)],
        input=requests, capture_output=True, text=True, timeout=60, env=env)
    assert proc.returncode == 0, proc.stderr
    replies = [json.loads(line) for line in proc.stdout.splitlines() if line]
    by_id = {reply["id"]: reply for reply in replies}
    assert by_id[1]["result"]["protocolVersion"] == "2025-06-18"
    assert len(by_id[2]["result"]["tools"]) == 59
    # no token supplied -> coordinator_auth, and the token file was created
    assert by_id[3]["result"]["structuredContent"]["error"] == "coordinator_auth"
    token_path = Path(str(db) + ".coordinator_token")
    assert token_path.is_file()
    assert token_path.stat().st_mode & 0o077 == 0
    token = token_path.read_text(encoding="utf-8").strip()
    assert len(token) >= 32


def test_mcp_toolset_profiles_filter_and_reject(tmp_path):
    assert len(TOOLSET_PROFILES["core"]) == 18
    assert len(TOOLSET_PROFILES["web"]) == 47
    assert len(TOOLSET_PROFILES["full"]) == 59
    store = EventStore(tmp_path / "lasr.db")
    try:
        adapter = HarnessAdapter(store)
        adapter.create_run(run_id="run-1", target="example.invalid",
                           scope=["example.invalid"])
        with pytest.raises(HarnessError):
            HarnessMCPServer(adapter, toolset="nonexistent")

        core_server = HarnessMCPServer(adapter, toolset="core")
        core_tools = core_server.handle({
            "jsonrpc": "2.0", "id": 1, "method": "tools/list",
        })["result"]["tools"]
        assert {t["name"] for t in core_tools} == TOOLSET_PROFILES["core"]
        blocked = core_server.handle({
            "jsonrpc": "2.0", "id": 2, "method": "tools/call",
            "params": {"name": "audit_graphql", "arguments": {}},
        })
        assert blocked["result"]["isError"] is True
        assert blocked["result"]["structuredContent"]["error"] == "validation"

        web_server = HarnessMCPServer(adapter, toolset="web")
        web_tools = web_server.handle({
            "jsonrpc": "2.0", "id": 3, "method": "tools/list",
        })["result"]["tools"]
        assert {t["name"] for t in web_tools} == TOOLSET_PROFILES["web"]
        assert "audit_graphql" in {t["name"] for t in web_tools}
        assert "audit_cache" in {t["name"] for t in web_tools}
        blocked_web = web_server.handle({
            "jsonrpc": "2.0", "id": 4, "method": "tools/call",
            "params": {"name": "observe_browser", "arguments": {}},
        })
        assert blocked_web["result"]["isError"] is True
        assert blocked_web["result"]["structuredContent"]["error"] == "validation"
    finally:
        store.close()


def test_stdio_server_respects_toolset_flag_and_env(tmp_path):
    db = tmp_path / "lasr.db"
    requests = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}) + "\n"
    base_env = {key: value for key, value in os.environ.items()
                if not key.startswith("LASR_LLM")
                and key not in {"LASR_EVIDENCE_KEY", "LASR_HARNESS_TOOLSET"}}
    base_env["PYTHONPATH"] = str(ROOT / "src")
    base_env["HOME"] = str(tmp_path / "home")

    proc_flag = subprocess.run(
        [sys.executable, "-m", "lasr.harness_mcp", "--db", str(db),
         "--toolset", "core"],
        input=requests, capture_output=True, text=True, timeout=60, env=base_env)
    assert proc_flag.returncode == 0, proc_flag.stderr
    tools_flag = json.loads(proc_flag.stdout.strip())["result"]["tools"]
    assert len(tools_flag) == 18

    env_web = {**base_env, "LASR_HARNESS_TOOLSET": "web"}
    proc_env = subprocess.run(
        [sys.executable, "-m", "lasr.cli", "harness", "mcp", "--db", str(db)],
        input=requests, capture_output=True, text=True, timeout=60, env=env_web)
    assert proc_env.returncode == 0, proc_env.stderr
    tools_env = json.loads(proc_env.stdout.strip())["result"]["tools"]
    assert len(tools_env) == 47


def test_observe_http_tls_impersonate_and_401_session_refresh(tmp_path, monkeypatch):
    from lasr.store import IdempotencyConflict

    store = EventStore(tmp_path / "lasr.db")
    try:
        adapter = HarnessAdapter(store)
        adapter.create_run(run_id="run-1", target="api.example.invalid",
                           scope=["https://api.example.invalid"])
        adapter.add_intent({
            "schema_version": "0.1.0", "run_id": "run-1",
            "intent_id": "intent-1", "idempotency_key": "task-key-refresh-1",
            "target": "api.example.invalid",
            "scope": ["https://api.example.invalid/v1"],
            "objective": "verify refresh and tls_impersonate",
            "constraints": [],
            "budget": {"tool_calls": 10, "minutes": 10, "tokens": 1000},
            "evidence_required": ["response"],
            "lease_seconds": 120,
        })
        claimed = adapter.claim(
            run_id="run-1", intent_id="intent-1", worker_id="worker-1",
            idempotency_key="claim-key-refresh-1",
        )
        token = claimed["claim_token"]

        refresh_secret = "rtok_super_secret_987654321"
        fresh_token = "atok_fresh_secret_123456789"
        imported = adapter.import_session(
            run_id="run-1",
            session_id="alice",
            headers={"Authorization": "Bearer expired-token"},
            refresh_spec={
                "url": "https://api.example.invalid/auth/refresh",
                "method": "POST",
                "json_body": {"refresh_token": refresh_secret},
                "extract_token_path": "data.token",
                "header_name": "Authorization",
                "prefix": "Bearer ",
            },
        )
        assert imported["session_profile"]["has_refresh_spec"] is True
        assert refresh_secret not in json.dumps(imported)

        calls: list[dict[str, object]] = []

        def fake_perform_observation(**kwargs):
            calls.append(dict(kwargs))
            url = kwargs["url"]
            hdrs = kwargs.get("headers") or {}
            tls_val = kwargs.get("tls_impersonate")
            if url.endswith("/auth/refresh"):
                assert kwargs["method"] == "POST"
                assert kwargs["retries"] == 0
                body = json.dumps({"data": {"token": fresh_token}})
                return {
                    "method": "POST", "final_method": "POST",
                    "request_url": url, "final_url": url,
                    "request_headers": {}, "status": 200,
                    "response_headers": {"Content-Type": "application/json"},
                    "content_type": "application/json",
                    "body": body, "body_base64": None,
                    "body_sha256": "0" * 64, "body_byte_length": len(body),
                    "truncated": False, "redirect_chain": [],
                    "retries_used": 0, "proxy_used": False,
                    "auth_fingerprints": {}, "elapsed_ms": 1,
                }
            auth = hdrs.get("Authorization", "")
            status = 200 if auth == f"Bearer {fresh_token}" else 401
            body = '{"ok":true}' if status == 200 else '{"error":"expired"}'
            res = {
                "method": kwargs["method"], "final_method": kwargs["method"],
                "request_url": url, "final_url": url,
                "request_headers": {"Authorization": "[REDACTED]"},
                "status": status,
                "response_headers": {"Content-Type": "application/json"},
                "content_type": "application/json",
                "body": body, "body_base64": None,
                "body_sha256": "1" * 64, "body_byte_length": len(body),
                "truncated": False, "redirect_chain": [],
                "retries_used": 0, "proxy_used": False,
                "auth_fingerprints": {"authorization": "fp:abcd1234abcd1234"},
                "elapsed_ms": 1,
            }
            if tls_val:
                res["tls_impersonate"] = tls_val
            return res

        monkeypatch.setattr("lasr.harness.perform_observation", fake_perform_observation)

        obs = adapter.observe_http(
            run_id="run-1", intent_id="intent-1", worker_id="worker-1",
            claim_token=token, url="https://api.example.invalid/v1/me",
            session_id="alice", tls_impersonate="chrome",
            idempotency_key="obs-refresh-key-1",
        )
        assert len(calls) == 3
        assert calls[0]["tls_impersonate"] == "chrome"
        assert calls[1]["url"] == "https://api.example.invalid/auth/refresh"
        assert calls[2]["headers"]["Authorization"] == f"Bearer {fresh_token}"
        assert obs["http_status"] == 200
        assert obs["session_refreshed"] is True
        assert obs["observation"]["session_refreshed"] is True
        assert obs["tls_impersonate"] == "chrome"

        pstore = adapter._session_profile_store("run-1")
        assert pstore.get_profile("alice")["headers"]["Authorization"] == f"Bearer {fresh_token}"

        # Distinct tls_impersonate under same idempotency_key must conflict.
        with pytest.raises(IdempotencyConflict):
            adapter.observe_http(
                run_id="run-1", intent_id="intent-1", worker_id="worker-1",
                claim_token=token, url="https://api.example.invalid/v1/me",
                session_id="alice", tls_impersonate="firefox",
                idempotency_key="obs-refresh-key-1",
            )

        # Neither refresh_secret nor fresh_token may leak into EventStore events or evidence.
        events_dump = json.dumps([e.payload for e in store.list_events(limit=1000)])
        assert refresh_secret not in events_dump
        assert fresh_token not in events_dump
        blob = store.get_evidence(obs["sha256"]).decode("utf-8")
        assert refresh_secret not in blob
        assert fresh_token not in blob
    finally:
        store.close()


def test_audit_graphql_and_audit_cache_mcp_and_proof_level(tmp_path, monkeypatch):
    store = EventStore(tmp_path / "lasr.db")
    try:
        adapter = HarnessAdapter(store)
        adapter.create_run(run_id="run-1", target="api.example.invalid",
                           scope=["https://api.example.invalid"])
        adapter.add_intent({
            "schema_version": "0.1.0", "run_id": "run-1",
            "intent_id": "intent-1", "idempotency_key": "task-key-edge-1",
            "target": "api.example.invalid",
            "scope": ["https://api.example.invalid"],
            "objective": "audit graphql and cache headers",
            "constraints": [],
            "budget": {"tool_calls": 10, "minutes": 10, "tokens": 1000},
            "evidence_required": ["response", "negative_control"],
            "lease_seconds": 120,
        })
        claimed = adapter.claim(
            run_id="run-1", intent_id="intent-1", worker_id="worker-1",
            idempotency_key="claim-key-edge-1",
        )
        token = claimed["claim_token"]

        def fake_edge_obs(**kwargs):
            url = kwargs["url"]
            jbody = kwargs.get("json_body")
            if isinstance(jbody, list):
                body = json.dumps([{"data": {"__typename": "Query"}},
                                   {"data": {"__typename": "Query"}}])
            elif isinstance(jbody, dict) and "__schema" in str(jbody.get("query", "")):
                body = json.dumps({"data": {"__schema": {"queryType": {"name": "Query"}}}})
            else:
                body = '{"data":{"__typename":"Query"}}'
            return {
                "method": kwargs["method"], "final_method": kwargs["method"],
                "request_url": url, "final_url": url,
                "request_headers": {}, "status": 200,
                "response_headers": {"Cache-Control": "public, max-age=60"},
                "content_type": "application/json",
                "body": body, "body_base64": None,
                "body_sha256": "2" * 64, "body_byte_length": len(body),
                "truncated": False, "redirect_chain": [],
                "retries_used": 0, "proxy_used": False,
                "auth_fingerprints": {}, "elapsed_ms": 1,
            }

        monkeypatch.setattr("lasr.edge_verifier.perform_observation", fake_edge_obs)

        server = HarnessMCPServer(
            adapter, bound_run="run-1", bound_intent="intent-1",
            bound_worker="worker-1", toolset="web",
        )
        # Bound worker rejection works on audit_graphql & audit_cache
        denied = server.handle({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": "audit_graphql", "arguments": {
                "run_id": "run-1", "intent_id": "intent-1",
                "worker_id": "worker-2", "claim_token": token,
                "url": "https://api.example.invalid/graphql",
            }},
        })
        assert denied["result"]["structuredContent"]["error"] == "scope"

        gql_res = server.handle({
            "jsonrpc": "2.0", "id": 2, "method": "tools/call",
            "params": {"name": "audit_graphql", "arguments": {
                "run_id": "run-1", "intent_id": "intent-1",
                "worker_id": "worker-1", "claim_token": token,
                "url": "https://api.example.invalid/graphql",
            }},
        })["result"]["structuredContent"]
        assert gql_res["ok"] is True
        assert gql_res["tool"] == "harness_graphql_audit"
        assert gql_res["checks"]["introspection"]["enabled"] is True
        assert gql_res["checks"]["array_batching"]["enabled"] is True

        cache_res = server.handle({
            "jsonrpc": "2.0", "id": 3, "method": "tools/call",
            "params": {"name": "audit_cache", "arguments": {
                "run_id": "run-1", "intent_id": "intent-1",
                "worker_id": "worker-1", "claim_token": token,
                "url": "https://api.example.invalid/static",
                "kind": "negative_control",
            }},
        })["result"]["structuredContent"]
        assert cache_res["ok"] is True
        assert cache_res["tool"] == "harness_cache_audit"
        assert cache_res["shared_cache_detected"] is True

        # Both tools count as LASR-observed evidence in _compute_proof_level.
        projection = adapter._require_run("run-1")
        intent = adapter._require_intent(projection, "intent-1")
        level, basis = adapter._compute_proof_level(
            intent,
            evidence_sha=gql_res["sha256"],
            negative_sha=cache_res["sha256"],
        )
        assert level == 3
        assert basis == "lasr_dual_observation"
    finally:
        store.close()
