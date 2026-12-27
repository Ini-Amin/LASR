"""Host-agnostic harness packs and MCP handshake compatibility tests."""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from lasr.harness import HarnessAdapter
from lasr.harness_mcp import HarnessMCPServer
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
            "heartbeat", "record_evidence", "observe_http", "submit_result",
            "complete_intent", "reopen", "record_finding", "status",
            "coverage", "list_runs", "get_evidence", "export_report",
            "export_bundle", "create_campaign", "campaign_status",
            "research_knowledge", "race_check", "verify_workflow",
            "diff_evidence", "surface_diff", "track_marker",
            "import_session", "replay_matrix", "auth_audit",
            "observe_websocket", "oob_issue", "oob_poll",
            "observe_browser", "export_poc"}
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
           and key not in {"LASR_EVIDENCE_KEY", "LASR_HARNESS_ALLOWED_SCOPES"}}
    env["PYTHONPATH"] = str(ROOT / "src")
    env["HOME"] = str(tmp_path / "home")
    proc = subprocess.run(
        [sys.executable, "-m", "lasr.harness_mcp", "--db", str(db)],
        input=requests, capture_output=True, text=True, timeout=60, env=env)
    assert proc.returncode == 0, proc.stderr
    replies = [json.loads(line) for line in proc.stdout.splitlines() if line]
    by_id = {reply["id"]: reply for reply in replies}
    assert by_id[1]["result"]["protocolVersion"] == "2025-06-18"
    assert len(by_id[2]["result"]["tools"]) == 33
    # no token supplied -> coordinator_auth, and the token file was created
    assert by_id[3]["result"]["structuredContent"]["error"] == "coordinator_auth"
    token_path = Path(str(db) + ".coordinator_token")
    assert token_path.is_file()
    assert token_path.stat().st_mode & 0o077 == 0
    token = token_path.read_text(encoding="utf-8").strip()
    assert len(token) >= 32
