"""Tests for the stdio MCP client and the mcp_list_tools / mcp_call tools."""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from lasr.mcp_client import (MCPClientError, MCPServerSpec, StdioMCPClient,
                              parse_mcp_servers_config)
from lasr.store import EventStore
from lasr.tools import HuntScope, ToolExecutor

ROOT = Path(__file__).resolve().parents[1]

FAKE_SERVER = """import json
import sys

for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    message = json.loads(line)
    method = message.get("method", "")
    if "id" not in message:
        continue  # notification
    if method == "initialize":
        result = {
            "protocolVersion": message.get("params", {}).get(
                "protocolVersion", "2024-11-05"),
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "fake-mcp", "version": "1.0"},
        }
    elif method == "tools/list":
        result = {"tools": [
            {"name": "echo", "description": "Echo text back",
             "inputSchema": {"type": "object",
                              "properties": {"text": {"type": "string"}}}},
            {"name": "fail", "description": "Return an MCP tool error",
             "inputSchema": {"type": "object"}},
        ]}
    elif method == "tools/call":
        name = message["params"].get("name")
        args = message["params"].get("arguments") or {}
        if name == "echo":
            result = {"content": [{"type": "text",
                                     "text": "echo: " + str(args.get("text", ""))}],
                      "isError": False}
        elif name == "fail":
            result = {"content": [{"type": "text", "text": "tool failed"}],
                      "isError": True}
        else:
            result = {"content": [{"type": "text", "text": "unknown tool"}],
                      "isError": True}
    else:
        print(json.dumps({"jsonrpc": "2.0", "id": message["id"],
                           "error": {"code": -32601,
                                     "message": "method not found"}}),
              flush=True)
        continue
    print(json.dumps({"jsonrpc": "2.0", "id": message["id"],
                       "result": result}), flush=True)
"""


def _fake_server(tmp_path: Path) -> Path:
    path = tmp_path / "fake_mcp_server.py"
    path.write_text(FAKE_SERVER, encoding="utf-8")
    return path


def _servers_json(tmp_path: Path) -> str:
    path = _fake_server(tmp_path)
    return json.dumps({"fake": {"command": [sys.executable, str(path)],
                                 "env": {"MCP_TEST": "1"}}})


def test_parse_mcp_servers_config_validates():
    servers = parse_mcp_servers_config({
        "a": {"command": "python3 -m some.server", "env": {"K": "V"}},
        "b": {"command": ["node", "server.js"], "cwd": "/tmp"},
    })
    assert servers["a"].command == ["python3", "-m", "some.server"]
    assert servers["a"].env == {"K": "V"}
    assert servers["b"].command == ["node", "server.js"]
    assert servers["b"].cwd == "/tmp"
    assert parse_mcp_servers_config("") == {}
    with pytest.raises(ValueError):
        parse_mcp_servers_config("not json")
    with pytest.raises(ValueError):
        parse_mcp_servers_config({"a": {"command": []}})
    with pytest.raises(ValueError):
        parse_mcp_servers_config([1, 2])


def test_stdio_client_handshake_list_and_call(tmp_path):
    spec = parse_mcp_servers_config(_servers_json(tmp_path))["fake"]
    with StdioMCPClient(spec, timeout=15) as client:
        assert client.server_info.get("name") == "fake-mcp"
        tools = client.list_tools()
        assert [tool["name"] for tool in tools] == ["echo", "fail"]
        result = client.call_tool("echo", {"text": "hi"})
        assert result["isError"] is False
        assert result["content"][0]["text"] == "echo: hi"
        error_result = client.call_tool("fail")
        assert error_result["isError"] is True
        with pytest.raises(MCPClientError):
            client.request("nope/unknown")


def test_stdio_client_reports_missing_command(tmp_path):
    spec = MCPServerSpec(name="missing",
                          command=[str(tmp_path / "does-not-exist")])
    with pytest.raises(MCPClientError) as excinfo:
        StdioMCPClient(spec, timeout=5).start()
    assert "command not found" in str(excinfo.value)


def test_mcp_tools_through_executor(tmp_path, monkeypatch):
    monkeypatch.setenv("LASR_MCP_SERVERS", _servers_json(tmp_path))
    store = EventStore(tmp_path / "lasr.db")
    tools = ToolExecutor(store=store, run_id="mcp", workspace=tmp_path / "ws",
                         scope=HuntScope.build("http://127.0.0.1:9"))
    listed = tools.execute("mcp_list_tools", {"server": "fake"})
    assert listed.get("error") is None, listed
    assert listed["tool_count"] == 2
    assert [tool["name"] for tool in listed["tools"]] == ["echo", "fail"]
    assert listed["evidence_sha256"]
    called = tools.execute("mcp_call", {
        "server": "fake", "tool": "echo", "arguments": {"text": "hello"}})
    assert called.get("error") is None, called
    assert called["text"] == "echo: hello"
    assert called["is_error"] is False
    assert called["_untrusted"] is True
    assert store.get_evidence(called["evidence_sha256"]) is not None
    failed = tools.execute("mcp_call", {"server": "fake", "tool": "fail"})
    assert failed["is_error"] is True
    assert failed["text"] == "tool failed"
    # validation errors
    assert tools.execute("mcp_list_tools", {})["error"] == "server_required"
    assert tools.execute("mcp_list_tools", {"server": "nope"})["error"] == (
        "unknown_mcp_server")
    assert tools.execute("mcp_call", {"server": "fake"})["error"] == (
        "tool_required")
    assert tools.execute("mcp_call", {
        "server": "fake", "tool": "echo", "arguments": [1]})["error"] == (
        "invalid_arguments")
    store.close()


def test_mcp_tools_invalid_config_and_approval(tmp_path, monkeypatch):
    monkeypatch.setenv("LASR_MCP_SERVERS", "not json")
    store = EventStore(tmp_path / "lasr.db")
    tools = ToolExecutor(store=store, run_id="mcp", workspace=tmp_path / "ws",
                         scope=HuntScope.build("http://127.0.0.1:9"))
    assert tools.execute("mcp_list_tools", {"server": "fake"})["error"] == (
        "invalid_mcp_config")
    monkeypatch.setenv("LASR_MCP_SERVERS", _servers_json(tmp_path))
    asking = ToolExecutor(store=store, run_id="mcp-ask",
                          workspace=tmp_path / "ws2",
                          scope=HuntScope.build("http://127.0.0.1:9"),
                          approval_mode="ask",
                          approver=lambda _request: False)
    blocked = asking.execute("mcp_call", {"server": "fake", "tool": "echo",
                                          "arguments": {"text": "x"}})
    assert blocked.get("error") == "approval_blocked"
    decisions = [event for event in store.list_events(limit=200)
                  if event.event_type == "gate.decision"]
    assert decisions[-1].payload["risk_level"] == "high"
    store.close()


def test_mcp_client_cli(tmp_path):
    servers = _servers_json(tmp_path)
    env = {"PYTHONPATH": str(ROOT / "src"), "PATH": "/usr/bin:/bin",
           "HOME": str(tmp_path), "LASR_MCP_SERVERS": servers}
    listed = subprocess.run(
        [sys.executable, "-m", "lasr", "mcp-client", "--server", "fake"],
        capture_output=True, text=True, timeout=60, env=env, cwd=str(ROOT))
    assert listed.returncode == 0, listed.stderr
    assert [tool["name"] for tool in json.loads(listed.stdout)["tools"]] == [
        "echo", "fail"]
    called = subprocess.run(
        [sys.executable, "-m", "lasr", "mcp-client", "--server", "fake",
         "--tool", "echo", "--args", '{"text": "cli"}'],
        capture_output=True, text=True, timeout=60, env=env, cwd=str(ROOT))
    assert called.returncode == 0, called.stderr
    payload = json.loads(called.stdout)
    assert payload["content"][0]["text"] == "echo: cli"
    unknown = subprocess.run(
        [sys.executable, "-m", "lasr", "mcp-client", "--server", "nope"],
        capture_output=True, text=True, timeout=60, env=env, cwd=str(ROOT))
    assert unknown.returncode == 2
    assert "unknown server" in unknown.stdout


def test_mcp_client_lists_lasr_harness_server_tools(tmp_path):
    db = str(tmp_path / "lasr.db")
    servers = json.dumps({"lasr": {
        "command": [sys.executable, "-m", "lasr", "harness", "mcp",
                    "--db", db]}})
    env = {"PYTHONPATH": str(ROOT / "src"), "PATH": "/usr/bin:/bin",
           "HOME": str(tmp_path), "LASR_MCP_SERVERS": servers}
    proc = subprocess.run(
        [sys.executable, "-m", "lasr", "mcp-client", "--server", "lasr"],
        capture_output=True, text=True, timeout=60, env=env, cwd=str(ROOT))
    assert proc.returncode == 0, proc.stderr
    names = {tool["name"] for tool in json.loads(proc.stdout)["tools"]}
    assert {"create_run", "claim", "observe_http", "status",
            "coverage"} <= names
