"""Hermetic tests for the single explainable execution gate."""
from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from lasr.gate import (ExecutionGate, HostRegistry, ShellPolicy,
                       scope_is_production)
from lasr.store import EventStore
from lasr.tools import HuntScope, ToolExecutor
from lasr.url_policy import AmbiguousURLError, parse_strict_url


class _Lab:
    def __init__(self, body: bytes = b"ok"):
        self.body = body
        self.requests: list[dict] = []
        lab = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):  # noqa: N802
                lab.requests.append({"path": self.path, "headers": dict(self.headers)})
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.send_header("Content-Length", str(len(lab.body)))
                self.end_headers()
                self.wfile.write(lab.body)

            def log_message(self, *args):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    @property
    def base(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


@pytest.fixture()
def lab():
    instance = _Lab()
    yield instance
    instance.close()


def _events(store: EventStore, event_type: str) -> list[dict]:
    rows = store._db.execute(
        "SELECT payload_json FROM events WHERE event_type = ? ORDER BY seq",
        (event_type,)).fetchall()
    return [json.loads(row[0]) for row in rows]


def _executor(tmp_path, scope_url, **kwargs):
    store = EventStore(tmp_path / "lasr.db")
    tools = ToolExecutor(store=store, run_id="gate-test",
                         workspace=tmp_path / "ws",
                         scope=HuntScope.build(scope_url), **kwargs)
    return tools, store


def test_gate_records_explainable_decision_for_every_tool(tmp_path, lab):
    tools, store = _executor(tmp_path, lab.base)
    result = tools.execute("http_request", {"method": "GET", "url": lab.base + "/"},
                           {"role": "worker", "intent_id": "i1"})
    assert result["status"] == 200
    decisions = _events(store, "gate.decision")
    assert len(decisions) == 1
    decision = decisions[0]
    assert decision["tool"] == "http_request"
    assert decision["disposition"] == "allow"
    assert decision["risk_level"] == "medium"
    assert decision["reason"] == "gate_allow"
    assert 0.0 < decision["confidence"] <= 1.0
    assert decision["role"] == "worker" and decision["intent_id"] == "i1"
    names = {s["signal"] for s in decision["signals"]}
    assert "url_strict_and_in_scope" in names
    assert "identify_header_injected" in names
    assert isinstance(decision["next_steps"], list)
    store.close()


@pytest.mark.parametrize("url", [
    "http://user:pass@example.test/",
    "http://example.test\\@evil.test/",
    "http://2130706433/",
    "http://0x7f.0.0.1/",
    "http://127.0.0.01/",
    "http://exämple.test/",
    "http://example.test./",
    "http://example.test:99999/",
    "http://example.test:abc/",
    "http://example.test/%0d%0aX: y",
    " http://example.test/",
    "http://example.test/a b",
    "ftp://example.test/",
    "http:///nohost",
    "http://example.test/%2e%2e/",
])
def test_strict_url_rejects_ambiguous_forms(url):
    if url == "http://example.test/%2e%2e/":
        # Percent-encoded dot segments are accepted but exposed in all forms.
        parsed = parse_strict_url(url)
        assert "/../" in parsed.normalized_paths or "/.." in parsed.normalized_paths
        return
    with pytest.raises(AmbiguousURLError):
        parse_strict_url(url)


def test_gate_denies_ambiguous_url_with_zero_outbound(tmp_path, lab):
    tools, store = _executor(tmp_path, lab.base)
    result = tools.execute("http_request", {
        "method": "GET", "url": f"http://user@127.0.0.1:{lab.port}/"})
    assert result["error"] == "ambiguous_url"
    assert lab.requests == []
    decisions = _events(store, "gate.decision")
    assert decisions[0]["disposition"] == "deny"
    assert decisions[0]["signals"][0]["signal"] == "ambiguous_url"
    store.close()


def test_discovered_host_not_auto_approved_until_operator_approves(tmp_path, lab,
                                                                  monkeypatch):
    # localhost resolves to loopback; explicit opt-in keeps this local lab alias usable
    monkeypatch.setenv("LASR_ALLOW_PRIVATE_NETWORKS", "1")
    other = _Lab()
    try:
        tools, store = _executor(tmp_path, lab.base)
        registry = tools.gate.host_registry
        # HostRegistry normalises URLs and host:port to bare hosts.
        assert registry.record_discovered([f"http://127.0.0.1:{other.port}/x"],
                                          source="test") == ["127.0.0.1"]
        added = registry.record_discovered(["localhost"], source="test")
        assert added == ["localhost"]
        assert registry.snapshot()["pending"] == ["127.0.0.1", "localhost"]
        # Discovered but not approved: still denied.
        denied = tools.execute("http_request", {
            "method": "GET", "url": f"http://localhost:{other.port}/"})
        assert denied["error"] == "out_of_scope"
        assert other.requests == []
        with pytest.raises(ValueError):
            registry.approve("localhost", "")
        registry.approve("localhost", "operator confirmed alias")
        assert registry.is_approved("localhost")
        allowed = tools.execute("http_request", {
            "method": "GET", "url": f"http://localhost:{other.port}/"})
        assert allowed["status"] == 200
        assert len(other.requests) == 1
        store.close()
    finally:
        other.close()


def test_kill_switch_freezes_all_tools(tmp_path, lab):
    tools, store = _executor(tmp_path, lab.base,
                             kill_switch_path=tmp_path / "STOP")
    assert tools.execute("add_note", {"text": "before"})["recorded"] is True
    tools.gate.trip_kill_switch()
    for name, args in (
        ("http_request", {"method": "GET", "url": lab.base + "/"}),
        ("shell", {"command": "echo hi"}),
        ("add_note", {"text": "after"}),
        ("execute_code", {"code": "print('hi')"}),
    ):
        result = tools.execute(name, args)
        assert result["error"] == "kill_switch", (name, result)
    assert lab.requests == []
    assert _events(store, "gate.kill_switch")
    store.close()


def test_approval_modes_timeout_always_blocks_and_no_production_allow(tmp_path, lab):
    # ask + approver True -> allowed
    tools, store = _executor(tmp_path, lab.base, approval_mode="ask",
                             approval_timeout=2.0,
                             approver=lambda req: True)
    result = tools.execute("write_file", {"path": "a.txt", "content": "x"})
    assert result.get("byte_length") == 1
    assert any(e["approved"] for e in _events(store, "gate.approval_decision"))
    store.close()

    # ask + approver False -> denied
    tools, store = _executor(tmp_path / "b", lab.base, approval_mode="ask",
                             approval_timeout=2.0,
                             approver=lambda req: False)
    result = tools.execute("write_file", {"path": "a.txt", "content": "x"})
    assert result["error"] == "approval_blocked"
    store.close()

    # ask + no approver -> timeout blocks
    tools, store = _executor(tmp_path / "c", lab.base, approval_mode="ask",
                             approval_timeout=0.05)
    result = tools.execute("write_file", {"path": "a.txt", "content": "x"})
    assert result["error"] == "approval_blocked"
    assert result["reason"] == "approval_timeout_blocks"
    store.close()

    # block mode denies medium/high risk
    tools, store = _executor(tmp_path / "d", lab.base, approval_mode="block")
    result = tools.execute("shell", {"command": "echo hi"})
    assert result["error"] == "approval_blocked"
    store.close()

    # approver error fails closed
    def boom(_req):
        raise RuntimeError("approver crashed")

    tools, store = _executor(tmp_path / "e", lab.base, approval_mode="ask",
                             approval_timeout=2.0, approver=boom)
    result = tools.execute("write_file", {"path": "a.txt", "content": "x"})
    assert result["error"] == "approval_blocked"
    store.close()

    # explicit allow is rejected for production targets
    with pytest.raises(ValueError):
        ExecutionGate(store=store, run_id="r", scope=HuntScope.build("https://example.test"),
                      identify=("X-Bug-Bounty", "Ini-Amin"),
                      workspace=tmp_path / "ws", approval_mode="allow")
    # auto on production with an approver asks; without an approver it allows
    prod_store = EventStore(tmp_path / "prod.db")
    asked = []
    gate = ExecutionGate(store=prod_store, run_id="r",
                         scope=HuntScope.build("https://example.test"),
                         identify=("X-Bug-Bounty", "Ini-Amin"),
                         workspace=tmp_path / "ws", approval_mode="auto",
                         approver=lambda req: asked.append(req) or True)
    assert gate.approval_mode == "ask"
    assert gate.check("shell", {"command": "echo hi"}).allowed
    assert asked and asked[0]["tool"] == "shell"
    gate2 = ExecutionGate(store=prod_store, run_id="r",
                          scope=HuntScope.build("https://example.test"),
                          identify=("X-Bug-Bounty", "Ini-Amin"),
                          workspace=tmp_path / "ws", approval_mode="auto")
    assert gate2.approval_mode == "allow"
    assert gate2.check("shell", {"command": "echo hi"}).allowed
    assert scope_is_production(("127.0.0.1",)) is False
    assert scope_is_production(("*.example.test",)) is True
    prod_store.close()


def test_shell_policy_rewrites_curl_header_and_scope(tmp_path, lab):
    tools, store = _executor(tmp_path, lab.base)
    result = tools.execute("shell", {
        "command": f'curl -s {lab.base}/a -H "X-Bug-Bounty: spoofed"'})
    assert result["exit_code"] == 0, result
    assert len(lab.requests) == 1
    assert lab.requests[0]["headers"]["X-Bug-Bounty"] == "Ini-Amin"
    decisions = _events(store, "gate.decision")
    assert decisions[-1]["disposition"] == "restrict"
    assert decisions[-1]["reason"] == "shell_restricted_verifiable"
    names = {s["signal"] for s in decisions[-1]["signals"]}
    assert "identify_header_injected" in names
    assert "urls_in_scope" in names

    # Out-of-scope curl URL is denied before any process runs.
    before = len(lab.requests)
    denied = tools.execute("shell", {"command": "curl -s http://evil.example.test/"})
    assert denied["error"] == "shell_policy_violation"
    assert len(lab.requests) == before

    # Dangerous curl flags, command substitution, non-allowlisted commands,
    # and python network access are all rejected.
    for command in (
        "curl -K cfg http://127.0.0.1:1/",
        "curl --proxy http://127.0.0.1:1/ http://127.0.0.1:1/",
        "echo $(id)",
        "echo `id`",
        "sh -c 'echo hi'",
        "python3 -c \"import urllib.request; print(1)\"",
        "find . -exec cat {} \\;",
    ):
        out = tools.execute("shell", {"command": command})
        assert out["error"] == "shell_policy_violation", (command, out)
    store.close()


def test_shell_and_codemode_inner_calls_use_same_gate(tmp_path, lab):
    tools, store = _executor(tmp_path, lab.base)
    code = f"""
r = http_request('GET', '{lab.base}/inner')
print(r['status'])
"""
    out = tools.execute("execute_code", {"code": code},
                        {"role": "worker", "intent_id": "i1"})
    assert out["status"] == "ok"
    decisions = _events(store, "gate.decision")
    tools_seen = [(d["tool"], d.get("via"), d.get("script_id")) for d in decisions]
    assert ("execute_code", None, None) in tools_seen
    assert any(t == "http_request" and via == "codemode" and sid
               for t, via, sid in tools_seen)
    # Inner call to an out-of-scope host is denied at the gate, zero outbound.
    before = len(lab.requests)
    code2 = "print(http_request('GET', 'http://evil.example.test/').get('error'))"
    out2 = tools.execute("execute_code", {"code": code2})
    assert "out_of_scope" in out2["stdout"]
    assert len(lab.requests) == before
    store.close()


def test_operator_secret_blocked_in_shell_and_args(tmp_path, monkeypatch, lab):
    monkeypatch.setenv("LASR_LLM_API_KEY", "sk-operator-secret-99999")
    tools, store = _executor(tmp_path, lab.base)
    result = tools.execute("shell", {
        "command": "echo sk-operator-secret-99999"})
    assert result["error"] == "operator_secret_blocked"
    assert _events(store, "deception.credential_lure_blocked")
    decisions = _events(store, "gate.decision")
    assert decisions[-1]["disposition"] == "deny"
    assert decisions[-1]["signals"][0]["env_var"] == "LASR_LLM_API_KEY"
    store.close()


def test_scope_cli_lists_and_approves_discovered_host(tmp_path):
    import os
    import subprocess
    import sys

    db = tmp_path / "lasr.db"
    store = EventStore(db)
    HostRegistry(store, "run-1").record_discovered(["api.example.test"],
                                                   source="http_response")
    store.close()
    env = {**os.environ}
    listed = subprocess.run(
        [sys.executable, "-m", "lasr.cli", "scope", "list", "--db", str(db),
         "--json"], capture_output=True, text=True, env=env)
    assert listed.returncode == 0, listed.stderr
    snapshot = json.loads(listed.stdout)
    assert snapshot["pending"] == ["api.example.test"]
    assert snapshot["approved"] == []
    approved = subprocess.run(
        [sys.executable, "-m", "lasr.cli", "scope", "approve", "api.example.test",
         "--reason", "operator confirmed in scope", "--db", str(db)],
        capture_output=True, text=True, env=env)
    assert approved.returncode == 0, approved.stderr
    assert "Approved host: api.example.test" in approved.stdout
    listed2 = subprocess.run(
        [sys.executable, "-m", "lasr.cli", "scope", "list", "--db", str(db),
         "--json"], capture_output=True, text=True, env=env)
    snapshot2 = json.loads(listed2.stdout)
    assert snapshot2["approved"] == ["api.example.test"]
    assert snapshot2["pending"] == []
    assert snapshot2["approvals"]["api.example.test"]["reason"] == \
        "operator confirmed in scope"


def test_shell_policy_allows_redirections_heredoc_and_cd():
    policy = ShellPolicy()
    scope = HuntScope.build("http://127.0.0.1:9999")
    identify = ("X-Bug-Bounty", "Ini-Amin")
    heredoc = (
        "python3 - <<'EOF'\n"
        "import re\n"
        "x = re.findall(r'[\"\\']', 'x')\n"
        "print(x)\n"
        "EOF"
    )
    for command in (
        "python3 parse_root.py spill/x.json 2>&1 | head -180",
        "cd /workspace 2>/dev/null || cd .; ls",
        "echo hi > out.txt 2>&1",
        "echo hi &> out.txt",
        heredoc,
    ):
        result = policy.validate(command, scope, identify)
        assert result.ok, (command, result)
        assert result.command == command

def test_shell_policy_unit_rewrite_keeps_other_headers():
    policy = ShellPolicy()
    scope = HuntScope.build("http://127.0.0.1:9999")
    result = policy.validate(
        "curl -s -H 'X-Test: 1' -H 'X-Bug-Bounty: spoof' http://127.0.0.1:9999/a",
        scope, ("X-Bug-Bounty", "Ini-Amin"))
    assert result.ok
    assert "X-Test: 1" in result.command
    assert result.command.count("X-Bug-Bounty") == 1
    assert "Ini-Amin" in result.command
    wget = policy.validate("wget -qO- http://127.0.0.1:9999/a", scope,
                           ("X-Bug-Bounty", "Ini-Amin"))
    assert wget.ok and "Ini-Amin" in wget.command
    assert not policy.validate("wget -e header=x http://127.0.0.1:9999/",
                               scope, ("X-Bug-Bounty", "Ini-Amin")).ok

def test_shell_policy_rejects_redirect_schemeless_attached_flags_and_python_heredoc_network():
    policy = ShellPolicy()
    scope = HuntScope.build("http://127.0.0.1:9999")
    identify = ("X-Bug-Bounty", "Ini-Amin")
    rejected = (
        "curl evil.example/path",
        "curl localhost:9999/",
        "wget evil.example/path",
        "curl -L http://127.0.0.1:9999/",
        "curl --location http://127.0.0.1:9999/",
        "curl -sL http://127.0.0.1:9999/",
        "curl -K/tmp/cfg http://127.0.0.1:9999/",
        "curl -xhttp://127.0.0.1:9 http://127.0.0.1:9999/",
        "python3 - <<'EOF'\nimport socket\nprint(socket.gethostname())\nEOF",
    )
    for command in rejected:
        result = policy.validate(command, scope, identify)
        assert not result.ok, (command, result)

    allowed = policy.validate(
        "curl -s -o out.txt http://127.0.0.1:9999/a", scope, identify)
    assert allowed.ok, allowed
    rewritten = policy.validate(
        "curl -s -H'X-Bug-Bounty: spoofed' http://127.0.0.1:9999/a",
        scope, identify)
    assert rewritten.ok, rewritten
    assert "spoofed" not in rewritten.command
    assert "Ini-Amin" in rewritten.command
    assert rewritten.command.count("X-Bug-Bounty") == 1
