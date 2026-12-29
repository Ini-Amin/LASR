"""Hermetic tests for runtime security: never-list and sandbox limits."""
from __future__ import annotations

import json
import threading
from pathlib import Path
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from lasr.engine import HuntConfig, HuntEngine
from lasr.llm import ScriptedProvider, text_response, tool_call_response
from lasr.runtime_security import (NeverList, NeverListError, SandboxLimits,
                                   detect_os_sandbox)
from lasr.store import EventStore
from lasr.tools import HuntScope, ToolExecutor

class _Lab:
    def __init__(self):
        self.requests: list[dict] = []
        lab = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):  # noqa: N802
                lab.requests.append({"path": self.path, "headers": dict(self.headers)})
                body = b"ok"
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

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

CTX = {"role": "worker", "intent_id": "i1"}

def _executor(tmp_path, scope_url, scope_extra=None, **kwargs):
    store = EventStore(tmp_path / "lasr.db")
    tools = ToolExecutor(store=store, run_id="runtime-test",
                         workspace=tmp_path / "ws",
                         scope=HuntScope.build(scope_url, scope_extra), **kwargs)
    return tools, store

def test_never_list_defaults_cover_secrets_and_destructive_commands():
    never = NeverList.default()
    for command in (
        "cat ~/.ssh/id_rsa",
        "cat /etc/shadow",
        "cat .env",
        "cat .env.local",
        "rm -rf /",
        "shutdown -h now",
        "mkfs.ext4 /dev/sda",
        "dd if=/dev/zero of=/dev/sda",
        "chmod -R 777 /",
        "python3 -c \"print(open('/etc/shadow').read())\"",
        "python3 -c \"print(open('.env').read())\"",
    ):
        violation = never.check_shell(command, cwd="/tmp/ws")
        assert violation is not None, command
    for command in ("echo hi", "cat notes.txt", "curl -s http://127.0.0.1:1/",
                    "python3 -c \"print('ok')\""):
        assert never.check_shell(command, cwd="/tmp/ws") is None, command
    assert never.check_path(".env", cwd="/tmp/ws") is not None
    assert never.check_path("notes.txt", cwd="/tmp/ws") is None

def test_never_list_load_merges_custom_paths_commands_hosts(tmp_path):
    custom = tmp_path / "never.txt"
    custom.write_text(
        "# operator additions\n"
        "path: /srv/operator-secrets/**\n"
        "cmd: ^danger-tool\\b\n"
        "host: metadata.google.internal\n"
        "relative/secret.txt\n",
        encoding="utf-8")
    never = NeverList.load(custom)
    assert never.check_path("/srv/operator-secrets/key.pem") is not None
    assert never.check_shell("danger-tool --now") is not None
    assert never.check_host("metadata.google.internal") is not None
    assert never.check_host("METADATA.GOOGLE.INTERNAL.") is not None
    assert never.check_path("relative/secret.txt", cwd="/tmp/ws") is not None
    # Built-in defaults remain active.
    assert never.check_shell("cat ~/.ssh/id_rsa") is not None

    json_file = tmp_path / "never.json"
    json_file.write_text(json.dumps({
        "paths": ["/var/backups/**"],
        "commands": ["^wipe\\b"],
        "hosts": ["*.internal.test"],
    }), encoding="utf-8")
    parsed = NeverList.load(json_file)
    assert parsed.check_path("/var/backups/db.sql") is not None
    assert parsed.check_shell("wipe all") is not None
    assert parsed.check_host("api.internal.test") is not None

    bad = tmp_path / "bad.json"
    bad.write_text("{not json", encoding="utf-8")
    with pytest.raises(NeverListError):
        NeverList.load(bad)
    bad_regex = tmp_path / "bad-regex.json"
    bad_regex.write_text(json.dumps({"commands": ["("]}), encoding="utf-8")
    with pytest.raises(NeverListError):
        NeverList.load(bad_regex)
    with pytest.raises(NeverListError):
        NeverList.load(tmp_path / "missing.txt")

def test_gate_enforces_never_list_for_shell_file_and_http(tmp_path, lab):
    never = NeverList(hosts=("blocked.example.test",))
    tools, store = _executor(
        tmp_path, lab.base, never_list=never,
        scope_extra=["blocked.example.test"], approver=lambda _req: True)
    # shell never-list path denied before any process runs
    result = tools.execute("shell", {"command": "cat ~/.ssh/id_rsa"})
    assert result["error"] == "never_list_violation"
    decisions = _events(store, "gate.decision")
    assert decisions[-1]["disposition"] == "deny"
    assert any(s["signal"] == "never_list_violation"
               for s in decisions[-1]["signals"])
    # destructive command denied
    result = tools.execute("shell", {"command": "rm -rf /"})
    assert result["error"] == "never_list_violation"
    # file tools cannot touch never-list paths inside the workspace
    written = tools.execute("write_file", {"path": ".env", "content": "SECRET=1"})
    assert written["error"] == "never_list_violation"
    assert not (tmp_path / "ws" / ".env").exists()
    read = tools.execute("read_file", {"path": ".env"})
    assert read["error"] == "never_list_violation"
    # host never-list denied before any outbound request
    denied = tools.execute("http_request", {
        "method": "GET", "url": "http://blocked.example.test/"})
    assert denied["error"] == "never_list_violation"
    assert lab.requests == []
    # normal calls still work
    ok = tools.execute("http_request", {"method": "GET", "url": lab.base + "/"})
    assert ok["status"] == 200
    store.close()

def test_sandbox_limits_validation_mapping_and_shell_prefix():
    limits = SandboxLimits()
    assert limits.cpu_seconds == 60
    assert limits.processes is None
    prefix = limits.shell_prefix()
    assert "ulimit -t 60" in prefix
    assert "ulimit -v 524288" in prefix
    assert "ulimit -f 16384" in prefix
    assert "ulimit -n 64" in prefix
    assert "ulimit -u" not in prefix
    with_processes = limits.merge({"processes": 0, "cpu_seconds": 5})
    assert "ulimit -u 0" in with_processes.shell_prefix()
    assert with_processes.cpu_seconds == 5
    parsed = SandboxLimits.from_mapping({"memory_bytes": 1024 * 1024})
    assert parsed.memory_bytes == 1024 * 1024
    for bad in ({"cpu_seconds": 0}, {"memory_bytes": -1},
                {"open_files": True}, {"processes": -1},
                {"unknown": 1}):
        with pytest.raises(ValueError):
            SandboxLimits.from_mapping(bad)

def test_shell_sandbox_bounds_output_and_file_size(tmp_path):
    limits = SandboxLimits(cpu_seconds=10, memory_bytes=256 * 1024 * 1024,
                           file_size_bytes=100 * 1024, open_files=64,
                           max_output_bytes=1000)
    tools, store = _executor(tmp_path, "http://127.0.0.1:9", sandbox_limits=limits)
    result = tools.execute("shell", {
        "command": "python3 -c \"print('x' * 5000)\""})
    assert result["exit_code"] == 0
    assert result["stdout_truncated"] is True
    assert len(result["stdout"]) <= 1000
    # RLIMIT_FSIZE is enforced: writing 200 KB under a 100 KB limit fails.
    big = tools.execute("shell", {
        "command": "python3 -c \"open('big.bin','wb').write(b'x' * 200000)\""})
    assert big["exit_code"] != 0
    assert (tmp_path / "ws" / "big.bin").stat().st_size <= 100 * 1024
    store.close()

def test_os_sandbox_detection_is_honest_and_validated(monkeypatch):
    disabled = detect_os_sandbox("none")
    assert disabled["backend"] == "none" and disabled["os_sandbox"] is False
    with pytest.raises(ValueError):
        detect_os_sandbox("podman")
    monkeypatch.setattr("lasr.runtime_security.shutil.which", lambda _name: None)
    missing = detect_os_sandbox("auto")
    assert missing["backend"] == "none"
    assert missing["os_sandbox"] is False
    assert "not found" in missing["reason"]
    explicit = detect_os_sandbox("bwrap")
    assert explicit["requested"] == "bwrap"
    assert explicit["os_sandbox"] is False


def test_shell_uses_bwrap_when_available_and_falls_back_honestly(tmp_path, monkeypatch):
    limits = SandboxLimits(cpu_seconds=10, memory_bytes=256 * 1024 * 1024,
                           file_size_bytes=1024 * 1024, open_files=64,
                           max_output_bytes=1000)
    info = detect_os_sandbox("auto")
    tools, store = _executor(tmp_path, "http://127.0.0.1:9",
                             sandbox_limits=limits, sandbox_backend="auto")
    try:
        assert tools.sandbox_info == info
        result = tools.execute("shell", {
            "command": "python3 -c \"open('inside.txt','w').write('hi')\" && "
                       "cat inside.txt"})
        assert result["exit_code"] == 0, result
        assert "hi" in result["stdout"]
        assert (tmp_path / "ws" / "inside.txt").read_text().strip() == "hi"
        if info["os_sandbox"]:
            assert info["backend"] == "bwrap"
            # The sandbox has a private /tmp, so writes outside the workspace
            # do not reach the host filesystem.
            probe = f"/tmp/lasr-sandbox-probe-{tmp_path.name}"
            outside = tools.execute("shell", {
                "command": f"python3 -c \"open('{probe}','w').write('x')\""})
            assert outside["exit_code"] == 0, outside
            assert not Path(probe).exists()
    finally:
        store.close()

    monkeypatch.setattr("lasr.runtime_security.shutil.which", lambda _name: None)
    fallback, store2 = _executor(tmp_path / "fallback", "http://127.0.0.1:9",
                                 sandbox_limits=limits, sandbox_backend="bwrap")
    try:
        assert fallback.sandbox_info["backend"] == "none"
        assert fallback.sandbox_info["requested"] == "bwrap"
        assert fallback.sandbox_info["required"] is True
        assert fallback.sandbox_info["failed"] is True
        result = fallback.execute("shell", {"command": "echo fallback-ok"})
        assert result["error"] == "sandbox_unavailable"
        assert "fallback-ok" not in result.get("stdout", "")
        coded = fallback.execute("execute_code", {"code": "print('nope')"})
        assert coded["error"].startswith("sandbox_unavailable")
    finally:
        store2.close()

    auto, store3 = _executor(tmp_path / "auto", "http://127.0.0.1:9",
                             sandbox_limits=limits, sandbox_backend="auto")
    try:
        assert auto.sandbox_info["backend"] == "none"
        assert auto.sandbox_info.get("required") is False
        result = auto.execute("shell", {"command": "echo auto-ok"})
        assert result["exit_code"] == 0
        assert "auto-ok" in result["stdout"]
    finally:
        store3.close()


def test_sandbox_backend_config_and_runtime_summary(tmp_path, lab, monkeypatch):
    monkeypatch.delenv("LASR_SANDBOX", raising=False)
    default_config = HuntConfig(goal="sandbox default", target=lab.base)
    assert default_config.sandbox_backend == "auto"
    monkeypatch.setenv("LASR_SANDBOX", "none")
    assert HuntConfig(goal="sandbox env none", target=lab.base).sandbox_backend == "none"
    monkeypatch.setenv("LASR_SANDBOX", "auto")
    config = HuntConfig(goal="sandbox env", target=lab.base)
    assert config.sandbox_backend == "auto"
    with pytest.raises(ValueError):
        HuntConfig(goal="bad sandbox", target=lab.base,
                   sandbox_backend="firejail")
    store = EventStore(tmp_path / "lasr.db")
    provider = ScriptedProvider(responses=[text_response("done")],
                                model="test-model")
    engine = HuntEngine(provider, store, HuntConfig(
        goal="sandbox summary", target=lab.base, workspace=tmp_path / "ws",
        mode="single", reviewer_enabled=False, settlement_enabled=False))
    summary = engine.run()
    assert summary.status == "finished"
    assert summary.runtime["sandbox"]["requested"] == "auto"
    assert summary.runtime["sandbox"]["backend"] in {"none", "bwrap"}
    assert isinstance(summary.runtime["sandbox"]["os_sandbox"], bool)
    store.close()


def test_codemode_accepts_sandbox_limits(tmp_path, lab):
    limits = SandboxLimits(cpu_seconds=10, memory_bytes=256 * 1024 * 1024,
                           file_size_bytes=1024 * 1024, open_files=64,
                           max_output_bytes=1000)
    tools, store = _executor(tmp_path, lab.base, sandbox_limits=limits)
    out = tools.execute("execute_code", {
        "code": "print('sandboxed codemode')"})
    assert out["status"] == "ok"
    assert "sandboxed codemode" in out["stdout"]
    store.close()

def test_codemode_runs_inside_bwrap_when_backend_active(tmp_path, lab):
    info = detect_os_sandbox("bwrap")
    if not info["os_sandbox"]:
        pytest.skip("bubblewrap unavailable in this environment")
    tools, store = _executor(tmp_path, lab.base, sandbox_backend="bwrap")
    try:
        code = f"r = http_request('GET', '{lab.base}/inside')\nprint(r['status'])"
        out = tools.execute("execute_code", {"code": code}, CTX)
        assert out["status"] == "ok", out
        assert out["stdout"].strip() == "200"
        assert tools.sandbox_info["backend"] == "bwrap"
    finally:
        store.close()

def test_codemode_refuses_to_run_without_required_sandbox(tmp_path, lab, monkeypatch):
    monkeypatch.setattr("lasr.runtime_security.shutil.which", lambda _name: None)
    tools, store = _executor(tmp_path, lab.base, sandbox_backend="bwrap")
    try:
        out = tools.execute("execute_code", {"code": "print('unsafe')"}, CTX)
        assert out["error"].startswith("sandbox_unavailable")
        assert "unsafe" not in out.get("stdout", "")
    finally:
        store.close()


def test_engine_wires_never_list_sandbox_and_recording_proxy(tmp_path, lab):
    never_file = tmp_path / "never.txt"
    never_file.write_text("host: blocked.example.test\n", encoding="utf-8")
    limits_file = tmp_path / "limits.json"
    limits_file.write_text(json.dumps({
        "cpu_seconds": 5, "memory_bytes": 256 * 1024 * 1024,
        "file_size_bytes": 1024 * 1024, "open_files": 64,
        "max_output_bytes": 500}), encoding="utf-8")
    store = EventStore(tmp_path / "lasr.db")
    provider = ScriptedProvider(responses=[
        tool_call_response("http_request", {
            "method": "GET", "url": lab.base + "/engine"}, call_id="c1"),
        text_response("done"),
    ], model="test-model")
    config = HuntConfig(
        goal="runtime wiring", target=lab.base, workspace=tmp_path / "ws",
        mode="single", record_proxy=True, never_list_path=never_file,
        sandbox_limits_path=limits_file, reviewer_enabled=False,
        settlement_enabled=False)
    engine = HuntEngine(provider, store, config)
    summary = engine.run()
    assert summary.status == "finished"
    assert summary.runtime["proxy"]["stats"]["requests"] == 1
    assert summary.runtime["proxy"]["stats"]["responses"] == 1
    assert summary.runtime["never_list"]["hosts"] == 1
    assert summary.runtime["sandbox_limits"]["cpu_seconds"] == 5
    assert summary.runtime["sandbox_limits"]["max_output_bytes"] == 500
    assert lab.requests[-1]["headers"]["X-Bug-Bounty"] == "Ini-Amin"
    assert engine.proxy is not None and engine.proxy._server is None
    assert _events(store, "proxy.request")
    store.close()

def test_bwrap_argv_can_disable_network(tmp_path):
    from lasr.runtime_security import bwrap_argv
    default = bwrap_argv(tmp_path, ["/bin/true"])
    assert "--share-net" in default
    no_net = bwrap_argv(tmp_path, ["/bin/true"], share_net=False)
    assert "--share-net" not in no_net

def test_execute_code_disables_network_for_bwrap(tmp_path, lab, monkeypatch):
    import lasr.tools as tools_module
    info = detect_os_sandbox("bwrap")
    if not info["os_sandbox"]:
        pytest.skip("bubblewrap unavailable in this environment")
    captured: dict = {}
    real = tools_module.bwrap_argv

    def spy(*args, **kwargs):
        captured.update(kwargs)
        return real(*args, **kwargs)

    monkeypatch.setattr(tools_module, "bwrap_argv", spy)
    tools, store = _executor(tmp_path, lab.base, sandbox_backend="bwrap")
    try:
        out = tools.execute("execute_code", {"code": "print('isolated')"}, CTX)
        assert out["status"] == "ok", out
        assert captured.get("share_net") is False
    finally:
        store.close()


def test_os_sandbox_detection_validates_and_reports_docker_backend(
        monkeypatch, tmp_path):
    import os
    from types import SimpleNamespace
    from lasr.runtime_security import SANDBOX_BACKENDS, docker_argv

    assert "docker" in SANDBOX_BACKENDS
    monkeypatch.setattr("lasr.runtime_security.shutil.which",
                        lambda name: "/usr/bin/docker" if name == "docker" else None)
    probe_calls: list[list[str]] = []

    def fake_run(argv, **kwargs):
        probe_calls.append(list(argv))
        if argv[:2] == ["/usr/bin/docker", "image"]:
            return SimpleNamespace(returncode=0, stdout="sha256:abc\n", stderr="")
        return SimpleNamespace(returncode=0, stdout="29.0.0\n", stderr="")

    monkeypatch.setattr("lasr.runtime_security.subprocess.run", fake_run)
    info = detect_os_sandbox("docker", image="alpine:3.20")
    assert info["requested"] == "docker"
    assert info["backend"] == "docker"
    assert info["os_sandbox"] is True
    assert info["required"] is True
    assert info["image"] == "alpine:3.20"
    assert info["reason"] == ""
    assert any("image" in call for call in probe_calls)

    def missing_image(argv, **kwargs):
        if argv[:2] == ["/usr/bin/docker", "image"]:
            return SimpleNamespace(returncode=1, stdout="", stderr="no such image")
        return SimpleNamespace(returncode=0, stdout="29.0.0\n", stderr="")

    monkeypatch.setattr("lasr.runtime_security.subprocess.run", missing_image)
    unavailable = detect_os_sandbox("docker", image="missing:1")
    assert unavailable["backend"] == "none"
    assert unavailable["os_sandbox"] is False
    assert unavailable["required"] is True
    assert unavailable["failed"] is True
    assert "missing:1" in unavailable["reason"]

    argv = docker_argv(
        tmp_path, ["/bin/true"], image="alpine:3.20",
        chdir=tmp_path, network="none", ro_paths=["/etc/hosts"])
    assert argv[0] == "docker" and argv[1] == "run"
    assert "--rm" in argv and "--network" in argv
    assert argv[argv.index("--network") + 1] == "none"
    resolved = str(tmp_path.resolve())
    assert f"{resolved}:{resolved}:rw,z" in argv
    assert "/etc/hosts:/etc/hosts:ro,z" in argv if os.path.exists("/etc/hosts") else True
    assert argv[argv.index("alpine:3.20") + 1:] == ["/bin/true"]


def test_tools_wire_docker_backend_for_shell_and_codemode(
        tmp_path, monkeypatch):
    import sys
    import lasr.tools as tools_module

    image = "alpine:3.20"
    fake_info = {
        "requested": "docker", "backend": "docker", "available": True,
        "os_sandbox": True, "required": True, "failed": False,
        "reason": "", "image": image,
    }
    monkeypatch.setattr(tools_module, "detect_os_sandbox",
                        lambda preferred, image=None: dict(fake_info))
    captured: list[dict] = []
    original_python = sys.executable

    def fake_docker_argv(workspace, inner, **kwargs):
        captured.append({"workspace": str(workspace), "inner": list(inner),
                         **kwargs})
        if inner and inner[0] == "/bin/sh":
            return list(inner)
        return [original_python, *inner[1:]]

    monkeypatch.setattr(tools_module, "docker_argv", fake_docker_argv)
    tools, store = _executor(tmp_path, "http://127.0.0.1:9",
                             sandbox_backend="docker", sandbox_image=image)
    try:
        assert tools.sandbox_info["backend"] == "docker"
        shell = tools.execute("shell", {"command": "echo docker-shell"})
        assert shell["exit_code"] == 0, shell
        assert "docker-shell" in shell["stdout"]
        assert captured[0]["image"] == image
        assert captured[0]["network"] == "host"
        code = tools.execute("execute_code", {"code": "print('docker-code')"})
        assert code["status"] == "ok", code
        assert "docker-code" in code["stdout"]
        assert captured[1]["image"] == image
        assert captured[1]["network"] == "none"
        assert captured[1]["ro_paths"]
    finally:
        store.close()

    config = HuntConfig(
        goal="docker sandbox config", target="http://127.0.0.1:9",
        sandbox_backend="docker", sandbox_image=image)
    assert config.sandbox_backend == "docker"
    assert config.sandbox_image == image


def test_bwrap_share_net_only_for_network_commands(tmp_path, lab, monkeypatch):
    info = detect_os_sandbox("bwrap")
    if not info["os_sandbox"]:
        pytest.skip("bubblewrap unavailable in this environment")
    from lasr.runtime_security import bwrap_argv as _bwrap_argv
    captured: list[dict] = []
    real_argv = _bwrap_argv

    def spy(workspace, inner_argv, **kwargs):
        captured.append(dict(kwargs))
        return real_argv(workspace, inner_argv, **kwargs)

    monkeypatch.setattr("lasr.tools.bwrap_argv", spy)
    tools, store = _executor(tmp_path, lab.base, sandbox_backend="bwrap")
    try:
        out = tools.execute("shell", {"command": "echo offline-ok"})
        assert out["status"] == "ok", out
        comment_out = tools.execute("shell", {"command": "echo curl wget probe # curl"})
        assert comment_out["status"] == "ok", comment_out
        net_out = tools.execute("shell", {"command": f"curl -s {lab.base}/"})
        assert net_out["status"] == "ok", net_out
    finally:
        store.close()
    assert captured[0].get("share_net") is False
    assert captured[1].get("share_net") is False
    assert captured[2].get("share_net") is True
