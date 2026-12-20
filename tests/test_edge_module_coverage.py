"""Edge-module coverage tests for codemode, lab, demo, crypto, and packs."""
from __future__ import annotations

import hashlib
import hmac
import io
import json
import os
import runpy
import sqlite3
import subprocess
import sys
import urllib.request
from pathlib import Path

import pytest

from lasr import codemode_child, demo, evidence_crypto, knowledge_pack, local_lab
from lasr.knowledge import SourceEntry, SourceIndex
from lasr.knowledge_pack import (
    KnowledgePackError,
    build_pack,
    load_pack,
    rollback_pack,
    update_pack,
    verify_pack,
)
from lasr.knowledge_pack import _main as knowledge_pack_main
from lasr.knowledge_pack import _rows_from_index, _validate_rows

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_ROOT = REPO_ROOT / "src"


class _FakeResource:
    RLIMIT_CPU = "CPU"
    RLIMIT_AS = "AS"
    RLIMIT_FSIZE = "FSIZE"
    RLIMIT_NOFILE = "NOFILE"
    RLIMIT_NPROC = "NPROC"

    def __init__(self, failing: tuple[str, ...] = ()) -> None:
        self.calls: list[tuple[str, int]] = []
        self.failing = set(failing)

    def setrlimit(self, kind: str, value: tuple[int, int]) -> None:
        if kind in self.failing:
            if kind == "AS":
                raise OSError("denied")
            raise ValueError("bad limit")
        self.calls.append((kind, value[0]))


def _run_child_in_process(
    monkeypatch: pytest.MonkeyPatch,
    code: str,
    responses: list[dict] | None = None,
    *,
    timeout: float | None = None,
    sandbox: dict | None = None,
) -> tuple[list[dict], list[tuple]]:
    init: dict = {"code": code}
    if timeout is not None:
        init["timeout"] = timeout
    if sandbox is not None:
        init["sandbox"] = sandbox
    lines = [json.dumps(init)] + [
        json.dumps(item) for item in (responses or [])
    ]
    monkeypatch.setattr(sys, "stdin", io.StringIO("\n".join(lines) + "\n"))
    stdout = io.StringIO()
    monkeypatch.setattr(sys, "stdout", stdout)
    captured: list[tuple] = []
    monkeypatch.setattr(
        codemode_child, "_apply_rlimits",
        lambda value, limits=None: captured.append((value, limits)))
    codemode_child.main()
    output = [
        json.loads(line) for line in stdout.getvalue().splitlines()
        if line.strip()
    ]
    return output, captured


# ---------------------------------------------------------------------------
# codemode_child
# ---------------------------------------------------------------------------

def test_check_script_acceptance_and_rejections():
    assert codemode_child.check_script("result = 1") is None
    assert codemode_child.check_script(
        "import math\nfrom json import dumps\nresult = math.sqrt(4)") is None
    syntax = codemode_child.check_script("def broken(:")
    assert syntax is not None
    assert syntax.startswith("syntax_error:") and "(line 1)" in syntax
    assert codemode_child.check_script("import os") == \
        "import_not_allowed: os"
    assert codemode_child.check_script("from os import path") == \
        "import_not_allowed: os"
    assert codemode_child.check_script("getattr(x, 'y')") == \
        "name_not_allowed: getattr"
    assert codemode_child.check_script("x.__class__") == \
        "dunder_access_not_allowed: __class__"


def test_rpc_call_response_and_parent_gone(monkeypatch):
    stdout = io.StringIO()
    monkeypatch.setattr(sys, "stdout", stdout)
    monkeypatch.setattr(sys, "stdin", io.StringIO('{"result": {"ok": 1}}\n'))
    rpc = codemode_child._Rpc()
    assert rpc.call("demo", {"x": 1}) == {"ok": 1}
    sent = json.loads(stdout.getvalue().splitlines()[0])
    assert sent == {"id": 1, "tool": "demo", "args": {"x": 1}}

    stdout2 = io.StringIO()
    monkeypatch.setattr(sys, "stdout", stdout2)
    monkeypatch.setattr(sys, "stdin", io.StringIO(""))
    assert rpc.call("gone", {}) == {
        "error": "codemode_parent_gone", "tool": "gone"}
    sent2 = json.loads(stdout2.getvalue().splitlines()[0])
    assert sent2["id"] == 2
    assert sent2["tool"] == "gone"


def test_apply_rlimits_import_error_defaults_custom_and_errors(monkeypatch):
    monkeypatch.setitem(sys.modules, "resource", None)
    codemode_child._apply_rlimits(1.0)

    fake = _FakeResource()
    monkeypatch.setitem(sys.modules, "resource", fake)
    codemode_child._apply_rlimits(10.9)
    assert ("CPU", 11) in fake.calls
    assert ("AS", 512 * 1024 * 1024) in fake.calls
    assert ("FSIZE", 16 * 1024 * 1024) in fake.calls
    assert ("NOFILE", 64) in fake.calls
    assert ("NPROC", 0) in fake.calls

    failing = _FakeResource(failing=("CPU", "AS"))
    monkeypatch.setitem(sys.modules, "resource", failing)
    codemode_child._apply_rlimits(1.2, {
        "cpu_seconds": 2.9,
        "memory_bytes": 12345,
        "file_size_bytes": 6789,
        "open_files": 12,
        "processes": 7,
    })
    assert failing.calls == [
        ("FSIZE", 6789), ("NOFILE", 12), ("NPROC", 7)]


def test_main_empty_init_line(monkeypatch):
    monkeypatch.setattr(sys, "stdin", io.StringIO(""))
    stdout = io.StringIO()
    monkeypatch.setattr(sys, "stdout", stdout)
    codemode_child.main()
    assert stdout.getvalue() == ""


def test_main_all_wrappers_protocol(monkeypatch):
    code = """
import math
from json import dumps
from urllib import parse

rel_err = ""
os_err = ""
try:
    from . import sibling
except ImportError as exc:
    rel_err = str(exc)
try:
    import os
except ImportError as exc:
    os_err = str(exc)

print("hello", 1, sep="-", end="")
calls = []
calls.append(http_request("GET", "http://x", headers={"a": "b"},
    body="body", follow_redirects=False, timeout=5, max_bytes=100,
    identity="id", tls_impersonate="chrome"))
calls.append(http_request("GET", "http://x"))
calls.append(identity_diff("http://x", identities=["a", "b"],
    method="POST", headers={"h": "v"}, body="b",
    follow_redirects=False, timeout=6, max_bytes=200,
    tls_impersonate="safari"))
calls.append(identity_diff("http://x"))
calls.append(http_burst("http://x", count=2, method="POST",
    headers={"h": "1"}, body="b", identity="id", delay_ms=5,
    follow_redirects=False, timeout=7, max_bytes=300,
    tls_impersonate="firefox"))
calls.append(http_burst("http://x"))
calls.append(oob_issue())
calls.append(oob_poll("http://oob", headers={"x": "y"},
    timeout=8, max_bytes=400))
calls.append(oob_poll("http://oob"))
calls.append(read_file("a.txt"))
calls.append(write_file("a.txt", "data"))
calls.append(record_finding("t", "high", description="d", evidence="e",
    verification_method="vm", verified=True, evidence_sha256="s",
    evidence_quote="q", caller_privilege="user", upstream_verified=True,
    stubbed_components=["x"], negative_control_sha256="n",
    replay_request={"method": "GET"}, source_refs=["r1"],
    claimed_status="confirmed", claimed_confidence="high"))
calls.append(record_finding("t2", "low"))
calls.append(abstain("why", missing_evidence=["m1"], status="blocked"))
calls.append(abstain("why2"))
calls.append(add_note("text", category="fact", kind="fact", source="s",
    confidence="high", evidence_sha256="sha", evidence_quote="quote",
    identity="id", method="GET", endpoint="/x", status=200,
    conditions="cond", untested_identities=["u1"], verdict="ok"))
calls.append(add_note("text2"))
calls.append(search_trace(query="q", tool="http_request",
    intent_id="i", kind="fact", limit=3, max_snippet=100))
calls.append(search_trace())
calls.append(fetch_source(name="n", query="q", max_chunks=2,
    timeout=9, max_bytes=500))
calls.append(fetch_source())
calls.append(knowledge_retrieve("q", bug_class="sqli", max_chunks=2))
calls.append(knowledge_retrieve("q2"))
calls.append(search_packs("q", pack="p", domain="d", limit=2))
calls.append(search_packs("q2"))
calls.append(read_pack("item", query="q", offset=5, max_chars=100))
calls.append(read_pack("item2"))
calls.append(browser("open", url="http://x"))
result = {"calls": len(calls), "sample": calls[0], "rel_err": rel_err,
          "os_err": os_err, "math": math.sqrt(4),
          "parse": parse.urlsplit("http://x").netloc,
          "json": dumps([1])}
"""
    responses = [{"result": {"idx": index}} for index in range(1, 30)]
    output, captured = _run_child_in_process(
        monkeypatch, code, responses)
    assert captured == [(120.0, None)]
    tool_lines = [line for line in output if "tool" in line]
    assert len(tool_lines) == 28
    assert [line["id"] for line in tool_lines] == list(range(1, 29))

    assert tool_lines[0]["args"] == {
        "method": "GET", "url": "http://x", "headers": {"a": "b"},
        "body": "body", "follow_redirects": False, "timeout": 5,
        "max_bytes": 100, "identity": "id", "tls_impersonate": "chrome"}
    assert "identity" not in tool_lines[1]["args"]
    assert "tls_impersonate" not in tool_lines[1]["args"]
    assert tool_lines[2]["args"]["identities"] == ["a", "b"]
    assert tool_lines[2]["args"]["tls_impersonate"] == "safari"
    assert tool_lines[4]["args"]["headers"] == {"h": "1"}
    assert tool_lines[4]["args"]["body"] == "b"
    assert tool_lines[4]["args"]["identity"] == "id"
    assert tool_lines[4]["args"]["tls_impersonate"] == "firefox"
    assert "headers" not in tool_lines[5]["args"]
    assert tool_lines[7]["args"]["headers"] == {"x": "y"}
    assert "headers" not in tool_lines[8]["args"]
    assert tool_lines[9]["args"] == {"path": "a.txt"}
    assert tool_lines[10]["args"] == {"path": "a.txt", "content": "data"}
    finding_args = tool_lines[11]["args"]
    assert finding_args["replay_request"] == {"method": "GET"}
    assert finding_args["source_refs"] == ["r1"]
    assert finding_args["claimed_status"] == "confirmed"
    assert finding_args["claimed_confidence"] == "high"
    assert finding_args["stubbed_components"] == ["x"]
    assert tool_lines[12]["args"]["stubbed_components"] == []
    assert "replay_request" not in tool_lines[12]["args"]
    assert tool_lines[13]["args"]["missing_evidence"] == ["m1"]
    assert "missing_evidence" not in tool_lines[14]["args"]
    note_args = tool_lines[15]["args"]
    assert note_args["kind"] == "fact"
    assert note_args["status"] == 200
    assert note_args["conditions"] == "cond"
    assert note_args["untested_identities"] == ["u1"]
    assert note_args["verdict"] == "ok"
    assert set(tool_lines[16]["args"]) == {"text", "category"}
    assert tool_lines[17]["args"]["tool"] == "http_request"
    assert tool_lines[17]["args"]["intent_id"] == "i"
    assert tool_lines[17]["args"]["kind"] == "fact"
    assert "tool" not in tool_lines[18]["args"]
    assert tool_lines[19]["args"]["name"] == "n"
    assert tool_lines[19]["args"]["query"] == "q"
    assert "name" not in tool_lines[20]["args"]
    assert tool_lines[21]["args"]["bug_class"] == "sqli"
    assert "bug_class" not in tool_lines[22]["args"]
    assert tool_lines[23]["args"]["pack"] == "p"
    assert tool_lines[23]["args"]["domain"] == "d"
    assert "pack" not in tool_lines[24]["args"]
    assert tool_lines[25]["args"]["query"] == "q"
    assert "query" not in tool_lines[26]["args"]
    assert tool_lines[27]["args"] == {"action": "open", "url": "http://x"}

    notify = [line for line in output if line.get("notify") == "stdout"]
    assert notify == [{"notify": "stdout", "text": "hello-1"}]
    done = output[-1]
    assert done["done"] is True and done["status"] == "ok"
    assert done["result_error"] == "" and done["error"] == ""
    assert done["result"]["calls"] == 28
    assert done["result"]["sample"] == {"idx": 1}
    assert done["result"]["rel_err"] == "relative imports are not allowed"
    assert done["result"]["os_err"] == "import_not_allowed: os"
    assert done["result"]["math"] == 2.0
    assert done["result"]["parse"] == "x"
    assert done["result"]["json"] == "[1]"


def test_main_non_json_result_and_timeout_forwarding(monkeypatch):
    output, captured = _run_child_in_process(
        monkeypatch, "result = {1, 2}", timeout=5,
        sandbox={"cpu_seconds": 3})
    assert captured == [(5.0, {"cpu_seconds": 3})]
    done = output[-1]
    assert done["status"] == "ok"
    assert done["result"] is None
    assert "result is not JSON-serializable" in done["result_error"]


def test_main_exception_and_parent_gone(monkeypatch):
    output, _ = _run_child_in_process(
        monkeypatch, "raise RuntimeError('boom')")
    done = output[-1]
    assert done["status"] == "error"
    assert "RuntimeError: boom" in done["error"]
    assert done["result"] is None and done["result_error"] == ""

    output, _ = _run_child_in_process(
        monkeypatch, "result = http_request('GET', 'http://x')")
    done = output[-1]
    assert done["status"] == "ok"
    assert done["result"] == {
        "error": "codemode_parent_gone", "tool": "http_request"}


def test_codemode_child_module_entrypoint_via_runpy(monkeypatch):
    fake = _FakeResource()
    monkeypatch.setitem(sys.modules, "resource", fake)
    init = json.dumps({"code": "print('via-main')\nresult = 7"})
    monkeypatch.setattr(sys, "stdin", io.StringIO(init + "\n"))
    stdout = io.StringIO()
    monkeypatch.setattr(sys, "stdout", stdout)
    runpy.run_module("lasr.codemode_child", run_name="__main__")
    lines = [
        json.loads(line) for line in stdout.getvalue().splitlines()
        if line.strip()
    ]
    assert lines[0] == {"notify": "stdout", "text": "via-main\n"}
    assert lines[-1]["done"] is True and lines[-1]["result"] == 7


def test_codemode_child_subprocess_protocol():
    env = os.environ.copy()
    existing = env.get("PYTHONPATH")
    env["PYTHONPATH"] = str(SRC_ROOT) + (
        os.pathsep + existing if existing else "")
    init = json.dumps({
        "code": (
            "print('sub')\n"
            "r = http_request('GET', 'http://example.test/')\n"
            "result = {'status': r['status']}"
        ),
        "timeout": 5,
        "sandbox": {
            "cpu_seconds": 10,
            "memory_bytes": 1024 * 1024 * 1024,
            "file_size_bytes": 1024 * 1024,
            "open_files": 64,
            "processes": 128,
        },
    })
    response = json.dumps({"result": {"status": 200}})
    proc = subprocess.run(
        [sys.executable, "-m", "lasr.codemode_child"],
        input=f"{init}\n{response}\n", text=True, capture_output=True,
        cwd=REPO_ROOT, env=env, timeout=30, check=False)
    assert proc.returncode == 0, proc.stderr
    lines = [
        json.loads(line) for line in proc.stdout.splitlines()
        if line.strip()
    ]
    assert any(
        line.get("notify") == "stdout" and line.get("text") == "sub\n"
        for line in lines)
    assert any(line.get("tool") == "http_request" for line in lines)
    done = [line for line in lines if line.get("done")][-1]
    assert done["status"] == "ok"
    assert done["result"] == {"status": 200}


# ---------------------------------------------------------------------------
# local_lab
# ---------------------------------------------------------------------------

def test_local_lab_routes_requests_and_lifecycle():
    lab = local_lab.LocalLab()
    assert lab.start() is lab
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        base = lab.base_url
        assert base == f"http://{lab.host}:{lab.port}"
        with opener.open(base + "/admin") as response:
            assert response.status == 200
            assert b"admin panel no login required" in response.read()
        with opener.open(base + "/api/thing?x=1") as response:
            assert json.loads(response.read()) == {
                "ok": True, "path": "/api/thing?x=1"}
        with opener.open(base + "/login") as response:
            assert b"<form" in response.read()
        with opener.open(base + "/") as response:
            assert response.read() == b"LASR local lab root"
        post_login = urllib.request.Request(
            base + "/login", data=b"user=alice", method="POST")
        with opener.open(post_login) as response:
            assert response.status == 200
        post_api = urllib.request.Request(
            base + "/api/post", data=b"{}", method="POST")
        with opener.open(post_api) as response:
            assert json.loads(response.read())["path"] == "/api/post"
        methods = [
            (entry["method"], entry["path"]) for entry in lab.requests]
        assert methods[:4] == [
            ("GET", "/admin"), ("GET", "/api/thing?x=1"),
            ("GET", "/login"), ("GET", "/")]
        assert ("POST", "/login") in methods
        assert ("POST", "/api/post") in methods
        assert all(entry["headers"] for entry in lab.requests)
    finally:
        lab.close()


def test_serve_lab_rejects_non_loopback_and_handles_interrupt(
        monkeypatch, capsys):
    with pytest.raises(SystemExit, match="loopback only"):
        local_lab.serve_lab("0.0.0.0", 1234)

    captured: dict = {}

    class FakeServer:
        def serve_forever(self) -> None:
            raise KeyboardInterrupt

        def server_close(self) -> None:
            captured["server_closed"] = True

    class FakeLab:
        def __init__(self, host: str = "127.0.0.1", port: int = 0) -> None:
            captured["host"] = host
            captured["port"] = port
            self.base_url = f"http://{host}:{port}"
            self.server = FakeServer()

        def close(self) -> None:
            captured["closed"] = captured.get("closed", 0) + 1

    monkeypatch.setattr(local_lab, "LocalLab", FakeLab)
    assert local_lab.serve_lab("localhost", 9999) is None
    assert captured["host"] == "127.0.0.1"
    assert captured["port"] == 9999
    assert captured["closed"] == 1
    out = capsys.readouterr().out
    assert "LASR local lab listening on http://127.0.0.1:9999" in out
    assert "Try: lasr hunt --target http://127.0.0.1:9999" in out


def test_run_offline_hunt_end_to_end(tmp_path, monkeypatch):
    for name in (
            "http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY",
            "ALL_PROXY", "all_proxy"):
        monkeypatch.delenv(name, raising=False)
    db = tmp_path / "offline.db"
    workspace = tmp_path / "workspace"
    payload = local_lab.run_offline_hunt(db, workspace)
    assert payload["offline"] is True
    assert payload["status"] == "finished"
    assert payload["facts"] == 1
    assert payload["goal_proven"] is True
    assert payload["lab_requests"] == 1
    assert payload["final_message"] == "local lab recon complete"
    assert payload["error"] == ""
    assert payload["intents"][0]["status"] == "done"
    assert payload["target"].startswith("http://127.0.0.1:")
    assert db.exists()


# ---------------------------------------------------------------------------
# demo
# ---------------------------------------------------------------------------

def test_run_demo_creates_db_and_prints_expected_lines(tmp_path, capsys):
    db_path = tmp_path / "demo.db"
    assert demo.run_demo(db_path) is None
    assert db_path.exists()
    out = capsys.readouterr().out
    assert "LASR offline prototype demo" in out
    assert "Event chain valid: True" in out
    assert "Graph neighborhood:" in out
    assert "  - repository: Demo repository (stale=False)" in out
    assert "Context estimate:" in out
    assert "/450 tokens" in out
    assert "Selected context IDs:" in out
    assert "Omitted context IDs:" in out
    assert "Next scheduled intent: intent-a" in out
    assert "No network requests or security tests were performed." in out


# ---------------------------------------------------------------------------
# evidence_crypto
# ---------------------------------------------------------------------------

def _legacy_envelope(plaintext: bytes, key: str | bytes) -> bytes:
    enc_key, mac_key = evidence_crypto._legacy_subkeys(key)
    nonce = b"\x01" * evidence_crypto.NONCE_BYTES
    stream = evidence_crypto._keystream(enc_key, nonce, len(plaintext))
    ciphertext = evidence_crypto._xor_bytes(plaintext, stream)
    tag = hmac.new(
        mac_key, evidence_crypto.MAGIC + nonce + ciphertext,
        hashlib.sha256).digest()
    return evidence_crypto.MAGIC + nonce + ciphertext + tag


def test_evidence_crypto_v2_roundtrip_aad_and_error_cases():
    key = b"secret-key"
    aad = b"sha256=abc"
    empty = evidence_crypto.encrypt_evidence(b"", key, aad=aad)
    assert evidence_crypto.decrypt_evidence(empty, key, aad=aad) == b""

    plaintext = b"payload data " * 20
    envelope = evidence_crypto.encrypt_evidence(
        plaintext, "secret-key", aad=aad)
    assert evidence_crypto.decrypt_evidence(
        envelope, "secret-key", aad=aad) == plaintext
    assert evidence_crypto.decrypt_evidence(
        bytearray(envelope), key, aad=bytearray(aad)) == plaintext
    assert evidence_crypto.decrypt_evidence(
        memoryview(envelope), key, aad=memoryview(aad)) == plaintext

    with pytest.raises(evidence_crypto.EvidenceDecryptionError):
        evidence_crypto.decrypt_evidence(envelope, key, aad=b"other")
    with pytest.raises(evidence_crypto.EvidenceDecryptionError):
        evidence_crypto.decrypt_evidence(envelope, b"wrong-key", aad=aad)
    tampered = bytearray(envelope)
    tampered[-1] ^= 0x01
    with pytest.raises(evidence_crypto.EvidenceDecryptionError):
        evidence_crypto.decrypt_evidence(bytes(tampered), key, aad=aad)
    with pytest.raises(
            evidence_crypto.EvidenceDecryptionError, match="truncated"):
        evidence_crypto.decrypt_evidence(
            evidence_crypto.MAGIC_V2 + b"\x00" * 5, key)
    with pytest.raises(
            evidence_crypto.EvidenceDecryptionError,
            match="truncated or invalid"):
        evidence_crypto.decrypt_evidence(b"not-an-envelope", key)

    with pytest.raises(TypeError, match="plaintext must be bytes"):
        evidence_crypto.encrypt_evidence("text", key)  # type: ignore[arg-type]
    with pytest.raises(TypeError, match="aad must be bytes"):
        evidence_crypto.encrypt_evidence(
            b"x", key, aad="aad")  # type: ignore[arg-type]
    with pytest.raises(
            evidence_crypto.EvidenceDecryptionError,
            match="envelope must be bytes"):
        evidence_crypto.decrypt_evidence(
            "bad", key)  # type: ignore[arg-type]
    with pytest.raises(TypeError, match="aad must be bytes"):
        evidence_crypto.decrypt_evidence(
            envelope, key, aad="bad")  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="non-empty"):
        evidence_crypto.encrypt_evidence(b"x", "")
    with pytest.raises(ValueError, match="non-empty"):
        evidence_crypto.encrypt_evidence(b"x", b"")


def test_evidence_crypto_legacy_v1_and_helpers():
    key = b"legacy-key"
    plaintext = b"legacy secret payload"
    envelope = _legacy_envelope(plaintext, key)
    assert evidence_crypto.is_encrypted_evidence(envelope) is True
    assert evidence_crypto.decrypt_evidence(envelope, key) == plaintext
    assert evidence_crypto.decrypt_evidence(
        envelope, "legacy-key") == plaintext
    with pytest.raises(evidence_crypto.EvidenceDecryptionError):
        evidence_crypto.decrypt_evidence(envelope, b"wrong-key")
    tampered = bytearray(envelope)
    tampered[-1] ^= 0x01
    with pytest.raises(evidence_crypto.EvidenceDecryptionError):
        evidence_crypto.decrypt_evidence(bytes(tampered), key)
    with pytest.raises(
            evidence_crypto.EvidenceDecryptionError,
            match="associated data"):
        evidence_crypto.decrypt_evidence(envelope, key, aad=b"aad")
    with pytest.raises(
            evidence_crypto.EvidenceDecryptionError, match="truncated"):
        evidence_crypto.decrypt_evidence(
            evidence_crypto.MAGIC + b"\x00" * 3, key)

    assert evidence_crypto.is_encrypted_evidence(b"LASR-ENC2rest") is True
    assert evidence_crypto.is_encrypted_evidence(
        bytearray(b"LASR-ENC1rest")) is True
    assert evidence_crypto.is_encrypted_evidence(
        memoryview(b"LASR-ENC2x")) is True
    for value in (None, "LASR-ENC2", b"plain", bytearray(b"plain")):
        assert evidence_crypto.is_encrypted_evidence(value) is False

    assert evidence_crypto.evidence_aad("abc", "text/plain") == \
        b"sha256=abc\x00media_type=text/plain"
    digest = hashlib.sha256(b"abc").hexdigest()
    assert evidence_crypto.evidence_digest(b"abc") == digest
    assert evidence_crypto.evidence_digest(bytearray(b"abc")) == digest


# ---------------------------------------------------------------------------
# knowledge_pack
# ---------------------------------------------------------------------------

def _entry(name: str = "alpha", *, version: str = "v1.2.3") -> SourceEntry:
    return SourceEntry(
        id=name,
        name=name,
        kind="technique",
        bug_class="sqli",
        bug_classes=("sqli",),
        use="Probe SQL query construction",
        when_used="a parameter reaches SQL",
        source_url=f"https://example.test/{name}.md",
        sha256="a" * 64,
        version=version,
        license="MIT",
        attribution="unit-test",
        install_spec={"mode": "fetch_source"},
    )


def _index(*names: str, version: str = "2026.12.19") -> SourceIndex:
    return SourceIndex.from_entries(
        [_entry(name) for name in (names or ("alpha",))],
        {"index_version": version})


def _make_pack(tmp_path: Path, name: str = "pack.db") -> Path:
    path = tmp_path / name
    build_pack(path, _index("alpha", "beta"),
               pack_version="2026.12.19",
               provenance={"source": "unit-test"})
    return path


def test_knowledge_pack_build_load_verify_and_missing(tmp_path):
    index = _index("alpha", "beta")
    pack = tmp_path / "knowledge.db"
    info = build_pack(pack, index, provenance={"source": "unit-test"})
    assert info["pack_version"] == "2026.12.19"
    assert info["entry_count"] == 2
    assert len(info["content_sha256"]) == 64
    assert info["provenance"]["source"] == "unit-test"
    loaded, loaded_info = load_pack(pack)
    assert loaded.names() == ["alpha", "beta"]
    assert loaded_info["schema_version"] == 1
    assert loaded_info["content_sha256"] == info["content_sha256"]
    assert verify_pack(pack)["pack_version"] == "2026.12.19"
    assert loaded.metadata["provenance"]["source"] == "unit-test"
    assert loaded.metadata["provenance"]["pack_version"] == "2026.12.19"

    with pytest.raises(KnowledgePackError, match="not found"):
        load_pack(tmp_path / "missing.db")
    bad = tmp_path / "garbage.db"
    bad.write_text("not a sqlite database", encoding="utf-8")
    with pytest.raises(KnowledgePackError, match="cannot read"):
        load_pack(bad)


def test_knowledge_pack_validation_and_write_failure_cleanup(
        tmp_path, monkeypatch):
    index = _index("alpha", "beta")
    rows = _rows_from_index(index)
    duplicate_name = [dict(rows[0]), {**rows[1], "name": rows[0]["name"]}]
    with pytest.raises(KnowledgePackError, match="duplicate source name"):
        _validate_rows(duplicate_name, require_pinned=True)
    duplicate_id = [dict(rows[0]), {**rows[1], "id": rows[0]["id"]}]
    with pytest.raises(KnowledgePackError, match="duplicate source id"):
        _validate_rows(duplicate_id, require_pinned=True)
    unpinned = SourceIndex.from_entries(
        [_entry("gamma", version="main")], {"index_version": "2026.12.19"})
    with pytest.raises(KnowledgePackError, match="must pin"):
        build_pack(tmp_path / "unpinned.db", unpinned)

    def broken_connect(*args, **kwargs):
        raise RuntimeError("connect failed")

    monkeypatch.setattr(knowledge_pack.sqlite3, "connect", broken_connect)
    with pytest.raises(RuntimeError, match="connect failed"):
        build_pack(tmp_path / "cleanup.db", index)
    assert list(tmp_path.glob("cleanup.db.tmp-*")) == []


def test_knowledge_pack_load_malformed_and_mismatch_errors(tmp_path):
    pack = _make_pack(tmp_path, "malformed.db")
    connection = sqlite3.connect(pack)
    with connection:
        connection.execute(
            "UPDATE entries SET bug_classes_json='not-json' "
            "WHERE name='alpha'")
    connection.close()
    with pytest.raises(KnowledgePackError, match="malformed knowledge pack"):
        load_pack(pack)

    pack = _make_pack(tmp_path, "hash.db")
    connection = sqlite3.connect(pack)
    with connection:
        connection.execute(
            "UPDATE entries SET use_text='tampered' WHERE name='alpha'")
    connection.close()
    with pytest.raises(KnowledgePackError, match="hash mismatch"):
        load_pack(pack)

    pack = _make_pack(tmp_path, "count.db")
    connection = sqlite3.connect(pack)
    with connection:
        connection.execute(
            "UPDATE meta SET value='99' WHERE key='entry_count'")
    connection.close()
    with pytest.raises(KnowledgePackError, match="entry_count mismatch"):
        load_pack(pack)

    pack = _make_pack(tmp_path, "provenance.db")
    connection = sqlite3.connect(pack)
    with connection:
        connection.execute(
            "UPDATE meta SET value='{bad' WHERE key='provenance_json'")
    connection.close()
    with pytest.raises(KnowledgePackError, match="malformed provenance"):
        load_pack(pack)

    pack = _make_pack(tmp_path, "schema.db")
    connection = sqlite3.connect(pack)
    with connection:
        connection.execute(
            "UPDATE meta SET value='999' WHERE key='schema_version'")
    connection.close()
    with pytest.raises(KnowledgePackError, match="schema_version"):
        load_pack(pack)


def test_knowledge_pack_update_rollback_and_missing_backup(tmp_path):
    pack = _make_pack(tmp_path, "update.db")
    old_hash = load_pack(pack)[1]["content_sha256"]
    updated = _index("alpha", "beta", "gamma", version="2026.12.20")
    info = update_pack(
        pack, updated, pack_version="2026.12.20",
        provenance={"reason": "update test"})
    assert info["previous_content_sha256"] == old_hash
    backup = pack.with_name(pack.name + ".bak")
    assert backup.exists()
    assert load_pack(pack)[0].names() == ["alpha", "beta", "gamma"]
    rolled = rollback_pack(pack)
    assert rolled["rolled_back"] is True
    assert rolled["pack_version"] == "2026.12.19"
    assert not backup.exists()
    assert load_pack(pack)[0].names() == ["alpha", "beta"]
    with pytest.raises(KnowledgePackError, match="no backup"):
        rollback_pack(pack)

    fresh = tmp_path / "fresh.db"
    fresh_info = update_pack(
        fresh, _index("alpha"), pack_version="1.0")
    assert fresh_info["previous_content_sha256"] == ""
    assert fresh.exists()
    assert not fresh.with_name(fresh.name + ".bak").exists()


def test_knowledge_pack_update_failure_restores_backup_and_cleans_tmp(
        tmp_path, monkeypatch):
    pack = _make_pack(tmp_path, "fail_update.db")
    old_hash = load_pack(pack)[1]["content_sha256"]
    real_replace = os.replace

    def flaky_replace(src, dst):
        src_path = Path(src)
        dst_path = Path(dst)
        if (src_path.name.startswith(f"{pack.name}.update-")
                and dst_path == pack):
            raise OSError("disk full")
        return real_replace(src, dst)

    monkeypatch.setattr(knowledge_pack.os, "replace", flaky_replace)
    updated = _index("alpha", "beta", "gamma", version="2026.12.20")
    with pytest.raises(OSError, match="disk full"):
        update_pack(pack, updated, pack_version="2026.12.20")
    assert load_pack(pack)[1]["content_sha256"] == old_hash
    assert not pack.with_name(pack.name + ".bak").exists()
    assert list(tmp_path.glob(f"{pack.name}.update-*")) == []


def test_knowledge_pack_cli_and_entrypoint(tmp_path, capsys, monkeypatch):
    manifest = [{
        "id": "alpha",
        "name": "alpha",
        "kind": "technique",
        "bug_class": "sqli",
        "bug_classes": ["sqli"],
        "use": "Probe SQL query construction",
        "use_when": "a parameter reaches SQL",
        "source_url": "https://example.test/alpha.md",
        "version": "v1.2.3",
        "sha256": "a" * 64,
        "license": "MIT",
        "attribution": "unit-test",
        "install_spec": {"mode": "fetch_source"},
    }]
    index_path = tmp_path / "index.json"
    index_path.write_text(json.dumps(manifest), encoding="utf-8")
    out_path = tmp_path / "cli.db"

    assert knowledge_pack_main([
        "build", "--index", str(index_path), "--out", str(out_path),
        "--pack-version", "1.0", "--provenance", '{"source": "cli"}',
    ]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["pack_version"] == "1.0"
    assert payload["entry_count"] == 1
    assert payload["provenance"]["source"] == "cli"

    assert knowledge_pack_main(["verify", str(out_path)]) == 0
    verified = json.loads(capsys.readouterr().out)
    assert verified["content_sha256"] == payload["content_sha256"]

    assert knowledge_pack_main([
        "update", "--index", str(index_path), "--out", str(out_path),
        "--pack-version", "2.0", "--provenance", '{"reason": "cli"}',
    ]) == 0
    updated = json.loads(capsys.readouterr().out)
    assert updated["pack_version"] == "2.0"
    assert updated["previous_content_sha256"] == payload["content_sha256"]

    assert knowledge_pack_main(["rollback", str(out_path)]) == 0
    rolled = json.loads(capsys.readouterr().out)
    assert rolled["rolled_back"] is True
    assert rolled["pack_version"] == "1.0"

    assert knowledge_pack_main([
        "verify", str(tmp_path / "missing.db")]) == 1
    assert "error:" in capsys.readouterr().err

    assert knowledge_pack_main([
        "build", "--index", str(index_path),
        "--out", str(tmp_path / "badprov.db"),
        "--provenance", "not-json",
    ]) == 1
    assert "error:" in capsys.readouterr().err

    monkeypatch.setattr(
        sys, "argv",
        ["python -m lasr.knowledge_pack", "verify", str(out_path)])
    with pytest.raises(SystemExit) as exc_info:
        runpy.run_module("lasr.knowledge_pack", run_name="__main__")
    assert exc_info.value.code == 0
    capsys.readouterr()
