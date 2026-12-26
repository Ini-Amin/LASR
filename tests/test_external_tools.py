"""Tests for the ffuf and sqlmap adapters behind the execution gate."""
from __future__ import annotations

import base64
import json
import stat
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from lasr import tools_external
from lasr.store import EventStore
from lasr.tools import HuntScope, ToolExecutor
from lasr.tools_external import (DEFAULT_FFUF_WORDLIST, build_ffuf_command,
                                 build_sqlmap_command, parse_ffuf_output,
                                 parse_sqlmap_output)


class _Lab:
    def __init__(self):
        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):  # noqa: N802
                body = b"lab"
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever,
                         daemon=True).start()

    @property
    def base(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


def _fake_binary(path: Path, body: str) -> Path:
    path.write_text(f"#!{sys.executable}\n{body}", encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR)
    return path


def _ffuf_fake(tmp_path: Path) -> Path:
    return _fake_binary(tmp_path / "fake-ffuf", '''
import base64, json, sys
args = sys.argv[1:]
url = args[args.index("-u") + 1]
wordlist = args[args.index("-w") + 1]
lines = open(wordlist, encoding="utf-8").read().splitlines()
assert url.endswith("/FUZZ"), url
print(json.dumps({
    "input": {"FFUFHASH": base64.b64encode(b"773ae2").decode(),
              "FUZZ": base64.b64encode(b"admin").decode()},
    "position": 1, "status": 200, "length": 11, "words": 2, "lines": 1,
    "content-type": "text/html", "redirectlocation": "",
    "url": url.replace("FUZZ", "admin"), "duration": 935244,
    "scraper": {}, "resultfile": "", "host": "127.0.0.1"}))
''')


def _sqlmap_fake(tmp_path: Path) -> Path:
    return _fake_binary(tmp_path / "fake-sqlmap", '''
import sys
print("sqlmap identified the following injection point(s) with a total of 3 HTTP(s) requests:")
print("---")
print("Parameter: id (GET)")
print("    Type: boolean-based blind")
print("    Title: AND boolean-based blind - WHERE or HAVING clause")
print("    Payload: id=1 AND 1=1")
print("---")
''')


def test_build_ffuf_command_and_parse():
    command = build_ffuf_command(
        "/usr/bin/ffuf", "http://app.test/FUZZ", "/tmp/words.txt",
        method="post", headers={"X-Test": "1"}, match_codes="200,204",
        threads=7, timeout=3.5, max_time=20)
    assert command[:5] == ["/usr/bin/ffuf", "-u", "http://app.test/FUZZ",
                            "-w", "/tmp/words.txt"]
    assert "-json" in command and "-noninteractive" in command
    assert command[command.index("-t") + 1] == "7"
    assert command[command.index("-X") + 1] == "POST"
    assert command[command.index("-mc") + 1] == "200,204"
    assert command[command.index("-H") + 1] == "X-Test: 1"
    assert command[command.index("-maxtime") + 1] == "20"
    stdout = json.dumps({
        "input": {"FFUFHASH": base64.b64encode(b"773ae2").decode(),
                  "FUZZ": base64.b64encode(b".env").decode()},
        "position": 2, "status": 200, "length": 23, "words": 4, "lines": 1,
        "content-type": "text/plain", "redirectlocation": "",
        "url": "http://app.test/.env", "duration": 486331}) + "\n" \
        + "not json noise\n"
    parsed = parse_ffuf_output(stdout)
    assert parsed == [{
        "url": "http://app.test/.env",
        "input": {"FFUFHASH": "773ae2", "FUZZ": ".env"},
        "position": 2, "status": 200, "length": 23, "words": 4, "lines": 1,
        "content_type": "text/plain", "redirectlocation": "",
        "duration_ms": 486.331,
    }]


def test_build_sqlmap_command_and_parse(tmp_path):
    command = build_sqlmap_command(
        "/usr/bin/sqlmap", "http://app.test/item?id=1",
        output_dir=tmp_path / "out", tamper="space2comment,randomcase",
        level=3, risk=2, technique="BEU", timeout=12, data="id=1")
    assert command[:4] == ["/usr/bin/sqlmap", "-u",
                            "http://app.test/item?id=1", "--batch"]
    assert "--disable-coloring" in command
    assert command[command.index("--output-dir") + 1] == str(tmp_path / "out")
    assert command[command.index("--level") + 1] == "3"
    assert command[command.index("--risk") + 1] == "2"
    assert "--tamper=space2comment,randomcase" in command
    assert "--technique=BEU" in command
    assert "--data=id=1" in command
    assert "--os-shell" not in command and "--file-read" not in command
    findings = parse_sqlmap_output(
        "Parameter: id (GET)\n"
        "    Type: boolean-based blind\n"
        "    Title: AND boolean-based blind - WHERE or HAVING clause\n"
        "    Payload: id=1 AND 1=1\n"
        "Parameter: q (GET)\n"
        "    Type: time-based blind\n"
        "    Title: MySQL >= 5.0.12 AND time-based blind\n"
        "    Payload: q=1 AND SLEEP(5)\n")
    assert [f["parameter"] for f in findings] == ["id (GET)", "q (GET)"]
    assert findings[0]["type"] == "boolean-based blind"
    assert findings[1]["payload"] == "q=1 AND SLEEP(5)"


def test_ffuf_tool_end_to_end(tmp_path, monkeypatch):
    lab = _Lab()
    try:
        fake = _ffuf_fake(tmp_path)
        monkeypatch.setattr(tools_external, "find_binary",
                            lambda name: str(fake) if name == "ffuf" else None)
        store = EventStore(tmp_path / "lasr.db")
        tools = ToolExecutor(store=store, run_id="ffuf", workspace=tmp_path / "ws",
                             scope=HuntScope.build(lab.base),
                             approval_mode="allow")
        result = tools.execute("ffuf", {"url": lab.base + "/FUZZ"})
        assert result.get("error") is None, result
        assert result["result_count"] == 1
        assert result["results"][0]["status"] == 200
        assert result["results"][0]["input"]["FUZZ"] == "admin"
        assert result["evidence_sha256"]
        assert store.get_evidence(result["evidence_sha256"]) is not None
        default_wordlist = (tmp_path / "ws" / "ffuf-default-wordlist.txt")
        assert default_wordlist.is_file()
        assert ".env" in default_wordlist.read_text(encoding="utf-8")
        assert "admin" in DEFAULT_FFUF_WORDLIST
        # wordlist outside the workspace is rejected
        outside = tmp_path / "outside.txt"
        outside.write_text("x\n", encoding="utf-8")
        bad = tools.execute("ffuf", {"url": lab.base + "/FUZZ",
                                      "wordlist": "../outside.txt"})
        assert bad.get("error") == "invalid_wordlist"
        # FUZZ keyword is required
        no_fuzz = tools.execute("ffuf", {"url": lab.base + "/admin"})
        assert no_fuzz.get("error") == "fuzz_keyword_required"
        # invalid header name
        bad_header = tools.execute("ffuf", {
            "url": lab.base + "/FUZZ", "headers": {"X-Test ": "1"}})
        assert bad_header.get("error") == "invalid_header_name"
        # out-of-scope host is denied by the gate
        denied = tools.execute("ffuf", {
            "url": f"http://localhost:{lab.port}/FUZZ"})
        assert denied.get("error") == "out_of_scope"
        store.close()
    finally:
        lab.close()


def test_ffuf_tool_unavailable_and_approval(tmp_path, monkeypatch):
    lab = _Lab()
    try:
        monkeypatch.setattr(tools_external, "find_binary", lambda name: None)
        store = EventStore(tmp_path / "lasr.db")
        tools = ToolExecutor(store=store, run_id="ffuf", workspace=tmp_path / "ws",
                             scope=HuntScope.build(lab.base),
                             approval_mode="allow")
        missing = tools.execute("ffuf", {"url": lab.base + "/FUZZ"})
        assert missing.get("error") == "tool_unavailable"
        fake = _ffuf_fake(tmp_path)
        monkeypatch.setattr(tools_external, "find_binary",
                            lambda name: str(fake) if name == "ffuf" else None)
        stored = ToolExecutor(store=store, run_id="ffuf-ask",
                              workspace=tmp_path / "ws2",
                              scope=HuntScope.build(lab.base),
                              approval_mode="ask",
                              approver=lambda _request: False)
        blocked = stored.execute("ffuf", {"url": lab.base + "/FUZZ"})
        assert blocked.get("error") == "approval_blocked"
        decisions = [e for e in store.list_events(limit=200)
                      if e.event_type == "gate.decision"]
        assert decisions and decisions[-1].payload["risk_level"] == "high"
        store.close()
    finally:
        lab.close()


def test_sqlmap_tool_end_to_end(tmp_path, monkeypatch):
    lab = _Lab()
    try:
        fake = _sqlmap_fake(tmp_path)
        monkeypatch.setattr(tools_external, "find_binary",
                            lambda name: str(fake) if name == "sqlmap" else None)
        store = EventStore(tmp_path / "lasr.db")
        tools = ToolExecutor(store=store, run_id="sqlmap",
                             workspace=tmp_path / "ws",
                             scope=HuntScope.build(lab.base),
                             approval_mode="allow")
        result = tools.execute("sqlmap", {
            "url": lab.base + "/item?id=1", "tamper": "space2comment",
            "level": 2, "risk": 1})
        assert result.get("error") is None, result
        assert result["finding_count"] == 1
        assert result["findings"][0]["parameter"] == "id (GET)"
        assert result["findings"][0]["type"] == "boolean-based blind"
        assert result["evidence_sha256"]
        assert (tmp_path / "ws" / "sqlmap-output").is_dir()
        bad_tamper = tools.execute("sqlmap", {
            "url": lab.base + "/item?id=1", "tamper": "x; rm -rf /"})
        assert bad_tamper.get("error") == "invalid_tamper"
        bad_technique = tools.execute("sqlmap", {
            "url": lab.base + "/item?id=1", "technique": "ZZZ"})
        assert bad_technique.get("error") == "invalid_technique"
        denied = tools.execute("sqlmap", {
            "url": f"http://localhost:{lab.port}/item?id=1"})
        assert denied.get("error") == "out_of_scope"
        store.close()
    finally:
        lab.close()
