"""Named codemode scripts: persist across intents, gates still apply."""
from __future__ import annotations

import hashlib
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from lasr.scripts import (ScriptNameError, ScriptStore,
                          validate_script_name)
from lasr.store import EventStore
from lasr.tools import HuntScope, ToolExecutor


class _Lab:
    def __init__(self):
        self.paths: list[str] = []
        lab = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):  # noqa: N802
                lab.paths.append(self.path)
                body = b"named-script-lab"
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):  # noqa: ANN002
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    @property
    def base(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def close(self) -> None:
        self.server.shutdown()


def _events(store: EventStore, event_type: str) -> list[dict]:
    rows = store._db.execute(  # noqa: SLF001 - test inspection
        "SELECT payload_json FROM events WHERE event_type = ? ORDER BY seq",
        (event_type,)).fetchall()
    return [json.loads(row[0]) for row in rows]


def _executor(workspace: Path, lab: _Lab, run_id: str = "run-a",
              **kwargs) -> tuple[ToolExecutor, EventStore]:
    store = EventStore(workspace.parent / f"{run_id}.db")
    executor = ToolExecutor(
        store=store, run_id=run_id, workspace=workspace,
        scope=HuntScope.build(lab.base), **kwargs)
    return executor, store


SCRIPT = """
base = script_args["base"]
statuses = []
for path in script_args["paths"]:
    response = http_request("GET", base + path)
    statuses.append(response.get("status", response.get("error")))
print("fetched", len(statuses))
result = {"statuses": statuses}
"""


def test_save_list_run_across_intents_and_executors(tmp_path):
    lab = _Lab()
    try:
        workspace = tmp_path / "ws"
        first, store_a = _executor(workspace, lab)
        saved = first.execute("save_script", {
            "name": "fetch-paths", "code": SCRIPT,
            "description": "fetch a list of lab paths"},
            {"role": "worker", "intent_id": "intent-1"})
        assert saved["saved"] is True
        assert saved["name"] == "fetch-paths"
        assert saved["sha256"] == hashlib.sha256(SCRIPT.encode()).hexdigest()
        stored = workspace / ".lasr" / "scripts" / "fetch-paths.json"
        assert stored.is_file()
        record = json.loads(stored.read_text(encoding="utf-8"))
        assert record["code"] == SCRIPT
        assert record["sha256"] == saved["sha256"]

        second, store_b = _executor(workspace, lab, run_id="run-b")
        listed = second.execute("list_scripts", {},
                                {"role": "worker", "intent_id": "intent-2"})
        assert listed["count"] == 1
        assert listed["scripts"][0]["name"] == "fetch-paths"
        assert listed["scripts"][0]["sha256"] == saved["sha256"]
        assert listed["scripts"][0]["chars"] == len(SCRIPT)
        out = second.execute("run_script", {
            "name": "fetch-paths",
            "args": {"base": lab.base, "paths": ["/a", "/b"]}},
            {"role": "worker", "intent_id": "intent-2"})
        assert out["status"] == "ok", out
        assert out["result"] == {"statuses": [200, 200]}
        assert out["stdout"].strip() == "fetched 2"
        assert out["inner_calls"] == 2
        assert out["script_name"] == "fetch-paths"
        assert out["script_sha256"] == saved["sha256"]
        assert lab.paths == ["/a", "/b"]

        assert _events(store_a, "script.saved")[0]["name"] == "fetch-paths"
        run_events = _events(store_b, "script.run")
        assert len(run_events) == 1
        assert run_events[0]["name"] == "fetch-paths"
        assert run_events[0]["status"] == "ok"
        assert run_events[0]["inner_calls"] == 2
        assert run_events[0]["intent_id"] == "intent-2"
        assert _events(store_b, "script.failed") == []
    finally:
        lab.close()


def test_unsafe_code_rejected_on_save_and_tampered_on_run(tmp_path):
    lab = _Lab()
    try:
        executor, store = _executor(tmp_path / "ws", lab)
        rejected = executor.execute("save_script", {
            "name": "unsafe", "code": "open('/etc/passwd').read()"},
            {"role": "worker", "intent_id": "i1"})
        assert rejected["error"] == "script_rejected"
        assert not (tmp_path / "ws" / ".lasr" / "scripts" /
                    "unsafe.json").exists()
        failed = _events(store, "script.failed")
        assert failed and failed[-1]["error"] == "script_rejected"

        saved = executor.execute("save_script", {
            "name": "tampered", "code": "result = 1"},
            {"role": "worker", "intent_id": "i1"})
        assert saved["saved"] is True
        path = tmp_path / "ws" / ".lasr" / "scripts" / "tampered.json"
        record = json.loads(path.read_text(encoding="utf-8"))
        evil = "import os\nresult = os.getcwd()\n"
        record["code"] = evil
        record["sha256"] = hashlib.sha256(evil.encode()).hexdigest()
        path.write_text(json.dumps(record), encoding="utf-8")

        out = executor.execute("run_script", {"name": "tampered"},
                               {"role": "worker", "intent_id": "i2"})
        assert out["error"] == "script_rejected"
        assert _events(store, "script.run") == []
        assert _events(store, "codemode.script_start") == []
        assert _events(store, "script.failed")[-1]["name"] == "tampered"

        # A plain content edit without updating the digest is also rejected.
        record = json.loads(path.read_text(encoding="utf-8"))
        record["code"] = "result = 2"
        path.write_text(json.dumps(record), encoding="utf-8")
        digest_out = executor.execute("run_script", {"name": "tampered"},
                                      {"role": "worker", "intent_id": "i2"})
        assert digest_out["error"] == "script_integrity_error"
    finally:
        lab.close()


def test_script_names_reject_path_and_schema_injection(tmp_path):
    store = ScriptStore(tmp_path / "ws")
    for bad in ("../evil", "a/b", "Upper", "a", "1starts", "a" * 49,
                "with space", "", ".hidden", "a\x00b"):
        try:
            validate_script_name(bad)
        except ScriptNameError:
            pass
        else:
            raise AssertionError(f"accepted invalid script name {bad!r}")
        try:
            store.save(bad, "result = 1")
        except ScriptNameError:
            pass
        else:
            raise AssertionError(f"saved invalid script name {bad!r}")
    assert not (tmp_path / "evil.json").exists()
    assert store.list_scripts() == []

    lab = _Lab()
    try:
        executor, _ = _executor(tmp_path / "ws2", lab)
        for bad in ("../escape", "a/b", "UPPER"):
            out = executor.execute("save_script", {
                "name": bad, "code": "result = 1"},
                {"role": "worker", "intent_id": "i1"})
            assert out["error"] == "invalid_script_name"
        huge = executor.execute("save_script", {
            "name": "huge", "code": "x = 1\n" + "#" * 20_001},
            {"role": "worker", "intent_id": "i1"})
        assert huge["error"] == "script_too_large"
    finally:
        lab.close()


def test_run_script_respects_codemode_disabled_scope_and_budget(tmp_path):
    lab = _Lab()
    try:
        workspace = tmp_path / "ws"
        executor, store = _executor(workspace, lab)
        saved = executor.execute("save_script", {
            "name": "scoped", "code": SCRIPT},
            {"role": "worker", "intent_id": "i1"})
        assert saved["saved"] is True

        disabled, disabled_store = _executor(
            workspace, lab, run_id="disabled", codemode_enabled=False)
        out = disabled.execute("run_script", {
            "name": "scoped",
            "args": {"base": lab.base, "paths": ["/a"]}},
            {"role": "worker", "intent_id": "i2"})
        assert out["error"] == "codemode_disabled"
        assert _events(disabled_store, "codemode.script_start") == []

        outside = executor.execute("run_script", {
            "name": "scoped",
            "args": {"base": "https://example.com", "paths": ["/a"]}},
            {"role": "worker", "intent_id": "i2"})
        assert outside["result"] == {"statuses": ["out_of_scope"]}
        denied = _events(store, "hunt.scope_denied")
        assert denied and denied[-1]["via"] == "codemode"
        assert lab.paths == []

        spent = {"count": 0}

        def reserve(tool: str):
            if spent["count"] >= 2:
                return {"error": "per_intent_tool_budget", "tool": tool}
            spent["count"] += 1
            return None

        budgeted = executor.execute("run_script", {
            "name": "scoped",
            "args": {"base": lab.base,
                     "paths": ["/1", "/2", "/3", "/4"]}},
            {"role": "worker", "intent_id": "i2",
             "_reserve_inner_tool": reserve})
        assert budgeted["status"] == "ok", budgeted
        assert budgeted["result"] == {
            "statuses": [200, 200, "per_intent_tool_budget",
                         "per_intent_tool_budget"]}
        assert spent["count"] == 2
        assert lab.paths == ["/1", "/2"]
    finally:
        lab.close()

