"""Hermetic tests for typed blackboard primitives, intent admission, loop guards."""
from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from lasr.blackboard import (Blackboard, BlackboardError, IntentAdmission,
                             LoopGuard, classify_kind, normalize_text)
from lasr.engine import HuntConfig
from lasr.llm import ScriptedProvider, text_response, tool_call_response
from lasr.store import EventStore
from lasr.team import TeamEngine
from lasr.tools import HuntScope, ToolExecutor


@pytest.fixture()
def target_server():
    seen = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            seen.append({"path": self.path, "headers": dict(self.headers)})
            payload = json.dumps({"ok": True, "path": self.path}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_address[1]}", seen
    server.shutdown()


def _team(tmp_path, planner, worker, target, **overrides):
    store = EventStore(tmp_path / "lasr.db")
    config = HuntConfig(goal="find and verify issues", target=target,
                        workspace=tmp_path / "ws", mode="team", **overrides)
    return TeamEngine(planner, worker, store, config), store


def _planner(*responses):
    return ScriptedProvider(responses=list(responses), model="planner-model")


def _worker(*responses):
    return ScriptedProvider(responses=list(responses), model="worker-model")


def _events(store, event_type):
    return [e.payload for e in store.list_events(limit=500)
            if e.event_type == event_type]


# -- primitives ---------------------------------------------------------------

def test_fact_hint_reason_are_typed_and_counted(tmp_path):
    store = EventStore(tmp_path / "lasr.db")
    board = Blackboard(store=store, run_id="run-1")
    fact = board.add_fact("root answers 200", source="target_response",
                          confidence="observed")
    hint = board.add_hint("try /admin next", origin="planner")
    reason = board.add_reason("map root before deeper tests", refs=[fact["id"]])
    note = board.add_note("generic note")

    assert fact["kind"] == "fact" and fact["confidence"] == "observed"
    assert hint["kind"] == "hint" and hint["origin"] == "planner"
    assert reason["kind"] == "reason" and reason["refs"] == [fact["id"]]
    assert note["kind"] == "note"
    assert board.counts() == {"facts": 1, "hints": 1, "reasons": 1,
                              "notes": 1, "total": 4}
    snap = board.snapshot()
    assert [e["id"] for e in snap["facts"]] == [fact["id"], note["id"]]
    assert [e["id"] for e in snap["hints"]] == [hint["id"]]
    assert [e["id"] for e in snap["reasons"]] == [reason["id"]]
    assert len(_events(store, "hunt.fact")) == 1
    assert len(_events(store, "hunt.hint")) == 1
    assert len(_events(store, "hunt.reason")) == 1
    assert len(_events(store, "hunt.note")) == 1
    store.close()


def test_fact_validation_errors(tmp_path):
    store = EventStore(tmp_path / "lasr.db")
    board = Blackboard(store=store, run_id="run-1")
    with pytest.raises(BlackboardError) as exc:
        board.add_fact("   ")
    assert exc.value.code == "text_required"
    with pytest.raises(BlackboardError) as exc:
        board.add_fact("x", source="rumor")
    assert exc.value.code == "invalid_source"
    with pytest.raises(BlackboardError) as exc:
        board.add_fact("x", confidence="certain")
    assert exc.value.code == "invalid_confidence"
    with pytest.raises(BlackboardError) as exc:
        board.add_fact("x", evidence_sha256="0" * 64)
    assert exc.value.code == "evidence_not_found"
    no_store = Blackboard()
    with pytest.raises(BlackboardError) as exc:
        no_store.add_fact("x", evidence_sha256="a" * 64)
    assert exc.value.code == "evidence_unverifiable"
    store.close()


def test_fact_evidence_hash_and_verbatim_quote(tmp_path):
    store = EventStore(tmp_path / "lasr.db")
    sha = store.put_evidence(b"HTTP/1.1 200 OK\nserver: lab\n", "text/plain")
    board = Blackboard(store=store, run_id="run-1")
    fact = board.add_fact("root returns 200", source="target_response",
                          evidence_sha256=sha, quote="HTTP/1.1 200 OK")
    assert fact["evidence_sha256"] == sha
    assert fact["quote"] == "HTTP/1.1 200 OK"
    with pytest.raises(BlackboardError) as exc:
        board.add_fact("root returns 200", evidence_sha256=sha,
                       quote="HTTP/1.1 404 Not Found")
    assert exc.value.code == "quote_not_in_evidence"
    assert "HTTP/1.1 200 OK" in exc.value.message
    assert board.counts()["facts"] == 1
    store.close()


def test_metadata_mismatch_reports_actual_tool_metadata(tmp_path):
    store = EventStore(tmp_path / "lasr.db")
    sha = store.put_evidence(b'{"ok":true}', "application/json")
    store.append("hunt.tool_call", {
        "run_id": "run-1", "tool": "http_request", "role": "worker",
        "intent_id": "i1", "arguments": {
            "method": "POST", "url": "http://127.0.0.1:3000/rest/user/login",
            "identity": "anonymous"}})
    store.append("hunt.tool_result", {
        "run_id": "run-1", "tool": "http_request", "role": "worker",
        "intent_id": "i1", "result": {
            "status": 200, "evidence_sha256": sha}})
    board = Blackboard(store=store, run_id="run-1")
    with pytest.raises(BlackboardError) as exc:
        board.add_fact("login answered", evidence_sha256=sha,
                       identity="anonymous", method="GET",
                       endpoint="GET http://127.0.0.1:3000/rest/user/login",
                       status=200, quote='{"ok":true}')
    assert exc.value.code == "evidence_metadata_mismatch"
    assert "POST" in exc.value.message
    assert "http_request" in exc.value.message
    store.close()


def test_metadata_mismatch_explains_shell_evidence(tmp_path):
    store = EventStore(tmp_path / "lasr.db")
    sha = store.put_evidence(b"success 46", "text/plain")
    store.append("hunt.tool_call", {
        "run_id": "run-1", "tool": "shell", "role": "worker",
        "intent_id": "i1", "arguments": {"command": "curl -s .../api/Products"}})
    store.append("hunt.tool_result", {
        "run_id": "run-1", "tool": "shell", "role": "worker",
        "intent_id": "i1", "result": {"stdout": "success 46",
                                      "evidence_sha256": sha}})
    board = Blackboard(store=store, run_id="run-1")
    with pytest.raises(BlackboardError) as exc:
        board.add_fact("product count", evidence_sha256=sha,
                       identity="anonymous", method="GET",
                       endpoint="GET http://127.0.0.1:3000/api/Products",
                       status=200, quote="success 46")
    assert exc.value.code == "evidence_metadata_mismatch"
    assert "shell" in exc.value.message
    store.close()


def test_classify_kind_and_normalize_text():
    assert classify_kind("fact") == "fact"
    assert classify_kind("hypothesis") == "hint"
    assert classify_kind("rationale") == "reason"
    assert classify_kind("anything-else") == "note"
    assert classify_kind("note", "hint") == "hint"
    with pytest.raises(BlackboardError):
        classify_kind("note", "bogus")
    assert normalize_text("  Root: Answers 200! ") == "root answers 200"


# -- intent admission ---------------------------------------------------------

def test_intent_admission_requires_reason_and_rejects_duplicates():
    admission = IntentAdmission(max_intents=4, max_intents_per_round=2)
    assert not admission.check(title="A", instruction="do a", reason="").admitted
    first = admission.check(title="Recon root", instruction="GET / and note",
                            reason="map root")
    assert first.admitted
    existing = [{"id": "i1", "title": "Recon root",
                 "instruction": "GET / and note"}]
    dup = admission.check(title="recon  root!", instruction="GET / and note",
                          reason="again", existing=existing)
    assert not dup.admitted and dup.reason_code == "duplicate_intent"
    assert dup.duplicate_of == "i1"
    dup_instr = admission.check(title="Different title",
                                instruction="GET / and note", reason="again",
                                existing=existing)
    assert not dup_instr.admitted
    assert dup_instr.reason_code == "duplicate_instruction"
    assert not admission.check(title="", instruction="x", reason="r").admitted
    assert not admission.check(title="x", instruction="", reason="r").admitted
    capped = admission.check(title="New", instruction="new thing", reason="r",
                             existing=existing * 4)
    assert not capped.admitted and capped.reason_code == "intent_cap"
    per_round = admission.check(title="New", instruction="new thing", reason="r",
                                existing=existing, round_added=2)
    assert not per_round.admitted
    assert per_round.reason_code == "round_intent_cap"


# -- loop guards --------------------------------------------------------------

def test_loop_guard_repeated_call_warns_then_blocks():
    guard = LoopGuard(threshold=3)
    args = {"method": "GET", "url": "http://127.0.0.1/"}
    result = {"status": 200, "body": "same"}
    assert guard.observe("http_request", args, result) is None
    assert guard.observe("http_request", args, result) is None
    warn = guard.observe("http_request", args, result)
    assert warn is not None and warn.kind == "repeated_tool_call"
    assert warn.block is False and warn.count == 3
    block = guard.observe("http_request", args, result)
    assert block is not None and block.block is True and block.count == 4
    changed = guard.observe("http_request", args, {"status": 200, "body": "new"})
    assert changed is None
    assert guard.streak == 1


def test_loop_guard_repeated_failure_blocks_at_threshold():
    guard = LoopGuard(threshold=2)
    args = {"url": "http://127.0.0.1/missing"}
    err = {"error": "http_error", "status": 404}
    assert guard.observe("http_request", args, err) is None
    hit = guard.observe("http_request", args, err)
    assert hit is not None and hit.kind == "failure_loop" and hit.block is True
    other = guard.observe("http_request", args, {"error": "timeout"})
    assert other is None

def test_loop_guard_ignores_volatile_date_header():
    guard = LoopGuard(threshold=3)
    args = {"method": "GET", "url": "http://127.0.0.1/"}
    first = {"status": 200, "body": "same",
             "headers": {"Content-Type": "text/plain", "Date": "Mon, 01 Jan 2026 00:00:00 GMT"}}
    second = {"status": 200, "body": "same",
              "headers": {"Content-Type": "text/plain", "Date": "Mon, 01 Jan 2026 00:00:01 GMT"}}
    assert guard.observe("http_request", args, first) is None
    assert guard.observe("http_request", args, second) is None
    warn = guard.observe("http_request", args, first)
    assert warn is not None and warn.block is False and warn.count == 3
    block = guard.observe("http_request", args, second)
    assert block is not None and block.block is True and block.count == 4


# -- team integration ---------------------------------------------------------

def test_team_rejects_intent_without_reason_and_records_reason(tmp_path, target_server):
    base, _ = target_server
    planner = _planner(
        tool_call_response("add_intent", {"title": "No reason",
                                          "instruction": "GET /"}, call_id="p1"),
        tool_call_response("add_intent", {"title": "Recon root",
                                          "instruction": "GET / and note",
                                          "reason": "map the root surface",
                                          "skill": "api-recon"}, call_id="p2"),
        tool_call_response("add_intent", {"title": "Recon root",
                                          "instruction": "GET / and note",
                                          "reason": "duplicate"}, call_id="p3"),
        text_response("queued one intent"),
        tool_call_response("conclude", {"summary": "done",
                                        "reason": "surface covered"}, call_id="p4"),
    )
    worker = _worker(
        tool_call_response("http_request", {"method": "GET", "url": base + "/"},
                           call_id="w1"),
        tool_call_response("add_note", {"text": "root answers 200",
                                        "kind": "fact",
                                        "source": "target_response"}, call_id="w2"),
        text_response("recorded fact"),
    )
    engine, store = _team(tmp_path, planner, worker, base, workers=1)
    summary = engine.run()

    assert summary.status == "finished"
    assert summary.intents_rejected == 2
    rejected = _events(store, "hunt.intent_rejected")
    assert [r["reason_code"] for r in rejected] == ["reason_required",
                                                    "duplicate_intent"]
    assert summary.intents[0]["reason"] == "map the root surface"
    assert summary.blackboard["facts"] == 1
    assert summary.blackboard["reasons"] >= 2  # intent reason + conclude reason
    assert summary.facts == 1
    # Planner reasons must not count as worker write-backs.
    assert summary.intents[0]["facts_written"] == 1
    assert summary.intents[0]["status"] == "done"
    assert store.verify_chain() == (True, None)
    store.close()


def test_team_planner_hint_is_not_a_fact(tmp_path, target_server):
    base, _ = target_server
    planner = _planner(
        tool_call_response("add_hint", {"text": "try /admin next"}, call_id="p1"),
        tool_call_response("add_intent", {"title": "Recon root",
                                          "instruction": "GET / and note",
                                          "reason": "map root"}, call_id="p2"),
        text_response("queued"),
        tool_call_response("conclude", {"summary": "done"}, call_id="p3"),
    )
    worker = _worker(
        tool_call_response("http_request", {"method": "GET", "url": base + "/"},
                           call_id="w1"),
        tool_call_response("add_note", {"text": "root answers 200",
                                        "kind": "fact"}, call_id="w2"),
        text_response("done"),
    )
    engine, store = _team(tmp_path, planner, worker, base, workers=1)
    summary = engine.run()
    assert summary.status == "finished"
    assert summary.hints == 1 and summary.facts == 1
    assert summary.blackboard["hints"] == 1
    hints = _events(store, "hunt.hint")
    assert hints[0]["origin"] == "planner"
    assert hints[0]["text"] == "try /admin next"
    store.close()


def test_team_loop_guard_blocks_repeated_worker_call(tmp_path, target_server):
    base, _ = target_server
    planner = _planner(
        tool_call_response("add_intent", {"title": "Repeat",
                                          "instruction": "GET / repeatedly",
                                          "reason": "prove loop guard blocks"},
                           call_id="p1"),
        text_response("queued"),
        tool_call_response("conclude", {"summary": "done"}, call_id="p2"),
    )
    same = {"method": "GET", "url": base + "/"}
    worker = _worker(
        tool_call_response("http_request", same, call_id="w1"),
        tool_call_response("http_request", same, call_id="w2"),
        tool_call_response("http_request", same, call_id="w3"),
        tool_call_response("http_request", same, call_id="w4"),
        text_response("never reached"),
    )
    engine, store = _team(tmp_path, planner, worker, base, workers=1,
                          loop_guard_repeats=3)
    summary = engine.run()

    assert summary.status == "finished"
    assert summary.intents_by_state == {"blocked": 1}
    assert summary.intents[0]["blocked_reason"].startswith("loop guard:")
    guards = _events(store, "hunt.loop_guard")
    assert [g["block"] for g in guards] == [False, True]
    assert _events(store, "hunt.intent_blocked")
    assert summary.loop_guards and summary.loop_guards[-1]["block"] is True
    store.close()


def test_team_no_progress_rounds_stop_run(tmp_path, target_server):
    base, _ = target_server
    planner = _planner(
        tool_call_response("add_intent", {"title": "One", "instruction": "look one",
                                          "reason": "round one"}, call_id="p1"),
        text_response("queued one"),
        tool_call_response("add_intent", {"title": "Two", "instruction": "look two",
                                          "reason": "round two"}, call_id="p2"),
        text_response("queued two"),
        tool_call_response("add_intent", {"title": "Three", "instruction": "look three",
                                          "reason": "round three"}, call_id="p3"),
        text_response("queued three"),
    )
    worker = _worker(
        text_response("nothing one"),
        text_response("nothing two"),
        text_response("nothing three"),
    )
    engine, store = _team(tmp_path, planner, worker, base, workers=1,
                          max_no_progress_rounds=2)
    summary = engine.run()
    assert summary.status == "no_progress"
    assert summary.rounds == 2
    store.close()


# -- tool + codemode + CLI integration ---------------------------------------

def test_add_note_tool_validates_evidence_and_codemode_inner_call(tmp_path):
    store = EventStore(tmp_path / "lasr.db")
    executor = ToolExecutor(store=store, run_id="run-1",
                            workspace=tmp_path / "ws",
                            scope=HuntScope.build("http://127.0.0.1:9"))
    sha = store.put_evidence(b"proof text 200", "text/plain")
    ctx = {"role": "worker", "intent_id": "i1"}
    bad = executor.execute("add_note", {"text": "x", "kind": "fact",
                                        "evidence_sha256": sha,
                                        "evidence_quote": "not present"}, ctx)
    assert bad["error"] == "quote_not_in_evidence"
    good = executor.execute("add_note", {"text": "proof text seen",
                                         "kind": "fact",
                                         "source": "target_response",
                                         "evidence_sha256": sha,
                                         "evidence_quote": "proof text 200"}, ctx)
    assert good["recorded"] is True and good["kind"] == "fact"
    assert executor.count_for_intent("i1") == 1
    code = f"""
r = add_note('codemode fact', kind='fact', source='tool_output',
             evidence_sha256='{sha}', evidence_quote='proof text 200')
print(r['recorded'], r['kind'])
"""
    out = executor.execute("execute_code", {"code": code}, ctx)
    assert out["status"] == "ok"
    assert out["stdout"] == "True fact\n"
    assert executor.count_for_intent("i1") == 2
    facts = _events(store, "hunt.fact")
    assert len(facts) == 2
    assert facts[1]["evidence_sha256"] == sha
    store.close()


def test_blackboard_cli_lists_and_filters(tmp_path):
    db = tmp_path / "lasr.db"
    store = EventStore(db)
    store.append("hunt.started", {"run_id": "run-1"})
    board = Blackboard(store=store, run_id="run-1")
    board.add_fact("root answers 200", source="target_response")
    board.add_hint("try /admin", origin="planner")
    board.add_reason("map root first")
    store.close()
    env = {**os.environ}
    listed = subprocess.run(
        [sys.executable, "-m", "lasr.cli", "blackboard", "--db", str(db),
         "--json"], capture_output=True, text=True, env=env)
    assert listed.returncode == 0, listed.stderr
    payload = json.loads(listed.stdout)
    assert payload["run_id"] == "run-1"
    assert [e["event_type"] for e in payload["entries"]] == [
        "hunt.fact", "hunt.hint", "hunt.reason"]
    filtered = subprocess.run(
        [sys.executable, "-m", "lasr.cli", "blackboard", "--db", str(db),
         "--kind", "hint", "--json"], capture_output=True, text=True, env=env)
    assert filtered.returncode == 0, filtered.stderr
    entries = json.loads(filtered.stdout)["entries"]
    assert len(entries) == 1 and entries[0]["text"] == "try /admin"
    human = subprocess.run(
        [sys.executable, "-m", "lasr.cli", "blackboard", "--db", str(db)],
        capture_output=True, text=True, env=env)
    assert human.returncode == 0, human.stderr
    assert "fact" in human.stdout and "root answers 200" in human.stdout
    assert "hint" in human.stdout and "try /admin" in human.stdout
