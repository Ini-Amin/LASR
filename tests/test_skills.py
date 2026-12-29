"""Hermetic tests for skill playbooks, specialists, trace search, and semantic dedup."""
from __future__ import annotations

import json
import subprocess
import sys
from types import SimpleNamespace

import pytest

from lasr.engine import HuntConfig
from lasr.llm import ScriptedProvider, text_response, tool_call_response
from lasr.skills import (SkillError, SkillLibrary, SpecialistRegistry,
                         filter_tool_schemas, find_semantic_duplicate,
                         search_trace, semantic_finding_similarity)
from lasr.store import EventStore
from lasr.team import TeamEngine
from lasr.tools import HuntScope, ToolExecutor, worker_tool_schemas


def _executor(tmp_path, *, run_id="r1"):
    store = EventStore(tmp_path / "lasr.db")
    tools = ToolExecutor(store=store, run_id=run_id,
                         workspace=tmp_path / "ws",
                         scope=HuntScope.build("http://127.0.0.1:9999"))
    return tools, store


def _write_custom_skill(directory):
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "custom-recon.json").write_text(json.dumps({
        "name": "custom-recon",
        "title": "Custom recon",
        "description": "Operator-authored recon playbook.",
        "classes": ["recon"],
        "steps": ["Fetch /custom and record the status line."],
        "evidence": ["Quote the exact status line."],
    }), encoding="utf-8")
    (directory / "markdown-skill.md").write_text(
        "---\n"
        "name: markdown-skill\n"
        "title: Markdown skill\n"
        "classes: xss\n"
        "---\n"
        "# Markdown skill\n\n"
        "Operator markdown playbook for reflected input.\n\n"
        "## Method\n"
        "- Send a harmless marker first.\n"
        "- Quote the unencoded response.\n\n"
        "## Evidence\n"
        "- Keep the exact response fragment.\n",
        encoding="utf-8")
    specialists = directory / "specialists"
    specialists.mkdir(exist_ok=True)
    (specialists / "custom-specialist.json").write_text(json.dumps({
        "name": "custom-specialist",
        "title": "Custom specialist",
        "description": "Operator-authored specialist.",
        "classes": ["recon"],
        "skills": ["custom-recon"],
        "tools": ["http_request", "add_note"],
        "prompt": "Use the custom method.",
    }), encoding="utf-8")


# -- skill playbooks ---------------------------------------------------------

def test_builtin_skill_library_catalog_and_render(tmp_path):
    empty = tmp_path / "skills"
    empty.mkdir()
    library = SkillLibrary.load(empty)
    names = library.names()
    for expected in ("api-recon", "api-security", "auth", "access-control",
                     "injection", "xss", "ssrf", "misconfig", "business-logic",
                     "info-disclosure", "codeaudit"):
        assert expected in names
    catalog = library.catalog()
    assert all(item["steps"] and item["description"] for item in catalog)
    rendered = library.render("api-recon")
    assert "Skill playbook: api-recon" in rendered
    assert "Method:" in rendered
    assert "Evidence discipline:" in rendered
    assert "api-recon" in library.prompt_catalog()
    assert library.get("API RECON") is not None
    assert library.render("missing-skill").startswith("No playbook found")
    with pytest.raises(SkillError):
        SkillLibrary.load(tmp_path / "does-not-exist")


def test_custom_skill_json_markdown_and_override(tmp_path):
    directory = tmp_path / "skills"
    _write_custom_skill(directory)
    (directory / "xss.json").write_text(json.dumps({
        "name": "xss",
        "title": "Custom XSS",
        "description": "Overridden builtin playbook.",
        "classes": ["xss"],
        "steps": ["Use the operator's custom XSS step."],
    }), encoding="utf-8")
    library = SkillLibrary.load(directory)
    custom = library.get("custom-recon")
    assert custom is not None and custom.source == "custom"
    assert len(custom.sha256) == 64
    assert "Fetch /custom" in custom.render()
    markdown = library.get("markdown-skill")
    assert markdown is not None
    assert markdown.classes == ("xss",)
    assert "Send a harmless marker first." in markdown.steps
    assert "Keep the exact response fragment." in markdown.evidence
    overridden = library.get("xss")
    assert overridden.title == "Custom XSS"
    assert overridden.source == "custom"
    assert "Use the operator's custom XSS step." in library.render("xss")
    assert "custom-recon" in library.prompt_catalog()

    bad_dir = tmp_path / "bad"
    bad_dir.mkdir()
    (bad_dir / "broken.json").write_text(json.dumps({
        "name": "broken", "description": "no steps"}), encoding="utf-8")
    with pytest.raises(SkillError):
        SkillLibrary.load(bad_dir)
    (bad_dir / "broken.json").write_text(json.dumps({
        "name": "broken", "description": "bad class", "classes": ["nope"],
        "steps": ["one"]}), encoding="utf-8")
    with pytest.raises(SkillError):
        SkillLibrary.load(bad_dir)


# -- specialists -------------------------------------------------------------

def test_specialist_resolution_and_tool_filtering(tmp_path):
    directory = tmp_path / "skills"
    _write_custom_skill(directory)
    registry = SpecialistRegistry.load(directory)
    assert "generalist" in registry.names()
    assert "codeaudit" in registry.names()
    assert registry.resolve("auth").name == "auth"
    assert registry.resolve(skill="api-recon").name == "recon"
    assert registry.resolve(title="Test reflected XSS on search").name == "xss"
    assert registry.resolve(title="look around the app").name == "generalist"
    custom = registry.resolve("custom-specialist")
    assert custom.source == "custom"
    assert custom.tools == ("http_request", "add_note")
    assert "Use the custom method." in custom.render()

    schemas = worker_tool_schemas(True)
    filtered = filter_tool_schemas(schemas, custom)
    names = [item["function"]["name"] for item in filtered]
    assert "http_request" in names and "add_note" in names
    assert "record_finding" in names and "search_trace" in names
    assert "browser" not in names and "execute_code" not in names
    assert filter_tool_schemas(schemas, None) == schemas

    # Custom adapter tools (not in the builtin tool list) survive filtering.
    adapter = [{"type": "function", "function": {"name": "submit_answer"}}]
    kept = filter_tool_schemas(schemas + adapter, custom)
    assert "submit_answer" in [item["function"]["name"] for item in kept]

    bad_dir = tmp_path / "bad-specialists"
    (bad_dir / "specialists").mkdir(parents=True)
    (bad_dir / "specialists" / "bad.json").write_text(
        json.dumps({"name": "bad", "description": "bad tool", "tools": ["nope"]}),
        encoding="utf-8")
    bad_registry = SpecialistRegistry.load(bad_dir)
    assert bad_registry.get("bad").tools == ()


# -- trace search ------------------------------------------------------------

def test_trace_search_ranking_filters_and_run_isolation(tmp_path):
    store = EventStore(tmp_path / "lasr.db")
    store.append("hunt.tool_call", {
        "run_id": "r1", "tool": "http_request", "intent_id": "i1",
        "role": "worker",
        "arguments": {"method": "GET", "url": "http://127.0.0.1:9/search?q=x"}})
    store.append("hunt.tool_result", {
        "run_id": "r1", "tool": "http_request", "intent_id": "i1",
        "role": "worker",
        "result": {"status": 200, "body": "reflected xss marker in search"}})
    store.append("hunt.finding", {
        "run_id": "r1", "intent_id": "i1", "role": "worker",
        "title": "Reflected XSS in /search?q=", "severity": "high",
        "description": "q reflected unescaped", "evidence": "GET /search?q=x",
        "evidence_sha256": "abc123"})
    store.append("hunt.fact", {
        "run_id": "r1", "intent_id": "i1", "role": "worker",
        "text": "search endpoint reflects q", "source": "target_response",
        "confidence": "observed"})
    store.append("hunt.intent_created", {
        "run_id": "r1", "id": "i1", "title": "Recon search",
        "instruction": "GET /search", "reason": "map search",
        "skill": "api-recon"})
    store.append("hunt.scope_denied", {
        "run_id": "r1", "host": "evil.test", "url": "http://evil.test/",
        "error": "out_of_scope"})
    store.append("hunt.llm_call", {
        "run_id": "r1", "role": "worker", "intent_id": "i1",
        "content": "found reflected xss on search", "tool_calls": []})
    store.append("hunt.finding", {
        "run_id": "r2", "title": "Reflected XSS other run",
        "description": "reflected xss in another run", "evidence": "/other"})
    store.append("hunt.fact", {"text": "no run id reflected xss"})

    result = search_trace(store, "reflected xss", run_id="r1", limit=10)
    assert result["count"] >= 2
    assert result["matches"][0]["event_type"] in {
        "hunt.finding", "hunt.tool_result", "hunt.llm_call"}
    assert all("other run" not in match["snippet"] for match in result["matches"])
    assert all("no run id" not in match["snippet"] for match in result["matches"])
    assert result["matches"][0]["score"] > 0

    by_tool = search_trace(store, "reflected", run_id="r1", tool="http_request")
    assert by_tool["matches"]
    assert {match["tool"] for match in by_tool["matches"]} == {"http_request"}
    by_kind = search_trace(store, "reflected", run_id="r1", kind="finding")
    assert {match["kind"] for match in by_kind["matches"]} == {"finding"}
    by_intent = search_trace(store, "reflected", run_id="r1", intent_id="i1")
    assert by_intent["matches"]
    assert all(match["intent_id"] == "i1" for match in by_intent["matches"])
    denied = search_trace(store, "evil", run_id="r1", kind="denial")
    assert denied["count"] == 1 and denied["matches"][0]["kind"] == "denial"

    latest = search_trace(store, "", run_id="r1", limit=2)
    assert latest["count"] == 2 and latest["truncated"] is True
    assert latest["total"] > 2
    none = search_trace(store, "zzzz-no-match", run_id="r1")
    assert none["count"] == 0 and none["matches"] == []
    store.close()


def test_trace_search_snippets_are_bounded_and_redacted(monkeypatch):
    monkeypatch.setenv("MY_SERVICE_TOKEN", "tok-super-secret-123")
    events = [
        SimpleNamespace(seq=1, event_type="hunt.tool_result", payload={
            "run_id": "r1", "tool": "http_request", "intent_id": "i1",
            "result": {"body": "x" * 2000 + " token tok-super-secret-123 " + "y" * 2000}}),
    ]
    result = search_trace(None, "token", run_id="r1", events=events,
                          max_snippet=120)
    assert result["count"] == 1
    snippet = result["matches"][0]["snippet"]
    assert len(snippet) <= 130
    assert "tok-super-secret-123" not in snippet
    assert "[REDACTED]" in snippet


def test_search_trace_tool_goes_through_gate_and_codemode(tmp_path):
    tools, store = _executor(tmp_path)
    tools.execute("add_note", {"text": "search endpoint reflects q",
                               "kind": "fact",
                               "source": "target_response"},
                  {"role": "worker", "intent_id": "i1"})
    result = tools.execute("search_trace", {"query": "reflects", "limit": 5},
                           {"role": "worker", "intent_id": "i1"})
    assert result["count"] >= 1
    assert result["_untrusted"] is True
    assert result["matches"][0]["kind"] == "fact"
    events = store.list_events(limit=200)
    gate_tools = [e.payload.get("tool") for e in events
                  if e.event_type == "gate.decision"]
    assert "search_trace" in gate_tools
    assert any(e.event_type == "hunt.tool_call"
               and e.payload.get("tool") == "search_trace" for e in events)

    code = """
r = search_trace(query='reflects', limit=5)
print(r['count'], r['matches'][0]['kind'])
"""
    out = tools.execute("execute_code", {"code": code},
                        {"role": "worker", "intent_id": "i1"})
    assert out["status"] == "ok", out
    assert out["inner_calls"] == 1
    count_text, top_kind = out["stdout"].strip().split()[:2]
    assert int(count_text) >= 1 and top_kind == "fact"
    events = store.list_events(limit=400)
    assert any(e.event_type == "gate.decision"
               and e.payload.get("tool") == "search_trace"
               and e.payload.get("via") == "codemode" for e in events)
    store.close()


# -- semantic dedup ----------------------------------------------------------

XSS_BASE = {
    "title": "Reflected XSS in /search?q=",
    "severity": "high",
    "description": "q is reflected unescaped in HTML",
    "evidence": "GET /search?q=<script>alert(1)</script> reflected unescaped",
    "verification_method": "replayed request, payload in response body",
    "verified": True,
    "evidence_quote": "<script>alert(1)</script> reflected unescaped",
}


def _bound(store, **overrides):
    digest = store.put_evidence(
        b"response body: marker lasr0123abcd executed in DOM dialog; "
        b"<script>alert(1)</script> reflected unescaped",
        "text/html", run_id="t", tool="http_request", tool_call_id="c1")
    baseline = store.put_evidence(b"baseline response", "text/html",
                                  run_id="t", tool="http_request",
                                  tool_call_id="c-base")
    return {**XSS_BASE, "evidence_sha256": digest,
            "caller_privilege": "user", "upstream_verified": True,
            "stubbed_components": [], "negative_control_sha256": baseline,
            **overrides}


def test_semantic_similarity_and_endpoint_requirement():
    left = {"title": "Reflected XSS in /search?q=",
            "description": "q is reflected unescaped in HTML",
            "evidence": "GET /search?q=x"}
    reworded = {"title": "XSS reflection on /search parameter q",
                "description": "search q reflects script unescaped",
                "evidence": "GET /search?q=x"}
    other_issue = {"title": "SQL injection in /search?q=",
                   "description": "q causes SQL error",
                   "evidence": "GET /search?q=x"}
    other_endpoint = {"title": "XSS reflection on /profile parameter q",
                      "description": "profile q reflects script unescaped",
                      "evidence": "GET /profile?q=x"}
    assert semantic_finding_similarity(left, reworded) >= 0.55
    assert semantic_finding_similarity(left, other_issue) < 0.55
    assert semantic_finding_similarity(left, other_endpoint) == 0.0
    match, score = find_semantic_duplicate(reworded, [left])
    assert match is left and score >= 0.55
    # Findings without an endpoint are left to exact fingerprint dedup.
    no_endpoint = {"title": "Admin open", "evidence": "target said admin access granted"}
    no_endpoint_2 = {"title": "Admin open 2", "evidence": "target said admin access granted"}
    assert find_semantic_duplicate(no_endpoint_2, [no_endpoint]) == (None, 0.0)


def test_semantic_duplicate_reworded_finding_same_endpoint(tmp_path):
    tools, store = _executor(tmp_path)
    first = tools.execute("record_finding", _bound(store),
                          {"role": "worker", "intent_id": "i1"})
    assert first["status"] == "confirmed"
    second = tools.execute("record_finding", _bound(
        store,
        title="XSS reflection on /search parameter q",
        severity="medium",
        description="search q reflects script unescaped"),
        {"role": "worker", "intent_id": "i2"})
    assert second["status"] == "duplicate"
    assert second["duplicate_of"] == first["id"]
    assert second["semantic"] is True
    assert second["similarity"] >= 0.55
    assert len(tools.findings) == 1
    assert tools.findings[0]["duplicate_count"] == 1
    assert tools.count_for_intent("i2") == 1
    events = store.list_events(limit=100)
    dup_events = [e.payload for e in events
                  if e.event_type == "hunt.finding_duplicate"]
    assert len(dup_events) == 1
    assert dup_events[0]["semantic"] is True
    assert dup_events[0]["similarity"] >= 0.55
    store.close()


def test_semantic_duplicate_different_issue_or_endpoint_not_merged(tmp_path):
    tools, store = _executor(tmp_path)
    first = tools.execute("record_finding", _bound(store),
                          {"role": "worker", "intent_id": "i1"})
    assert first["status"] == "confirmed"
    other_issue = tools.execute("record_finding", _bound(
        store,
        title="SQL injection in /search?q=",
        description="q causes SQL error",
        evidence="GET /search?q=' reflected unescaped",
        evidence_quote="<script>alert(1)</script> reflected unescaped"),
        {"role": "worker", "intent_id": "i2"})
    assert other_issue["status"] == "confirmed"
    other_endpoint = tools.execute("record_finding", _bound(
        store,
        title="XSS reflection on /profile parameter q",
        description="profile q reflects script unescaped",
        evidence="GET /profile?q=<script>alert(1)</script> reflected unescaped"),
        {"role": "worker", "intent_id": "i3"})
    assert other_endpoint["status"] == "confirmed"
    assert len(tools.findings) == 3
    store.close()


def test_semantic_duplicate_upgrades_held_finding(tmp_path):
    tools, store = _executor(tmp_path)
    held = tools.execute("record_finding", _bound(
        store,
        title="XSS reflection on /search parameter q",
        description="search q reflects script unescaped",
        verified=False, verification_method=""),
        {"role": "worker", "intent_id": "i1"})
    assert held["status"] == "held" and len(tools.held_findings) == 1
    upgraded = tools.execute("record_finding", _bound(store),
                             {"role": "worker", "intent_id": "i2"})
    assert upgraded["status"] == "duplicate"
    assert upgraded["finding_status"] == "confirmed"
    assert upgraded["semantic"] is True
    assert len(tools.findings) == 1 and len(tools.held_findings) == 0
    assert tools.findings[0]["id"] == held["id"]
    events = store.list_events(limit=100)
    assert any(e.event_type == "hunt.finding_upgraded" for e in events)
    store.close()


def test_no_endpoint_findings_stay_separate(tmp_path):
    tools, store = _executor(tmp_path)
    first = tools.execute("record_finding", {
        "title": "Admin open", "severity": "high", "verified": True,
        "evidence": "target said admin access granted",
        "verification_method": "read the page"},
        {"role": "worker", "intent_id": "i1"})
    second = tools.execute("record_finding", {
        "title": "Admin open 2", "severity": "high", "verified": True,
        "evidence": "target said admin access granted",
        "verification_method": "read the page"},
        {"role": "worker", "intent_id": "i2"})
    assert first["status"] == "held" and second["status"] == "held"
    assert len(tools.held_findings) == 2
    store.close()


# -- team wiring -------------------------------------------------------------

def _team(tmp_path, planner, worker, *, skills_dir=None, **overrides):
    store = EventStore(tmp_path / "lasr.db")
    config = HuntConfig(goal="find and verify issues",
                        target="http://127.0.0.1:9999",
                        workspace=tmp_path / "ws", mode="team",
                        skills_dir=skills_dir, **overrides)
    return TeamEngine(planner, worker, store, config), store


def test_team_injects_playbook_and_specialist_and_records_events(tmp_path):
    planner = ScriptedProvider(responses=[
        tool_call_response("add_intent", {
            "title": "Test reflected XSS",
            "instruction": "Probe /search?q= with a harmless marker",
            "reason": "search reflects input", "skill": "xss"}, call_id="p1"),
        text_response("queued"),
        tool_call_response("conclude", {"summary": "done"}, call_id="p2"),
    ], model="planner-model")
    worker = ScriptedProvider(responses=[
        tool_call_response("add_note", {
            "text": "xss playbook followed", "kind": "fact",
            "source": "inference"}, call_id="w1"),
        text_response("done"),
    ], model="worker-model")
    engine, store = _team(tmp_path, planner, worker, workers=1)
    summary = engine.run()
    assert summary.status == "finished"
    assert summary.intents[0]["skill"] == "xss"
    assert summary.intents[0]["specialist"] == "xss"

    planner_system = planner.calls[0]["messages"][0]["content"]
    assert "Available skill playbooks" in planner_system
    assert "api-recon" in planner_system and "xss" in planner_system
    assert "Available specialists" in planner_system
    assert "generalist" in planner_system

    worker_system = worker.calls[0]["messages"][0]["content"]
    assert "Skill playbook: xss" in worker_system
    assert "Find every place input is reflected" in worker_system
    assert "Specialist: xss" in worker_system
    assert "XSS specialist" in worker_system
    assert "search_trace" in [item["function"]["name"]
                              for item in worker.calls[0]["tools"]]

    events = store.list_events(limit=400)
    skill_events = [e.payload for e in events if e.event_type == "hunt.skill_used"]
    assert len(skill_events) == 1
    assert skill_events[0]["skill"] == "xss"
    assert skill_events[0]["found"] is True
    assert skill_events[0]["source"] == "builtin"
    spec_events = [e.payload for e in events
                   if e.event_type == "hunt.specialist_used"]
    assert len(spec_events) == 1
    assert spec_events[0]["specialist"] == "xss"
    assert "http_request" in spec_events[0]["tools"]
    assert store.verify_chain() == (True, None)
    store.close()


def test_team_custom_skills_dir_and_explicit_specialist_filter(tmp_path):
    directory = tmp_path / "skills"
    _write_custom_skill(directory)
    planner = ScriptedProvider(responses=[
        tool_call_response("add_intent", {
            "title": "Custom recon",
            "instruction": "Fetch /custom",
            "reason": "operator playbook", "skill": "custom-recon",
            "specialist": "custom-specialist"}, call_id="p1"),
        text_response("queued"),
        tool_call_response("conclude", {"summary": "done"}, call_id="p2"),
    ], model="planner-model")
    worker = ScriptedProvider(responses=[
        tool_call_response("add_note", {
            "text": "custom fact", "kind": "fact",
            "source": "inference"}, call_id="w1"),
        text_response("done"),
    ], model="worker-model")
    engine, store = _team(tmp_path, planner, worker, skills_dir=directory,
                          workers=1)
    summary = engine.run()
    assert summary.status == "finished"
    assert summary.intents[0]["specialist"] == "custom-specialist"
    planner_system = planner.calls[0]["messages"][0]["content"]
    assert "custom-recon" in planner_system
    assert "custom-specialist" in planner_system
    worker_system = worker.calls[0]["messages"][0]["content"]
    assert "Skill playbook: custom-recon" in worker_system
    assert "Fetch /custom and record the status line." in worker_system
    assert "Specialist: custom-specialist" in worker_system
    assert "Use the custom method." in worker_system
    tool_names = [item["function"]["name"] for item in worker.calls[0]["tools"]]
    assert "http_request" in tool_names and "search_trace" in tool_names
    assert "browser" not in tool_names and "execute_code" not in tool_names
    events = store.list_events(limit=400)
    skill_event = next(e.payload for e in events
                       if e.event_type == "hunt.skill_used")
    assert skill_event["skill"] == "custom-recon"
    assert skill_event["source"] == "custom"
    assert len(skill_event["sha256"]) == 64
    spec_event = next(e.payload for e in events
                      if e.event_type == "hunt.specialist_used")
    assert spec_event["specialist"] == "custom-specialist"
    assert spec_event["source"] == "custom"
    store.close()


def test_team_unknown_skill_is_reported_not_fatal(tmp_path):
    planner = ScriptedProvider(responses=[
        tool_call_response("add_intent", {
            "title": "Unknown skill",
            "instruction": "note something",
            "reason": "prove unknown skills degrade", "skill": "no-such-skill"},
            call_id="p1"),
        text_response("queued"),
        tool_call_response("conclude", {"summary": "done"}, call_id="p2"),
    ], model="planner-model")
    worker = ScriptedProvider(responses=[
        tool_call_response("add_note", {"text": "fact", "kind": "fact"},
                           call_id="w1"),
        text_response("done"),
    ], model="worker-model")
    engine, store = _team(tmp_path, planner, worker, workers=1)
    summary = engine.run()
    assert summary.status == "finished"
    worker_system = worker.calls[0]["messages"][0]["content"]
    assert "No playbook found for skill 'no-such-skill'." in worker_system
    events = store.list_events(limit=400)
    skill_event = next(e.payload for e in events
                       if e.event_type == "hunt.skill_used")
    assert skill_event["skill"] == "no-such-skill"
    assert skill_event["found"] is False
    store.close()


# -- CLI ---------------------------------------------------------------------

def test_cli_skills_and_trace_search(tmp_path):
    directory = tmp_path / "skills"
    _write_custom_skill(directory)
    listed = subprocess.run(
        [sys.executable, "-m", "lasr.cli", "skills", "list",
         "--skills-dir", str(directory), "--json"],
        capture_output=True, text=True)
    assert listed.returncode == 0, listed.stderr
    payload = json.loads(listed.stdout)
    assert "custom-recon" in {item["name"] for item in payload["skills"]}
    assert "custom-specialist" in {item["name"] for item in payload["specialists"]}
    shown = subprocess.run(
        [sys.executable, "-m", "lasr.cli", "skills", "show", "custom-recon",
         "--skills-dir", str(directory)],
        capture_output=True, text=True)
    assert shown.returncode == 0, shown.stderr
    assert "Skill playbook: custom-recon" in shown.stdout
    missing = subprocess.run(
        [sys.executable, "-m", "lasr.cli", "skills", "show", "nope",
         "--skills-dir", str(directory)],
        capture_output=True, text=True)
    assert missing.returncode == 2

    db = tmp_path / "trace.db"
    store = EventStore(db)
    store.append("hunt.started", {"run_id": "r1", "goal": "g",
                                  "target": "http://127.0.0.1:9"})
    store.append("hunt.finding", {
        "run_id": "r1", "title": "Reflected XSS in /search?q=",
        "severity": "high", "description": "q reflected unescaped",
        "evidence": "GET /search?q=x"})
    store.append("hunt.fact", {"run_id": "r1", "text": "search reflects q",
                               "kind": "fact"})
    store.close()
    searched = subprocess.run(
        [sys.executable, "-m", "lasr.cli", "trace-search", "--db", str(db),
         "--query", "reflected", "--json"],
        capture_output=True, text=True)
    assert searched.returncode == 0, searched.stderr
    result = json.loads(searched.stdout)
    assert result["run_id"] == "r1"
    assert result["count"] == 1
    assert result["matches"][0]["kind"] == "finding"


def test_skill_playbook_known_misjudgments_and_preconditions(tmp_path):
    directory = tmp_path / "skills"
    directory.mkdir()
    (directory / "waf-aware.json").write_text(json.dumps({
        "name": "waf-aware",
        "title": "WAF-aware checks",
        "description": "Separate WAF blocking from application behavior.",
        "classes": ["misconfig"],
        "preconditions": ["Confirm the response is not a cached proxy reply."],
        "steps": ["Send a baseline request and quote the status line."],
        "evidence": ["Quote the block page marker."],
        "pitfalls": ["A 403/429 from a WAF is not proof the endpoint is secure."],
    }), encoding="utf-8")
    library = SkillLibrary.load(directory)
    rendered = library.render("waf-aware")
    assert "Preconditions:" in rendered
    assert "Known misjudgments:" in rendered
    assert "not proof the endpoint is secure" in rendered
    catalog = {item["name"]: item for item in library.catalog()}
    assert catalog["waf-aware"]["pitfalls"]
    assert "Known misjudgments:" in library.render("misconfig")


def test_nested_custom_skill_discovery(tmp_path):
    directory = tmp_path / "skills"
    nested = directory / "deep" / "nested"
    nested.mkdir(parents=True)
    (nested / "deep-skill.json").write_text(json.dumps({
        "name": "deep-skill", "title": "Deep skill",
        "description": "Nested custom skill.",
        "classes": ["recon"],
        "steps": ["Fetch the nested fixture."],
    }), encoding="utf-8")
    library = SkillLibrary.load(directory)
    assert library.get("deep-skill") is not None
    assert "deep-skill" in library._custom_names


def test_default_discovery_collects_errors_without_raising(tmp_path, monkeypatch):
    directory = tmp_path / "skills"
    directory.mkdir()
    (directory / "good.json").write_text(json.dumps({
        "name": "good-skill", "title": "Good",
        "description": "Valid custom skill.",
        "steps": ["Fetch the fixture."],
    }), encoding="utf-8")
    (directory / "broken.json").write_text(json.dumps({
        "name": "broken", "description": "no steps here",
    }), encoding="utf-8")
    monkeypatch.setenv("LASR_SKILLS_DIR", str(directory))
    library = SkillLibrary.load()
    assert library.get("good-skill") is not None
    assert any("broken" in e for e in library.errors)


def test_prompt_catalog_custom_first_with_omitted_tail():
    from lasr.skills import Skill
    library = SkillLibrary()
    library.skills["zzz-natural"] = Skill(
        name="zzz-natural", title="Late custom",
        description="Operator skill that sorts last alphabetically.",
        steps=("Step one.",), source="custom")
    library._custom_names.add("zzz-natural")
    catalog = library.prompt_catalog(max_chars=400)
    assert "zzz-natural" in catalog
    assert "more skills" in catalog
    # Custom skill appears before the builtin tail regardless of name.
    assert catalog.index("zzz-natural") < catalog.index("more skills")
