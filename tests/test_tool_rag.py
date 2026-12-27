import json
import sqlite3

import pytest

from lasr.engine import HuntConfig
from lasr.skills import rank_tool_schemas
from lasr.store import EventStore
from lasr.tools import worker_tool_schemas


def _names(schemas):
    return [(s.get("function") or {}).get("name") for s in schemas]


def test_rank_tool_schemas_selects_relevant_tools_and_keeps_mandatory():
    schemas = worker_tool_schemas(True)
    adapter = [{"type": "function", "function": {"name": "submit_answer"}}]
    all_schemas = schemas + adapter
    ranked = rank_tool_schemas(
        all_schemas, "Find SQL injection in login form parameter",
        limit=6, always={"abstain", "execute_code"})
    names = _names(ranked)
    assert "submit_answer" in names
    for required in ("record_finding", "add_note", "abstain", "execute_code"):
        assert required in names
    assert len(names) < len(all_schemas)
    assert "sqlmap" in names


def test_rank_tool_schemas_pass_through_on_empty_query_or_nonpositive_limit():
    schemas = worker_tool_schemas(False)
    assert rank_tool_schemas(schemas, "   ", limit=4) == schemas
    assert rank_tool_schemas(schemas, "http request", limit=0) == schemas
    assert rank_tool_schemas(schemas, "http request", limit=-1) == schemas
    # No lexical overlap leaves the full set intact (fail-open).
    assert rank_tool_schemas(schemas, "zzzzqqqq", limit=4) == schemas


def test_tool_rag_config_env_default_off_and_validation(monkeypatch):
    monkeypatch.delenv("LASR_TOOL_RAG", raising=False)
    assert HuntConfig(goal="g").tool_rag is False
    monkeypatch.setenv("LASR_TOOL_RAG", "on")
    assert HuntConfig(goal="g").tool_rag is True
    monkeypatch.setenv("LASR_TOOL_RAG", "off")
    assert HuntConfig(goal="g").tool_rag is False
    with pytest.raises(ValueError, match="tool_rag_limit"):
        HuntConfig(goal="g", tool_rag_limit=0)


def test_tool_rag_event_in_worker_path(tmp_path, monkeypatch):
    import time
    from lasr.llm import ScriptedProvider, text_response
    from lasr.team import TeamEngine, _SharedBudget
    from lasr.task_runtime import BudgetLimits
    from lasr.team_scheduler import Intent
    store = EventStore(tmp_path / "rag.db")
    monkeypatch.setenv("LASR_TOOL_RAG", "on")
    config = HuntConfig(goal="find issues", target="http://127.0.0.1:9",
                        tool_rag_limit=6, codemode=False)
    provider = ScriptedProvider(responses=[text_response("done")], model="worker")
    try:
        engine = TeamEngine(provider, provider, store, config)
        engine.worker = provider
        intent = Intent(id="i1", title="Test SQL injection on login",
                        instruction="Probe the login endpoint with sqlmap",
                        reason="sqli", skill="", specialist="generalist",
                        depends_on=(), status="running")
        budget = _SharedBudget(max_llm_calls=10, max_tool_calls=10,
                               deadline=time.monotonic() + 30,
                               engagement=BudgetLimits(max_seconds=30))
        engine._run_intent(intent, budget, 0)
    finally:
        store.close()
    conn = sqlite3.connect(tmp_path / "rag.db")
    events = [(etype, json.loads(payload)) for etype, payload in conn.execute(
        "SELECT event_type, payload_json FROM events")]
    conn.close()
    rag_events = [p for etype, p in events if etype == "hunt.tool_rag"]
    assert rag_events
    assert rag_events[0]["limit"] == 6
    assert "sqlmap" in rag_events[0]["kept"]
    assert provider.calls[0]["tools"]
    assert len(provider.calls[0]["tools"]) <= 6 + 4
    assert len(provider.calls[0]["tools"]) < 39
