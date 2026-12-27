import json
import subprocess
import sys

from lasr.attention import (AttentionPolicy, admit_intent,
                            assess_host_starvation, build_attention_ledger,
                            host_of_text)
from lasr.engine import HuntConfig
from lasr.host_groups import (build_launch_groups, format_launch_groups,
                              plan_launch_groups)
from lasr.llm import ScriptedProvider, text_response, tool_call_response
from lasr.store import EventStore
from lasr.team import TeamEngine
from lasr.tools import HuntScope


def test_launch_groups_split_wide_scope_into_3_to_5_hosts():
    hosts = [f"app{i}.example.test" for i in range(9)] + [
        f"api{i}.other.test" for i in range(2)]
    groups = build_launch_groups(hosts, group_size=4)
    assert groups and all(3 <= len(group) <= 5 for group in groups)
    assert sorted(h for group in groups for h in group) == sorted(hosts)
    assert build_launch_groups(hosts, group_size=4) == groups
    assert "lasr hunt" in format_launch_groups(
        {"groups": groups, "known_hosts": hosts,
         "unresolved_wildcards": False})


def test_plan_launch_groups_uses_observed_hosts_from_wildcard_run(tmp_path):
    store = EventStore(tmp_path / "e.db")
    for i in range(6):
        store.append("hunt.tool_call", {
            "run_id": "wide-1", "tool": "http_request",
            "arguments": {"url": f"http://svc{i}.example.test/"}})
    events = store.list_events(limit=100)
    store.close()
    plan = plan_launch_groups(None, ["*.example.test"], events=events,
                              group_size=4)
    assert len(plan["known_hosts"]) == 6
    assert len(plan["groups"]) >= 2
    assert all(3 <= len(g) <= 5 for g in plan["groups"])
    assert plan["wildcard_patterns"] == ["*.example.test"]


def test_attention_ledger_detects_dominant_and_starving_hosts():
    scope = HuntScope.build(None, ["noisy.example.test", "a.example.test",
                                   "b.example.test", "c.example.test"])
    events = []
    seq = 1
    for i in range(18):
        events.append(type("E", (), {
            "event_type": "hunt.tool_call", "payload": {
                "run_id": "att-1", "tool": "http_request",
                "arguments": {"url": "http://noisy.example.test/x"}},
            "seq": seq})())
        seq += 1
    for host in ("a.example.test", "b.example.test"):
        events.append(type("E", (), {
            "event_type": "hunt.tool_call", "payload": {
                "run_id": "att-1", "tool": "http_request",
                "arguments": {"url": f"http://{host}/"}},
            "seq": seq})())
        seq += 1
    ledger = build_attention_ledger(events, scope, run_id="att-1")
    policy = AttentionPolicy()
    star = assess_host_starvation(ledger, policy)
    assert "noisy.example.test" in star["dominant"]
    assert "c.example.test" in star["starving"]
    assert star["needs_rebalance"] is True
    assert admit_intent("noisy.example.test", ledger, policy) == (
        False, "host_dominance_cap")
    assert admit_intent("c.example.test", ledger, policy)[0] is True
    assert host_of_text("probe b.example.test login", scope) == "b.example.test"


def test_attention_cli_text_and_json(tmp_path):
    store = EventStore(tmp_path / "e.db")
    store.append("hunt.started", {"run_id": "att-2", "scope": [
        "noisy.example.test", "a.example.test", "b.example.test"]})
    for i in range(12):
        store.append("hunt.tool_call", {"run_id": "att-2", "tool": "http_request",
                                        "arguments": {"url": "http://noisy.example.test/"}})
    store.close()
    cmd = [sys.executable, "-m", "lasr.cli", "host-attention",
           "--db", str(tmp_path / "e.db"), "--run-id", "att-2"]
    out = subprocess.run(cmd, capture_output=True, text=True, check=True)
    assert "noisy.example.test" in out.stdout and "starving:" in out.stdout
    js = subprocess.run(cmd + ["--json"], capture_output=True, text=True,
                        check=True)
    data = json.loads(js.stdout)
    assert "noisy.example.test" in data["starvation"]["dominant"]
    lg = subprocess.run([
        sys.executable, "-m", "lasr.cli", "launch-groups",
        "--scope", "a.example.test", "--scope", "b.example.test",
        "--scope", "c.example.test", "--json"],
        capture_output=True, text=True, check=True)
    assert len(json.loads(lg.stdout)["groups"]) == 1


def test_host_attention_config_validation():
    import pytest
    assert HuntConfig(goal="g").host_attention is True
    with pytest.raises(ValueError, match="launch_group_size"):
        HuntConfig(goal="g", launch_group_size=9)
    with pytest.raises(ValueError, match="host attention"):
        HuntConfig(goal="g", attention_max_share=1.5)


def test_planner_rejects_intent_over_host_cap(tmp_path):
    store = EventStore(tmp_path / "e.db")
    config = HuntConfig(
        goal="find issues", target="http://a.example.test",
        scope=["a.example.test", "b.example.test", "c.example.test"],
        workspace=tmp_path / "ws", mode="team",
        attention_max_intents_per_host=1, attention_max_tool_calls_per_host=40,
        attention_max_share=1.0)
    try:
        engine = TeamEngine(ScriptedProvider(model="p"),
                            ScriptedProvider(model="w"), store, config)
        engine.store.append("hunt.intent_created", {
            "run_id": engine.run_id, "id": "i1",
            "title": "Probe a.example.test login"})
        budget = type("B", (), {"reserve_llm": lambda self: None})()
        result = engine._planner_tool("add_intent", {
            "title": "Probe a.example.test admin",
            "instruction": "test admin endpoint",
            "reason": "second intent on same host"}, budget)
        assert result.get("error") == "host_intent_cap"
    finally:
        store.close()


def test_starvation_vetoes_conclude_only_on_multi_host_scope(tmp_path):
    """A single-host run is never vetoed; a wide scope with under-checked
    hosts gets one conclude veto and a hunt.host_starvation event."""
    from lasr.attention import AttentionPolicy, assess_host_starvation

    single = build_attention_ledger([], HuntScope.build(None, ["only.test"]),
                                    run_id="s1")
    assert assess_host_starvation(single, AttentionPolicy())["starving"] == []

    hosts = ["noisy.test", "quiet.test", "other.test"]
    events = []
    for i in range(10):
        events.append(type("E", (), {
            "event_type": "hunt.tool_call",
            "payload": {"run_id": "s2", "tool": "http_request",
                        "arguments": {"url": "http://noisy.test/"}},
            "seq": i + 1})())
    wide = build_attention_ledger(events, HuntScope.build(None, hosts),
                                  run_id="s2")
    star = assess_host_starvation(wide, AttentionPolicy())
    assert star["starving"] == ["other.test", "quiet.test"]
    assert star["dominant"] == ["noisy.test"]
    assert star["needs_rebalance"] is True
