"""Worker pool, specialist override, and worker_models health mapping tests."""
from __future__ import annotations

import threading

from lasr.engine import HuntConfig
from lasr.llm import ScriptedProvider, text_response, tool_call_response
from lasr.store import EventStore
from lasr.team import TeamEngine


class PoolProvider:
    def __init__(self, name: str, model: str, *, barrier: threading.Barrier | None = None):
        self.name = name
        self.model = model
        self.profile_name = name
        self.barrier = barrier
        self.turns = 0
        self._script = ScriptedProvider(responses=[
            tool_call_response("add_note", {"text": f"fact from {name}"}, call_id=f"n-{name}-1"),
            text_response(f"{name} done"),
            tool_call_response("add_note", {"text": f"extra from {name}"}, call_id=f"n-{name}-2"),
            text_response(f"{name} extra"),
        ], model=model)

    def chat(self, messages, tools=None):
        self.turns += 1
        if self.turns == 1 and self.barrier is not None:
            self.barrier.wait(timeout=5)
        return self._script.chat(messages, tools)


def _planner_two_intents():
    return ScriptedProvider(responses=[
        tool_call_response("add_intent", {
            "title": "Alpha", "instruction": "note alpha",
            "reason": "parallel worker alpha"}, call_id="p1"),
        tool_call_response("add_intent", {
            "title": "Beta", "instruction": "note beta",
            "reason": "parallel worker beta"}, call_id="p2"),
        text_response("queued"),
        tool_call_response("conclude", {"summary": "both done"}, call_id="p3"),
    ], model="planner-model")


def test_worker_pool_uses_slots_round_robin_and_reports_models(tmp_path):
    barrier = threading.Barrier(2, timeout=5)
    provider_a = PoolProvider("fast", "model-a", barrier=barrier)
    provider_b = PoolProvider("deep", "model-b", barrier=barrier)
    planner = _planner_two_intents()
    store = EventStore(tmp_path / "lasr.db")
    config = HuntConfig(goal="pool", target="http://127.0.0.1:9",
                        workspace=tmp_path / "ws", mode="team", workers=2,
                        max_tool_calls=40, max_rounds=2,
                        reviewer_enabled=False, settlement_enabled=False)
    summary = TeamEngine(planner, provider_a, store, config,
                         worker_providers=[provider_a, provider_b]).run()
    assert summary.status == "finished"
    assert summary.intents_by_state == {"done": 2}
    assert provider_a.turns == 2 and provider_b.turns == 2
    assert summary.worker_models == ["model-a", "model-b"]
    assert summary.to_dict()["worker_models"] == ["model-a", "model-b"]
    assert summary.provider_health["worker"]["model"] == "model-a"
    assert summary.provider_health["fast"]["model"] == "model-a"
    assert summary.provider_health["deep"]["model"] == "model-b"
    assert summary.provider_health["deep"]["profile"] == "deep"
    records = store.list_events(limit=500)
    assigned = [e.payload for e in records if e.event_type == "hunt.worker_assigned"]
    assert {p.get("model") for p in assigned} == {"model-a", "model-b"}
    assert {p.get("profile") for p in assigned} == {"fast", "deep"}
    events = [e.payload for e in records]
    worker_models = [e.get("worker_models") for e in events if e.get("worker_models")]
    assert worker_models and worker_models[0] == ["model-a", "model-b"]
    store.close()


def test_specialist_override_selects_mapped_provider(tmp_path):
    planner = ScriptedProvider(responses=[
        tool_call_response("add_intent", {
            "title": "Injection probe", "instruction": "note injection",
            "reason": "exercise specialist mapping", "specialist": "injection"},
            call_id="p1"),
        text_response("queued injection"),
        tool_call_response("conclude", {"summary": "done"}, call_id="p2"),
    ], model="planner-model")
    provider_a = PoolProvider("fast", "model-a")
    provider_b = PoolProvider("deep", "model-b")
    store = EventStore(tmp_path / "lasr.db")
    config = HuntConfig(goal="specialist", target="http://127.0.0.1:9",
                        workspace=tmp_path / "ws", mode="team", workers=1,
                        max_tool_calls=20, max_rounds=2,
                        reviewer_enabled=False, settlement_enabled=False)
    summary = TeamEngine(planner, provider_a, store, config,
                         worker_providers=[provider_a],
                         specialist_providers={"injection": provider_b}).run()
    assert summary.status == "finished"
    assert summary.intents_by_state == {"done": 1}
    assert provider_a.turns == 0
    assert provider_b.turns == 2
    assert summary.worker_models == ["model-a"]
    assert summary.provider_health["deep"]["model"] == "model-b"
    records = store.list_events(limit=500)
    assigned = [e.payload for e in records
                if e.event_type == "hunt.worker_assigned"
                and e.payload.get("profile") == "deep"]
    assert assigned and assigned[0]["specialist"] == "injection"
    assert assigned[0]["model"] == "model-b"
    store.close()


def test_single_worker_callers_keep_default_pool_and_health(tmp_path):
    planner = ScriptedProvider(responses=[
        tool_call_response("add_intent", {
            "title": "Solo", "instruction": "note solo",
            "reason": "backward compatible"}, call_id="p1"),
        text_response("queued"),
        tool_call_response("conclude", {"summary": "done"}, call_id="p2"),
    ], model="planner-model")
    worker = PoolProvider("solo", "solo-model")
    store = EventStore(tmp_path / "lasr.db")
    config = HuntConfig(goal="backward", target="http://127.0.0.1:9",
                        workspace=tmp_path / "ws", mode="team", workers=1,
                        max_tool_calls=20, max_rounds=2,
                        reviewer_enabled=False, settlement_enabled=False)
    summary = TeamEngine(planner, worker, store, config).run()
    assert summary.status == "finished"
    assert summary.worker_models == ["solo-model"]
    assert summary.provider_health["solo"]["model"] == "solo-model"
    store.close()
