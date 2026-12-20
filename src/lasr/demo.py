from __future__ import annotations

from pathlib import Path

from .context import ContextCompiler
from .graph import GraphProjection
from .models import ContextItem, Intent
from .scheduler import BudgetedScheduler
from .store import EventStore


def run_demo(db_path: str | Path = "lasr-demo.db", token_budget: int = 450) -> None:
    store = EventStore(db_path)
    graph = GraphProjection(store)
    store.append("run.created", {"run_id": "demo-001", "mode": "offline-demo"})
    store.append("evidence.recorded", {"evidence_id": "ev-001", "kind": "source_excerpt"})
    graph.upsert_node("repo:demo", "repository", "Demo repository", {"revision": "abc123"}, "abc123")
    graph.upsert_node("file:routes.py", "file", "routes.py", {}, "abc123")
    graph.upsert_node("symbol:get_profile", "function", "get_profile", {}, "abc123")
    graph.upsert_node("evidence:ev-001", "evidence", "Synthetic route excerpt")
    graph.add_edge("repo:demo", "file:routes.py", "contains")
    graph.add_edge("file:routes.py", "symbol:get_profile", "defines")
    graph.add_edge("symbol:get_profile", "evidence:ev-001", "supported_by")
    items = [
        ContextItem("scope", "constraint", "Offline demo only. No network access or target testing.", mandatory=True, trust="operator"),
        ContextItem("goal", "objective", "Explain the relationship between a route, its handler, and stored evidence.", mandatory=True, trust="operator"),
        ContextItem("ev-001", "evidence", "Synthetic excerpt declares GET /profile and maps it to get_profile.", relevance=0.95, confidence=1.0),
        ContextItem("graph-neighborhood", "graph", "repo contains routes.py; routes.py defines get_profile; function supported by evidence.", relevance=0.9, confidence=0.95, depends_on=("ev-001",)),
        ContextItem("old-note", "history", "An old note from an unrelated demo objective.", relevance=0.1, freshness=0.2, confidence=0.5),
    ]
    plan = ContextCompiler().compile(items, token_budget)
    scheduler = BudgetedScheduler(max_total_cost=100)
    scheduler.enqueue(Intent(
        intent_id="intent-a", goal_id="goal-1", parent_ref="ev-001",
        description="Review route-to-handler mapping", expected_utility=0.9,
        confidence=0.9, estimated_cost=30, created_order=1))
    scheduler.enqueue(Intent(
        intent_id="intent-b", goal_id="goal-1",
        parent_ref="ev-001", description="Summarize unrelated history",
        expected_utility=0.2, confidence=0.8, estimated_cost=40,
        created_order=2))
    next_task = scheduler.next_intent()
    valid, broken_seq = store.verify_chain()
    print("LASR offline prototype demo")
    print(f"Event chain valid: {valid}; broken sequence: {broken_seq}")
    print("Graph neighborhood:")
    for node in graph.neighborhood("repo:demo", depth=3):
        print(f"  - {node.node_type}: {node.label} (stale={node.stale})")
    print(f"Context estimate: {plan.estimated_tokens}/{plan.token_budget} tokens")
    print(f"Selected context IDs: {', '.join(x.item_id for x in plan.selected)}")
    print(f"Omitted context IDs: {', '.join(plan.omitted_ids) or '(none)'}")
    print(f"Next scheduled intent: {next_task.intent_id if next_task else '(none)'}")
    print("No network requests or security tests were performed.")
    store.close()
