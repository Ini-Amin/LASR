import json
import urllib.error
import urllib.request

import pytest

from lasr.dashboard import DashboardServer, build_snapshot
from lasr.dashboard_view import (
    ACTIVITY_LIMIT,
    SESSION_LIMIT,
    agent_catalog,
    project_workspace,
)
from lasr.skills import SpecialistRegistry
from lasr.store import EventStore
from dashboard_fixtures import seed_review, seed_workspace


def _get_json(url):
    with urllib.request.urlopen(url, timeout=5) as response:
        return response.status, json.loads(response.read().decode("utf-8"))


def _post_json(url, payload):
    data = json.dumps(payload).encode("utf-8")
    request = urllib.request.Request(
        url, data=data, method="POST",
        headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(request, timeout=5) as response:
            return response.status, json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read().decode("utf-8"))


def project(store, run_id):
    events = store.list_events(limit=10000)
    scoped = [e for e in events if e.payload.get("run_id") == run_id]
    return project_workspace(events, build_snapshot(store, run_id, events=scoped))


def test_catalog_tracks_actual_specialists_and_original_identity():
    catalog = agent_catalog()
    assert set(catalog) == set(SpecialistRegistry().names()) | {"planner", "reviewer"}
    assert len({p["mascot"] for p in catalog.values()}) == len(catalog)
    assert all(p["status"] == "not_used" for p in catalog.values())
    assert all("prompt" not in p and "tools" not in p for p in catalog.values())


def test_projection_keeps_sessions_separate_and_does_not_mutate_ledger(tmp_path):
    path = tmp_path / "review.db"
    seed_workspace(path)
    with_store = EventStore(path)
    try:
        with_store.append("hunt.note", {"text": "Unscoped note must not appear."})
        before = [(e.seq, e.payload.copy()) for e in with_store.list_events(limit=1000)]
        current = project(with_store, "review-current")
        older = project(with_store, "review-previous")
        assert current["read_only"] is False
        assert current["controls"]["available"] is True
        assert current["controls"]["approvals"]["pending"] == []
        assert current["controls"]["steering"]["pending"] == []
        assert current["capabilities"]["steering"] == "control_queue"
        assert current["capabilities"]["approvals"] == "control_queue"
        assert "Previous session only." not in json.dumps(current["activity"])
        assert "Unscoped note" not in json.dumps(current)
        assert len(older["activity"]) == 2
        assert [
            (e.seq, e.payload) for e in with_store.list_events(limit=1000)
        ] == before
        profiles = {p["id"]: p for p in current["agents"]}
        assert profiles["auth"]["status"] == "not_used"
        assert profiles["recon"]["status"] == "complete"
        assert profiles["codeaudit"]["workers"] == ["worker-1"]
        assert profiles["reviewer"]["model"] == "review-checker"
        assert profiles["codeaudit"]["model"] == "review-worker"
        assert current["findings"][0]["agent_id"] == "codeaudit"
    finally:
        with_store.close()


def test_long_goal_gets_short_title_and_keeps_full_objective(tmp_path):
    store = EventStore(tmp_path / "long.db")
    goal = (
        "Hunt the EZVIZ Bug Bounty program on YesWeHack "
        "(https://yeswehack.com/programs/ezviz-bug-bounty-program). "
        "Focus on public web/API surfaces in scope: api.ezvizlife.com, "
        "open.ys7.com, www.ezviz.com. Only test your own accounts/devices; "
        "no scanners or high-traffic tools; keep request rate low."
    )
    try:
        store.append(
            "hunt.started",
            {"run_id": "long-run", "goal": goal, "target": "https://www.ezviz.com"},
        )
        store.append("hunt.summary", {"run_id": "long-run", "status": "finished"})
        data = project(store, "long-run")
        assert data["goal"] == goal
        assert data["title"] == "Hunt the EZVIZ Bug Bounty program on YesWeHack"
        assert len(data["title"]) <= 80
        assert "https://" not in data["title"]
        assert data["sessions"][0]["title"] == data["title"]
    finally:
        store.close()

def test_short_goal_title_is_preserved_and_missing_goal_falls_back(tmp_path):
    store = EventStore(tmp_path / "titles.db")
    try:
        store.append(
            "hunt.started",
            {"run_id": "short-run", "goal": "A clearer picture of the codebase."},
        )
        store.append("hunt.started", {"run_id": "no-goal", "target": "local fixture"})
        short = project(store, "short-run")
        fallback = project(store, "no-goal")
        assert short["title"] == "A clearer picture of the codebase."
        assert fallback["title"] == "local fixture"
        assert fallback["goal"] == ""
    finally:
        store.close()

def test_attribution_survives_worker_reuse_and_role_priority(tmp_path):
    store = EventStore(tmp_path / "events.db")
    try:
        for key in ("recon", "auth"):
            store.append(
                "hunt.specialist_used",
                {
                    "run_id": "r",
                    "intent_id": "i",
                    "worker_id": "worker-1",
                    "specialist": key,
                },
            )
            store.append(
                "hunt.note",
                {"run_id": "r", "intent_id": "i", "role": "worker", "text": key},
            )
        store.append(
            "hunt.llm_call",
            {
                "run_id": "r",
                "intent_id": "i",
                "role": "reviewer",
                "content": "review",
                "model": "checker",
            },
        )
        activity = project(store, "r")["activity"]
        notes = [a for a in activity if a["kind"] in {"note", "message"}]
        assert [(a["text"], a["agent_id"]) for a in notes] == [
            ("recon", "recon"),
            ("auth", "auth"),
            ("review", "reviewer"),
        ]
    finally:
        store.close()


def test_redaction_and_bounded_history(tmp_path):
    store = EventStore(tmp_path / "events.db")
    try:
        for index in range(ACTIVITY_LIMIT + 5):
            store.append(
                "hunt.note",
                {
                    "run_id": "r",
                    "role": "planner",
                    "text": f"Entry {index}: password=fixture-value",
                },
            )
        store.append(
            "hunt.tool_call",
            {
                "run_id": "r",
                "tool": "read_file",
                "arguments": {"path": "do-not-copy-arguments"},
            },
        )
        data = project(store, "r")
        assert len(data["activity"]) == ACTIVITY_LIMIT
        assert data["activity_total"] == ACTIVITY_LIMIT + 5
        assert data["activity"][0]["text"].startswith("Entry 5:")
        assert "fixture-value" not in json.dumps(data)
        assert "do-not-copy-arguments" not in json.dumps(data)
        assert "fixture-value" in store.list_events(limit=1)[0].payload["text"]
    finally:
        store.close()


def test_unknown_specialist_is_displayed_without_fabricating_a_model(tmp_path):
    store = EventStore(tmp_path / "custom.db")
    try:
        store.append(
            "hunt.specialist_used",
            {
                "run_id": "r",
                "intent_id": "i",
                "specialist": "custom-review",
                "title": "Custom review",
            },
        )
        profiles = {p["id"]: p for p in project(store, "r")["agents"]}
        assert profiles["custom-review"]["mascot"] == 15
        assert profiles["custom-review"]["model"] == ""
        assert profiles["custom-review"]["status"] == "recorded"
    finally:
        store.close()


def test_finding_owner_is_not_reassigned_with_reused_intent(tmp_path):
    store = EventStore(tmp_path / "ownership.db")
    try:
        store.append(
            "hunt.specialist_used",
            {"run_id": "r", "intent_id": "i", "specialist": "recon"},
        )
        store.append(
            "hunt.finding",
            {
                "run_id": "r",
                "intent_id": "i",
                "id": "f",
                "title": "Recorded observation",
                "role": "worker",
            },
        )
        store.append(
            "hunt.specialist_used",
            {"run_id": "r", "intent_id": "i", "specialist": "codeaudit"},
        )
        assert project(store, "r")["findings"][0]["agent_id"] == "recon"
    finally:
        store.close()


def test_workspace_routes_assets_csp_and_session_selection(tmp_path):
    path = tmp_path / "review.db"
    seed_workspace(path)
    server = DashboardServer(path, run_id="review-current", port=0).start()
    try:
        for route, content_type in [
            ("/", "text/html"),
            ("/assets/workspace.css", "text/css"),
            ("/assets/workspace.mjs", "text/javascript"),
            ("/assets/review.css", "text/css"),
            ("/assets/insights.css", "text/css"),
            ("/assets/insights.mjs", "text/javascript"),
            ("/assets/autonomous.css", "text/css"),
            ("/assets/autonomous.mjs", "text/javascript"),
            ("/assets/settings.css", "text/css"),
            ("/assets/settings.mjs", "text/javascript"),
            ("/assets/mission-workspace.css", "text/css"),
            ("/assets/review.mjs", "text/javascript"),
            ("/assets/review-data.mjs", "text/javascript"),
            ("/assets/controls.mjs", "text/javascript"),
            ("/assets/mascots.png", "image/png"),
            ("/assets/favicon.svg", "image/svg+xml"),
        ]:
            with urllib.request.urlopen(server.base_url + route) as response:
                assert response.headers["Content-Type"].startswith(content_type)
                assert response.read()
                if route == "/":
                    assert (
                        "'unsafe-inline'"
                        not in response.headers["Content-Security-Policy"]
                    )
                    assert (
                        "frame-ancestors 'none'"
                        in response.headers["Content-Security-Policy"]
                    )
        with urllib.request.urlopen(
            server.base_url + "/api/workspace?run_id=review-previous"
        ) as response:
            selected = json.load(response)
            assert selected["run_id"] == "review-previous"
            assert selected["read_only"] is False
            assert selected["controls"]["available"] is True
        assert server.run_id == "review-current"
        with urllib.request.urlopen(server.base_url + "/classic") as response:
            assert b"Operator steering" in response.read()
        with pytest.raises(urllib.error.HTTPError) as exc:
            urllib.request.urlopen(server.base_url + "/assets/not-a-resource.txt")
        assert exc.value.code == 404
        assert server.control.steering.pending() == []
        assert server.control.approvals.pending() == []
    finally:
        server.close()


def test_session_search_endpoint_pages_all_sessions_and_redacts(tmp_path):
    path = tmp_path / "sessions.db"
    store = EventStore(path)
    total = SESSION_LIMIT + 6
    try:
        for index in range(total):
            store.append(
                "hunt.started",
                {
                    "run_id": f"hist-{index:03d}",
                    "goal": f"Historical review {index} password=secret-{index}",
                },
            )
            if index:
                store.append(
                    "hunt.summary",
                    {"run_id": f"hist-{index:03d}", "status": "finished"},
                )
    finally:
        store.close()
    server = DashboardServer(path, port=0).start()
    try:
        with urllib.request.urlopen(server.base_url + "/api/sessions") as response:
            first = json.load(response)
        assert first["page"] == 1 and first["size"] == 5
        assert first["pages"] == (total + 4) // 5
        assert first["sessions_total"] == total and first["total"] == total
        assert len(first["sessions"]) == 5
        assert first["sessions"][0]["id"] == f"hist-{total - 1:03d}"
        assert "[REDACTED]" in first["sessions"][0]["title"]
        assert "secret-" not in json.dumps(first)

        with urllib.request.urlopen(
            server.base_url + "/api/sessions?q=hist-000&page=1&size=20"
        ) as response:
            ancient = json.load(response)
        assert ancient["total"] == 1
        assert ancient["sessions"][0]["id"] == "hist-000"
        assert ancient["sessions"][0]["status"] == "recorded"

        with urllib.request.urlopen(
            server.base_url + "/api/sessions?query=Historical&page=3&size=20"
        ) as response:
            paged = json.load(response)
        assert paged["page"] == 3
        assert paged["start"] == 40
        assert len(paged["sessions"]) == 20

        with urllib.request.urlopen(
            server.base_url + "/api/sessions?page=0&size=9999"
        ) as response:
            clamped = json.load(response)
        assert clamped["page"] == 1 and clamped["size"] == 50
    finally:
        server.close()


def test_empty_store_stays_empty_and_has_no_demo_activity(tmp_path):
    store = EventStore(tmp_path / "empty.db")
    try:
        data = project_workspace([], build_snapshot(store, events=[]))
        assert data["run_id"] == ""
        assert data["sessions"] == data["activity"] == data["findings"] == []
        assert all(p["events"] == 0 for p in data["agents"])
        assert store.list_events(limit=100) == []
    finally:
        store.close()


def test_unknown_session_is_not_presented_as_a_recorded_session(tmp_path):
    server = DashboardServer(tmp_path / "empty.db", port=0).start()
    try:
        with pytest.raises(urllib.error.HTTPError) as exc:
            urllib.request.urlopen(server.base_url + "/api/workspace?run_id=missing")
        assert exc.value.code == 404
        assert json.load(exc.value) == {"error": "Unknown session"}
    finally:
        server.close()


def test_graph_and_tool_metadata_are_scoped_bounded_and_read_only(tmp_path):
    from lasr.dashboard_view import GRAPH_LIMIT, TOOL_LIMIT

    store = EventStore(tmp_path / "graph.db")
    try:
        for i in range(GRAPH_LIMIT + 7):
            store.append(
                "hunt.intent_created",
                {
                    "run_id": "r",
                    "id": f"t-{i}",
                    "title": f"Review {i}",
                    "instruction": "private-instruction-not-for-ui",
                    "depends_on": [f"t-{i-1}"] if i else [],
                },
            )
        for i in range(TOOL_LIMIT + 3):
            store.append(
                "hunt.tool_call",
                {
                    "run_id": "r",
                    "intent_id": "t-0",
                    "tool": "read_file",
                    "arguments": {"path": "private-argument-not-for-ui"},
                },
            )
        store.append(
            "hunt.tool_result",
            {
                "run_id": "other",
                "tool": "other-session-tool",
                "result": {"text": "another-session-result"},
            },
        )
        before = store.list_events(limit=1000)
        data = project(store, "r")
        graph = data["exploration"]
        assert len(graph["nodes"]) == GRAPH_LIMIT
        assert graph["nodes_total"] > GRAPH_LIMIT
        ids = {n["id"] for n in graph["nodes"]}
        assert all(e["source"] in ids and e["target"] in ids for e in graph["edges"])
        assert all(set(n) == {"id", "type", "label", "status"} for n in graph["nodes"])
        assert len(data["tool_activity"]) == TOOL_LIMIT
        assert data["tool_activity_total"] == TOOL_LIMIT + 3
        assert "private-instruction-not-for-ui" not in json.dumps(data)
        assert "private-argument-not-for-ui" not in json.dumps(data)
        assert "other-session-tool" not in json.dumps(data)
        assert data["capabilities"]["browser"] == "unavailable"
        assert data["capabilities"]["report_chat"] == "local_lookup"
        assert [(e.seq, e.payload) for e in before] == [
            (e.seq, e.payload) for e in store.list_events(limit=1000)
        ]
    finally:
        store.close()


def test_metadata_attribution_and_redaction(tmp_path):
    store = EventStore(tmp_path / "metadata.db")
    try:
        store.append(
            "hunt.specialist_used",
            {"run_id": "r", "intent_id": "i", "specialist": "codeaudit"},
        )
        store.append(
            "hunt.tool_result",
            {
                "run_id": "r",
                "intent_id": "i",
                "tool": "read_file password=hidden-fixture",
                "result": {"text": "raw-result-not-for-ui"},
            },
        )
        data = project(store, "r")
        assert data["tool_activity"][0]["agent_id"] == "codeaudit"
        assert data["tool_activity"][0]["phase"] == "result"
        assert "hidden-fixture" not in json.dumps(data)
        assert "raw-result-not-for-ui" not in json.dumps(data)
    finally:
        store.close()


def test_review_scopes_history_and_only_exports_provenance_flags(tmp_path):
    path = tmp_path / "review.db"
    pack = seed_review(path)
    store = EventStore(path)
    try:
        store.append(
            "hunt.summary",
            {
                "run_id": "review-current",
                "status": "finished",
                "defensive": {
                    "summary": {**pack["summary"], "raw": "private-count-note"},
                    "raw": "private-details",
                },
            },
        )
        data = project(store, "review-current")
        review = data["review"]
        assert review["validation_total"] == 3
        assert review["observation_total"] == 3
        newest, previous, initial = review["validations"]
        assert newest["source"] == "summary" and previous["source"] == "pack"
        assert newest["summary"] == previous["summary"] == pack["summary"]
        assert initial["summary"]["no_traffic"] == 6
        assert not project(store, "review-previous")["review"]["validations"]
        facts = [a["observation"] for a in data["activity"] if "observation" in a]
        assert facts[0]["confidence"] == "unknown"
        assert facts[1] == dict(
            confidence="observed", qualified=True, has_reference=True, has_quote=True
        )
        assert facts[2]["confidence"] == "inferred" and not facts[2]["has_reference"]
        assert "private" not in json.dumps(data).lower()
    finally:
        store.close()


def test_validation_history_is_bounded_and_errors_are_not_success(tmp_path):
    from lasr.dashboard_view import VALIDATION_LIMIT

    path = tmp_path / "review.db"
    summary = seed_review(path)["summary"]
    store = EventStore(path)
    try:
        for i in range(VALIDATION_LIMIT):
            store.append(
                "defensive.pack_built", {"run_id": "review-current", "summary": summary}
            )
        for update in (
            {"candidates": -1},
            {"rules_emitted": 2},
            {"legitimate_checked": False},
            {"unverifiable": 3},
            {"legitimate_checked": 0},
            {"legitimate_checked": 2**53},
        ):
            store.append(
                "defensive.pack_built",
                {"run_id": "review-current", "summary": {**summary, **update}},
            )
        store.append(
            "hunt.summary",
            {
                "run_id": "review-current",
                "status": "finished",
                "defensive": {"error": "private error"},
            },
        )
        data = project(store, "review-current")
        rows = data["review"]["validations"]
        assert data["review"]["validation_total"] == VALIDATION_LIMIT + 9
        assert len(rows) == VALIDATION_LIMIT
        assert rows[0]["state"] == "error" and "private error" not in json.dumps(data)
        assert all(r["state"] == "invalid" and r["summary"] is None for r in rows[1:7])
        assert rows[7]["state"] == "ok"
    finally:
        store.close()


def test_insights_scoped_snapshots_and_private_fields(tmp_path):
    path = tmp_path / "insights.db"
    seed_review(path, insights=True)
    store = EventStore(path)
    try:
        store.append("gate.decision", {"disposition": "allow"})
        store.append("hunt.degraded", {"run_id": "foreign", "reason": "disk_error"})
        data = project(store, "review-current")
        assert "private" not in json.dumps(data).lower()
        info = data["insights"]
        assert info["usage"]["models"]["total"] == 2
        assert info["usage"]["roles"]["items"][0]["input_tokens"] == 40000
        assert info["usage"]["estimated"] is True
        assert info["health"]["disk"]["free_bytes"] == 24 << 30
        assert info["health"]["alerts"] == 1
        assert info["audit"]["totals"] == dict(policy=6, approval=2, review=1, health=1)
        assert info["quality"]["score"] == 1 and info["quality"]["warnings"] == 1
        assert info["evidence"]["missing"] == 1
        assert info["evidence"]["items"][0]["findings"] == ["review-finding-1"]
        older = project(store, "review-previous")["insights"]
        assert not older["audit"]["items"]
        assert not older["evidence"]["items"]
        assert older["usage"]["cost_usd"] is None
    finally:
        store.close()


def test_insights_incomplete_single_and_partial_sessions(tmp_path):
    store = EventStore(tmp_path / "partial.db")
    try:
        store.append(
            "hunt.llm_call", {"run_id": "r", "input_tokens": 0, "output_tokens": 5}
        )
        store.append(
            "hunt.disk",
            {"run_id": "r", "status": {"db_bytes": 0, "workspace_bytes": -1}},
        )
        store.append(
            "hunt.finding", {"id": "local", "run_id": "r", "evidence_sha256": "b" * 64}
        )
        data = project(store, "r")["insights"]
        assert data["usage"]["partial"] and data["usage"]["calls"] == 1
        assert data["usage"]["input_tokens"] == 0
        assert data["health"]["disk"]["db_bytes"] == 0
        assert data["health"]["disk"]["workspace_bytes"] is None
        assert not data["evidence"]["indexed"] and data["evidence"]["missing"] == 0
        assert data["evidence"]["items"][0]["exists"] is None
        store.append("hunt.llm_call", {"run_id": "r", "output_tokens": 2})
        data = project(store, "r")["insights"]
        assert data["usage"]["input_tokens"] is None
        assert data["usage"]["output_tokens"] == 7
        store.append(
            "hunt.summary",
            {
                "run_id": "r",
                "status": "finished",
                "usage_estimated": "false",
                "cost_usd": False,
                "elapsed_seconds": -42,
                "provider_health": {
                    "primary_failures": 2,
                    "breaker": {"state": "open"},
                },
                "delivery_completeness": {"score": 42, "passed": "false", "errors": []},
                "reviewer": [],
                "proof_summary": {"levels": {"0": True}},
                "usd": {
                    "by_model": {
                        "unknown": {"calls": 3, "priced": False, "cost_usd": 0}
                    }
                },
            },
        )
        info = project(store, "r")["insights"]
        assert info["health"]["providers"][0]["breaker"] == "open"
        assert info["quality"]["score"] is info["quality"]["passed"] is None
        assert info["quality"]["levels"] == [None] * 5
        assert not info["usage"]["partial"]
        assert info["usage"]["cost_usd"] is info["usage"]["estimated"] is None
        assert info["usage"]["models"]["items"][0]["cost_usd"] is None
    finally:
        store.close()


def test_insight_limits_keep_totals_and_omit_invalid_evidence(tmp_path):
    from lasr.dashboard_insights import AUDIT_LIMIT, EVIDENCE_LIMIT, GROUP_LIMIT

    store = EventStore(tmp_path / "bounds.db")
    try:
        for _ in range(AUDIT_LIMIT + 3):
            store.append("gate.decision", {"run_id": "r", "disposition": "private"})
        store.append(
            "hunt.delivery",
            {
                "run_id": "r",
                "delivery": {
                    "evidence_index": [None, {"sha256": "private"}]
                    + [
                        dict(sha256=f"{i:064x}", exists=False)
                        for i in range(EVIDENCE_LIMIT + 1)
                    ]
                },
            },
        )
        store.append(
            "hunt.summary",
            {
                "run_id": "r",
                "status": "finished",
                "usd": {
                    "by_role": {
                        f"role-{i}": {"calls": i} for i in range(GROUP_LIMIT + 1)
                    }
                },
            },
        )
        info = project(store, "r")["insights"]
        assert "private" not in json.dumps(info)
        assert info["audit"]["totals"]["policy"] == AUDIT_LIMIT + 3
        assert len(info["audit"]["items"]) == AUDIT_LIMIT
        assert info["audit"]["items"][0]["seq"] == AUDIT_LIMIT + 3
        assert info["evidence"]["missing"] == EVIDENCE_LIMIT + 1
        assert len(info["evidence"]["items"]) == EVIDENCE_LIMIT
        assert info["evidence"]["invalid"] == 2
        assert len(info["usage"]["roles"]["items"]) == GROUP_LIMIT
        assert info["usage"]["roles"]["items"][0]["calls"] == GROUP_LIMIT
    finally:
        store.close()

def test_workspace_api_exposes_live_control_queues_and_decisions(tmp_path):
    path = tmp_path / "review.db"
    seed_review(path)
    server = DashboardServer(path, run_id="review-current", port=0).start()
    try:
        base = server.base_url
        server.control.approvals.request({
            "request_id": "req-ws",
            "tool": "write_file",
            "risk_level": "medium",
            "arguments": {"path": "a.txt", "password": "hunter2-secret"},
            "private_debug": "must-not-leak",
        })
        queued = server.control.steering.submit(
            "message", "x" * 900, by="tester")
        status, data = _get_json(base + "/api/workspace")
        assert status == 200
        assert data["read_only"] is False
        controls = data["controls"]
        assert controls["available"] is True
        approval = controls["approvals"]["pending"][0]
        assert approval["request_id"] == "req-ws"
        assert approval["tool"] == "write_file"
        assert approval["risk_level"] == "medium"
        assert len(approval["arguments"]) <= 1200
        assert "[REDACTED]" in approval["arguments"]
        assert "hunter2-secret" not in json.dumps(controls)
        assert "must-not-leak" not in json.dumps(controls)
        steering = controls["steering"]["pending"][0]
        assert steering["id"] == queued["id"]
        assert steering["command"] == "message" and steering["by"] == "tester"
        assert len(steering["text"]) == 500
        assert data["capabilities"]["steering"] == "control_queue"
        assert data["capabilities"]["approvals"] == "control_queue"

        status, decided = _post_json(
            base + "/api/approvals/req-ws",
            {"approved": True, "reason": "workspace click"})
        assert status == 200 and decided["decision"]["approved"] is True
        assert server.control.approvals.pending() == []
        store = EventStore(path)
        try:
            store.append("gate.approval_decision", {
                "run_id": "review-current", "request_id": "req-ws",
                "tool": "write_file", "approved": True,
                "approver": "operator", "reason": "workspace click"})
        finally:
            store.close()
        status, data = _get_json(base + "/api/workspace")
        assert data["controls"]["approvals"]["pending"] == []
        recent = data["controls"]["approvals"]["recent"][-1]
        assert set(recent) == {"seq", "tool", "approved", "created_at"}
        assert recent["approved"] is True
        assert recent["tool"] == "write_file"
        assert recent["created_at"]

        server.control.approvals.request({
            "request_id": "req-deny", "tool": "shell",
            "risk_level": "high", "arguments": {"command": "id"}})
        status, denied = _post_json(
            base + "/api/approvals/req-deny", {"approved": False})
        assert status == 200 and denied["decision"]["approved"] is False
        assert server.control.approvals.pending() == []

        status, pause = _post_json(base + "/api/steer", {"command": "pause"})
        assert status == 200 and pause["queued"] is True
        assert [item["command"] for item in server.control.steering.pending()] == [
            "message", "pause"]
        status, data = _get_json(base + "/api/workspace")
        assert [
            item["command"] for item in data["controls"]["steering"]["pending"]
        ] == ["message", "pause"]
        status, bad = _post_json(base + "/api/steer", {"command": "bogus"})
        assert status == 400 and "error" in bad
        status, missing = _post_json(
            base + "/api/approvals/missing", {"approved": False})
        assert status == 404 and "error" in missing
        # Reading the workspace snapshot does not consume queue files.
        assert len(server.control.steering.pending()) == 2
    finally:
        server.close()

def test_workspace_control_projection_is_bounded_and_omits_internal_fields(tmp_path):
    from lasr.dashboard import ControlPlane
    from lasr.dashboard_view import CONTROL_LIMIT

    store = EventStore(tmp_path / "controls.db")
    control = ControlPlane(store.path)
    try:
        for i in range(CONTROL_LIMIT + 4):
            control.approvals.request({
                "request_id": f"req-{i:02d}", "tool": "shell",
                "risk_level": "high", "arguments": {"command": "echo hi"},
                "internal_note": "private-internal-value"})
            control.steering.submit("message", f"queued note {i}")
        control.steering.submit("pause", metadata={"internal": "private-steer-value"})
        events = store.list_events(limit=1000)
        snapshot = build_snapshot(store, control=control, events=events)
        data = project_workspace(events, snapshot)
        controls = data["controls"]
        assert len(controls["approvals"]["pending"]) == CONTROL_LIMIT
        assert controls["approvals"]["pending_total"] == CONTROL_LIMIT + 4
        assert len(controls["steering"]["pending"]) == CONTROL_LIMIT
        assert controls["steering"]["pending_total"] == CONTROL_LIMIT + 5
        assert set(controls["approvals"]["pending"][0]) == {
            "request_id", "tool", "risk_level", "arguments", "created_at"}
        assert set(controls["steering"]["pending"][0]) == {
            "id", "command", "text", "by", "created_at"}
        assert "private-internal-value" not in json.dumps(data)
        assert "private-steer-value" not in json.dumps(data)
    finally:
        store.close()
