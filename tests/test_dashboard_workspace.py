import json
import urllib.error
import urllib.request

import pytest

from lasr.dashboard import DashboardServer, build_snapshot
from lasr.dashboard_view import ACTIVITY_LIMIT, agent_catalog, project_workspace
from lasr.skills import SpecialistRegistry
from lasr.store import EventStore
from dashboard_fixtures import seed_workspace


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
        assert current["read_only"] is True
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


def test_workspace_routes_assets_csp_and_read_only_selection(tmp_path):
    path = tmp_path / "review.db"
    seed_workspace(path)
    server = DashboardServer(path, run_id="review-current", port=0).start()
    try:
        for route, content_type in [
            ("/", "text/html"),
            ("/assets/workspace.css", "text/css"),
            ("/assets/workspace.mjs", "text/javascript"),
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
            assert json.load(response)["run_id"] == "review-previous"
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
