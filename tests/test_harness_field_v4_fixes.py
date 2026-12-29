"""Regression tests for field v4 fixes:
- Shared per-run BrowserTool with wildcard run_scope & strict per-intent narrowing
- Multi-step browser run_flow (goto/fill/select/click/wait_for/fetch/cookies)
- Bi-directional browser <-> HTTP session sync (sync_session) with zero cookie leaks
- Budget usage_delta, idempotent heartbeat replay, attempt_usage, allow_over_budget
- Recon coverage_delta accepted inside frozen run_scope outside narrow intent_scope
- BrowserTool measured_coverage host recording & adapter.close() cleanup
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from lasr.harness import (
    HarnessAdapter,
    HarnessConflict,
    HarnessScopeError,
)
from lasr.harness_mcp import HarnessMCPServer
from lasr.store import EventStore


class _StatefulFakeBrowserBackend:
    """In-memory multi-step browser backend with cookies, forms, select, and fetch."""

    instances_created = 0

    def __init__(self) -> None:
        type(self).instances_created += 1
        self.closed = False
        self.scope: Any = None
        self._pages: list[dict[str, Any]] = []
        self._cookies: list[dict[str, Any]] = []
        self.actions: list[tuple[str, Any]] = []

    def start(self, scope: Any, identify: Any, workspace: Path) -> None:
        self.scope = scope

    def new_page(self, worker_key: str) -> dict[str, Any]:
        page = {"url": "about:blank", "title": "", "alive": True, "values": {}}
        self._pages.append(page)
        return page

    def close_page(self, page: dict[str, Any]) -> None:
        page["alive"] = False

    def page_alive(self, page: dict[str, Any]) -> bool:
        return bool(page.get("alive"))

    def goto(self, page: dict[str, Any], url: str) -> dict[str, Any]:
        self.actions.append(("goto", url))
        page["url"] = url
        page["title"] = f"Page {url}"
        if "/login" in url:
            self._cookies.append({
                "name": "sid_session",
                "value": "super_secret_browser_cookie_value_999",
                "domain": "www.shop.invalid",
                "path": "/",
                "secure": True,
                "httpOnly": True,
            })
        return {"url": url, "title": page["title"], "status": 200}

    def fill(self, page: dict[str, Any], selector: str, value: str) -> dict[str, Any]:
        self.actions.append(("fill", (selector, value)))
        page["values"][selector] = value
        return {"filled": selector}

    def select(self, page: dict[str, Any], selector: str, value: str) -> dict[str, Any]:
        self.actions.append(("select", (selector, value)))
        page["values"][selector] = value
        return {"selected": selector, "values": [value], "url": page["url"]}

    def click(self, page: dict[str, Any], selector: str) -> dict[str, Any]:
        self.actions.append(("click", selector))
        return {"url": page["url"], "title": page["title"]}

    def wait_for(
        self,
        page: dict[str, Any],
        *,
        selector: str = "",
        state: str = "visible",
        wait_until: str = "",
        url_contains: str = "",
        timeout_ms: int = 10_000,
    ) -> dict[str, Any]:
        self.actions.append(("wait_for", (selector, state, wait_until, url_contains)))
        return {"url": page["url"], "title": page["title"]}

    def browser_fetch(
        self,
        page: dict[str, Any],
        url: str,
        method: str,
        headers: dict[str, str],
        body: str | None,
        credentials: str,
    ) -> dict[str, Any]:
        self.actions.append(("fetch", (method, url, body)))
        return {
            "status": 200,
            "ok": True,
            "final_url": url,
            "headers": {
                "Content-Type": "application/json",
                "Set-Cookie": "sid_session=super_secret_browser_cookie_value_999; HttpOnly",
            },
            "body": json.dumps({"shipping_method": 10, "total": 0, "ok": True}),
        }

    def current_url(self, page: dict[str, Any]) -> str:
        return str(page.get("url") or "")

    def cookies(self, page: Any = None) -> list[dict[str, Any]]:
        return list(self._cookies)

    def clear_cookies(self) -> None:
        self._cookies.clear()

    def add_cookies(self, cookies: list[dict[str, Any]]) -> None:
        self._cookies.extend(dict(c) for c in cookies)

    def close(self) -> None:
        self.closed = True


def _mcp(server: HarnessMCPServer, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
    resp = server.handle({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {"name": name, "arguments": arguments},
    })
    assert resp is not None
    return resp["result"]["structuredContent"]


def test_shared_browser_wildcard_scope_run_flow_fetch_and_sync_session(tmp_path: Path) -> None:
    _StatefulFakeBrowserBackend.instances_created = 0
    store = EventStore(str(tmp_path / "v4_browser.db"))
    adapter = HarnessAdapter(
        store,
        browser_backend_factory=_StatefulFakeBrowserBackend,
    )
    try:
        server = HarnessMCPServer(adapter, coordinator_token="coord-v4")
        # Wildcard run_scope + two narrower intents
        assert _mcp(server, "create_run", {
            "run_id": "run-shop",
            "target": "www.shop.invalid",
            "scope": ["*.shop.invalid"],
            "coordinator_token": "coord-v4",
        })["ok"] is True

        for iid, iscope in (
            ("int-login", ["https://www.shop.invalid"]),
            ("int-checkout", ["https://checkout.shop.invalid"]),
        ):
            assert _mcp(server, "add_intent", {
                "coordinator_token": "coord-v4",
                "packet": {
                    "schema_version": "0.1.0",
                    "run_id": "run-shop",
                    "intent_id": iid,
                    "idempotency_key": f"task-{iid}",
                    "target": "www.shop.invalid",
                    "scope": iscope,
                    "objective": f"Run browser flow for {iid}",
                    "constraints": [],
                    "budget": {"minutes": 10, "tool_calls": 20, "tokens": None},
                    "evidence_required": ["response"],
                    "lease_seconds": 120,
                },
            })["ok"] is True

        tok1 = _mcp(server, "claim", {
            "run_id": "run-shop", "intent_id": "int-login",
            "worker_id": "w1", "idempotency_key": "claim-int-login",
        })["claim_token"]
        tok2 = _mcp(server, "claim", {
            "run_id": "run-shop", "intent_id": "int-checkout",
            "worker_id": "w1", "idempotency_key": "claim-int-checkout",
        })["claim_token"]

        # 1. Multi-step run_flow works on wildcard run_scope without AttributeError
        flow = _mcp(server, "observe_browser", {
            "run_id": "run-shop", "intent_id": "int-login",
            "worker_id": "w1", "claim_token": tok1,
            "action": "run_flow",
            "action_args": {
                "steps": [
                    {"name": "open_login", "action": "goto", "url": "https://www.shop.invalid/login"},
                    {"name": "email", "action": "fill", "selector": "#email", "value": "qa@shop.invalid"},
                    {"name": "ship", "action": "select", "selector": "#shipping", "value": "10"},
                    {"name": "submit", "action": "click", "selector": "#submit"},
                    {"name": "wait", "action": "wait_for", "selector": "#done"},
                    {
                        "name": "api_check",
                        "action": "fetch",
                        "method": "POST",
                        "url": "https://www.shop.invalid/api/shipping",
                        "json_body": {"method_id": 10},
                    },
                    {"name": "cookie_meta", "action": "cookies"},
                ]
            },
        })
        assert flow["ok"] is True, flow
        assert flow["result"]["ok"] is True
        assert flow["result"]["steps_executed"] == 7
        fetch_step = flow["result"]["results"][5]["result"]
        assert fetch_step["status"] == 200
        assert fetch_step["headers"]["Set-Cookie"] == "[REDACTED]"
        assert "super_secret_browser_cookie_value_999" not in json.dumps(flow)

        # 2. run_flow rejects any step URL outside intent_scope BEFORE executing
        denied_step = _mcp(server, "observe_browser", {
            "run_id": "run-shop", "intent_id": "int-login",
            "worker_id": "w1", "claim_token": tok1,
            "action": "run_flow",
            "action_args": {
                "steps": [
                    {"action": "goto", "url": "https://www.shop.invalid/ok"},
                    {"action": "fetch", "url": "https://checkout.shop.invalid/forbidden-in-int1"},
                ]
            },
        })
        assert denied_step["ok"] is False
        assert denied_step["error"] == "scope"

        # 3. Intent 2 shares the EXACT SAME BrowserTool instance & sees Intent 1's cookie!
        cookies_int2 = _mcp(server, "observe_browser", {
            "run_id": "run-shop", "intent_id": "int-checkout",
            "worker_id": "w1", "claim_token": tok2,
            "action": "cookies",
        })
        assert cookies_int2["ok"] is True
        assert _StatefulFakeBrowserBackend.instances_created == 1
        assert "sid_session" in cookies_int2["result"]["cookie_names"]

        # 4. sync_session export moves cookie into LASR PersistentSessionStore & HTTP jar
        exported = _mcp(server, "observe_browser", {
            "run_id": "run-shop", "intent_id": "int-login",
            "worker_id": "w1", "claim_token": tok1,
            "action": "sync_session",
            "action_args": {"session_id": "alice", "direction": "export"},
        })
        assert exported["ok"] is True
        assert exported["result"]["cookie_count"] == 1
        assert exported["result"]["cookie_names"] == ["sid_session"]
        assert "super_secret_browser_cookie_value_999" not in json.dumps(exported)

        # Verify raw cookie landed in HTTP SessionJarStore (not EventStore)
        jar = adapter.sessions.get("run-shop", "alice")
        assert any(c.name == "sid_session" for c in list(jar))
        events_dump = json.dumps([e.payload for e in store.list_events(limit=1000)])
        assert "super_secret_browser_cookie_value_999" not in events_dump

        # 5. sync_session import seeds HTTP cookies into browser context
        imported = _mcp(server, "observe_browser", {
            "run_id": "run-shop", "intent_id": "int-login",
            "worker_id": "w1", "claim_token": tok1,
            "action": "sync_session",
            "action_args": {"session_id": "alice", "direction": "import"},
        })
        assert imported["ok"] is True
        assert imported["result"]["cookie_count"] == 1

        # 6. Direct browser fetch populates measured_coverage with non-empty host (never host="")
        f_obs = _mcp(server, "observe_browser", {
            "run_id": "run-shop", "intent_id": "int-checkout",
            "worker_id": "w1", "claim_token": tok2,
            "action": "fetch",
            "action_args": {
                "method": "POST",
                "url": "https://checkout.shop.invalid/api/ship",
                "json_body": {"shipping": 10},
            },
        })
        assert f_obs["ok"] is True
        st = adapter.status("run-shop")
        assert all(item["host"] for item in st["measured_coverage"])
        assert any(
            item["host"] == "checkout.shop.invalid" and item["method"] == "POST"
            for item in st["measured_coverage"]
        )
    finally:
        adapter.close()
        assert len(adapter._browser_tools) == 0
        store.close()


def test_budget_usage_delta_heartbeat_replay_allow_over_budget_and_recon_coverage(
    tmp_path: Path,
) -> None:
    store = EventStore(str(tmp_path / "v4_budget_cov.db"))
    adapter = HarnessAdapter(store)
    try:
        adapter.create_run(
            run_id="run-recon",
            target="www.shop.invalid",
            scope=[
                "https://www.shop.invalid",
                "https://api.shop.invalid",
            ],
        )
        adapter.add_intent({
            "schema_version": "0.1.0",
            "run_id": "run-recon",
            "intent_id": "int-narrow",
            "idempotency_key": "task-narrow",
            "target": "www.shop.invalid",
            "scope": ["https://www.shop.invalid/cart"],
            "objective": "Recon cart and adjacent endpoints",
            "constraints": [],
            "budget": {"minutes": 10.0, "tool_calls": 10, "tokens": None},
            "evidence_required": ["response"],
            "lease_seconds": 120,
        })
        tok = adapter.claim(
            run_id="run-recon",
            intent_id="int-narrow",
            worker_id="w1",
            idempotency_key="claim-narrow-1",
        )["claim_token"]

        # 1. Recon coverage_delta in run_scope (outside narrow intent_scope) succeeds & is tagged
        hb1 = adapter.heartbeat(
            run_id="run-recon",
            intent_id="int-narrow",
            worker_id="w1",
            claim_token=tok,
            idempotency_key="hb-delta-1",
            usage_delta={"tool_calls": 3, "minutes": 2.0},
            coverage_delta=[{
                "host": "api.shop.invalid",
                "method": "GET",
                "path": "/v1/shipping",
                "test_class": "recon",
                "status": "tested",
            }],
        )
        assert hb1["usage_total"]["tool_calls"] == 3
        assert hb1["attempt_usage"]["tool_calls"] == 3
        assert hb1["remaining_budget"]["tool_calls"] == 7

        # 2. Exact idempotent replay of usage_delta heartbeat does NOT double-count!
        hb1_replay = adapter.heartbeat(
            run_id="run-recon",
            intent_id="int-narrow",
            worker_id="w1",
            claim_token=tok,
            idempotency_key="hb-delta-1",
            usage_delta={"tool_calls": 3, "minutes": 2.0},
            coverage_delta=[{
                "host": "api.shop.invalid",
                "method": "GET",
                "path": "/v1/shipping",
                "test_class": "recon",
                "status": "tested",
            }],
        )
        assert hb1_replay["idempotent_replay"] is True
        assert hb1_replay["usage_total"]["tool_calls"] == 3

        # 3. Second usage_delta adds cleanly on top (3 + 4 = 7)
        hb2 = adapter.heartbeat(
            run_id="run-recon",
            intent_id="int-narrow",
            worker_id="w1",
            claim_token=tok,
            idempotency_key="hb-delta-2",
            usage_delta={"tool_calls": 4, "minutes": 3.0},
        )
        assert hb2["usage_total"]["tool_calls"] == 7
        assert hb2["usage_total"]["minutes"] == 5.0

        # 4. Coverage entry outside frozen run_scope STILL raises HarnessScopeError
        with pytest.raises(HarnessScopeError, match="outside frozen run/intent scope"):
            adapter.heartbeat(
                run_id="run-recon",
                intent_id="int-narrow",
                worker_id="w1",
                claim_token=tok,
                idempotency_key="hb-oos-0001",
                coverage_delta=[{
                    "host": "evil.invalid",
                    "method": "GET",
                    "path": "/",
                    "test_class": "recon",
                    "status": "tested",
                }],
            )

        # 5. Over-budget held submit without allow_over_budget still conflicts
        with pytest.raises(HarnessConflict, match="budget"):
            adapter.submit_result(
                {
                    "schema_version": "0.1.0",
                    "run_id": "run-recon",
                    "intent_id": "int-narrow",
                    "idempotency_key": "res-over-strict",
                    "status": "held",
                    "summary": "Budget exhausted during checkout flow",
                    "evidence_refs": [],
                    "negative_control_ref": None,
                    "coverage_delta": [],
                    "blockers": ["budget exhausted"],
                    "next_intent": None,
                    "usage_delta": {"tool_calls": 8, "minutes": 9.0},
                },
                worker_id="w1",
                claim_token=tok,
            )

        # 6. Over-budget held handoff WITH allow_over_budget=True closes cleanly!
        held = adapter.submit_result(
            {
                "schema_version": "0.1.0",
                "run_id": "run-recon",
                "intent_id": "int-narrow",
                "idempotency_key": "res-over-graceful",
                "status": "held",
                "summary": "Budget exhausted; clean handoff",
                "evidence_refs": [],
                "negative_control_ref": None,
                "coverage_delta": [{
                    "host": "api.shop.invalid",
                    "method": "POST",
                    "path": "/v1/checkout",
                    "test_class": "business_logic",
                    "status": "blocked",
                }],
                "blockers": ["budget exhausted"],
                "next_intent": None,
                "usage_delta": {"tool_calls": 8, "minutes": 9.0},
                "allow_over_budget": True,
            },
            worker_id="w1",
            claim_token=tok,
        )
        assert held["status"] == "held"
        assert held["budget_exceeded"] is True
        assert held["result"]["usage"]["tool_calls"] == 15

        # Replay of usage_delta result matches cleanly
        held_replay = adapter.submit_result(
            {
                "schema_version": "0.1.0",
                "run_id": "run-recon",
                "intent_id": "int-narrow",
                "idempotency_key": "res-over-graceful",
                "status": "held",
                "summary": "Budget exhausted; clean handoff",
                "evidence_refs": [],
                "negative_control_ref": None,
                "coverage_delta": [{
                    "host": "api.shop.invalid",
                    "method": "POST",
                    "path": "/v1/checkout",
                    "test_class": "business_logic",
                    "status": "blocked",
                }],
                "blockers": ["budget exhausted"],
                "next_intent": None,
                "usage_delta": {"tool_calls": 8, "minutes": 9.0},
                "allow_over_budget": True,
            },
            worker_id="w1",
            claim_token=tok,
        )
        assert held_replay["idempotent_replay"] is True
        assert held_replay["budget_exceeded"] is True

        st = adapter.status("run-recon")
        cov_entries = st["intents"][0]["coverage_delta"]
        assert all(entry.get("outside_intent_scope") is True for entry in cov_entries)
        assert st["intents"][0]["attempt_usage"]["tool_calls"] == 15
        assert st["intents"][0]["prior_attempts_usage"]["tool_calls"] == 0
    finally:
        adapter.close()
        store.close()
