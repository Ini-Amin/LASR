"""Tests for the full-arsenal pass: multi-vendor captcha detection, per-actor
browser profiles/clearance cookies, traversal-test opt-in, idempotency='auto'
and MCP payload-crafting tools exposed to every toolset.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from lasr.captcha import detect_from_html
from lasr.harness import (
    HarnessAdapter,
    HarnessScopeError,
    _normalize_scope_path,
    _parse_scope_entry,
)
from lasr.harness_mcp import TOOLSET_PROFILES, HarnessMCPServer
from lasr.harness_observation import url_within_scope
from lasr.store import EventStore
from lasr.url_policy import parse_strict_url


class _StubBrowserBackend:
    def __init__(self) -> None:
        self.visited: list[str] = []
        self._current = "about:blank"
        self.added: list[tuple[str, str]] = []

    def start(self, scope: Any, identify: Any, workspace: Any = None) -> None:
        return None

    def new_page(self, worker_key: str, actor: str = "default") -> dict[str, Any]:
        return {"worker": worker_key, "actor": actor}

    def close_page(self, page: Any) -> None:
        return None

    def page_alive(self, page: Any) -> bool:
        return True

    def goto(self, page: Any, url: str, **_kwargs: Any) -> dict[str, Any]:
        self.visited.append(url)
        self._current = url
        return {"url": url, "status": 200, "title": "Loaded"}

    def eval(self, page: Any, js: str) -> Any:
        return {"page": js[:20]}

    def current_url(self, page: Any) -> str:
        return self._current

    def title(self, page: Any) -> str:
        return "Loaded"

    def drain_network(self, page: Any = None) -> list[dict[str, Any]]:
        return []

    def drain_page_events(self, page: Any = None) -> list[dict[str, Any]]:
        return []

    def add_cookies(self, cookies: list[dict[str, Any]], actor: str | None = None) -> None:
        for c in cookies or []:
            self.added.append((str(actor or "default"), str(c.get("name") or "")))

    def clear_cookies(self, actor: str | None = None) -> None:
        return None

    def close(self) -> None:
        return None


def _mcp(server: HarnessMCPServer, name: str, arguments: dict[str, Any], rid: int = 1) -> dict[str, Any]:
    resp = server.handle({
        "jsonrpc": "2.0", "id": rid, "method": "tools/call",
        "params": {"name": name, "arguments": arguments},
    })
    assert resp is not None
    return resp["result"]["structuredContent"]


# -- captcha vendor detection ---------------------------------------------------


def test_detects_turnstile_hcaptcha_datadome_awswaf() -> None:
    turnstile = (
        '<div class="cf-turnstile" data-sitekey="0x4AAAAAAabcdefghijklmnop"></div>'
        '<script src="https://challenges.cloudflare.com/turnstile/v0/api.js"></script>'
    )
    res = detect_from_html(turnstile)
    assert res["found"] is True
    assert res["vendor"] == "turnstile"
    assert [v["vendor"] for v in res["vendors"]] == ["turnstile"]

    hcaptcha = (
        '<div class="h-captcha" data-sitekey="10000000-ffff-ffff-ffff-000000000001">'
        '</div><script src="https://js.hcaptcha.com/1/api.js"></script>'
    )
    res2 = detect_from_html(hcaptcha)
    assert res2["vendor"] == "hcaptcha"
    assert "hcaptcha" in [v["vendor"] for v in res2["vendors"]]

    datadome = (
        '<script src="https://geo.captcha-delivery.com/captcha/?initialCid=x"></script>'
    )
    res3 = detect_from_html(datadome)
    assert res3["vendor"] == "datadome"

    awswaf = (
        '<button id="amzn-captcha-verify-button">Begin</button>'
        '<script src="https://abc123.token.awswaf.com/abc/challenge.js"></script>'
    )
    res4 = detect_from_html(awswaf)
    assert res4["vendor"] == "awswaf"

    # recaptcha stays the primary vendor when present alongside others
    both = (
        '<div class="g-recaptcha" data-sitekey="6LcExampleSiteKey_abcdefghijklmnop"></div>'
        '<script src="https://challenges.cloudflare.com/turnstile/v0/api.js"></script>'
    )
    res5 = detect_from_html(both)
    assert res5["vendor"] == "recaptcha"
    assert {v["vendor"] for v in res5["vendors"]} == {"recaptcha", "turnstile"}


# -- MCP payload crafting plus knowledge in every toolset --------------------


def test_payload_tools_exist_in_every_toolset() -> None:
    for profile, names in TOOLSET_PROFILES.items():
        assert "payload_lookup" in names, profile
        assert "compose_payload" in names, profile
        assert "research_knowledge" in names, profile
        assert "exploit_payloads" in names, profile


def test_payload_tools_work_on_bound_worker_server(tmp_path: Path) -> None:
    store = EventStore(tmp_path / "lasr.db")
    adapter = HarnessAdapter(store)
    try:
        adapter.create_run(run_id="run-1", target="https://app.example.test",
                           scope=["app.example.test"])
        adapter.add_intent({
            "schema_version": "0.1.0", "run_id": "run-1", "intent_id": "intent-1",
            "idempotency_key": "task-v079-1", "target": "https://app.example.test",
            "scope": ["app.example.test"], "objective": "payload tools",
            "constraints": [], "budget": {"tool_calls": 10, "minutes": 5},
            "evidence_required": ["response"], "lease_seconds": 60,
        })
        server = HarnessMCPServer(adapter, coordinator_token="tok",
                                  bound_run="run-1", bound_worker="w1")
        look = _mcp(server, "payload_lookup", {
            "bug_class": "xss", "context": "reflected in attribute",
            "waf": "cloudflare", "limit": 3})
        assert look["ok"] is True
        assert look["tool"] == "payload_lookup"
        assert look["count"] >= 1
        assert look["results"][0]["bug_class"] == "xss"

        comp = _mcp(server, "compose_payload", {
            "bug_class": "xss", "snippet": '<a href="X">',
            "char_left": '"', "char_right": '"'})
        assert comp["ok"] is True
        assert comp["count"] >= 1
        variants = comp["variants"]
        assert variants and variants[0].get("payload")

        know = _mcp(server, "research_knowledge", {"skill": "list"})
        assert know["ok"] is True
    finally:
        adapter.close()
        store.close()


# -- traversal-test opt-in ----------------------------------------------------


def test_allow_traversal_tests_flag_controls_dot_segment_paths(tmp_path: Path) -> None:
    store = EventStore(tmp_path / "lasr.db")
    adapter = HarnessAdapter(store)
    try:
        strict = adapter.create_run(
            run_id="strict", target="https://badger.example.test",
            scope=["badger.example.test"])
        assert "allow_traversal_tests" not in strict
        allowed = adapter.create_run(
            run_id="trav", target="https://badger.example.test",
            scope=["badger.example.test"], allow_traversal_tests=True)
        assert allowed["allow_traversal_tests"] is True

        parsed = parse_strict_url(
            "https://badger.example.test/file/..%2f..%2fconfig")
        assert not url_within_scope(
            parsed, strict["scope"], _parse_scope_entry, _normalize_scope_path)
        assert url_within_scope(
            parsed, allowed["scope"], _parse_scope_entry, _normalize_scope_path,
            allow_unusual_paths=True)

        # scope path confinement holds: a traversal resolving outside /file is rejected
        parsed2 = parse_strict_url(
            "https://badger.example.test/file/../../secret")
        scoped = ["badger.example.test/file"]
        assert not url_within_scope(
            parsed2, scoped, _parse_scope_entry, _normalize_scope_path,
            allow_unusual_paths=True)
        ok_path = parse_strict_url(
            "https://badger.example.test/file/a/..%2fb")
        assert url_within_scope(
            ok_path, scoped, _parse_scope_entry, _normalize_scope_path,
            allow_unusual_paths=True)
    finally:
        adapter.close()
        store.close()


# -- idempotency_key='auto' ---------------------------------------------------


def test_observe_browser_auto_idempotency_key_allows_repeat(tmp_path: Path) -> None:
    store = EventStore(tmp_path / "lasr.db")
    backend = _StubBrowserBackend()
    adapter = HarnessAdapter(store, browser_backend_factory=lambda: backend)
    try:
        created = adapter.create_run(
            run_id="run-a", target="https://app.example.test",
            scope=["app.example.test"], auto_claim_worker="w1")
        token = created["auto_claimed"]["claim_token"]
        r1 = adapter.observe_browser(
            run_id="run-a", intent_id="explore-1", worker_id="w1",
            claim_token=token,
            action="goto", action_args={"url": "https://app.example.test/one"},
            idempotency_key="auto")
        r2 = adapter.observe_browser(
            run_id="run-a", intent_id="explore-1", worker_id="w1",
            claim_token=token, action="goto",
            action_args={"url": "https://app.example.test/one"},
            idempotency_key="auto")
        assert r1["idempotency_key"] != r2["idempotency_key"]
    finally:
        adapter.close()
        store.close()


# -- arsenal usage is recorded and nudged ------------------------------------


def _arsenal_run(tmp_path: Path) -> tuple[EventStore, HarnessAdapter]:
    store = EventStore(tmp_path / "arsenal.db")
    adapter = HarnessAdapter(store)
    adapter.create_run(run_id="run-ar", target="https://app.example.test",
                       scope=["app.example.test"])
    adapter.add_intent({
        "schema_version": "0.1.0", "run_id": "run-ar", "intent_id": "xss-1",
        "idempotency_key": "task-xss-1", "target": "https://app.example.test",
        "scope": ["app.example.test"],
        "objective": "Verify reflected XSS on the search parameter",
        "constraints": [], "budget": {"tool_calls": 20, "minutes": 10},
        "evidence_required": ["response"], "lease_seconds": 120,
    })
    adapter.add_intent({
        "schema_version": "0.1.0", "run_id": "run-ar", "intent_id": "recon-1",
        "idempotency_key": "task-recon-1", "target": "https://app.example.test",
        "scope": ["app.example.test"],
        "objective": "Map the application surface",
        "constraints": [], "budget": {"tool_calls": 20, "minutes": 10},
        "evidence_required": ["response"], "lease_seconds": 120,
    })
    return store, adapter


def _close_intent(adapter: HarnessAdapter, intent_id: str, key: str) -> dict[str, Any]:
    claimed = adapter.claim(run_id="run-ar", intent_id=intent_id,
                            worker_id="w1", idempotency_key=f"claim-{key}")
    return adapter.complete_intent({
        "schema_version": "0.1.0", "run_id": "run-ar", "intent_id": intent_id,
        "idempotency_key": f"res-{key}", "status": "rejected",
        "summary": "no finding in this pass",
        "evidence_refs": [], "coverage_delta": [], "blockers": [],
        "usage": {"tool_calls": 3, "minutes": 1.0, "tokens": None},
    }, worker_id="w1", claim_token=claimed["claim_token"])


def test_active_probe_intent_without_arsenal_gets_warning(tmp_path: Path) -> None:
    store, adapter = _arsenal_run(tmp_path)
    try:
        closed = _close_intent(adapter, "xss-1", "xss-1")
        assert "arsenal_warning" in closed
        assert "payload_lookup" in closed["arsenal_warning"]
        # non active-probe intent (recon) gets no warning
        recon = _close_intent(adapter, "recon-1", "recon-1")
        assert "arsenal_warning" not in recon
    finally:
        adapter.close()
        store.close()


def test_payload_lookup_use_clears_warning_and_counts_in_plan_next(
    tmp_path: Path,
) -> None:
    store, adapter = _arsenal_run(tmp_path)
    try:
        server = HarnessMCPServer(adapter, coordinator_token="t",
                                  bound_run="run-ar")
        # 1) without arsenal use: warning present
        first = _close_intent(adapter, "xss-1", "xss-1")
        assert "arsenal_warning" in first

        # 2) record an arsenal call through MCP bound to this run
        looked = _mcp(server, "payload_lookup", {
            "bug_class": "xss",
            "context": "reflected in attribute value",
            "waf": "cloudflare"})
        assert looked["ok"] is True
        assert adapter._arsenal_used_tools("run-ar") == ["payload_lookup"]

        # purge the earlier result? No: add a new intent to observe the cleared warning
        adapter.add_intent({
            "schema_version": "0.1.0", "run_id": "run-ar", "intent_id": "xss-2",
            "idempotency_key": "task-xss-2", "target": "https://app.example.test",
            "scope": ["app.example.test"],
            "objective": "Verify SSRF on the url fetch parameter",
            "constraints": [], "budget": {"tool_calls": 20, "minutes": 10},
            "evidence_required": ["response"], "lease_seconds": 120,
        })
        second = _close_intent(adapter, "xss-2", "xss-2")
        assert "arsenal_warning" not in second

        plan = adapter.plan_next(run_id="run-ar", max_actions=3, max_packs=1)
        assert plan["payload_arsenal"]["used"] is True
        assert "payload_lookup" in plan["payload_arsenal"]["tools_used"]
    finally:
        adapter.close()
        store.close()


# -- scope-subdomain gap lint in plan_next ------------------------------------


def test_scope_subdomain_gaps_flags_observed_out_of_scope_subdomains(
    tmp_path: Path,
) -> None:
    from lasr.hunt_advisor import _scope_subdomain_gaps

    store = EventStore(tmp_path / "gap.db")
    try:
        store.append("browser.network", {
            "run_id": "run-g", "action": "goto", "count": 4,
            "records": [
                {"kind": "response", "url": "https://www.example.com/"},
                {"kind": "response", "url": "https://core.www.example.com/api/v2/users/current"},
                {"kind": "response", "url": "https://sse.www.example.com/events"},
                {"kind": "response", "url": "https://cdn.other.example/static.js"},
            ],
        })
        scope = ["www.example.com", "*.other.example"]
        gaps = _scope_subdomain_gaps(store, "run-g", scope)
        assert len(gaps) == 1
        gap = gaps[0]
        assert gap["scope_host"] == "www.example.com"
        assert gap["observed_hosts"] == [
            "core.www.example.com", "sse.www.example.com"]
        assert "--allow-subdomains" in gap["hint"]
        # no gaps reported when wildcard already covers the subdomains
        assert _scope_subdomain_gaps(store, "run-g", ["*.www.example.com"]) == []
    finally:
        store.close()


# -- non-reCAPTCHA mint redirects to solve action ------------------------------


class _TurnstileBackend(_StubBrowserBackend):
    def eval(self, page: Any, js: str) -> Any:
        if "outerHTML" in js:
            return (
                '<div class="cf-turnstile" data-sitekey="0x4AAAAAAabc"></div>'
                '<script src="https://challenges.cloudflare.com/turnstile/v0/api.js"></script>'
            )
        return ""


def test_captcha_mint_on_turnstile_page_returns_solve_action(tmp_path: Path) -> None:
    from lasr.browser import BrowserTool
    from lasr.tools_base import HuntScope

    store = EventStore(tmp_path / "mint.db")
    try:
        tool = BrowserTool(store=store, run_id="mint-test",
                           workspace=tmp_path / "ws",
                           scope=HuntScope.build("https://www.example.test"),
                           backend=_TurnstileBackend())
        try:
            res = tool.execute({
                "action": "captcha", "op": "mint",
                "url": "https://www.example.test/login"})
            assert res.get("minted") is False
            assert res.get("error") == "vendor_not_supported_for_mint"
            assert res.get("vendor") == "turnstile"
            assert res["solve_action"]["action"] == "solve"
            assert res["solve_action"]["action_args"]["vendor"] == "cloudflare"
            assert "solve" in res["message"]
        finally:
            tool.close()
    finally:
        store.close()


def test_mcp_observe_browser_description_mentions_solve() -> None:
    from lasr.harness_mcp import TOOLS

    tool = next(t for t in TOOLS if t["name"] == "observe_browser")
    assert "solve {" in tool["description"]
    assert "clearance" in tool["description"]


# -- host-agent prompt sync ---------------------------------------------------


def test_skills_sync_installs_and_refreshes_host_prompts(tmp_path: Path) -> None:
    from lasr.host_agents import host_prompt_status, sync_host_prompts

    home = tmp_path / "home"
    stale = home / ".agents" / "skills" / "lasr-hunter" / "SKILL.md"
    stale.parent.mkdir(parents=True)
    stale.write_text("old 52 tools, no payload guidance\n", encoding="utf-8")
    status = host_prompt_status(home)
    ag = next(s for s in status if s["prompt"] == "antigravity/SKILL.md")
    assert ag["exists"] is True and ag["up_to_date"] is False

    res = sync_host_prompts(home)
    actions = {r["prompt"]: r["action"] for r in res["results"]}
    assert actions["antigravity/SKILL.md"] == "updated"
    assert actions["claude_code/lasr-hunter.md"] == "installed"
    assert res["changed"] == 4
    assert "payload_lookup" in stale.read_text(encoding="utf-8")

    res2 = sync_host_prompts(home)
    assert res2["changed"] == 0
    assert {r["action"] for r in res2["results"]} == {"unchanged"}

    home2 = tmp_path / "home2"
    res3 = sync_host_prompts(home2, dry_run=True)
    assert all(r["action"].startswith("would_") for r in res3["results"])
    assert not (home2 / ".agents" / "skills" / "lasr-hunter" / "SKILL.md").exists()


def test_skills_sync_cli(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                         capsys: pytest.CaptureFixture[str]) -> None:
    import sys

    from lasr import cli

    home = tmp_path / "home"
    monkeypatch.setattr(sys, "argv", [
        "lasr", "skills", "sync", "--home", str(home),
        "--existing-only", "--json"])
    cli.main()
    res = json.loads(capsys.readouterr().out)
    assert res["changed"] == 0
    assert {r["action"] for r in res["results"]} == {"skipped_absent"}

    monkeypatch.setattr(sys, "argv", [
        "lasr", "skills", "sync", "--home", str(home), "--json"])
    cli.main()
    res2 = json.loads(capsys.readouterr().out)
    assert res2["changed"] == 4
    assert (home / ".agents" / "skills" / "lasr-hunter" / "SKILL.md").is_file()


def test_doctor_flags_stale_hunter_skill(tmp_path: Path,
                                         monkeypatch: pytest.MonkeyPatch) -> None:
    from lasr.cli_ux import collect_doctor_report

    home = tmp_path / "home"
    stale = home / ".agents" / "skills" / "lasr-hunter" / "SKILL.md"
    stale.parent.mkdir(parents=True)
    stale.write_text("52 tools total, no payload guidance\n", encoding="utf-8")
    monkeypatch.setenv("HOME", str(home))
    report = collect_doctor_report()
    by_id = {c["id"]: c for c in report["checks"]}
    assert by_id["hunter_skill"]["status"] == "warn"
    assert "lasr skills sync" in by_id["hunter_skill"]["detail"]


# -- per-actor clearance cookies ---------------------------------------------


def test_clearance_cookies_are_scoped_per_actor(tmp_path: Path) -> None:
    from lasr.browser import BrowserTool
    from lasr.tools_base import HuntScope

    store = EventStore(tmp_path / "clear.db")
    try:
        tool = BrowserTool(store=store, run_id="clear",
                           workspace=tmp_path / "ws",
                           scope=HuntScope.build("https://www.example.test"),
                           backend=_StubBrowserBackend())
        try:
            n = tool._seed_actor_clearance_cookies(
                [{"name": "cf_clearance", "value": "v", "domain": ".www.example.test"}],
                "alice")
            assert n == 1
            assert "cf_clearance" in [c["name"] for c in tool._captcha_clearance_cookies["alice"]]
            assert "bob" not in tool._captcha_clearance_cookies
        finally:
            tool.close()
    finally:
        store.close()
