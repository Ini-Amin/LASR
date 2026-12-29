"""Overpower features: payload cards, composer, research tools, escalation,
prompt injection, and benchmark outcome storage."""
from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from lasr.escalation import (ESCALATION_REMEDIES, EscalationTracker,
                             is_challenge_response, looks_like_payload)
from lasr.llm import ScriptedProvider, text_response, tool_call_response
from lasr.payloads import (PayloadOutcomeStore, bug_class_map,
                           compose_payloads, load_payload_cards,
                           lookup_payloads, render_payload_block,
                           select_payload_cards)
from lasr.store import EventStore
from lasr.team import TeamEngine
from lasr.tools import HuntScope, ToolExecutor
from lasr.tools_base import BROWSER_SCHEMA, TOOL_SCHEMAS, worker_tool_schemas


@pytest.fixture()
def lab():
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            if self.path.startswith("/blocked"):
                body = b"<html><title>Just a moment...</title>cf-chl</html>"
                self.send_response(403)
                self.send_header("Server", "cloudflare")
            elif self.path.startswith("/xss"):
                body = f"reflected={self.path}".encode()
                self.send_response(200)
            else:
                body = b"ok"
                self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_address[1]}"
    server.shutdown()
    server.server_close()


def _executor(tmp_path: Path, base: str, **overrides) -> ToolExecutor:
    store = EventStore(tmp_path / "lasr.db")
    return ToolExecutor(
        store=store, run_id="overpower-test",
        workspace=tmp_path / "ws", scope=HuntScope.build(base),
        **overrides)


# -- payload library -------------------------------------------------------

def test_payload_cards_load_and_lookup_filters():
    cards = load_payload_cards()
    assert len(cards) == 138
    assert {card["bug_class"] for card in cards} == {
        "auth", "cmd_injection", "crlf", "graphql", "idor", "lfi", "nosql",
        "open_redirect", "sqli", "ssrf", "ssti", "upload", "xss", "xxe",
        "prototype_pollution"}
    xss = lookup_payloads(bug_class="xss", context="html attribute double quote",
                          tech="html", limit=3)
    assert xss
    assert all(item["bug_class"] == "xss" for item in xss)
    assert any("attribute" in item["context"].lower() for item in xss)
    cf = lookup_payloads(bug_class="xss", waf="cloudflare", limit=5)
    assert cf and any(item["waf"] == "cloudflare" for item in cf)
    assert lookup_payloads(bug_class="nope", limit=3) == []


def test_compose_payloads_returns_ordered_five_variants_for_context():
    variants = compose_payloads(
        snippet='<input value="REFLECT">', char_left='"', char_right='"',
        encoding="url", waf="cloudflare", bug_class="xss")
    assert 3 <= len(variants) <= 5
    kinds = [item["variant"] for item in variants]
    assert kinds[:4] == ["minimal", "encoded", "case", "token-split"]
    assert [item["test_order"] for item in variants] == list(
        range(1, len(variants) + 1))
    assert all(item["payload"] for item in variants)
    minimal = variants[0]["payload"]
    assert minimal.startswith('"') or minimal.startswith("'") or "<" in minimal
    assert "%" in variants[1]["payload"]
    assert any(ch.isupper() for ch in variants[2]["payload"])
    assert variants[3]["payload"] != variants[0]["payload"]


def test_compose_payloads_for_sqli_and_plain_context():
    sqli = compose_payloads(char_left="'", char_right="'", bug_class="sqli")
    assert sqli[0]["variant"] == "minimal"
    assert "'" in sqli[0]["payload"]
    ssti = compose_payloads(bug_class="ssti", waf="cloudflare")
    assert any("{{7*7}}" in item["payload"] or "%7B" in item["payload"]
               for item in ssti)


def test_payload_tools_are_wired_gated_and_exposed(tmp_path, lab):
    names = {s["function"]["name"] for s in TOOL_SCHEMAS}
    assert {"payload_lookup", "compose_payload", "research_search",
            "research_scrape"} <= names
    assert "solve" in next(
        s for s in [BROWSER_SCHEMA] if s["function"]["name"] == "browser"
    )["function"]["parameters"]["properties"]["action"]["enum"]
    assert {"payload_lookup", "compose_payload"} <= {
        s["function"]["name"] for s in worker_tool_schemas(False)}
    tools = _executor(tmp_path, lab)
    ctx = {"role": "worker", "intent_id": "i-payload"}
    found = tools.execute("payload_lookup", {
        "bug_class": "xss", "context": "attribute value double quote",
        "tech": "html", "limit": 2}, ctx)
    assert found["count"] and len(found["results"]) <= 2
    assert found["results"][0]["payload"]
    composed = tools.execute("compose_payload", {
        "snippet": "<div>REFLECT</div>", "bug_class": "xss",
        "char_left": ">", "char_right": "<", "waf": "cloudflare"}, ctx)
    assert 3 <= len(composed["variants"]) <= 5
    decisions = [e for e in tools.store.events_by_type("gate.decision")
                 if e.payload.get("tool") in {"payload_lookup",
                                               "compose_payload"}]
    assert decisions and all(d.payload.get("disposition") == "allow"
                             for d in decisions)
    tools.store.close()


# -- research tools --------------------------------------------------------

def test_research_search_caches_redacts_and_validates(tmp_path, lab,
                                                      monkeypatch):
    monkeypatch.setenv("EXA_API_KEY", "exa-test-key")
    tools = _executor(tmp_path, lab)
    calls: list[dict] = []

    def fake_post(url, payload, headers, timeout):
        calls.append({"url": url, "payload": payload, "headers": headers})
        return {"results": [{
            "title": "PayloadsAllTheThings XSS",
            "url": "https://example.test/xss",
            "author": "tester",
            "score": 0.9,
            "text": "Use Bearer abcdefghijklmnop and <script>alert(1)</script>",
            "highlights": ["Authorization: Bearer abcdefghijklmnop"],
        }]}

    tools._research_post_json = fake_post  # type: ignore[attr-defined]
    ctx = {"role": "worker", "intent_id": "i-research"}
    first = tools.execute("research_search", {
        "query": "xss payload cloudflare bypass", "num_results": 3}, ctx)
    assert first["provider"] == "exa"
    assert first["count"] == 1
    assert first["cache_hit"] is False
    assert first["_untrusted"] is True
    text = json.dumps(first)
    assert "abcdefghijklmnop" not in text
    assert "[REDACTED]" in text
    assert "<script>alert(1)</script>" in text
    assert calls[0]["url"].startswith("https://api.exa.ai/")
    assert calls[0]["headers"].get("x-api-key") == "exa-test-key"
    assert calls[0]["payload"]["query"] == "xss payload cloudflare bypass"
    second = tools.execute("research_search", {
        "query": "xss payload cloudflare bypass", "num_results": 3}, ctx)
    assert second["cache_hit"] is True
    assert len(calls) == 1
    # Cache persists across tool instances in the same workspace.
    store2 = EventStore(tmp_path / "lasr2.db")
    tools2 = ToolExecutor(
        store=store2, run_id="overpower-test-2",
        workspace=tmp_path / "ws", scope=HuntScope.build(lab))
    calls2: list[dict] = []
    tools2._research_post_json = (  # type: ignore[attr-defined]
        lambda *a, **k: calls2.append({"args": a}) or {"results": []})
    third = tools2.execute("research_search", {
        "query": "xss payload cloudflare bypass", "num_results": 3}, ctx)
    assert third["cache_hit"] is True and calls2 == []
    tools.store.close()
    store2.close()


def test_research_search_missing_key_and_firecrawl_scrape_fallback(
        tmp_path, lab, monkeypatch):
    monkeypatch.delenv("EXA_API_KEY", raising=False)
    monkeypatch.setenv("FIRECRAWL_API_KEY", "fc-test-key")
    tools = _executor(tmp_path, lab)
    ctx = {"role": "worker", "intent_id": "i-research2"}
    missing = tools.execute("research_search", {"query": "xss"}, ctx)
    assert missing["error"] == "missing_api_key"
    calls: list[dict] = []

    def fake_post(url, payload, headers, timeout):
        calls.append({"url": url, "payload": payload, "headers": headers})
        target = payload["url"]
        if "challenge" in target:
            markdown = "Just a moment... Checking your browser cf-chl"
            status = 403
        else:
            markdown = "# Hacked\nowner=alice password=supersecret"
            status = 200
        return {"success": True, "data": {
            "markdown": markdown,
            "metadata": {"title": "Example", "statusCode": status}}}

    tools._research_post_json = fake_post  # type: ignore[attr-defined]
    ok = tools.execute("research_scrape", {
        "url": "https://example.test/page"}, ctx)
    assert ok["provider"] == "firecrawl"
    assert ok["challenge_detected"] is False
    assert "supersecret" not in json.dumps(ok)
    assert "[REDACTED]" in ok["markdown"]
    challenged = tools.execute("research_scrape", {
        "url": "https://example.test/challenge"}, ctx)
    assert challenged["challenge_detected"] is True
    assert challenged["detail"] or challenged.get("hint")
    assert calls[0]["url"].startswith("https://api.firecrawl.dev/")
    assert calls[0]["headers"].get("Authorization") == "Bearer fc-test-key"
    tools.store.close()


# -- escalation ------------------------------------------------------------

def test_challenge_and_payload_detection_helpers():
    assert is_challenge_response(
        {"status": 403, "body": "Just a moment... cf-chl"})
    assert is_challenge_response(
        {"status": 200, "body": "x", "headers": {"cf-mitigated": "challenge"}})
    assert not is_challenge_response({"status": 200, "body": "ok"})
    assert looks_like_payload({"method": "GET",
                               "url": "https://x.test/?q=%3Cscript%3Ealert(1)"})
    assert looks_like_payload({"method": "POST", "body": "{{7*7}}"})
    assert not looks_like_payload({"method": "GET",
                                   "url": "https://x.test/?id=1"})


def test_escalation_tracker_caps_and_loop_hints():
    tracker = EscalationTracker(spam_caps={"search_trace": 1, "add_note": 1})
    assert tracker.pre_check("add_note", {"text": "a"}, "i1") is None
    capped = tracker.pre_check("add_note", {"text": "b"}, "i1")
    assert capped["error"] == "spam_cap"
    tracker.post_check("http_request", {"url": "https://t.test/a"},
                       {"status": 200, "body": "ok"}, "i1")
    hint1 = tracker.post_check("http_request", {"url": "https://t.test/a"},
                               {"status": 200, "body": "ok"}, "i1")
    assert not hint1.get("_hint")
    hint2 = tracker.post_check("http_request", {"url": "https://t.test/a"},
                               {"status": 200, "body": "ok"}, "i1")
    assert hint2.get("_hint")


def test_escalation_requires_remedy_after_two_403(tmp_path, lab):
    tools = _executor(tmp_path, lab)
    ctx = {"role": "worker", "intent_id": "i-esc"}
    first = tools.execute("http_request", {
        "method": "GET", "url": lab + "/blocked"}, ctx)
    second = tools.execute("http_request", {
        "method": "GET", "url": lab + "/blocked"}, ctx)
    assert first["status"] == 403 and second["status"] == 403
    blocked = tools.execute("http_request", {
        "method": "GET", "url": lab + "/ok"}, ctx)
    assert blocked["error"] == "escalation_required"
    assert set(blocked["required_any"]) == set(ESCALATION_REMEDIES)
    read = tools.execute("read_pack", {"item_id": "payloads/xss.json",
                                       "max_chars": 200}, ctx)
    assert "error" not in read
    ok = tools.execute("http_request", {
        "method": "GET", "url": lab + "/ok"}, ctx)
    assert ok["status"] == 200
    required_events = tools.store.events_by_type("escalation.required")
    satisfied_events = tools.store.events_by_type("escalation.satisfied")
    assert required_events and satisfied_events
    tools.store.close()


def test_payload_attempt_sets_verification_hint(tmp_path, lab):
    tools = _executor(tmp_path, lab)
    ctx = {"role": "worker", "intent_id": "i-verify"}
    result = tools.execute("http_request", {
        "method": "GET",
        "url": lab + "/xss?q=%3Cscript%3Ealert(1)%3C/script%3E"}, ctx)
    assert result["status"] == 200
    assert result.get("_verification_required")
    assert "browser" in result.get("_escalation_hint", "")


# -- prompt injection / routing -------------------------------------------

def test_bug_class_map_and_auto_inject_block():
    mapping = bug_class_map()
    for name in ("xss", "sqli", "ssti", "ssrf", "lfi", "idor", "auth"):
        assert name in mapping
        entry = mapping[name]
        assert entry["playbook"] and entry["specialist"]
    cards = select_payload_cards(
        "Test reflected XSS on search filter with cloudflare in front", limit=3)
    assert cards
    block = render_payload_block(cards)
    assert "PAYLOAD CARDS" in block
    assert cards[0]["payload"][:6] in block
    assert "research_scrape" in block and "browser" in block


def test_worker_and_planner_prompts_inject_payload_and_escalation(
        tmp_path, lab):
    planner = ScriptedProvider(responses=[
        tool_call_response("add_intent", {
            "title": "Reflected XSS on search",
            "instruction": "Baseline benign marker reflection check on "
                           "/xss?q= for XSS execution",
            "reason": "search parameter reflects input"}, call_id="p1"),
        text_response("queued"),
        tool_call_response("conclude", {"summary": "done"}, call_id="p2"),
    ], model="planner-model")
    worker = ScriptedProvider(responses=[
        tool_call_response("http_request", {
            "method": "GET", "url": lab + "/xss?q=hello"}, call_id="w1"),
        tool_call_response("add_note", {"text": "reflected q", "kind": "fact"},
                           call_id="w2"),
        text_response("done"),
    ], model="worker-model")
    store = EventStore(tmp_path / "team.db")
    from lasr.engine import HuntConfig
    config = HuntConfig(
        goal="find reflected XSS", target=lab, workspace=tmp_path / "ws",
        mode="team", workers=1, max_rounds=2, max_tool_calls=20,
        max_llm_calls=20, max_steps=5)
    summary = TeamEngine(planner, worker, store, config).run()
    assert summary.status == "finished"
    planner_system = planner.calls[0]["messages"][0]["content"]
    assert "PAYLOAD CARDS" in planner_system or "payload_lookup" in planner_system
    worker_system = worker.calls[0]["messages"][0]["content"]
    assert "PAYLOAD CARDS" in worker_system
    assert "payload_lookup" in worker_system
    assert "research_scrape" in worker_system and "browser" in worker_system
    store.close()


def test_payload_outcome_store_tracks_success_by_tech_waf(tmp_path):
    path = tmp_path / "outcomes.jsonl"
    store = PayloadOutcomeStore(path)
    store.record(bug_class="xss", tech="html", waf="cloudflare",
                 payload="<svg/onload=alert(1)>", success=True,
                 target="https://example.test/search", note="verified")
    store.record(bug_class="xss", tech="html", waf="cloudflare",
                 payload="<script>alert(1)</script>", success=False,
                 target="https://example.test/search", note="blocked")
    store.record(bug_class="sqli", tech="mysql", waf="none",
                 payload="' OR '1'='1", success=True,
                 target="https://example.test/login", note="auth bypass")
    winners = store.best_payloads(bug_class="xss", tech="html",
                                  waf="cloudflare")
    assert [item["payload"] for item in winners] == [
        "<svg/onload=alert(1)>"]
    assert store.best_payloads(bug_class="sqli", waf="none")[0]["payload"] == "' OR '1'='1"
    assert len(PayloadOutcomeStore(path).entries()) == 3
