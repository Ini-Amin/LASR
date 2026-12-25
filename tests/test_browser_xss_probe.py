"""Hermetic tests for the dialog/console hook, XSS canary, and proof shot."""
from __future__ import annotations

import base64
import json

import pytest

from lasr.browser import (
    BrowserTool,
    CamoufoxBackend,
    valid_xss_nonce,
    xss_canary_js,
)
from lasr.store import EventStore
from lasr.tools import BROWSER_SCHEMA, HuntScope
from test_team import FakeBrowserBackend

PNG_1PX = base64.b64decode(
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8Xw8AAwMCAO+ip1sAAAAASUVORK5CYII=")


class _FakePage:
    def __init__(self):
        self.handlers: dict[str, list] = {}
        self.url = "http://127.0.0.1:9999/search"

    def on(self, event, handler):
        self.handlers.setdefault(event, []).append(handler)

    def emit(self, event, payload):
        for handler in self.handlers.get(event, []):
            handler(payload)


class _FakeContext:
    def __init__(self):
        self.pages: list[_FakePage] = []

    def new_page(self):
        page = _FakePage()
        self.pages.append(page)
        return page


class _Dialog:
    type = "alert"
    message = "lasr-nonce-1234"
    default_value = ""

    def __init__(self):
        self.dismissed = False

    def dismiss(self):
        self.dismissed = True


class _Console:
    type = "log"
    text = "LASR_XSS_lasr-nonce-1234"


def test_backend_attaches_dialog_console_pageerror_and_dismisses():
    backend = CamoufoxBackend()
    backend._context = _FakeContext()  # noqa: SLF001 - inject fake context
    page = backend.new_page("worker-1")
    for event in ("dialog", "console", "pageerror", "request", "response"):
        assert event in page.handlers
    dialog = _Dialog()
    page.emit("dialog", dialog)
    page.emit("console", _Console())
    page.emit("pageerror", RuntimeError("boom"))
    assert dialog.dismissed is True
    records = backend.drain_page_events()
    assert [r["kind"] for r in records] == ["dialog", "console", "pageerror"]
    assert records[0]["type"] == "alert"
    assert records[0]["message"] == "lasr-nonce-1234"
    assert records[1]["text"].startswith("LASR_XSS_")
    assert records[2]["message"] == "boom"
    assert backend.drain_page_events() == []


def test_canary_js_and_nonce_validation():
    js = xss_canary_js("lasr-abc12345")
    assert "window.__lasr_xss" in js
    assert "alert" in js and "console.log" in js
    # Must survive a double-quoted HTML attribute payload context.
    assert '"' not in js
    assert valid_xss_nonce("lasr-abc12345")
    assert not valid_xss_nonce("x');alert(1);//")
    with pytest.raises(ValueError):
        xss_canary_js("bad nonce!")


class _XssBackend(FakeBrowserBackend):
    """Fake backend whose page fires the canary when the URL carries it."""

    def __init__(self, *, fire: bool):
        super().__init__()
        self.fire = fire
        self.pending_events: list[dict] = []
        self.overlay_js: list[str] = []

    def goto(self, page, url):
        result = super().goto(page, url)
        if self.fire:
            nonce = "lasr-nonce-1234"
            self.pending_events = [
                {"kind": "dialog", "type": "alert", "message": nonce,
                 "url": url},
                {"kind": "console", "type": "log",
                 "text": f"LASR_XSS_{nonce}", "url": url},
            ]
        return result

    def drain_page_events(self):
        records, self.pending_events = self.pending_events, []
        return records

    def eval(self, page, js):
        if "lasr-xss-proof" in js:
            self.overlay_js.append(js)
            return True
        if "__lasr_xss" in js:
            return "lasr-nonce-1234" if self.fire else None
        return None

    def screenshot(self, page):
        return PNG_1PX


def _tool(tmp_path, backend):
    store = EventStore(tmp_path / "lasr.db")
    (tmp_path / "ws").mkdir(parents=True, exist_ok=True)
    tool = BrowserTool(store=store, run_id="xss", workspace=tmp_path / "ws",
                       scope=HuntScope.build("http://127.0.0.1:9999"),
                       identify=("X-Bug-Bounty", "Ini-Amin"),
                       backend=backend)
    return tool, store


def test_xss_probe_executed_saves_proof_screenshot_and_bundle(tmp_path):
    backend = _XssBackend(fire=True)
    tool, store = _tool(tmp_path, backend)
    result = tool.execute(
        {"action": "xss_probe",
         "url": "http://127.0.0.1:9999/search?q=payload",
         "nonce": "lasr-nonce-1234", "wait_ms": 0},
        {"role": "worker", "intent_id": "i1"})
    assert result["executed"] is True
    assert result["signals"] == {"dialog": True, "console": True,
                                 "canary_window": True}
    shot = result["screenshot"]
    assert shot["path"].startswith("screenshots/xss-lasr-nonce-1234-")
    assert (tmp_path / "ws" / shot["path"]).read_bytes() == PNG_1PX
    assert store.get_evidence(shot["evidence_sha256"]) == PNG_1PX
    assert backend.overlay_js and "lasr-nonce-1234" in backend.overlay_js[0]
    bundle = json.loads(store.get_evidence(result["evidence_sha256"]))
    assert bundle["executed"] is True
    assert bundle["nonce"] == "lasr-nonce-1234"
    assert bundle["screenshot"]["evidence_sha256"] == shot["evidence_sha256"]
    assert [e["kind"] for e in bundle["page_events"]] == ["dialog", "console"]
    events = [e for e in store.list_events(limit=50)
              if e.event_type == "browser.xss_probe"]
    assert events and events[-1].payload["executed"] is True
    tool.close()
    store.close()


def test_xss_probe_negative_control_stays_unexecuted(tmp_path):
    backend = _XssBackend(fire=False)
    tool, store = _tool(tmp_path, backend)
    result = tool.execute(
        {"action": "xss_probe", "url": "http://127.0.0.1:9999/search?q=benign",
         "nonce": "lasr-nonce-1234", "wait_ms": 0},
        {"role": "worker", "intent_id": "i1"})
    assert result["executed"] is False
    assert not any(result["signals"].values())
    assert result["screenshot"] is None
    assert backend.overlay_js == []
    tool.close()
    store.close()


def test_xss_probe_rejects_bad_nonce_and_out_of_scope(tmp_path):
    backend = _XssBackend(fire=True)
    tool, store = _tool(tmp_path, backend)
    bad = tool.execute(
        {"action": "xss_probe", "url": "http://127.0.0.1:9999/",
         "nonce": "x');alert(1);//", "wait_ms": 0})
    assert bad["error"] == "invalid_nonce" and bad["executed"] is False
    denied = tool.execute(
        {"action": "xss_probe", "url": "http://evil.example.test/",
         "nonce": "lasr-nonce-1234", "wait_ms": 0})
    assert denied["executed"] is False and denied.get("error")
    tool.close()
    store.close()


def test_plain_goto_surfaces_dialog_page_events(tmp_path):
    backend = _XssBackend(fire=True)
    tool, store = _tool(tmp_path, backend)
    result = tool.execute({"action": "goto",
                           "url": "http://127.0.0.1:9999/search?q=payload"},
                          {"role": "worker", "intent_id": "i1"})
    assert result["status"] == 200
    kinds = [e["kind"] for e in result["page_events"]["events"]]
    assert kinds == ["dialog", "console"]
    assert result["page_events"]["evidence_sha256"]
    tool.close()
    store.close()


def test_browser_schema_advertises_xss_probe():
    params = BROWSER_SCHEMA["function"]["parameters"]["properties"]
    assert "xss_probe" in params["action"]["enum"]
    assert "nonce" in params


def test_backend_page_event_buffers_are_per_page():
    backend = CamoufoxBackend()
    backend._context = _FakeContext()  # noqa: SLF001 - inject fake context
    page_a = backend.new_page("worker-a")
    page_b = backend.new_page("worker-b")
    dialog_a = _Dialog()
    dialog_a.message = "nonce-aaaa"
    dialog_b = _Dialog()
    dialog_b.message = "nonce-bbbb"
    page_a.emit("dialog", dialog_a)
    page_b.emit("dialog", dialog_b)
    # Draining one page leaves the other page's records untouched.
    records_a = backend.drain_page_events(page_a)
    assert [r["message"] for r in records_a] == ["nonce-aaaa"]
    records_b = backend.drain_page_events(page_b)
    assert [r["message"] for r in records_b] == ["nonce-bbbb"]
    assert backend.drain_page_events() == []


class _PerPageXssBackend(FakeBrowserBackend):
    """Fires the canary named in the URL, buffered per page."""

    def __init__(self):
        super().__init__()
        self.pending: dict[int, list[dict]] = {}
        self.canary: dict[int, str] = {}

    def goto(self, page, url):
        result = super().goto(page, url)
        nonce = url.rsplit("nonce=", 1)[-1]
        self.canary[id(page)] = nonce
        self.pending[id(page)] = [
            {"kind": "dialog", "type": "alert", "message": nonce,
             "url": url},
            {"kind": "console", "type": "log",
             "text": f"LASR_XSS_{nonce}", "url": url},
        ]
        return result

    def drain_page_events(self, page=None):
        if page is not None:
            return self.pending.pop(id(page), [])
        records = [item for buf in self.pending.values() for item in buf]
        self.pending.clear()
        return records

    def eval(self, page, js):
        if "lasr-xss-proof" in js:
            return True
        if "__lasr_xss" in js:
            return self.canary.get(id(page))
        return None

    def screenshot(self, page):
        return PNG_1PX


def test_concurrent_xss_probes_do_not_cross_attribute(tmp_path):
    import threading

    backend = _PerPageXssBackend()
    tool, store = _tool(tmp_path, backend)
    results: dict[str, dict] = {}

    def probe(name: str, nonce: str) -> None:
        tab = tool.execute({"action": "new_tab"},
                           {"role": "xss-scan", "intent_id": "xss-scan"})
        results[name] = tool.execute(
            {"action": "xss_probe",
             "url": f"http://127.0.0.1:9999/search?nonce={nonce}",
             "nonce": nonce, "wait_ms": 150,
             "tab_id": tab["tab_id"]},
            {"role": "xss-scan", "intent_id": "xss-scan"})

    threads = [
        threading.Thread(target=probe, args=("a", "lasr-aaaa1111")),
        threading.Thread(target=probe, args=("b", "lasr-bbbb2222")),
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=30)
    for name, nonce in (("a", "lasr-aaaa1111"), ("b", "lasr-bbbb2222")):
        result = results[name]
        assert result["executed"] is True, (name, result)
        assert result["signals"]["dialog"] is True
        messages = [e.get("message") or e.get("text") or ""
                    for e in result["page_events"]]
        assert messages and all(nonce in m for m in messages), \
            (name, messages)
    tool.close()
    store.close()


class _QuirksWarningBackend(_XssBackend):
    """Page only emits a browser warning embedding the payload URL."""

    def goto(self, page, url):
        result = FakeBrowserBackend.goto(self, page, url)
        self.pending_events = [{
            "kind": "console", "type": "warning",
            "text": ("[JavaScript Warning: \"This page is in Quirks "
                     f"Mode.\" {{file: \"{url}\" line: 0}}]"),
            "url": url}]
        return result


def test_xss_probe_url_in_console_warning_is_not_execution(tmp_path):
    backend = _QuirksWarningBackend(fire=False)
    tool, store = _tool(tmp_path, backend)
    result = tool.execute(
        {"action": "xss_probe",
         "url": "http://127.0.0.1:9999/encode?q=lasr-nonce-1234",
         "nonce": "lasr-nonce-1234", "wait_ms": 0},
        {"role": "worker", "intent_id": "i1"})
    assert result["executed"] is False
    assert not any(result["signals"].values())
    tool.close()
    store.close()
