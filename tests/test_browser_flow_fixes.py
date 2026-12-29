"""Browser run_flow fixes: goto wait_until/timeout plumbing, conditional
and optional steps, actor_status/reset_actor visibility."""
from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from lasr.browser import BrowserTool
from lasr.store import EventStore


class _Page:
    def __init__(self) -> None:
        self.url = "about:blank"
        self.title = ""


class _FakeScope:
    allowed_hosts = ("lab.invalid",)

    @staticmethod
    def allows(host: str | None) -> bool:
        return bool(host) and host.endswith("lab.invalid")


class _FakeBackend:
    def __init__(self) -> None:
        self.calls: list[tuple[str, Any]] = []
        self.contexts: set[str] = {"default"}
        self.closed_contexts: list[str] = []

    def start(self, *args: Any, **kwargs: Any) -> None:
        return

    def new_page(self, worker_key: str, actor: str = "default") -> _Page:
        self.contexts.add(actor)
        return _Page()

    def close_page(self, page: Any) -> None:
        return

    def page_alive(self, page: Any) -> bool:
        return True

    def goto(self, page: Any, url: str, *, wait_until: str = "load",
             timeout_ms: int = 60_000) -> dict[str, Any]:
        self.calls.append(("goto", {"wait_until": wait_until,
                                     "timeout_ms": timeout_ms}))
        page.url = url
        page.title = "Lab"
        return {"url": url, "title": "Lab", "status": 200}

    def click(self, page: Any, selector: str, *,
              timeout_ms: int = 30_000) -> dict[str, Any]:
        self.calls.append(("click", timeout_ms))
        if selector == "#btn":
            raise RuntimeError("no such element")
        return {"url": page.url, "title": page.title}

    def fill(self, page: Any, selector: str, value: str, *,
             timeout_ms: int = 30_000) -> dict[str, Any]:
        self.calls.append(("fill", timeout_ms))
        return {"filled": selector}

    def eval(self, page: Any, js: str) -> Any:
        self.calls.append(("eval", js))
        if "document.querySelector(" in js:
            return "#login-form" in js
        return {"inputs": 2}

    def title(self, page: Any) -> str:
        return page.title

    def current_url(self, page: Any) -> str:
        return page.url

    def actor_context_names(self) -> list[str]:
        return sorted(self.contexts)

    def close_actor_context(self, actor: str) -> bool:
        existed = actor in self.contexts
        self.contexts.discard(actor)
        self.closed_contexts.append(actor)
        return existed

    def drain_network(self, page: Any = None) -> list[dict[str, Any]]:
        return []

    def close(self) -> None:
        return


@pytest.fixture()
def harness(tmp_path: Path):
    store = EventStore(tmp_path / "lasr.db")
    backend = _FakeBackend()
    tool = BrowserTool(
        store=store, run_id="run-flow", workspace=tmp_path,
        scope=_FakeScope(), backend=backend)
    try:
        yield tool, backend, store
    finally:
        tool.close()
        store.close()


def test_goto_defaults_to_load_with_long_timeout(harness):
    tool, backend, _store = harness
    out = tool.execute({"action": "goto", "url": "https://lab.invalid/login"},
                       {"worker_id": "w1"})
    assert out["status"] == 200
    assert ("goto", {"wait_until": "load", "timeout_ms": 60_000}) in backend.calls


def test_goto_honours_explicit_wait_until_and_timeout(harness):
    tool, backend, _store = harness
    tool.execute({"action": "goto", "url": "https://lab.invalid/login",
                  "wait_until": "networkidle", "timeout_ms": 5000},
                 {"worker_id": "w1"})
    assert ("goto", {"wait_until": "networkidle",
                     "timeout_ms": 5000}) in backend.calls


def test_run_flow_conditional_and_optional_steps(harness):
    tool, backend, _store = harness
    out = tool.execute({"action": "run_flow", "steps": [
        {"action": "goto", "url": "https://lab.invalid/login"},
        {"action": "fill", "selector": "#missing", "value": "x",
         "when_exists": "#missing-form"},
        {"action": "fill", "selector": "#login", "value": "alice",
         "when_exists": "#login-form"},
        {"action": "click", "selector": "#btn", "optional": True},
        {"action": "eval", "js": "() => document.title"},
    ]}, {"worker_id": "w1"})
    assert out["ok"] is True, out
    assert out["failed_step"] is None
    by_step = {r["step"]: r for r in out["results"]}
    assert by_step[1]["skipped"] is True
    assert by_step[1]["reason"] == "when_exists_false"
    assert by_step[2]["ok"] is True
    assert by_step[3]["ok"] is False  # click raised in the fake backend
    assert by_step[3]["optional"] is True
    assert by_step[4]["ok"] is True
    assert ("fill", 30_000) in backend.calls


def test_actor_status_and_reset(harness):
    tool, backend, _store = harness
    tool.execute({"action": "goto", "url": "https://lab.invalid/account",
                  "actor": "alice"}, {"worker_id": "w1"})
    status = tool.execute({"action": "actor_status"}, {"worker_id": "w1"})
    actors = {a["actor"]: a for a in status["actors"]}
    assert "alice" in actors
    assert actors["alice"]["tabs"]
    assert "https://lab.invalid/account" in actors["alice"]["urls"]

    reset = tool.execute({"action": "reset_actor", "actor": "alice"},
                         {"worker_id": "w1"})
    assert reset["context_existed"] is True
    assert reset["closed_tabs"]
    assert "alice" in backend.closed_contexts

    status2 = tool.execute({"action": "actor_status"}, {"worker_id": "w1"})
    assert all(a["actor"] != "alice" or not a["tabs"]
               for a in status2["actors"])


def test_browser_tool_user_agent_reaches_default_backend(tmp_path, monkeypatch):
    import lasr.browser as bmod

    captured: dict = {}

    class _RecBackend:
        def __init__(self, **kwargs):
            captured.update(kwargs)

    monkeypatch.setattr(bmod, "CamoufoxBackend", _RecBackend)
    store = EventStore(tmp_path / "lasr.db")
    try:
        tool = BrowserTool(
            store=store, run_id="ua-test", workspace=tmp_path,
            scope=_FakeScope(), user_agent="Mozilla/5.0 ChromeTest/1.0")
        backend = tool._default_backend()
        assert isinstance(backend, _RecBackend)
        assert captured.get("user_agent") == "Mozilla/5.0 ChromeTest/1.0"
    finally:
        store.close()


def test_camoufox_backend_stores_user_agent():
    from lasr.browser import CamoufoxBackend
    backend = CamoufoxBackend(user_agent="Mozilla/5.0 ChromeTest/1.0")
    assert backend.user_agent == "Mozilla/5.0 ChromeTest/1.0"
    assert CamoufoxBackend().user_agent is None


class _FakeMouse:
    def __init__(self):
        self.calls = []

    def move(self, x, y, steps=0):
        self.calls.append(("move", x, y, steps))

    def click(self, x, y):
        self.calls.append(("click", x, y))


class _HumanFrame:
    def __init__(self):
        self.value = ""

    def evaluate(self, js, arg=None):
        if "scrollIntoView" in js:
            return {"x": 50.0, "y": 40.0, "w": 20.0, "h": 20.0}
        if "el.value" in js:
            return self.value
        return None

    def frame_element(self):
        class _El:
            def bounding_box(self):
                return {"x": 0.0, "y": 0.0, "width": 400.0, "height": 200.0}
        return _El()


class _HumanKeyboard:
    def __init__(self, frame):
        self.frame = frame
        self.calls = []

    def type(self, text, delay=0):
        self.calls.append((text, delay))
        self.frame.value = text


class _HumanPage:
    url = "http://lab.invalid/form"
    title_text = "Lab"

    def __init__(self):
        self.frame = _HumanFrame()
        self.frames = [self.frame]
        self.mouse = _FakeMouse()
        self.keyboard = _HumanKeyboard(self.frame)

    def title(self):
        return self.title_text

    def wait_for_load_state(self, *a, **kw):
        return None

    def locator(self, *a, **kw):
        raise AssertionError("locator must not be used when geometry available")


def test_backend_click_humanized_mouse_path():
    from lasr.browser import CamoufoxBackend
    backend = CamoufoxBackend()
    page = _HumanPage()
    out = backend.click(page, "#btn")
    assert out["humanized"] is True
    kinds = [c[0] for c in page.mouse.calls]
    assert kinds == ["move", "click"]
    move = page.mouse.calls[0]
    assert move[3] >= 10  # stepped movement


def test_backend_fill_humanized_typing_path():
    from lasr.browser import CamoufoxBackend
    backend = CamoufoxBackend()
    page = _HumanPage()
    out = backend.fill(page, "#name", "alice@example.test")
    assert out["filled"] == "#name"
    assert out["humanized"] is True
    assert page.keyboard.calls
    text, delay = page.keyboard.calls[0]
    assert text == "alice@example.test"
    assert 25 <= delay <= 75


def test_headed_mint_singleflight_serializes():
    import threading as _threading
    from lasr.browser import _headed_mint_singleflight
    acquired = _threading.Event()
    release = _threading.Event()
    outcome: dict = {}

    def _first():
        with _headed_mint_singleflight(timeout=5):
            acquired.set()
            release.wait(timeout=10)
        outcome["first_done"] = True

    t1 = _threading.Thread(target=_first, daemon=True)
    t1.start()
    assert acquired.wait(timeout=5)
    try:
        with pytest.raises(TimeoutError):
            with _headed_mint_singleflight(timeout=0.5):
                pass
    finally:
        release.set()
    t1.join(timeout=10)
    assert outcome.get("first_done") is True
    with _headed_mint_singleflight(timeout=5):
        pass  # free again after release


def test_run_headed_dispatch_holds_gate_until_worker_exits():
    import threading as _threading
    import time as _time
    from lasr.browser import BrowserTool, _HeadedMintGate

    tool = object.__new__(BrowserTool)
    finished = _threading.Event()

    def _slow_dispatch():
        _time.sleep(1.2)
        finished.set()
        return {"token": "tok-value-0123456789"}

    result = tool._run_headed_dispatch(
        _slow_dispatch, kind="headed", join_timeout=0.3)
    assert result["error"].startswith("grecaptcha_headed_failed")
    # Gate still held by the reaper while the worker is running.
    gate2 = _HeadedMintGate()
    with pytest.raises(TimeoutError):
        gate2.acquire(timeout=0.3)
    assert finished.wait(timeout=5)
    # Eventually the reaper releases; a fresh gate acquires promptly.
    deadline = _time.monotonic() + 5
    acquired = False
    while _time.monotonic() < deadline and not acquired:
        gate3 = _HeadedMintGate()
        try:
            gate3.acquire(timeout=0.5)
            acquired = True
            gate3.release()
        except TimeoutError:
            continue
    assert acquired
