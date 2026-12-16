"""Browser tool for the hunt engine (optional Camoufox backend).

Core LASR stays stdlib-only: Camoufox (anti-detect Firefox) is an
optional extra (``pip install 'lasr-prototype[browser]'`` plus
``camoufox fetch``). Plain Playwright Chromium is intentionally not used:
its fingerprint gets flagged by Turnstile/hCaptcha-style checks. When
Camoufox is missing the tool returns a structured ``browser_unavailable``
error and the run continues without it.

One persistent browser context per run, shared across workers. All backend
calls are serialized onto a dedicated browser thread, which also keeps
the sync browser API on the thread that created it. Navigation to
out-of-scope hosts is blocked (route guard in the real backend, pre-check
here), and the operator identification header is set on the context so the
model cannot remove it.

Backend interface (inject a fake in tests): start(scope, identify, workspace),
goto(url) -> {url, title, status}, click(selector), fill(selector, value),
press(key), text() -> str, links() -> list, forms() -> list, eval(js),
screenshot() -> bytes, current_url() -> str, close().
"""
from __future__ import annotations

import os
import queue
import threading
import time
from pathlib import Path
from typing import Any, Callable
from urllib.parse import urlsplit

MAX_TEXT_CHARS = 20_000
MAX_LINKS = 200
MAX_FORMS = 50

INSTALL_HINT = ("browser tool unavailable: install the optional extra with "
                "pip install 'lasr-prototype[browser]' and then run "
                "camoufox fetch to download the browser")


class BrowserUnavailable(RuntimeError):
    pass


def _env_flag(name: str, default: bool) -> bool:
    value = os.environ.get(name)
    if value is None:
        return default
    return value.strip().lower() not in {"0", "false", "no", "off", ""}


class CamoufoxBackend:
    """Real backend: Camoufox anti-detect Firefox, persistent context.

    Import is lazy so core installs never need Camoufox. Humanize is on by
    default (LASR_BROWSER_HUMANIZE=0 disables), headless by default
    (LASR_BROWSER_HEADLESS=0 shows the window). The persistent profile
    lives in the run workspace so cookies/session survive across intents.
    """

    def __init__(self, *, headless: bool | None = None, humanize: bool | None = None):
        self.headless = _env_flag("LASR_BROWSER_HEADLESS", True) if headless is None else headless
        self.humanize = _env_flag("LASR_BROWSER_HUMANIZE", True) if humanize is None else humanize
        self._camoufox = None
        self._context = None
        self._page = None

    def start(self, scope: Any, identify: tuple[str, str],
              workspace: Path | None = None) -> None:
        try:
            from camoufox.sync_api import Camoufox
        except ImportError as exc:
            raise BrowserUnavailable(INSTALL_HINT) from exc
        profile = Path(workspace) / "browser-profile" if workspace else None
        if profile is not None:
            profile.mkdir(parents=True, exist_ok=True)
        try:
            self._camoufox = Camoufox(
                headless=self.headless, humanize=self.humanize,
                persistent_context=True,
                user_data_dir=str(profile) if profile else None)
            self._context = self._camoufox.__enter__()
        except Exception as exc:  # missing browser binary, launch failure, ...
            self.close()
            raise BrowserUnavailable(f"{INSTALL_HINT} ({exc})") from exc
        self._context.set_extra_http_headers({identify[0]: identify[1]})

        def _guard(route: Any) -> None:
            request = route.request
            if request.is_navigation_request() and request.frame == self._page.main_frame:
                host = urlsplit(request.url).hostname
                if not scope.allows(host):
                    route.abort()
                    return
            route.continue_()

        self._page = self._context.new_page()
        self._page.route("**/*", _guard)

    def goto(self, url: str) -> dict[str, Any]:
        response = self._page.goto(url, wait_until="domcontentloaded", timeout=30_000)
        return {"url": self._page.url, "title": self._page.title(),
                "status": response.status if response else None}

    def click(self, selector: str) -> dict[str, Any]:
        self._page.click(selector, timeout=10_000)
        return {"url": self._page.url, "title": self._page.title()}

    def fill(self, selector: str, value: str) -> dict[str, Any]:
        self._page.fill(selector, value, timeout=10_000)
        return {"filled": selector}

    def press(self, key: str) -> dict[str, Any]:
        self._page.keyboard.press(key)
        return {"pressed": key, "url": self._page.url}

    def text(self) -> str:
        return self._page.inner_text("body", timeout=10_000)

    def links(self) -> list[dict[str, Any]]:
        return self._page.evaluate(
            "() => Array.from(document.querySelectorAll('a[href]'))"
            ".map(a => ({href: a.href, text: (a.innerText || '').trim().slice(0, 200)}))")

    def forms(self) -> list[dict[str, Any]]:
        return self._page.evaluate(
            "() => Array.from(document.querySelectorAll('form')).map(f => ({"
            "action: f.action, method: (f.method || 'get').toUpperCase(),"
            "inputs: Array.from(f.querySelectorAll('input,select,textarea'))"
            ".map(i => ({name: i.name || '', type: i.type || i.tagName.toLowerCase()}))}))")

    def eval(self, js: str) -> Any:
        return self._page.evaluate(js)

    def screenshot(self) -> bytes:
        return self._page.screenshot(full_page=False)

    def current_url(self) -> str:
        return self._page.url if self._page else ""

    def close(self) -> None:
        try:
            if self._context is not None:
                self._context.close()
        except Exception:
            pass
        try:
            if self._camoufox is not None:
                self._camoufox.__exit__(None, None, None)
        except Exception:
            pass
        self._camoufox = self._context = self._page = None


class _BrowserThread:
    """Serializes backend calls onto one dedicated thread."""

    def __init__(self) -> None:
        self._queue: queue.Queue = queue.Queue()
        self._thread = threading.Thread(target=self._loop, daemon=True,
                                        name="lasr-browser")
        self._thread.start()

    def _loop(self) -> None:
        while True:
            item = self._queue.get()
            if item is None:
                return
            fn, box, done = item
            try:
                box["result"] = fn()
            except BaseException as exc:  # surfaced to the caller thread
                box["error"] = exc
            done.set()

    def call(self, fn: Callable[[], Any]) -> Any:
        box: dict[str, Any] = {}
        done = threading.Event()
        self._queue.put((fn, box, done))
        done.wait()
        if "error" in box:
            raise box["error"]
        return box.get("result")

    def stop(self) -> None:
        self._queue.put(None)


class BrowserTool:
    """Scope-checked, evidence-recorded browser actions for workers."""

    def __init__(self, *, store: Any, run_id: str, workspace: Path, scope: Any,
                 identify: tuple[str, str] = ("X-Bug-Bounty", "Ini-Amin"),
                 backend: Any = None,
                 backend_factory: Callable[[], Any] | None = None):
        self.store = store
        self.run_id = run_id
        self.workspace = Path(workspace)
        self.scope = scope
        self.identify = identify
        self._backend = backend
        self._factory = backend_factory or (lambda: CamoufoxBackend())
        self._started = False
        self._unavailable: str | None = None
        self._thread = _BrowserThread()
        self._shots = 0
        self._lock = threading.Lock()

    # -- lifecycle ---------------------------------------------------------
    def _ensure_backend(self) -> Any:
        if self._unavailable:
            raise BrowserUnavailable(self._unavailable)
        if not self._started:
            backend = self._backend or self._factory()
            try:
                self._thread.call(lambda: backend.start(self.scope, self.identify, self.workspace))
            except BrowserUnavailable as exc:
                self._unavailable = str(exc)
                raise
            self._backend = backend
            self._started = True
        return self._backend

    def close(self) -> None:
        try:
            if self._started and self._backend is not None:
                self._thread.call(self._backend.close)
        except Exception:
            pass
        self._started = False
        self._thread.stop()

    # -- dispatch ------------------------------------------------------------
    def execute(self, args: dict[str, Any],
                context: dict[str, Any] | None = None) -> dict[str, Any]:
        action = str(args.get("action") or "").strip().lower()
        context = context or {}
        handler = {
            "goto": self._goto, "click": self._click, "fill": self._fill,
            "press": self._press, "text": self._text, "links": self._links,
            "forms": self._forms, "eval": self._eval,
            "screenshot": self._screenshot,
        }.get(action)
        if handler is None:
            return {"error": "unknown_browser_action", "action": action,
                    "allowed": ["goto", "click", "fill", "press", "text",
                                "links", "forms", "eval", "screenshot"]}
        try:
            result = handler(args)
        except BrowserUnavailable as exc:
            return {"error": "browser_unavailable", "message": str(exc)}
        except Exception as exc:  # page errors go back to the model
            result = {"error": "browser_error", "action": action,
                      "message": f"{type(exc).__name__}: {exc}"}
        self.store.append("hunt.browser_action", {
            "run_id": self.run_id, "action": action,
            "role": context.get("role"), "intent_id": context.get("intent_id"),
            "url": result.get("url") if isinstance(result, dict) else None,
            "error": result.get("error") if isinstance(result, dict) else None})
        return result

    def _call(self, method: str, *call_args: Any) -> Any:
        backend = self._ensure_backend()
        return self._thread.call(lambda: getattr(backend, method)(*call_args))

    def _scope_denied(self, url: str, host: str | None) -> dict[str, Any]:
        denial = {"error": "out_of_scope", "denied": True, "url": url,
                  "host": host, "allowed_hosts": list(self.scope.allowed_hosts),
                  "message": "browser navigation host is outside the hunt scope allowlist"}
        self.store.append("hunt.scope_denied",
                          {"run_id": self.run_id, "tool": "browser", **denial})
        return denial

    # -- actions -------------------------------------------------------------
    def _goto(self, args: dict[str, Any]) -> dict[str, Any]:
        url = str(args.get("url") or "")
        parsed = urlsplit(url)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            return {"error": "invalid_url", "url": url,
                    "message": "only absolute http(s) URLs are accepted"}
        if not self.scope.allows(parsed.hostname):
            return self._scope_denied(url, parsed.hostname)
        result = self._call("goto", url)
        final_url = str(result.get("url") or url) if isinstance(result, dict) else url
        final_host = urlsplit(final_url).hostname
        if final_host and not self.scope.allows(final_host):
            return self._scope_denied(final_url, final_host)
        self.store.append("hunt.browser_navigation",
                          {"run_id": self.run_id, "url": final_url,
                           "title": result.get("title") if isinstance(result, dict) else None,
                           "status": result.get("status") if isinstance(result, dict) else None})
        return {"action": "goto", **(result if isinstance(result, dict) else {"url": final_url})}

    def _click(self, args: dict[str, Any]) -> dict[str, Any]:
        selector = str(args.get("selector") or "")
        if not selector:
            return {"error": "selector_required"}
        result = self._call("click", selector)
        url = str(result.get("url") or "") if isinstance(result, dict) else ""
        host = urlsplit(url).hostname if url else None
        if host and not self.scope.allows(host):
            return self._scope_denied(url, host)
        return {"action": "click", "selector": selector,
                **(result if isinstance(result, dict) else {})}

    def _fill(self, args: dict[str, Any]) -> dict[str, Any]:
        selector = str(args.get("selector") or "")
        if not selector:
            return {"error": "selector_required"}
        result = self._call("fill", selector, str(args.get("value") or ""))
        return {"action": "fill", "selector": selector,
                **(result if isinstance(result, dict) else {})}

    def _press(self, args: dict[str, Any]) -> dict[str, Any]:
        key = str(args.get("key") or "")
        if not key:
            return {"error": "key_required"}
        result = self._call("press", key)
        return {"action": "press", "key": key,
                **(result if isinstance(result, dict) else {})}

    def _text(self, args: dict[str, Any]) -> dict[str, Any]:
        text = str(self._call("text") or "")
        return {"action": "text", "url": self._call("current_url"),
                "text": text[:MAX_TEXT_CHARS], "truncated": len(text) > MAX_TEXT_CHARS,
                "char_length": len(text)}

    def _links(self, args: dict[str, Any]) -> dict[str, Any]:
        links = list(self._call("links") or [])
        return {"action": "links", "url": self._call("current_url"),
                "links": links[:MAX_LINKS], "truncated": len(links) > MAX_LINKS,
                "total": len(links)}

    def _forms(self, args: dict[str, Any]) -> dict[str, Any]:
        forms = list(self._call("forms") or [])
        return {"action": "forms", "url": self._call("current_url"),
                "forms": forms[:MAX_FORMS], "truncated": len(forms) > MAX_FORMS,
                "total": len(forms)}

    def _eval(self, args: dict[str, Any]) -> dict[str, Any]:
        js = str(args.get("js") or "")
        if not js.strip():
            return {"error": "js_required"}
        value = self._call("eval", js)
        rendered = value if isinstance(value, (str, int, float, bool, list, dict)) \
            or value is None else str(value)
        if isinstance(rendered, str) and len(rendered) > MAX_TEXT_CHARS:
            rendered = rendered[:MAX_TEXT_CHARS]
        return {"action": "eval", "result": rendered}

    def _screenshot(self, args: dict[str, Any]) -> dict[str, Any]:
        raw = self._call("screenshot")
        if not isinstance(raw, (bytes, bytearray)):
            return {"error": "browser_error", "message": "backend returned no screenshot bytes"}
        with self._lock:
            self._shots += 1
            number = self._shots
        shots_dir = self.workspace / "screenshots"
        shots_dir.mkdir(parents=True, exist_ok=True)
        path = shots_dir / f"shot-{int(time.time())}-{number}.png"
        path.write_bytes(bytes(raw))
        digest = self.store.put_evidence(bytes(raw), "image/png")
        return {"action": "screenshot", "path": str(path.relative_to(self.workspace)),
                "byte_length": len(raw), "evidence_sha256": digest,
                "url": self._call("current_url")}
