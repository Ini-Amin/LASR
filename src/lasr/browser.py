"""Browser tool for the hunt engine (optional Camoufox backend).

Core LASR stays stdlib-only: Camoufox (anti-detect Firefox) is an
optional extra (``pip install 'lasr-prototype[browser]'`` plus
``camoufox fetch``). Plain Playwright Chromium is intentionally not used:
its fingerprint gets flagged by Turnstile/hCaptcha-style checks. When
Camoufox is missing the tool returns a structured ``browser_unavailable``
error and the run continues without it.

ONE Camoufox instance and ONE persistent context per run, shared by all
workers: never one browser per agent. Inside that context is a flexible
tab pool (default cap 8 tabs): a worker reuses its current tab by default
and may open/close extra tabs; there is no forced worker-to-tab mapping.
Cookies, session, the identification header, and the scope guard are
shared context-wide across every tab, so an authenticated session carries
across workers. All backend calls are serialized onto a dedicated browser
thread (sync API thread affinity) and backend start is single-flight.

Backend interface (inject a fake in tests): start(scope, identify,
workspace), new_page(worker_key) -> page, close_page(page),
page_alive(page) -> bool, goto(page, url), click(page, selector),
fill(page, selector, value), press(page, key), text(page), links(page),
forms(page), eval(page, js), screenshot(page), current_url(page), close().
"""
from __future__ import annotations

import json
import os
import queue
import select
import socket
import socketserver
import threading
import time
from pathlib import Path
from typing import Any, Callable, cast
from urllib.parse import urlsplit

from .canary import detect_canary, public_canary_signals
from .network_guard import NetworkGuard, connect_pinned_addresses
from .url_policy import AmbiguousURLError, StrictURL, parse_strict_url
from .identities import REDACTED, SECRET_HEADERS
from .waf import clearance_from_browser, infer_vendor_from_cookie_names
from .secret_hygiene import redact_secrets

MAX_TEXT_CHARS = 20_000
MAX_LINKS = 200
MAX_FORMS = 50
MAX_NETWORK_RECORDS = 200
MAX_NETWORK_LOG = 500
MAX_NETWORK_BUFFER = 500
MAX_NETWORK_URL_CHARS = 2000
MAX_NETWORK_HEADER_CHARS = 500
MAX_NETWORK_HEADERS = 50
MAX_NETWORK_POST_CHARS = 2000

INSTALL_HINT = ("browser tool unavailable: install the optional extra with "
                "pip install 'lasr-prototype[browser]' and then run "
                "camoufox fetch to download the browser")


class BrowserUnavailable(RuntimeError):
    pass

def _ensure_b85_compat() -> None:
    """Python 3.15 rejects base85 groups with one trailing character.

    fpgen (used by Camoufox) encodes some lookup indices as a single ``!``
    and expects the older decoder's empty-bytes result. Keep the fallback
    local to the browser backend so core LASR stays stdlib-only.
    """
    import base64
    import binascii
    original = base64.b85decode
    if getattr(original, "_lasr_compat", False):
        return

    def b85decode(data, *args, **kwargs):
        try:
            return original(data, *args, **kwargs)
        except binascii.Error:
            text = (data.decode("ascii") if isinstance(data, (bytes, bytearray))
                    else data)
            if isinstance(text, str) and len(text) % 5 == 1:
                return original(text[:-1], *args, **kwargs)
            raise

    b85decode._lasr_compat = True  # type: ignore[attr-defined]
    base64.b85decode = cast(Any, b85decode)


class BrowserPageLimit(RuntimeError):
    pass

class _PinningProxy:
    """Loopback HTTP/CONNECT proxy that connects only to guard-validated IPs.

    Firefox resolves DNS itself and has no per-host resolver map, so a route
    guard alone leaves a rebinding window between check and connect. Routing
    browser traffic through this proxy moves the final resolution into
    ``NetworkGuard.resolve_checked`` and connects to the validated addresses.
    """

    MAX_HEAD = 64 * 1024

    def __init__(self, guard: Any, scope: Any):
        self.guard = guard
        self.scope = scope
        proxy = self

        class _Handler(socketserver.BaseRequestHandler):
            def handle(self) -> None:
                proxy._serve(self.request)

            def finish(self) -> None:
                try:
                    self.request.close()
                except OSError:
                    pass

        self._server = socketserver.ThreadingTCPServer(("127.0.0.1", 0),
                                                     _Handler)
        self._server.daemon_threads = True
        self._server.allow_reuse_address = True
        self.port = int(self._server.server_address[1])
        self._thread = threading.Thread(target=self._server.serve_forever,
                                        daemon=True, name="lasr-dns-pin-proxy")
        self._closed = False

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def start(self) -> "_PinningProxy":
        self._thread.start()
        return self

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        try:
            self._server.shutdown()
        except Exception:
            pass
        try:
            self._server.server_close()
        except Exception:
            pass

    @staticmethod
    def _deny(conn: socket.socket, status: int, reason: str) -> None:
        try:
            conn.sendall(
                f"HTTP/1.1 {status} {reason}\r\nContent-Length: 0\r\n"
                "Connection: close\r\n\r\n".encode("ascii"))
        except OSError:
            pass

    @staticmethod
    def _relay(left: socket.socket, right: socket.socket) -> None:
        sockets = [left, right]
        while True:
            try:
                readable, _, errored = select.select(sockets, [], sockets, 1.0)
            except (OSError, ValueError):
                return
            if errored:
                return
            for source in readable:
                try:
                    chunk = source.recv(65536)
                except OSError:
                    return
                if not chunk:
                    return
                target = right if source is left else left
                try:
                    target.sendall(chunk)
                except OSError:
                    return

    def _serve(self, client: socket.socket) -> None:
        try:
            client.settimeout(60)
        except OSError:
            return
        head = b""
        while b"\r\n\r\n" not in head:
            if len(head) > self.MAX_HEAD:
                self._deny(client, 431, "Request Header Fields Too Large")
                return
            try:
                chunk = client.recv(8192)
            except OSError:
                return
            if not chunk:
                return
            head += chunk
        header_end = head.find(b"\r\n\r\n") + 4
        head_block, rest = head[:header_end], head[header_end:]
        try:
            request_line = head_block.split(b"\r\n", 1)[0].decode("latin-1")
            method, target, _version = request_line.split(" ", 2)
        except (UnicodeDecodeError, ValueError):
            self._deny(client, 400, "Bad Request")
            return
        upper_method = method.upper()
        if upper_method == "CONNECT":
            parsed = urlsplit("//" + target)
            host = parsed.hostname
            port = parsed.port or 443
        else:
            parsed = urlsplit(target)
            if parsed.scheme not in {"http", "https"} or not parsed.hostname:
                self._deny(client, 400, "Bad Request")
                return
            host = parsed.hostname
            port = parsed.port or (443 if parsed.scheme == "https" else 80)
        if not host:
            self._deny(client, 400, "Bad Request")
            return
        allowed, _reason, addresses = self.guard.resolve_checked(
            host, port, scope=self.scope)
        if not allowed:
            self._deny(client, 403, "Forbidden")
            return
        try:
            upstream = connect_pinned_addresses(addresses, port, timeout=15.0)
        except OSError:
            self._deny(client, 502, "Bad Gateway")
            return
        try:
            upstream.settimeout(60)
            if upper_method == "CONNECT":
                client.sendall(
                    b"HTTP/1.1 200 Connection Established\r\n\r\n")
                if rest:
                    upstream.sendall(rest)
            else:
                upstream.sendall(head_block)
                if rest:
                    upstream.sendall(rest)
            self._relay(client, upstream)
        except OSError:
            pass
        finally:
            try:
                upstream.close()
            except OSError:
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

    def __init__(self, *, headless: bool | None = None, humanize: bool | None = None,
                 proxy_url: str | None = None, network_guard: Any = None,
                 never_list: Any = None, roe: Any = None,
                 extra_headers: dict[str, str] | None = None):
        self.headless = _env_flag("LASR_BROWSER_HEADLESS", True) if headless is None else headless
        self.humanize = _env_flag("LASR_BROWSER_HUMANIZE", True) if humanize is None else humanize
        self.proxy_url = proxy_url
        if network_guard is None:
            allow_private = os.environ.get(
                "LASR_ALLOW_PRIVATE_NETWORKS", "").strip().lower() in {
                    "1", "true", "yes", "on"}
            network_guard = NetworkGuard(allow_private=allow_private)
        self.network_guard = network_guard
        self.never_list = never_list
        self.roe = roe
        self.extra_headers: dict[str, str] = dict(extra_headers or {})
        self._camoufox: Any = None
        self._context: Any = None
        self._pinning_proxy: _PinningProxy | None = None
        self._network: list[dict[str, Any]] = []
        self._network_lock = threading.Lock()
        self._network_limit = MAX_NETWORK_BUFFER

    def start(self, scope: Any, identify: tuple[str, str],
              workspace: Path | None = None) -> None:
        _ensure_b85_compat()
        try:
            from camoufox.sync_api import Camoufox
        except ImportError as exc:
            raise BrowserUnavailable(INSTALL_HINT) from exc
        profile = Path(workspace) / "browser-profile" if workspace else None
        if profile is not None:
            profile.mkdir(parents=True, exist_ok=True)
        try:
            launch: dict[str, Any] = {
                "headless": self.headless, "humanize": self.humanize,
                "persistent_context": True,
                "user_data_dir": str(profile) if profile else None}
            if self.proxy_url:
                launch["proxy"] = {"server": self.proxy_url}
            elif self.network_guard is not None:
                pin_proxy = _PinningProxy(self.network_guard, scope).start()
                self._pinning_proxy = pin_proxy
                launch["firefox_user_prefs"] = {
                    "network.proxy.type": 1,
                    "network.proxy.http": "127.0.0.1",
                    "network.proxy.http_port": pin_proxy.port,
                    "network.proxy.ssl": "127.0.0.1",
                    "network.proxy.ssl_port": pin_proxy.port,
                    "network.proxy.no_proxies_on": "",
                    "network.proxy.allow_hijacking_localhost": True,
                }
            self._camoufox = Camoufox(**launch)
            self._context = self._camoufox.__enter__()
        except Exception as exc:  # missing browser binary, launch failure, ...
            self.close()
            raise BrowserUnavailable(f"{INSTALL_HINT} ({exc})") from exc
        context_headers = {**self.extra_headers, identify[0]: identify[1]}

        def _guard(route: Any) -> None:
            request = route.request
            parts = urlsplit(request.url)
            host = parts.hostname
            if parts.scheme in {"http", "https"}:
                try:
                    strict = parse_strict_url(request.url)
                except AmbiguousURLError:
                    route.abort()
                    return
                host = strict.host
                if self.never_list is not None and self.never_list.check_host(host) is not None:
                    route.abort()
                    return
            # Context-wide guard: every tab. Scope & RoE apply to main-frame
            # navigations; never-list and network guard apply to every http(s) request.
            in_scope = bool(host and scope.allows(host))
            if request.is_navigation_request() and request.frame.parent_frame is None:
                if not in_scope:
                    route.abort()
                    return
                if self.roe is not None and parts.scheme in {"http", "https"}:
                    decision = self.roe.evaluate(
                        "browser", {"action": "goto", "url": request.url})
                    if not decision.allowed:
                        route.abort()
                        return
            if parts.scheme in {"http", "https"} and self.network_guard is not None:
                try:
                    port = parts.port or (
                        443 if parts.scheme == "https" else 80)
                except ValueError:
                    port = None
                allowed, _reason = self.network_guard.check(
                    host, port, scope=scope)
                if not allowed:
                    route.abort()
                    return
            # Operator identity headers are for in-scope target hosts only and
            # never for third-party subresources (CDN, analytics, pixels).
            if context_headers and in_scope and parts.scheme in {"http", "https"}:
                merged = dict(getattr(request, "headers", None) or {})
                merged.update(context_headers)
                try:
                    route.continue_(headers=merged)
                except TypeError:
                    route.continue_()
                return
            route.continue_()

        self._context.route("**/*", _guard)

    def new_page(self, worker_key: str) -> Any:
        page = self._context.new_page()
        self._attach_network_listeners(page)
        return page

    def _attach_network_listeners(self, page: Any) -> None:
        """Record page request/response metadata via Playwright page events.

        No TLS MITM: the browser reports what it sent and received. Bodies
        are not read here; BrowserTool bounds and redacts before storing.
        """
        def record(item: dict[str, Any]) -> None:
            with self._network_lock:
                self._network.append(item)
                if len(self._network) > self._network_limit:
                    del self._network[:-self._network_limit]

        def on_request(request: Any) -> None:
            try:
                record({
                    "kind": "request",
                    "method": str(getattr(request, "method", "") or ""),
                    "url": str(getattr(request, "url", "") or ""),
                    "resource_type": str(
                        getattr(request, "resource_type", "") or ""),
                    "headers": dict(getattr(request, "headers", {}) or {}),
                    "post_data": getattr(request, "post_data", None),
                })
            except Exception:
                pass

        def on_response(response: Any) -> None:
            try:
                request = getattr(response, "request", None)
                record({
                    "kind": "response",
                    "url": str(getattr(response, "url", "") or ""),
                    "status": getattr(response, "status", None),
                    "request_method": (
                        str(getattr(request, "method", "") or "")
                        if request is not None else ""),
                    "headers": dict(getattr(response, "headers", {}) or {}),
                })
            except Exception:
                pass

        try:
            page.on("request", on_request)
            page.on("response", on_response)
        except Exception:
            pass

    def drain_network(self) -> list[dict[str, Any]]:
        with self._network_lock:
            records = list(self._network)
            self._network.clear()
        return records

    def close_page(self, page: Any) -> None:
        try:
            page.close()
        except Exception:
            pass

    def page_alive(self, page: Any) -> bool:
        try:
            return not page.is_closed()
        except Exception:
            return False

    def goto(self, page: Any, url: str) -> dict[str, Any]:
        response = page.goto(url, wait_until="domcontentloaded", timeout=30_000)
        return {"url": page.url, "title": page.title(),
                "status": response.status if response else None}

    def click(self, page: Any, selector: str) -> dict[str, Any]:
        page.click(selector, timeout=10_000)
        # Click may navigate; wait bounded so a following text read sees
        # the new page. Non-navigating clicks just time out here.
        try:
            page.wait_for_load_state("domcontentloaded", timeout=5_000)
        except Exception:
            pass
        return {"url": page.url, "title": page.title()}

    def fill(self, page: Any, selector: str, value: str) -> dict[str, Any]:
        page.fill(selector, value, timeout=10_000)
        return {"filled": selector}

    def press(self, page: Any, key: str) -> dict[str, Any]:
        page.keyboard.press(key)
        return {"pressed": key, "url": page.url}

    def text(self, page: Any) -> str:
        return page.inner_text("body", timeout=10_000)

    def links(self, page: Any) -> list[dict[str, Any]]:
        return page.evaluate(
            "() => Array.from(document.querySelectorAll('a[href]'))"
            ".map(a => ({href: a.href, text: (a.innerText || '').trim().slice(0, 200)}))")

    def forms(self, page: Any) -> list[dict[str, Any]]:
        return page.evaluate(
            "() => Array.from(document.querySelectorAll('form')).map(f => ({"
            "action: f.action, method: (f.method || 'get').toUpperCase(),"
            "inputs: Array.from(f.querySelectorAll('input,select,textarea'))"
            ".map(i => ({name: i.name || '', type: i.type || i.tagName.toLowerCase()}))}))")

    def eval(self, page: Any, js: str) -> Any:
        return page.evaluate(js)

    def challenge_click(self, page: Any) -> str:
        """Try clicking common Cloudflare/Turnstile challenge controls.

        Searches the main frame and child frames because Turnstile widgets
        usually live inside a cross-origin iframe. Returns the selector that
        was clicked, or an empty string when nothing matched.
        """
        selectors = (
            'input[type="checkbox"]', '.ctp-checkbox-label',
            '#challenge-stage', 'label[for*="challenge"]',
            'button[type="submit"]')
        frames = list(getattr(page, "frames", []) or [page])
        for frame in frames:
            for selector in selectors:
                try:
                    locator = frame.locator(selector).first
                    if locator.count() > 0:
                        locator.click(timeout=1500)
                        return selector
                except Exception:
                    continue
        return ""

    def screenshot(self, page: Any) -> bytes:
        return page.screenshot(full_page=False)

    def current_url(self, page: Any) -> str:
        return page.url if page else ""

    def cookies(self, page: Any = None) -> list[dict[str, Any]]:
        """Export context cookies (shared context, so page is optional)."""
        if self._context is None:
            return []
        try:
            return list(self._context.cookies() or [])
        except Exception:
            return []

    def add_cookies(self, cookies: list[dict[str, Any]]) -> None:
        if self._context is None or not cookies:
            return
        try:
            self._context.add_cookies(cookies)
        except Exception:
            pass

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
        self._camoufox = self._context = None
        if self._pinning_proxy is not None:
            try:
                self._pinning_proxy.close()
            except Exception:
                pass
            self._pinning_proxy = None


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
                 backend_factory: Callable[[], Any] | None = None,
                 max_tabs: int = 8,
                 canary_config: dict[str, Any] | None = None,
                 proxy_url: str | None = None,
                 network_guard: Any = None,
                 identities: Any = None,
                 waf: Any = None,
                 never_list: Any = None,
                 roe: Any = None,
                 extra_headers: dict[str, str] | None = None):
        self.store = store
        self.run_id = run_id
        self.workspace = Path(workspace)
        self.scope = scope
        self.host_registry: Any = None
        self.identify = identify
        self.canary_config = canary_config
        self.identities = identities
        self.waf = waf
        self.never_list = never_list
        self.roe = roe
        self.extra_headers: dict[str, str] = dict(extra_headers or {})
        self.pacer: Any = None
        self._backend = backend
        self.proxy_url = proxy_url
        if network_guard is None:
            allow_private = os.environ.get(
                "LASR_ALLOW_PRIVATE_NETWORKS", "").strip().lower() in {
                    "1", "true", "yes", "on"}
            network_guard = NetworkGuard(allow_private=allow_private)
        self.network_guard = network_guard
        self._factory = backend_factory or self._default_backend
        self._started = False
        self._thread = _BrowserThread()
        self._shots = 0
        self._lock = threading.Lock()
        self.max_tabs = max(1, int(max_tabs))
        # Tab pool in the ONE shared context. Only touched on the browser
        # thread (inside queued jobs), so no extra locking is needed.
        self._tabs: dict[str, Any] = {}
        self._current_tab: dict[str, str] = {}
        self._tab_counter = 0
        self._network_log: list[dict[str, Any]] = []
        # Single-flight start: one caller starts the backend, concurrent
        # callers wait and share the outcome. The old lockless lazy start
        # let two workers each create a backend; the second sync-API
        # start failed with sync-inside-asyncio (smol smoke 16 Dec 2026).
        self._start_cond = threading.Condition()
        self._starting = False
        self._start_generation = 0
        self._start_error: tuple[int, BaseException] | None = None

    def _default_backend(self) -> Any:
        kwargs: dict[str, Any] = {
            "network_guard": self.network_guard,
            "never_list": self.never_list,
            "roe": self.roe,
            "extra_headers": self.extra_headers,
        }
        if self.proxy_url:
            kwargs["proxy_url"] = self.proxy_url
        return CamoufoxBackend(**kwargs)

    # -- lifecycle ---------------------------------------------------------
    def _ensure_backend(self) -> Any:
        while True:
            with self._start_cond:
                if self._started:
                    return self._backend
                if self._starting:
                    generation = self._start_generation
                    while self._starting and self._start_generation == generation:
                        self._start_cond.wait()
                    if self._started:
                        return self._backend
                    if self._start_error and self._start_error[0] == generation:
                        # Same failure the starter saw; next action retries.
                        raise self._start_error[1]
                    continue
                self._starting = True
                self._start_generation += 1
                generation = self._start_generation
            try:
                backend = self._backend or self._factory()
                start_scope: Any = self.scope
                if self.host_registry is not None:
                    from .gate import ScopeView
                    start_scope = ScopeView(self.scope, self.host_registry)
                self._thread.call(
                    lambda: backend.start(start_scope, self.identify, self.workspace))
            except BaseException as exc:
                error = exc if isinstance(exc, BrowserUnavailable) else BrowserUnavailable(
                    f"{INSTALL_HINT} ({type(exc).__name__}: {exc})")
                with self._start_cond:
                    self._starting = False
                    self._start_error = (generation, error)
                    self._start_cond.notify_all()
                raise error
            with self._start_cond:
                self._backend = backend
                self._started = True
                self._starting = False
                self._start_error = None
                self._start_cond.notify_all()
            return backend

    def close(self) -> None:
        with self._start_cond:
            while self._starting:
                self._start_cond.wait()
            backend = self._backend if self._started else None
            self._started = False
        try:
            if backend is not None:
                def _close_all() -> None:
                    for page in list(self._tabs.values()):
                        try:
                            backend.close_page(page)
                        except Exception:
                            pass
                    self._tabs.clear()
                    self._current_tab.clear()
                    backend.close()
                self._thread.call(_close_all)
        except Exception:
            pass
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
            "screenshot": self._screenshot, "new_tab": self._new_tab,
            "close_tab": self._close_tab, "list_tabs": self._list_tabs,
            "network": self._network, "solve": self._solve,
        }.get(action)
        if handler is None:
            return {"error": "unknown_browser_action", "action": action,
                    "allowed": ["goto", "click", "fill", "press", "text",
                                "links", "forms", "eval", "screenshot",
                                "new_tab", "close_tab", "list_tabs",
                                "network", "solve"]}
        if action == "network":
            self._drain_network(action, context)
        try:
            result = handler(args, context)
        except BrowserUnavailable as exc:
            return {"error": "browser_unavailable", "message": str(exc)}
        except BrowserPageLimit as exc:
            return {"error": "browser_page_limit", "message": str(exc)}
        except Exception as exc:  # page errors go back to the model
            result = {"error": "browser_error", "action": action,
                      "message": f"{type(exc).__name__}: {exc}"}
        if action != "network":
            network = self._drain_network(action, context)
            if network and isinstance(result, dict):
                result = {**result, "network": network}
        result_payload = result if isinstance(result, dict) else {}
        browser_event = {
            "run_id": self.run_id, "action": action,
            "role": context.get("role"), "intent_id": context.get("intent_id"),
            "worker_id": context.get("worker_id"),
            "tab_id": result_payload.get("tab_id"),
            "url": result_payload.get("url"),
            "error": result_payload.get("error")}
        for key in ("evidence_sha256", "path", "byte_length"):
            if result_payload.get(key) is not None:
                browser_event[key] = result_payload[key]
        self.store.append("hunt.browser_action", browser_event)
        return result

    @staticmethod
    def _worker_key(context: dict[str, Any] | None) -> str:
        context = context or {}
        return str(context.get("worker_id") or context.get("intent_id")
                   or context.get("role") or "default")

    def _resolve_tab(self, backend: Any, worker_key: str,
                     tab_id: str | None, *, create: bool = True) -> tuple[str, Any]:
        """Browser-thread only: get or create a tab, recreating dead ones."""
        if tab_id:
            page = self._tabs.get(tab_id)
            if page is None:
                raise BrowserPageLimit(f"unknown tab_id {tab_id!r}; list_tabs first")
        else:
            tab_id = self._current_tab.get(worker_key)
            page = self._tabs.get(tab_id) if tab_id else None
            if page is None:
                if not create:
                    raise BrowserPageLimit("no open tab for this worker")
                if len(self._tabs) >= self.max_tabs:
                    raise BrowserPageLimit(
                        f"tab cap reached ({self.max_tabs} tabs in the shared "
                        "browser); close_tab before opening more")
                self._tab_counter += 1
                tab_id = f"tab-{self._tab_counter}"
                page = backend.new_page(worker_key)
                self._tabs[tab_id] = page
            assert tab_id is not None
            self._current_tab[worker_key] = tab_id
        assert tab_id is not None
        if not backend.page_alive(page):
            try:
                backend.close_page(page)
            except Exception:
                pass
            page = backend.new_page(worker_key)
            self._tabs[tab_id] = page
        return tab_id, page

    def _call(self, method: str, context: dict[str, Any] | None,
              args: dict[str, Any], *call_args: Any) -> Any:
        backend = self._ensure_backend()
        worker_key = self._worker_key(context)
        wanted_tab = str(args.get("tab_id") or "") or None

        def dispatch() -> tuple[str, Any]:
            tab_id, page = self._resolve_tab(backend, worker_key, wanted_tab)
            return tab_id, getattr(backend, method)(page, *call_args)

        tab_id, result = self._thread.call(dispatch)
        if isinstance(result, dict):
            result.setdefault("tab_id", tab_id)
        return result

    def _new_tab(self, args: dict[str, Any], context: dict[str, Any]) -> dict[str, Any]:
        backend = self._ensure_backend()
        worker_key = self._worker_key(context)

        def dispatch() -> str:
            if len(self._tabs) >= self.max_tabs:
                raise BrowserPageLimit(
                    f"tab cap reached ({self.max_tabs} tabs in the shared "
                    "browser); close_tab before opening more")
            self._tab_counter += 1
            tab_id = f"tab-{self._tab_counter}"
            self._tabs[tab_id] = backend.new_page(worker_key)
            self._current_tab[worker_key] = tab_id
            return tab_id

        tab_id = self._thread.call(dispatch)
        url = str(args.get("url") or "")
        if url:
            result = self._goto({**args, "tab_id": tab_id}, context)
            return {"action": "new_tab", **result, "tab_id": tab_id}
        return {"action": "new_tab", "tab_id": tab_id,
                "open_tabs": self._open_tab_count()}

    def _open_tab_count(self) -> int:
        return self._thread.call(lambda: len(self._tabs))

    def _close_tab(self, args: dict[str, Any], context: dict[str, Any]) -> dict[str, Any]:
        backend = self._ensure_backend()
        worker_key = self._worker_key(context)
        wanted = str(args.get("tab_id") or "") or None

        def dispatch() -> dict[str, Any]:
            tab_id = wanted or self._current_tab.get(worker_key)
            page = self._tabs.pop(tab_id, None) if tab_id else None
            if page is None:
                return {"error": "unknown_tab", "tab_id": tab_id}
            try:
                backend.close_page(page)
            except Exception:
                pass
            for key, current in list(self._current_tab.items()):
                if current == tab_id:
                    del self._current_tab[key]
            return {"action": "close_tab", "tab_id": tab_id,
                    "open_tabs": len(self._tabs)}

        return self._thread.call(dispatch)

    def _list_tabs(self, args: dict[str, Any], context: dict[str, Any]) -> dict[str, Any]:
        backend = self._ensure_backend()
        worker_key = self._worker_key(context)

        def dispatch() -> dict[str, Any]:
            tabs = [{"tab_id": tab_id, "url": backend.current_url(page),
                     "alive": backend.page_alive(page),
                     "current_for_you": self._current_tab.get(worker_key) == tab_id}
                    for tab_id, page in self._tabs.items()]
            return {"action": "list_tabs", "tabs": tabs, "open_tabs": len(tabs),
                    "max_tabs": self.max_tabs}

        return self._thread.call(dispatch)

    def _host_allowed(self, host: str | None) -> bool:
        if not host:
            return False
        if self.scope.allows(host):
            return True
        registry = self.host_registry
        return bool(registry is not None and registry.is_approved(host))

    def _scope_denied(self, url: str, host: str | None) -> dict[str, Any]:
        denial = {"error": "out_of_scope", "denied": True, "url": url,
                  "host": host, "allowed_hosts": list(self.scope.allowed_hosts),
                  "message": "browser navigation host is outside the hunt scope allowlist"}
        self.store.append("hunt.scope_denied",
                          {"run_id": self.run_id, "tool": "browser", **denial})
        return denial

    def _check_navigation_url(self, url: str) -> tuple[StrictURL | None, dict[str, Any] | None]:
        try:
            parsed = parse_strict_url(url)
        except AmbiguousURLError:
            return None, {"error": "invalid_url", "url": url,
                          "message": "only absolute http(s) URLs are accepted"}
        if not parsed.host:
            return None, {"error": "invalid_url", "url": url,
                          "message": "only absolute http(s) URLs are accepted"}
        if not self._host_allowed(parsed.host):
            return None, self._scope_denied(url, parsed.host)
        if self.never_list is not None:
            violation = self.never_list.check_host(parsed.host)
            if violation is not None:
                return None, {"error": "never_listed", "denied": True, "url": url,
                              "host": parsed.host, "message": violation.message}
        if self.roe is not None:
            decision = self.roe.evaluate("browser", {"action": "goto", "url": url})
            if not decision.allowed:
                return None, {"error": "roe_denied", "denied": True, "url": url,
                              "reason": decision.reason, "message": decision.reason}
        return parsed, None

    # -- network recorder ----------------------------------------------------
    @staticmethod
    def _sanitize_network_records(records: Any) -> list[dict[str, Any]]:
        if not isinstance(records, (list, tuple)):
            return []
        out: list[dict[str, Any]] = []
        for record in list(records)[:MAX_NETWORK_RECORDS]:
            if not isinstance(record, dict):
                continue
            item: dict[str, Any] = {}
            for key in ("kind", "method", "request_method", "resource_type"):
                if record.get(key) is not None:
                    item[key] = redact_secrets(str(record[key]))[:100]
            if record.get("url") is not None:
                item["url"] = redact_secrets(
                    str(record["url"]))[:MAX_NETWORK_URL_CHARS]
            if record.get("status") is not None:
                try:
                    item["status"] = int(record["status"])
                except (TypeError, ValueError):
                    pass
            headers = record.get("headers")
            if isinstance(headers, dict):
                clean: dict[str, str] = {}
                for key, value in list(headers.items())[:MAX_NETWORK_HEADERS]:
                    name = str(key)
                    if name.lower() in SECRET_HEADERS:
                        clean[name] = REDACTED
                    else:
                        clean[name] = redact_secrets(
                            str(value))[:MAX_NETWORK_HEADER_CHARS]
                item["headers"] = clean
            if record.get("post_data") is not None:
                item["post_data"] = redact_secrets(
                    str(record["post_data"]))[:MAX_NETWORK_POST_CHARS]
            out.append(item)
        return out

    def _drain_network(self, action: str,
                       context: dict[str, Any]) -> dict[str, Any] | None:
        backend = self._backend if self._started else None
        drain = getattr(backend, "drain_network", None)
        if drain is None:
            return None
        try:
            raw = self._thread.call(lambda: list(drain() or []))
        except Exception:
            return None
        records = self._sanitize_network_records(raw)
        if not records:
            return None
        with self._lock:
            self._network_log.extend(records)
            if len(self._network_log) > MAX_NETWORK_LOG:
                self._network_log = self._network_log[-MAX_NETWORK_LOG:]
        blob = json.dumps(records, sort_keys=True).encode("utf-8")
        digest = self.store.put_evidence(
            blob, "application/json", run_id=self.run_id, tool="browser",
            tool_call_id=str(context.get("_tool_call_id")
                             or context.get("call_id") or ""))
        self.store.append("browser.network", {
            "run_id": self.run_id, "action": action,
            "role": context.get("role"), "intent_id": context.get("intent_id"),
            "worker_id": context.get("worker_id"),
            "count": len(records), "evidence_sha256": digest,
            "records": records})
        for record in records:
            if record.get("kind") != "response":
                continue
            signals = detect_canary(
                status=record.get("status"),
                headers=record.get("headers"),
                url=str(record.get("url") or ""),
                config=self.canary_config)
            if signals:
                self.store.append("canary.detected", {
                    "run_id": self.run_id, "source": "browser",
                    "action": action,
                    "url": record.get("url"), "status": record.get("status"),
                    "evidence_sha256": digest,
                    "signals": public_canary_signals(signals)})
            if self.pacer is not None:
                host = (urlsplit(str(record.get("url") or "")).hostname
                        or "").lower().rstrip(".")
                if host:
                    self.pacer.observe(host, record.get("status"),
                                       record.get("headers"), signals)
        return {"count": len(records), "evidence_sha256": digest}

    # -- challenge handoff ---------------------------------------------------
    def _seed_identity_in_browser(self, backend: Any, identity_name: str,
                                  url: str) -> int:
        if not identity_name or self.identities is None:
            return 0
        if not self.identities.has(identity_name):
            return 0
        add = getattr(backend, "add_cookies", None)
        if add is None:
            return 0
        self.identities.seed_cookies(identity_name, url)
        jar = self.identities.jar_for(identity_name)
        page_host = (urlsplit(url).hostname or "").lower()
        items: list[dict[str, Any]] = []
        for cookie in list(jar):
            domain = str(cookie.domain or "").lstrip(".").lower()
            if page_host and domain and domain != page_host \
                    and not page_host.endswith("." + domain):
                continue
            items.append({
                "name": cookie.name, "value": cookie.value,
                "domain": cookie.domain or page_host,
                "path": cookie.path or "/", "secure": bool(cookie.secure),
            })
        if not items:
            return 0
        try:
            self._thread.call(lambda: add(items))
            return len(items)
        except Exception:
            return 0

    def _export_browser_cookies(self, backend: Any, worker_key: str,
                                tab_id: str | None) -> list[dict[str, Any]]:
        fn = getattr(backend, "cookies", None)
        if fn is None:
            return []

        def dispatch() -> list[dict[str, Any]]:
            _resolved, page = self._resolve_tab(
                backend, worker_key, tab_id, create=False)
            return [dict(item) for item in (fn(page) or [])
                    if isinstance(item, dict)]

        try:
            return list(self._thread.call(dispatch))
        except Exception:
            return []

    def _solve(self, args: dict[str, Any],
               context: dict[str, Any]) -> dict[str, Any]:
        """Browser challenge handoff: navigate, wait for clearance, sync."""
        url = str(args.get("url") or "")
        parsed, denial = self._check_navigation_url(url)
        if denial is not None or parsed is None:
            return denial or {"error": "invalid_url", "url": url}
        identity_name = str(args.get("identity") or "")
        vendor = str(args.get("vendor") or "").strip().lower()
        try:
            wait_seconds = float(args.get("wait_seconds", 5.0))
        except (TypeError, ValueError):
            wait_seconds = 5.0
        wait_seconds = max(0.0, min(wait_seconds, 30.0))
        backend = self._ensure_backend()
        worker_key = self._worker_key(context)
        seeded = self._seed_identity_in_browser(backend, identity_name, url)
        goto_result = self._goto(
            {k: v for k, v in args.items()
             if k not in {"identity", "wait_seconds", "vendor"}}, context)
        if isinstance(goto_result, dict) and goto_result.get("error"):
            return goto_result
        final_url = str((goto_result or {}).get("url") or url) \
            if isinstance(goto_result, dict) else url
        final_host = urlsplit(final_url).hostname or parsed.host
        tab_id = (goto_result.get("tab_id")
                  if isinstance(goto_result, dict) else None)
        deadline = time.monotonic() + wait_seconds
        cookies: list[dict[str, Any]] = []
        clearance: list[dict[str, str]] = []
        challenge_clicks: list[str] = []
        next_click = time.monotonic() + min(0.5, wait_seconds / 2.0)
        click_js = (
            "() => {"
            " const text = ((document.title || '') + ' ' +"
            " ((document.body && document.body.innerText) || '')).toLowerCase();"
            " const challenged = ['just a moment', 'checking your browser',"
            " 'verify you are human', 'attention required', 'challenge']"
            " .some(marker => text.includes(marker));"
            " if (!challenged) return '';"
            " const selectors = ['input[type=\"checkbox\"]',"
            " '.ctp-checkbox-label', '#challenge-stage',"
            " 'label[for*=\"challenge\"]', 'button[type=\"submit\"]'];"
            " for (const selector of selectors) {"
            "  const el = document.querySelector(selector);"
            "  if (el) { try { el.click(); return selector; } catch (e) {} }"
            " }"
            " return '';"
            "}")
        can_click = bool(
            hasattr(backend, "challenge_click")
            or (hasattr(backend, "eval") and callable(backend.eval)))
        while True:
            cookies = self._export_browser_cookies(backend, worker_key, tab_id)
            effective_vendor = vendor or infer_vendor_from_cookie_names(
                [item.get("name") for item in cookies])
            clearance = clearance_from_browser(cookies, effective_vendor)
            if not clearance and effective_vendor:
                clearance = clearance_from_browser(cookies, "")
            if clearance or time.monotonic() >= deadline:
                break
            now = time.monotonic()
            if can_click and now >= next_click and now < deadline:
                next_click = now + 0.75
                clicked = ""
                try:
                    if hasattr(backend, "challenge_click"):
                        clicked = self._call(
                            "challenge_click", context,
                            {**args, "tab_id": tab_id})
                    else:
                        clicked = self._call(
                            "eval", context,
                            {**args, "tab_id": tab_id}, click_js)
                except Exception:
                    clicked = ""
                if isinstance(clicked, str) and clicked.strip():
                    challenge_clicks.append(clicked.strip()[:80])
            time.sleep(min(0.1, max(0.01, deadline - time.monotonic())))
        effective_vendor = vendor or infer_vendor_from_cookie_names(
            [item.get("name") for item in cookies]) or infer_vendor_from_cookie_names(
                [item.get("name") for item in clearance])
        clearance_names = sorted({item["name"] for item in clearance})
        synced_identities: list[str] = []
        imported_names: set[str] = set()
        if self.identities is not None and identity_name and clearance:
            imported = self.identities.import_cookies(
                identity_name, list(clearance), url=final_url)
            if imported:
                synced_identities.append(identity_name)
                imported_names.update(imported)
        safe_cookies = [{
            "name": str(item.get("name") or ""),
            "domain": str(item.get("domain") or ""),
            "path": str(item.get("path") or "/"),
            "secure": bool(item.get("secure", False)),
        } for item in cookies]
        evidence_blob = json.dumps({
            "url": final_url, "vendor": effective_vendor,
            "cleared": bool(clearance),
            "clearance_cookie_names": clearance_names,
            "cookie_names": sorted(str(item.get("name") or "")
                                   for item in safe_cookies),
            "cookies": safe_cookies,
            "synced_identities": synced_identities,
        }, sort_keys=True).encode("utf-8")
        digest = self.store.put_evidence(
            evidence_blob, "application/json", run_id=self.run_id,
            tool="browser",
            tool_call_id=str(context.get("_tool_call_id")
                             or context.get("call_id") or ""))
        waf_decision = None
        if self.waf is not None and clearance and final_host:
            waf_decision = self.waf.record_clearance(
                final_host, clearance, vendor=effective_vendor,
                source="browser_solve")
        event_payload = {
            "run_id": self.run_id, "url": final_url, "host": final_host,
            "vendor": effective_vendor, "cleared": bool(clearance),
            "clearance_cookie_names": clearance_names,
            "challenge_clicks": len(challenge_clicks),
            "cookie_count": len(cookies),
            "seeded_cookie_count": seeded,
            "synced_identities": synced_identities,
            "synced_cookie_count": len(imported_names),
            "identity": identity_name or None,
            "evidence_sha256": digest,
            "role": context.get("role"),
            "intent_id": context.get("intent_id"),
        }
        self.store.append("browser.challenge_solved", event_payload)
        return {
            "action": "solve", "url": final_url,
            "status": (goto_result.get("status")
                       if isinstance(goto_result, dict) else None),
            "cleared": bool(clearance),
            "vendor": effective_vendor,
            "clearance_cookie_names": clearance_names,
            "challenge_clicks": len(challenge_clicks),
            "cookie_count": len(cookies),
            "seeded_cookie_count": seeded,
            "synced_identities": synced_identities,
            "synced_cookie_count": len(imported_names),
            "storage_cookie_names": sorted(
                str(item.get("name") or "") for item in safe_cookies),
            "evidence_sha256": digest,
            "waf": (waf_decision if waf_decision is not None else None),
            "tab_id": tab_id,
        }

    def _network(self, args: dict[str, Any],
                 context: dict[str, Any]) -> dict[str, Any]:
        limit = max(1, min(int(args.get("limit") or 50), MAX_NETWORK_RECORDS))
        with self._lock:
            records = list(self._network_log[-limit:])
            total = len(self._network_log)
        return {"action": "network", "records": records,
                "count": len(records), "total": total}

    # -- actions -------------------------------------------------------------
    def _goto(self, args: dict[str, Any], context: dict[str, Any]) -> dict[str, Any]:
        url = str(args.get("url") or "")
        parsed, denial = self._check_navigation_url(url)
        if denial is not None or parsed is None:
            return denial or {"error": "invalid_url", "url": url}
        host = (parsed.host or "").lower().rstrip(".")
        if self.pacer is not None:
            paused = self.pacer.paused(host)
            if paused is not None:
                return {"error": "host_paused", "host": host, "url": url,
                        "retry_after_seconds": paused["retry_after_seconds"],
                        "paused_until": paused["paused_until"],
                        "message": (f"host {host} is paused after repeated "
                                    f"blocks; retry in {paused['retry_after_seconds']}s")}
            with self.pacer.slot(host):
                result = self._call("goto", context, args, url)
        else:
            result = self._call("goto", context, args, url)
        final_url = str(result.get("url") or url) if isinstance(result, dict) else url
        if final_url:
            _final_parsed, final_denial = self._check_navigation_url(final_url)
            if final_denial is not None:
                return final_denial
        self.store.append("hunt.browser_navigation",
                          {"run_id": self.run_id, "url": final_url,
                           "title": result.get("title") if isinstance(result, dict) else None,
                           "status": result.get("status") if isinstance(result, dict) else None})
        return {"action": "goto", **(result if isinstance(result, dict) else {"url": final_url})}

    def _click(self, args: dict[str, Any], context: dict[str, Any]) -> dict[str, Any]:
        selector = str(args.get("selector") or "")
        if not selector:
            return {"error": "selector_required"}
        result = self._call("click", context, args, selector)
        url = str(result.get("url") or "") if isinstance(result, dict) else ""
        if url:
            _parsed, denial = self._check_navigation_url(url)
            if denial is not None:
                return denial
        return {"action": "click", "selector": selector,
                **(result if isinstance(result, dict) else {})}

    def _fill(self, args: dict[str, Any], context: dict[str, Any]) -> dict[str, Any]:
        selector = str(args.get("selector") or "")
        if not selector:
            return {"error": "selector_required"}
        result = self._call("fill", context, args, selector, str(args.get("value") or ""))
        return {"action": "fill", "selector": selector,
                **(result if isinstance(result, dict) else {})}

    def _press(self, args: dict[str, Any], context: dict[str, Any]) -> dict[str, Any]:
        key = str(args.get("key") or "")
        if not key:
            return {"error": "key_required"}
        result = self._call("press", context, args, key)
        return {"action": "press", "key": key,
                **(result if isinstance(result, dict) else {})}

    def _text(self, args: dict[str, Any], context: dict[str, Any]) -> dict[str, Any]:
        text = str(self._call("text", context, args) or "")
        return {"action": "text", "url": self._call("current_url", context, args),
                "text": text[:MAX_TEXT_CHARS], "truncated": len(text) > MAX_TEXT_CHARS,
                "char_length": len(text)}

    def _links(self, args: dict[str, Any], context: dict[str, Any]) -> dict[str, Any]:
        links = list(self._call("links", context, args) or [])
        return {"action": "links", "url": self._call("current_url", context, args),
                "links": links[:MAX_LINKS], "truncated": len(links) > MAX_LINKS,
                "total": len(links)}

    def _forms(self, args: dict[str, Any], context: dict[str, Any]) -> dict[str, Any]:
        forms = list(self._call("forms", context, args) or [])
        return {"action": "forms", "url": self._call("current_url", context, args),
                "forms": forms[:MAX_FORMS], "truncated": len(forms) > MAX_FORMS,
                "total": len(forms)}

    def _eval(self, args: dict[str, Any], context: dict[str, Any]) -> dict[str, Any]:
        js = str(args.get("js") or "")
        if not js.strip():
            return {"error": "js_required"}
        value = self._call("eval", context, args, js)
        rendered = value if isinstance(value, (str, int, float, bool, list, dict)) \
            or value is None else str(value)
        if isinstance(rendered, str) and len(rendered) > MAX_TEXT_CHARS:
            rendered = rendered[:MAX_TEXT_CHARS]
        return {"action": "eval", "result": rendered}

    def _screenshot(self, args: dict[str, Any], context: dict[str, Any]) -> dict[str, Any]:
        raw = self._call("screenshot", context, args)
        if not isinstance(raw, (bytes, bytearray)):
            return {"error": "browser_error", "message": "backend returned no screenshot bytes"}
        with self._lock:
            self._shots += 1
            number = self._shots
        shots_dir = self.workspace / "screenshots"
        shots_dir.mkdir(parents=True, exist_ok=True)
        path = shots_dir / f"shot-{int(time.time())}-{number}.png"
        path.write_bytes(bytes(raw))
        digest = self.store.put_evidence(
            bytes(raw), "image/png", run_id=self.run_id, tool="browser",
            tool_call_id=str(context.get("_tool_call_id")
                             or context.get("call_id") or ""))
        return {"action": "screenshot", "path": str(path.relative_to(self.workspace)),
                "byte_length": len(raw), "evidence_sha256": digest,
                "url": self._call("current_url", context, args)}
