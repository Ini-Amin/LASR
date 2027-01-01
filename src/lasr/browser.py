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
Optional: drain_network(page=None) and drain_page_events(page=None)
(dialog/console/pageerror records captured via page listeners; dialog is
the XSS execution signal). Buffers are per page so concurrent probes in
different tabs never drain each other's events; page=None drains all.
"""
from __future__ import annotations

import inspect
import contextlib
import hashlib
try:
    import fcntl
except ImportError:  # pragma: no cover - non-POSIX platforms
    fcntl = None  # type: ignore[assignment]
import json
import os
import queue
import random
import re
import secrets
import select
import socket
import socketserver
import threading
import time
from pathlib import Path
from typing import Any, Callable, Iterator, Mapping, cast
import urllib.request
from urllib.parse import urlsplit

from .canary import detect_canary, public_canary_signals
from .captcha import CaptchaVault, detect_from_html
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
MAX_NETWORK_BODY_CHARS = 8192
MAX_PAGE_EVENTS = 200
MAX_PAGE_EVENT_LOG = 500
MAX_PAGE_EVENT_BUFFER = 500
MAX_PAGE_EVENT_TEXT_CHARS = 500

_XSS_NONCE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{7,63}$")


def valid_xss_nonce(nonce: str) -> bool:
    return bool(_XSS_NONCE_RE.match(nonce or ""))


def xss_canary_js(nonce: str) -> str:
    """JS expression a payload embeds so execution is provable three ways.

    Stamps the nonce on ``<html data-lasr-xss>`` and ``window.__lasr_xss``,
    logs it to the console, and raises an alert carrying it. The
    dialog/console hooks capture the last two; xss_probe reads the DOM
    stamp back via eval (a window property alone is invisible when eval
    runs in an isolated world, as Firefox/Camoufox does). A reflected
    marker alone produces none of these signals.
    """
    if not valid_xss_nonce(nonce):
        raise ValueError("xss nonce must be 8-64 chars of [A-Za-z0-9_-]")
    # Single quotes only: the nonce charset excludes quotes, and double
    # quotes would break out of a double-quoted HTML attribute payload
    # such as <svg onload="...canary..."> before the JS ever runs.
    return (f"document.documentElement.setAttribute('data-lasr-xss','{nonce}');"
            f"window.__lasr_xss='{nonce}';"
            f"console.log('LASR_XSS_'+'{nonce}');alert('{nonce}')")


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

_BROWSER_CHALLENGE_HOSTS: frozenset[str] = frozenset({
    "www.google.com",
    "www.gstatic.com",
    "www.recaptcha.net",
    "recaptcha.net",
    "challenges.cloudflare.com",
    "hcaptcha.com",
    "js.hcaptcha.com",
    "newassets.hcaptcha.com",
    "api.hcaptcha.com",
    "imgs.hcaptcha.com",
    "geo.captcha-delivery.com",
    "ct.captcha-delivery.com",
    "js.datadome.co",
    "api-js.datadome.co",
})

# Dedicated read-only public library/font/telemetry CDN hosts.
_BROWSER_STATIC_ASSET_HOSTS: frozenset[str] = frozenset({
    "cdnjs.cloudflare.com",
    "cdn.jsdelivr.net",
    "unpkg.com",
    "fonts.googleapis.com",
    "fonts.gstatic.com",
    "use.typekit.net",
    "browser.sentry-cdn.com",
    "js.sentry-cdn.com",
})

# Tenant-prefixed WAF/widget SDK domains (leading dot enforces label boundary).
_BROWSER_CHALLENGE_SUFFIXES: tuple[str, ...] = (
    ".awswaf.com",
    ".captcha-delivery.com",
    ".datadome.co",
    ".hcaptcha.com",
    ".arkoselabs.com",
    ".funcaptcha.com",
    ".geetest.com",
    ".px-cdn.net",
    ".px-cloud.net",
    ".perimeterx.net",
    ".kasada.io",
)


def _extra_browser_asset_hosts() -> frozenset[str]:
    raw = os.environ.get("LASR_BROWSER_ASSET_HOSTS", "").strip()
    if not raw:
        return frozenset()
    return frozenset(
        h.strip().lower().rstrip(".")
        for h in raw.split(",")
        if h.strip()
    )


def _host_matches_subresource_pattern(norm_host: str, pattern: str) -> bool:
    pat = str(pattern or "").strip().lower().rstrip(".")
    if not pat or not norm_host:
        return False
    if pat.startswith("*."):
        suffix = pat[1:]
    elif pat.startswith("."):
        suffix = pat
    else:
        return norm_host == pat
    # Require at least two domain labels (e.g. ".awswaf.com") so broad TLD
    # wildcards like "*.com" or ".net" are never accepted.
    if suffix.count(".") < 2 or suffix.endswith(".") or ".." in suffix:
        return False
    return norm_host.endswith(suffix) and len(norm_host) > len(suffix)


def _is_allowed_browser_subresource(
    norm_host: str,
    *,
    allow_challenge_hosts: bool,
    extra_patterns: frozenset[str],
    auth_patterns: frozenset[str] = frozenset(),
) -> bool:
    if allow_challenge_hosts and (
        norm_host in _BROWSER_CHALLENGE_HOSTS
        or norm_host in _BROWSER_STATIC_ASSET_HOSTS
        or any(
            norm_host.endswith(sfx) and len(norm_host) > len(sfx)
            for sfx in _BROWSER_CHALLENGE_SUFFIXES
        )
    ):
        return True
    if any(_host_matches_subresource_pattern(norm_host, pat) for pat in auth_patterns):
        return True
    return any(
        _host_matches_subresource_pattern(norm_host, pat)
        for pat in extra_patterns
    )


class _PinningProxy:
    """Loopback HTTP/CONNECT proxy that connects only to guard-validated IPs.

    Firefox resolves DNS itself and has no per-host resolver map, so a route
    guard alone leaves a rebinding window between check and connect. Routing
    browser traffic through this proxy moves the final resolution into
    ``NetworkGuard.resolve_checked`` and connects to the validated addresses.
    """

    MAX_HEAD = 64 * 1024

    def __init__(self, guard: Any, scope: Any, never_list: Any = None, *,
                 allow_challenge_hosts: bool = True,
                 extra_subresource_hosts: set[str] | frozenset[str] | None = None):
        self.guard = guard
        self.scope = scope
        self.never_list = never_list
        self.allow_challenge_hosts = bool(allow_challenge_hosts)
        extra = set(_extra_browser_asset_hosts())
        if extra_subresource_hosts:
            extra.update(
                str(h).strip().lower().rstrip(".")
                for h in extra_subresource_hosts
                if str(h).strip()
            )
        self.extra_subresource_hosts: frozenset[str] = frozenset(extra)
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
        # Scope is enforced per-request by Playwright's route guard (see
        # CamoufoxBackend.start), which runs after TLS termination and can
        # distinguish main-frame navigations / WebSocket handshakes from
        # subresource traffic. This proxy cannot: HTTPS requests arrive as
        # opaque CONNECT tunnels, so denying out-of-scope hosts here kills
        # every third-party subresource an in-scope page legitimately needs
        # (SSO tenant session APIs, CDNs, analytics) and SSO-backed SPAs
        # stall on blank pages waiting for those responses. The proxy still
        # enforces the never-list and NetworkGuard private/reserved-address
        # DNS pinning on every destination before tunneling.
        _ = _is_allowed_browser_subresource  # retained for API compatibility
        if self.never_list is not None \
                and self.never_list.check_host(host) is not None:
            self._deny(client, 403, "Forbidden")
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
                # Rewrite the absolute-form request target a proxy
                # receives into origin-form for the upstream server.
                # Forwarding absolute-form verbatim breaks static-file
                # handlers that match on the raw path (Express
                # serve-static fell back to index.html for every asset,
                # so SPAs never bootstrapped in the browser).
                origin = parsed.path or "/"
                if parsed.query:
                    origin += "?" + parsed.query
                lines = head_block.split(b"\r\n")
                lines[0] = f"{method} {origin} {_version}".encode("latin-1")
                # Force one request per proxy connection: a kept-alive
                # connection would relay later absolute-form requests
                # verbatim past this rewrite.
                lines = [lines[0], b"Connection: close"] + [
                    line for line in lines[1:]
                    if not line.lower().startswith(
                        (b"connection:", b"proxy-connection:"))]
                upstream.sendall(b"\r\n".join(lines))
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





_RECAPTCHA_API_URLS = {
    "render": "https://www.google.com/recaptcha/api.js?render=explicit",
    "enterprise": "https://www.google.com/recaptcha/enterprise.js?render=explicit",
}


def _fetch_url_text(url: str, *, cap: int, timeout: float = 20.0) -> str:
    request = urllib.request.Request(
        url, headers={"User-Agent": "Mozilla/5.0 LASR Self-Complete Captcha"})
    with urllib.request.urlopen(request, timeout=timeout) as response:
        raw = response.read(cap)
    return raw.decode("utf-8", errors="replace")


def _fetch_recaptcha_api(mode: str, *, timeout: float = 20.0) -> str:
    """Download the public reCAPTCHA loader script text (bounded).

    Only the two hardcoded Google loader URLs are ever fetched. Used by
    the Self-Complete Captcha CSP recovery: when the target page CSP
    blocks the loader script element, the script text is executed via
    the debugger-level evaluate channel instead (which page CSP does
    not govern), still inside the target origin.
    """
    url = _RECAPTCHA_API_URLS.get(str(mode or "render").lower())
    if url is None:
        return ""
    return _fetch_url_text(url, cap=2_000_000, timeout=timeout)


_RECAPTCHA_MAIN_RE = re.compile(
    r"https://www\.gstatic\.com/recaptcha/releases/"
    r"[A-Za-z0-9_-]+/recaptcha__[a-z]+(?:-[a-z]+)*\.js")


def _fetch_recaptcha_main(api_text: str, *, timeout: float = 20.0) -> str:
    """Fetch the versioned main reCAPTCHA script referenced by api.js.

    The URL is extracted from loader text we just downloaded and must
    match the allowlisted gstatic recaptcha/releases shape exactly.
    """
    match = _RECAPTCHA_MAIN_RE.search(str(api_text or ""))
    if match is None:
        return ""
    return _fetch_url_text(match.group(0), cap=3_000_000, timeout=timeout)


_RECAPTCHA_HOSTS = (
    "www.google.com", "www.gstatic.com",
    "www.recaptcha.net", "recaptcha.net",
)


_WIDGET_DETECT_JS = (
    "() => { const iframes = Array.from(document.querySelectorAll('iframe'));"
    " const anchor = iframes.find(f => (f.src || '')"
    ".includes('/api2/anchor')"
    " || (f.src || '').includes('/recaptcha/enterprise/anchor'));"
    " const el = document.querySelector('.g-recaptcha,[data-sitekey]');"
    " let box = null;"
    " if (anchor) { const r = anchor.getBoundingClientRect();"
    " box = {w: r.width, h: r.height}; }"
    " return {has_anchor_iframe: !!anchor, anchor_box: box,"
    " data_size: el ? (el.getAttribute('data-size') || '') : '',"
    " has_sitekey: !!el,"
    " data_callback: el ? (el.getAttribute('data-callback') || '') : ''};"
    " }"
)


def _frame_summary(frame: Mapping[str, Any]) -> dict[str, str]:
    """Host+path only frame record (drops sitekey/origin query data)."""
    raw_url = str(frame.get("url") or "")
    parts = urlsplit(raw_url)
    clean_url = (
        f"{parts.scheme}://{parts.netloc}{parts.path}" if parts.netloc
        else parts.path)
    return {"name": str(frame.get("name") or ""), "url": clean_url}


def _combined_recovery_scope(scope: Any) -> Any:
    """Target scope plus reCAPTCHA infrastructure hosts.

    The MITM recovery proxy/guard must still let the widget's own
    subresources (loader + main script + anchor iframe) reach Google;
    everything else stays bound by the original target scope.
    """
    from .tools_base import HuntScope
    hosts = set(getattr(scope, "allowed_hosts", ()) or ())
    hosts.update(_RECAPTCHA_HOSTS)
    return HuntScope(tuple(sorted(hosts)))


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
                 extra_headers: dict[str, str] | None = None,
                 ignore_https_errors: bool = False,
                 user_agent: str | None = None,
                 auth_hosts: list[str] | tuple[str, ...] | set[str] | frozenset[str] | None = None):
        self.headless = _env_flag("LASR_BROWSER_HEADLESS", True) if headless is None else headless
        self.humanize = _env_flag("LASR_BROWSER_HUMANIZE", True) if humanize is None else humanize
        self.proxy_url = proxy_url
        self.ignore_https_errors = bool(ignore_https_errors)
        self.user_agent = (
            user_agent.strip()
            if isinstance(user_agent, str) and user_agent.strip() else None
        )
        self.auth_hosts: frozenset[str] = frozenset(
            str(h).strip().lower().rstrip(".")
            for h in (auth_hosts or ())
            if str(h).strip()
        )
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
        self._contexts: dict[str, Any] = {}
        self._page_context: dict[int, str] = {}
        self._route_guard: Callable[[Any], None] | None = None
        self._scope: Any = None
        self._pinning_proxy: _PinningProxy | None = None
        # Per-page buffers keyed by id(page): concurrent tabs must never
        # drain each other's dialog/console/network records.
        self._network: dict[int, list[dict[str, Any]]] = {}
        self._network_lock = threading.Lock()
        self._network_limit = MAX_NETWORK_BUFFER
        self._page_events: dict[int, list[dict[str, Any]]] = {}
        self._page_events_lock = threading.Lock()
        self._page_events_limit = MAX_PAGE_EVENT_BUFFER

    def start(self, scope: Any, identify: tuple[str, str],
              workspace: Path | None = None) -> None:
        _ensure_b85_compat()
        try:
            from camoufox.sync_api import Camoufox
        except ImportError as exc:
            raise BrowserUnavailable(INSTALL_HINT) from exc
        profile = Path(workspace) / "browser-profile" if workspace else None
        if profile is not None:
            profile.mkdir(parents=True, exist_ok=True, mode=0o700)
            try:
                os.chmod(profile, 0o700)
            except OSError:
                pass
        try:
            launch: dict[str, Any] = {
                "headless": self.headless, "humanize": self.humanize,
                "persistent_context": True,
                "user_data_dir": str(profile) if profile else None}
            if self.proxy_url:
                launch["proxy"] = {"server": self.proxy_url}
                # Firefox skips the configured proxy for loopback by default;
                # route loopback through the recording proxy so scope is checked.
                launch["firefox_user_prefs"] = {
                    "network.proxy.type": 1,
                    "network.proxy.no_proxies_on": "",
                    "network.proxy.allow_hijacking_localhost": True,
                }
            elif self.network_guard is not None:
                pin_proxy = _PinningProxy(
                    self.network_guard, scope, self.never_list).start()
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
            if self.ignore_https_errors:
                launch["ignore_https_errors"] = True
            if self.user_agent:
                # Set both HTTP User-Agent and JS navigator.userAgent inside
                # Camoufox's CAMOU_CONFIG so client-side fingerprinting does
                # not observe a mismatched Firefox UA alongside the override.
                camou_cfg = dict(launch.get("config") or {})
                camou_cfg["navigator.userAgent"] = self.user_agent
                camou_cfg["headers.User-Agent"] = self.user_agent
                launch["config"] = camou_cfg
                launch["i_know_what_im_doing"] = True
            self._camoufox = Camoufox(**launch)
            self._context = self._camoufox.__enter__()
            self._active_profile = profile
            self._harden_profile_files(profile)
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
            # navigations (with optional login-only auth_hosts allowlist for IdP
            # redirects); never-list and network guard apply to every http(s) request.
            in_scope = bool(host and scope.allows(host))
            norm_h = (host or "").lower().rstrip(".")
            in_auth_hosts = bool(
                norm_h and any(
                    _host_matches_subresource_pattern(norm_h, pat)
                    for pat in self.auth_hosts
                )
            )
            try:
                main_frame_nav = (request.is_navigation_request()
                                  and request.frame.parent_frame is None)
            except Exception:
                # Frame metadata is unavailable for some redirects; fail closed.
                route.abort()
                return
            if main_frame_nav:
                if not in_scope and not in_auth_hosts:
                    route.abort()
                    return
                if self.roe is not None and in_scope and parts.scheme in {"http", "https"}:
                    decision = self.roe.evaluate(
                        "browser", {"action": "goto", "url": request.url})
                    if not decision.allowed:
                        route.abort()
                        return
            # WebSocket handshakes establish persistent channels and are
            # navigation-like; abort out-of-scope ones at the guard. Plain
            # subresource/XHR traffic to out-of-scope hosts (the app's own
            # SSO tenants, CDNs, analytics) is allowed through the CONNECT
            # tunnel and remains subject to never-list + DNS pinning below.
            try:
                resource_type = str(request.resource_type or "")
            except Exception:
                resource_type = ""
            if resource_type == "websocket" and not in_scope:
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

        self._route_guard = _guard
        self._scope = scope
        self._contexts = {"default": self._context}
        self._page_context = {}
        self._context.route("**/*", _guard)

    def _resolve_context(
        self,
        *,
        actor: str | None = None,
        page: Any = None,
    ) -> Any:
        if self._context is None:
            return None
        name = str(actor or "").strip().lower()
        if not name and page is not None:
            name = self._page_context.get(id(page), "default")
        if not name:
            name = "default"
        existing = self._contexts.get(name)
        if existing is not None:
            return existing
        browser = getattr(self._context, "browser", None)
        if browser is None or not hasattr(browser, "new_context"):
            return self._context
        ctx_kwargs: dict[str, Any] = {}
        if self.user_agent:
            ctx_kwargs["user_agent"] = self.user_agent
        if self.ignore_https_errors:
            ctx_kwargs["ignore_https_errors"] = True
        try:
            ctx = browser.new_context(**ctx_kwargs)
        except TypeError:
            ctx = browser.new_context()
        if self._route_guard is not None:
            ctx.route("**/*", self._route_guard)
        self._contexts[name] = ctx
        return ctx

    def new_page(self, worker_key: str, actor: str = "default") -> Any:
        norm_actor = str(actor or "default").strip().lower() or "default"
        ctx = self._resolve_context(actor=norm_actor)
        page = ctx.new_page()
        self._page_context[id(page)] = norm_actor
        self._attach_network_listeners(page)
        self._attach_page_listeners(page)
        return page

    def _attach_page_listeners(self, page: Any) -> None:
        """Capture dialog/console/pageerror events via Playwright page events.

        The dialog hook is the deterministic XSS execution signal: a payload
        that only reflects never fires it. Dialogs are recorded, then
        dismissed so navigation and later actions never hang on an alert.
        """
        def record(item: dict[str, Any]) -> None:
            item.setdefault("url", str(getattr(page, "url", "") or ""))
            item.setdefault("ts", time.time())
            with self._page_events_lock:
                buf = self._page_events.setdefault(id(page), [])
                buf.append(item)
                if len(buf) > self._page_events_limit:
                    del buf[:-self._page_events_limit]

        def on_dialog(dialog: Any) -> None:
            try:
                record({
                    "kind": "dialog",
                    "type": str(getattr(dialog, "type", "") or ""),
                    "message": str(getattr(dialog, "message", "") or ""),
                    "default_value": str(
                        getattr(dialog, "default_value", "") or ""),
                })
            except Exception:
                pass
            try:
                dialog.dismiss()
            except Exception:
                pass

        def on_console(message: Any) -> None:
            try:
                record({
                    "kind": "console",
                    "type": str(getattr(message, "type", "") or ""),
                    "text": str(getattr(message, "text", "") or ""),
                })
            except Exception:
                pass

        def on_pageerror(error: Any) -> None:
            try:
                record({"kind": "pageerror", "message": str(error or "")})
            except Exception:
                pass

        for event, handler in (("dialog", on_dialog),
                               ("console", on_console),
                               ("pageerror", on_pageerror)):
            try:
                page.on(event, handler)
            except Exception:
                pass

    def drain_page_events(self, page: Any = None) -> list[dict[str, Any]]:
        with self._page_events_lock:
            if page is not None:
                return self._page_events.pop(id(page), [])
            records = [item for buf in self._page_events.values()
                       for item in buf]
            self._page_events.clear()
        return records

    def _attach_network_listeners(self, page: Any) -> None:
        """Record page request/response metadata via Playwright page events.

        No TLS MITM: the browser reports what it sent and received. Bodies
        are not read here; BrowserTool bounds and redacts before storing.
        """
        def record(item: dict[str, Any]) -> None:
            with self._network_lock:
                buf = self._network.setdefault(id(page), [])
                buf.append(item)
                if len(buf) > self._network_limit:
                    del buf[:-self._network_limit]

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
                status_val = getattr(response, "status", None)
                hdrs = dict(getattr(response, "headers", {}) or {})
                res_type = (
                    str(getattr(request, "resource_type", "") or "").lower()
                    if request is not None else ""
                )
                ctype = next(
                    (str(v).lower() for k, v in hdrs.items()
                     if str(k).lower() == "content-type"),
                    "",
                )
                body_preview: str | None = None
                text_eligible = (
                    res_type in ("xhr", "fetch", "document")
                    or ctype.startswith((
                        "application/json",
                        "application/problem+json",
                        "application/xml",
                        "application/javascript",
                        "text/",
                    ))
                )
                if (
                    text_eligible
                    and status_val not in (204, 301, 302, 303, 304, 307, 308)
                ):
                    text_fn = getattr(response, "text", None)
                    if callable(text_fn):
                        try:
                            raw_txt = text_fn()
                            if isinstance(raw_txt, str) and raw_txt:
                                body_preview = raw_txt[: MAX_NETWORK_BODY_CHARS * 2]
                        except Exception:
                            body_preview = None
                rec: dict[str, Any] = {
                    "kind": "response",
                    "url": str(getattr(response, "url", "") or ""),
                    "status": status_val,
                    "request_method": (
                        str(getattr(request, "method", "") or "")
                        if request is not None else ""),
                    "resource_type": res_type,
                    "content_type": ctype[:160],
                    "headers": hdrs,
                }
                if body_preview is not None:
                    rec["body_preview"] = body_preview
                record(rec)
            except Exception:
                pass

        try:
            page.on("request", on_request)
            page.on("response", on_response)
        except Exception:
            pass

    def drain_network(self, page: Any = None) -> list[dict[str, Any]]:
        with self._network_lock:
            if page is not None:
                return self._network.pop(id(page), [])
            records = [item for buf in self._network.values()
                       for item in buf]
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

    def goto(self, page: Any, url: str, *, wait_until: str = "load",
             timeout_ms: int = 60_000) -> dict[str, Any]:
        bounded = max(1_000, min(int(timeout_ms or 60_000), 180_000))
        if wait_until not in ("load", "domcontentloaded", "networkidle",
                              "commit"):
            wait_until = "load"
        response = page.goto(url, wait_until=wait_until, timeout=bounded)
        return {"url": page.url, "title": page.title(),
                "status": response.status if response else None,
                "wait_until": wait_until}

    def _element_point(
        self, page: Any, selector: str,
    ) -> tuple[dict[str, Any] | None, Any]:
        """Centre point (+size) of selector in page coordinates.

        Searches the main frame and child frames via evaluate (no
        actionability gates), scrolling the element into view first.
        """
        frames = list(getattr(page, "frames", []) or [page])
        for frame in frames:
            try:
                pt = frame.evaluate(
                    "(sel) => { const el = document.querySelector(sel);"
                    " if (!el) return null;"
                    " el.scrollIntoView({block: 'center', inline: 'center'});"
                    " const r = el.getBoundingClientRect();"
                    " if (!r.width && !r.height) return null;"
                    " return {x: r.left + r.width / 2,"
                    " y: r.top + r.height / 2, w: r.width, h: r.height}; }",
                    selector)
            except Exception:
                continue
            if not isinstance(pt, dict) or pt.get("x") is None:
                continue
            try:
                handle = frame.frame_element()
                box = handle.bounding_box() if handle is not None else None
            except Exception:
                box = None
            if box:
                return {
                    "x": float(box["x"]) + float(pt["x"]),
                    "y": float(box["y"]) + float(pt["y"]),
                    "w": pt.get("w") or 0, "h": pt.get("h") or 0,
                }, frame
            return pt, frame
        return None, None

    def _poll_element(
        self, page: Any, selector: str, timeout_ms: int,
    ) -> tuple[dict[str, Any] | None, Any]:
        # Playwright pages expose evaluate(); simple injected backends may
        # expose it only on their frames. Fall back immediately only when
        # neither page nor any frame can return an element geometry.
        frames = list(getattr(page, "frames", []) or [page])
        if not any(callable(getattr(frame, "evaluate", None))
                   for frame in frames):
            return None, None
        deadline = time.monotonic() + max(0.05, timeout_ms / 1000.0)
        while True:
            pt, frame = self._element_point(page, selector)
            if pt is not None:
                return pt, frame
            if time.monotonic() >= deadline:
                return None, None
            time.sleep(0.1)

    def _mouse_click_at(self, page: Any, pt: Mapping[str, Any]) -> None:
        """Humanized mouse approach: stepped move, jitter, brief pause."""
        bound_x = min(3.0, (float(pt.get("w") or 0) / 4) or 1.0)
        bound_y = min(3.0, (float(pt.get("h") or 0) / 4) or 1.0)
        jx = random.uniform(-bound_x, bound_x) if bound_x > 0 else 0.0
        jy = random.uniform(-bound_y, bound_y) if bound_y > 0 else 0.0
        x = float(pt["x"]) + jx
        y = float(pt["y"]) + jy
        page.mouse.move(x, y, steps=random.randint(10, 18))
        time.sleep(random.uniform(0.05, 0.28))
        page.mouse.click(x, y)

    def click(self, page: Any, selector: str, *,
              timeout_ms: int = 30_000) -> dict[str, Any]:
        bounded = max(1_000, min(int(timeout_ms or 30_000), 120_000))
        pt, _frame = self._poll_element(page, selector, bounded)
        humanized = pt is not None
        if pt is not None:
            self._mouse_click_at(page, pt)
        else:
            # Geometry unavailable (e.g. detached/svg): selector fallback.
            page.click(selector, timeout=bounded)
        # Click may navigate; wait bounded so a following text read sees
        # the new page. Non-navigating clicks just time out here.
        try:
            page.wait_for_load_state("domcontentloaded", timeout=5_000)
        except Exception:
            pass
        return {"url": page.url, "title": page.title(),
                "humanized": humanized}

    def fill(self, page: Any, selector: str, value: str, *,
             timeout_ms: int = 30_000) -> dict[str, Any]:
        bounded = max(1_000, min(int(timeout_ms or 30_000), 120_000))
        pt, frame = self._poll_element(page, selector, bounded)
        if pt is not None:
            self._mouse_click_at(page, pt)
            delay = random.randint(25, 75)
            page.keyboard.type(value, delay=delay)
            current: Any = None
            try:
                current = frame.evaluate(
                    "(sel) => { const el = document.querySelector(sel);"
                    " return el ? (el.value ?? el.innerText ?? '') : null; }",
                    selector)
            except Exception:
                current = None
            if current == value:
                return {"filled": selector, "humanized": True}
        page.fill(selector, value, timeout=bounded)
        return {"filled": selector, "humanized": False}

    def select(self, page: Any, selector: str, value: str, *,
               timeout_ms: int = 30_000) -> dict[str, Any]:
        selected = page.select_option(
            selector, value,
            timeout=max(1_000, min(int(timeout_ms or 30_000), 120_000)))
        return {"selected": selector, "values": list(selected or [value]),
                "url": page.url}

    def wait_for(
        self,
        page: Any,
        *,
        selector: str = "",
        state: str = "visible",
        wait_until: str = "",
        url_contains: str = "",
        timeout_ms: int = 10_000,
    ) -> dict[str, Any]:
        bounded = max(50, min(int(timeout_ms), 30_000))
        if selector:
            page.wait_for_selector(selector, state=state, timeout=bounded)
        if url_contains:
            deadline = time.monotonic() + (bounded / 1000.0)
            while url_contains not in str(page.url or ""):
                if time.monotonic() >= deadline:
                    raise TimeoutError(
                        f"URL did not contain {url_contains!r} within {bounded}ms"
                    )
                time.sleep(0.1)
        if wait_until in ("load", "domcontentloaded", "networkidle"):
            page.wait_for_load_state(wait_until, timeout=bounded)
        return {"url": page.url, "title": page.title()}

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
            "enctype: (f.enctype || 'application/x-www-form-urlencoded')"
            ".toLowerCase(),"
            "inputs: Array.from(f.querySelectorAll('input,select,textarea'))"
            ".map(i => ({name: i.name || '',"
            " type: i.type || i.tagName.toLowerCase(),"
            " value: i.value || ''}))}))")

    def eval(self, page: Any, js: str) -> Any:
        # A following step may run before the previous navigation has
        # rendered; settle on DOMContentLoaded first so DOM queries see
        # the real document instead of about:blank/partial state.
        try:
            page.wait_for_load_state("domcontentloaded", timeout=5_000)
        except Exception:
            pass
        return page.evaluate(js)

    @staticmethod
    def _origin_tuple(url: str) -> tuple[str, str, int] | None:
        parts = urlsplit(str(url or ""))
        if parts.scheme not in {"http", "https"} or not parts.hostname:
            return None
        try:
            port = parts.port or (443 if parts.scheme == "https" else 80)
        except ValueError:
            return None
        return (parts.scheme.lower(), parts.hostname.lower(), port)

    def browser_fetch(
        self,
        page: Any,
        url: str,
        method: str = "GET",
        headers: dict[str, str] | None = None,
        body: str | None = None,
        credentials: str = "include",
    ) -> dict[str, Any]:
        """Fetch an in-scope URL with same-origin Firefox TLS and CORS-safe fallback.

        When the active page shares the target origin, runs ``window.fetch()``
        inside the page so anti-detect Firefox TLS/HTTP2 fingerprints and
        clearance cookies are preserved. When the page is ``about:blank`` or on
        a different in-scope origin (or ``window.fetch`` hits a browser CORS
        ``NetworkError``), falls back to Playwright's context ``APIRequestContext``
        bound to the same actor cookie jar, still enforcing ``never_list``,
        ``NetworkGuard``, and scope checks on the final URL.
        """
        req_headers = dict(headers or {})
        target_origin = self._origin_tuple(url)
        page_origin = self._origin_tuple(getattr(page, "url", "") or "")
        same_origin = (
            target_origin is not None
            and page_origin is not None
            and target_origin == page_origin
        )
        fetch_error = ""
        if same_origin or credentials == "omit":
            opts: dict[str, Any] = {
                "method": method,
                "credentials": credentials,
                "headers": req_headers,
            }
            if body is not None and method not in ("GET", "HEAD"):
                opts["body"] = body
            fetch_js = (
                "async () => {"
                " try {"
                f"  const res = await fetch({json.dumps(url)}, {json.dumps(opts)});"
                "  const hdrs = {};"
                "  res.headers.forEach((v, k) => { hdrs[k] = v; });"
                "  const txt = await res.text();"
                "  return {status: res.status, ok: res.ok, final_url: res.url,"
                "   headers: hdrs, body: txt, transport: 'in_page'};"
                " } catch (err) {"
                "  return {__fetch_error: String(err && err.message ? err.message : err)};"
                " }"
                "}"
            )
            try:
                raw = self.eval(page, fetch_js)
                if isinstance(raw, dict) and not raw.get("__fetch_error"):
                    return raw
                if isinstance(raw, dict):
                    fetch_error = str(raw.get("__fetch_error") or "")
            except Exception as exc:
                fetch_error = f"{type(exc).__name__}: {exc}"
            if credentials == "omit" and not same_origin:
                return {
                    "error": "browser_fetch_failed",
                    "message": fetch_error or "in-page fetch failed",
                }

        # Cross-origin or about:blank fallback via actor context.request
        # (shares the actor's cookie jar without CORS restriction).
        if target_origin is None:
            return {"error": "invalid_url", "message": "invalid fetch URL"}
        _scheme, host, port = target_origin
        if self.never_list is not None \
                and self.never_list.check_host(host) is not None:
            return {"error": "never_listed", "denied": True, "url": url}
        if self.network_guard is not None:
            allowed, reason = self.network_guard.check(
                host, port, scope=self._scope)
            if not allowed:
                return {"error": "network_blocked", "denied": True,
                        "reason": reason, "url": url}
        ctx = getattr(page, "context", None) or self._context
        api_req = getattr(ctx, "request", None) if ctx is not None else None
        if api_req is None or not hasattr(api_req, "fetch"):
            return {
                "error": "browser_fetch_failed",
                "message": fetch_error or "context request API unavailable",
            }
        fetch_kwargs: dict[str, Any] = {
            "method": method,
            "headers": req_headers,
            "timeout": 30_000,
        }
        if body is not None and method not in ("GET", "HEAD"):
            fetch_kwargs["data"] = body
        try:
            resp = api_req.fetch(url, **fetch_kwargs)
            resp_headers = {
                str(k): str(v) for k, v in (getattr(resp, "headers", None) or {}).items()
            }
            resp_body = resp.text()
            final_url = str(getattr(resp, "url", None) or url)
            if self._scope is not None:
                final_parts = self._origin_tuple(final_url)
                if final_parts is None or not self._scope.allows(final_parts[1]):
                    return {
                        "error": "out_of_scope",
                        "denied": True,
                        "url": final_url,
                        "message": "fetch redirected outside hunt scope",
                    }
            return {
                "status": int(getattr(resp, "status", 0) or 0),
                "ok": bool(getattr(resp, "ok", False)),
                "final_url": final_url,
                "headers": resp_headers,
                "body": resp_body,
                "transport": "context_request",
            }
        except Exception as exc:
            return {
                "error": "browser_fetch_failed",
                "message": f"{type(exc).__name__}: {exc}"[:400],
            }

    def title(self, page: Any) -> str:
        return page.title()

    def exists(self, page: Any, selector: str, *,
               timeout_ms: int = 3_000) -> bool:
        try:
            page.wait_for_selector(
                selector, state="attached",
                timeout=max(50, min(int(timeout_ms or 3_000), 10_000)))
            return True
        except Exception:
            return False

    def actor_context_names(self) -> list[str]:
        names = sorted(self._contexts)
        if self._context is not None and "default" not in names:
            names = ["default", *names]
        return names

    def close_actor_context(self, actor: str) -> bool:
        """Destroy one actor context (cookies/storage); fresh on next use."""
        name = str(actor or "default").strip().lower() or "default"
        ctx = self._contexts.pop(name, None)
        existed = ctx is not None
        if ctx is None and name == "default":
            ctx = self._context
        if ctx is None:
            return existed
        try:
            pages = list(getattr(ctx, "pages", []) or [])
        except Exception:
            pages = []
        for page in pages:
            try:
                page.close()
            except Exception:
                pass
        if existed:
            try:
                ctx.close()
            except Exception:
                pass
        return existed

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

    def frames(self, page: Any) -> list[dict[str, str]]:
        """All frames (name + URL) currently attached to the page."""
        out: list[dict[str, str]] = []
        for frame in list(getattr(page, "frames", []) or []):
            try:
                out.append({
                    "name": str(getattr(frame, "name", "") or ""),
                    "url": str(getattr(frame, "url", "") or ""),
                })
            except Exception:
                continue
        return out

    def click_anchor(self, page: Any) -> dict[str, Any]:
        """Click the reCAPTCHA checkbox via frame geometry + real mouse.

        Deliberately mouse-only (Camoufox humanized path): no
        locator.click mixing. The checkbox centre is resolved inside
        the anchor frame and offset by the frame element's page box.
        """
        target: Any = None
        for frame in list(getattr(page, "frames", []) or []):
            frame_url = str(getattr(frame, "url", "") or "")
            frame_name = str(getattr(frame, "name", "") or "")
            if ("/recaptcha/api2/anchor" in frame_url
                    or "/recaptcha/enterprise/anchor" in frame_url
                    or frame_name.startswith("a-")):
                target = frame
                break
        if target is None:
            return {"clicked": False, "reason": "anchor_frame_not_found"}
        point: Any = None
        try:
            point = target.evaluate(
                "() => { const el = document.querySelector("
                "'.recaptcha-checkbox-border')"
                " || document.querySelector('.recaptcha-checkbox');"
                " if (!el) return null;"
                " const r = el.getBoundingClientRect();"
                " return {x: r.left + r.width / 2, y: r.top + r.height / 2}; }")
        except Exception:
            point = None
        box: Any = None
        try:
            handle = target.frame_element()
            box = handle.bounding_box() if handle is not None else None
        except Exception:
            box = None
        if not box:
            return {"clicked": False,
                    "reason": "anchor_geometry_unavailable",
                    "frame_url": str(getattr(target, "url", "") or "")}
        if point:
            x = float(box["x"]) + float(point["x"])
            y = float(box["y"]) + float(point["y"])
        else:
            x = float(box["x"]) + float(box["width"]) / 2
            y = float(box["y"]) + float(box["height"]) / 2
        page.mouse.move(x, y, steps=14)
        page.mouse.click(x, y)
        return {"clicked": True, "x": round(x, 1), "y": round(y, 1),
                "frame_url": str(getattr(target, "url", "") or "")}

    def post_submit(self, page: Any, action_url: str,
                    fields: list[list[str]]) -> str:
        """Build and submit a POST form, waiting for the navigation.

        expect_navigation lets Playwright process dialog/console
        events while waiting; polling page.url from Python starved
        event delivery and the dialog landed after the drain.
        """
        js = (
            "() => { const fields = " + json.dumps(fields) + ";"
            " const f = document.createElement('form');"
            " f.method = 'POST'; f.action = " + json.dumps(action_url) + ";"
            " for (const [name, value] of fields) {"
            "   const i = document.createElement('input');"
            "   i.type = 'hidden'; i.name = name; i.value = value;"
            "   f.appendChild(i); }"
            " document.body.appendChild(f); f.submit(); return true; }")
        try:
            with page.expect_navigation(wait_until="domcontentloaded",
                                        timeout=20_000):
                page.evaluate(js)
        except Exception:
            # No navigation (SPA handler, blocked submit, timeout):
            # signals are read from whatever page is present.
            try:
                page.wait_for_load_state("domcontentloaded",
                                         timeout=5_000)
            except Exception:
                pass
        return str(getattr(page, "url", "") or "")

    def set_extra_headers(self, page: Any,
                          headers: dict[str, str]) -> dict[str, Any]:
        """Per-tab extra HTTP headers (header-injection lane)."""
        page.set_extra_http_headers(headers)
        return {"header_names": sorted(headers)}

    def set_content(self, page: Any, html: str) -> dict[str, Any]:
        """Load attacker-harness HTML (about:blank origin).

        Used by the postMessage lane: the harness iframes the target
        and posts messages from a null origin, which is exactly the
        cross-origin attacker position. No navigation to a harness
        host is needed, so scope rails stay intact.
        """
        page.set_content(html, wait_until="domcontentloaded",
                         timeout=30_000)
        return {"url": page.url}

    def wait_load(self, page: Any, timeout_ms: int = 5000) -> None:
        try:
            page.wait_for_load_state("domcontentloaded",
                                     timeout=timeout_ms)
        except Exception:
            pass

    def screenshot(self, page: Any) -> bytes:
        return page.screenshot(full_page=False)

    def current_url(self, page: Any) -> str:
        return page.url if page else ""

    def cookies(
        self, page: Any = None, actor: str | None = None,
    ) -> list[dict[str, Any]]:
        """Export cookies for the specified actor/page context."""
        ctx = self._resolve_context(actor=actor, page=page)
        if ctx is None:
            return []
        try:
            return list(ctx.cookies() or [])
        except Exception:
            return []

    def storage_state(
        self, page: Any = None, actor: str | None = None,
    ) -> dict[str, Any]:
        """Playwright storage state (cookies + origins/localStorage)."""
        ctx = self._resolve_context(actor=actor, page=page)
        if ctx is None:
            return {}
        try:
            state = ctx.storage_state()
            return dict(state) if isinstance(state, dict) else {}
        except Exception:
            return {}

    def clear_cookies(self, actor: str | None = None) -> None:
        ctx = self._resolve_context(actor=actor)
        if ctx is None:
            return
        try:
            ctx.clear_cookies()
        except Exception:
            pass

    def add_cookies(
        self, cookies: list[dict[str, Any]], actor: str | None = None,
    ) -> None:
        ctx = self._resolve_context(actor=actor)
        if ctx is None or not cookies:
            return
        try:
            ctx.add_cookies(cookies)
        except Exception:
            pass

    def close(self) -> None:
        for name, ctx in list(self._contexts.items()):
            if name == "default" or ctx is self._context:
                continue
            try:
                ctx.close()
            except Exception:
                pass
        self._contexts.clear()
        self._page_context.clear()
        self._route_guard = None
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
        self._harden_profile_files()

    @staticmethod
    def _harden_profile_files(profile: Path | None = None) -> None:
        """Keep browser session databases private even if created with 0644."""
        root = Path(profile) if profile is not None else getattr(
            CamoufoxBackend, "_active_profile", None)
        if root is None or not root.is_dir():
            return
        for name in ("cookies.sqlite", "places.sqlite", "logins.json",
                     "key4.db", "cert9.db", "webappsstore.sqlite"):
            candidate = root / name
            try:
                if candidate.is_file():
                    os.chmod(candidate, 0o600)
            except OSError:
                pass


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


class _HeadedMintGate:
    """Process+file single-flight gate for headed captcha backends.

    acquire() queues with an overall deadline; release() is idempotent
    and safe to call from a reaper thread after a worker timeout, so a
    stuck worker keeps the gate (and its profile) until it truly exits
    instead of freeing them mid-flight.
    """

    def __init__(self) -> None:
        self._fd: int | None = None
        self._thread_held = False

    def acquire(self, timeout: float = 180.0) -> "_HeadedMintGate":
        deadline = time.monotonic() + max(0.05, float(timeout))
        if not BrowserTool._headed_mint_thread_lock.acquire(
                timeout=max(0.05, deadline - time.monotonic())):
            raise TimeoutError(
                "headed captcha backend busy (single-flight queue timeout)")
        self._thread_held = True
        if fcntl is not None:
            lock_dir = Path.home() / ".local" / "share" / "lasr"
            lock_dir.mkdir(parents=True, exist_ok=True)
            lock_path = lock_dir / "headed-captcha.lock"
            raw_fd = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o600)
            fd: int | None = raw_fd
            acquired = False
            try:
                while time.monotonic() < deadline:
                    try:
                        fcntl.flock(raw_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                        acquired = True
                        break
                    except BlockingIOError:
                        time.sleep(0.25)
                if not acquired:
                    raise TimeoutError(
                        "headed captcha backend busy "
                        "(single-flight queue timeout)")
                self._fd = fd
                fd = None
            finally:
                if fd is not None:
                    os.close(fd)
                if not acquired and self._thread_held:
                    BrowserTool._headed_mint_thread_lock.release()
                    self._thread_held = False
        return self

    def release(self) -> None:
        if self._fd is not None:
            with contextlib.suppress(OSError):
                fcntl.flock(self._fd, fcntl.LOCK_UN)
            os.close(self._fd)
            self._fd = None
        if self._thread_held:
            BrowserTool._headed_mint_thread_lock.release()
            self._thread_held = False

    def __enter__(self) -> "_HeadedMintGate":
        return self.acquire()

    def __exit__(self, *exc: Any) -> None:
        self.release()


@contextlib.contextmanager
def _headed_mint_singleflight(timeout: float = 180.0) -> Iterator[None]:
    """Serialize headed captcha mints across threads AND processes."""
    gate = _HeadedMintGate().acquire(timeout=timeout)
    try:
        yield
    finally:
        gate.release()


def _clear_stale_profile_lock(profile_dir: Path) -> None:
    """Remove Firefox profile lock files left by a dead process.

    A live owner's lock is always left untouched; only locks whose
    recorded PID no longer exists are stale.
    """
    for name in ("lock", ".parentlock"):
        path = Path(profile_dir) / name
        try:
            if path.is_symlink():
                raw = os.readlink(path)
            elif path.is_file():
                raw = path.read_text(errors="ignore")[:200]
            else:
                continue
            match = re.search(r"(?:^|[:+])(\d{2,})\s*$", str(raw).strip())
            if not match:
                continue
            pid = int(match.group(1))
            try:
                os.kill(pid, 0)
            except ProcessLookupError:
                path.unlink(missing_ok=True)
            except PermissionError:
                pass  # alive, owned by another user
            except OSError:
                pass
        except Exception:
            continue


class BrowserTool:
    """Scope-checked, evidence-recorded browser actions for workers."""

    # Process-wide single-flight gate for headed captcha backends
    # (see _headed_mint_singleflight).
    _headed_mint_thread_lock = threading.Lock()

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
                 extra_headers: dict[str, str] | None = None,
                 captcha_vault: CaptchaVault | None = None,
                 user_agent: str | None = None,
                 auth_hosts: list[str] | tuple[str, ...] | set[str] | frozenset[str] | None = None):
        self.store = store
        self.run_id = run_id
        self.workspace = Path(workspace)
        self.scope = scope
        self.auth_hosts: frozenset[str] = frozenset(
            str(h).strip().lower().rstrip(".")
            for h in (auth_hosts or ())
            if str(h).strip()
        )
        self.host_registry: Any = None
        self.identify = identify
        self.canary_config = canary_config
        self.identities = identities
        self.waf = waf
        self.never_list = never_list
        self.roe = roe
        self.extra_headers: dict[str, str] = dict(extra_headers or {})
        self.captcha_vault: CaptchaVault = captcha_vault or CaptchaVault()
        self.user_agent = (
            user_agent.strip()
            if isinstance(user_agent, str) and user_agent.strip() else None
        )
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
        self._tab_actor: dict[str, str] = {}
        self._current_tab: dict[str, str] = {}
        self._tab_counter = 0
        self._network_log: list[dict[str, Any]] = []
        self._page_event_log: list[dict[str, Any]] = []
        self._seen_passive_canaries: set[tuple[str, str]] = set()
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
        if self.user_agent:
            kwargs["user_agent"] = self.user_agent
        if self.auth_hosts:
            kwargs["auth_hosts"] = self.auth_hosts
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
        from .kill_switch import KillSwitchActive, assert_not_killed
        action = str(args.get("action") or "").strip().lower()
        try:
            assert_not_killed(f"browser:{action or 'execute'}")
        except KillSwitchActive as exc:
            return {"error": "kill_switch_active", "action": action,
                    "message": str(exc)}
        context = context or {}
        handler = {
            "goto": self._goto, "click": self._click, "fill": self._fill,
            "select": self._select, "wait_for": self._wait_for,
            "press": self._press, "text": self._text, "links": self._links,
            "forms": self._forms, "eval": self._eval, "fetch": self._fetch,
            "run_flow": self._run_flow, "cookies": self._cookies_summary,
            "screenshot": self._screenshot, "new_tab": self._new_tab,
            "close_tab": self._close_tab, "list_tabs": self._list_tabs,
            "network": self._network, "solve": self._solve,
            "xss_probe": self._xss_probe,
            "xss_post_probe": self._xss_post_probe,
            "xss_header_probe": self._xss_header_probe,
            "xss_postmessage_probe": self._xss_postmessage_probe,
            "set_identity": self._set_identity,
            "captcha": self._captcha,
            "actor_status": self._actor_status,
            "reset_actor": self._reset_actor,
        }.get(action)
        if handler is None:
            return {"error": "unknown_browser_action", "action": action,
                    "allowed": ["goto", "click", "fill", "select", "wait_for",
                                "press", "text", "links", "forms", "eval",
                                "fetch", "run_flow", "cookies", "screenshot",
                                "new_tab", "close_tab", "list_tabs",
                                "network", "solve", "xss_probe",
                                "xss_post_probe", "xss_header_probe",
                                "xss_postmessage_probe",
                                "set_identity", "captcha",
                                "actor_status", "reset_actor"]}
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
        result_tab = (result.get("tab_id") if isinstance(result, dict)
                      else None) or args.get("tab_id")
        if action != "network":
            network = self._drain_network(action, context,
                                          tab_id=result_tab)
            if network and isinstance(result, dict):
                result = {**result, "network": network}
        if action not in ("xss_probe", "xss_post_probe",
                          "xss_header_probe", "xss_postmessage_probe"):
            # xss_probe drains inside its handler so the events land in its
            # evidence bundle; every other action surfaces dialog/console
            # events here, so a plain goto that fires an alert shows it.
            # Scoped to the action's tab so concurrent probes in other
            # tabs keep their own dialog/console records.
            page_events = self._drain_page_events(action, context,
                                                  tab_id=result_tab)
            if page_events and isinstance(result, dict):
                result = {**result, "page_events": page_events}
        result_payload = result if isinstance(result, dict) else {}
        browser_event = {
            "run_id": self.run_id, "action": action,
            "role": context.get("role"), "intent_id": context.get("intent_id"),
            "worker_id": context.get("worker_id"),
            "tab_id": result_payload.get("tab_id"),
            "url": result_payload.get("url"),
            "error": result_payload.get("error")}
        if result_payload.get("error") and result_payload.get("message"):
            browser_event["error_message"] = redact_secrets(
                str(result_payload.get("message") or ""))[:400]
        for key in ("evidence_sha256", "path", "byte_length",
                    "executed", "nonce"):
            if result_payload.get(key) is not None:
                browser_event[key] = result_payload[key]
        self.store.append("hunt.browser_action", browser_event)
        return result

    @staticmethod
    def _worker_key(context: dict[str, Any] | None) -> str:
        context = context or {}
        return str(context.get("worker_id") or context.get("intent_id")
                   or context.get("role") or "default")

    @staticmethod
    def _actor_name(args: dict[str, Any] | None) -> str:
        raw = str((args or {}).get("actor") or "default").strip().lower()
        return raw or "default"

    @staticmethod
    def _slot_key(worker_key: str, actor: str) -> str:
        return worker_key if actor == "default" else f"{worker_key}::{actor}"

    @staticmethod
    def _backend_new_page(backend: Any, worker_key: str, actor: str) -> Any:
        try:
            return backend.new_page(worker_key, actor=actor)
        except TypeError:
            return backend.new_page(worker_key)

    def _resolve_tab(self, backend: Any, worker_key: str,
                     tab_id: str | None, *, create: bool = True,
                     actor: str = "default") -> tuple[str, Any]:
        """Browser-thread only: get or create a tab, recreating dead ones."""
        norm_actor = str(actor or "default").strip().lower() or "default"
        slot = self._slot_key(worker_key, norm_actor)
        if tab_id:
            page = self._tabs.get(tab_id)
            if page is None:
                raise BrowserPageLimit(f"unknown tab_id {tab_id!r}; list_tabs first")
            norm_actor = self._tab_actor.get(tab_id, norm_actor)
        else:
            tab_id = self._current_tab.get(slot)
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
                page = self._backend_new_page(backend, worker_key, norm_actor)
                self._tabs[tab_id] = page
                self._tab_actor[tab_id] = norm_actor
            assert tab_id is not None
            self._current_tab[slot] = tab_id
        assert tab_id is not None
        if not backend.page_alive(page):
            try:
                backend.close_page(page)
            except Exception:
                pass
            page = self._backend_new_page(backend, worker_key, norm_actor)
            self._tabs[tab_id] = page
            self._tab_actor[tab_id] = norm_actor
        return tab_id, page

    def _call(self, method: str, context: dict[str, Any] | None,
              args: dict[str, Any], *call_args: Any, **call_kwargs: Any) -> Any:
        backend = self._ensure_backend()
        worker_key = self._worker_key(context)
        actor = self._actor_name(args)
        wanted_tab = str(args.get("tab_id") or "") or None

        def dispatch() -> tuple[str, Any]:
            tab_id, page = self._resolve_tab(
                backend, worker_key, wanted_tab, actor=actor)
            fn = getattr(backend, method)
            if call_kwargs:
                params = inspect.signature(fn).parameters
                accepts = (
                    any(prm.kind == inspect.Parameter.VAR_KEYWORD
                        for prm in params.values())
                    or set(call_kwargs) <= set(params))
                if accepts:
                    return tab_id, fn(page, *call_args, **call_kwargs)
            return tab_id, fn(page, *call_args)

        tab_id, result = self._thread.call(dispatch)
        if isinstance(result, dict):
            result.setdefault("tab_id", tab_id)
            if actor != "default":
                result.setdefault("actor", actor)
        return result

    def _new_tab(self, args: dict[str, Any], context: dict[str, Any]) -> dict[str, Any]:
        backend = self._ensure_backend()
        worker_key = self._worker_key(context)
        actor = self._actor_name(args)
        slot = self._slot_key(worker_key, actor)

        def dispatch() -> str:
            if len(self._tabs) >= self.max_tabs:
                raise BrowserPageLimit(
                    f"tab cap reached ({self.max_tabs} tabs in the shared "
                    "browser); close_tab before opening more")
            self._tab_counter += 1
            tab_id = f"tab-{self._tab_counter}"
            self._tabs[tab_id] = self._backend_new_page(backend, worker_key, actor)
            self._tab_actor[tab_id] = actor
            self._current_tab[slot] = tab_id
            return tab_id

        tab_id = self._thread.call(dispatch)
        url = str(args.get("url") or "")
        if url:
            result = self._goto({**args, "tab_id": tab_id, "actor": actor}, context)
            return {"action": "new_tab", **result, "tab_id": tab_id, "actor": actor}
        return {"action": "new_tab", "tab_id": tab_id, "actor": actor,
                "open_tabs": self._open_tab_count()}

    def _open_tab_count(self) -> int:
        return self._thread.call(lambda: len(self._tabs))

    def _close_tab(self, args: dict[str, Any], context: dict[str, Any]) -> dict[str, Any]:
        backend = self._ensure_backend()
        worker_key = self._worker_key(context)
        actor = self._actor_name(args)
        slot = self._slot_key(worker_key, actor)
        wanted = str(args.get("tab_id") or "") or None

        def dispatch() -> dict[str, Any]:
            tab_id = wanted or self._current_tab.get(slot)
            page = self._tabs.pop(tab_id, None) if tab_id else None
            if page is None or tab_id is None:
                return {"error": "unknown_tab", "tab_id": tab_id}
            self._tab_actor.pop(tab_id, None)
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
        actor = self._actor_name(args)
        slot = self._slot_key(worker_key, actor)

        def dispatch() -> dict[str, Any]:
            tabs = [{"tab_id": tab_id,
                     "actor": self._tab_actor.get(tab_id, "default"),
                     "url": backend.current_url(page),
                     "alive": backend.page_alive(page),
                     "current_for_you": self._current_tab.get(slot) == tab_id}
                    for tab_id, page in self._tabs.items()]
            actors = sorted({t["actor"] for t in tabs})
            return {"action": "list_tabs", "tabs": tabs, "actors": actors,
                    "open_tabs": len(tabs), "max_tabs": self.max_tabs}

        return self._thread.call(dispatch)

    def _is_auth_host(self, host: str | None) -> bool:
        norm_h = str(host or "").strip().lower().rstrip(".")
        if not norm_h or not self.auth_hosts:
            return False
        return any(
            _host_matches_subresource_pattern(norm_h, pat)
            for pat in self.auth_hosts
        )

    def _host_allowed(self, host: str | None, *, allow_auth_hosts: bool = True) -> bool:
        if not host:
            return False
        if self.scope.allows(host):
            return True
        if allow_auth_hosts and self._is_auth_host(host):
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

    def _check_navigation_url(
        self, url: str, *, allow_auth_hosts: bool = True,
    ) -> tuple[StrictURL | None, dict[str, Any] | None]:
        try:
            parsed = parse_strict_url(url)
        except AmbiguousURLError:
            return None, {"error": "invalid_url", "url": url,
                          "message": "only absolute http(s) URLs are accepted"}
        if not parsed.host:
            return None, {"error": "invalid_url", "url": url,
                          "message": "only absolute http(s) URLs are accepted"}
        if not self._host_allowed(parsed.host, allow_auth_hosts=allow_auth_hosts):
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
            if record.get("content_type") is not None:
                item["content_type"] = redact_secrets(
                    str(record["content_type"]))[:160]
            if record.get("body_preview") is not None:
                clean_body = redact_secrets(
                    str(record["body_preview"]))[:MAX_NETWORK_BODY_CHARS]
                item["body_preview"] = clean_body
                if clean_body:
                    item["body_sha256"] = hashlib.sha256(
                        clean_body.encode("utf-8", errors="replace")
                    ).hexdigest()
            out.append(item)
        return out

    def _call_drain(self, drain: Any, tab_id: str | None) -> list[Any]:
        """Browser-thread drain, scoped to one tab when tab_id is known.

        Backends with a per-page buffer accept drain(page); legacy/fake
        backends accept drain() and keep the old drain-all behavior.
        """
        def dispatch() -> list[Any]:
            page = self._tabs.get(tab_id) if tab_id else None
            if tab_id and page is None:
                # Tab already closed: its records are gone with it.
                # Never fall back to draining other tabs' records.
                return []
            if page is None:
                return list(drain() or [])
            try:
                return list(drain(page) or [])
            except TypeError:
                return list(drain() or [])
        return self._thread.call(dispatch)

    def _drain_network(self, action: str,
                       context: dict[str, Any],
                       tab_id: str | None = None) -> dict[str, Any] | None:
        backend = self._backend if self._started else None
        drain = getattr(backend, "drain_network", None)
        if drain is None:
            return None
        try:
            raw = self._call_drain(drain, tab_id)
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
        # Keep full records (headers, post_data, body_preview) in content-addressed
        # evidence_blobs, and append compact metadata-only summaries to the event
        # log so projection scans never drag tens of megabytes of duplicate JSON.
        compact_records = [
            {
                k: rec[k]
                for k in ("kind", "method", "request_method", "url", "status", "content_type")
                if rec.get(k) is not None
            }
            for rec in records
        ]
        self.store.append("browser.network", {
            "run_id": self.run_id, "action": action,
            "role": context.get("role"), "intent_id": context.get("intent_id"),
            "worker_id": context.get("worker_id"),
            "count": len(records), "evidence_sha256": digest,
            "records": compact_records})
        for record in records:
            if record.get("kind") != "response":
                continue
            signals = detect_canary(
                status=record.get("status"),
                headers=record.get("headers"),
                url=str(record.get("url") or ""),
                config=self.canary_config)
            host = (urlsplit(str(record.get("url") or "")).hostname
                    or "").lower().rstrip(".")
            if signals:
                # Emit passive waf_detected fingerprints at most once per
                # (host, vendor) so static CDN assets do not flood the event log,
                # while always recording active blocking/auth signals.
                emit_signals: list[dict[str, Any]] = []
                for sig in signals:
                    sig_kind = str(sig.get("signal") or sig.get("kind") or "")
                    if sig_kind == "waf_detected":
                        vendor = str(sig.get("vendor") or "unknown").lower()
                        key = (host, vendor)
                        with self._lock:
                            if key in self._seen_passive_canaries:
                                continue
                            self._seen_passive_canaries.add(key)
                    emit_signals.append(sig)
                if emit_signals:
                    self.store.append("canary.detected", {
                        "run_id": self.run_id, "source": "browser",
                        "action": action,
                        "url": record.get("url"), "status": record.get("status"),
                        "evidence_sha256": digest,
                        "signals": public_canary_signals(emit_signals)})
            if self.pacer is not None and host:
                self.pacer.observe(host, record.get("status"),
                                   record.get("headers"), signals)
        return {"count": len(records), "evidence_sha256": digest}

    # -- page events (dialog / console / pageerror) --------------------------
    @staticmethod
    def _sanitize_page_events(records: Any) -> list[dict[str, Any]]:
        if not isinstance(records, (list, tuple)):
            return []
        out: list[dict[str, Any]] = []
        for record in list(records)[:MAX_PAGE_EVENTS]:
            if not isinstance(record, dict):
                continue
            item: dict[str, Any] = {}
            for key in ("kind", "type"):
                if record.get(key) is not None:
                    item[key] = redact_secrets(str(record[key]))[:100]
            for key in ("message", "text", "default_value"):
                if record.get(key) is not None:
                    item[key] = redact_secrets(
                        str(record[key]))[:MAX_PAGE_EVENT_TEXT_CHARS]
            if record.get("url") is not None:
                item["url"] = redact_secrets(
                    str(record["url"]))[:MAX_NETWORK_URL_CHARS]
            if isinstance(record.get("ts"), (int, float)):
                item["ts"] = float(record["ts"])
            out.append(item)
        return out

    def _drain_page_events(self, action: str,
                           context: dict[str, Any],
                           tab_id: str | None = None) -> dict[str, Any] | None:
        backend = self._backend if self._started else None
        drain = getattr(backend, "drain_page_events", None)
        if drain is None:
            return None
        try:
            raw = self._call_drain(drain, tab_id)
        except Exception:
            return None
        records = self._sanitize_page_events(raw)
        if not records:
            return None
        with self._lock:
            self._page_event_log.extend(records)
            if len(self._page_event_log) > MAX_PAGE_EVENT_LOG:
                self._page_event_log = self._page_event_log[-MAX_PAGE_EVENT_LOG:]
        blob = json.dumps(records, sort_keys=True).encode("utf-8")
        digest = self.store.put_evidence(
            blob, "application/json", run_id=self.run_id, tool="browser",
            tool_call_id=str(context.get("_tool_call_id")
                             or context.get("call_id") or ""))
        self.store.append("browser.page_events", {
            "run_id": self.run_id, "action": action,
            "role": context.get("role"), "intent_id": context.get("intent_id"),
            "worker_id": context.get("worker_id"),
            "count": len(records), "evidence_sha256": digest,
            "dialogs": [r for r in records if r.get("kind") == "dialog"]})
        return {"count": len(records), "events": records,
                "evidence_sha256": digest}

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

    def _export_browser_cookies(
        self,
        backend: Any,
        worker_key: str,
        tab_id: str | None,
        *,
        actor: str = "default",
    ) -> list[dict[str, Any]]:
        fn = getattr(backend, "cookies", None)
        if fn is None:
            return []
        norm_actor = str(actor or "default").strip().lower() or "default"

        def dispatch() -> list[dict[str, Any]]:
            page = None
            try:
                _resolved, page = self._resolve_tab(
                    backend, worker_key, tab_id, create=False, actor=norm_actor)
            except BrowserPageLimit:
                page = None
            try:
                raw = fn(page, actor=norm_actor)
            except TypeError:
                raw = fn(page)
            return [dict(item) for item in (raw or []) if isinstance(item, dict)]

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

    def _captcha_bridge_mint(
        self, *, context: dict[str, Any], args: dict[str, Any],
        sitekey: str, action_name: str, version: str, mode: str,
    ) -> dict[str, Any] | None:
        """Mint via the page MAIN world when it already loaded grecaptcha.

        Camoufox/Playwright evaluate() runs in an isolated world whose
        ``window`` does not see main-world globals set by page scripts
        (verified empirically: parser scripts mutate the DOM but their
        window properties stay invisible to evaluate). So when the page
        itself loaded api.js, execute() must run in the main world: a
        small injected script calls it there and parks the token/error
        in a DOM attribute that evaluate can poll.
        """
        setup_js = (
            "() => { const s = document.createElement('script');"
            " s.textContent = \"document.documentElement.setAttribute("
            "'data-lastr-g', JSON.stringify({exec: !!"
            "(window.grecaptcha && window.grecaptcha.execute), ent: !!"
            "(window.grecaptcha && window.grecaptcha.enterprise"
            " && window.grecaptcha.enterprise.execute)}));\";"
            " document.head.appendChild(s);"
            " return document.documentElement.getAttribute('data-lastr-g'); }"
        )
        try:
            state_raw = self._call("eval", context, args, setup_js)
        except Exception:
            return None
        if not isinstance(state_raw, str) or not state_raw:
            return None
        try:
            state = json.loads(state_raw)
        except Exception:
            return None
        if not isinstance(state, dict):
            return None
        if mode == "enterprise":
            if not state.get("ent"):
                return None
        elif not state.get("exec"):
            return None
        sitekey_js = json.dumps(sitekey)
        action_js = json.dumps(action_name) if action_name else '""'
        if mode == "enterprise":
            _core = (
                f"const t = await window.grecaptcha.enterprise.execute("
                f"{sitekey_js}, {{action: {action_js}}});")
        elif version == "v3":
            _core = (
                f"const t = await window.grecaptcha.execute({sitekey_js},"
                f" {{action: {action_js}}});")
        else:
            _core = (
                "const t = await new Promise((resolve, reject) => {"
                " try {"
                "  const _w = document.querySelector("
                "   '.g-recaptcha,[data-sitekey]');"
                "  const _existing = document.querySelector("
                "   'iframe[src*=\"/api2/anchor\"],'"
                "iframe[src*=\"/recaptcha/enterprise/anchor\"]');"
                "  if (_existing && (!_w || _w.getAttribute('data-size')"
                "      === 'invisible')) {"
                "   window.grecaptcha.execute().then(resolve, reject);"
                "   return;"
                "  }"
                "  const d = document.createElement('div');"
                "  d.style.cssText = 'position:absolute;left:-9999px;"
                "top:-9999px;width:304px;height:78px;';"
                "  document.body.appendChild(d);"
                f"  const wid = window.grecaptcha.render(d,"
                f"   {{sitekey: {sitekey_js}, size: 'invisible',"
                "    callback: (tok) => resolve(tok),"
                "    'error-callback': (e) =>"
                "      reject(new Error('render_error:' + String(e))),"
                "    'expired-callback': () =>"
                "      reject(new Error('render_expired'))});"
                "  window.grecaptcha.execute(wid);"
                " } catch (e) { reject(e); }"
                " });"
            )
        program = (
            "(async () => { try {"
            + _core
            + " document.documentElement.setAttribute('data-lastr-token', String(t));"
            " } catch (e) {"
            "  document.documentElement.setAttribute('data-lastr-error',"
            "   String((e && e.message) || e));"
            " } })();")
        inject_js = (
            "() => { const s = document.createElement('script');"
            f" s.textContent = {json.dumps(program)};"
            " document.head.appendChild(s); return true; }"
        )
        try:
            self._call("eval", context, args, inject_js)
        except Exception:
            return None
        deadline = time.monotonic() + 45.0
        while time.monotonic() < deadline:
            try:
                polled = self._call(
                    "eval", context, args,
                    "() => ({token: document.documentElement"
                    ".getAttribute('data-lastr-token'),"
                    " error: document.documentElement"
                    ".getAttribute('data-lastr-error')})")
            except Exception:
                polled = None
            if isinstance(polled, dict):
                if polled.get("token"):
                    return {"token": str(polled["token"]), "_via": "bridge"}
                if polled.get("error"):
                    return {"error": "grecaptcha_bridge_failed",
                            "message": str(polled["error"])[:300]}
            time.sleep(0.5)
        return {"error": "grecaptcha_bridge_failed",
                "message": "mint_timeout"}

    def _detect_widget(
        self, context: dict[str, Any], args: dict[str, Any],
    ) -> dict[str, Any]:
        """Classify the captcha widget from DOM evidence before clicking.

        checkbox: anchor iframe present with a real box and widget not
        data-size=invisible -> mouse-click the anchor. invisible: no
        anchor, zero box, or data-size=invisible -> never click; the
        token must come from execute() (bridge/headed paths). Returns
        {} when the probe yields no usable shape (unknown flow).
        """
        try:
            raw = self._call("eval", context, args, _WIDGET_DETECT_JS)
        except Exception:
            return {}
        if not isinstance(raw, dict) or "has_anchor_iframe" not in raw:
            return {}
        info = {key: raw.get(key) for key in (
            "has_anchor_iframe", "anchor_box", "data_size",
            "has_sitekey", "data_callback")}
        box = info.get("anchor_box") or {}
        if info.get("has_anchor_iframe") \
                and float(box.get("w") or 0) > 0 \
                and str(info.get("data_size") or "").lower() != "invisible":
            info["flow"] = "checkbox"
        else:
            info["flow"] = "invisible"
        return info

    def _captcha_submit_after_token(
        self, context: dict[str, Any], args: dict[str, Any], url: str,
    ) -> dict[str, Any]:
        """Click the form submit after a token exists, then verify a POST.

        Order matters: token must be in the textarea/callback first;
        then a real button click (mouse path via backend click); then
        confirm an outbound POST in the network drain. On POST, the
        profile storage state is saved for session resume (step-2)
        instead of re-signing-up.
        """
        info: dict[str, Any] = {}
        selector = str(args.get("submit_selector") or "")
        if not selector:
            try:
                selector = str(self._call(
                    "eval", context, args,
                    "() => { const el = document.querySelector("
                    "'button[type=\"submit\"],input[type=\"submit\"],"
                    "form button');"
                    " if (!el) return '';"
                    " if (el.id) return '#' + CSS.escape(el.id);"
                    " const nm = el.getAttribute('name');"
                    " return nm ? '[name=\"' + nm + '\"]'"
                    " : 'button[type=\"submit\"]'; }") or "")
            except Exception:
                selector = ""
        if not selector:
            info["submit_error"] = "submit_selector_not_found"
            return info
        try:
            self._call("click", context, args, selector)
            info["submit_clicked"] = True
            info["submit_selector"] = selector
        except Exception as exc:
            info["submit_error"] = str(exc)[:200]
            return info
        deadline = time.monotonic() + 10.0
        while time.monotonic() < deadline:
            try:
                records = self._call("drain_network", context, args) or []
            except Exception:
                records = []
            for rec in records if isinstance(records, list) else []:
                if not isinstance(rec, dict):
                    continue
                rec_method = str(rec.get("method")
                                 or rec.get("request_method") or "").upper()
                if rec_method == "POST":
                    info["submit_post_seen"] = True
                    rec_url = str(rec.get("url") or "")
                    parts = urlsplit(rec_url)
                    info["submit_url"] = parts.path or rec_url[:200]
                    break
            if info.get("submit_post_seen"):
                break
            time.sleep(0.5)
        if info.get("submit_post_seen"):
            try:
                state = self._call("storage_state", context, args) or {}
                if isinstance(state, dict) and state:
                    host = urlsplit(url).hostname or "session"
                    safe_host = re.sub(r"[^A-Za-z0-9._-]", "_", str(host))
                    path = (self.workspace / "captcha-sessions"
                            / f"{safe_host}-storage.json")
                    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
                    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
                    with os.fdopen(fd, "w", encoding="utf-8") as fh:
                        json.dump(state, fh, indent=2, sort_keys=True)
                    info["storage_state_path"] = str(
                        path.relative_to(self.workspace))
                    self.store.append("browser.captcha_session_saved", {
                        "run_id": self.run_id, "url": url, "host": host,
                        "path": info["storage_state_path"],
                        "role": context.get("role"),
                        "intent_id": context.get("intent_id")})
            except Exception:
                pass
        return info

    def _captcha_anchor_flow(
        self, context: dict[str, Any], args: dict[str, Any], url: str,
        widget_info: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Dump frames, mouse-click the reCAPTCHA anchor, dump again.

        If a challenge (bframe) appeared, screenshot it as evidence.
        Best-effort: any failure here never blocks the mint itself.
        """
        info: dict[str, Any] = {"anchor_clicked": False,
                                "challenge_present": False}
        try:
            frames_before = self._call("frames", context, args) or []
        except Exception:
            frames_before = []
        info["frames_before"] = [
            _frame_summary(f) for f in frames_before if isinstance(f, dict)]
        if widget_info:
            info["widget"] = widget_info
            if widget_info.get("flow"):
                info["flow"] = widget_info["flow"]
        info["flow"] = "checkbox" if any(
            "/anchor" in str(f.get("url") or "")
            or str(f.get("name") or "").startswith("a-")
            for f in frames_before if isinstance(f, dict)) else "invisible"
        anchor_result: dict[str, Any] = {"clicked": False}
        if info.get("flow") == "invisible":
            # Invisible/execute flow: there is no checkbox to click;
            # geometry absence is a routing signal, not a failure.
            anchor_result = {"clicked": False,
                             "reason": "skipped_invisible_widget"}
        else:
            try:
                anchor_result = self._call("click_anchor", context, args) \
                    or {"clicked": False}
            except Exception as exc:
                anchor_result = {"clicked": False, "error": str(exc)[:200]}
        info["anchor_clicked"] = bool(anchor_result.get("clicked"))
        _anchor_issue = anchor_result.get("error") or anchor_result.get("reason")
        if _anchor_issue:
            info["anchor_error"] = str(_anchor_issue)[:200]
        def _merged_frames() -> list[Any]:
            merged = list(frames_before)
            try:
                driver_frames = self._call("frames", context, args) or []
            except Exception:
                driver_frames = []
            for frame in driver_frames:
                if isinstance(frame, dict):
                    merged.append(frame)
            # The driver frame list can lag the DOM for freshly spawned
            # iframes; the main-frame DOM is the ground truth here.
            try:
                dom_frames = self._call(
                    "eval", context, args,
                    "() => Array.from(document.querySelectorAll('iframe'))"
                    ".map(f => ({name: f.name || '', url: f.src || ''}))")
            except Exception:
                dom_frames = []
            if isinstance(dom_frames, list):
                for frame in dom_frames:
                    if isinstance(frame, dict):
                        merged.append(frame)
            seen: set[tuple[str, str]] = set()
            unique: list[Any] = []
            for frame in merged:
                key = (str(frame.get("name") or ""),
                       str(frame.get("url") or ""))
                if key not in seen:
                    seen.add(key)
                    unique.append(frame)
            return unique

        frames_after: list[Any] = []
        bframe = None
        if info["anchor_clicked"]:
            # The challenge iframe appears asynchronously after the
            # click; poll briefly instead of trusting one dump.
            _deadline = time.monotonic() + 6.0
            while time.monotonic() < _deadline:
                frames_after = _merged_frames()
                bframe = next(
                    (f for f in frames_after if isinstance(f, dict) and (
                        "/bframe" in str(f.get("url") or "")
                        or str(f.get("name") or "").startswith("b-"))),
                    None)
                if bframe is not None:
                    break
                try:
                    _ta = self._call(
                        "eval", context, args,
                        "() => document.querySelector("
                        "'textarea[name=\"g-recaptcha-response\"]')"
                        "?.value || ''")
                except Exception:
                    _ta = ""
                if isinstance(_ta, str) and _ta:
                    info["response_token"] = _ta
                    break
                time.sleep(0.5)
        else:
            frames_after = _merged_frames()
        info["frames_after"] = [
            _frame_summary(f) for f in frames_after if isinstance(f, dict)]
        info["challenge_present"] = bframe is not None
        if bframe is not None:
            saved: dict[str, Any] = {}
            try:
                raw = self._call("screenshot", context, args)
                if isinstance(raw, (bytes, bytearray)):
                    saved = self._save_screenshot(
                        bytes(raw), context, prefix="captcha-challenge")
            except Exception:
                saved = {}
            if saved:
                info["screenshot"] = saved
            self.store.append("browser.captcha_challenge", {
                "run_id": self.run_id, "url": url,
                "frames_before": info["frames_before"],
                "frames_after": info["frames_after"],
                "anchor_clicked": info["anchor_clicked"],
                "screenshot_sha256": saved.get("evidence_sha256"),
                "role": context.get("role"),
                "intent_id": context.get("intent_id")})
        return info

    def _run_headed_dispatch(
        self, dispatch: Any, *, kind: str, join_timeout: float = 240,
    ) -> dict[str, Any]:
        """Run a headed-backend dispatch on its own thread behind the
        single-flight gate. On join timeout the gate stays held by a
        reaper thread until the worker truly exits, so the profile and
        display are never reused underneath a still-running mint.
        """
        gate = _HeadedMintGate()
        try:
            gate.acquire(timeout=180)
        except TimeoutError as exc:
            return {"error": f"grecaptcha_{kind}_failed",
                    "message": str(exc)[:300]}
        box: dict[str, Any] = {}

        def _runner() -> None:
            try:
                box["result"] = dispatch()
            except BaseException as exc:
                box["error"] = exc

        worker = threading.Thread(
            target=_runner, daemon=True, name=f"lasr-captcha-{kind}")
        worker.start()
        worker.join(timeout=join_timeout)
        if worker.is_alive():
            def _reaper() -> None:
                worker.join()
                gate.release()

            threading.Thread(
                target=_reaper, daemon=True,
                name="lasr-captcha-gate-reaper").start()
            return {"error": f"grecaptcha_{kind}_failed",
                    "message": (f"headed backend timed out after "
                                f"{join_timeout}s; gate held until "
                                "worker exits")}
        try:
            if "error" in box:
                return {"error": f"grecaptcha_{kind}_failed",
                        "message": str(box["error"])[:300]}
            result = box.get("result")
            return result if isinstance(result, dict) else {
                "error": f"grecaptcha_{kind}_failed",
                "message": "backend returned no outcome"}
        finally:
            gate.release()

    def _captcha_headed_mint(
        self, *, context: dict[str, Any], args: dict[str, Any],
        target_url: str, mint_call_js: str, mode: str = "render",
        version: str = "", do_anchor: bool = False,
    ) -> dict[str, Any] | None:
        """Mint in a dedicated headed, humanized, persistent Camoufox.

        Used for score-sensitive v3 and for checkbox flows
        (v2/Enterprise) where the anchor click must happen with real
        mouse movement in a headed browser. Runs on its own thread
        (Playwright sync API is one-loop-per-thread) behind the
        process-wide single-flight headed lock, with its own persistent
        profile directory so cookies/UA/proxy never collide with the
        main session backend or a concurrent mint.
        """
        if getattr(self, "_captcha_headed_active", False) or \
                getattr(self, "_captcha_v3_active", False):
            return None
        existing = self._backend
        if existing is not None and \
                existing.__class__.__name__ != "CamoufoxBackend":
            return None
        if existing is not None and not getattr(existing, "headless", True):
            return None  # already headed; normal path is fine
        target = str(target_url or "")
        if not target:
            try:
                target = str(self._call("current_url", context, args) or "")
            except Exception:
                target = ""
        if not target:
            return None
        parsed, denial = self._check_navigation_url(target)
        if denial is not None or parsed is None:
            return None
        start_scope: Any = self.scope
        if self.host_registry is not None:
            from .gate import ScopeView
            start_scope = ScopeView(self.scope, self.host_registry)
        backend2 = CamoufoxBackend(
            headless=False, humanize=True,
            network_guard=self.network_guard,
            never_list=self.never_list, roe=self.roe,
            extra_headers=self.extra_headers,
            proxy_url=self.proxy_url, user_agent=self.user_agent)
        # One headed profile per actor: a clearance cookie (WAF/bot challenge)
        # obtained while solving a captcha for alice must never travel on
        # bob's requests, or 2-actor evidence is contaminated.
        _actor = self._actor_name(args)
        profile_ws = self.workspace / f"browser-profile-captcha-headed-{_actor}"
        _injection_js: list[str] = []
        try:
            _api_text = _fetch_recaptcha_api(mode)
        except Exception:
            _api_text = ""
        if _api_text:
            _injection_js.append(
                "() => { const d = document.createElement('script');"
                " (document.head || document.documentElement)"
                ".appendChild(d); return true; }")
            _injection_js.append(_api_text)
            try:
                _main_text = _fetch_recaptcha_main(_api_text)
            except Exception:
                _main_text = ""
            if _main_text:
                _injection_js.append(_main_text)

        def dispatch() -> Any:
            box: dict[str, Any] = {"outcome": None, "challenge": {},
                                   "ua": "", "cookie_names": [],
                                   "screenshot_bytes": None}
            try:
                _clear_stale_profile_lock(profile_ws / "browser-profile")
                backend2.start(start_scope, self.identify, profile_ws)
                page = backend2.new_page("captcha-headed")
                backend2.goto(page, target, wait_until="load",
                              timeout_ms=60_000)
                if do_anchor:
                    challenge: dict[str, Any] = {
                        "anchor_clicked": False, "challenge_present": False}
                    try:
                        _before = backend2.frames(page)
                    except Exception:
                        _before = []
                    challenge["frames_before"] = [
                        _frame_summary(f) for f in _before
                        if isinstance(f, dict)]
                    challenge["flow"] = "checkbox" if any(
                        "/anchor" in str(f.get("url") or "")
                        or str(f.get("name") or "").startswith("a-")
                        for f in _before if isinstance(f, dict)) else "invisible"
                    try:
                        _wd = backend2.eval(page, _WIDGET_DETECT_JS)
                    except Exception:
                        _wd = None
                    if isinstance(_wd, dict) and _wd.get("has_anchor_iframe") is not None:
                        _wbox = _wd.get("anchor_box") or {}
                        if not _wd.get("has_anchor_iframe") \
                                or not float(_wbox.get("w") or 0) > 0 \
                                or str(_wd.get("data_size") or "").lower() == "invisible":
                            challenge["flow"] = "invisible"
                    # invisible widgets have no clickable checkbox:
                    # go straight to execute/injection below
                    anchor_res: dict[str, Any] = {"clicked": False}
                    if challenge.get("flow") == "invisible":
                        anchor_res = {"clicked": False,
                                      "reason": "skipped_invisible_widget"}
                    else:
                        try:
                            anchor_res = backend2.click_anchor(page) or {}
                        except Exception as exc:
                            anchor_res = {"clicked": False,
                                          "error": str(exc)[:200]}
                    challenge["anchor_clicked"] = bool(
                        anchor_res.get("clicked"))
                    _issue = anchor_res.get("error") or anchor_res.get("reason")
                    if _issue:
                        challenge["anchor_error"] = str(_issue)[:200]
                    frames_after: list[Any] = []
                    bframe = None
                    response_token = ""
                    if challenge["anchor_clicked"]:
                        _deadline = time.monotonic() + 20.0
                        while time.monotonic() < _deadline:
                            merged: list[Any] = []
                            try:
                                merged.extend(backend2.frames(page) or [])
                            except Exception:
                                pass
                            try:
                                _dom = backend2.eval(
                                    page,
                                    "() => Array.from(document"
                                    ".querySelectorAll('iframe'))"
                                    ".map(f => ({name: f.name || '',"
                                    " url: f.src || ''}))")
                                if isinstance(_dom, list):
                                    merged.extend(_dom)
                            except Exception:
                                pass
                            try:
                                _ta = backend2.eval(
                                    page,
                                    "() => document.querySelector("
                                    "'textarea[name=\"g-recaptcha-response\"]')"
                                    "?.value || ''")
                                if isinstance(_ta, str) and _ta:
                                    response_token = _ta
                            except Exception:
                                pass
                            frames_after = merged
                            bframe = next(
                                (f for f in merged if isinstance(f, dict) and (
                                    "/bframe" in str(f.get("url") or "")
                                    or str(f.get("name") or "").startswith("b-"))),
                                None)
                            if bframe is not None or response_token:
                                break
                            time.sleep(0.5)
                    else:
                        try:
                            frames_after = backend2.frames(page) or []
                        except Exception:
                            frames_after = []
                    challenge["frames_after"] = [
                        _frame_summary(f) for f in frames_after
                        if isinstance(f, dict)]
                    challenge["challenge_present"] = bframe is not None
                    if bframe is not None:
                        try:
                            _shot = backend2.screenshot(page)
                            if isinstance(_shot, (bytes, bytearray)):
                                box["screenshot_bytes"] = bytes(_shot)
                        except Exception:
                            pass
                    box["challenge"] = challenge
                    if response_token:
                        box["outcome"] = {"token": response_token,
                                          "_via": "headed-anchor"}
                if not box["outcome"]:
                    for _js in _injection_js:
                        try:
                            backend2.eval(page, _js)
                        except Exception:
                            pass
                    box["outcome"] = backend2.eval(page, mint_call_js)
                try:
                    _ua = backend2.eval(page, "() => navigator.userAgent")
                    if isinstance(_ua, str):
                        box["ua"] = _ua
                except Exception:
                    pass
                try:
                    _cks = backend2.cookies(page) or []
                    box["cookie_names"] = sorted({
                        str(c.get("name")) for c in _cks
                        if isinstance(c, dict) and c.get("name")})[:50]
                    # Keep in-scope clearance/challenge cookies so the same
                    # actor's headless context continues with the cleared
                    # session instead of re-triggering the WAF challenge.
                    _allows = getattr(self.scope, "allows", None)
                    _kept: list[dict[str, Any]] = []
                    for _c in _cks:
                        if not isinstance(_c, dict) or not _c.get("name"):
                            continue
                        _dom = str(_c.get("domain") or "").lstrip(".").lower()
                        if callable(_allows) and _dom and not _allows(_dom):
                            continue
                        _item = {k: _c.get(k) for k in (
                            "name", "value", "domain", "path", "secure",
                            "httpOnly", "sameSite", "expires")
                            if _c.get(k) is not None}
                        if _item.get("value") is not None:
                            _kept.append(_item)
                    box["clearance_cookies"] = _kept
                except Exception:
                    pass
                return box
            finally:
                try:
                    backend2.close()
                except Exception:
                    pass

        try:
            self._captcha_headed_active = True
            _result = self._run_headed_dispatch(dispatch, kind="headed")
        finally:
            self._captcha_headed_active = False
        if not isinstance(_result, dict) or "outcome" not in _result:
            return _result if isinstance(_result, dict) else None
        outcome = _result.get("outcome")
        if not isinstance(outcome, dict):
            return None
        if outcome.get("token") and not outcome.get("_via"):
            outcome["_via"] = "headed"
        if _result.get("ua"):
            outcome["_ua"] = _result["ua"]
        if _result.get("cookie_names"):
            outcome["_cookie_names"] = _result["cookie_names"]
        if _result.get("challenge"):
            outcome["_challenge"] = _result["challenge"]
        if _result.get("screenshot_bytes"):
            outcome["_screenshot_bytes"] = _result["screenshot_bytes"]
        if _result.get("clearance_cookies"):
            outcome["_clearance_cookies"] = _result["clearance_cookies"]
            outcome["_clearance_actor"] = self._actor_name(args)
        return outcome

    def _captcha_headed_v3(
        self, *, context: dict[str, Any], args: dict[str, Any],
        target_url: str, mint_call_js: str, mode: str = "render",
    ) -> dict[str, Any] | None:
        """Backward-compatible wrapper (v3 headed mint)."""
        return self._captcha_headed_mint(
            context=context, args=args, target_url=target_url,
            mint_call_js=mint_call_js, mode=mode, version="v3",
            do_anchor=False)

    def _captcha_mitm_recovery(
        self, *, context: dict[str, Any], args: dict[str, Any],
        target_url: str, mint_call_js: str, mode: str = "render",
    ) -> dict[str, Any] | None:
        """Last-resort mint via a throwaway Camoufox behind LASR's MITM proxy.

        When page CSP also blocks the widget frame/connect paths
        (``default-src 'self'``), evaluate-injection alone cannot make
        Google's iframe work. This path loads the page through the
        recording proxy in MITM + CSP-strip mode (``ignore_https_errors``
        on the throwaway backend accepts the MITM leaf), then mints in
        the target origin. The main session backend is untouched; only
        reachable with the real Camoufox backend (fakes skip it).
        """
        if getattr(self, "_captcha_mitm_active", False):
            return None
        existing = self._backend
        if existing is not None and \
                existing.__class__.__name__ != "CamoufoxBackend":
            return None
        target = str(target_url or "")
        if not target:
            try:
                target = str(self._call("current_url", context, args) or "")
            except Exception:
                target = ""
        if not target:
            return None
        parsed, denial = self._check_navigation_url(target)
        if denial is not None or parsed is None:
            return None
        recovery_scope = _combined_recovery_scope(self.scope)
        try:
            from .proxy import RecordingProxy
            proxy = RecordingProxy(
                store=self.store, run_id=self.run_id, scope=recovery_scope,
                identify=self.identify, never_list=self.never_list,
                network_guard=self.network_guard,
                mitm=True, relax_csp=True).start()
        except Exception as exc:
            return {"error": "grecaptcha_mitm_recovery_failed",
                    "message": str(exc)[:300]}
        start_scope: Any = recovery_scope
        if self.host_registry is not None:
            from .gate import ScopeView
            start_scope = ScopeView(recovery_scope, self.host_registry)
        backend2 = CamoufoxBackend(
            network_guard=self.network_guard,
            never_list=self.never_list, roe=self.roe,
            extra_headers=self.extra_headers,
            proxy_url=proxy.url, ignore_https_errors=True)
        recovery_workspace = (
            self.workspace
            / f"browser-profile-captcha-recovery-{self._actor_name(args)}")
        # Script-element injection of the loader is unreliable in
        # Camoufox (observed: element loads but grecaptcha never
        # materializes), while evaluate-channel execution works, so
        # the recovery page gets seed + loader + main via eval first.
        _injection_js: list[str] = []
        try:
            _api_text = _fetch_recaptcha_api(mode)
        except Exception:
            _api_text = ""
        if _api_text:
            _injection_js.append(
                "() => { const d = document.createElement('script');"
                " (document.head || document.documentElement)"
                ".appendChild(d); return true; }")
            _injection_js.append(_api_text)
            try:
                _main_text = _fetch_recaptcha_main(_api_text)
            except Exception:
                _main_text = ""
            if _main_text:
                _injection_js.append(_main_text)

        def dispatch() -> Any:
            try:
                _clear_stale_profile_lock(
                    recovery_workspace / "browser-profile")
                backend2.start(start_scope, self.identify, recovery_workspace)
                page = backend2.new_page("captcha-recovery")
                backend2.goto(page, target, wait_until="load",
                              timeout_ms=60_000)
                for _js in _injection_js:
                    try:
                        backend2.eval(page, _js)
                    except Exception:
                        pass
                return backend2.eval(page, mint_call_js)
            finally:
                try:
                    backend2.close()
                except Exception:
                    pass

        # Playwright's sync API allows one loop per thread: the main
        # backend already owns the browser thread's loop, so the
        # throwaway recovery backend must run its whole lifecycle on a
        # dedicated thread instead of _thread.call.
        try:
            self._captcha_mitm_active = True
            _result = self._run_headed_dispatch(
                dispatch, kind="mitm_recovery")
            if isinstance(_result, dict) and (
                    _result.get("token") or _result.get("error")):
                if _result.get("token") and not _result.get("_via"):
                    _result["_via"] = "mitm"
                return _result
            return _result if isinstance(_result, dict) else None
        finally:
            self._captcha_mitm_active = False
            try:
                proxy.close()
            except Exception:
                pass

    def _captcha(self, args: dict[str, Any],
                 context: dict[str, Any]) -> dict[str, Any]:
        """Self-Complete Captcha: detect or mint a reCAPTCHA token inside the authorised session.

        Tokens are credentials: this method publishes metadata only. The raw
        value stays in ``self.captcha_vault`` for explicit injection through
        ``http_request(captcha_field=...)``.
        """
        op = str(args.get("op") or "detect").strip().lower()
        if op not in {"detect", "mint"}:
            return {"error": "unknown_captcha_op", "op": op,
                    "allowed": ["detect", "mint"]}
        url = str(args.get("url") or "")
        if url:
            parsed, denial = self._check_navigation_url(url)
            if denial is not None or parsed is None:
                return denial or {"error": "invalid_url", "url": url}
        sitekey = str(args.get("sitekey") or "").strip()
        action_name = str(args.get("action_name") or "").strip()
        version = str(args.get("version") or "").strip().lower()
        detection: dict[str, Any] = {}

        if op == "detect":
            html = str(self._call("eval", context, args,
                                  "() => document.documentElement.outerHTML") or "")
            detection = detect_from_html(html, url=url or str(
                self._call("current_url", context, args) or ""))
            self.store.append("browser.captcha_detected", {
                "run_id": self.run_id, "url": detection.get("url"),
                "found": detection.get("found"),
                "vendor": detection.get("vendor"),
                "version": detection.get("version"),
                "sitekey": detection.get("sitekey"),
                "action": detection.get("action"),
                "role": context.get("role"),
                "intent_id": context.get("intent_id")})
            return {"action": "captcha", "op": "detect", **detection}

        if not sitekey:
            html = str(self._call("eval", context, args,
                                  "() => document.documentElement.outerHTML") or "")
            detection = detect_from_html(html, url=url)
            _vendors = list(detection.get("vendors") or [])
            _vendor_names = [str(v.get("vendor") or "") for v in _vendors]
            if _vendors and "recaptcha" not in _vendor_names:
                # Non-reCAPTCHA challenges are cookie/clearance-bound, not
                # token-bound: they are handled by the `solve` action (click
                # the widget, wait for the clearance cookie, sync it into the
                # actor identity / WAF state) rather than by grecaptcha mint.
                _waf_vendor = {
                    "turnstile": "cloudflare",
                    "awswaf": "aws",
                    "datadome": "datadome",
                }.get(str(detection.get("vendor") or ""), "")
                _solve_args: dict[str, Any] = {"url": url}
                if _waf_vendor:
                    _solve_args["vendor"] = _waf_vendor
                return {"action": "captcha", "op": "mint", "minted": False,
                        "error": "vendor_not_supported_for_mint",
                        "vendor": detection.get("vendor"),
                        "vendors": _vendors,
                        "solve_action": {"action": "solve",
                                         "action_args": _solve_args},
                        "message": (
                            "page uses a non-reCAPTCHA challenge ("
                            + ", ".join(_vendor_names)
                            + "); token minting is reCAPTCHA-only. For these "
                            "cookie-clearance vendors call "
                            "observe_browser(action='solve', action_args="
                            + json.dumps(_solve_args)
                            + ") which clicks the widget, waits for the "
                            "clearance cookie and syncs it into the actor "
                            "identity/WAF state; if an interactive puzzle "
                            "still blocks, use manual_login or a headed "
                            "window and lasr sessions import-cookies."),
                        "detection": detection}
            sitekey = str(detection.get("sitekey") or "")
            action_name = action_name or str(detection.get("action") or "")
            version = version or str(detection.get("version") or "")
        if not sitekey:
            return {"error": "sitekey_missing",
                    "message": "no sitekey in args and none found on the page",
                    "detection": detection}

        mode = "enterprise" if version == "enterprise" else "render"
        action_js = json.dumps(action_name) if action_name else '""'
        sitekey_js = json.dumps(sitekey)
        _loader = (
            " const _ready = () => !!("
            " __READY__);"
            " const _loadApi = () => new Promise((resolve) => {"
            "   if (_ready()) return resolve(true);"
            "   const _s = document.createElement('script');"
            "   _s.src = 'https://www.google.com/recaptcha/__API_PATH__?render=explicit';"
            "   _s.async = true;"
            "   const _done = (v) => resolve(v);"
            "   _s.onload = () => {"
            "     const _t = setInterval(() => {"
            "       if (_ready()) { clearInterval(_t); _done(true); }"
            "     }, 100);"
            "     setTimeout(() => { clearInterval(_t); _done(_ready()); }, 15000);"
            "   };"
            "   _s.onerror = () => _done(false);"
            "   (document.head || document.documentElement).appendChild(_s);"
            "   setTimeout(() => _done(_ready()), 15000);"
            " });"
        )
        if mode == "enterprise":
            mint_js = (
                "async () => {"
                + _loader.replace("__API_PATH__", "enterprise.js").replace("__READY__", "window.grecaptcha && window.grecaptcha.enterprise"
                    " && window.grecaptcha.enterprise.execute")
                + " if (!(window.grecaptcha && window.grecaptcha.enterprise)) {"
                "   const _ok = await _loadApi();"
                "   if (!_ok || !(window.grecaptcha && window.grecaptcha.enterprise))"
                "     return {error: 'grecaptcha_enterprise_missing'};"
                " }"
                " const token = await window.grecaptcha.enterprise.execute("
                f" {sitekey_js}, {{action: {action_js}}});"
                " return {token: token};"
                "}")
        else:
            if version == "v3":
                _token_expr = (
                    f"const token = await grecaptcha.execute({sitekey_js},"
                    f" {{action: {action_js}}});"
                )
            else:
                # v2 invisible: render our own widget first (in an
                # attached hidden div - a detached div's iframe never
                # loads), then execute it by widget id.
                _token_expr = (
                    "const token = await new Promise((resolve, reject) => {"
                    " try {"
                    "  const _div = document.createElement('div');"
                    "  _div.style.cssText = 'position:absolute;left:-9999px;top:-9999px;width:304px;height:78px;';"
                    "  (document.body || document.documentElement)"
                    "    .appendChild(_div);"
                    f"  const _wid = grecaptcha.render(_div,"
                    f"   {{sitekey: {sitekey_js}, size: 'invisible',"
                    "    callback: (t) => resolve(t),"
                    "    'error-callback': (e) =>"
                    "      reject(new Error('render_error:' + String(e))),"
                    "    'expired-callback': () =>"
                    "      reject(new Error('render_expired'))});"
                    "  grecaptcha.execute(_wid);"
                    " } catch (e) { reject(e); }"
                    " });"
                )
            mint_js = (
                "async () => {"
                + _loader.replace("__API_PATH__", "api.js").replace(
                    "__READY__", "window.grecaptcha && window.grecaptcha.execute")
                + " if (!window.grecaptcha) {"
                "   const _ok = await _loadApi();"
                "   if (!_ok || !window.grecaptcha)"
                "     return {error: 'grecaptcha_missing'};"
                " }"
                " await new Promise((resolve) => {"
                "   let _done = false;"
                "   const _fin = () => { if (!_done) { _done = true; resolve(); } };"
                "   if (window.grecaptcha.ready) grecaptcha.ready(_fin);"
                "   else _fin();"
                "   setTimeout(_fin, 3000);"
                " });"
                + _token_expr
                + " return {token: token};"
                "}")
        # Bound the whole mint (widget execute/render promises may never
        # settle on hostile pages) so one stuck widget cannot hang the
        # browser thread indefinitely.
        mint_call_js = (
            f"async () => Promise.race([({mint_js})(), "
            "new Promise((_, rej) => setTimeout("
            "() => rej(new Error('mint_timeout')), 45000))])"
        )
        challenge_info: dict[str, Any] = {}
        _clearance_names: list[str] = []
        outcome: dict[str, Any] | None = None
        if version == "v3" or version in ("v2", "enterprise"):
            _headed = self._captcha_headed_mint(
                context=context, args=args, target_url=url,
                mint_call_js=mint_call_js, mode=mode, version=version,
                do_anchor=(version != "v3"))
            if isinstance(_headed, dict):
                _h_challenge = _headed.pop("_challenge", None) or {}
                _h_shot = _headed.pop("_screenshot_bytes", None)
                _h_clearance = _headed.pop("_clearance_cookies", None)
                _h_clearance_actor = _headed.pop("_clearance_actor", None)
                if _h_clearance:
                    _seeded = self._seed_actor_clearance_cookies(
                        _h_clearance,
                        _h_clearance_actor or self._actor_name(args))
                    if _seeded:
                        _clearance_names = sorted({
                            str(c.get("name")) for c in _h_clearance
                            if isinstance(c, dict) and c.get("name")})
                    else:
                        _clearance_names = []
                if _h_shot:
                    try:
                        _h_challenge["screenshot"] = self._save_screenshot(
                            bytes(_h_shot), context,
                            prefix="captcha-challenge")
                    except Exception:
                        pass
                if _h_challenge:
                    challenge_info = {**challenge_info, **_h_challenge}
                    if _h_challenge.get("challenge_present"):
                        self.store.append("browser.captcha_challenge", {
                            "run_id": self.run_id, "url": url,
                            "via": "headed",
                            "frames_before": _h_challenge.get("frames_before"),
                            "frames_after": _h_challenge.get("frames_after"),
                            "screenshot_sha256": (
                                _h_challenge.get("screenshot") or {}).get(
                                    "evidence_sha256"),
                            "role": context.get("role"),
                            "intent_id": context.get("intent_id")})
                if _headed.get("token"):
                    outcome = _headed
        if outcome is None and version != "v3":
            _widget_info = self._detect_widget(context, args)
            challenge_info = self._captcha_anchor_flow(
                context, args, url, widget_info=_widget_info or None)
            if challenge_info.get("response_token"):
                outcome = {"token": challenge_info["response_token"],
                           "_via": "anchor"}
        if outcome is None:
            _bridge = self._captcha_bridge_mint(
                context=context, args=args, sitekey=sitekey,
                action_name=action_name, version=version, mode=mode)
            if isinstance(_bridge, dict) and (
                    _bridge.get("token") or _bridge.get("error")):
                outcome = _bridge
        if outcome is None:
            try:
                outcome = self._call("eval", context, args, mint_call_js)
            except Exception as _exc:
                outcome = {"error": "mint_eval_failed",
                           "message": str(_exc)[:300]}
        _injection_attempted = False
        if isinstance(outcome, dict) and str(outcome.get("error") or "") in {
                "grecaptcha_missing", "grecaptcha_enterprise_missing",
                "mint_eval_failed"}:
            _injection_attempted = True
            # The page CSP blocked the widget loader script element
            # (external host not in script-src and/or page inline
            # bootstrap blocked). Recover by executing the loader
            # source through the debugger-level evaluate channel,
            # which page CSP does not govern, then minting again in
            # the same target origin context.
            try:
                _api_text = _fetch_recaptcha_api(mode)
            except Exception:
                _api_text = ""
            if _api_text:
                try:
                    # api.js inserts its main script before the first
                    # existing <script> element; seed an inert one so
                    # pages without any script tag do not throw here.
                    self._call(
                        "eval", context, args,
                        "() => { const d = document.createElement('script');"
                        " (document.head || document.documentElement)"
                        ".appendChild(d); return true; }")
                    self._call("eval", context, args, _api_text)
                    try:
                        _main_text = _fetch_recaptcha_main(_api_text)
                    except Exception:
                        _main_text = ""
                    if _main_text:
                        # The loader-inserted main <script> tag is again
                        # CSP-gated; executing its text via evaluate is not.
                        self._call("eval", context, args, _main_text)
                    outcome = self._call("eval", context, args, mint_call_js)
                except Exception as _exc:
                    # Recovery got the widget machinery loaded but the
                    # mint itself failed (e.g. Google rejected the
                    # sitekey); surface that instead of the original
                    # missing-widget error.
                    outcome = {
                        "error": "grecaptcha_recovery_failed",
                        "message": str(_exc)[:300],
                    }
        if isinstance(outcome, dict) and outcome.get("error") \
                and not outcome.get("token"):
            _mitm_outcome = self._captcha_mitm_recovery(
                context=context, args=args, target_url=url,
                mint_call_js=mint_call_js, mode=mode)
            if isinstance(_mitm_outcome, dict) and _mitm_outcome.get("token"):
                _mitm_outcome["_via"] = "mitm"
                outcome = _mitm_outcome
            elif isinstance(_mitm_outcome, dict) and _mitm_outcome.get("error"):
                # MITM recovery is the last stage attempted; its error
                # (widget loaded, execute reached Google) is more
                # informative than any earlier-stage failure.
                outcome = _mitm_outcome
        token = ""
        if isinstance(outcome, dict):
            token = str(outcome.get("token") or "")
            if not token and outcome.get("error"):
                self.store.append("browser.captcha_minted", {
                    "run_id": self.run_id, "url": url, "sitekey": sitekey,
                    "action": action_name, "minted": False,
                    "error": str(outcome.get("error")),
                    "role": context.get("role"),
                    "intent_id": context.get("intent_id")})
                _orig_error = str(outcome.get("error") or "")
                _display_error = (
                    "captcha_token_missing"
                    if challenge_info and _orig_error in {
                        "grecaptcha_missing",
                        "grecaptcha_enterprise_missing",
                        "grecaptcha_bridge_failed",
                        "grecaptcha_recovery_failed",
                        "grecaptcha_mitm_recovery_failed",
                        "grecaptcha_headed_failed",
                        "mint_eval_failed"}
                    else _orig_error)
                _msg = str(outcome.get("message") or "")[:300]
                return {"action": "captcha", "op": "mint", "minted": False,
                        "error": _display_error,
                        "message": (f"{_orig_error}: {_msg}"
                                    if _display_error != _orig_error and _msg
                                    else (_orig_error
                                          if _display_error != _orig_error
                                          else _msg)),
                        "sitekey": sitekey,
                        **({"challenge": challenge_info}
                           if challenge_info else {})}
        if token and args.get("submit_after_token"):
            challenge_info = {
                **challenge_info,
                **self._captcha_submit_after_token(context, args, url)}
        if not token:
            return {"action": "captcha", "op": "mint", "minted": False,
                    "error": ("captcha_token_missing" if challenge_info
                              else "no_token_returned"),
                    "sitekey": sitekey,
                    **({"challenge": challenge_info}
                       if challenge_info else {})}
        host = (urlsplit(url).hostname if url else "") or str(
            self._call("current_url", context, args) or "")
        vault = getattr(self, "captcha_vault", None)
        if vault is None:
            vault = CaptchaVault()
            self.captcha_vault = vault
        # Bind the token to the exact minting context (UA / TLS family /
        # proxy host / cookie names / stage). Replaying a token minted
        # under a different profile/IP is routinely rejected upstream.
        _mint_context: dict[str, Any] = {}
        _via = ""
        _ua = ""
        _cookie_names: list[str] = []
        if isinstance(outcome, dict):
            _via = str(outcome.get("_via") or "")
            _ua = str(outcome.get("_ua") or "")
            _cookie_names = list(outcome.get("_cookie_names") or [])
        if not _via:
            _via = "injection" if _injection_attempted else "direct"
        _mint_context["via"] = _via
        if not _ua:
            try:
                _raw_ua = self._call(
                    "eval", context, args,
                    "() => navigator.userAgent")
                _ua = _raw_ua if isinstance(_raw_ua, str) else ""
            except Exception:
                _ua = ""
        if _ua:
            _mint_context["user_agent"] = _ua[:512]
            from .tls_fingerprint import browser_engine_tls
            _tls_profile, _ua_mismatch = browser_engine_tls(_ua)
            if _tls_profile:
                _mint_context["tls_impersonate"] = _tls_profile
            if _ua_mismatch:
                _mint_context["ua_engine_mismatch"] = (
                    "non-firefox-ua-on-camoufox-engine")
        if not _cookie_names:
            try:
                _cks = self._call("cookies", context, args) or []
                _cookie_names = sorted({
                    str(c.get("name")) for c in _cks
                    if isinstance(c, dict) and c.get("name")})[:50]
            except Exception:
                _cookie_names = []
        _mint_context["cookie_names"] = _cookie_names[:50]
        _mint_context["cookie_count"] = len(_cookie_names)
        if self.proxy_url:
            _px = urlsplit(str(self.proxy_url))
            if _px.hostname:
                _mint_context["proxy_host"] = (
                    f"{_px.hostname}:{_px.port}" if _px.port
                    else _px.hostname)
        try:
            meta = vault.store(host, token, sitekey=sitekey,
                               action=action_name, version=version,
                               context=_mint_context)
        except Exception as exc:
            return {"action": "captcha", "op": "mint", "minted": False,
                    "error": "vault_rejected", "message": str(exc),
                    "sitekey": sitekey}
        self.store.append("browser.captcha_minted", {
            "run_id": self.run_id, "url": url, "sitekey": sitekey,
            "action": action_name, "version": version, "minted": True,
            "token_sha256": meta["token_sha256"],
            "token_length": meta["token_length"],
            "role": context.get("role"),
            "intent_id": context.get("intent_id")})
        return {"action": "captcha", "op": "mint", "minted": True,
                "revealed": False,
                **({"clearance_cookie_names": _clearance_names,
                    "clearance_reused": bool(_clearance_names)}
                   if _clearance_names else {}),
                **meta,
                **({"challenge": challenge_info} if challenge_info else {})}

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
        wait_until = str(args.get("wait_until") or "load").strip().lower()
        if wait_until not in ("load", "domcontentloaded", "networkidle",
                              "commit"):
            wait_until = "load"
        try:
            goto_timeout_ms = max(1_000, min(int(args.get("timeout_ms") or 60_000), 180_000))
        except (TypeError, ValueError):
            goto_timeout_ms = 60_000
        if self.pacer is not None:
            paused = self.pacer.paused(host)
            if paused is not None:
                return {"error": "host_paused", "host": host, "url": url,
                        "retry_after_seconds": paused["retry_after_seconds"],
                        "paused_until": paused["paused_until"],
                        "message": (f"host {host} is paused after repeated "
                                    f"blocks; retry in {paused['retry_after_seconds']}s")}
            with self.pacer.slot(host):
                result = self._call("goto", context, args, url, wait_until=wait_until, timeout_ms=goto_timeout_ms)
        else:
            result = self._call("goto", context, args, url, wait_until=wait_until, timeout_ms=goto_timeout_ms)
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
        try:
            click_timeout_ms = max(1_000, min(int(args.get("timeout_ms") or 30_000), 120_000))
        except (TypeError, ValueError):
            click_timeout_ms = 30_000
        result = self._call("click", context, args, selector,
                            timeout_ms=click_timeout_ms)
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
        try:
            fill_timeout_ms = max(1_000, min(int(args.get("timeout_ms") or 30_000), 120_000))
        except (TypeError, ValueError):
            fill_timeout_ms = 30_000
        result = self._call("fill", context, args, selector,
                            str(args.get("value") or ""),
                            timeout_ms=fill_timeout_ms)
        return {"action": "fill", "selector": selector,
                **(result if isinstance(result, dict) else {})}

    def _select(self, args: dict[str, Any], context: dict[str, Any]) -> dict[str, Any]:
        selector = str(args.get("selector") or "")
        if not selector:
            return {"error": "selector_required"}
        value = str(args.get("value") or "")
        backend = self._ensure_backend()
        if hasattr(backend, "select"):
            try:
                select_timeout_ms = max(1_000, min(int(args.get("timeout_ms") or 30_000), 120_000))
            except (TypeError, ValueError):
                select_timeout_ms = 30_000
            result = self._call("select", context, args, selector, value,
                                timeout_ms=select_timeout_ms)
        else:
            sel_js = (
                "() => {"
                f" const el = document.querySelector({json.dumps(selector)});"
                " if (!el) return {error: 'selector_not_found'};"
                f" el.value = {json.dumps(value)};"
                " el.dispatchEvent(new Event('input', {bubbles: true}));"
                " el.dispatchEvent(new Event('change', {bubbles: true}));"
                " return {selected: el.name || el.id || '', value: el.value, url: location.href};"
                "}"
            )
            result = self._call("eval", context, args, sel_js)
        return {"action": "select", "selector": selector, "value": value,
                **(result if isinstance(result, dict) else {})}

    def _wait_for(self, args: dict[str, Any], context: dict[str, Any]) -> dict[str, Any]:
        selector = str(args.get("selector") or "").strip()
        state = str(args.get("state") or "visible").strip().lower()
        if state not in ("visible", "attached", "hidden", "detached"):
            state = "visible"
        wait_until = str(args.get("wait_until") or "").strip().lower()
        url_contains = str(args.get("url_contains") or "")
        try:
            wait_ms = max(0, min(int(args.get("wait_ms") or 0), 10_000))
        except (TypeError, ValueError):
            wait_ms = 0
        try:
            timeout_ms = max(50, min(int(args.get("timeout_ms") or 10_000), 30_000))
        except (TypeError, ValueError):
            timeout_ms = 10_000

        backend = self._ensure_backend()
        actor = self._actor_name(args)
        result: dict[str, Any] = {}
        if selector or url_contains or wait_until:
            if hasattr(backend, "wait_for"):
                worker_key = self._worker_key(context)
                wanted_tab = str(args.get("tab_id") or "") or None

                def dispatch() -> tuple[str, Any]:
                    tab_id, page = self._resolve_tab(
                        backend, worker_key, wanted_tab, actor=actor)
                    return tab_id, backend.wait_for(
                        page,
                        selector=selector,
                        state=state,
                        wait_until=wait_until,
                        url_contains=url_contains,
                        timeout_ms=timeout_ms,
                    )

                tab_id, raw = self._thread.call(dispatch)
                result = raw if isinstance(raw, dict) else {}
                result.setdefault("tab_id", tab_id)
            else:
                if wait_until and hasattr(backend, "wait_load"):
                    self._call("wait_load", context, args, timeout_ms)
                cur = str(self._call("current_url", context, args) or "")
                result = {"url": cur}
        if wait_ms:
            time.sleep(wait_ms / 1000.0)
        if "url" not in result:
            result["url"] = str(self._call("current_url", context, args) or "")
        return {"action": "wait_for", **result}

    def export_cookies_for_session(
        self,
        *,
        worker_key: str = "default",
        tab_id: str | None = None,
        actor: str = "default",
    ) -> list[dict[str, Any]]:
        """Internal helper for HarnessAdapter session sync (never logs raw values)."""
        if not self._started or self._backend is None:
            return []
        return self._export_browser_cookies(
            self._backend, worker_key, tab_id, actor=actor)

    def _cookies_summary(self, args: dict[str, Any], context: dict[str, Any]) -> dict[str, Any]:
        backend = self._ensure_backend()
        worker_key = self._worker_key(context)
        actor = self._actor_name(args)
        raw = self._export_browser_cookies(
            backend, worker_key, str(args.get("tab_id") or "") or None,
            actor=actor,
        )
        safe = [
            {
                "name": str(c.get("name") or ""),
                "domain": str(c.get("domain") or ""),
                "path": str(c.get("path") or "/"),
                "secure": bool(c.get("secure", False)),
                "httpOnly": bool(c.get("httpOnly", False)),
            }
            for c in raw
        ]
        return {
            "action": "cookies",
            "actor": actor,
            "cookie_count": len(safe),
            "cookie_names": sorted({c["name"] for c in safe if c["name"]}),
            "cookies": safe,
        }

    def _fetch(self, args: dict[str, Any], context: dict[str, Any]) -> dict[str, Any]:
        """Execute an in-scope fetch() inside the live authenticated browser context."""
        url = str(args.get("url") or "").strip()
        if not url:
            return {"error": "url_required", "action": "fetch"}
        parsed, denial = self._check_navigation_url(url, allow_auth_hosts=False)
        if denial is not None or parsed is None:
            return denial or {"error": "invalid_url", "url": url}
        method = str(args.get("method") or "GET").strip().upper()
        if method not in {"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"}:
            return {"error": "invalid_method", "method": method}
        req_headers = {
            str(k): str(v) for k, v in (args.get("headers") or {}).items()
            if isinstance(k, str) and v is not None
        }
        body_text: str | None = None
        if args.get("json_body") is not None:
            body_text = json.dumps(args["json_body"], separators=(",", ":"))
            if not any(k.lower() == "content-type" for k in req_headers):
                req_headers["Content-Type"] = "application/json"
        elif args.get("body") is not None:
            body_text = str(args["body"])
        credentials = str(args.get("credentials") or "include").strip().lower()
        if credentials not in ("include", "same-origin", "omit"):
            credentials = "include"
        try:
            max_bytes = max(256, min(int(args.get("max_bytes") or 65_536), 262_144))
        except (TypeError, ValueError):
            max_bytes = 65_536

        backend = self._ensure_backend()
        if hasattr(backend, "browser_fetch"):
            raw = self._call(
                "browser_fetch", context, args,
                url, method, req_headers, body_text, credentials,
            )
        else:
            opts: dict[str, Any] = {
                "method": method,
                "credentials": credentials,
                "headers": req_headers,
            }
            if body_text is not None and method not in ("GET", "HEAD"):
                opts["body"] = body_text
            fetch_js = (
                "async () => {"
                f" const res = await fetch({json.dumps(url)}, {json.dumps(opts)});"
                " const hdrs = {};"
                " res.headers.forEach((v, k) => { hdrs[k] = v; });"
                " const txt = await res.text();"
                " return {status: res.status, ok: res.ok, final_url: res.url,"
                " headers: hdrs, body: txt};"
                "}"
            )
            raw = self._call("eval", context, args, fetch_js)

        if not isinstance(raw, dict):
            return {"error": "browser_fetch_failed", "action": "fetch", "url": url}
        if raw.get("error"):
            return {"action": "fetch", "url": url, **raw}
        final_url = str(raw.get("final_url") or url)
        if final_url:
            _fp, f_denial = self._check_navigation_url(final_url, allow_auth_hosts=False)
            if f_denial is not None:
                return f_denial
        raw_body = str(raw.get("body") or "")
        body_bytes = raw_body.encode("utf-8", errors="replace")
        truncated = len(body_bytes) > max_bytes
        clipped = body_bytes[:max_bytes].decode("utf-8", errors="replace")
        safe_body = redact_secrets(clipped)
        resp_hdrs: dict[str, str] = {}
        for hk, hv in (raw.get("headers") or {}).items():
            name = str(hk)
            if name.lower() in SECRET_HEADERS:
                resp_hdrs[name] = REDACTED
            else:
                resp_hdrs[name] = redact_secrets(str(hv))[:MAX_NETWORK_HEADER_CHARS]
        body_sha = hashlib.sha256(safe_body.encode("utf-8")).hexdigest()
        record: dict[str, Any] = {
            "action": "fetch",
            "method": method,
            "url": redact_secrets(url)[:MAX_NETWORK_URL_CHARS],
            "final_url": redact_secrets(final_url)[:MAX_NETWORK_URL_CHARS],
            "status": int(raw.get("status") or 0),
            "ok": bool(raw.get("ok", False)),
            "headers": resp_hdrs,
            "body": safe_body,
            "body_sha256": body_sha,
            "body_byte_length": len(body_bytes),
            "truncated": truncated,
            "tab_id": raw.get("tab_id") or args.get("tab_id"),
        }
        if raw.get("transport"):
            record["transport"] = str(raw["transport"])
        digest = self.store.put_evidence(
            json.dumps(record, sort_keys=True).encode("utf-8"),
            "application/json",
            run_id=self.run_id,
            tool="browser",
            tool_call_id=str(
                context.get("_tool_call_id") or context.get("call_id") or ""
            ),
        )
        self.store.append("browser.fetch", {
            "run_id": self.run_id,
            "method": method,
            "url": record["url"],
            "final_url": record["final_url"],
            "status": record["status"],
            "evidence_sha256": digest,
            "role": context.get("role"),
            "intent_id": context.get("intent_id"),
            "worker_id": context.get("worker_id"),
        })
        return {**record, "evidence_sha256": digest}

    def _actor_status(self, args: dict[str, Any],
                      context: dict[str, Any]) -> dict[str, Any]:
        backend = self._ensure_backend()

        def dispatch() -> dict[str, Any]:
            actors: dict[str, dict[str, Any]] = {}
            names_fn = getattr(backend, "actor_context_names", None)
            if callable(names_fn):
                try:
                    for name in names_fn() or []:
                        actors[str(name)] = {"actor": str(name), "tabs": [],
                                             "urls": [], "context": True}
                except Exception:
                    pass
            for tab_id, page in self._tabs.items():
                actor_name = self._tab_actor.get(tab_id, "default")
                entry = actors.setdefault(
                    actor_name,
                    {"actor": actor_name, "tabs": [], "urls": [],
                     "context": False})
                entry["tabs"].append(tab_id)
                try:
                    entry["urls"].append(backend.current_url(page))
                except Exception:
                    entry["urls"].append("")
            return {
                "action": "actor_status",
                "actors": [actors[k] for k in sorted(actors)],
                "persistent": True,
                "note": ("Actor contexts (cookies/storage) persist across "
                         "calls until reset_actor; check here before "
                         "assuming a logged-out state."),
            }

        return self._thread.call(dispatch)

    def _reset_actor(self, args: dict[str, Any],
                     context: dict[str, Any]) -> dict[str, Any]:
        backend = self._ensure_backend()
        actor = self._actor_name(args)

        def dispatch() -> dict[str, Any]:
            closed: list[str] = []
            for tab_id, tab_actor in list(self._tab_actor.items()):
                if tab_actor != actor:
                    continue
                page = self._tabs.pop(tab_id, None)
                self._tab_actor.pop(tab_id, None)
                closed.append(tab_id)
                if page is not None:
                    try:
                        backend.close_page(page)
                    except Exception:
                        pass
            for key, current in list(self._current_tab.items()):
                if current in closed:
                    del self._current_tab[key]
            existed = False
            closer = getattr(backend, "close_actor_context", None)
            if callable(closer):
                try:
                    existed = bool(closer(actor))
                except Exception:
                    existed = False
            return {
                "action": "reset_actor", "actor": actor,
                "closed_tabs": closed, "context_existed": existed,
                "open_tabs": len(self._tabs),
                "note": ("Actor context destroyed; next use creates a "
                         "fresh logged-out context."),
            }

        return self._thread.call(dispatch)

    def _run_flow(self, args: dict[str, Any], context: dict[str, Any]) -> dict[str, Any]:
        """Run a bounded multi-step browser sequence on one tab in a single call."""
        steps = args.get("steps") if args.get("steps") is not None else args.get("actions")
        if not isinstance(steps, list) or not steps:
            return {"error": "steps_required", "action": "run_flow",
                    "message": "provide a non-empty 'steps' array of browser actions"}
        if len(steps) > 25:
            return {"error": "too_many_steps", "action": "run_flow", "max_steps": 25}
        stop_on_error = bool(args.get("stop_on_error", True))
        flow_actor = self._actor_name(args)
        active_tab = str(args.get("tab_id") or "") or None
        step_handlers = {
            "goto": self._goto, "click": self._click, "fill": self._fill,
            "select": self._select, "wait_for": self._wait_for,
            "press": self._press, "text": self._text, "links": self._links,
            "forms": self._forms, "eval": self._eval, "fetch": self._fetch,
            "screenshot": self._screenshot, "network": self._network,
            "cookies": self._cookies_summary,
        }
        results: list[dict[str, Any]] = []
        failed_step: int | None = None
        for idx, raw_step in enumerate(steps):
            if not isinstance(raw_step, dict):
                results.append({"step": idx, "ok": False, "error": "step_must_be_object"})
                failed_step = idx
                if stop_on_error:
                    break
                continue
            step_action = str(raw_step.get("action") or "").strip().lower()
            step_name = str(raw_step.get("name") or f"step_{idx + 1}")
            fn = step_handlers.get(step_action)
            if fn is None:
                results.append({
                    "step": idx, "name": step_name, "action": step_action,
                    "ok": False, "error": "unsupported_flow_action",
                })
                failed_step = idx
                if stop_on_error:
                    break
                continue
            step_args = dict(raw_step)
            step_actor = self._actor_name(step_args) if step_args.get("actor") else flow_actor
            step_args["actor"] = step_actor
            if active_tab and not step_args.get("tab_id") and step_actor == flow_actor:
                step_args["tab_id"] = active_tab
            when_exists = str(raw_step.get("when_exists") or "")
            optional = bool(raw_step.get("optional"))
            if when_exists:
                present = False
                exists_fn = getattr(self._ensure_backend(), "exists", None)
                try:
                    if callable(exists_fn):
                        present = bool(self._call(
                            "exists", context, step_args, when_exists))
                    else:
                        present = bool(self._call(
                            "eval", context, step_args,
                            f"() => !!document.querySelector({json.dumps(when_exists)})"))
                except Exception:
                    present = False
                if not present:
                    results.append({
                        "step": idx, "name": step_name, "action": step_action,
                        "actor": step_actor, "ok": True, "skipped": True,
                        "reason": "when_exists_false", "selector": when_exists,
                        "result": {"skipped": True, "selector": when_exists},
                    })
                    continue
            try:
                out = fn(step_args, context)
            except Exception as exc:
                out = {"error": f"{type(exc).__name__}: {exc}"}
            if isinstance(out, dict) and out.get("tab_id") and step_actor == flow_actor:
                active_tab = str(out["tab_id"])
            has_err = isinstance(out, dict) and bool(out.get("error") or out.get("denied"))
            entry: dict[str, Any] = {
                "step": idx,
                "name": step_name,
                "action": step_action,
                "actor": step_actor,
                "ok": not has_err,
                "result": out,
            }
            if optional:
                entry["optional"] = True
            results.append(entry)
            if has_err and not optional and failed_step is None:
                failed_step = idx
                if stop_on_error:
                    break
        final_url = ""
        try:
            if self._started:
                final_url = str(
                    self._call(
                        "current_url", context,
                        {"tab_id": active_tab, "actor": flow_actor},
                    ) or ""
                )
        except Exception:
            final_url = ""
        return {
            "action": "run_flow",
            "actor": flow_actor,
            "steps_requested": len(steps),
            "steps_executed": len(results),
            "ok": failed_step is None,
            "failed_step": failed_step,
            "tab_id": active_tab,
            "final_url": final_url,
            "results": results,
        }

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
        js = str(
            args.get("js")
            or args.get("script")
            or args.get("code")
            or args.get("expression")
            or ""
        )
        if not js.strip():
            return {"error": "js_required",
                    "message": "provide JavaScript source in 'js' (aliases: script, code, expression)"}
        value = self._call("eval", context, args, js)
        rendered = value if isinstance(value, (str, int, float, bool, list, dict)) \
            or value is None else str(value)
        if isinstance(rendered, str) and len(rendered) > MAX_TEXT_CHARS:
            rendered = rendered[:MAX_TEXT_CHARS]
        page_url = ""
        page_title = ""
        try:
            page_url = str(self._call("current_url", context, args) or "")
        except Exception:
            page_url = ""
        try:
            page_title = str(self._call("title", context, args) or "")
        except Exception:
            page_title = ""
        return {"action": "eval", "result": rendered,
                "url": page_url, "title": page_title}

    def _save_screenshot(self, raw: bytes, context: dict[str, Any],
                         prefix: str = "shot") -> dict[str, Any]:
        with self._lock:
            self._shots += 1
            number = self._shots
        shots_dir = self.workspace / "screenshots"
        shots_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        try:
            os.chmod(shots_dir, 0o700)
        except OSError:
            pass
        path = shots_dir / f"{prefix}-{int(time.time())}-{number}.png"
        path.write_bytes(bytes(raw))
        digest = self.store.put_evidence(
            bytes(raw), "image/png", run_id=self.run_id, tool="browser",
            tool_call_id=str(context.get("_tool_call_id")
                             or context.get("call_id") or ""))
        return {"path": str(path.relative_to(self.workspace)),
                "byte_length": len(raw), "evidence_sha256": digest}

    def _screenshot(self, args: dict[str, Any], context: dict[str, Any]) -> dict[str, Any]:
        raw = self._call("screenshot", context, args)
        if not isinstance(raw, (bytes, bytearray)):
            return {"error": "browser_error", "message": "backend returned no screenshot bytes"}
        saved = self._save_screenshot(bytes(raw), context)
        return {"action": "screenshot", **saved,
                "url": self._call("current_url", context, args)}

    def _xss_probe(self, args: dict[str, Any],
                   context: dict[str, Any]) -> dict[str, Any]:
        """Navigate to a payload URL and prove (or refute) XSS execution.

        The worker embeds ``xss_canary_js(nonce)`` in its payload and passes
        the same nonce here. Execution counts only when a signal carries
        that nonce: a dialog message, a console line, or
        ``window.__lasr_xss`` read back via eval. Reflection alone, a
        site-owned alert, and console noise all stay ``executed: false``,
        which is what makes the same call a usable negative control with a
        benign URL. On execution a proof banner naming the nonce is drawn
        into the page and screenshotted, so the screenshot, the dialog
        record, and the evidence bundle all carry the same nonce.
        """
        url = str(args.get("url") or "")
        if not url:
            return {"error": "url_required", "action": "xss_probe",
                    "executed": False}
        nonce = str(args.get("nonce") or "").strip()
        if not nonce:
            nonce = "lasr-" + secrets.token_hex(6)
        if not valid_xss_nonce(nonce):
            return {"error": "invalid_nonce", "action": "xss_probe",
                    "executed": False,
                    "message": "nonce must be 8-64 chars of [A-Za-z0-9_-]"}
        try:
            wait_ms = int(args.get("wait_ms") or 750)
        except (TypeError, ValueError):
            wait_ms = 750
        wait_ms = max(0, min(wait_ms, 5000))
        # Drop stale events from earlier actions on this tab so they cannot
        # be attributed to this probe. Scoped to this tab: a concurrent
        # probe in another tab keeps its own dialog/console records.
        self._drain_page_events("xss_probe_pre", context,
                                tab_id=args.get("tab_id"))
        goto_result = self._goto(args, context)
        if not isinstance(goto_result, dict) or goto_result.get("error"):
            return {"action": "xss_probe", "executed": False, "nonce": nonce,
                    "canary_js": xss_canary_js(nonce),
                    **(goto_result if isinstance(goto_result, dict) else {})}
        return self._probe_verdict(
            args, context, nonce=nonce, wait_ms=wait_ms,
            url=goto_result.get("url") or url,
            status=goto_result.get("status"),
            title=goto_result.get("title"),
            tab_id=goto_result.get("tab_id"), kind="xss_probe")

    def _probe_verdict(self, args: dict[str, Any],
                       context: dict[str, Any], *, nonce: str,
                       wait_ms: int, url: str, status: Any,
                       title: Any, tab_id: Any,
                       kind: str) -> dict[str, Any]:
        """Shared signal/screenshot/evidence tail for XSS probes.

        Execution counts only when a signal carries the probe nonce:
        dialog message, console line, or the DOM canary stamp.
        """
        if wait_ms:
            time.sleep(wait_ms / 1000.0)
        # Stored content often renders inside carousels/pagination
        # where only the active item is in the DOM. Advance generic
        # next controls, checking the canary after each step.
        try:
            advance = max(0, min(int(args.get("advance_clicks") or 0), 30))
        except (TypeError, ValueError):
            advance = 0
        for _step in range(advance):
            try:
                current = self._call(
                    "eval", context, args,
                    "() => (document.documentElement"
                    ".getAttribute('data-lasr-xss') || null)")
            except Exception:
                current = None
            if current == nonce:
                break
            try:
                clicked = self._call(
                    "eval", context, args,
                    "() => { const sels = ['.g-nav-next',"
                    " '[aria-label*=next i]',"
                    " '.carousel-control-next', '.slick-next',"
                    " '[class*=next]'];"
                    " for (const sel of sels) {"
                    "   const el = document.querySelector(sel);"
                    "   if (el) { el.click(); return sel; } }"
                    " return null; }")
            except Exception:
                clicked = None
            if not clicked:
                break
            time.sleep(0.45)
        canary_value: Any = None
        try:
            canary_value = self._call(
                "eval", context, args,
                "() => (document.documentElement"
                ".getAttribute('data-lasr-xss') || window.__lasr_xss || null)")
        except Exception:
            canary_value = None
        drained = self._drain_page_events(
            kind, context, tab_id=tab_id or args.get("tab_id"))
        events = list((drained or {}).get("events") or [])
        # Exact-match signals only. A substring check false-fires on
        # browser warnings that embed the page URL (Firefox Quirks
        # Mode warning carries the payload URL, nonce included),
        # which would confirm XSS on a fully encoded reflection.
        signals = {
            "dialog": any(e.get("kind") == "dialog"
                          and str(e.get("message") or "").strip() == nonce
                          for e in events),
            "console": any(e.get("kind") == "console"
                           and str(e.get("text") or "").strip()
                           == f"LASR_XSS_{nonce}"
                           for e in events),
            "canary_window": canary_value == nonce,
        }
        executed = any(signals.values())
        screenshot: dict[str, Any] | None = None
        overlay_error: str | None = None
        if executed or bool(args.get("screenshot_always")):
            if executed:
                banner = (f"LASR XSS EXECUTED nonce={nonce} "
                          f"signals={','.join(k for k, v in signals.items() if v)}")
                overlay_js = (
                    "() => { const d = document.createElement('div');"
                    "d.id = 'lasr-xss-proof';"
                    f"d.textContent = {json.dumps(banner)};"
                    "d.style.cssText = 'position:fixed;top:0;left:0;right:0;"
                    "z-index:2147483647;background:#b00020;color:#fff;"
                    "font:700 20px monospace;padding:14px 18px;"
                    "text-align:center';"
                    "(document.body || document.documentElement)"
                    ".appendChild(d); return true; }")
                try:
                    self._call("eval", context, args, overlay_js)
                except Exception as exc:
                    overlay_error = f"{type(exc).__name__}: {exc}"
            raw = self._call("screenshot", context, args)
            if isinstance(raw, (bytes, bytearray)):
                screenshot = self._save_screenshot(
                    bytes(raw), context, prefix=f"xss-{nonce}")
        bundle = {
            "kind": kind, "url": url, "status": status, "nonce": nonce,
            "canary_js": xss_canary_js(nonce), "executed": executed,
            "signals": signals, "canary_window_value": canary_value,
            "page_events": events,
            "page_events_evidence_sha256": (drained or {}).get(
                "evidence_sha256"),
            "screenshot": screenshot, "overlay_error": overlay_error,
            "ts": time.time(),
        }
        digest = self.store.put_evidence(
            json.dumps(bundle, sort_keys=True).encode("utf-8"),
            "application/json", run_id=self.run_id, tool="browser",
            tool_call_id=str(context.get("_tool_call_id")
                             or context.get("call_id") or ""))
        self.store.append("browser.xss_probe", {
            "run_id": self.run_id, "url": url, "nonce": nonce,
            "kind": kind,
            "executed": executed, "signals": signals,
            "screenshot_path": (screenshot or {}).get("path"),
            "screenshot_evidence_sha256": (screenshot or {}).get(
                "evidence_sha256"),
            "evidence_sha256": digest,
            "role": context.get("role"),
            "intent_id": context.get("intent_id"),
            "worker_id": context.get("worker_id")})
        return {"action": kind, "executed": executed, "nonce": nonce,
                "canary_js": xss_canary_js(nonce),
                "url": url, "status": status, "title": title,
                "tab_id": tab_id,
                "signals": signals, "page_events": events,
                "screenshot": screenshot, "overlay_error": overlay_error,
                "evidence_sha256": digest}

    def _seed_actor_clearance_cookies(
        self, cookies: list[dict[str, Any]], actor: str,
    ) -> int:
        """Seed bot-challenge clearance cookies into one actor's context only.

        Cookies are kept in memory keyed by actor, never echoed back. Other
        actors never receive them, so a WAF clearance obtained for alice
        cannot make bob's requests look cleared.
        """
        kept = [dict(c) for c in (cookies or [])
                if isinstance(c, dict) and c.get("name")]
        if not kept:
            return 0
        norm_actor = str(actor or "default").strip().lower() or "default"
        store = getattr(self, "_captcha_clearance_cookies", None)
        if store is None:
            store = {}
            self._captcha_clearance_cookies = store
        merged = {
            f"{c.get('name')}:{c.get('domain') or ''}": c
            for c in (store.get(norm_actor) or [])
        }
        for c in kept:
            merged[f"{c.get('name')}:{c.get('domain') or ''}"] = c
        store[norm_actor] = list(merged.values())
        backend = self._backend
        add = getattr(backend, "add_cookies", None) if backend is not None else None
        if add is not None:
            def _dispatch() -> None:
                try:
                    add(kept, actor=norm_actor)
                except TypeError:
                    add(kept)
            try:
                self._thread.call(_dispatch)
            except Exception:
                pass
        return len(kept)

    def _set_identity(self, args: dict[str, Any],
                      context: dict[str, Any]) -> dict[str, Any]:
        """Swap the shared context to one identity's cookies.

        One Camoufox per run stays the rule; identities are separated
        by clearing context cookies (and web storage on the origin,
        where SPA auth tokens often live) and seeding only the named
        identity's cookies. Cookie values are never echoed back or
        recorded; only names and counts leave this handler.
        """
        cookies = [c for c in (args.get("cookies") or [])
                   if isinstance(c, dict) and c.get("name")]
        local_storage = {str(k): str(v) for k, v in
                         (args.get("local_storage") or {}).items()
                         if isinstance(k, str) and v}
        origin_url = str(args.get("origin_url") or "")
        if origin_url:
            _parsed, denial = self._check_navigation_url(origin_url)
            if denial is not None:
                return denial
        backend = self._ensure_backend()
        actor = self._actor_name(args)
        clear = getattr(backend, "clear_cookies", None)
        add = getattr(backend, "add_cookies", None)

        clearance = list(
            (getattr(self, "_captcha_clearance_cookies", {}) or {}).get(actor) or ())

        def dispatch() -> None:
            if clear is not None:
                try:
                    clear(actor=actor)
                except TypeError:
                    clear()
            if add is not None and cookies:
                try:
                    add(cookies, actor=actor)
                except TypeError:
                    add(cookies)
            if add is not None and clearance:
                # Re-adding this actor's own clearance cookies keeps the
                # cleared WAF session after an identity switch; other actors
                # keep their own jars untouched.
                try:
                    add(clearance, actor=actor)
                except TypeError:
                    add(clearance)

        self._thread.call(dispatch)
        storage_cleared = False
        if origin_url:
            goto_result = self._goto(
                {"action": "goto", "url": origin_url,
                 "tab_id": args.get("tab_id"), "actor": actor}, context)
            if isinstance(goto_result, dict)                     and not goto_result.get("error"):
                try:
                    seed_js = (
                        "() => { try { localStorage.clear(); } catch(e) {}"
                        " try { sessionStorage.clear(); } catch(e) {}")
                    for key, value in local_storage.items():
                        seed_js += (
                            " try { localStorage.setItem("
                            + json.dumps(key) + ", "
                            + json.dumps(value) + "); } catch(e) {}")
                    seed_js += " return true; }"
                    self._call(
                        "eval", context,
                        {"tab_id": goto_result.get("tab_id"), "actor": actor}, seed_js)
                    storage_cleared = True
                except Exception:
                    storage_cleared = False
        return {"action": "set_identity",
                "actor": actor,
                "cookie_names": sorted(str(c["name"]) for c in cookies),
                "cookie_count": len(cookies),
                "local_storage_keys": sorted(local_storage),
                "storage_cleared": storage_cleared}

    def _xss_post_probe(self, args: dict[str, Any],
                        context: dict[str, Any]) -> dict[str, Any]:
        """Confirm POST-reflected/stored execution via real form submit.

        xss_probe can only GET a URL. Here the browser navigates to
        the form page, builds a form with the exact fields (hidden
        CSRF fields included by the caller), and submits it, so the
        response renders as a real navigation under the dialog hook.
        Signals and evidence match xss_probe exactly.
        """
        page_url = str(args.get("page_url") or "")
        action_url = str(args.get("action_url") or "")
        nonce = str(args.get("nonce") or "").strip()
        if not nonce:
            nonce = "lasr-" + secrets.token_hex(6)
        if not valid_xss_nonce(nonce):
            return {"error": "invalid_nonce", "action": "xss_post_probe",
                    "executed": False}
        for candidate in (page_url, action_url):
            _parsed, denial = self._check_navigation_url(candidate)
            if denial is not None:
                return {"action": "xss_post_probe", "executed": False,
                        "nonce": nonce, **denial}
        try:
            wait_ms = int(args.get("wait_ms") or 750)
        except (TypeError, ValueError):
            wait_ms = 750
        wait_ms = max(0, min(wait_ms, 5000))
        fields = [[str(k), str(v)] for k, v in (args.get("fields") or [])]
        self._drain_page_events("xss_post_probe_pre", context,
                                tab_id=args.get("tab_id"))
        goto_result = self._goto(
            {"action": "goto", "url": page_url,
             "tab_id": args.get("tab_id")}, context)
        if not isinstance(goto_result, dict) or goto_result.get("error"):
            return {"action": "xss_post_probe", "executed": False,
                    "nonce": nonce,
                    **(goto_result if isinstance(goto_result, dict)
                       else {})}
        tab_id = goto_result.get("tab_id") or args.get("tab_id")
        backend = self._backend if self._started else None
        try:
            if backend is not None and hasattr(backend, "post_submit"):
                self._call("post_submit", context, {"tab_id": tab_id},
                           action_url, fields)
            else:
                submit_js = (
                    "() => { const fields = " + json.dumps(fields) + ";"
                    " const f = document.createElement('form');"
                    " f.method = 'POST'; f.action = "
                    + json.dumps(action_url) + ";"
                    " for (const [name, value] of fields) {"
                    "   const i = document.createElement('input');"
                    "   i.type = 'hidden'; i.name = name; i.value = value;"
                    "   f.appendChild(i); }"
                    " document.body.appendChild(f); f.submit();"
                    " return true; }")
                self._call("eval", context, {"tab_id": tab_id}, submit_js)
                if backend is not None and hasattr(backend, "wait_load"):
                    self._call("wait_load", context, {"tab_id": tab_id},
                               5000)
        except Exception as exc:
            return {"action": "xss_post_probe", "executed": False,
                    "nonce": nonce, "tab_id": tab_id,
                    "error": f"form_submit_failed: {type(exc).__name__}"}
        return self._probe_verdict(
            {"tab_id": tab_id,
             "screenshot_always": args.get("screenshot_always")},
            context, nonce=nonce, wait_ms=wait_ms, url=action_url,
            status=None, title=None, tab_id=tab_id,
            kind="xss_post_probe")

    def _xss_header_probe(self, args: dict[str, Any],
                          context: dict[str, Any]) -> dict[str, Any]:
        """Navigate with injected extra headers; verdict as xss_probe.

        The payload rides in a header/cookie value instead of the URL.
        Extra headers are per-tab and cleared after the probe so later
        actions on the tab stay clean. Identification header is added
        by the route guard on in-scope requests as usual.
        """
        url = str(args.get("url") or "")
        nonce = str(args.get("nonce") or "").strip() \
            or "lasr-" + secrets.token_hex(6)
        if not url or not valid_xss_nonce(nonce):
            return {"action": "xss_header_probe", "executed": False,
                    "nonce": nonce, "error": "url_or_nonce_invalid"}
        _parsed, denial = self._check_navigation_url(url, allow_auth_hosts=False)
        if denial is not None:
            return {"action": "xss_header_probe", "executed": False,
                    "nonce": nonce, **denial}
        headers = {str(k): str(v) for k, v in
                   (args.get("headers") or {}).items()
                   if isinstance(k, str) and v is not None}
        try:
            wait_ms = max(0, min(int(args.get("wait_ms") or 750), 5000))
        except (TypeError, ValueError):
            wait_ms = 750
        self._drain_page_events("xss_header_probe_pre", context,
                                tab_id=args.get("tab_id"))
        backend = self._backend if self._started else None
        tab_id = args.get("tab_id")
        try:
            if backend is not None and hasattr(backend,
                                               "set_extra_headers"):
                set_result = self._call("set_extra_headers", context,
                                        args, headers)
                tab_id = (set_result or {}).get("tab_id") or tab_id
            goto_result = self._goto({**args, "tab_id": tab_id}, context)
        finally:
            if backend is not None and hasattr(backend,
                                               "set_extra_headers"):
                try:
                    self._call("set_extra_headers", context,
                               {"tab_id": tab_id}, {})
                except Exception:
                    pass
        if not isinstance(goto_result, dict) or goto_result.get("error"):
            return {"action": "xss_header_probe", "executed": False,
                    "nonce": nonce,
                    **(goto_result if isinstance(goto_result, dict)
                       else {})}
        return self._probe_verdict(
            {"tab_id": goto_result.get("tab_id"),
             "screenshot_always": args.get("screenshot_always")},
            context, nonce=nonce, wait_ms=wait_ms,
            url=goto_result.get("url") or url,
            status=goto_result.get("status"),
            title=goto_result.get("title"),
            tab_id=goto_result.get("tab_id"), kind="xss_header_probe")

    def _xss_postmessage_probe(self, args: dict[str, Any],
                               context: dict[str, Any]) -> dict[str, Any]:
        """Attacker-harness postMessage probe.

        Loads harness HTML at about:blank (null origin), iframes the
        target URL, waits for load, then postMessages the payload
        shape with targetOrigin '*'. Execution signals are dialog /
        console from the target frame; the DOM canary stamp lives in
        the cross-origin frame and is not readable from the harness,
        so canary_window stays false by design. A listener with a
        real origin check never fires for the null origin.
        """
        url = str(args.get("url") or "")
        nonce = str(args.get("nonce") or "").strip() \
            or "lasr-" + secrets.token_hex(6)
        if not url or not valid_xss_nonce(nonce):
            return {"action": "xss_postmessage_probe", "executed": False,
                    "nonce": nonce, "error": "url_or_nonce_invalid"}
        _parsed, denial = self._check_navigation_url(url, allow_auth_hosts=False)
        if denial is not None:
            return {"action": "xss_postmessage_probe", "executed": False,
                    "nonce": nonce, **denial}
        message = args.get("message")
        try:
            wait_ms = max(0, min(int(args.get("wait_ms") or 1200), 8000))
        except (TypeError, ValueError):
            wait_ms = 1200
        self._drain_page_events("xss_postmessage_probe_pre", context,
                                tab_id=args.get("tab_id"))
        harness = (
            "<!doctype html><title>LASR postMessage harness</title>"
            "<body style='font-family:monospace'>"
            "<div>LASR postMessage harness (null origin attacker)</div>"
            "<script>window.__lasr_pm_ready=false;"
            "const f=document.createElement('iframe');f.id='t';"
            "f.style.cssText='width:100%;height:80vh';"
            f"f.src={json.dumps(url)};"
            "f.addEventListener('load',()=>{"
            "window.__lasr_pm_ready=true;"
            f"const msg={json.dumps(message)};"
            "let n=0;const iv=setInterval(()=>{"
            "try{f.contentWindow.postMessage(msg,'*')}catch(e){}"
            "if(++n>=6)clearInterval(iv);},400);});"
            "document.body.appendChild(f);</script></body>")
        backend = self._backend if self._started else None
        if backend is None or not hasattr(backend, "set_content"):
            return {"action": "xss_postmessage_probe", "executed": False,
                    "nonce": nonce, "error": "backend_no_set_content"}
        set_result = self._call("set_content", context, args, harness)
        tab_id = (set_result or {}).get("tab_id") or args.get("tab_id")
        # Wait for iframe load (bounded), then post the message.
        deadline = time.monotonic() + 10.0
        while time.monotonic() < deadline:
            try:
                ready = self._call(
                    "eval", context, {"tab_id": tab_id},
                    "() => window.__lasr_pm_ready === true")
            except Exception:
                ready = False
            if ready:
                break
            time.sleep(0.25)
        try:
            harness_state = self._call(
                "eval", context, {"tab_id": tab_id},
                "() => { const f = document.getElementById('t');"
                " return {ready: window.__lasr_pm_ready === true,"
                " src: f ? f.src : null,"
                " frames: window.frames.length}; }")
        except Exception:
            harness_state = None
        result = self._probe_verdict(
            {"tab_id": tab_id,
             "screenshot_always": args.get("screenshot_always")},
            context, nonce=nonce, wait_ms=wait_ms, url=url,
            status=None, title=None, tab_id=tab_id,
            kind="xss_postmessage_probe")
        result["harness_state"] = harness_state
        return result
