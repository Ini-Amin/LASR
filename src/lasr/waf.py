"""Per-host WAF resilience state machine.

Controls the deterministic fallback ladder for blocked hosts and caches
vendor clearance cookies (for example ``cf_clearance`` or ``aws-waf-token``)
so replays can reuse them until expiry or invalidation. This module is
stdlib-only and does no network I/O; tools call it after each response and
browser challenge handoff calls ``record_clearance`` after cookie export.
"""
from __future__ import annotations

import threading
import time
from dataclasses import dataclass
from typing import Any, Callable
from urllib.parse import urlsplit

from . import waf_profiles

WAF_BLOCKING_SIGNALS = frozenset({
    "waf_blocking", "waf_or_rate_limit",
})
WAF_DETECTED_SIGNALS = frozenset({"waf_detected"})

BASE_LADDER: tuple[str, ...] = (
    "detect",
    "reduce_rate",
    "tls_impersonate",
    "browser_handoff",
    "sync_cookie",
    "replay_request",
    "cache_clearance",
    "rotate_proxy",
    "backoff",
    "operator_review",
)

# Clearance cookie prefixes in deterministic vendor order. A cookie name is
# checked with prefix matching because some vendors suffix the name.
CLEARANCE_COOKIE_PREFIXES: tuple[str, ...] = (
    "cf_clearance",
    "aws-waf-token",
    "_abck",
    "bm_sz",
    "datadome",
    "incap_ses_",
    "visid_incap_",
    "nlbi_",
    "___utmvc",
    "bigipserver",
    "wfvt_",
)

_VENDOR_CLEARANCE_PREFIXES: dict[str, tuple[str, ...]] = {
    "cloudflare": ("cf_clearance",),
    "aws": ("aws-waf-token",),
    "akamai": ("_abck", "bm_sz"),
    "imperva": ("incap_ses_", "visid_incap_", "nlbi_", "___utmvc"),
    "sucuri": ("sucuri_cloudproxy",),
    "f5_bigip": ("bigipserver",),
    "datadome": ("datadome",),
    "wordfence": ("wfvt_",),
}

DEFAULT_CLEARANCE_TTL_SECONDS = 1800.0


def norm_host(host: Any) -> str:
    """Normalize a host or URL to a lower-case hostname key."""
    text = str(host or "").strip()
    if not text:
        return ""
    if "://" in text:
        try:
            return (urlsplit(text).hostname or "").lower().rstrip(".")
        except ValueError:
            return ""
    if text.startswith("[") and "]" in text:
        return text[1:text.index("]")].lower().rstrip(".")
    if text.count(":") == 1:
        text = text.split(":", 1)[0]
    return text.lower().rstrip(".")


def infer_vendor_from_cookie_names(names: Any) -> str:
    """Infer a WAF vendor from exported clearance cookie names."""
    joined = " ".join(str(name or "").lower() for name in (names or []))
    if not joined:
        return ""
    for vendor, prefixes in _VENDOR_CLEARANCE_PREFIXES.items():
        if any(prefix in joined for prefix in prefixes):
            return vendor
    return ""


def ladder_for(vendor: str = "") -> list[str]:
    """Return the ordered fallback ladder for a vendor.

    All vendors share the deterministic ladder; advisory vendor metadata can
    skip rungs later without breaking callers.
    """
    return list(BASE_LADDER)


def _is_clearance_name(name: str, vendor: str = "") -> bool:
    lowered = str(name or "").strip().lower()
    if not lowered:
        return False
    vendor_key = str(vendor or "").strip().lower()
    prefixes = _VENDOR_CLEARANCE_PREFIXES.get(vendor_key)
    if prefixes:
        return any(lowered.startswith(prefix) for prefix in prefixes)
    return any(lowered.startswith(prefix)
               for prefix in CLEARANCE_COOKIE_PREFIXES)


def is_clearance_cookie(name: str, vendor: str = "") -> bool:
    """Public helper: true when a cookie name looks like WAF clearance."""
    if vendor:
        return _is_clearance_name(name, vendor)
    return any(str(name or "").strip().lower().startswith(prefix)
               for prefix in CLEARANCE_COOKIE_PREFIXES)


def _split_set_cookie(value: str) -> list[str]:
    """Split a combined Set-Cookie header while keeping cookie values."""
    text = str(value or "")
    if not text:
        return []
    pieces: list[str] = []
    current: list[str] = []
    in_expires = False
    for char in text:
        if char == ";":
            in_expires = False
            current.append(char)
        elif char == ",":
            tail = "".join(current).lower().rsplit(";", 1)[-1]
            if "expires=" in tail and not in_expires:
                in_expires = True
                current.append(char)
                continue
            pieces.append("".join(current).strip())
            current = []
            in_expires = False
        else:
            current.append(char)
    if current and "".join(current).strip():
        pieces.append("".join(current).strip())
    return [piece for piece in pieces if piece]


def parse_cookie_items(value: Any,
                       *, vendor: str = "",
                       clearance_only: bool = True) -> list[dict[str, str]]:
    """Normalize Set-Cookie headers, cookie dicts, or browser cookie lists.

    Returns a deterministic list of ``{"name", "value"}`` pairs. Values are
    never logged by the state machine; they exist for replay only.
    """
    items: list[dict[str, str]] = []

    def add(name: Any, val: Any) -> None:
        cookie_name = str(name or "").strip()
        if not cookie_name:
            return
        if clearance_only and not _is_clearance_name(cookie_name, vendor):
            return
        items.append({"name": cookie_name, "value": str(val or "")})

    if value is None:
        return []
    if isinstance(value, dict):
        # A headers mapping may contain Set-Cookie; otherwise it is a
        # plain name -> value cookie mapping.
        lower = {str(k).lower(): v for k, v in value.items()}
        if "set-cookie" in lower:
            for header in (lower["set-cookie"]
                           if isinstance(lower["set-cookie"], (list, tuple))
                           else [lower["set-cookie"]]):
                items.extend(parse_cookie_items(
                    header, vendor=vendor, clearance_only=clearance_only))
            return items
        for name, val in value.items():
            add(name, val)
        return items
    if isinstance(value, (list, tuple)):
        for entry in value:
            if isinstance(entry, dict):
                if "name" in entry:
                    add(entry.get("name"), entry.get("value"))
                else:
                    for name, val in entry.items():
                        add(name, val)
            elif isinstance(entry, str):
                for part in _split_set_cookie(entry):
                    pair = part.split(";", 1)[0].strip()
                    if "=" in pair:
                        name, val = pair.split("=", 1)
                        add(name.strip(), val.strip())
            else:
                pass
        return items
    if isinstance(value, str):
        # Header line like: cf_clearance=abc; Path=/; expires=...
        for part in _split_set_cookie(value):
            pair = part.split(";", 1)[0].strip()
            if "=" not in pair:
                continue
            name, val = pair.split("=", 1)
            add(name.strip(), val.strip())
        return items
    return items


def clearance_cookie_names(headers: dict[str, Any] | None,
                           vendor: str = "") -> list[str]:
    """Return clearance cookie names present in Set-Cookie headers."""
    if not headers:
        return []
    names: list[str] = []
    for key, val in headers.items():
        if str(key).lower() != "set-cookie":
            continue
        for item in parse_cookie_items(val, vendor=vendor):
            if item["name"] not in names:
                names.append(item["name"])
    return names


def clearance_from_browser(cookies: Any,
                           vendor: str = "") -> list[dict[str, str]]:
    """Extract clearance cookies from browser cookie exports."""
    return parse_cookie_items(cookies, vendor=vendor, clearance_only=True)


def _signal_names(signals: list[dict[str, Any]] | None) -> list[str]:
    return [str(item.get("signal") or "") for item in (signals or [])
            if isinstance(item, dict)]


def _vendor_from_signals(signals: list[dict[str, Any]] | None) -> str:
    for item in signals or []:
        if not isinstance(item, dict):
            continue
        if str(item.get("signal") or "") in WAF_BLOCKING_SIGNALS:
            vendor = str(item.get("vendor") or "").strip().lower()
            if vendor:
                return vendor
    for item in signals or []:
        if not isinstance(item, dict):
            continue
        vendor = str(item.get("vendor") or "").strip().lower()
        if vendor:
            return vendor
    return ""


@dataclass
class _HostWafState:
    host: str
    vendor: str = ""
    confidence: str = ""
    state: str = "clear"  # clear | detected | blocked | cleared | solving
    consecutive_blocks: int = 0
    attempt: int = 0
    last_action: str = "none"
    last_status: int | None = None
    last_changed_at: float = 0.0
    clearance: dict[str, Any] | None = None


class WafResilience:
    """Per-host WAF state, fallback ladder, and clearance cache."""

    def __init__(self, *, store: Any = None, run_id: str = "",
                 clock: Callable[[], float] = time.monotonic,
                 clearance_ttl_seconds: float = DEFAULT_CLEARANCE_TTL_SECONDS):
        self.store = store
        self.run_id = run_id
        self._clock = clock
        self.clearance_ttl_seconds = max(1.0, float(clearance_ttl_seconds))
        self._lock = threading.RLock()
        self._hosts: dict[str, _HostWafState] = {}

    def _state(self, host: str) -> _HostWafState:
        key = norm_host(host)
        state = self._hosts.get(key)
        if state is None:
            state = _HostWafState(host=key)
            self._hosts[key] = state
        return state

    def _event(self, event_type: str, payload: dict[str, Any]) -> None:
        if self.store is None:
            return
        try:
            self.store.append(event_type, {
                "run_id": self.run_id, **payload})
        except Exception:
            pass

    def _expire_clearance(self, state: _HostWafState, now: float) -> bool:
        clearance = state.clearance
        if not clearance:
            return False
        expires_at = float(clearance.get("expires_at") or 0.0)
        if expires_at > now:
            return False
        state.clearance = None
        self._event("waf.clearance_expired", {
            "host": state.host,
            "vendor": clearance.get("vendor", ""),
            "cookie_names": sorted((clearance.get("cookies") or {}).keys()),
            "expired_at": expires_at})
        return True

    def _snapshot(self, state: _HostWafState, now: float, *,
                  status: int | None = None,
                  signals: list[dict[str, Any]] | None = None,
                  action: str | None = None,
                  blocked: bool | None = None,
                  url: str = "") -> dict[str, Any]:
        clearance = state.clearance
        expires_in = (max(0.0, float(clearance.get("expires_at") or 0.0) - now)
                      if clearance else 0.0)
        effective_action = action if action is not None else state.last_action
        decision = {
            "host": state.host,
            "state": state.state,
            "blocked": bool(state.state == "blocked") if blocked is None
            else bool(blocked),
            "action": effective_action,
            "ladder": ladder_for(state.vendor),
            "attempt": state.attempt,
            "vendor": state.vendor,
            "confidence": state.confidence,
            "consecutive_blocks": state.consecutive_blocks,
            "last_status": (state.last_status if status is None else status),
            "clearance_cached": bool(clearance),
            "clearance_cookie_names": sorted(
                (clearance.get("cookies") or {}).keys()) if clearance else [],
            "clearance_expires_in": round(expires_in, 3),
            "should_handoff": effective_action in {
                "browser_handoff", "sync_cookie"},
            "should_rotate_proxy": effective_action == "rotate_proxy",
        }
        profile = waf_profiles.profile_summary(state.vendor)
        if profile.get("known_profile"):
            decision["profile"] = profile
            if state.state == "blocked" or effective_action in {
                    "tls_impersonate", "browser_handoff"}:
                decision["candidate_plan"] = waf_profiles.attempt_plan(
                    state.vendor, url=url, max_attempts=8)
        if signals is not None:
            decision["signals"] = _signal_names(signals)
        return decision

    def observe(self, host: str, status: int | None, headers: dict[str, Any] | None = None,
                signals: list[dict[str, Any]] | None = None, *,
                url: str = "", now: float | None = None) -> dict[str, Any]:
        """Record one response for a host and return the next ladder action."""
        key = norm_host(host)
        if not key and url:
            key = norm_host(url)
        current = self._clock() if now is None else float(now)
        names = _signal_names(signals)
        blocking = any(name in WAF_BLOCKING_SIGNALS for name in names)
        detected = any(name in WAF_DETECTED_SIGNALS for name in names)
        vendor = _vendor_from_signals(signals)
        set_cookie_headers = {
            str(key): value for key, value in (headers or {}).items()
            if str(key).lower() == "set-cookie"
        } if isinstance(headers, dict) else {}
        incoming = parse_cookie_items(
            set_cookie_headers, vendor=vendor) if set_cookie_headers else []
        if vendor and not incoming and set_cookie_headers:
            incoming = parse_cookie_items(set_cookie_headers, vendor="")
        old_state = ""
        old_action = ""
        with self._lock:
            state = self._state(key)
            old_state, old_action = state.state, state.last_action
            self._expire_clearance(state, current)
            if vendor:
                state.vendor = vendor
            confidence = ""
            for item in signals or []:
                if isinstance(item, dict) and str(item.get("vendor") or "") == state.vendor:
                    confidence = str(item.get("confidence") or "")
                    break
            if confidence:
                state.confidence = confidence
            # A fresh clearance cookie proves clearance only on a
            # successful (non-error) response.
            status_ok = False
            if status is not None:
                try:
                    status_ok = 200 <= int(status) < 400
                except (TypeError, ValueError):
                    status_ok = False
            if incoming and status_ok:
                self._set_clearance_locked(
                    state, incoming, vendor=state.vendor, now=current,
                    source="http_response", emit=True)
                state.last_status = status
                state.state = "cleared"
                state.attempt = 0
                state.consecutive_blocks = 0
                action = "cache_clearance"
                state.last_action = action
                state.last_changed_at = current
                decision = self._snapshot(
                    state, current, status=status, signals=signals,
                    action=action, blocked=False, url=url)
                changed = (old_state != state.state or old_action != action)
                if changed:
                    self._event("waf.host_state", {
                        **decision, "url": url, "source": "http_response"})
                return decision

            if blocking:
                # A cached clearance that still gets blocked is stale.
                if state.clearance:
                    stale_names = sorted(
                        (state.clearance.get("cookies") or {}).keys())
                    state.clearance = None
                    self._event("waf.clearance_invalidated", {
                        "host": key, "reason": "blocked_with_cached_clearance",
                        "cookie_names": stale_names})
                state.consecutive_blocks += 1
                ladder = ladder_for(state.vendor)
                if state.consecutive_blocks == 1 and state.attempt == 0:
                    next_index = 1  # detect -> reduce_rate
                else:
                    next_index = min(state.attempt + 1, len(ladder) - 1)
                state.attempt = next_index
                state.last_action = ladder[next_index]
                state.last_status = status
                state.state = "blocked"
                state.last_changed_at = current
                action = state.last_action
                decision = self._snapshot(
                    state, current, status=status, signals=signals,
                    action=action, blocked=True, url=url)
                self._event("waf.host_state", {
                    **decision, "url": url, "source": "http_response"})
                self._event("waf.action", {
                    "host": key, "action": action, "attempt": state.attempt,
                    "status": status, "vendor": state.vendor,
                    "url": url})
                return decision

            if status is not None and 200 <= int(status) < 400:
                had_blocks = state.consecutive_blocks > 0 or state.state == "blocked"
                state.consecutive_blocks = 0
                state.attempt = 0
                state.last_status = status
                if state.state == "blocked" or had_blocks:
                    state.state = "clear"
                    state.last_action = "none"
                    state.last_changed_at = current
                    action = "none"
                elif state.state == "cleared" and state.clearance:
                    state.state = "cleared"
                    action = "none"
                    state.last_action = "none"
                else:
                    state.state = "detected" if (detected or state.vendor) else "clear"
                    state.last_action = "none"
                    action = "none"
                    state.last_changed_at = current
                decision = self._snapshot(
                    state, current, status=status, signals=signals,
                    action=action, blocked=False, url=url)
                if old_state != state.state or old_action != action:
                    self._event("waf.host_state", {
                        **decision, "url": url, "source": "http_response"})
                return decision

            # Non-2xx and not a blocking WAF signal: record passive state.
            state.last_status = status
            if detected or state.vendor:
                state.state = "detected"
            action = state.last_action if state.state == "blocked" else "none"
            decision = self._snapshot(
                state, current, status=status, signals=signals,
                action=action, blocked=state.state == "blocked", url=url)
            return decision

    def attempt_plan(self, host: str, *, url: str = "",
                     max_attempts: int = 24) -> list[dict[str, Any]]:
        """Vendor-profile candidate grid for a blocked host (URL x referer x TLS)."""
        key = norm_host(host)
        with self._lock:
            state = self._hosts.get(key)
            vendor = state.vendor if state is not None else ""
        return waf_profiles.attempt_plan(
            vendor, url=url, max_attempts=max_attempts)

    def _set_clearance_locked(self, state: _HostWafState,
                              cookie_items: list[dict[str, str]], *,
                              vendor: str, now: float, source: str,
                              emit: bool) -> None:
        cookies = {item["name"]: item["value"] for item in cookie_items
                   if item.get("name")}
        if not cookies:
            return
        state.clearance = {
            "cookies": cookies,
            "vendor": vendor or state.vendor,
            "acquired_at": now,
            "expires_at": now + self.clearance_ttl_seconds,
            "source": source,
        }
        if emit:
            self._event("waf.clearance_cached", {
                "host": state.host,
                "vendor": vendor or state.vendor,
                "cookie_names": sorted(cookies),
                "source": source,
                "ttl_seconds": self.clearance_ttl_seconds})

    def record_clearance(self, host: str, cookie_items: Any, *,
                         vendor: str = "", source: str = "browser_handoff",
                         now: float | None = None) -> dict[str, Any]:
        """Cache clearance cookies exported by browser challenge handoff."""
        key = norm_host(host)
        current = self._clock() if now is None else float(now)
        parsed = parse_cookie_items(cookie_items, vendor=vendor,
                                    clearance_only=True)
        if not parsed and vendor:
            parsed = parse_cookie_items(cookie_items, vendor="",
                                        clearance_only=True)
        with self._lock:
            state = self._state(key)
            if vendor:
                state.vendor = vendor
            self._expire_clearance(state, current)
            if parsed:
                self._set_clearance_locked(
                    state, parsed, vendor=state.vendor, now=current,
                    source=source, emit=True)
                state.state = "cleared"
                state.attempt = 0
                state.consecutive_blocks = 0
                state.last_action = "cache_clearance"
                state.last_changed_at = current
            else:
                state.state = "solving" if state.state == "blocked" else state.state
            decision = self._snapshot(
                state, current, action="cache_clearance" if parsed else state.last_action,
                blocked=state.state == "blocked")
            decision["recorded"] = bool(parsed)
            return decision

    def clearance_for(self, host: str, *, now: float | None = None) -> dict[str, Any] | None:
        """Return a copy of the unexpired clearance cache for a host."""
        key = norm_host(host)
        current = self._clock() if now is None else float(now)
        with self._lock:
            state = self._hosts.get(key)
            if state is None:
                return None
            self._expire_clearance(state, current)
            if not state.clearance:
                return None
            return {
                **state.clearance,
                "cookies": dict(state.clearance.get("cookies") or {}),
            }

    def cookie_header_for(self, host: str, *,
                          now: float | None = None) -> str:
        clearance = self.clearance_for(host, now=now)
        if not clearance:
            return ""
        cookies = clearance.get("cookies") or {}
        return "; ".join(f"{name}={cookies[name]}"
                         for name in sorted(cookies))

    def invalidate(self, host: str, *, reason: str = "",
                   now: float | None = None) -> bool:
        key = norm_host(host)
        current = self._clock() if now is None else float(now)
        with self._lock:
            state = self._hosts.get(key)
            if state is None or not state.clearance:
                return False
            names = sorted((state.clearance.get("cookies") or {}).keys())
            state.clearance = None
            state.last_changed_at = current
            self._event("waf.clearance_invalidated", {
                "host": key, "reason": reason or "manual",
                "cookie_names": names})
            return True

    def state_for(self, host: str, *, now: float | None = None) -> dict[str, Any] | None:
        key = norm_host(host)
        current = self._clock() if now is None else float(now)
        with self._lock:
            state = self._hosts.get(key)
            if state is None:
                return None
            self._expire_clearance(state, current)
            return self._snapshot(state, current)

    def stats(self) -> dict[str, Any]:
        current = self._clock()
        with self._lock:
            hosts: dict[str, Any] = {}
            for key in sorted(self._hosts):
                state = self._hosts[key]
                self._expire_clearance(state, current)
                hosts[key] = self._snapshot(state, current)
            return {"hosts": hosts, "clearance_ttl_seconds":
                    self.clearance_ttl_seconds}
