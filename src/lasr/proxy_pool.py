"""Deterministic proxy pool with sticky identity/host selection.

A pool contains ordered proxy endpoints, optional region metadata, per-endpoint
cooldowns, and a sticky mapping from ``(identity, host)`` to one proxy URL so a
session keeps the same egress until rotation or failure. Failed or rotated
proxies cool down before reuse. This module is stdlib-only and does no network
I/O; HTTP transports ask it for a proxy URL and report outcomes.
"""
from __future__ import annotations

import json
import os
import re
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Iterable
from urllib.parse import urlsplit, urlunsplit

from .socks_proxy import is_socks_proxy_url, normalize_socks_url

DEFAULT_COOLDOWN_SECONDS = 60.0


def redact_proxy_url(url: Any) -> str:
    """Remove embedded userinfo credentials from a proxy URL before logging."""
    text = str(url or "").strip()
    if not text or "@" not in text:
        return text
    try:
        parsed = urlsplit(text)
    except ValueError:
        return "[REDACTED]"
    if "@" not in parsed.netloc:
        return text
    _, hostport = parsed.netloc.rsplit("@", 1)
    return urlunsplit((
        parsed.scheme, f"[REDACTED]@{hostport}",
        parsed.path, parsed.query, parsed.fragment))


@dataclass(frozen=True)
class ProxyEndpoint:
    url: str
    region: str = ""
    label: str = ""
    cooldown_seconds: float = DEFAULT_COOLDOWN_SECONDS

    @property
    def kind(self) -> str:
        """``socks5`` for socks5://, socks5h:// and tor://; ``http`` otherwise."""
        return "socks5" if is_socks_proxy_url(self.url) else "http"


def _normalize_url(value: Any) -> str:
    text = str(value or "").strip()
    if not text:
        return ""
    if text.lower() == "tor":
        return normalize_socks_url("tor")
    if "://" not in text:
        text = "http://" + text
    if is_socks_proxy_url(text):
        return normalize_socks_url(text)
    return text.rstrip("/")


def _parse_chunk(chunk: str, cooldown_seconds: float) -> ProxyEndpoint | None:
    text = str(chunk or "").strip()
    if not text:
        return None
    region = ""
    label = ""
    # Compact syntax: region=url or region|url
    if "=" in text and "://" not in text.split("=", 1)[0]:
        left, right = text.split("=", 1)
        if "://" in right:
            region = left.strip()
            text = right.strip()
    elif "|" in text and "://" in text.split("|", 1)[1]:
        left, right = text.split("|", 1)
        if "://" in right:
            region = left.strip()
            text = right.strip()
    url = _normalize_url(text)
    if not url:
        return None
    return ProxyEndpoint(url=url, region=region, label=label,
                         cooldown_seconds=cooldown_seconds)


def _parse_dict_entry(item: dict[str, Any], *,
                      default_region: str = "",
                      default_label: str = "",
                      cooldown_seconds: float) -> ProxyEndpoint | None:
    raw_url = item.get("url") or item.get("proxy") or item.get("endpoint")
    url = _normalize_url(raw_url)
    if not url:
        return None
    try:
        endpoint_cooldown = float(item.get("cooldown_seconds", cooldown_seconds))
    except (TypeError, ValueError):
        endpoint_cooldown = cooldown_seconds
    return ProxyEndpoint(
        url=url,
        region=str(item.get("region") or default_region or "").strip(),
        label=str(item.get("label") or default_label or "").strip(),
        cooldown_seconds=max(0.0, endpoint_cooldown))


def _parse_entry(item: Any, *, default_region: str = "",
                 default_label: str = "",
                 cooldown_seconds: float) -> list[ProxyEndpoint]:
    if item is None:
        return []
    if isinstance(item, ProxyEndpoint):
        return [item]
    if isinstance(item, str):
        chunks = [part.strip() for part in re.split(r"[\n,;]", item)
                  if part.strip()]
        endpoints: list[ProxyEndpoint] = []
        for chunk in chunks:
            parsed = _parse_chunk(chunk, cooldown_seconds)
            if parsed is not None:
                if default_region and not parsed.region:
                    parsed = ProxyEndpoint(
                        url=parsed.url, region=default_region,
                        label=default_label or parsed.label,
                        cooldown_seconds=parsed.cooldown_seconds)
                elif default_label and not parsed.label:
                    parsed = ProxyEndpoint(
                        url=parsed.url, region=parsed.region,
                        label=default_label,
                        cooldown_seconds=parsed.cooldown_seconds)
                endpoints.append(parsed)
        return endpoints
    if isinstance(item, dict):
        normalized = _parse_dict_entry(
            item, default_region=default_region,
            default_label=default_label,
            cooldown_seconds=cooldown_seconds)
        return [normalized] if normalized is not None else []
    if isinstance(item, (list, tuple)):
        endpoints = []
        for sub in item:
            endpoints.extend(_parse_entry(
                sub, default_region=default_region,
                default_label=default_label,
                cooldown_seconds=cooldown_seconds))
        return endpoints
    return []


def _parse_value(value: Any, *, cooldown_seconds: float) -> list[ProxyEndpoint]:
    if value is None:
        return []
    if isinstance(value, ProxyEndpoint):
        return [value]
    if isinstance(value, str):
        text = value.strip()
        if not text:
            return []
        if text.startswith("[") or text.startswith("{"):
            try:
                parsed = json.loads(text)
            except ValueError:
                parsed = None
            if parsed is not None:
                return _parse_value(parsed, cooldown_seconds=cooldown_seconds)
        pieces = [piece.strip() for piece in text.splitlines() if piece.strip()]
        if len(pieces) > 1:
            value = pieces
        else:
            return _parse_entry(text, cooldown_seconds=cooldown_seconds)
    if isinstance(value, dict):
        if "proxies" in value or "endpoints" in value:
            nested = value.get("proxies")
            if nested is None:
                nested = value.get("endpoints")
            remaining = {key: value[key] for key in sorted(value)
                         if key not in {"proxies", "endpoints"}}
            nested_endpoints = _parse_value(
                remaining, cooldown_seconds=cooldown_seconds)
            nested_endpoints.extend(_parse_value(
                nested, cooldown_seconds=cooldown_seconds))
            return nested_endpoints
        endpoints: list[ProxyEndpoint] = []
        for key in sorted(value):
            raw = value[key]
            if isinstance(raw, (list, tuple)):
                for url in raw:
                    if isinstance(url, str):
                        normalized = _normalize_url(url)
                        if normalized:
                            endpoints.append(ProxyEndpoint(
                                url=normalized, region=str(key),
                                label=str(key),
                                cooldown_seconds=cooldown_seconds))
                    else:
                        endpoints.extend(_parse_entry(
                            raw, default_region=str(key),
                            default_label=str(key),
                            cooldown_seconds=cooldown_seconds))
            elif isinstance(raw, dict):
                default_region = str(key) if key not in {"default", "proxy"} else ""
                endpoints.extend(_parse_entry(
                    raw, default_region=default_region,
                    default_label=str(key),
                    cooldown_seconds=cooldown_seconds))
            elif isinstance(raw, str):
                normalized = _normalize_url(raw)
                if normalized:
                    is_region_key = key not in {"default", "proxy", "proxies"}
                    endpoints.append(ProxyEndpoint(
                        url=normalized,
                        region=str(key) if is_region_key else "",
                        label=str(key),
                        cooldown_seconds=cooldown_seconds))
        return endpoints
    if isinstance(value, (list, tuple)):
        endpoints = []
        for item in value:
            if isinstance(item, str):
                endpoints.extend(_parse_entry(
                    item, cooldown_seconds=cooldown_seconds))
            elif isinstance(item, ProxyEndpoint):
                endpoints.append(item)
            elif isinstance(item, dict):
                endpoints.extend(_parse_entry(
                    item, cooldown_seconds=cooldown_seconds))
            elif isinstance(item, (list, tuple)):
                endpoints.extend(_parse_value(
                    item, cooldown_seconds=cooldown_seconds))
        return endpoints
    return []


@dataclass
class _ProxyState:
    endpoint: ProxyEndpoint
    failures: int = 0
    successes: int = 0
    cooldown_until: float = 0.0
    last_reason: str = ""
    last_used_at: float = 0.0


class ProxyPool:
    """Ordered proxy endpoints with sticky selection and cooldown state."""

    def __init__(self, endpoints: Iterable[ProxyEndpoint] | None = None, *,
                 cooldown_seconds: float = DEFAULT_COOLDOWN_SECONDS,
                 clock: Callable[[], float] = time.monotonic):
        self._clock = clock
        self.cooldown_seconds = max(0.0, float(cooldown_seconds))
        self._states: dict[str, _ProxyState] = {}
        # Preserve declaration order and drop duplicate URLs.
        for endpoint in endpoints or []:
            key = endpoint.url
            if key and key not in self._states:
                self._states[key] = _ProxyState(endpoint=endpoint)
        self._sticky: dict[tuple[str, str], str] = {}
        self._lock = threading.RLock()

    @property
    def endpoints(self) -> list[ProxyEndpoint]:
        with self._lock:
            return [state.endpoint for state in self._states.values()]

    @classmethod
    def from_value(cls, value: Any, *,
                   cooldown_seconds: float = DEFAULT_COOLDOWN_SECONDS,
                   clock: Callable[[], float] = time.monotonic) -> "ProxyPool":
        """Build a pool from env, string, list, mapping, or a ProxyPool."""
        if isinstance(value, cls):
            return value
        if value is None:
            value = os.environ.get("LASR_PROXY_POOL", "")
        parsed = _parse_value(value, cooldown_seconds=cooldown_seconds)
        return cls(parsed, cooldown_seconds=cooldown_seconds, clock=clock)

    @classmethod
    def from_file(cls, path: str | Path, *,
                  cooldown_seconds: float = DEFAULT_COOLDOWN_SECONDS,
                  clock: Callable[[], float] = time.monotonic) -> "ProxyPool":
        file_path = Path(path)
        text = file_path.read_text(encoding="utf-8").strip()
        if not text:
            return cls([], cooldown_seconds=cooldown_seconds, clock=clock)
        if text.startswith(("{", "[")):
            try:
                return cls.from_value(
                    json.loads(text), cooldown_seconds=cooldown_seconds,
                    clock=clock)
            except ValueError:
                pass
        return cls.from_value(
            text, cooldown_seconds=cooldown_seconds, clock=clock)

    def _ordered_states(self, region: str = "") -> list[_ProxyState]:
        states = list(self._states.values())
        wanted = str(region or "").strip().lower()
        if not wanted:
            return states
        matching = [state for state in states
                    if state.endpoint.region.strip().lower() == wanted]
        others = [state for state in states
                  if state.endpoint.region.strip().lower() != wanted]
        return matching + others

    @staticmethod
    def _healthy(state: _ProxyState, now: float) -> bool:
        return now >= state.cooldown_until

    def select(self, identity: str = "", host: str = "",
               region: str = "", now: float | None = None) -> ProxyEndpoint | None:
        current = self._clock() if now is None else float(now)
        key = (str(identity or ""), str(host or "").strip().lower())
        with self._lock:
            mapped = self._sticky.get(key)
            if mapped:
                state = self._states.get(mapped)
                if state is not None and self._healthy(state, current):
                    state.last_used_at = current
                    return state.endpoint
            for state in self._ordered_states(region):
                if self._healthy(state, current):
                    self._sticky[key] = state.endpoint.url
                    state.last_used_at = current
                    return state.endpoint
            return None

    def rotate(self, identity: str = "", host: str = "",
               region: str = "", now: float | None = None) -> ProxyEndpoint | None:
        current = self._clock() if now is None else float(now)
        key = (str(identity or ""), str(host or "").strip().lower())
        with self._lock:
            mapped = self._sticky.pop(key, None)
            if mapped:
                state = self._states.get(mapped)
                if state is not None:
                    cooldown = (state.endpoint.cooldown_seconds
                                if state.endpoint.cooldown_seconds > 0
                                else self.cooldown_seconds)
                    state.cooldown_until = max(
                        state.cooldown_until, current + cooldown)
                    state.failures += 1
                    state.last_reason = "rotated"
            return self.select(identity, host, region=region, now=current)

    def _find(self, proxy: ProxyEndpoint | str) -> _ProxyState | None:
        url = proxy.url if isinstance(proxy, ProxyEndpoint) else str(proxy or "")
        return self._states.get(_normalize_url(url))

    def report_failure(self, proxy: ProxyEndpoint | str, *,
                       now: float | None = None, reason: str = "") -> None:
        current = self._clock() if now is None else float(now)
        with self._lock:
            state = self._find(proxy)
            if state is None:
                return
            cooldown = (state.endpoint.cooldown_seconds
                        if state.endpoint.cooldown_seconds > 0
                        else self.cooldown_seconds)
            state.cooldown_until = max(state.cooldown_until, current + cooldown)
            state.failures += 1
            state.last_reason = str(reason or "failure")

    def report_success(self, proxy: ProxyEndpoint | str, *,
                       now: float | None = None) -> None:
        current = self._clock() if now is None else float(now)
        with self._lock:
            state = self._find(proxy)
            if state is None:
                return
            state.cooldown_until = 0.0
            state.successes += 1
            state.last_used_at = current
            state.last_reason = ""

    def snapshot(self, *, now: float | None = None) -> dict[str, Any]:
        current = self._clock() if now is None else float(now)
        with self._lock:
            endpoints = []
            healthy = 0
            for state in self._states.values():
                is_healthy = self._healthy(state, current)
                if is_healthy:
                    healthy += 1
                endpoint = state.endpoint
                endpoints.append({
                    "url": redact_proxy_url(endpoint.url),
                    "kind": endpoint.kind,
                    "region": endpoint.region,
                    "label": endpoint.label,
                    "healthy": is_healthy,
                    "failures": state.failures,
                    "successes": state.successes,
                    "cooldown_remaining_seconds": round(
                        max(0.0, state.cooldown_until - current), 3),
                    "last_reason": state.last_reason,
                })
            sticky = {f"{ident}|{host}": redact_proxy_url(url)
                      for (ident, host), url in sorted(self._sticky.items())}
            return {
                "count": len(self._states),
                "healthy": healthy,
                "endpoints": endpoints,
                "sticky": sticky,
                "cooldown_seconds": self.cooldown_seconds,
            }
