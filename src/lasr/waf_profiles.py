"""Vendor WAF profiles: detection priors and candidate attempt grids.

Data lives in ``lasr/data/waf_profiles.json`` and is keyed only by product
artifacts (cookies / headers / body strings), never by site hostnames.
Values are priors for the observation layer: real responses always decide.

The profiles add two things the deterministic base ladder lacked:

* ``url_transform_order`` — e.g. ``www.*`` -> ``m.*`` mobile subdomain
  candidate ordering for SSR hosts;
* ``referer_strategies`` — candidate ``Referer`` headers per vendor
  (``self_root``, ``google_search``, ``none``).

Every profile carries a review date (``last_reviewed``) and is considered
stale after ``max_age_days`` (default 180 days): stale profiles are still
usable as priors but the snapshot flags them for cross-validation.
"""
from __future__ import annotations

import json
import threading
import time
from datetime import date, datetime, timezone
from pathlib import Path
from typing import Any, Mapping
from urllib.parse import urlsplit, urlunsplit

_PROFILES_FILE = Path(__file__).with_name("data") / "waf_profiles.json"
_DEFAULT_MAX_AGE_DAYS = 180.0
_GOOGLE_REFERER = "https://www.google.com/"

_CACHE: dict[str, Any] = {"mtime": None, "profiles": {}}
_LOCK = threading.Lock()

# Vendor names that appear in LASR signal metadata -> profile keys.
_VENDOR_ALIASES: dict[str, str] = {
    "cloudflare_turnstile": "cloudflare",
    "cloudflare_waf": "cloudflare",
    "cloudflare_bot_management": "cloudflare",
    "aws_waf": "aws",
    "awswaf": "aws",
    "awselb": "aws",
    "aws": "aws",
    "akamai_bot_manager": "akamai",
    "akamai_waf": "akamai",
    "datadome_probable": "datadome",
    "imperva_incapsula": "imperva",
    "incapsula": "imperva",
    "f5": "f5_bigip",
    "bigip": "f5_bigip",
    "f5_big_ip": "f5_bigip",
    "sucuri_cloudproxy": "sucuri",
    "": "unknown_challenge",
    "unknown": "unknown_challenge",
    "none": "unknown_challenge",
}


def load_profiles(path: str | Path | None = None) -> dict[str, Any]:
    """Load the vendor profile map (cached by mtime). Never raises."""
    target = Path(path) if path else _PROFILES_FILE
    try:
        mtime = target.stat().st_mtime
    except OSError:
        return {}
    with _LOCK:
        if _CACHE["mtime"] == mtime and _CACHE["profiles"]:
            return _CACHE["profiles"]
        try:
            raw = json.loads(target.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return {}
        if not isinstance(raw, dict):
            return {}
        profiles = {k: v for k, v in raw.items()
                    if not str(k).startswith("_") and isinstance(v, dict)}
        profiles["_meta"] = raw.get("_meta") if isinstance(
            raw.get("_meta"), dict) else {}
        _CACHE["mtime"] = mtime
        _CACHE["profiles"] = profiles
        return profiles


def list_vendors() -> list[str]:
    """Return the profile keys (excluding ``_meta``)."""
    return sorted(k for k in load_profiles() if not k.startswith("_"))


def vendor_key(vendor: str) -> str:
    """Resolve a LASR signal vendor name to a profile key ('' when unknown)."""
    key = str(vendor or "").strip().lower()
    if not key:
        return ""
    profiles = load_profiles()
    if key in profiles and not key.startswith("_"):
        return key
    alias = _VENDOR_ALIASES.get(key, "")
    if alias and alias in profiles:
        return alias
    return ""


def get_profile(vendor: str) -> dict[str, Any] | None:
    """Return the profile dict for a vendor (aliases resolved)."""
    key = vendor_key(vendor)
    if not key:
        return None
    return dict(load_profiles().get(key) or {})


def _profile_last_reviewed(vendor: str, profile: Mapping[str, Any]) -> str:
    explicit = str(profile.get("last_reviewed") or "").strip()
    if explicit:
        return explicit
    meta = load_profiles().get("_meta") or {}
    return str(meta.get("last_reviewed") or "").strip()


def _parse_review_date(text: str) -> date | None:
    raw = str(text or "").strip()
    if not raw:
        return None
    try:
        return date.fromisoformat(raw[:10])
    except ValueError:
        try:
            return datetime.fromisoformat(raw.replace("Z", "+00:00")).date()
        except ValueError:
            return None


def profile_is_stale(vendor: str, *, now: float | date | None = None,
                     max_age_days: float | None = None) -> bool:
    """True when the profile review date is older than ``max_age_days``.

    A missing/unparseable review date counts as stale so the caller can ask
    for cross-validation instead of trusting old priors silently.
    """
    profile = get_profile(vendor)
    if profile is None:
        return True
    reviewed = _parse_review_date(_profile_last_reviewed(vendor, profile))
    if reviewed is None:
        return True
    meta = load_profiles().get("_meta") or {}
    limit = max_age_days if max_age_days is not None else float(
        meta.get("max_age_days") or _DEFAULT_MAX_AGE_DAYS)
    if isinstance(now, date):
        today = now
    elif isinstance(now, (int, float)):
        today = datetime.fromtimestamp(float(now), tz=timezone.utc).date()
    else:
        today = datetime.now(timezone.utc).date()
    return (today - reviewed).days > limit


def _tls_groups(profile: Mapping[str, Any]) -> list[list[str]]:
    groups: list[list[str]] = []
    for group in profile.get("tls_impersonate_candidates") or ():
        if isinstance(group, str):
            groups.append([group])
        elif isinstance(group, (list, tuple)):
            cleaned = [str(x).strip() for x in group if str(x or "").strip()]
            if cleaned:
                groups.append(cleaned)
    return groups


def tls_impersonate_grid(vendor: str, *, limit: int = 40) -> list[str]:
    """Flattened curl_cffi candidate order (groups first, avoid-listed last)."""
    profile = get_profile(vendor) or {}
    avoid = {str(x).strip().lower()
             for x in (profile.get("tls_impersonate_avoid") or ())}
    out: list[str] = []
    seen: set[str] = set()
    for group in _tls_groups(profile):
        for name in group:
            low = name.lower()
            if low in seen or low in avoid:
                continue
            seen.add(low)
            out.append(name)
            if len(out) >= limit:
                return out
    for name in profile.get("tls_impersonate_avoid") or ():
        low = str(name).strip().lower()
        if low and low not in seen and len(out) < limit:
            seen.add(low)
            out.append(str(name))
    return out


def referer_value(strategy: str, url: str) -> str:
    """Return the Referer header value for a strategy ('' = omit header)."""
    key = str(strategy or "").strip().lower()
    if key in ("", "none", "no_referer", "omit"):
        return ""
    if key == "google_search":
        return _GOOGLE_REFERER
    if key in ("self_root", "self"):
        parts = urlsplit(str(url or ""))
        if parts.scheme and parts.netloc:
            return f"{parts.scheme}://{parts.netloc}/"
        return ""
    return ""


def _mobile_subdomain(url: str) -> str:
    parts = urlsplit(str(url or ""))
    host = parts.hostname or ""
    if not host:
        return ""
    if host.lower().startswith("www."):
        new_host = "m." + host[4:]
        netloc = new_host + (f":{parts.port}" if parts.port else "")
        return urlunsplit((parts.scheme, netloc, parts.path,
                           parts.query, parts.fragment))
    return ""


def url_transform_variants(url: str, *, order: list[str] | None = None
                           ) -> list[dict[str, str]]:
    """Return ordered URL transform candidates: original, mobile_subdomain."""
    order = list(order or ["original", "mobile_subdomain"])
    seen: set[str] = set()
    out: list[dict[str, str]] = []
    for name in order:
        key = str(name or "").strip().lower()
        if key == "original":
            candidate = str(url or "")
        elif key == "mobile_subdomain":
            candidate = _mobile_subdomain(str(url or ""))
        elif key in ("mobile", "m_subdomain"):
            candidate = _mobile_subdomain(str(url or ""))
        else:
            candidate = ""
        if not candidate or candidate in seen:
            continue
        seen.add(candidate)
        out.append({"transform": key or "original", "url": candidate})
    if not out:
        out.append({"transform": "original", "url": str(url or "")})
    return out


def attempt_plan(vendor: str, *, url: str = "", max_attempts: int = 24
                 ) -> list[dict[str, Any]]:
    """Ordered candidate attempts: URL transform x Referer x TLS impersonation.

    Returns a list of ``{"url_transform", "url", "referer", "tls_impersonate"}``
    dictionaries.  When ``url`` is empty the ``url`` field is omitted.
    """
    profile = get_profile(vendor)
    if profile is None:
        profile = get_profile("unknown_challenge") or {}
    order = [str(x) for x in (profile.get("url_transform_order")
                              or ["original", "mobile_subdomain"])]
    strategies = [str(x) for x in (profile.get("referer_strategies")
                                    or ["self_root"])]
    tls_profile = vendor_key(vendor) or "unknown_challenge"
    grid = tls_impersonate_grid(tls_profile) or ["chrome"]
    variants = url_transform_variants(url, order=order) if url else [
        {"transform": "original", "url": ""}]
    plan: list[dict[str, Any]] = []
    for variant in variants:
        for strategy in strategies:
            for impersonate in grid:
                item: dict[str, Any] = {
                    "url_transform": variant["transform"],
                    "referer": strategy,
                    "referer_value": referer_value(
                        strategy, variant["url"] or url),
                    "tls_impersonate": impersonate,
                }
                if url:
                    item["url"] = variant["url"]
                plan.append(item)
                if len(plan) >= max_attempts:
                    return plan
    return plan


def fallback_actions(vendor: str) -> list[str]:
    """Deterministic fallback rungs for the vendor after attempts exhaust."""
    profile = get_profile(vendor) or get_profile("unknown_challenge") or {}
    out = [str(x) for x in (profile.get("fallback_when_challenge") or ())]
    return out or ["operator_review"]


def profile_summary(vendor: str, *, now: float | date | None = None
                    ) -> dict[str, Any]:
    """Compact profile facts for WAF snapshots (no site data)."""
    key = vendor_key(vendor)
    profile = get_profile(vendor) or {}
    meta = load_profiles().get("_meta") or {}
    return {
        "vendor": key or "",
        "known_profile": bool(key),
        "last_reviewed": _profile_last_reviewed(vendor, profile) if profile else "",
        "stale": profile_is_stale(vendor, now=now) if profile else True,
        "max_age_days": float(meta.get("max_age_days")
                              or _DEFAULT_MAX_AGE_DAYS),
        "tls_impersonate_candidates": tls_impersonate_grid(vendor)[:12]
        if profile else [],
        "referer_strategies": [str(x) for x in
                               (profile.get("referer_strategies") or [])],
        "url_transform_order": [str(x) for x in
                                (profile.get("url_transform_order") or [])],
        "fallback_when_challenge": fallback_actions(vendor) if profile else [],
    }
