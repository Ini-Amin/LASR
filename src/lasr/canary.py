"""Deterministic auth-challenge and WAF/rate-limit canary detection.

The canary is a signal, not a verdict: it tells the operator/model that a
response looks like an expired session, an auth challenge, or a WAF/rate
limit so the hunt can adapt. Operators can override statuses and markers
through the policy config's ``canary`` section.
"""
from __future__ import annotations

from typing import Any

DEFAULT_AUTH_STATUSES = (401, 407)
DEFAULT_WAF_STATUSES = (403, 429, 503)
DEFAULT_WAF_MARKERS = (
    "captcha", "cloudflare", "web application firewall", "request blocked",
    "access denied", "rate limit", "too many requests", "challenge required",
    "attention required",
)
AUTH_REDIRECT_MARKERS = ("login", "signin", "sign-in", "auth")
WAF_HEADERS = ("cf-mitigated", "x-waf", "x-sucuri-id", "x-cdn")


def detect_canary(*, status: int | None, headers: dict[str, Any] | None,
                  body: str = "", url: str = "",
                  config: dict[str, Any] | None = None) -> list[dict[str, Any]]:
    cfg = config or {}
    auth_statuses = {int(x) for x in cfg.get(
        "auth_statuses", DEFAULT_AUTH_STATUSES)}
    waf_statuses = {int(x) for x in cfg.get(
        "waf_statuses", DEFAULT_WAF_STATUSES)}
    waf_markers = [str(m).lower() for m in cfg.get(
        "waf_markers", DEFAULT_WAF_MARKERS)]
    lower_headers = {str(k).lower(): str(v) for k, v in (headers or {}).items()}
    location = lower_headers.get("location", "")
    body_lower = (body or "")[:20_000].lower()
    signals: list[dict[str, Any]] = []
    if status in auth_statuses:
        signals.append({"signal": "auth_challenge", "status": status,
                        "detail": f"HTTP {status} authentication challenge"})
    elif "www-authenticate" in lower_headers:
        signals.append({"signal": "auth_challenge", "status": status,
                        "detail": "WWW-Authenticate header present"})
    elif status in {301, 302, 303, 307, 308} and any(
            marker in location.lower() for marker in AUTH_REDIRECT_MARKERS):
        signals.append({"signal": "auth_challenge", "status": status,
                        "detail": f"redirect to auth location {location[:200]}"})
    if status in waf_statuses:
        matched = [marker for marker in waf_markers if marker in body_lower]
        waf_header = any(key in lower_headers for key in WAF_HEADERS)
        if status == 429 or matched or waf_header:
            signals.append({"signal": "waf_or_rate_limit", "status": status,
                            "detail": f"HTTP {status} WAF/rate-limit response",
                            "markers": matched[:5]})
    elif status == 200 and any(marker in body_lower for marker in (
            "captcha", "cloudflare", "challenge required")):
        signals.append({"signal": "waf_or_rate_limit", "status": status,
                        "detail": "WAF challenge markers in body",
                        "markers": [marker for marker in waf_markers
                                    if marker in body_lower][:5]})
    return signals
