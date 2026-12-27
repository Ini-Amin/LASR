"""Deterministic WAF-block profiling: a WAF block is never proof of safety.

A 403/429/503 or a challenge page from a WAF means the probe was stopped
before the application could be evaluated. The verdict is ``BLOCKED_BY_WAF``
with ``safe: False`` and ``undetermined: True``; it must never be read as
"not vulnerable". Clean-room Python concept from the redcat WAF-profiling
schema notes; no upstream text or tables are copied.
"""
from __future__ import annotations

import re
from typing import Any, Mapping

BLOCK_STATUSES = frozenset({403, 401, 429, 503, 520, 521, 522, 523, 524})
CHALLENGE_MARKERS = (
    "captcha", "challenge-platform", "cf-browser-verification",
    "checking your browser", "access denied", "request blocked",
    "waf", "incapsula", "akamai", "imperva", "sucuri", "cloudflare",
    "ddos protection", "bot protection", "are you a human",
)
_EXPLICIT_BLOCK_HEADERS = (
    "x-blocked-by", "x-waf-action", "x-sucuri-block", "cf-mitigated",
    "x-denied-reason", "x-firewall-block",
)
_HEADER_VENDOR_MARKERS = (
    "x-waf", "x-sucuri-id", "x-cdn", "cf-ray",
    "x-akamai-transformed", "server",
)
_HEADER_WAF_VENDORS = (
    "cloudflare", "incapsula", "imperva", "akamai", "sucuri",
    "awselb", "varnish", "mod_security", "modsecurity", "f5",
)
_CHALLENGE_RE = re.compile(
    r"(?:captcha|challenge[-_ ]?platform|checking your browser|"
    r"access denied|request blocked|bot protection|are you a human)",
    re.I)


def classify_waf_response(status: int | str | None,
                          headers: Mapping[str, Any] | None = None,
                          body: str | bytes | None = None,
                          *, vendor: str = "") -> dict[str, Any]:
    """Classify an HTTP response for WAF blocking without claiming safety."""
    try:
        code = int(status or 0)
    except (TypeError, ValueError):
        code = 0
    safe_headers = {str(k).lower(): str(v) for k, v in (headers or {}).items()}
    text = (body.decode("utf-8", "replace") if isinstance(body, (bytes, bytearray))
            else str(body or ""))
    indicators: list[str] = []
    if code in BLOCK_STATUSES:
        indicators.append(f"status:{code}")
    if _CHALLENGE_RE.search(text[:16_384]):
        indicators.append("challenge_body")
    for key in _EXPLICIT_BLOCK_HEADERS:
        if safe_headers.get(key, "").strip():
            indicators.append(f"header:{key}")
            break
    vendor_detected = ""
    for key in _HEADER_VENDOR_MARKERS:
        value = safe_headers.get(key, "")
        if value:
            matched = next(
                (name for name in _HEADER_WAF_VENDORS if name in value.lower()),
                "")
            if matched:
                vendor_detected = matched
                if indicators:
                    indicators.append(f"header:{key}")
                break
    declared = str(vendor or "").strip().lower()
    if declared and declared not in {"unknown", "none"}:
        vendor_detected = vendor_detected or declared
        indicators.append(f"vendor:{declared}")
    blocked = bool(indicators)
    return {
        "blocked_by_waf": blocked,
        "vendor_detected": vendor_detected,
        "indicator": ",".join(indicators),
        "verdict": "BLOCKED_BY_WAF" if blocked else "UNDETERMINED",
        "safe": False,
        "undetermined": True,
        "reason": ("probe was blocked by a WAF or challenge; application "
                   "behavior remains undetermined and must not be reported "
                   "as not vulnerable")
                  if blocked else
                  "no WAF block indicator; absence of a block is not proof "
                  "of absence of a vulnerability",
    }


def reconcile_waf_verdict(profile: Mapping[str, Any],
                          *, finding_status: str = "") -> dict[str, Any]:
    """Combine a WAF profile with a finding status without downgrading blocks."""
    result = dict(profile)
    blocked = bool(profile.get("blocked_by_waf"))
    status = str(finding_status or "").strip().lower()
    result["safe"] = False
    if blocked:
        result["verdict"] = "BLOCKED_BY_WAF"
        result["undetermined"] = True
        result["blocks_confirmation"] = status not in {"", "confirmed"}
    else:
        result["undetermined"] = True
        result["blocks_confirmation"] = False
    return result
