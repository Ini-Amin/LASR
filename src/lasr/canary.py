"""Deterministic auth-challenge and WAF/rate-limit canary detection.

The canary is a signal, not a verdict: it tells the operator/model that a
response looks like an expired session, an auth challenge, a passive WAF
fingerprint, or a WAF block/rate limit so the hunt can adapt. Operators can
override statuses and markers through the policy config's ``canary`` section.
WAF signals carry ranked vendor candidates plus fixed advisory-only capability
labels. Rankings are LASR's own deterministic order.

Signals are split by meaning:
- ``waf_detected``: a passive vendor fingerprint (for example ``cf-ray``
  on a 200 page). Recorded as metadata; it never pauses a host.
- ``waf_blocking``: a challenge/block/rate-limit response, including
  vendor challenge pages served with 200. This feeds pacing backoff/pause
  and marks the frontier cell as WAF-blocked instead of app-403-blocked.

Raw response header/cookie values are stored on each signal
(``raw_headers`` / ``raw_cookies``) in the local ledger for replay and
inspection; report finalization redacts them before sharing. The fixed
fingerprint ``evidence`` labels still never carry header/cookie values.
"""
from __future__ import annotations

import re
from typing import Any

from .tls_fingerprint import impersonate_candidates

DEFAULT_AUTH_STATUSES = (401, 407)
DEFAULT_WAF_STATUSES = (403, 429, 503)
DEFAULT_WAF_MARKERS = (
    "captcha", "cloudflare", "web application firewall", "request blocked",
    "rate limit", "too many requests", "challenge required",
    "attention required", "just a moment...", "checking your browser",
    "incapsula incident", "sucuri website firewall", "modsecurity",
    "requested url was rejected", "verify you are human",
)
AUTH_REDIRECT_MARKERS = ("login", "signin", "sign-in", "auth")
WAF_HEADERS = ("cf-mitigated", "x-waf", "x-sucuri-id", "x-cdn",
               "x-amzn-waf-action", "x-iinfo", "x-wa-info", "x-datadome",
               "x-azure-ref")

# Vendor signature table. Header/cookie names and static marker strings are
# recorded as evidence; cookie values and header values are never stored.
_WAF_SIGNATURES: tuple[dict[str, Any], ...] = (
    {
        "vendor": "cloudflare",
        "headers": ("cf-ray", "cf-mitigated"),
        "header_values": (("server", "cloudflare"),),
        "cookies": ("__cf_bm", "cf_clearance", "__cf_chl_", "cf_chl_"),
        "body": ("just a moment...", "attention required! | cloudflare",
                 "checking your browser before accessing",
                 "cf-browser-verification", "challenge-platform",
                 "cloudflare ray id"),
        "challenge_headers": ("cf-mitigated",),
        "challenge_header_values": (("cf-mitigated", ("challenge", "block")),),
        "challenge_body": ("just a moment...", "checking your browser before accessing",
                           "cf-browser-verification", "__cf_chl",
                           "challenge-platform", "attention required! | cloudflare",
                           "attention required"),
    },
    {
        "vendor": "aws",
        "headers": ("x-amzn-waf-action", "x-amz-cf-id", "x-amz-cf-pop"),
        "header_values": (("server", "cloudfront"), ("via", "cloudfront")),
        "cookies": ("aws-waf-token",),
        "body": ("aws-waf-token", "verify you are human",
                 "request could not be satisfied"),
        "challenge_headers": ("x-amzn-waf-action",),
        "challenge_header_values": (
            ("x-amzn-waf-action", ("challenge", "captcha", "block")),),
        "challenge_body": ("aws-waf-token", "verify you are human"),
    },
    {
        "vendor": "akamai",
        "headers": ("akamai-grn", "x-akamai-request-id",
                    "x-akamai-transformed", "x-akamai-session-id"),
        "header_values": (("server", "akamaighost"),),
        "cookies": ("_abck", "bm_sz", "ak_bmsc"),
        "body": ("akamai bot manager", "reference #18."),
        "challenge_headers": (),
        "challenge_header_values": (),
        "challenge_body": ("akamai bot manager",),
    },
    {
        "vendor": "imperva",
        "headers": ("x-iinfo",),
        "header_values": (("x-cdn", "imperva"), ("server", "imperva")),
        "cookies": ("visid_incap_", "incap_ses_", "nlbi_", "___utmvc"),
        "body": ("incapsula incident", "_incapsula_resource",
                 "request unsuccessful. incapsula"),
        "challenge_headers": (),
        "challenge_header_values": (),
        "challenge_body": ("incapsula incident", "_incapsula_resource",
                           "request unsuccessful. incapsula"),
    },
    {
        "vendor": "sucuri",
        "headers": ("x-sucuri-id", "x-sucuri-cache", "x-sucuri-block"),
        "header_values": (("server", "sucuri"),),
        "cookies": (),
        "body": ("sucuri website firewall", "access denied - sucuri",
                 "sucuri cloudproxy"),
        "challenge_headers": ("x-sucuri-block",),
        "challenge_header_values": (),
        "challenge_body": ("sucuri website firewall",),
    },
    {
        "vendor": "f5_bigip",
        "headers": ("x-wa-info",),
        "header_values": (("server", "big-ip"), ("server", "bigip")),
        "cookies": ("bigipserver",),
        "body": ("the requested url was rejected",
                 "please consult with your administrator", "big-ip asm"),
        "challenge_headers": (),
        "challenge_header_values": (),
        "challenge_body": ("the requested url was rejected",
                           "please consult with your administrator"),
    },
    {
        "vendor": "fastly",
        "headers": ("x-fastly-request-id", "fastly-debug-digest"),
        "header_values": (("x-served-by", "cache-"), ("x-cache", "fastly")),
        "cookies": (),
        "body": ("fastly error", "fastly.com"),
        "challenge_headers": (),
        "challenge_header_values": (),
        "challenge_body": (),
    },
    {
        "vendor": "modsecurity",
        "headers": ("x-mod-security",),
        "header_values": (("server", "mod_security"),),
        "cookies": (),
        "body": ("modsecurity", "mod_security"),
        "challenge_headers": (),
        "challenge_header_values": (),
        "challenge_body": ("modsecurity", "mod_security"),
    },
    {
        "vendor": "azure_front_door",
        "headers": ("x-azure-ref", "x-azure-fdid", "x-fd-healthprobe",
                    "x-azure-clientip"),
        "header_values": (),
        "cookies": (),
        "body": ("azure front door",),
        "challenge_headers": (),
        "challenge_header_values": (),
        "challenge_body": (),
    },
    {
        "vendor": "datadome",
        "headers": ("x-datadome", "x-dd-b", "x-datadome-cid",
                    "x-datadome-captcha"),
        "header_values": (),
        "cookies": ("datadome", "dd_s", "dd_cookie_test_"),
        "body": ("captcha-delivery.com", "datadome"),
        "challenge_headers": ("x-datadome-captcha",),
        "challenge_header_values": (("x-datadome", ("block", "captcha")),),
        "challenge_body": ("captcha-delivery.com",),
    },
    {
        "vendor": "wordfence",
        "headers": (),
        "header_values": (),
        "cookies": ("wfvt_",),
        "body": ("wordfence", "generated by wordfence"),
        "challenge_headers": (),
        "challenge_header_values": (),
        "challenge_body": ("generated by wordfence",),
    },
)

_GENERIC_CHALLENGE_BODY = (
    "verify you are human", "checking your browser before accessing",
    "please stand by, while we are checking your browser",
    "enable javascript and cookies to continue",
)
_CHALLENGE_VALUE_RE = re.compile(r"(challenge|captcha|block|managed|deny)",
                                 re.IGNORECASE)

# Advisory-only remediation metadata. These are fixed capability labels, not
# target-controlled values and not proof that a challenge can be passed.
_DEFAULT_WAF_ADVISORY: dict[str, Any] = {
    "capabilities_needed": (),
    "fallback_ladder": ("backoff_pause", "reduce_rate", "operator_review"),
}
_WAF_ADVISORY: dict[str, dict[str, Any]] = {
    vendor: {
        "capabilities_needed": ("browser_js", "cookie_jar",
                                "tls_impersonation"),
        "fallback_ladder": ("backoff_pause", "reduce_rate", "browser_tool",
                            "tls_impersonate", "operator_review"),
    }
    for vendor in ("cloudflare", "aws", "akamai", "imperva", "datadome")
}


def _waf_advisory(vendor: str) -> dict[str, Any]:
    profile = _WAF_ADVISORY.get(vendor, _DEFAULT_WAF_ADVISORY)
    return {"advisory_only": True,
            "capabilities_needed": list(profile["capabilities_needed"]),
            "tls_impersonate_candidates": impersonate_candidates(vendor),
            "fallback_ladder": list(profile["fallback_ladder"])}


def _lower_headers(headers: dict[str, Any] | None) -> dict[str, str]:
    return {str(k).lower(): str(v) for k, v in (headers or {}).items()}


def _raw_capture(headers: dict[str, Any] | None) -> tuple[dict[str, str], dict[str, str]]:
    """Raw (name, value) headers plus cookie/set-cookie values, as stored.

    Values are kept verbatim in the local ledger; redaction happens only at
    report finalization. Cookie values are keyed by lower-cased header name.
    """
    raw_headers: dict[str, str] = {}
    raw_cookies: dict[str, str] = {}
    for key, value in (headers or {}).items():
        name = str(key)
        text = str(value)
        raw_headers[name] = text
        lowered = name.lower()
        if lowered in {"cookie", "set-cookie"}:
            raw_cookies[lowered] = (
                f"{raw_cookies[lowered]}, {text}" if lowered in raw_cookies
                else text)
    return raw_headers, raw_cookies


def _cookie_blob(lower_headers: dict[str, str]) -> str:
    return " ; ".join(lower_headers.get(name, "")
                      for name in ("set-cookie", "cookie")).lower()


def _cookie_present(blob: str, prefix: str) -> bool:
    if not blob:
        return False
    for part in re.split(r"[;,]\s*", blob):
        name = part.split("=", 1)[0].strip()
        if name.startswith(prefix.lower()):
            return True
    return False


def _match_signature(sig: dict[str, Any], lower_headers: dict[str, str],
                     body_lower: str, cookie_blob: str) -> dict[str, Any] | None:
    evidence: list[str] = []
    weight = 0
    challenge_evidence: list[str] = []
    for name in sig.get("headers", ()):
        if name in lower_headers:
            evidence.append(f"header:{name}")
            weight += 3
    for name, needle in sig.get("header_values", ()):
        value = lower_headers.get(name, "").lower()
        if needle in value:
            evidence.append(f"header:{name}={needle}")
            weight += 3
    for prefix in sig.get("cookies", ()):
        if _cookie_present(cookie_blob, prefix):
            evidence.append(f"cookie:{prefix}")
            weight += 2
    for marker in sig.get("body", ()):
        if marker in body_lower:
            evidence.append(f"body:{marker}")
            weight += 1
    if not evidence:
        return None
    for name in sig.get("challenge_headers", ()):
        value = lower_headers.get(name, "")
        matched = _CHALLENGE_VALUE_RE.search(value) if value else None
        if matched:
            # Record only the matched keyword category (a fixed alternation
            # word), never the raw target-controlled header value.
            challenge_evidence.append(
                f"header:{name}={matched.group(1).lower()}")
        elif name in {"x-sucuri-block", "x-datadome-captcha"} and name in lower_headers:
            challenge_evidence.append(f"header:{name}")
    for name, values in sig.get("challenge_header_values", ()):
        value = lower_headers.get(name, "").lower()
        if any(item in value for item in values):
            challenge_evidence.append(f"header:{name}")
    for marker in sig.get("challenge_body", ()):
        if marker in body_lower:
            challenge_evidence.append(f"body:{marker}")
    if weight >= 4:
        confidence = "high"
    elif weight >= 2:
        confidence = "medium"
    else:
        confidence = "low"
    return {"vendor": sig["vendor"], "confidence": confidence,
            "evidence": evidence[:10],
            "challenge": bool(challenge_evidence),
            "challenge_evidence": challenge_evidence[:6],
            "_weight": weight}


def rank_waf_hypotheses(*, headers: dict[str, Any] | None = None,
                        body: str = "", limit: int = 3) -> list[dict[str, Any]]:
    """Return ranked WAF vendor hypotheses instead of one hard verdict.

    Multiple signatures can match one response (shared CDN headers, stale
    cookies). Ordering preserves useful ambiguity for the planner; each item
    carries only fixed evidence labels, never raw header/cookie values.
    """
    lower_headers = _lower_headers(headers)
    body_lower = (body or "")[:50_000].lower()
    cookie_blob = _cookie_blob(lower_headers)
    matches = []
    for index, sig in enumerate(_WAF_SIGNATURES):
        found = _match_signature(sig, lower_headers, body_lower, cookie_blob)
        if found is not None:
            found["_index"] = index
            matches.append(found)
    matches.sort(key=lambda item: (-item["_weight"], item["_index"]))
    ranked = []
    for item in matches[:max(1, int(limit))]:
        ranked.append({
            "vendor": item["vendor"],
            "confidence": item["confidence"],
            "score": item["_weight"],
            "evidence": list(item["evidence"]),
            "challenge": item["challenge"],
            "challenge_evidence": list(item["challenge_evidence"]),
        })
    return ranked


def fingerprint_waf(*, headers: dict[str, Any] | None = None,
                    body: str = "") -> dict[str, Any] | None:
    """Return the best passive WAF vendor fingerprint, or ``None``."""
    ranked = rank_waf_hypotheses(headers=headers, body=body, limit=1)
    if not ranked:
        return None
    return {key: value for key, value in ranked[0].items() if key != "score"}


def has_blocking_signal(signals: list[dict[str, Any]] | None) -> bool:
    """True when a canary signal should feed backoff/pause or block dedupe."""
    return any(str(item.get("signal") or "")
               in {"waf_blocking", "waf_or_rate_limit", "auth_challenge"}
               for item in (signals or []))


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
    lower_headers = _lower_headers(headers)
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
        # Never copy the Location value into signal metadata: redirect
        # targets routinely carry tokens/codes in the query string.
        signals.append({"signal": "auth_challenge", "status": status,
                        "detail": "redirect to auth location"})

    ranked = rank_waf_hypotheses(headers=lower_headers, body=body_lower,
                                 limit=3)
    fp = ranked[0] if ranked else None
    matched = [marker for marker in waf_markers if marker in body_lower]
    vendor = fp["vendor"] if fp else ""
    confidence = fp["confidence"] if fp else "low"
    evidence = fp["evidence"] if fp else []
    candidates = [{"vendor": item["vendor"],
                   "confidence": item["confidence"],
                   "score": item["score"]} for item in ranked]
    advisory = _waf_advisory(vendor)
    strong_challenge = bool(fp and fp.get("challenge"))
    generic_challenge = any(marker in body_lower
                            for marker in _GENERIC_CHALLENGE_BODY)
    challenge = strong_challenge or generic_challenge
    if status in waf_statuses:
        blocking = (status == 429 or challenge or bool(matched))
        if blocking:
            markers = list(matched)
            if challenge and not markers:
                markers = list(fp.get("challenge_evidence", [])
                               if fp else ["challenge"])
            signals.append({
                "signal": "waf_blocking", "status": status,
                "vendor": vendor,
                "confidence": confidence if vendor else "low",
                "detail": f"HTTP {status} WAF/rate-limit response",
                "markers": markers[:5],
                "evidence": evidence[:8],
                "candidates": candidates,
                "advisory": advisory,
            })
        elif fp:
            signals.append({
                "signal": "waf_detected", "status": status,
                "vendor": vendor, "confidence": confidence,
                "detail": f"passive {vendor} WAF fingerprint",
                "evidence": evidence[:8],
                "candidates": candidates,
                "advisory": advisory,
            })
    elif challenge:
        signals.append({
            "signal": "waf_blocking", "status": status,
            "vendor": vendor,
            "confidence": confidence if vendor else "low",
            "detail": "WAF challenge page served without a block status",
            "markers": (fp.get("challenge_evidence", []) if fp
                        else ["generic_challenge"])[:5],
            "evidence": evidence[:8],
            "candidates": candidates,
            "advisory": advisory,
        })
    elif fp:
        signals.append({
            "signal": "waf_detected", "status": status,
            "vendor": vendor, "confidence": confidence,
            "detail": f"passive {vendor} WAF fingerprint",
            "evidence": evidence[:8],
            "candidates": candidates,
            "advisory": advisory,
        })
    raw_headers, raw_cookies = _raw_capture(headers)
    for signal in signals:
        signal["raw_headers"] = dict(raw_headers)
        signal["raw_cookies"] = dict(raw_cookies)
    return signals


def public_canary_signals(signals: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Copy signals without local-ledger-only raw header/cookie values."""
    return [
        {key: value for key, value in signal.items()
         if key not in {"raw_headers", "raw_cookies"}}
        if isinstance(signal, dict) else signal
        for signal in signals
    ]
