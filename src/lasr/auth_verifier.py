"""Deterministic authentication & session protocol compliance verifier.

Pure Python standard library analyzer for:
- JWT header and claim hygiene (algorithm, kid/jku/x5u/jwk headers, lifetime,
  audience/issuer presence, accidental secret/PII claims)
- OAuth 2.0 / OIDC authorization URL compliance (state, PKCE S256, implicit
  response_type, nonce, redirect_uri parser hygiene)
- Cookie flags (HttpOnly, Secure, SameSite, __Host-/__Secure- prefix rules)
- CORS credential-reflection policy auditing (offline and authorized live)
- CSRF token entropy and cross-session uniqueness verification
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import math
import re
import time
import urllib.parse
from pathlib import Path
from typing import Any, Mapping, Sequence

from .harness_observation import perform_observation
from .network_guard import NetworkGuard
from .secret_hygiene import redact_value

_RISKY_JWT_HEADERS = frozenset({"jku", "x5u", "jwk", "x5c", "crit"})
_SENSITIVE_CLAIM_KEYS = frozenset({
    "password", "passwd", "secret", "api_key", "private_key", "ssn", "cvv",
})
_SESSION_COOKIE_HINTS = ("session", "sess", "sid", "auth", "token", "jwt", "csrf")


class AuthAuditError(ValueError):
    """Validation or parsing error in authentication protocol auditing."""


def _b64url_decode(segment: str) -> bytes:
    pad = "=" * ((4 - len(segment) % 4) % 4)
    try:
        return base64.urlsafe_b64decode(segment + pad)
    except Exception as exc:
        raise AuthAuditError(f"invalid base64url JWT segment: {exc}") from exc


def inspect_jwt(token: str, *, now: float | None = None) -> dict[str, Any]:
    """Decode and audit a JWT structure without emitting raw signatures."""
    raw = str(token or "").strip()
    if raw.lower().startswith("bearer "):
        raw = raw[7:].strip()
    parts = raw.split(".")
    if len(parts) not in (3, 5):
        raise AuthAuditError(
            f"expected 3-part JWS or 5-part JWE token, got {len(parts)} segments"
        )
    if len(parts) == 5:
        header = json.loads(_b64url_decode(parts[0]).decode("utf-8"))
        return {
            "format": "JWE",
            "header": redact_value(header),
            "findings": [],
            "token_fingerprint": hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16],
        }

    try:
        header = json.loads(_b64url_decode(parts[0]).decode("utf-8"))
        claims = json.loads(_b64url_decode(parts[1]).decode("utf-8"))
    except Exception as exc:
        raise AuthAuditError(f"failed to decode JWT JSON: {exc}") from exc
    if not isinstance(header, dict) or not isinstance(claims, dict):
        raise AuthAuditError("JWT header and payload must decode to JSON objects")

    sig_empty = len(parts[2].strip()) == 0
    ts_now = float(time.time() if now is None else now)
    findings: list[dict[str, str]] = []

    alg = str(header.get("alg") or "")
    if not alg or alg.lower() == "none":
        findings.append({
            "severity": "high",
            "check": "jwt_alg_none",
            "detail": f"JWT declares unsigned or missing alg={alg!r}",
        })
    if sig_empty:
        findings.append({
            "severity": "high",
            "check": "jwt_empty_signature",
            "detail": "JWT signature segment is empty",
        })
    if alg.upper().startswith("HS"):
        findings.append({
            "severity": "info",
            "check": "jwt_symmetric_alg",
            "detail": f"Symmetric MAC algorithm {alg} requires strict key isolation and alg pinning",
        })

    for hdr_key in sorted(_RISKY_JWT_HEADERS & set(header.keys())):
        findings.append({
            "severity": "medium",
            "check": f"jwt_header_{hdr_key}",
            "detail": f"JWT contains key-resolution header {hdr_key!r}; verify strict allowlist pinning",
        })

    kid = header.get("kid")
    if isinstance(kid, str) and any(tok in kid for tok in ("..", "/", "\\", "'", '"', ";", "|")):
        findings.append({
            "severity": "medium",
            "check": "jwt_kid_unusual_chars",
            "detail": "JWT kid header contains path or delimiter characters",
        })

    exp = claims.get("exp")
    iat = claims.get("iat")
    if exp is None:
        findings.append({
            "severity": "medium",
            "check": "jwt_missing_exp",
            "detail": "JWT omits exp (expiration) claim",
        })
    elif isinstance(exp, (int, float)):
        if exp < ts_now:
            findings.append({
                "severity": "info",
                "check": "jwt_expired",
                "detail": "JWT expiration timestamp is in the past",
            })
        elif isinstance(iat, (int, float)) and (exp - iat) > 30 * 86400:
            findings.append({
                "severity": "low",
                "check": "jwt_long_lifetime",
                "detail": f"JWT TTL exceeds 30 days ({int((exp - iat) / 86400)} days)",
            })

    if not claims.get("aud"):
        findings.append({
            "severity": "low",
            "check": "jwt_missing_aud",
            "detail": "JWT omits aud (audience) claim; risk of cross-service token replay",
        })
    if not claims.get("iss"):
        findings.append({
            "severity": "low",
            "check": "jwt_missing_iss",
            "detail": "JWT omits iss (issuer) claim",
        })

    leaked_keys = sorted(
        k for k in claims.keys()
        if str(k).lower() in _SENSITIVE_CLAIM_KEYS
    )
    if leaked_keys:
        findings.append({
            "severity": "medium",
            "check": "jwt_sensitive_claims",
            "detail": f"Sensitive fields encoded inside cleartext JWT claims: {leaked_keys}",
        })

    safe_claims = {
        str(k): ("[REDACTED]" if str(k).lower() in _SENSITIVE_CLAIM_KEYS else redact_value(v))
        for k, v in claims.items()
    }
    is_expired = (
        isinstance(exp, (int, float))
        and not isinstance(exp, bool)
        and exp < ts_now
    )
    return {
        "format": "JWS",
        "alg": alg,
        "header": redact_value(header),
        "claims": safe_claims,
        "claim_keys": sorted(str(k) for k in claims.keys()),
        "signature_present": not sig_empty,
        "expired": is_expired,
        "token_fingerprint": hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16],
        "findings": findings,
        "finding_count": len(findings),
    }


def audit_oauth_authorize_url(url: str) -> dict[str, Any]:
    """Audit an OAuth 2.0 / OIDC authorization URL for protocol hygiene."""
    parsed = urllib.parse.urlsplit(str(url or "").strip())
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise AuthAuditError("OAuth authorize URL must be an absolute http(s) URL")
    params = dict(urllib.parse.parse_qsl(parsed.query, keep_blank_values=True))
    findings: list[dict[str, str]] = []
    url_warnings: list[str] = []
    raw_url = str(url or "")
    if "..." in raw_url:
        url_warnings.append(
            "URL contains '...' (ellipsis) — it was likely copied truncated; "
            "missing-parameter findings below may be false positives")
    if re.search(r"%[0-9a-fA-F]?$", raw_url.strip()):
        url_warnings.append(
            "URL ends with an incomplete percent-escape — the copied URL "
            "was likely truncated mid-value; treat missing-parameter "
            "findings as unreliable")
    for _key in ("state", "redirect_uri", "code_challenge", "client_id"):
        if _key in params and not params.get(_key):
            url_warnings.append(
                f"parameter '{_key}' is present but empty — the URL may "
                "have been truncated at that parameter")
    if not parsed.query:
        url_warnings.append(
            "URL has no query parameters — this looks like a BFF/login entry URL "
            "rather than an OAuth /authorize URL; follow the 3xx redirect (or pass "
            "follow_redirects=true with run_id/intent_id/worker_id) to inspect the "
            "actual authorize parameters (state, code_challenge, nonce)."
        )
    if parsed.fragment and not parsed.fragment.strip():
        url_warnings.append("URL fragment marker present but empty")

    if parsed.scheme == "http" and parsed.hostname not in {"127.0.0.1", "localhost", "::1"}:
        findings.append({
            "severity": "high",
            "check": "oauth_insecure_transport",
            "detail": "Authorization endpoint uses cleartext HTTP on a non-loopback host",
        })

    response_type = params.get("response_type", "")
    rt_parts = set(response_type.split())
    if "token" in rt_parts:
        findings.append({
            "severity": "medium",
            "check": "oauth_implicit_token_flow",
            "detail": f"Legacy implicit response_type={response_type!r} exposes access token in URL fragment",
        })

    state = params.get("state", "")
    if not state:
        findings.append({
            "severity": "high",
            "check": "oauth_missing_state",
            "detail": "Missing state parameter (login CSRF / account-linking risk)",
        })
    elif len(state) < 12:
        findings.append({
            "severity": "medium",
            "check": "oauth_short_state",
            "detail": f"state parameter length ({len(state)}) is short; recommend >=128 bits of entropy",
        })

    challenge = params.get("code_challenge", "")
    challenge_method = params.get("code_challenge_method", "")
    if "code" in rt_parts:
        if not challenge:
            findings.append({
                "severity": "medium",
                "check": "oauth_missing_pkce",
                "detail": "Authorization code request omits PKCE code_challenge",
            })
        elif challenge_method.upper() != "S256":
            findings.append({
                "severity": "medium",
                "check": "oauth_weak_pkce_method",
                "detail": f"PKCE code_challenge_method={challenge_method or 'plain'!r}; S256 is required by OAuth 2.1",
            })

    scopes = set(params.get("scope", "").split())
    if "openid" in scopes and not params.get("nonce") and ("id_token" in rt_parts or "token" in rt_parts):
        findings.append({
            "severity": "medium",
            "check": "oidc_missing_nonce",
            "detail": "OIDC request returning id_token omits nonce replay protection",
        })

    redirect_uri = params.get("redirect_uri", "")
    if redirect_uri:
        r_parsed = urllib.parse.urlsplit(redirect_uri)
        if r_parsed.scheme == "http" and r_parsed.hostname not in {"127.0.0.1", "localhost", "::1"}:
            findings.append({
                "severity": "high",
                "check": "oauth_redirect_http",
                "detail": "redirect_uri uses cleartext HTTP on a non-loopback host",
            })
        if "@" in r_parsed.netloc or "\\" in redirect_uri or r_parsed.fragment:
            findings.append({
                "severity": "high",
                "check": "oauth_redirect_parser_anomaly",
                "detail": "redirect_uri contains userinfo '@', backslash, or URL fragment",
            })
        if "*" in r_parsed.netloc:
            findings.append({
                "severity": "high",
                "check": "oauth_redirect_wildcard",
                "detail": "redirect_uri contains wildcard host pattern",
            })
    else:
        findings.append({
            "severity": "info",
            "check": "oauth_implicit_redirect_uri",
            "detail": "redirect_uri omitted (relies on server default registered URI)",
        })

    return {
        "endpoint": f"{parsed.scheme}://{parsed.netloc}{parsed.path}",
        "client_id": params.get("client_id", ""),
        "response_type": response_type,
        "scopes": sorted(scopes),
        "has_state": bool(state),
        "has_pkce": bool(challenge),
        "pkce_method": challenge_method,
        "has_nonce": bool(params.get("nonce")),
        "redirect_uri": redirect_uri,
        "url_warnings": url_warnings,
        "findings": findings,
        "finding_count": len(findings),
    }


def _looks_like_oauth_authorize_url(url: str) -> bool:
    parsed = urllib.parse.urlsplit(str(url or "").strip())
    if not parsed.query:
        return False
    params = dict(urllib.parse.parse_qsl(parsed.query, keep_blank_values=True))
    return bool(
        {"client_id", "response_type", "code_challenge", "redirect_uri"} & set(params)
    )


def audit_oauth_entry_url(
    url: str,
    *,
    run_scope: Sequence[str],
    intent_scope: Sequence[str] | None = None,
    headers: Mapping[str, str] | None = None,
    parse_scope_entry: Any = None,
    normalize_scope_path: Any = None,
    network_guard: NetworkGuard | None = None,
    max_hops: int = 5,
    timeout: float = 10.0,
) -> dict[str, Any]:
    """Follow in-scope redirects from a BFF/login entry URL to the OAuth /authorize URL.

    Never sends HTTP requests to out-of-scope IdP hosts: as soon as a 3xx
    ``Location`` header carries OAuth parameters (or points outside scope),
    audits that ``Location`` URL directly so BFF entry URLs are never falsely
    flagged as missing ``state``.
    """
    current = str(url or "").strip()
    if _looks_like_oauth_authorize_url(current):
        report = audit_oauth_authorize_url(current)
        report["redirect_chain"] = [current]
        report["resolved_from_redirect"] = False
        return report

    r_scope = list(run_scope)
    i_scope = list(intent_scope) if intent_scope is not None else r_scope
    p_entry = parse_scope_entry
    n_path = normalize_scope_path
    if p_entry is None or n_path is None:
        from .harness import _normalize_scope_path, _parse_scope_entry
        p_entry = p_entry or _parse_scope_entry
        n_path = n_path or _normalize_scope_path

    chain: list[str] = [current]
    resolved_url = current
    for _ in range(max(1, min(int(max_hops), 8))):
        try:
            obs = perform_observation(
                method="GET",
                url=current,
                headers=dict(headers or {}),
                run_scope=r_scope,
                intent_scope=i_scope,
                parse_scope_entry=p_entry,
                normalize_scope_path=n_path,
                network_guard=network_guard,
                follow_redirects=False,
                timeout=timeout,
                max_bytes=8192,
                retries=0,
            )
        except Exception:
            break
        status = int(obs.get("status") or 0)
        resp_hdrs = obs.get("response_headers") or {}
        location = ""
        for hk, hv in resp_hdrs.items():
            if str(hk).lower() == "location":
                location = str(hv).strip()
                break
        if status not in (301, 302, 303, 307, 308) or not location:
            break
        next_url = urllib.parse.urljoin(current, location)
        chain.append(next_url)
        resolved_url = next_url
        if _looks_like_oauth_authorize_url(next_url):
            break
        current = next_url

    report = audit_oauth_authorize_url(resolved_url)
    report["entry_url"] = str(url or "").strip()
    report["resolved_authorize_url"] = resolved_url
    report["redirect_chain"] = chain
    report["resolved_from_redirect"] = resolved_url != str(url or "").strip()
    return report


def _shannon_entropy_bits(value: str) -> float:
    if not value:
        return 0.0
    counts: dict[str, int] = {}
    for ch in value:
        counts[ch] = counts.get(ch, 0) + 1
    total = float(len(value))
    entropy_per_char = -sum((c / total) * math.log2(c / total) for c in counts.values())
    return round(entropy_per_char * total, 2)


def audit_cookies(set_cookie_values: Sequence[str]) -> list[dict[str, str]]:
    """Inspect Set-Cookie header strings for missing security attributes."""
    findings: list[dict[str, str]] = []
    for raw in set_cookie_values:
        parts = [p.strip() for p in str(raw).split(";") if p.strip()]
        if not parts or "=" not in parts[0]:
            continue
        name = parts[0].split("=", 1)[0].strip()
        attrs = {p.split("=", 1)[0].strip().lower(): (p.split("=", 1)[1].strip() if "=" in p else "") for p in parts[1:]}
        is_session_like = any(h in name.lower() for h in _SESSION_COOKIE_HINTS)

        if is_session_like and "httponly" not in attrs and "csrf" not in name.lower():
            findings.append({
                "severity": "medium",
                "check": "cookie_missing_httponly",
                "detail": f"Session-like cookie {name!r} is missing HttpOnly flag",
            })
        if is_session_like and "secure" not in attrs:
            findings.append({
                "severity": "medium",
                "check": "cookie_missing_secure",
                "detail": f"Session-like cookie {name!r} is missing Secure flag",
            })
        samesite = attrs.get("samesite", "").lower()
        if samesite == "none" and "secure" not in attrs:
            findings.append({
                "severity": "medium",
                "check": "cookie_samesite_none_without_secure",
                "detail": f"Cookie {name!r} sets SameSite=None without Secure",
            })
        if is_session_like and not samesite:
            findings.append({
                "severity": "low",
                "check": "cookie_missing_samesite",
                "detail": f"Session-like cookie {name!r} omits explicit SameSite attribute",
            })
        if name.startswith("__Host-"):
            if "secure" not in attrs or "domain" in attrs or attrs.get("path") != "/":
                findings.append({
                    "severity": "medium",
                    "check": "cookie_host_prefix_violation",
                    "detail": f"Cookie {name!r} violates __Host- prefix requirements (Secure, no Domain, Path=/)",
                })
    return findings


def check_csrf_tokens(token_a: str, token_b: str | None = None) -> dict[str, Any]:
    """Evaluate CSRF token entropy and cross-session distinctness."""
    t_a = str(token_a or "").strip()
    entropy_a = _shannon_entropy_bits(t_a)
    findings: list[dict[str, str]] = []
    if len(t_a) < 16 or entropy_a < 64.0:
        findings.append({
            "severity": "medium",
            "check": "csrf_low_entropy",
            "detail": f"CSRF token has low entropy ({entropy_a} bits, len={len(t_a)})",
        })
    distinct: bool | None = None
    if token_b is not None:
        t_b = str(token_b).strip()
        distinct = (t_a != t_b)
        if not distinct:
            findings.append({
                "severity": "high",
                "check": "csrf_shared_across_sessions",
                "detail": "Identical CSRF token issued to two separate sessions/actors",
            })
    return {
        "token_a_length": len(t_a),
        "token_a_entropy_bits": entropy_a,
        "distinct_across_sessions": distinct,
        "findings": findings,
        "finding_count": len(findings),
    }


def audit_cors_headers(
    headers: Mapping[str, str], *, sent_origin: str,
) -> list[dict[str, str]]:
    """Audit CORS response headers for overly permissive credential reflection."""
    lower = {str(k).lower(): str(v).strip() for k, v in headers.items()}
    acao = lower.get("access-control-allow-origin", "")
    acac = lower.get("access-control-allow-credentials", "").lower() == "true"
    vary = lower.get("vary", "").lower()
    findings: list[dict[str, str]] = []

    if acao == sent_origin and acac:
        sev = "high" if sent_origin == "null" or "untrusted" in sent_origin else "medium"
        findings.append({
            "severity": sev,
            "check": "cors_origin_reflection_with_credentials",
            "detail": f"Origin {sent_origin!r} reflected in ACAO alongside Access-Control-Allow-Credentials: true",
        })
    elif acao == "*" and acac:
        findings.append({
            "severity": "medium",
            "check": "cors_wildcard_with_credentials",
            "detail": "ACAO: * combined with ACAC: true (spec-invalid/misconfigured policy)",
        })
    if acao and acao != "*" and "origin" not in vary:
        findings.append({
            "severity": "low",
            "check": "cors_missing_vary_origin",
            "detail": "Dynamic ACAO header returned without Vary: Origin (shared-cache risk)",
        })
    return findings


def audit_cors_endpoint(
    *,
    url: str,
    run_scope: Sequence[str],
    intent_scope: Sequence[str] | None = None,
    headers: Mapping[str, str] | None = None,
    test_origins: Sequence[str] | None = None,
    parse_scope_entry: Any = None,
    normalize_scope_path: Any = None,
    network_guard: NetworkGuard | None = None,
    timeout: float = 10.0,
) -> dict[str, Any]:
    """Probe an authorized endpoint with benign untrusted Origin headers."""
    parsed = urllib.parse.urlsplit(url)
    host = parsed.hostname or "target.invalid"
    origins = list(test_origins) if test_origins else [
        "https://untrusted-origin.invalid",
        f"https://{host}.untrusted-origin.invalid",
        "null",
    ]
    p_entry = parse_scope_entry
    n_path = normalize_scope_path
    if p_entry is None or n_path is None:
        from .harness import _normalize_scope_path, _parse_scope_entry
        p_entry = p_entry or _parse_scope_entry
        n_path = n_path or _normalize_scope_path

    r_scope = list(run_scope)
    i_scope = list(intent_scope) if intent_scope is not None else r_scope
    base_hdrs = {str(k): str(v) for k, v in (headers or {}).items()}
    checks: list[dict[str, Any]] = []
    all_findings: list[dict[str, str]] = []

    for origin in origins[:6]:
        req_hdrs = {**base_hdrs, "Origin": origin}
        obs = perform_observation(
            method="GET",
            url=url,
            headers=req_hdrs,
            run_scope=r_scope,
            intent_scope=i_scope,
            parse_scope_entry=p_entry,
            normalize_scope_path=n_path,
            network_guard=network_guard,
            timeout=timeout,
            max_bytes=16_384,
        )
        resp_hdrs = obs.get("response_headers") or {}
        f_list = audit_cors_headers(resp_hdrs, sent_origin=origin)
        all_findings.extend(f_list)
        checks.append({
            "sent_origin": origin,
            "status": obs["status"],
            "acao": next((v for k, v in resp_hdrs.items() if k.lower() == "access-control-allow-origin"), None),
            "acac": next((v for k, v in resp_hdrs.items() if k.lower() == "access-control-allow-credentials"), None),
            "findings": f_list,
        })

    return {
        "url": url,
        "origins_tested": len(checks),
        "checks": checks,
        "findings": all_findings,
        "finding_count": len(all_findings),
        "_untrusted": True,
    }


def add_auth_audit_parser(sub: argparse._SubParsersAction[Any]) -> None:
    """Register ``lasr auth-audit`` CLI command."""
    p = sub.add_parser(
        "auth-audit",
        help="audit JWT, OAuth2/OIDC authorize URL, cookies, CSRF entropy, and CORS policy",
    )
    p.add_argument("--jwt", default=None, help="JWT string (or @file path) to inspect offline")
    p.add_argument("--oauth-url", default=None, help="OAuth2/OIDC authorize URL to audit")
    p.add_argument("--set-cookie", action="append", default=[], help="Set-Cookie header value (repeatable)")
    p.add_argument("--csrf-a", default=None, help="first session CSRF token")
    p.add_argument("--csrf-b", default=None, help="second session CSRF token for binding check")
    p.add_argument("--cors-url", default=None, help="authorized URL for live CORS policy check")
    p.add_argument("--scope", action="append", default=[], help="scope entry for --cors-url")
    p.add_argument("--allow-private", action="store_true", help="allow loopback targets for local labs")
    p.add_argument("--json", action="store_true", help="emit structured JSON")


def cmd_auth_audit(args: argparse.Namespace) -> None:
    report: dict[str, Any] = {}
    if args.jwt:
        raw_jwt = (
            Path(args.jwt[1:]).read_text(encoding="utf-8").strip()
            if str(args.jwt).startswith("@") else str(args.jwt)
        )
        report["jwt"] = inspect_jwt(raw_jwt)
    if args.oauth_url:
        report["oauth"] = audit_oauth_authorize_url(args.oauth_url)
    if args.set_cookie:
        c_findings = audit_cookies(args.set_cookie)
        report["cookies"] = {"findings": c_findings, "finding_count": len(c_findings)}
    if args.csrf_a:
        report["csrf"] = check_csrf_tokens(args.csrf_a, args.csrf_b)
    if args.cors_url:
        parsed = urllib.parse.urlsplit(args.cors_url)
        scope = list(args.scope or [f"{parsed.scheme}://{parsed.netloc}"])
        report["cors"] = audit_cors_endpoint(
            url=args.cors_url,
            run_scope=scope,
            network_guard=NetworkGuard(allow_private=bool(args.allow_private)),
        )
    if not report:
        raise AuthAuditError(
            "auth-audit requires at least one of --jwt, --oauth-url, "
            "--set-cookie, --csrf-a, or --cors-url"
        )
    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
        return
    for section, payload in report.items():
        count = payload.get("finding_count", 0)
        print(f"auth-audit [{section}]: {count} finding(s)")
        for warning in payload.get("url_warnings") or ():
            print(f"  [warning] oauth_url: {warning}")
        for item in payload.get("findings") or ():
            print(f"  [{item['severity']}] {item['check']}: {item['detail']}")
