"""Defensive HTTP configuration and response-header hygiene compliance auditor.

Pure Python standard library checks routed strictly through LASR's
``perform_observation`` pipeline (inheriting frozen scope, strict port pinning,
``NetworkGuard`` DNS pinning, bounded reads, and secret redaction):
1. ``audit_security_headers`` — audits Content-Security-Policy directives,
   framing policy alignment, HSTS, MIME sniffing protection, Referrer-Policy,
   Permissions-Policy, banner verbosity, diagnostic traces, and optional
   standard metadata endpoints (``robots.txt``, ``sitemap.xml``,
   ``/.well-known/security.txt``).
2. ``audit_upload_isolation`` — verifies safe delivery headers and origin
   isolation for served user-uploaded assets.
3. ``audit_cache_isolation`` — verifies that authenticated responses are not
   cached publicly across benign static-extension path variants.
4. ``audit_redirect_and_host`` — verifies redirect destination allowlists and
   forwarding-header validation using RFC 2606 ``.invalid`` test hosts.
"""
from __future__ import annotations

import argparse
import json
import re
import secrets
import urllib.parse
from typing import Any, Mapping, Sequence

from .differential_oracle import compare_responses
from .harness_observation import SessionJarStore, perform_observation
from .network_guard import NetworkGuard
from .secret_hygiene import redact_value

_DEFAULT_AUDIT_HOST = "untrusted-audit.invalid"
_DEFAULT_AUDIT_URL = f"https://{_DEFAULT_AUDIT_HOST}/check"

_DIAGNOSTIC_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("python_traceback", re.compile(r"Traceback \(most recent call last\):")),
    ("java_stacktrace", re.compile(r"\bat [a-zA-Z0-9_.$]+\([A-Za-z0-9_.]+\.java:\d+\)")),
    ("php_error", re.compile(r"(?:Fatal error|Warning|Notice): .+ in /.+\.php on line \d+")),
    ("node_stacktrace", re.compile(r"\bat [^\n]+\((?:/|[A-Za-z]:\\)[^\n]+\.(?:js|ts|mjs):\d+:\d+\)")),
    ("sql_error_message", re.compile(
        r"(?:SQLSTATE\[|PG::[A-Za-z]+Error|ORA-\d{5}|You have an error in your SQL syntax)",
        re.IGNORECASE,
    )),
)

_ACTIVE_CONTENT_TYPES = frozenset({
    "text/html",
    "application/xhtml+xml",
    "image/svg+xml",
    "application/javascript",
    "text/javascript",
    "application/x-javascript",
})

_DEFAULT_REDIRECT_PARAMS: tuple[str, ...] = (
    "next", "returnTo", "redirect_uri", "continue",
)


class WebHygieneError(ValueError):
    """Validation or execution error in web hygiene compliance checks."""


def _resolve_scope_helpers(
    parse_scope_entry: Any, normalize_scope_path: Any,
) -> tuple[Any, Any]:
    if parse_scope_entry is not None and normalize_scope_path is not None:
        return parse_scope_entry, normalize_scope_path
    from .harness import _normalize_scope_path, _parse_scope_entry
    return (
        parse_scope_entry or _parse_scope_entry,
        normalize_scope_path or _normalize_scope_path,
    )


def _lower_headers(headers: Mapping[str, Any] | None) -> dict[str, str]:
    return {
        str(k).strip().lower(): str(v).strip()
        for k, v in (headers or {}).items()
    }


def _origin_of(url: str) -> str:
    parts = urllib.parse.urlsplit(str(url or ""))
    if not parts.scheme or not parts.netloc:
        return ""
    return f"{parts.scheme.lower()}://{parts.netloc.lower()}"


def _parse_csp(raw_csp: str) -> dict[str, list[str]]:
    directives: dict[str, list[str]] = {}
    for chunk in str(raw_csp or "").split(";"):
        tokens = chunk.strip().split()
        if not tokens:
            continue
        name = tokens[0].lower()
        directives[name] = [t.strip() for t in tokens[1:]]
    return directives


def _audit_csp_directives(
    raw_csp: str,
    x_frame_options: str,
) -> tuple[dict[str, list[str]], list[dict[str, str]]]:
    directives = _parse_csp(raw_csp)
    findings: list[dict[str, str]] = []
    if not directives:
        findings.append({
            "severity": "medium",
            "check": "csp_missing",
            "detail": "Response omits Content-Security-Policy header",
        })
        if not x_frame_options:
            findings.append({
                "severity": "medium",
                "check": "framing_protection_missing",
                "detail": "Neither CSP frame-ancestors nor X-Frame-Options is configured",
            })
        return directives, findings

    script_sources = directives.get("script-src") or directives.get("default-src") or []
    lower_script = [s.lower() for s in script_sources]
    if "'unsafe-inline'" in lower_script:
        findings.append({
            "severity": "medium",
            "check": "csp_unsafe_inline_script",
            "detail": "CSP allows 'unsafe-inline' in script-src/default-src",
        })
    if "'unsafe-eval'" in lower_script:
        findings.append({
            "severity": "medium",
            "check": "csp_unsafe_eval_script",
            "detail": "CSP allows 'unsafe-eval' in script-src/default-src",
        })
    if "*" in lower_script or "https:" in lower_script or "http:" in lower_script:
        findings.append({
            "severity": "medium",
            "check": "csp_broad_script_source",
            "detail": "CSP permits overly broad script origin ('*', 'http:', or 'https:')",
        })
    if "object-src" not in directives and "default-src" not in directives:
        findings.append({
            "severity": "low",
            "check": "csp_missing_object_src",
            "detail": "CSP omits object-src and default-src fallback",
        })
    if "base-uri" not in directives:
        findings.append({
            "severity": "low",
            "check": "csp_missing_base_uri",
            "detail": "CSP omits base-uri directive",
        })

    frame_ancestors = directives.get("frame-ancestors")
    if frame_ancestors is None:
        if not x_frame_options:
            findings.append({
                "severity": "medium",
                "check": "framing_protection_missing",
                "detail": "CSP omits frame-ancestors and X-Frame-Options is absent",
            })
        else:
            findings.append({
                "severity": "info",
                "check": "csp_missing_frame_ancestors",
                "detail": "CSP omits frame-ancestors (relying on legacy X-Frame-Options only)",
            })
    elif any(s == "*" for s in frame_ancestors):
        findings.append({
            "severity": "medium",
            "check": "csp_wildcard_frame_ancestors",
            "detail": "CSP frame-ancestors allows wildcard '*'",
        })
    elif x_frame_options:
        xfo_upper = x_frame_options.upper()
        fa_lower = [s.lower() for s in frame_ancestors]
        if xfo_upper == "DENY" and "'none'" not in fa_lower:
            findings.append({
                "severity": "info",
                "check": "framing_policy_mismatch",
                "detail": "X-Frame-Options: DENY conflicts with permissive CSP frame-ancestors",
            })
    return directives, findings


def audit_security_headers(
    *,
    url: str,
    run_scope: Sequence[str],
    intent_scope: Sequence[str] | None = None,
    headers: Mapping[str, str] | None = None,
    check_metadata_paths: bool = False,
    parse_scope_entry: Any = None,
    normalize_scope_path: Any = None,
    network_guard: NetworkGuard | None = None,
    session_store: SessionJarStore | None = None,
    run_id: str = "hygiene",
    session_id: str | None = None,
    timeout: float = 10.0,
) -> dict[str, Any]:
    """Audit HTTP security headers, CSP directives, banners, and diagnostic traces."""
    if not isinstance(url, str) or not url.strip():
        raise WebHygieneError("url must be a non-empty string")
    p_entry, n_path = _resolve_scope_helpers(parse_scope_entry, normalize_scope_path)
    r_scope = list(run_scope)
    i_scope = list(intent_scope) if intent_scope is not None else r_scope
    base_hdrs = {str(k): str(v) for k, v in (headers or {}).items()}
    jars = session_store if session_store is not None else SessionJarStore()
    jar = jars.get(run_id, session_id) if session_id else None

    obs = perform_observation(
        method="GET",
        url=url,
        headers=base_hdrs,
        cookie_jar=jar,
        session_id=session_id,
        run_scope=r_scope,
        intent_scope=i_scope,
        parse_scope_entry=p_entry,
        normalize_scope_path=n_path,
        network_guard=network_guard,
        timeout=timeout,
        max_bytes=65_536,
        retries=0,
    )
    resp_hdrs = _lower_headers(obs.get("response_headers"))
    body = str(obs.get("body") or "")
    final_url = str(obs.get("final_url") or url)
    scheme = urllib.parse.urlsplit(final_url).scheme.lower()

    csp_directives, findings = _audit_csp_directives(
        resp_hdrs.get("content-security-policy", ""),
        resp_hdrs.get("x-frame-options", ""),
    )

    if scheme == "https" and "strict-transport-security" not in resp_hdrs:
        findings.append({
            "severity": "medium",
            "check": "hsts_missing",
            "detail": "HTTPS response omits Strict-Transport-Security header",
        })
    if resp_hdrs.get("x-content-type-options", "").lower() != "nosniff":
        findings.append({
            "severity": "low",
            "check": "x_content_type_options_missing",
            "detail": "Response omits 'X-Content-Type-Options: nosniff'",
        })
    if "referrer-policy" not in resp_hdrs:
        findings.append({
            "severity": "info",
            "check": "referrer_policy_missing",
            "detail": "Response omits Referrer-Policy header",
        })
    if "permissions-policy" not in resp_hdrs:
        findings.append({
            "severity": "info",
            "check": "permissions_policy_missing",
            "detail": "Response omits Permissions-Policy header",
        })

    disclosed_headers: dict[str, str] = {}
    for hdr in ("server", "x-powered-by", "x-aspnet-version", "x-debug-token", "x-runtime"):
        val = resp_hdrs.get(hdr)
        if val:
            disclosed_headers[hdr] = val
            if hdr != "server" or re.search(r"/\d", val):
                findings.append({
                    "severity": "info",
                    "check": f"verbose_header_{hdr.replace('-', '_')}",
                    "detail": f"Response discloses header {hdr}: {val[:120]}",
                })

    diagnostic_matches: list[str] = []
    for label, pattern in _DIAGNOSTIC_PATTERNS:
        if pattern.search(body):
            diagnostic_matches.append(label)
            findings.append({
                "severity": "medium",
                "check": f"diagnostic_trace_{label}",
                "detail": f"Response body contains verbose diagnostic output ({label})",
            })

    metadata_results: dict[str, dict[str, Any]] = {}
    if check_metadata_paths:
        origin = _origin_of(final_url)
        if origin:
            for rel in ("/robots.txt", "/sitemap.xml", "/.well-known/security.txt"):
                meta_url = origin + rel
                try:
                    m_obs = perform_observation(
                        method="GET",
                        url=meta_url,
                        headers=base_hdrs,
                        run_scope=r_scope,
                        intent_scope=i_scope,
                        parse_scope_entry=p_entry,
                        normalize_scope_path=n_path,
                        network_guard=network_guard,
                        timeout=timeout,
                        max_bytes=16_384,
                        retries=0,
                    )
                    m_status = int(m_obs.get("status") or 0)
                    metadata_results[rel] = {
                        "status": m_status,
                        "present": 200 <= m_status < 300,
                        "byte_length": int(m_obs.get("body_byte_length") or 0),
                    }
                except Exception as exc:
                    metadata_results[rel] = {"status": 0, "present": False, "error": str(exc)[:160]}

    return {
        "mode": "headers",
        "url": str(redact_value(final_url)),
        "status": int(obs.get("status") or 0),
        "csp_directives": csp_directives,
        "security_headers": {
            k: resp_hdrs.get(k, "")
            for k in (
                "content-security-policy",
                "x-frame-options",
                "strict-transport-security",
                "x-content-type-options",
                "referrer-policy",
                "permissions-policy",
            )
        },
        "disclosed_headers": disclosed_headers,
        "diagnostic_matches": diagnostic_matches,
        "metadata_paths": metadata_results,
        "findings": findings,
        "finding_count": len(findings),
    }


def audit_upload_isolation(
    *,
    url: str,
    run_scope: Sequence[str],
    intent_scope: Sequence[str] | None = None,
    main_app_origin: str = "",
    headers: Mapping[str, str] | None = None,
    parse_scope_entry: Any = None,
    normalize_scope_path: Any = None,
    network_guard: NetworkGuard | None = None,
    session_store: SessionJarStore | None = None,
    run_id: str = "hygiene",
    session_id: str | None = None,
    timeout: float = 10.0,
) -> dict[str, Any]:
    """Verify safe delivery headers and origin isolation for served user uploads."""
    if not isinstance(url, str) or not url.strip():
        raise WebHygieneError("url must be a non-empty string")
    p_entry, n_path = _resolve_scope_helpers(parse_scope_entry, normalize_scope_path)
    r_scope = list(run_scope)
    i_scope = list(intent_scope) if intent_scope is not None else r_scope
    base_hdrs = {str(k): str(v) for k, v in (headers or {}).items()}
    jars = session_store if session_store is not None else SessionJarStore()
    jar = jars.get(run_id, session_id) if session_id else None

    obs = perform_observation(
        method="GET",
        url=url,
        headers=base_hdrs,
        cookie_jar=jar,
        session_id=session_id,
        run_scope=r_scope,
        intent_scope=i_scope,
        parse_scope_entry=p_entry,
        normalize_scope_path=n_path,
        network_guard=network_guard,
        timeout=timeout,
        max_bytes=32_768,
        retries=0,
    )
    resp_hdrs = _lower_headers(obs.get("response_headers"))
    final_url = str(obs.get("final_url") or url)
    asset_origin = _origin_of(final_url)
    app_origin = _origin_of(main_app_origin) if main_app_origin else ""
    content_type = resp_hdrs.get("content-type", "").split(";", 1)[0].strip().lower()
    disposition = resp_hdrs.get("content-disposition", "")
    nosniff = resp_hdrs.get("x-content-type-options", "").lower() == "nosniff"
    is_attachment = disposition.lower().startswith("attachment")
    csp = resp_hdrs.get("content-security-policy", "")

    findings: list[dict[str, str]] = []
    if not nosniff:
        findings.append({
            "severity": "medium",
            "check": "upload_missing_nosniff",
            "detail": "Served asset omits 'X-Content-Type-Options: nosniff'",
        })
    if not is_attachment and content_type in _ACTIVE_CONTENT_TYPES:
        findings.append({
            "severity": "high",
            "check": "upload_inline_active_content",
            "detail": (
                f"Served asset returns active MIME type {content_type!r} without "
                "'Content-Disposition: attachment'"
            ),
        })
    elif not is_attachment:
        findings.append({
            "severity": "info",
            "check": "upload_inline_disposition",
            "detail": "Served asset is delivered inline rather than 'Content-Disposition: attachment'",
        })
    if app_origin and asset_origin and app_origin == asset_origin:
        if "sandbox" not in csp.lower():
            findings.append({
                "severity": "medium",
                "check": "upload_same_origin_without_sandbox",
                "detail": (
                    f"User asset is served from main application origin {asset_origin} "
                    "without a CSP sandbox directive"
                ),
            })

    return {
        "mode": "upload_isolation",
        "url": str(redact_value(final_url)),
        "status": int(obs.get("status") or 0),
        "asset_origin": asset_origin,
        "main_app_origin": app_origin,
        "same_origin_as_app": bool(app_origin and asset_origin and app_origin == asset_origin),
        "content_type": content_type,
        "content_disposition": disposition,
        "has_nosniff": nosniff,
        "has_csp_sandbox": "sandbox" in csp.lower(),
        "findings": findings,
        "finding_count": len(findings),
    }


def _set_query_param(url: str, param: str, value: str) -> str:
    split = urllib.parse.urlsplit(url)
    pairs = [
        (k, v) for k, v in urllib.parse.parse_qsl(split.query, keep_blank_values=True)
        if k != param
    ]
    pairs.append((param, value))
    return urllib.parse.urlunsplit((
        split.scheme, split.netloc, split.path,
        urllib.parse.urlencode(pairs), "",
    ))


def _with_static_suffix(url: str, suffix: str) -> str:
    split = urllib.parse.urlsplit(url)
    base_path = split.path.rstrip("/") or ""
    return urllib.parse.urlunsplit((
        split.scheme, split.netloc, f"{base_path}{suffix}", split.query, "",
    ))


def _indicates_shared_cache(resp_hdrs: Mapping[str, str]) -> bool:
    cc = resp_hdrs.get("cache-control", "").lower()
    if "no-store" in cc or "private" in cc:
        return False
    if "public" in cc or "s-maxage" in cc or "max-age=" in cc:
        return True
    xcache = resp_hdrs.get("x-cache", "").lower()
    cf = resp_hdrs.get("cf-cache-status", "").lower()
    if "hit" in xcache or "hit" in cf:
        return True
    age = resp_hdrs.get("age", "")
    return age.isdigit() and int(age) > 0


def audit_cache_isolation(
    *,
    url: str,
    run_scope: Sequence[str],
    intent_scope: Sequence[str] | None = None,
    headers: Mapping[str, str] | None = None,
    suffixes: Sequence[str] | None = None,
    parse_scope_entry: Any = None,
    normalize_scope_path: Any = None,
    network_guard: NetworkGuard | None = None,
    session_store: SessionJarStore | None = None,
    run_id: str = "hygiene",
    session_id: str | None = None,
    timeout: float = 10.0,
) -> dict[str, Any]:
    """Verify authenticated responses are not publicly cached across static suffixes."""
    if not isinstance(url, str) or not url.strip():
        raise WebHygieneError("url must be a non-empty string")
    p_entry, n_path = _resolve_scope_helpers(parse_scope_entry, normalize_scope_path)
    r_scope = list(run_scope)
    i_scope = list(intent_scope) if intent_scope is not None else r_scope
    auth_hdrs = {str(k): str(v) for k, v in (headers or {}).items()}
    jars = session_store if session_store is not None else SessionJarStore()
    jar = jars.get(run_id, session_id) if session_id else None

    token = secrets.token_hex(4)
    test_suffixes = list(suffixes) if suffixes else [
        f"/lasr-check-{token}.css",
        f";lasr-check-{token}.js",
    ]

    baseline = perform_observation(
        method="GET",
        url=url,
        headers=auth_hdrs,
        cookie_jar=jar,
        session_id=session_id,
        run_scope=r_scope,
        intent_scope=i_scope,
        parse_scope_entry=p_entry,
        normalize_scope_path=n_path,
        network_guard=network_guard,
        timeout=timeout,
        max_bytes=32_768,
        retries=0,
    )
    base_hdrs = _lower_headers(baseline.get("response_headers"))
    findings: list[dict[str, str]] = []
    if _indicates_shared_cache(base_hdrs):
        findings.append({
            "severity": "medium",
            "check": "authenticated_response_cacheable",
            "detail": (
                f"Baseline endpoint returned cacheable headers "
                f"(Cache-Control={base_hdrs.get('cache-control', '')!r})"
            ),
        })

    variants: list[dict[str, Any]] = []
    for suffix in test_suffixes:
        variant_url = _with_static_suffix(url, str(suffix))
        authed_var = perform_observation(
            method="GET",
            url=variant_url,
            headers=auth_hdrs,
            cookie_jar=jar,
            session_id=session_id,
            run_scope=r_scope,
            intent_scope=i_scope,
            parse_scope_entry=p_entry,
            normalize_scope_path=n_path,
            network_guard=network_guard,
            timeout=timeout,
            max_bytes=32_768,
            retries=0,
        )
        anon_var = perform_observation(
            method="GET",
            url=variant_url,
            headers={},
            run_scope=r_scope,
            intent_scope=i_scope,
            parse_scope_entry=p_entry,
            normalize_scope_path=n_path,
            network_guard=network_guard,
            timeout=timeout,
            max_bytes=32_768,
            retries=0,
        )
        anon_hdrs = _lower_headers(anon_var.get("response_headers"))
        diff = compare_responses(
            baseline,
            anon_var,
            baseline_label="authenticated_baseline",
            candidate_label="anonymous_variant",
        )
        anon_status = int(anon_var.get("status") or 0)
        cached_hit = _indicates_shared_cache(anon_hdrs)
        same_body = diff.get("classification") == "identical_normalized"
        variants.append({
            "suffix": str(suffix),
            "authed_status": int(authed_var.get("status") or 0),
            "anonymous_status": anon_status,
            "anonymous_cache_control": anon_hdrs.get("cache-control", ""),
            "anonymous_x_cache": anon_hdrs.get("x-cache", ""),
            "anonymous_age": anon_hdrs.get("age", ""),
            "shared_cache_indicated": cached_hit,
            "diff_classification": diff.get("classification"),
        })
        if 200 <= anon_status < 300 and same_body and cached_hit:
            findings.append({
                "severity": "high",
                "check": "authenticated_content_cached_across_suffix",
                "detail": (
                    f"Anonymous request to {suffix!r} matched authenticated baseline "
                    f"with cacheable headers (X-Cache={anon_hdrs.get('x-cache', '')!r})"
                ),
            })

    return {
        "mode": "cache_isolation",
        "url": str(redact_value(url)),
        "baseline_status": int(baseline.get("status") or 0),
        "baseline_cache_control": base_hdrs.get("cache-control", ""),
        "variants": variants,
        "findings": findings,
        "finding_count": len(findings),
    }


def _location_targets_audit_host(location: str, audit_host: str) -> bool:
    if not location:
        return False
    norm = location.strip().replace("\\", "/")
    if norm.startswith("//"):
        norm = "https:" + norm
    parsed = urllib.parse.urlsplit(norm)
    host = (parsed.hostname or "").lower()
    return host == audit_host.lower()


def audit_redirect_and_host(
    *,
    url: str,
    run_scope: Sequence[str],
    intent_scope: Sequence[str] | None = None,
    headers: Mapping[str, str] | None = None,
    redirect_params: Sequence[str] | None = None,
    audit_host: str = _DEFAULT_AUDIT_HOST,
    check_forwarding_headers: bool = True,
    parse_scope_entry: Any = None,
    normalize_scope_path: Any = None,
    network_guard: NetworkGuard | None = None,
    session_store: SessionJarStore | None = None,
    run_id: str = "hygiene",
    session_id: str | None = None,
    timeout: float = 10.0,
) -> dict[str, Any]:
    """Audit redirect allowlist enforcement and forwarding-header validation."""
    if not isinstance(url, str) or not url.strip():
        raise WebHygieneError("url must be a non-empty string")
    clean_host = str(audit_host or _DEFAULT_AUDIT_HOST).strip().lower()
    if not clean_host.endswith(".invalid"):
        raise WebHygieneError(
            "audit_host must use an RFC 2606 '.invalid' domain for safe hygiene testing"
        )
    p_entry, n_path = _resolve_scope_helpers(parse_scope_entry, normalize_scope_path)
    r_scope = list(run_scope)
    i_scope = list(intent_scope) if intent_scope is not None else r_scope
    base_hdrs = {str(k): str(v) for k, v in (headers or {}).items()}
    jars = session_store if session_store is not None else SessionJarStore()
    jar = jars.get(run_id, session_id) if session_id else None

    params = list(redirect_params) if redirect_params else list(_DEFAULT_REDIRECT_PARAMS)
    test_values = (
        ("absolute_https", f"https://{clean_host}/check"),
        ("scheme_relative", f"//{clean_host}/check"),
    )

    redirect_checks: list[dict[str, Any]] = []
    findings: list[dict[str, str]] = []
    for param in params:
        for variant_name, candidate_val in test_values:
            probe_url = _set_query_param(url, str(param), candidate_val)
            obs = perform_observation(
                method="GET",
                url=probe_url,
                headers=base_hdrs,
                cookie_jar=jar,
                session_id=session_id,
                follow_redirects=False,
                run_scope=r_scope,
                intent_scope=i_scope,
                parse_scope_entry=p_entry,
                normalize_scope_path=n_path,
                network_guard=network_guard,
                timeout=timeout,
                max_bytes=16_384,
                retries=0,
            )
            status = int(obs.get("status") or 0)
            resp_hdrs = _lower_headers(obs.get("response_headers"))
            location = resp_hdrs.get("location", "")
            external_redirect = (
                300 <= status < 400
                and _location_targets_audit_host(location, clean_host)
            )
            redirect_checks.append({
                "param": str(param),
                "variant": variant_name,
                "status": status,
                "location": str(redact_value(location)) if location else "",
                "external_redirect": external_redirect,
            })
            if external_redirect:
                findings.append({
                    "severity": "medium",
                    "check": "redirect_allowlist_missing",
                    "detail": (
                        f"Parameter {param!r} ({variant_name}) produced HTTP {status} "
                        f"Location targeting external test host {clean_host!r}"
                    ),
                })

    forwarding_checks: list[dict[str, Any]] = []
    if check_forwarding_headers:
        for hdr_name, hdr_val in (
            ("X-Forwarded-Host", clean_host),
            ("X-Host", clean_host),
            ("Forwarded", f"host={clean_host};proto=https"),
        ):
            obs = perform_observation(
                method="GET",
                url=url,
                headers={**base_hdrs, hdr_name: hdr_val},
                cookie_jar=jar,
                session_id=session_id,
                follow_redirects=False,
                run_scope=r_scope,
                intent_scope=i_scope,
                parse_scope_entry=p_entry,
                normalize_scope_path=n_path,
                network_guard=network_guard,
                timeout=timeout,
                max_bytes=32_768,
                retries=0,
            )
            status = int(obs.get("status") or 0)
            resp_hdrs = _lower_headers(obs.get("response_headers"))
            location = resp_hdrs.get("location", "")
            body = str(obs.get("body") or "")
            in_location = _location_targets_audit_host(location, clean_host)
            in_body = clean_host in body.lower()
            forwarding_checks.append({
                "header": hdr_name,
                "status": status,
                "reflected_in_location": in_location,
                "reflected_in_body": in_body,
            })
            if in_location:
                findings.append({
                    "severity": "medium",
                    "check": "forwarding_header_reflected_in_location",
                    "detail": (
                        f"Header {hdr_name!r} influenced HTTP {status} Location target "
                        f"toward {clean_host!r}"
                    ),
                })
            elif in_body:
                findings.append({
                    "severity": "low",
                    "check": "forwarding_header_reflected_in_body",
                    "detail": (
                        f"Header {hdr_name!r} value {clean_host!r} was echoed in response body"
                    ),
                })

    return {
        "mode": "redirect_host",
        "url": str(redact_value(url)),
        "audit_host": clean_host,
        "redirect_checks": redirect_checks,
        "forwarding_checks": forwarding_checks,
        "findings": findings,
        "finding_count": len(findings),
    }


def _parse_cli_headers(raw_headers: Sequence[str] | None) -> dict[str, str]:
    parsed: dict[str, str] = {}
    for item in raw_headers or ():
        text = str(item)
        if ":" not in text:
            raise WebHygieneError(f"invalid --header (expected 'Name: Value'): {text!r}")
        name, _, value = text.partition(":")
        parsed[name.strip()] = value.strip()
    return parsed


def add_hygiene_audit_parser(sub: argparse._SubParsersAction[Any]) -> None:
    """Register ``lasr hygiene-audit`` CLI subcommand."""
    p = sub.add_parser(
        "hygiene-audit",
        help="audit HTTP security headers, cache isolation, redirects/host headers, or upload isolation",
    )
    p.add_argument(
        "--mode",
        choices=["headers", "cache_isolation", "redirect_host", "upload_isolation"],
        default="headers",
    )
    p.add_argument("--url", required=True, help="in-scope target URL")
    p.add_argument("--header", action="append", default=[], help="request header 'Name: Value'")
    p.add_argument("--scope", action="append", default=[], help="scope entry (repeatable)")
    p.add_argument("--check-metadata", action="store_true",
                   help="also inspect /robots.txt, /sitemap.xml, /.well-known/security.txt (headers mode)")
    p.add_argument("--main-app-origin", default="",
                   help="main application origin to compare against asset origin (upload_isolation mode)")
    p.add_argument("--redirect-param", action="append", default=[],
                   help="redirect query parameter to check (repeatable, redirect_host mode)")
    p.add_argument("--suffix", action="append", default=[],
                   help="static suffix to test in cache_isolation mode (repeatable)")
    p.add_argument("--allow-private", action="store_true", help="allow loopback targets")
    p.add_argument("--timeout", type=float, default=10.0)
    p.add_argument("--json", action="store_true", dest="as_json")


def cmd_hygiene_audit(args: argparse.Namespace) -> None:
    scope = list(args.scope or ())
    if not scope:
        parts = urllib.parse.urlsplit(str(args.url))
        if parts.scheme and parts.netloc:
            scope = [f"{parts.scheme}://{parts.netloc}"]
    hdrs = _parse_cli_headers(args.header)
    guard = NetworkGuard(allow_private=bool(args.allow_private))
    mode = str(args.mode)

    if mode == "headers":
        report = audit_security_headers(
            url=str(args.url),
            run_scope=scope,
            headers=hdrs,
            check_metadata_paths=bool(args.check_metadata),
            network_guard=guard,
            timeout=float(args.timeout),
        )
    elif mode == "cache_isolation":
        report = audit_cache_isolation(
            url=str(args.url),
            run_scope=scope,
            headers=hdrs,
            suffixes=args.suffix or None,
            network_guard=guard,
            timeout=float(args.timeout),
        )
    elif mode == "redirect_host":
        report = audit_redirect_and_host(
            url=str(args.url),
            run_scope=scope,
            headers=hdrs,
            redirect_params=args.redirect_param or None,
            network_guard=guard,
            timeout=float(args.timeout),
        )
    else:
        report = audit_upload_isolation(
            url=str(args.url),
            run_scope=scope,
            main_app_origin=str(args.main_app_origin or ""),
            headers=hdrs,
            network_guard=guard,
            timeout=float(args.timeout),
        )

    if args.as_json:
        print(json.dumps(report, indent=2, sort_keys=True))
        return
    print(f"hygiene-audit ({report['mode']}): {report['finding_count']} finding(s)")
    for item in report["findings"]:
        print(f"  [{item['severity']}] {item['check']}: {item['detail']}")
