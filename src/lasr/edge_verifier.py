"""GraphQL operational configuration & HTTP caching-header compliance verifier.

Pure Python standard library checks routed strictly through LASR's
``perform_observation`` pipeline (inheriting frozen scope, strict port pinning,
NetworkGuard DNS pinning, bounded reads, and secret redaction):
1. ``audit_graphql_endpoint`` — inspects introspection availability, field
   suggestion disclosure, array batching support, alias handling, and GET
   query support using benign ``__typename`` / ``__schema`` probes.
2. ``audit_cache_headers`` — inspects shared-cache response headers
   (``Cache-Control``, ``Vary``, ``Age``, ``X-Cache``, ``CF-Cache-Status``)
   and checks whether benign unique markers sent in forwarding headers are
   reflected or persisted across a second clean cache-busted request.
"""
from __future__ import annotations

import argparse
import json
import secrets
import urllib.parse
from typing import Any, Mapping, Sequence

from .harness_observation import perform_observation
from .network_guard import NetworkGuard


class EdgeAuditError(ValueError):
    """Validation or execution error in GraphQL or cache header auditing."""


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


def audit_graphql_endpoint(
    *,
    url: str,
    run_scope: Sequence[str],
    intent_scope: Sequence[str] | None = None,
    headers: Mapping[str, str] | None = None,
    parse_scope_entry: Any = None,
    normalize_scope_path: Any = None,
    network_guard: NetworkGuard | None = None,
    timeout: float = 10.0,
) -> dict[str, Any]:
    """Run five benign configuration checks against an in-scope GraphQL endpoint."""
    p_entry, n_path = _resolve_scope_helpers(parse_scope_entry, normalize_scope_path)
    r_scope = list(run_scope)
    i_scope = list(intent_scope) if intent_scope is not None else r_scope
    base_hdrs = {str(k): str(v) for k, v in (headers or {}).items()}
    checks: dict[str, Any] = {}
    findings: list[dict[str, str]] = []

    def _post_gql(payload: Any) -> tuple[int, Any, str]:
        obs = perform_observation(
            method="POST",
            url=url,
            headers=base_hdrs,
            json_body=payload,
            run_scope=r_scope,
            intent_scope=i_scope,
            parse_scope_entry=p_entry,
            normalize_scope_path=n_path,
            network_guard=network_guard,
            timeout=timeout,
            max_bytes=32_768,
        )
        body = str(obs.get("body") or "")
        parsed: Any = None
        try:
            parsed = json.loads(body) if body else None
        except Exception:
            parsed = None
        return int(obs.get("status") or 0), parsed, body

    # 1. Introspection check
    st_intro, js_intro, _ = _post_gql({
        "query": "{ __schema { queryType { name } mutationType { name } } }"
    })
    schema_obj = (
        (js_intro.get("data") or {}).get("__schema")
        if isinstance(js_intro, dict) and isinstance(js_intro.get("data"), dict)
        else None
    )
    introspection_enabled = isinstance(schema_obj, dict) and bool(schema_obj.get("queryType"))
    checks["introspection"] = {
        "status": st_intro,
        "enabled": introspection_enabled,
        "query_type": (schema_obj.get("queryType") or {}).get("name") if isinstance(schema_obj, dict) else None,
        "mutation_type": (schema_obj.get("mutationType") or {}).get("name") if isinstance(schema_obj, dict) else None,
    }
    if introspection_enabled:
        findings.append({
            "severity": "low",
            "check": "graphql_introspection_enabled",
            "detail": "GraphQL schema introspection (__schema) is enabled on this endpoint",
        })

    # 2. Field suggestion check
    st_sug, js_sug, body_sug = _post_gql({"query": "{ __typename_lasr_probe }"})
    suggestions_enabled = "did you mean" in body_sug.lower()
    checks["field_suggestions"] = {
        "status": st_sug,
        "enabled": suggestions_enabled,
        "has_errors": isinstance(js_sug, dict) and bool(js_sug.get("errors")),
    }
    if suggestions_enabled:
        findings.append({
            "severity": "info",
            "check": "graphql_field_suggestions_enabled",
            "detail": "GraphQL error responses emit 'Did you mean' field suggestions",
        })

    # 3. Array query batching check
    st_bat, js_bat, _ = _post_gql([
        {"query": "{ __typename }"},
        {"query": "{ __typename }"},
    ])
    batching_enabled = isinstance(js_bat, list) and len(js_bat) >= 2
    checks["array_batching"] = {
        "status": st_bat,
        "enabled": batching_enabled,
        "batch_results": len(js_bat) if isinstance(js_bat, list) else 0,
    }
    if batching_enabled:
        findings.append({
            "severity": "medium",
            "check": "graphql_array_batching_enabled",
            "detail": "GraphQL accepts JSON array batched operations (verify per-operation rate limits)",
        })

    # 4. Alias multiplication check
    st_ali, js_ali, _ = _post_gql({"query": "{ a1: __typename a2: __typename }"})
    ali_data = js_ali.get("data") if isinstance(js_ali, dict) else None
    aliases_enabled = isinstance(ali_data, dict) and "a1" in ali_data and "a2" in ali_data
    checks["aliases"] = {"status": st_ali, "enabled": aliases_enabled}
    if aliases_enabled:
        findings.append({
            "severity": "info",
            "check": "graphql_aliases_enabled",
            "detail": "GraphQL resolves multiple aliased root fields in a single operation",
        })

    # 5. GET query execution check
    sep = "&" if "?" in url else "?"
    get_url = f"{url}{sep}query=%7B__typename%7D"
    obs_get = perform_observation(
        method="GET",
        url=get_url,
        headers=base_hdrs,
        run_scope=r_scope,
        intent_scope=i_scope,
        parse_scope_entry=p_entry,
        normalize_scope_path=n_path,
        network_guard=network_guard,
        timeout=timeout,
        max_bytes=16_384,
    )
    get_body = str(obs_get.get("body") or "")
    get_enabled = int(obs_get.get("status") or 0) == 200 and "__typename" in get_body
    checks["get_queries"] = {"status": int(obs_get.get("status") or 0), "enabled": get_enabled}
    if get_enabled:
        findings.append({
            "severity": "low",
            "check": "graphql_get_queries_enabled",
            "detail": "GraphQL executes queries over HTTP GET (verify mutations are strictly POST-only)",
        })

    return {
        "url": url,
        "checks": checks,
        "findings": findings,
        "finding_count": len(findings),
        "_untrusted": True,
    }


def _append_query_param(url: str, key: str, val: str) -> str:
    split = urllib.parse.urlsplit(url)
    pairs = urllib.parse.parse_qsl(split.query, keep_blank_values=True)
    pairs.append((key, val))
    return urllib.parse.urlunsplit((
        split.scheme, split.netloc, split.path,
        urllib.parse.urlencode(pairs), "",
    ))


def audit_cache_headers(
    *,
    url: str,
    run_scope: Sequence[str],
    intent_scope: Sequence[str] | None = None,
    headers: Mapping[str, str] | None = None,
    parse_scope_entry: Any = None,
    normalize_scope_path: Any = None,
    network_guard: NetworkGuard | None = None,
    timeout: float = 10.0,
) -> dict[str, Any]:
    """Audit shared-cache telemetry and forwarding-header reflection safely."""
    p_entry, n_path = _resolve_scope_helpers(parse_scope_entry, normalize_scope_path)
    r_scope = list(run_scope)
    i_scope = list(intent_scope) if intent_scope is not None else r_scope
    base_hdrs = {str(k): str(v) for k, v in (headers or {}).items()}

    cache_hdr_names = (
        "cache-control", "vary", "age", "x-cache", "cf-cache-status",
        "x-varnish", "x-cache-status", "surrogate-control",
    )
    probe_headers = (
        ("X-Forwarded-Host", "host"),
        ("X-Forwarded-Scheme", "scheme"),
        ("X-Original-URL", "path"),
    )

    probes: list[dict[str, Any]] = []
    findings: list[dict[str, str]] = []
    observed_cache_headers: dict[str, str] = {}
    shared_cache_detected = False

    for hdr_name, kind in probe_headers:
        cb = secrets.token_hex(4)
        probe_url = _append_query_param(url, "_lasr_cb", cb)
        marker = f"lasrcache-{secrets.token_hex(4)}"
        hdr_val = (
            f"{marker}.invalid" if kind == "host"
            else (f"/{marker}" if kind == "path" else "https")
        )
        obs1 = perform_observation(
            method="GET",
            url=probe_url,
            headers={**base_hdrs, hdr_name: hdr_val},
            run_scope=r_scope,
            intent_scope=i_scope,
            parse_scope_entry=p_entry,
            normalize_scope_path=n_path,
            network_guard=network_guard,
            timeout=timeout,
            max_bytes=32_768,
        )
        r_hdrs = {
            str(k).lower(): str(v)
            for k, v in (obs1.get("response_headers") or {}).items()
        }
        for cname in cache_hdr_names:
            if cname in r_hdrs:
                observed_cache_headers[cname] = r_hdrs[cname]
        cc = r_hdrs.get("cache-control", "").lower()
        if (
            "public" in cc or "s-maxage" in cc
            or "age" in r_hdrs
            or "x-cache" in r_hdrs
            or "cf-cache-status" in r_hdrs
        ):
            shared_cache_detected = True

        body1 = str(obs1.get("body") or "")
        hdr_blob1 = " ".join(r_hdrs.values())
        reflected = (kind != "scheme") and (marker in body1 or marker in hdr_blob1)
        cached_reflection = False

        if reflected:
            obs2 = perform_observation(
                method="GET",
                url=probe_url,
                headers=base_hdrs,
                run_scope=r_scope,
                intent_scope=i_scope,
                parse_scope_entry=p_entry,
                normalize_scope_path=n_path,
                network_guard=network_guard,
                timeout=timeout,
                max_bytes=32_768,
            )
            r_hdrs2 = {
                str(k).lower(): str(v)
                for k, v in (obs2.get("response_headers") or {}).items()
            }
            body2 = str(obs2.get("body") or "")
            cached_reflection = (
                marker in body2 or marker in " ".join(r_hdrs2.values())
            )
            vary = r_hdrs.get("vary", "").lower()
            if cached_reflection:
                findings.append({
                    "severity": "high",
                    "check": "cache_unkeyed_header_persisted",
                    "detail": (
                        f"Benign marker sent via {hdr_name} persisted in a "
                        f"subsequent clean request (Vary={vary or 'none'})"
                    ),
                })
            else:
                findings.append({
                    "severity": "low",
                    "check": "cache_header_reflected",
                    "detail": (
                        f"Benign marker sent via {hdr_name} was reflected in response "
                        f"(not observed persisted in clean follow-up; Vary={vary or 'none'})"
                    ),
                })

        probes.append({
            "header": hdr_name,
            "status": int(obs1.get("status") or 0),
            "reflected": reflected,
            "cached_reflection": cached_reflection,
            "vary": r_hdrs.get("vary"),
            "cache_control": r_hdrs.get("cache-control"),
            "x_cache": r_hdrs.get("x-cache") or r_hdrs.get("cf-cache-status"),
        })

    return {
        "url": url,
        "cache_headers": observed_cache_headers,
        "shared_cache_detected": shared_cache_detected,
        "probes": probes,
        "findings": findings,
        "finding_count": len(findings),
        "_untrusted": True,
    }


def add_edge_audit_parsers(sub: argparse._SubParsersAction[Any]) -> None:
    """Register ``lasr graphql-audit`` and ``lasr cache-audit`` CLI commands."""
    g = sub.add_parser(
        "graphql-audit",
        help="audit an in-scope GraphQL endpoint (introspection, suggestions, batching, aliases, GET)",
    )
    g.add_argument("--url", required=True, help="authorized GraphQL endpoint URL")
    g.add_argument("--scope", action="append", default=[], help="scope entry (repeatable)")
    g.add_argument("--headers-json", default=None, help="JSON object of request headers")
    g.add_argument("--allow-private", action="store_true", help="allow loopback targets")
    g.add_argument("--json", action="store_true", help="emit structured JSON")

    c = sub.add_parser(
        "cache-audit",
        help="audit shared-cache headers and forwarding-header reflection safely",
    )
    c.add_argument("--url", required=True, help="authorized HTTP(S) URL")
    c.add_argument("--scope", action="append", default=[], help="scope entry (repeatable)")
    c.add_argument("--headers-json", default=None, help="JSON object of request headers")
    c.add_argument("--allow-private", action="store_true", help="allow loopback targets")
    c.add_argument("--json", action="store_true", help="emit structured JSON")


def _default_scope(url: str, raw_scope: Sequence[str]) -> list[str]:
    if raw_scope:
        return list(raw_scope)
    parsed = urllib.parse.urlsplit(url)
    return [f"{parsed.scheme}://{parsed.netloc}"]


def cmd_graphql_audit(args: argparse.Namespace) -> None:
    headers = json.loads(args.headers_json) if args.headers_json else None
    report = audit_graphql_endpoint(
        url=args.url,
        run_scope=_default_scope(args.url, args.scope),
        headers=headers,
        network_guard=NetworkGuard(allow_private=bool(args.allow_private)),
    )
    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
        return
    print(f"graphql-audit {report['url']}: {report['finding_count']} finding(s)")
    for item in report["findings"]:
        print(f"  [{item['severity']}] {item['check']}: {item['detail']}")


def cmd_cache_audit(args: argparse.Namespace) -> None:
    headers = json.loads(args.headers_json) if args.headers_json else None
    report = audit_cache_headers(
        url=args.url,
        run_scope=_default_scope(args.url, args.scope),
        headers=headers,
        network_guard=NetworkGuard(allow_private=bool(args.allow_private)),
    )
    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
        return
    print(
        f"cache-audit {report['url']}: shared_cache={report['shared_cache_detected']} "
        f"findings={report['finding_count']}"
    )
    for item in report["findings"]:
        print(f"  [{item['severity']}] {item['check']}: {item['detail']}")
