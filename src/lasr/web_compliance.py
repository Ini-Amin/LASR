"""Defensive web security-control compliance verifier (CSRF enforcement & client path hygiene).

Pure Python standard library verification routed strictly through LASR's
``perform_observation`` pipeline (inheriting frozen scope, strict port pinning,
``NetworkGuard`` DNS pinning, bounded reads, and secret redaction):
1. ``audit_csrf_enforcement`` — verifies whether an in-scope mutating endpoint
   enforces CSRF tokens, cross-actor token binding, Origin/Referer validation,
   and CORS preflighted Content-Type requirements against an authenticated
   baseline.
2. ``audit_client_path_resolution`` — verifies whether outgoing SPA XHR/fetch
   requests remain confined within an expected API resource prefix when a
   benign dot-segment check marker is supplied in a route/query parameter.
"""
from __future__ import annotations

import argparse
import json
import posixpath
import urllib.parse
from typing import Any, Callable, Mapping, Sequence

from .differential_oracle import compare_responses, normalize_response
from .harness_observation import (
    SessionJarStore,
    perform_observation,
)
from .network_guard import NetworkGuard
from .secret_hygiene import redact_value

_MUTATING_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})
_DEFAULT_UNTRUSTED_ORIGIN = "https://untrusted-audit.invalid"


class WebComplianceError(ValueError):
    """Validation or execution error in web security-control compliance checks."""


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


def _strip_header_ci(headers: Mapping[str, str], target: str) -> dict[str, str]:
    lower = target.strip().lower()
    return {k: v for k, v in headers.items() if k.lower() != lower}


def _replace_header_ci(headers: Mapping[str, str], target: str, value: str) -> dict[str, str]:
    lower = target.strip().lower()
    out: dict[str, str] = {}
    replaced = False
    for k, v in headers.items():
        if k.lower() == lower:
            out[k] = value
            replaced = True
        else:
            out[k] = v
    if not replaced and target.strip():
        out[target.strip()] = value
    return out


def _mutate_body_field(
    *,
    json_body: Any,
    body: str | None,
    field: str,
    new_value: str | None,
) -> tuple[Any, str | None]:
    """Remove (new_value=None) or replace ``field`` in JSON or urlencoded body."""
    if not field:
        return json_body, body
    if isinstance(json_body, Mapping):
        mutated = dict(json_body)
        if new_value is None:
            mutated.pop(field, None)
        else:
            mutated[field] = new_value
        return mutated, body
    if body is not None:
        pairs = urllib.parse.parse_qsl(body, keep_blank_values=True)
        if pairs:
            out_pairs: list[tuple[str, str]] = []
            found = False
            for k, v in pairs:
                if k == field:
                    found = True
                    if new_value is not None:
                        out_pairs.append((k, new_value))
                else:
                    out_pairs.append((k, v))
            if not found and new_value is not None:
                out_pairs.append((field, new_value))
            return json_body, urllib.parse.urlencode(out_pairs)
    return json_body, body


def _is_accepted_like_baseline(
    baseline_obs: Mapping[str, Any],
    candidate_obs: Mapping[str, Any],
) -> tuple[bool, dict[str, Any]]:
    """True when candidate appears accepted (2xx/3xx and not a soft-200 error envelope)."""
    cand_status = int(candidate_obs.get("status") or 0)
    diff = compare_responses(
        baseline_obs,
        candidate_obs,
        baseline_label="baseline",
        candidate_label="candidate",
    )
    cand_norm = normalize_response(
        status=cand_status,
        headers=candidate_obs.get("response_headers") or candidate_obs.get("headers"),
        body=str(candidate_obs.get("body") or ""),
        content_type=candidate_obs.get("content_type"),
        url=str(candidate_obs.get("final_url") or candidate_obs.get("request_url") or ""),
    )
    accepted = (
        200 <= cand_status < 300
        and not cand_norm.get("is_error_envelope")
        and not cand_norm.get("is_spa_shell")
    )
    return accepted, diff


def audit_csrf_enforcement(
    *,
    url: str,
    method: str = "POST",
    run_scope: Sequence[str],
    intent_scope: Sequence[str] | None = None,
    headers: Mapping[str, str] | None = None,
    json_body: Any = None,
    body: str | None = None,
    csrf_header: str = "",
    csrf_field: str = "",
    actor_b_csrf_token: str = "",
    untrusted_origin: str = _DEFAULT_UNTRUSTED_ORIGIN,
    test_content_type_downgrade: bool = True,
    readback_url: str = "",
    readback_marker: str = "",
    parse_scope_entry: Any = None,
    normalize_scope_path: Any = None,
    network_guard: NetworkGuard | None = None,
    session_store: SessionJarStore | None = None,
    run_id: str = "compliance",
    session_id: str | None = None,
    timeout: float = 10.0,
) -> dict[str, Any]:
    """Run OWASP CSRF defensive control verification checks on a mutating endpoint.

    When ``readback_url`` is supplied, verifies whether a missing/swapped-token
    mutation actually persisted state (body diff or ``readback_marker`` presence)
    instead of relying solely on HTTP 2xx status. Without ``readback_url``,
    status-only 2xx matches are explicitly marked ``state_verified=False`` and
    capped at ``medium`` severity to prevent false-positive ``high`` reports.
    """
    norm_method = str(method or "POST").strip().upper()
    if norm_method not in _MUTATING_METHODS:
        raise WebComplianceError(
            f"CSRF enforcement audit requires a mutating HTTP method "
            f"({', '.join(sorted(_MUTATING_METHODS))}), got {norm_method!r}"
        )
    if not isinstance(url, str) or not url.strip():
        raise WebComplianceError("url must be a non-empty string")

    p_entry, n_path = _resolve_scope_helpers(parse_scope_entry, normalize_scope_path)
    r_scope = list(run_scope)
    i_scope = list(intent_scope) if intent_scope is not None else r_scope
    base_hdrs = {str(k): str(v) for k, v in (headers or {}).items()}
    jars = session_store if session_store is not None else SessionJarStore()
    jar = jars.get(run_id, session_id) if session_id else None
    clean_readback_url = str(readback_url or "").strip()
    clean_readback_marker = str(readback_marker or "").strip()

    def _send(
        req_headers: Mapping[str, str],
        req_json: Any,
        req_body: str | None,
    ) -> dict[str, Any]:
        return perform_observation(
            method=norm_method,
            url=url,
            headers=dict(req_headers),
            json_body=req_json,
            body=req_body,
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

    def _readback() -> dict[str, Any] | None:
        if not clean_readback_url:
            return None
        return perform_observation(
            method="GET",
            url=clean_readback_url,
            headers=dict(base_hdrs),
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

    def _verify_state_change(
        before_rb: dict[str, Any] | None,
        after_rb: dict[str, Any] | None,
    ) -> tuple[bool | None, str]:
        if before_rb is None or after_rb is None:
            return None, "no_readback_url"
        b_body = str(before_rb.get("body") or "")
        a_body = str(after_rb.get("body") or "")
        if clean_readback_marker:
            persisted = (clean_readback_marker in a_body) and (clean_readback_marker not in b_body)
            return persisted, ("marker_persisted" if persisted else "marker_not_persisted")
        diff_rb = compare_responses(before_rb, after_rb, baseline_label="before", candidate_label="after")
        changed = not bool(diff_rb.get("exact_normalized_match"))
        return changed, ("readback_body_changed" if changed else "readback_unchanged")

    baseline = _send(base_hdrs, json_body, body)
    baseline_status = int(baseline.get("status") or 0)
    baseline_ok = 200 <= baseline_status < 300

    checks: dict[str, dict[str, Any]] = {
        "baseline": {
            "status": baseline_status,
            "accepted": baseline_ok,
            "readback_configured": bool(clean_readback_url),
        }
    }
    findings: list[dict[str, Any]] = []

    # 1. Missing CSRF header/field check
    if csrf_header or csrf_field:
        rb_before = _readback()
        no_tok_hdrs = (
            _strip_header_ci(base_hdrs, csrf_header) if csrf_header else dict(base_hdrs)
        )
        no_tok_json, no_tok_body = _mutate_body_field(
            json_body=json_body, body=body, field=csrf_field, new_value=None
        )
        obs_missing = _send(no_tok_hdrs, no_tok_json, no_tok_body)
        rb_after = _readback()
        accepted, diff = _is_accepted_like_baseline(baseline, obs_missing)
        state_changed, state_reason = _verify_state_change(rb_before, rb_after)
        effective_accepted = bool(accepted and (state_changed is not False))
        checks["missing_csrf_token"] = {
            "status": int(obs_missing.get("status") or 0),
            "status_accepted": accepted,
            "state_changed": state_changed,
            "state_reason": state_reason,
            "accepted": effective_accepted,
            "classification": diff.get("classification"),
        }
        if baseline_ok and accepted:
            if state_changed is False:
                checks["missing_csrf_token"]["false_positive_suppressed"] = True
            elif state_changed is True:
                findings.append({
                    "severity": "high",
                    "check": "csrf_missing_token_accepted",
                    "state_verified": True,
                    "detail": (
                        f"{norm_method} endpoint returned HTTP {obs_missing.get('status')} "
                        "when CSRF token was omitted AND readback confirmed state persisted"
                    ),
                })
            else:
                findings.append({
                    "severity": "medium",
                    "check": "csrf_missing_token_accepted",
                    "state_verified": False,
                    "detail": (
                        f"{norm_method} endpoint returned HTTP {obs_missing.get('status')} "
                        "when CSRF token was omitted (status-only; supply readback_url "
                        "to confirm state persistence before claiming high severity)"
                    ),
                })

    # 2. Cross-actor CSRF token substitution check
    if actor_b_csrf_token and (csrf_header or csrf_field):
        rb_before = _readback()
        swap_hdrs = (
            _replace_header_ci(base_hdrs, csrf_header, actor_b_csrf_token)
            if csrf_header else dict(base_hdrs)
        )
        swap_json, swap_body = _mutate_body_field(
            json_body=json_body,
            body=body,
            field=csrf_field,
            new_value=actor_b_csrf_token,
        )
        obs_swap = _send(swap_hdrs, swap_json, swap_body)
        rb_after = _readback()
        accepted, diff = _is_accepted_like_baseline(baseline, obs_swap)
        state_changed, state_reason = _verify_state_change(rb_before, rb_after)
        effective_accepted = bool(accepted and (state_changed is not False))
        checks["swapped_csrf_token"] = {
            "status": int(obs_swap.get("status") or 0),
            "status_accepted": accepted,
            "state_changed": state_changed,
            "state_reason": state_reason,
            "accepted": effective_accepted,
            "classification": diff.get("classification"),
        }
        if baseline_ok and accepted:
            if state_changed is False:
                checks["swapped_csrf_token"]["false_positive_suppressed"] = True
            elif state_changed is True:
                findings.append({
                    "severity": "high",
                    "check": "csrf_cross_actor_token_accepted",
                    "state_verified": True,
                    "detail": (
                        f"{norm_method} endpoint accepted another session's CSRF token "
                        f"(HTTP {obs_swap.get('status')}) AND readback confirmed state persisted"
                    ),
                })
            else:
                findings.append({
                    "severity": "medium",
                    "check": "csrf_cross_actor_token_accepted",
                    "state_verified": False,
                    "detail": (
                        f"{norm_method} endpoint accepted another session's CSRF token "
                        f"(HTTP {obs_swap.get('status')}, status-only; supply readback_url "
                        "to confirm state persistence)"
                    ),
                })

    # 3. Untrusted cross-origin Origin/Referer validation check
    clean_origin = str(untrusted_origin or _DEFAULT_UNTRUSTED_ORIGIN).strip().rstrip("/")
    origin_hdrs = _replace_header_ci(base_hdrs, "Origin", clean_origin)
    origin_hdrs = _replace_header_ci(origin_hdrs, "Referer", f"{clean_origin}/audit")
    obs_origin = _send(origin_hdrs, json_body, body)
    accepted_origin, diff_origin = _is_accepted_like_baseline(baseline, obs_origin)
    checks["untrusted_origin"] = {
        "origin": clean_origin,
        "status": int(obs_origin.get("status") or 0),
        "accepted": accepted_origin,
        "classification": diff_origin.get("classification"),
    }
    if baseline_ok and accepted_origin and not (csrf_header or csrf_field):
        findings.append({
            "severity": "medium",
            "check": "csrf_untrusted_origin_accepted",
            "detail": (
                f"{norm_method} endpoint accepted untrusted Origin {clean_origin!r} "
                f"without a CSRF token check (HTTP {obs_origin.get('status')})"
            ),
        })
    elif baseline_ok and accepted_origin:
        findings.append({
            "severity": "low",
            "check": "csrf_origin_header_not_enforced",
            "detail": (
                f"{norm_method} endpoint does not reject untrusted Origin {clean_origin!r} "
                "(relies solely on token verification)"
            ),
        })

    # 4. CORS simple-request Content-Type downgrade (application/json -> text/plain)
    if test_content_type_downgrade and json_body is not None:
        raw_json = json.dumps(json_body, separators=(",", ":"), ensure_ascii=False)
        plain_hdrs = _replace_header_ci(base_hdrs, "Content-Type", "text/plain")
        plain_hdrs = _replace_header_ci(plain_hdrs, "Origin", clean_origin)
        obs_plain = _send(plain_hdrs, None, raw_json)
        accepted_plain, diff_plain = _is_accepted_like_baseline(baseline, obs_plain)
        checks["content_type_downgrade"] = {
            "content_type": "text/plain",
            "status": int(obs_plain.get("status") or 0),
            "accepted": accepted_plain,
            "classification": diff_plain.get("classification"),
        }
        if baseline_ok and accepted_plain:
            findings.append({
                "severity": "medium",
                "check": "csrf_text_plain_json_accepted",
                "detail": (
                    f"{norm_method} JSON endpoint accepted Content-Type: text/plain "
                    f"(HTTP {obs_plain.get('status')}), bypassing CORS preflight protection"
                ),
            })

    return {
        "mode": "csrf",
        "url": str(baseline.get("final_url") or url),
        "method": norm_method,
        "baseline_accepted": baseline_ok,
        "checks": checks,
        "findings": findings,
        "finding_count": len(findings),
    }


def _normalize_url_path(url: str) -> str:
    parts = urllib.parse.urlsplit(str(url or ""))
    raw_path = urllib.parse.unquote(parts.path or "/")
    norm = posixpath.normpath(raw_path)
    if not norm.startswith("/"):
        norm = "/" + norm
    return norm


def _set_query_param(url: str, param: str, value: str) -> str:
    parts = urllib.parse.urlsplit(url)
    pairs = [
        (k, v)
        for k, v in urllib.parse.parse_qsl(parts.query, keep_blank_values=True)
        if k != param
    ]
    pairs.append((param, value))
    return urllib.parse.urlunsplit((
        parts.scheme, parts.netloc, parts.path,
        urllib.parse.urlencode(pairs), parts.fragment,
    ))


def _inject_path_slot(
    url_or_template: str,
    param_name: str,
    value: str,
) -> str:
    """Substitute a path-segment slot ({param}, {{cspt}}, {{value}}, :param) or append segment."""
    text = str(url_or_template or "").strip()
    for token in (
        "{" + param_name + "}" if param_name else "",
        "{{" + param_name + "}}" if param_name else "",
        "{{cspt}}",
        "{{value}}",
        ":" + param_name if param_name else "",
    ):
        if token and token in text:
            return text.replace(token, value)
    parts = urllib.parse.urlsplit(text)
    base_path = parts.path.rstrip("/")
    new_path = f"{base_path}/{value}"
    return urllib.parse.urlunsplit((
        parts.scheme, parts.netloc, new_path, parts.query, parts.fragment
    ))


def audit_client_path_resolution(
    *,
    base_url: str,
    param_name: str = "",
    expected_api_prefix: str,
    path_template: str = "",
    injection_mode: str = "auto",
    control_records: Sequence[Mapping[str, Any]] | None = None,
    probe_records: Sequence[Mapping[str, Any]] | None = None,
    browser_fetcher: Callable[[str], Sequence[Mapping[str, Any]]] | None = None,
) -> dict[str, Any]:
    """Verify whether SPA outgoing XHR/fetch URLs stay inside ``expected_api_prefix``.

    Supports both query-parameter injection (``injection_mode='query'``) and
    path-segment CSPT injection (``injection_mode='path'`` or placeholder
    templates such as ``https://app.example/users/{id}/settings`` or
    ``path_template`` with ``{{cspt}}`` / ``{param}``).
    """
    clean_prefix = "/" + str(expected_api_prefix or "").strip().lstrip("/")
    if clean_prefix == "/":
        raise WebComplianceError(
            "expected_api_prefix must be a non-root prefix (e.g. '/api/users/')"
        )
    mode = str(injection_mode or "auto").strip().lower()
    if mode not in ("auto", "query", "path"):
        raise WebComplianceError("injection_mode must be 'auto', 'query', or 'path'")

    tpl = str(path_template or "").strip()
    has_slot = bool(
        tpl
        or "{{cspt}}" in base_url
        or "{{value}}" in base_url
        or (param_name and ("{" + param_name + "}" in base_url or ":" + param_name in base_url))
    )
    resolved_mode = "path" if (mode == "path" or (mode == "auto" and has_slot)) else "query"
    if resolved_mode == "query" and (not param_name or not str(param_name).strip()):
        raise WebComplianceError(
            "param_name is required for query-mode CSPT (or use injection_mode='path' / path_template)"
        )

    control_marker = "lasrpathctrl"
    probe_marker = "lasrpathctrl/../lasrpathcheck"
    if resolved_mode == "path":
        target_tpl = tpl or base_url
        control_url = _inject_path_slot(target_tpl, param_name, control_marker)
        probe_url = _inject_path_slot(
            target_tpl, param_name, urllib.parse.quote(probe_marker, safe="")
        )
    else:
        control_url = _set_query_param(base_url, param_name, control_marker)
        probe_url = _set_query_param(base_url, param_name, probe_marker)

    if browser_fetcher is not None:
        ctrl_net = list(browser_fetcher(control_url))
        probe_net = list(browser_fetcher(probe_url))
    elif control_records is not None and probe_records is not None:
        ctrl_net = list(control_records)
        probe_net = list(probe_records)
    else:
        raise WebComplianceError(
            "audit_client_path_resolution requires either browser_fetcher or "
            "both control_records and probe_records"
        )

    def _collect_paths(records: Sequence[Mapping[str, Any]], token: str) -> list[dict[str, str]]:
        out: list[dict[str, str]] = []
        for rec in records:
            rurl = str(rec.get("url") or "")
            if not rurl:
                continue
            norm = _normalize_url_path(rurl)
            if token in norm or token in rurl:
                out.append({
                    "method": str(rec.get("method") or "GET").upper(),
                    "raw_url": str(redact_value(rurl)),
                    "normalized_path": norm,
                    "within_prefix": str(norm.startswith(clean_prefix)),
                })
        return out

    ctrl_hits = _collect_paths(ctrl_net, control_marker)
    probe_hits = _collect_paths(probe_net, "lasrpathcheck")
    escaped = [
        hit for hit in probe_hits
        if not hit["normalized_path"].startswith(clean_prefix)
    ]

    findings: list[dict[str, str]] = []
    label_target = param_name or (tpl or "path_slot")
    if ctrl_hits and escaped:
        findings.append({
            "severity": "high",
            "check": "client_side_path_prefix_escape",
            "detail": (
                f"CSPT ({resolved_mode}) input {label_target!r} caused outgoing client request "
                f"to resolve outside expected prefix {clean_prefix!r}: {escaped[0]['normalized_path']!r}"
            ),
        })
    elif escaped:
        findings.append({
            "severity": "medium",
            "check": "client_side_path_prefix_escape_unbaselined",
            "detail": (
                f"CSPT ({resolved_mode}) input {label_target!r} resolved to {escaped[0]['normalized_path']!r} "
                f"outside {clean_prefix!r} (baseline marker did not match prefix)"
            ),
        })

    return {
        "mode": "cspt",
        "injection_mode": resolved_mode,
        "base_url": str(redact_value(base_url)),
        "control_url": str(redact_value(control_url)),
        "probe_url": str(redact_value(probe_url)),
        "param_name": param_name,
        "expected_api_prefix": clean_prefix,
        "control_matches": ctrl_hits,
        "probe_matches": probe_hits,
        "escaped_requests": escaped,
        "findings": findings,
        "finding_count": len(findings),
    }


def _parse_cli_headers(raw_headers: Sequence[str] | None) -> dict[str, str]:
    parsed: dict[str, str] = {}
    for item in raw_headers or ():
        text = str(item)
        if ":" not in text:
            raise WebComplianceError(f"invalid --header (expected 'Name: Value'): {text!r}")
        name, _, value = text.partition(":")
        parsed[name.strip()] = value.strip()
    return parsed


def add_compliance_audit_parser(sub: argparse._SubParsersAction[Any]) -> None:
    """Register ``lasr compliance-audit`` CLI subcommand."""
    p = sub.add_parser(
        "compliance-audit",
        help="run OWASP CSRF enforcement or SPA client-side path resolution compliance checks",
    )
    p.add_argument("--mode", choices=["csrf", "cspt"], default="csrf")
    p.add_argument("--url", required=True, help="in-scope target endpoint or SPA URL")
    p.add_argument("--method", default="POST", help="HTTP method for csrf mode")
    p.add_argument("--header", action="append", default=[], help="request header 'Name: Value'")
    p.add_argument("--json-body", default=None, help="JSON body string for csrf mode")
    p.add_argument("--body", default=None, help="raw/form body string for csrf mode")
    p.add_argument("--csrf-header", default="", help="CSRF header name to test omission/swap")
    p.add_argument("--csrf-field", default="", help="CSRF body field name to test omission/swap")
    p.add_argument("--actor-b-csrf", default="", help="secondary session CSRF token for binding check")
    p.add_argument("--param", default="", help="SPA URL query parameter name for cspt mode")
    p.add_argument("--expected-prefix", default="", help="expected API path prefix for cspt mode")
    p.add_argument("--control-log", default=None, help="JSON file of control network records (cspt)")
    p.add_argument("--probe-log", default=None, help="JSON file of probe network records (cspt)")
    p.add_argument("--scope", action="append", default=[], help="scope entry (repeatable)")
    p.add_argument("--allow-private", action="store_true", help="allow loopback targets")
    p.add_argument("--timeout", type=float, default=10.0)
    p.add_argument("--json", action="store_true", dest="as_json")


def cmd_compliance_audit(args: argparse.Namespace) -> None:
    if args.mode == "cspt":
        from pathlib import Path
        if not (args.control_log and args.probe_log):
            raise WebComplianceError(
                "CLI cspt mode requires --control-log and --probe-log JSON files"
            )
        ctrl = json.loads(Path(args.control_log).read_text(encoding="utf-8"))
        prb = json.loads(Path(args.probe_log).read_text(encoding="utf-8"))
        report = audit_client_path_resolution(
            base_url=str(args.url),
            param_name=str(args.param),
            expected_api_prefix=str(args.expected_prefix),
            control_records=ctrl,
            probe_records=prb,
        )
    else:
        scope = list(args.scope or ())
        if not scope:
            parts = urllib.parse.urlsplit(str(args.url))
            if parts.scheme and parts.netloc:
                scope = [f"{parts.scheme}://{parts.netloc}"]
        jbody = json.loads(args.json_body) if args.json_body else None
        report = audit_csrf_enforcement(
            url=str(args.url),
            method=str(args.method),
            run_scope=scope,
            headers=_parse_cli_headers(args.header),
            json_body=jbody,
            body=args.body,
            csrf_header=str(args.csrf_header or ""),
            csrf_field=str(args.csrf_field or ""),
            actor_b_csrf_token=str(args.actor_b_csrf or ""),
            network_guard=NetworkGuard(allow_private=bool(args.allow_private)),
            timeout=float(args.timeout),
        )
    if args.as_json:
        print(json.dumps(report, indent=2, sort_keys=True))
        return
    print(
        f"compliance-audit ({report['mode']}): "
        f"{report['finding_count']} finding(s)"
    )
    for item in report["findings"]:
        print(f"  [{item['severity']}] {item['check']}: {item['detail']}")
