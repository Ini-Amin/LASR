"""Safe write-and-restore cross-actor access-control verifier.

Proves unauthorized cross-account data modification deterministically while
leaving the owner's resource clean:
1. Snapshot the owner's current field value (``GET read_url`` as owner).
2. Attempt a benign marker write as the secondary actor (``write_url``).
3. Re-read as the owner to prove persistence of the secondary actor's value.
4. Always restore the original value as the owner in a ``finally`` block and
   confirm the resource returned to its original state.
"""
from __future__ import annotations

import argparse
import copy
import http.cookiejar
import json
import secrets
import sys
from typing import Any, Callable

from .harness_observation import (
    ObservationError,
    ObservationScopeError,
    perform_observation,
    validate_headers,
)
from .kill_switch import KillSwitchActive, assert_not_killed
from .network_guard import NetworkGuard
from .taxonomy import classify_finding


class WriteRestoreError(ValueError):
    """Validation or execution failure in write-and-restore verification."""


def _parse_json_body(body: str | None) -> Any:
    if not isinstance(body, str) or not body.strip():
        return None
    try:
        return json.loads(body)
    except (ValueError, TypeError):
        return None


def _get_dot_path(obj: Any, path: str) -> tuple[bool, Any]:
    cur = obj
    for part in [p for p in str(path or "").split(".") if p]:
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        elif isinstance(cur, list) and part.isdigit():
            idx = int(part)
            if 0 <= idx < len(cur):
                cur = cur[idx]
            else:
                return False, None
        else:
            return False, None
    return True, cur


def _set_dot_path(base: dict[str, Any], path: str, value: Any) -> dict[str, Any]:
    out = copy.deepcopy(base)
    parts = [p for p in str(path or "").split(".") if p]
    if not parts:
        return out
    cur: Any = out
    for part in parts[:-1]:
        nxt = cur.get(part)
        if not isinstance(nxt, dict):
            nxt = {}
            cur[part] = nxt
        cur = nxt
    cur[parts[-1]] = value
    return out


def _build_write_payload(
    *,
    field_path: str,
    value: Any,
    body_template: dict[str, Any] | str | None,
) -> tuple[str | None, Any]:
    if isinstance(body_template, dict):
        rendered = _replace_placeholder(copy.deepcopy(body_template), value)
        if rendered == body_template:
            rendered = _set_dot_path(rendered, field_path, value)
        return None, rendered
    if isinstance(body_template, str) and body_template.strip():
        if "{{value}}" in body_template:
            return body_template.replace("{{value}}", str(value)), None
        parsed = _parse_json_body(body_template)
        if isinstance(parsed, dict):
            return None, _set_dot_path(parsed, field_path, value)
        return body_template, None
    return None, _set_dot_path({}, field_path, value)


def _replace_placeholder(obj: Any, value: Any) -> Any:
    if isinstance(obj, str):
        if obj == "{{value}}":
            return value
        if "{{value}}" in obj:
            return obj.replace("{{value}}", str(value))
        return obj
    if isinstance(obj, dict):
        return {k: _replace_placeholder(v, value) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_replace_placeholder(item, value) for item in obj]
    return obj


def verify_write_restore(
    *,
    read_url: str,
    write_url: str,
    field_path: str,
    owner_headers: dict[str, str] | None = None,
    attacker_headers: dict[str, str] | None = None,
    owner_cookie_jar: http.cookiejar.CookieJar | None = None,
    attacker_cookie_jar: http.cookiejar.CookieJar | None = None,
    owner_label: str = "owner",
    attacker_label: str = "actor_b",
    write_method: str = "PATCH",
    restore_method: str | None = None,
    body_template: dict[str, Any] | str | None = None,
    probe_value: str | None = None,
    run_scope: list[str],
    intent_scope: list[str] | None = None,
    parse_scope_entry: Callable[[str], dict[str, Any]] | None = None,
    normalize_scope_path: Callable[[str], str] | None = None,
    network_guard: NetworkGuard | None = None,
    include_lasr_headers: bool = True,
    tls_impersonate: str | None = None,
    proxy_url: str | None = None,
    timeout: float = 10.0,
    max_bytes: int = 65536,
) -> dict[str, Any]:
    """Run a deterministic cross-actor write-and-restore verification."""
    assert_not_killed("verify_write_restore")
    if parse_scope_entry is None or normalize_scope_path is None:
        from .harness import _normalize_scope_path, _parse_scope_entry
        parse_scope_entry = parse_scope_entry or _parse_scope_entry
        normalize_scope_path = normalize_scope_path or _normalize_scope_path

    clean_read_url = str(read_url or "").strip()
    clean_write_url = str(write_url or "").strip()
    clean_field = str(field_path or "").strip()
    if not clean_read_url or not clean_write_url or not clean_field:
        raise WriteRestoreError("read_url, write_url, and field_path are required")
    w_method = str(write_method or "PATCH").strip().upper()
    r_method = str(restore_method or w_method).strip().upper()
    if w_method not in {"POST", "PUT", "PATCH"} or r_method not in {"POST", "PUT", "PATCH"}:
        raise WriteRestoreError("write_method and restore_method must be POST, PUT, or PATCH")

    o_hdrs = validate_headers(owner_headers)
    a_hdrs = validate_headers(attacker_headers)
    i_scope = list(intent_scope if intent_scope is not None else run_scope)
    guard = network_guard or NetworkGuard()
    marker = str(probe_value or "").strip() or f"lasr-wr-{secrets.token_hex(4)}"

    def _obs(
        *,
        method: str,
        url: str,
        headers: dict[str, str],
        cookie_jar: http.cookiejar.CookieJar | None,
        label: str,
        raw_body: str | None = None,
        json_body: Any = None,
    ) -> dict[str, Any]:
        assert_not_killed("verify_write_restore")
        return perform_observation(
            method=method,
            url=url,
            headers=headers,
            timeout=float(timeout),
            max_bytes=int(max_bytes),
            run_scope=run_scope,
            intent_scope=i_scope,
            parse_scope_entry=parse_scope_entry,
            normalize_scope_path=normalize_scope_path,
            network_guard=guard,
            body=raw_body,
            json_body=json_body,
            cookie_jar=cookie_jar,
            identity_label=label,
            follow_redirects=False,
            include_lasr_headers=include_lasr_headers,
            retries=0,
            proxy_url=proxy_url,
            tls_impersonate=tls_impersonate,
        )

    # Step 1: Owner baseline snapshot
    before_obs = _obs(
        method="GET", url=clean_read_url, headers=o_hdrs,
        cookie_jar=owner_cookie_jar, label=owner_label,
    )
    before_json = _parse_json_body(before_obs.get("body"))
    found_before, original_value = _get_dot_path(before_json, clean_field)
    if not found_before:
        raise WriteRestoreError(
            f"owner baseline GET {clean_read_url} (status={before_obs.get('status')}) "
            f"did not contain JSON field_path {clean_field!r}"
        )
    if str(original_value) == marker:
        marker = f"{marker}-{secrets.token_hex(2)}"

    mutation_obs: dict[str, Any] | None = None
    verify_obs: dict[str, Any] | None = None
    restore_obs: dict[str, Any] | None = None
    restore_verify_obs: dict[str, Any] | None = None
    confirmed = False
    restored = True
    after_value: Any = original_value
    restore_error = ""

    raw_mut, json_mut = _build_write_payload(
        field_path=clean_field, value=marker, body_template=body_template)
    raw_rest, json_rest = _build_write_payload(
        field_path=clean_field, value=original_value, body_template=body_template)

    try:
        # Step 2: Cross-actor write attempt (Actor B)
        mutation_obs = _obs(
            method=w_method, url=clean_write_url, headers=a_hdrs,
            cookie_jar=attacker_cookie_jar, label=attacker_label,
            raw_body=raw_mut, json_body=json_mut,
        )
        # Step 3: Owner persistence verification
        verify_obs = _obs(
            method="GET", url=clean_read_url, headers=o_hdrs,
            cookie_jar=owner_cookie_jar, label=owner_label,
        )
        verify_json = _parse_json_body(verify_obs.get("body"))
        found_after, after_value = _get_dot_path(verify_json, clean_field)
        if found_after and after_value == marker and after_value != original_value:
            confirmed = True
    finally:
        # Step 4: Guaranteed owner restore whenever a write occurred or may have succeeded
        should_restore = confirmed or (
            mutation_obs is not None
            and 200 <= int(mutation_obs.get("status") or 0) < 300
        )
        if should_restore:
            restored = False
            try:
                restore_obs = _obs(
                    method=r_method, url=clean_write_url, headers=o_hdrs,
                    cookie_jar=owner_cookie_jar, label=owner_label,
                    raw_body=raw_rest, json_body=json_rest,
                )
                restore_verify_obs = _obs(
                    method="GET", url=clean_read_url, headers=o_hdrs,
                    cookie_jar=owner_cookie_jar, label=owner_label,
                )
                rv_json = _parse_json_body(restore_verify_obs.get("body"))
                rv_found, rv_val = _get_dot_path(rv_json, clean_field)
                restored = bool(rv_found and rv_val == original_value)
            except (ObservationError, ObservationScopeError, KillSwitchActive, Exception) as exc:
                restore_error = f"{type(exc).__name__}: {exc}"[:300]
                restored = False

    taxonomy = classify_finding({
        "title": "Cross-actor unauthorized write (IDOR/BOLA)",
        "description": f"Actor {attacker_label} modified {clean_field} on {clean_write_url}",
        "category": "idor",
    })
    findings: list[dict[str, Any]] = []
    if confirmed:
        findings.append({
            "check": "cross_actor_write_idor",
            "severity": "high",
            "confirmed": True,
            "summary": (
                f"Actor {attacker_label!r} modified owner field {clean_field!r} "
                f"via {w_method} {clean_write_url}; persistence confirmed on owner GET "
                f"and original value restored={restored}"
            ),
            "field_path": clean_field,
            "probe_value": marker,
            "restored": restored,
            "owasp": taxonomy["owasp"],
            "cwe": taxonomy["cwe"],
            "wstg": taxonomy["wstg"],
        })

    return {
        "confirmed": confirmed,
        "restored": restored,
        "restore_error": restore_error or None,
        "read_url": clean_read_url,
        "write_url": clean_write_url,
        "write_method": w_method,
        "field_path": clean_field,
        "probe_value": marker,
        "original_value_preview": str(original_value)[:120],
        "after_value_preview": str(after_value)[:120],
        "owner_label": owner_label,
        "attacker_label": attacker_label,
        "statuses": {
            "before_read": before_obs.get("status"),
            "attacker_write": mutation_obs.get("status") if mutation_obs else None,
            "after_read": verify_obs.get("status") if verify_obs else None,
            "owner_restore": restore_obs.get("status") if restore_obs else None,
            "restore_verify": restore_verify_obs.get("status") if restore_verify_obs else None,
        },
        "observations": {
            "before_read": before_obs,
            "attacker_write": mutation_obs,
            "after_read": verify_obs,
            "owner_restore": restore_obs,
            "restore_verify": restore_verify_obs,
        },
        "finding_count": len(findings),
        "findings": findings,
    }


def _parse_kv_headers(items: list[str] | None) -> dict[str, str]:
    out: dict[str, str] = {}
    for raw in items or []:
        if ":" not in raw:
            raise WriteRestoreError(f"invalid header {raw!r}; expected 'Name: Value'")
        k, _, v = raw.partition(":")
        out[k.strip()] = v.strip()
    return out


def add_write_restore_subcommand(sub: argparse._SubParsersAction[Any]) -> None:
    p = sub.add_parser(
        "write-restore-check",
        help="verify cross-actor write IDOR safely by mutating a benign field and restoring it",
    )
    p.add_argument("--read-url", required=True, help="owner GET endpoint returning JSON")
    p.add_argument("--write-url", required=True, help="mutation endpoint (PUT/PATCH/POST)")
    p.add_argument("--field", required=True, help="JSON dot-path to benign field (e.g. profile.bio)")
    p.add_argument("--method", default="PATCH", choices=["POST", "PUT", "PATCH"])
    p.add_argument("--owner-header", action="append", default=[], help="owner header 'Name: Value'")
    p.add_argument("--attacker-header", action="append", default=[], help="attacker header 'Name: Value'")
    p.add_argument("--body-template", default=None, help="optional JSON body template with {{value}}")
    p.add_argument("--probe-value", default=None)
    p.add_argument("--scope", action="append", default=[])
    p.add_argument("--allow-private", action="store_true")
    p.add_argument("--timeout", type=float, default=10.0)
    p.add_argument("--json", action="store_true")


def cmd_write_restore(args: argparse.Namespace) -> None:
    try:
        o_hdrs = _parse_kv_headers(args.owner_header)
        a_hdrs = _parse_kv_headers(args.attacker_header)
        scope = list(args.scope or [])
        if not scope:
            scope = [args.read_url, args.write_url]
        tmpl: Any = args.body_template
        if isinstance(tmpl, str) and tmpl.strip().startswith("{"):
            try:
                tmpl = json.loads(tmpl)
            except ValueError:
                pass
        report = verify_write_restore(
            read_url=args.read_url,
            write_url=args.write_url,
            field_path=args.field,
            owner_headers=o_hdrs,
            attacker_headers=a_hdrs,
            write_method=args.method,
            body_template=tmpl,
            probe_value=args.probe_value,
            run_scope=scope,
            network_guard=NetworkGuard(allow_private=bool(args.allow_private)),
            timeout=float(args.timeout),
        )
    except (WriteRestoreError, ObservationError, ObservationScopeError, KillSwitchActive) as exc:
        print(f"lasr write-restore-check: {exc}", file=sys.stderr)
        raise SystemExit(2) from exc
    if args.json:
        summary = {k: v for k, v in report.items() if k != "observations"}
        print(json.dumps(summary, indent=2, sort_keys=True))
        return
    verdict = "CONFIRMED" if report["confirmed"] else "NOT CONFIRMED"
    print(
        f"write-restore-check: {verdict} "
        f"(field={report['field_path']}, restored={report['restored']}, "
        f"statuses={report['statuses']})"
    )
