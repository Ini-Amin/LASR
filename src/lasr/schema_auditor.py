"""OpenAPI 3.x / Swagger 2.0 schema auditor, coverage-gap diff, and recipe generator.

Pure Python standard library analyzer that:
1. Parses OpenAPI 3.x or Swagger 2.0 JSON specifications (offline or fetched via
   ``perform_observation`` inside frozen scope).
2. Compares documented operations against LASR's ``measured_coverage`` to flag
   untested documented endpoints (coverage gaps), undocumented shadow endpoints
   observed in traffic, and mutating operations without declared security schemes.
3. Generates bounded declarative ``probe_recipe`` templates ready for
   ``run_probe_recipe`` or ``lasr probe-recipe``.
"""
from __future__ import annotations

import argparse
import json
import re
import urllib.parse
from pathlib import Path
from typing import Any, Mapping, Sequence

from .harness_observation import ALLOWED_METHODS, perform_observation
from .network_guard import NetworkGuard
from .probe_recipe import MAX_RECIPE_STEPS
from .secret_hygiene import redact_value
from .store import EventStore

_PATH_PARAM_RE = re.compile(r"\{([^{}]+)\}")
_MUTATING_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})


class SchemaAuditError(ValueError):
    """Validation or parsing error in OpenAPI/Swagger schema auditing."""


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


def _sample_from_schema(
    schema: Any,
    root: Mapping[str, Any],
    *,
    depth: int = 0,
) -> Any:
    if depth > 4 or not isinstance(schema, Mapping):
        return "sample"
    ref = schema.get("$ref")
    if isinstance(ref, str) and ref.startswith("#/"):
        cur: Any = root
        for part in ref[2:].split("/"):
            part_unesc = part.replace("~1", "/").replace("~0", "~")
            if isinstance(cur, Mapping) and part_unesc in cur:
                cur = cur[part_unesc]
            else:
                cur = None
                break
        if isinstance(cur, Mapping):
            return _sample_from_schema(cur, root, depth=depth + 1)
    if "example" in schema:
        return schema["example"]
    if isinstance(schema.get("enum"), list) and schema["enum"]:
        return schema["enum"][0]
    stype = str(schema.get("type") or "").lower()
    if not stype and isinstance(schema.get("properties"), Mapping):
        stype = "object"
    if stype == "object":
        props = schema.get("properties")
        if not isinstance(props, Mapping):
            return {}
        return {
            str(k): _sample_from_schema(v, root, depth=depth + 1)
            for k, v in list(props.items())[:24]
        }
    if stype == "array":
        return [_sample_from_schema(schema.get("items"), root, depth=depth + 1)]
    if stype == "integer":
        return 1
    if stype == "number":
        return 1.0
    if stype == "boolean":
        return True
    fmt = str(schema.get("format") or "").lower()
    if fmt == "email":
        return "audit@example.invalid"
    if fmt == "uuid":
        return "00000000-0000-4000-8000-000000000001"
    if fmt in {"date", "date-time"}:
        return "2026-01-01T00:00:00Z"
    return "sample"


def _extract_base_url(doc: Mapping[str, Any], override: str = "") -> str:
    if override.strip():
        return override.strip().rstrip("/")
    servers = doc.get("servers")
    if isinstance(servers, list):
        for entry in servers:
            if isinstance(entry, Mapping) and entry.get("url"):
                raw = str(entry["url"]).strip().rstrip("/")
                if raw.startswith(("http://", "https://")):
                    return raw
    host = str(doc.get("host") or "").strip()
    if host:
        schemes = doc.get("schemes")
        scheme = "https"
        if isinstance(schemes, list) and schemes:
            scheme = str(schemes[0] or "https").lower()
        base_path = str(doc.get("basePath") or "").strip().rstrip("/")
        return f"{scheme}://{host}{base_path}"
    return ""


def _path_template_to_regex(template: str) -> str:
    clean = "/" + str(template or "/").lstrip("/")
    if len(clean) > 1:
        clean = clean.rstrip("/")
    parts: list[str] = []
    pos = 0
    for match in _PATH_PARAM_RE.finditer(clean):
        parts.append(re.escape(clean[pos:match.start()]))
        parts.append("[^/]+")
        pos = match.end()
    parts.append(re.escape(clean[pos:]))
    return "^" + "".join(parts) + "/?$"


def parse_openapi_spec(
    spec: str | Path | Mapping[str, Any],
    *,
    base_url: str = "",
) -> dict[str, Any]:
    """Parse an OpenAPI 3.x or Swagger 2.0 JSON spec into normalized operations."""
    if isinstance(spec, Mapping):
        doc = dict(spec)
    else:
        raw_text = (
            spec.read_text(encoding="utf-8")
            if isinstance(spec, Path)
            else (
                Path(spec).read_text(encoding="utf-8")
                if not str(spec).lstrip().startswith("{")
                else str(spec)
            )
        )
        try:
            parsed = json.loads(raw_text)
        except json.JSONDecodeError as exc:
            raise SchemaAuditError(f"invalid OpenAPI/Swagger JSON: {exc}") from exc
        if not isinstance(parsed, Mapping):
            raise SchemaAuditError("OpenAPI/Swagger document must be a JSON object")
        doc = dict(parsed)

    version = str(doc.get("openapi") or doc.get("swagger") or "").strip()
    paths = doc.get("paths")
    if not isinstance(paths, Mapping):
        raise SchemaAuditError("OpenAPI/Swagger spec missing 'paths' object")

    resolved_base = _extract_base_url(doc, override=base_url)
    root_security = doc.get("security")
    global_schemes: list[str] = []
    if isinstance(root_security, list):
        for item in root_security:
            if isinstance(item, Mapping):
                global_schemes.extend(str(k) for k in item)

    operations: list[dict[str, Any]] = []
    for raw_path, path_item in paths.items():
        if not isinstance(path_item, Mapping):
            continue
        norm_path = "/" + str(raw_path).lstrip("/")
        shared_params = path_item.get("parameters")
        shared_param_list = shared_params if isinstance(shared_params, list) else []

        for raw_method, op in path_item.items():
            method = str(raw_method).upper()
            if method not in ALLOWED_METHODS or not isinstance(op, Mapping):
                continue

            params = list(shared_param_list)
            if isinstance(op.get("parameters"), list):
                params.extend(op["parameters"])

            query_params: list[str] = []
            path_params: list[str] = []
            header_params: list[str] = []
            swagger_body_schema: Any = None
            for p in params:
                if not isinstance(p, Mapping):
                    continue
                pname = str(p.get("name") or "").strip()
                ploc = str(p.get("in") or "").lower()
                if ploc == "query" and pname and pname not in query_params:
                    query_params.append(pname)
                elif ploc == "path" and pname and pname not in path_params:
                    path_params.append(pname)
                elif ploc == "header" and pname and pname not in header_params:
                    header_params.append(pname)
                elif ploc == "body" and p.get("schema") is not None:
                    swagger_body_schema = p["schema"]

            for pname in _PATH_PARAM_RE.findall(norm_path):
                if pname not in path_params:
                    path_params.append(pname)

            has_body = False
            sample_body: Any = None
            req_body = op.get("requestBody")
            if isinstance(req_body, Mapping):
                content = req_body.get("content")
                if isinstance(content, Mapping):
                    json_ct = content.get("application/json")
                    if isinstance(json_ct, Mapping) and json_ct.get("schema") is not None:
                        has_body = True
                        sample_body = _sample_from_schema(json_ct["schema"], doc)
            elif swagger_body_schema is not None:
                has_body = True
                sample_body = _sample_from_schema(swagger_body_schema, doc)

            op_sec = op.get("security")
            if isinstance(op_sec, list):
                op_schemes = [
                    str(k)
                    for item in op_sec
                    if isinstance(item, Mapping)
                    for k in item
                ]
            else:
                op_schemes = list(global_schemes)

            full_url = (
                f"{resolved_base}{norm_path}" if resolved_base else norm_path
            )
            operations.append({
                "operation_id": str(op.get("operationId") or f"{method.lower()}_{norm_path}"),
                "method": method,
                "path": norm_path,
                "path_regex": _path_template_to_regex(norm_path),
                "full_url": full_url,
                "tags": [str(t) for t in (op.get("tags") or ()) if str(t).strip()],
                "requires_auth": bool(op_schemes),
                "security_schemes": sorted(set(op_schemes)),
                "query_params": sorted(query_params),
                "path_params": sorted(path_params),
                "header_params": sorted(header_params),
                "has_body": has_body,
                "sample_json_body": sample_body,
            })

    raw_info = doc.get("info")
    info: Mapping[str, Any] = raw_info if isinstance(raw_info, Mapping) else {}
    server_hosts_set: set[str] = set()
    if resolved_base:
        bh = (urllib.parse.urlsplit(resolved_base).netloc or "").lower().strip()
        if bh:
            server_hosts_set.add(bh)
    for srv in doc.get("servers") or ():
        if isinstance(srv, Mapping) and srv.get("url"):
            s_url = str(srv["url"]).strip()
            if "://" in s_url:
                sh = (urllib.parse.urlsplit(s_url).netloc or "").lower().strip()
                if sh and "{" not in sh:
                    server_hosts_set.add(sh)
    if doc.get("host"):
        sh = str(doc["host"]).lower().strip()
        if sh:
            server_hosts_set.add(sh)
    return {
        "spec_version": version or "unknown",
        "title": str(info.get("title") or ""),
        "base_url": resolved_base,
        "server_hosts": sorted(server_hosts_set),
        "operation_count": len(operations),
        "operations": operations,
    }


def diff_spec_vs_coverage(
    parsed_spec: Mapping[str, Any],
    measured_coverage: Sequence[Mapping[str, Any]],
    *,
    allowed_hosts: Sequence[str] | None = None,
) -> dict[str, Any]:
    """Compare documented OpenAPI operations against observed LASR coverage.

    Restricts shadow-endpoint detection to hosts declared in the spec's
    ``servers`` / ``base_url`` (or ``allowed_hosts``) so cross-host traffic
    recorded in the same run is not falsely counted as shadow endpoints.
    """
    ops = list(parsed_spec.get("operations") or ())
    compiled = [
        (op, re.compile(str(op["path_regex"])))
        for op in ops
        if isinstance(op, Mapping) and op.get("path_regex")
    ]
    spec_hosts: set[str] = set()
    for h in (allowed_hosts if allowed_hosts is not None else (parsed_spec.get("server_hosts") or ())):
        norm_h = str(h or "").lower().strip()
        if norm_h:
            spec_hosts.add(norm_h)
            # Also accept bare hostname without default port
            if ":" in norm_h:
                spec_hosts.add(norm_h.split(":", 1)[0])
    if not spec_hosts and parsed_spec.get("base_url"):
        bh = (urllib.parse.urlsplit(str(parsed_spec["base_url"])).netloc or "").lower().strip()
        if bh:
            spec_hosts.add(bh)
            if ":" in bh:
                spec_hosts.add(bh.split(":", 1)[0])

    covered_indices: set[int] = set()
    shadow_endpoints: list[dict[str, Any]] = []
    seen_shadow: set[tuple[str, str, str]] = set()
    ignored_cross_host_count = 0

    def _host_matches_spec(obs_h: str) -> bool:
        if not spec_hosts or not obs_h:
            return True
        bare = obs_h.split(":", 1)[0] if ":" in obs_h else obs_h
        return obs_h in spec_hosts or bare in spec_hosts

    any_on_spec_host = any(
        isinstance(e, Mapping)
        and bool(str(e.get("host") or "").strip())
        and _host_matches_spec(str(e.get("host") or "").lower().strip())
        for e in measured_coverage
    )
    mirror_fallback = bool(
        spec_hosts and allowed_hosts is None and not any_on_spec_host
    )

    for entry in measured_coverage:
        if not isinstance(entry, Mapping):
            continue
        obs_method = str(entry.get("method") or "GET").upper()
        obs_host = str(entry.get("host") or "").lower().strip()
        host_ok = _host_matches_spec(obs_host)
        if not host_ok and not mirror_fallback:
            ignored_cross_host_count += 1
            continue
        obs_path = "/" + str(entry.get("path") or "/").lstrip("/")
        obs_path_no_q = obs_path.split("?", 1)[0]
        matched = False
        for idx, (op, regex) in enumerate(compiled):
            if str(op.get("method") or "").upper() == obs_method and regex.match(obs_path_no_q):
                covered_indices.add(idx)
                matched = True
        if not matched:
            if not host_ok:
                ignored_cross_host_count += 1
                continue
            skey = (obs_method, obs_host, obs_path_no_q)
            if skey not in seen_shadow:
                seen_shadow.add(skey)
                shadow_endpoints.append({
                    "method": obs_method,
                    "host": obs_host,
                    "path": obs_path_no_q,
                    "http_status": entry.get("http_status"),
                    "intent_id": entry.get("intent_id"),
                })

    uncovered = [
        {
            "operation_id": op["operation_id"],
            "method": op["method"],
            "path": op["path"],
            "requires_auth": op["requires_auth"],
            "tags": op["tags"],
        }
        for idx, (op, _rx) in enumerate(compiled)
        if idx not in covered_indices
    ]
    unauth_mutating = [
        {
            "operation_id": op["operation_id"],
            "method": op["method"],
            "path": op["path"],
            "tags": op["tags"],
        }
        for op, _rx in compiled
        if str(op.get("method") or "").upper() in _MUTATING_METHODS
        and not op.get("requires_auth")
    ]
    doc_count = len(compiled)
    cov_count = len(covered_indices)
    pct = round((cov_count / doc_count) * 100.0, 2) if doc_count else 0.0
    return {
        "documented_count": doc_count,
        "covered_count": cov_count,
        "coverage_pct": pct,
        "uncovered_count": len(uncovered),
        "uncovered_operations": uncovered,
        "shadow_endpoint_count": len(shadow_endpoints),
        "shadow_endpoints": shadow_endpoints,
        "spec_hosts": sorted(spec_hosts),
        "ignored_cross_host_count": ignored_cross_host_count,
        "unauthenticated_mutating_count": len(unauth_mutating),
        "unauthenticated_mutating_ops": unauth_mutating,
    }


def generate_probe_recipes(
    parsed_spec: Mapping[str, Any],
    *,
    base_url: str = "",
    max_steps: int = MAX_RECIPE_STEPS,
    methods: Sequence[str] | None = None,
    session_id: str | None = None,
) -> dict[str, Any]:
    """Build bounded declarative probe_recipe batches from OpenAPI operations."""
    step_cap = max(1, min(int(max_steps), MAX_RECIPE_STEPS))
    effective_base = (
        base_url.strip().rstrip("/")
        or str(parsed_spec.get("base_url") or "").strip().rstrip("/")
    )
    allowed_methods = (
        {str(m).upper() for m in methods} if methods else None
    )
    ops = [
        op for op in (parsed_spec.get("operations") or ())
        if isinstance(op, Mapping)
        and (allowed_methods is None or str(op.get("method") or "").upper() in allowed_methods)
    ]

    batches: list[dict[str, Any]] = []
    for start in range(0, len(ops), step_cap):
        chunk = ops[start:start + step_cap]
        initial_vars: dict[str, str] = {}
        steps: list[dict[str, Any]] = []
        used_names: set[str] = set()
        for idx, op in enumerate(chunk):
            method = str(op["method"]).upper()
            raw_path = str(op["path"])
            rendered_path = raw_path
            for pname in op.get("path_params") or ():
                clean_var = re.sub(r"[^A-Za-z0-9_]", "_", str(pname)) or "param"
                if clean_var[0].isdigit():
                    clean_var = f"p_{clean_var}"
                initial_vars.setdefault(clean_var, "1")
                rendered_path = rendered_path.replace(
                    "{" + str(pname) + "}",
                    "{{" + clean_var + "}}",
                )
            query_params = list(op.get("query_params") or ())
            query_suffix = ""
            if query_params:
                pairs: list[str] = []
                for qp in query_params[:6]:
                    qvar = re.sub(r"[^A-Za-z0-9_]", "_", str(qp)) or "q"
                    if qvar[0].isdigit():
                        qvar = f"q_{qvar}"
                    initial_vars.setdefault(qvar, "sample")
                    pairs.append(f"{urllib.parse.quote(str(qp))}={{{{{qvar}}}}}")
                query_suffix = "?" + "&".join(pairs)

            url = (
                f"{effective_base}{rendered_path}{query_suffix}"
                if effective_base else f"{rendered_path}{query_suffix}"
            )
            base_name = re.sub(
                r"[^A-Za-z0-9_]", "_", str(op.get("operation_id") or f"op_{idx + 1}")
            ).strip("_") or f"op_{idx + 1}"
            step_name = base_name
            suffix = 2
            while step_name in used_names:
                step_name = f"{base_name}_{suffix}"
                suffix += 1
            used_names.add(step_name)

            step_obj: dict[str, Any] = {
                "name": step_name,
                "method": method,
                "url": url,
            }
            if session_id:
                step_obj["session_id"] = session_id
            if op.get("has_body") and op.get("sample_json_body") is not None:
                step_obj["json_body"] = op["sample_json_body"]
            steps.append(step_obj)

        batches.append({
            "batch_index": len(batches) + 1,
            "step_count": len(steps),
            "initial_vars": initial_vars,
            "steps": steps,
        })

    return {
        "batch_count": len(batches),
        "total_steps": sum(b["step_count"] for b in batches),
        "batches": batches,
    }


def audit_openapi_spec(
    *,
    spec: str | Path | Mapping[str, Any] | None = None,
    url: str | None = None,
    run_scope: Sequence[str] = (),
    intent_scope: Sequence[str] | None = None,
    headers: Mapping[str, str] | None = None,
    measured_coverage: Sequence[Mapping[str, Any]] = (),
    base_url: str = "",
    generate_recipes: bool = True,
    max_recipe_steps: int = MAX_RECIPE_STEPS,
    session_id: str | None = None,
    parse_scope_entry: Any = None,
    normalize_scope_path: Any = None,
    network_guard: NetworkGuard | None = None,
    timeout: float = 10.0,
) -> dict[str, Any]:
    """Parse an OpenAPI/Swagger spec, diff against measured coverage, and emit recipes."""
    if spec is not None and url is not None:
        raise SchemaAuditError("provide either spec or url, not both")
    if spec is None and not url:
        raise SchemaAuditError("audit_openapi_spec requires either spec or url")

    fetched_meta: dict[str, Any] = {}
    effective_base = base_url
    spec_input: str | Path | Mapping[str, Any]
    if url is not None:
        p_entry, n_path = _resolve_scope_helpers(parse_scope_entry, normalize_scope_path)
        r_scope = list(run_scope)
        i_scope = list(intent_scope) if intent_scope is not None else r_scope
        obs = perform_observation(
            method="GET",
            url=url,
            headers={str(k): str(v) for k, v in (headers or {}).items()},
            run_scope=r_scope,
            intent_scope=i_scope,
            parse_scope_entry=p_entry,
            normalize_scope_path=n_path,
            network_guard=network_guard,
            timeout=timeout,
            max_bytes=524_288,
        )
        spec_input = str(obs.get("body") or "")
        final_url = str(obs.get("final_url") or url)
        if not effective_base:
            parts = urllib.parse.urlsplit(final_url)
            if parts.scheme and parts.netloc:
                effective_base = f"{parts.scheme}://{parts.netloc}"
        fetched_meta = {
            "url": final_url,
            "status": int(obs.get("status") or 0),
            "body_sha256": str(obs.get("body_sha256") or ""),
        }
    else:
        assert spec is not None
        spec_input = spec

    parsed = parse_openapi_spec(spec_input, base_url=effective_base)
    coverage_diff = diff_spec_vs_coverage(parsed, measured_coverage)
    recipes = (
        generate_probe_recipes(
            parsed,
            base_url=effective_base,
            max_steps=max_recipe_steps,
            session_id=session_id,
        )
        if generate_recipes else {"batch_count": 0, "total_steps": 0, "batches": []}
    )

    findings: list[dict[str, str]] = []
    for item in coverage_diff["unauthenticated_mutating_ops"]:
        findings.append({
            "severity": "medium",
            "check": "openapi_unauthenticated_mutating_op",
            "detail": (
                f"{item['method']} {item['path']} ({item['operation_id']}) "
                "declares no OpenAPI security scheme"
            ),
        })
    for shadow in coverage_diff["shadow_endpoints"]:
        findings.append({
            "severity": "low",
            "check": "openapi_undocumented_shadow_endpoint",
            "detail": (
                f"Observed {shadow['method']} {shadow['host']}{shadow['path']} "
                "is absent from the documented OpenAPI spec"
            ),
        })

    report: dict[str, Any] = {
        **fetched_meta,
        "spec_version": parsed["spec_version"],
        "title": str(redact_value(parsed["title"])),
        "base_url": parsed["base_url"],
        "operation_count": parsed["operation_count"],
        "coverage_diff": coverage_diff,
        "findings": findings,
        "finding_count": len(findings),
        "recipes": recipes,
    }
    return report


def add_schema_audit_parser(sub: argparse._SubParsersAction[Any]) -> None:
    """Register ``lasr schema-audit`` CLI subcommand."""
    p = sub.add_parser(
        "schema-audit",
        help="audit OpenAPI/Swagger spec coverage gaps, shadow endpoints, and generate probe recipes",
    )
    p.add_argument("--file", default=None, help="local OpenAPI/Swagger JSON file")
    p.add_argument("--url", default=None, help="in-scope OpenAPI/Swagger JSON URL")
    p.add_argument("--db", default=None, help="optional LASR EventStore DB for measured_coverage diff")
    p.add_argument("--run-id", default=None, help="run ID inside --db for coverage diff")
    p.add_argument("--base-url", default="", help="override base URL for generated recipes")
    p.add_argument("--scope", action="append", default=[], help="scope entry for --url (repeatable)")
    p.add_argument("--allow-private", action="store_true", help="allow private/loopback targets")
    p.add_argument("--timeout", type=float, default=10.0)
    p.add_argument("--out-recipe", default=None, help="write first generated recipe batch to JSON file")
    p.add_argument("--json", action="store_true", dest="as_json")


def cmd_schema_audit(args: argparse.Namespace) -> None:
    has_file = bool(getattr(args, "file", None))
    has_url = bool(getattr(args, "url", None))
    if has_file == has_url:
        raise SchemaAuditError("schema-audit requires exactly one of --file or --url")

    measured_cov: list[dict[str, Any]] = []
    if args.db and args.run_id:
        from .harness import HarnessAdapter
        store = EventStore(args.db)
        try:
            st = HarnessAdapter(store).status(args.run_id)
            measured_cov = list(st.get("measured_coverage") or ())
        finally:
            store.close()

    scope = list(args.scope or ())
    if has_url and not scope:
        parts = urllib.parse.urlsplit(str(args.url))
        if parts.scheme and parts.netloc:
            scope = [f"{parts.scheme}://{parts.netloc}"]

    report = audit_openapi_spec(
        spec=Path(str(args.file)) if has_file else None,
        url=str(args.url) if has_url else None,
        run_scope=scope,
        measured_coverage=measured_cov,
        base_url=str(args.base_url or ""),
        network_guard=NetworkGuard(allow_private=bool(args.allow_private)),
        timeout=float(args.timeout),
    )

    if args.out_recipe and report["recipes"]["batches"]:
        Path(args.out_recipe).write_text(
            json.dumps(report["recipes"]["batches"][0], indent=2, sort_keys=True),
            encoding="utf-8",
        )

    if args.as_json:
        print(json.dumps(report, indent=2, sort_keys=True))
        return

    diff = report["coverage_diff"]
    print(
        f"schema-audit ({report['spec_version']}): ops={report['operation_count']} "
        f"covered={diff['covered_count']} ({diff['coverage_pct']}%) "
        f"uncovered={diff['uncovered_count']} shadow={diff['shadow_endpoint_count']} "
        f"recipe_batches={report['recipes']['batch_count']}"
    )
    for item in report["findings"]:
        print(f"  [{item['severity']}] {item['check']}: {item['detail']}")
