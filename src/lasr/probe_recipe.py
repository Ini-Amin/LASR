"""Declarative multi-step HTTP QA & verification recipe runner.

Pure Python standard library execution over LASR's ``perform_observation``
pipeline (inheriting frozen scope enforcement, strict port pinning,
NetworkGuard DNS pinning, stateful per-session cookie jars, bounded reads,
and secret redaction) plus ``differential_oracle.compare_responses``.

Allows chaining up to 20 ordered HTTP requests with declarative variable
extraction (JSON paths, response headers, bounded regex captures, status
codes), per-step assertions, and cross-step differential comparisons in a
single bounded call without arbitrary code execution.
"""
from __future__ import annotations

import argparse
import base64
import binascii
import hashlib
import hmac
import json
import re
import urllib.parse
import zlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

from .differential_oracle import compare_responses
from .harness_observation import (
    ALLOWED_METHODS,
    SessionJarStore,
    perform_observation,
)
from .network_guard import NetworkGuard
from .secret_hygiene import redact_value

MAX_RECIPE_STEPS = 20
MAX_RECIPE_COMPARISONS = 20
_DOUBLE_BRACE_RE = re.compile(r"\{\{\s*([A-Za-z_][A-Za-z0-9_]*)\s*\}\}")
_SINGLE_BRACE_RE = re.compile(r"(?<!\{)\{([A-Za-z_][A-Za-z0-9_]*)\}(?!\})")
_SENSITIVE_VAR_MARKERS = (
    "token", "secret", "auth", "cookie", "key", "password", "passwd",
    "session", "jwt", "csrf", "xsrf", "credential", "bearer",
)


class ProbeRecipeError(ValueError):
    """Validation or execution error in a declarative probe recipe."""


@dataclass(frozen=True)
class RecipeStep:
    """One declarative HTTP step in a multi-step recipe."""

    name: str
    method: str
    url: str
    headers: dict[str, str] = field(default_factory=dict)
    body: str | None = None
    json_body: Any = None
    body_base64: str | None = None
    session_id: str | None = None
    identity_label: str | None = None
    follow_redirects: bool = True
    tls_impersonate: str | None = None
    extract: dict[str, str] = field(default_factory=dict)
    pre_transforms: tuple[dict[str, Any], ...] = ()
    post_transforms: tuple[dict[str, Any], ...] = ()
    assert_status: tuple[int, ...] = ()
    assert_contains: tuple[str, ...] = ()
    assert_not_contains: tuple[str, ...] = ()
    kind: str = "response"

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> RecipeStep:
        if not isinstance(raw, Mapping):
            raise ProbeRecipeError("each recipe step must be a JSON object")
        name = str(raw.get("name") or "").strip()
        if not name:
            raise ProbeRecipeError("recipe step requires a non-empty 'name'")
        method = str(raw.get("method") or "GET").strip().upper()
        if method not in ALLOWED_METHODS:
            raise ProbeRecipeError(
                f"step {name!r}: unsupported HTTP method {method!r}"
            )
        url = str(raw.get("url") or "").strip()
        if not url:
            raise ProbeRecipeError(f"step {name!r}: requires a non-empty 'url'")
        headers_raw = raw.get("headers") or {}
        if not isinstance(headers_raw, Mapping):
            raise ProbeRecipeError(f"step {name!r}: headers must be an object")
        headers = {str(k): str(v) for k, v in headers_raw.items()}
        extract_raw = raw.get("extract") or {}
        if not isinstance(extract_raw, Mapping):
            raise ProbeRecipeError(f"step {name!r}: extract must be an object")
        extract = {str(k).strip(): str(v).strip() for k, v in extract_raw.items() if str(k).strip()}

        def _parse_int_tuple(val: Any, field_name: str) -> tuple[int, ...]:
            if val is None or val == "":
                return ()
            if isinstance(val, int) and not isinstance(val, bool):
                return (val,)
            if isinstance(val, Sequence) and not isinstance(val, (str, bytes)):
                out: list[int] = []
                for item in val:
                    if isinstance(item, bool) or not isinstance(item, int):
                        raise ProbeRecipeError(
                            f"step {name!r}: {field_name} items must be integers"
                        )
                    out.append(item)
                return tuple(out)
            raise ProbeRecipeError(
                f"step {name!r}: {field_name} must be an integer or list of integers"
            )

        def _parse_str_tuple(val: Any, field_name: str) -> tuple[str, ...]:
            if val is None:
                return ()
            if isinstance(val, str):
                return (val,) if val else ()
            if isinstance(val, Sequence) and not isinstance(val, (bytes, bytearray)):
                return tuple(str(item) for item in val if str(item))
            raise ProbeRecipeError(
                f"step {name!r}: {field_name} must be a string or list of strings"
            )

        def _parse_transforms(val: Any, field_name: str) -> tuple[dict[str, Any], ...]:
            if val is None:
                return ()
            if not isinstance(val, list):
                raise ProbeRecipeError(f"step {name!r}: {field_name} must be a list of transform objects")
            out_t: list[dict[str, Any]] = []
            for idx_t, item_t in enumerate(val):
                if not isinstance(item_t, Mapping):
                    raise ProbeRecipeError(
                        f"step {name!r}: {field_name}[{idx_t}] must be an object"
                    )
                t_name = str(item_t.get("name") or "").strip()
                t_op = str(item_t.get("op") or "").strip().lower()
                if not t_name or not t_op:
                    raise ProbeRecipeError(
                        f"step {name!r}: {field_name}[{idx_t}] requires 'name' and 'op'"
                    )
                out_t.append(dict(item_t))
            return tuple(out_t)

        return cls(
            name=name,
            method=method,
            url=url,
            headers=headers,
            body=str(raw["body"]) if raw.get("body") is not None else None,
            json_body=raw.get("json_body"),
            body_base64=(
                str(raw["body_base64"]) if raw.get("body_base64") is not None else None
            ),
            session_id=(
                str(raw["session_id"]).strip() if raw.get("session_id") else None
            ),
            identity_label=(
                str(raw["identity_label"]).strip()
                if raw.get("identity_label") else None
            ),
            follow_redirects=bool(raw.get("follow_redirects", True)),
            tls_impersonate=(
                str(raw["tls_impersonate"]).strip()
                if raw.get("tls_impersonate") else None
            ),
            extract=extract,
            pre_transforms=_parse_transforms(raw.get("pre_transforms"), "pre_transforms"),
            post_transforms=_parse_transforms(raw.get("post_transforms"), "post_transforms"),
            assert_status=_parse_int_tuple(raw.get("assert_status"), "assert_status"),
            assert_contains=_parse_str_tuple(raw.get("assert_contains"), "assert_contains"),
            assert_not_contains=_parse_str_tuple(
                raw.get("assert_not_contains"), "assert_not_contains"
            ),
            kind=str(raw.get("kind") or "response").strip() or "response",
        )


@dataclass(frozen=True)
class RecipeComparison:
    """Declarative cross-step differential comparison specification."""

    name: str
    baseline_step: str
    candidate_step: str

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any], index: int) -> RecipeComparison:
        if not isinstance(raw, Mapping):
            raise ProbeRecipeError("each comparison must be a JSON object")
        baseline = str(raw.get("baseline_step") or "").strip()
        candidate = str(raw.get("candidate_step") or "").strip()
        if not baseline or not candidate:
            raise ProbeRecipeError(
                "comparison requires non-empty 'baseline_step' and 'candidate_step'"
            )
        name = str(raw.get("name") or f"diff-{index + 1}:{baseline}-vs-{candidate}").strip()
        return cls(name=name, baseline_step=baseline, candidate_step=candidate)


def _render_str(text: str, variables: Mapping[str, Any], *, step_name: str) -> str:
    def _lookup(key: str) -> str:
        if key not in variables or variables[key] is None:
            raise ProbeRecipeError(
                f"step {step_name!r}: undefined template variable {key!r}"
            )
        return str(variables[key])

    rendered = _DOUBLE_BRACE_RE.sub(lambda m: _lookup(m.group(1)), text)
    rendered = _SINGLE_BRACE_RE.sub(lambda m: _lookup(m.group(1)), rendered)
    return rendered


def _render_value(value: Any, variables: Mapping[str, Any], *, step_name: str) -> Any:
    if isinstance(value, str):
        return _render_str(value, variables, step_name=step_name)
    if isinstance(value, list):
        return [_render_value(item, variables, step_name=step_name) for item in value]
    if isinstance(value, dict):
        return {
            _render_str(str(k), variables, step_name=step_name): _render_value(
                v, variables, step_name=step_name
            )
            for k, v in value.items()
        }
    return value


def _dot_lookup(obj: Any, path: str) -> Any:
    cleaned = path.strip()
    if cleaned.startswith("$."):
        cleaned = cleaned[2:]
    elif cleaned == "$":
        return obj
    cur = obj
    for part in cleaned.split("."):
        if not part:
            continue
        if cur is None:
            return None
        if isinstance(cur, Mapping):
            if part in cur:
                cur = cur[part]
                continue
            return None
        if isinstance(cur, Sequence) and not isinstance(cur, (str, bytes)):
            if part.isdigit():
                idx = int(part)
                if 0 <= idx < len(cur):
                    cur = cur[idx]
                    continue
            return None
        return None
    return cur


def extract_step_variables(
    observation: Mapping[str, Any],
    rules: Mapping[str, str],
) -> dict[str, Any]:
    """Extract variables from an observation dict via status/header/regex/json rules."""
    if not rules:
        return {}
    body_text = str(observation.get("body") or "")
    parsed_json: Any = None
    if body_text:
        try:
            parsed_json = json.loads(body_text)
        except Exception:
            parsed_json = None
    raw_headers = observation.get("response_headers") or observation.get("headers") or {}
    lower_headers = (
        {str(k).lower(): str(v) for k, v in raw_headers.items()}
        if isinstance(raw_headers, Mapping) else {}
    )
    out: dict[str, Any] = {}
    for var_name, expr in rules.items():
        if expr == "status":
            out[var_name] = observation.get("status")
        elif expr.startswith("header:"):
            hname = expr.split(":", 1)[1].strip().lower()
            if hname in lower_headers:
                out[var_name] = lower_headers[hname]
        elif expr.startswith(("regex:", "re:")):
            pattern = expr.split(":", 1)[1]
            try:
                match = re.search(pattern, body_text)
            except re.error as exc:
                raise ProbeRecipeError(
                    f"invalid extraction regex for {var_name!r}: {exc}"
                ) from exc
            if match is not None:
                out[var_name] = (
                    match.group(1) if match.groups() else match.group(0)
                )
        elif expr.startswith("json:"):
            val = _dot_lookup(parsed_json, expr.split(":", 1)[1])
            if val is not None:
                out[var_name] = val
        else:
            val = _dot_lookup(parsed_json, expr)
            if val is not None:
                out[var_name] = val
    return out


def _is_sensitive_var(name: str) -> bool:
    lowered = str(name or "").lower()
    return any(marker in lowered for marker in _SENSITIVE_VAR_MARKERS)


def _redact_vars(variables: Mapping[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, val in sorted(variables.items()):
        if _is_sensitive_var(key):
            out[key] = "[REDACTED]"
        else:
            out[key] = redact_value(val)
    return out


_TRANSFORM_OPS = frozenset({
    "md5", "sha1", "sha256", "hmac_sha256", "hmac_md5",
    "crc32", "crc32_hex",
    "base64_encode", "base64_decode", "hex_encode", "hex_decode",
    "upper", "lower", "url_encode", "url_decode", "json_encode",
    "xor_hex", "slice",
})


def apply_step_transforms(
    transforms: Sequence[Mapping[str, Any]],
    variables: dict[str, Any],
    *,
    step_name: str,
) -> dict[str, Any]:
    """Execute declarative stdlib pre/post transforms (signing, CRC, encoding) into variables."""
    produced: dict[str, Any] = {}
    for spec in transforms:
        out_name = str(spec.get("name") or "").strip()
        op = str(spec.get("op") or "").strip().lower()
        if op not in _TRANSFORM_OPS:
            raise ProbeRecipeError(
                f"step {step_name!r}: unsupported transform op {op!r}; "
                f"allowed: {', '.join(sorted(_TRANSFORM_OPS))}"
            )
        raw_inp = spec.get("input", "")
        rendered_inp = (
            _render_value(raw_inp, variables, step_name=step_name)
            if not isinstance(raw_inp, str)
            else _render_str(raw_inp, variables, step_name=step_name)
        )
        text_val = (
            json.dumps(rendered_inp, separators=(",", ":"), ensure_ascii=False)
            if isinstance(rendered_inp, (dict, list))
            else str(rendered_inp)
        )
        raw_bytes = text_val.encode("utf-8")

        if op == "md5":
            val: Any = hashlib.md5(raw_bytes).hexdigest()  # noqa: S324 - protocol signing
        elif op == "sha1":
            val = hashlib.sha1(raw_bytes).hexdigest()  # noqa: S324 - protocol signing
        elif op == "sha256":
            val = hashlib.sha256(raw_bytes).hexdigest()
        elif op in ("hmac_sha256", "hmac_md5"):
            raw_key = spec.get("key")
            if raw_key is None:
                raise ProbeRecipeError(f"step {step_name!r}: {op} transform requires 'key'")
            key_str = _render_str(str(raw_key), variables, step_name=step_name)
            digest_mod = hashlib.sha256 if op == "hmac_sha256" else hashlib.md5
            val = hmac.new(key_str.encode("utf-8"), raw_bytes, digest_mod).hexdigest()
        elif op == "crc32":
            val = zlib.crc32(raw_bytes) & 0xFFFFFFFF
        elif op == "crc32_hex":
            val = f"{(zlib.crc32(raw_bytes) & 0xFFFFFFFF):08x}"
        elif op == "base64_encode":
            val = base64.b64encode(raw_bytes).decode("ascii")
        elif op == "base64_decode":
            try:
                val = base64.b64decode(text_val, validate=False).decode("utf-8", errors="replace")
            except (binascii.Error, ValueError) as exc:
                raise ProbeRecipeError(f"step {step_name!r}: base64_decode failed: {exc}") from exc
        elif op == "hex_encode":
            val = raw_bytes.hex()
        elif op == "hex_decode":
            try:
                val = bytes.fromhex(re.sub(r"\s+", "", text_val)).decode("utf-8", errors="replace")
            except ValueError as exc:
                raise ProbeRecipeError(f"step {step_name!r}: hex_decode failed: {exc}") from exc
        elif op == "upper":
            val = text_val.upper()
        elif op == "lower":
            val = text_val.lower()
        elif op == "url_encode":
            val = urllib.parse.quote(text_val, safe="")
        elif op == "url_decode":
            val = urllib.parse.unquote(text_val)
        elif op == "json_encode":
            val = json.dumps(rendered_inp, separators=(",", ":"), ensure_ascii=False)
        elif op == "xor_hex":
            raw_key = spec.get("key")
            if raw_key is None:
                raise ProbeRecipeError(f"step {step_name!r}: xor_hex transform requires 'key'")
            key_bytes = _render_str(str(raw_key), variables, step_name=step_name).encode("utf-8")
            if not key_bytes:
                raise ProbeRecipeError(f"step {step_name!r}: xor_hex key must be non-empty")
            xored = bytes(b ^ key_bytes[i % len(key_bytes)] for i, b in enumerate(raw_bytes))
            val = xored.hex()
        elif op == "slice":
            start = spec.get("start")
            end = spec.get("end")
            val = text_val[
                (int(start) if start is not None else None):
                (int(end) if end is not None else None)
            ]
        else:
            raise ProbeRecipeError(f"step {step_name!r}: unsupported transform op {op!r}")

        if spec.get("uppercase") and isinstance(val, str):
            val = val.upper()
        variables[out_name] = val
        produced[out_name] = val
    return produced


def _evaluate_assertions(
    step: RecipeStep,
    observation: Mapping[str, Any],
    variables: Mapping[str, Any],
) -> list[dict[str, Any]]:
    checks: list[dict[str, Any]] = []
    status = int(observation.get("status") or 0)
    body = str(observation.get("body") or "")
    if step.assert_status:
        checks.append({
            "kind": "status",
            "expected": list(step.assert_status),
            "actual": status,
            "passed": status in step.assert_status,
        })
    for expected in step.assert_contains:
        rendered = _render_str(expected, variables, step_name=step.name)
        checks.append({
            "kind": "contains",
            "needle": str(redact_value(rendered))[:120],
            "passed": rendered in body,
        })
    for forbidden in step.assert_not_contains:
        rendered = _render_str(forbidden, variables, step_name=step.name)
        checks.append({
            "kind": "not_contains",
            "needle": str(redact_value(rendered))[:120],
            "passed": rendered not in body,
        })
    return checks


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


def run_probe_recipe(
    *,
    steps: Sequence[Mapping[str, Any]],
    comparisons: Sequence[Mapping[str, Any]] | None = None,
    initial_vars: Mapping[str, Any] | None = None,
    run_scope: Sequence[str],
    intent_scope: Sequence[str] | None = None,
    parse_scope_entry: Any = None,
    normalize_scope_path: Any = None,
    network_guard: NetworkGuard | None = None,
    session_store: SessionJarStore | None = None,
    run_id: str = "recipe",
    default_session_id: str | None = None,
    timeout: float = 10.0,
    max_bytes: int = 65536,
    proxy_url: str | None = None,
    include_lasr_headers: bool = True,
    tls_impersonate: str | None = None,
    stop_on_assertion_failure: bool = False,
    observer: Callable[..., dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Execute a bounded declarative multi-step HTTP recipe with variable extraction."""
    if not isinstance(steps, Sequence) or isinstance(steps, (str, bytes)) or not steps:
        raise ProbeRecipeError("recipe requires at least 1 step")
    if len(steps) > MAX_RECIPE_STEPS:
        raise ProbeRecipeError(
            f"recipe exceeds maximum {MAX_RECIPE_STEPS} steps (got {len(steps)})"
        )
    parsed_steps = [RecipeStep.from_dict(item) for item in steps]
    seen_names: set[str] = set()
    for st in parsed_steps:
        if st.name in seen_names:
            raise ProbeRecipeError(f"duplicate recipe step name: {st.name!r}")
        seen_names.add(st.name)

    raw_comps = list(comparisons or ())
    if len(raw_comps) > MAX_RECIPE_COMPARISONS:
        raise ProbeRecipeError(
            f"recipe exceeds maximum {MAX_RECIPE_COMPARISONS} comparisons"
        )
    parsed_comps = [
        RecipeComparison.from_dict(item, idx) for idx, item in enumerate(raw_comps)
    ]
    for comp in parsed_comps:
        if comp.baseline_step not in seen_names:
            raise ProbeRecipeError(
                f"comparison {comp.name!r}: unknown baseline_step {comp.baseline_step!r}"
            )
        if comp.candidate_step not in seen_names:
            raise ProbeRecipeError(
                f"comparison {comp.name!r}: unknown candidate_step {comp.candidate_step!r}"
            )

    p_entry, n_path = _resolve_scope_helpers(parse_scope_entry, normalize_scope_path)
    r_scope = list(run_scope)
    i_scope = list(intent_scope) if intent_scope is not None else r_scope
    jars = session_store if session_store is not None else SessionJarStore()
    variables: dict[str, Any] = {
        str(k): v for k, v in (initial_vars or {}).items()
    }
    extracted_all: dict[str, Any] = {}
    observations_by_step: dict[str, dict[str, Any]] = {}
    step_results: list[dict[str, Any]] = []
    evidence_refs: list[str] = []
    all_passed = True

    for step in parsed_steps:
        step_session_id = step.session_id or default_session_id
        if step.pre_transforms:
            pre_vals = apply_step_transforms(step.pre_transforms, variables, step_name=step.name)
            extracted_all.update(pre_vals)
        rendered_url = _render_str(step.url, variables, step_name=step.name)
        rendered_headers = {
            _render_str(k, variables, step_name=step.name): _render_str(
                v, variables, step_name=step.name
            )
            for k, v in step.headers.items()
        }
        rendered_body = (
            _render_str(step.body, variables, step_name=step.name)
            if step.body is not None else None
        )
        rendered_json = (
            _render_value(step.json_body, variables, step_name=step.name)
            if step.json_body is not None else None
        )

        ev_ref = ""
        if observer is not None:
            reply = observer(
                step=step,
                method=step.method,
                url=rendered_url,
                headers=rendered_headers,
                body=rendered_body,
                json_body=rendered_json,
                body_base64=step.body_base64,
                session_id=step_session_id,
                identity_label=step.identity_label,
                follow_redirects=step.follow_redirects,
                tls_impersonate=step.tls_impersonate or tls_impersonate,
                timeout=timeout,
                max_bytes=max_bytes,
                proxy_url=proxy_url,
                include_lasr_headers=include_lasr_headers,
                kind=step.kind,
            )
            ev_ref = str(reply.get("evidence_ref") or "")
            obs = dict(reply.get("observation") or reply)
        else:
            jar = jars.get(run_id, step_session_id) if step_session_id else None
            obs = perform_observation(
                method=step.method,
                url=rendered_url,
                headers=rendered_headers,
                body=rendered_body,
                json_body=rendered_json,
                body_base64=step.body_base64,
                cookie_jar=jar,
                session_id=step_session_id,
                identity_label=step.identity_label,
                follow_redirects=step.follow_redirects,
                include_lasr_headers=include_lasr_headers,
                proxy_url=proxy_url,
                tls_impersonate=step.tls_impersonate or tls_impersonate,
                timeout=timeout,
                max_bytes=max_bytes,
                run_scope=r_scope,
                intent_scope=i_scope,
                parse_scope_entry=p_entry,
                normalize_scope_path=n_path,
                network_guard=network_guard,
            )

        if ev_ref:
            evidence_refs.append(ev_ref)
        observations_by_step[step.name] = obs

        step_extracted = extract_step_variables(obs, step.extract)
        variables.update(step_extracted)
        extracted_all.update(step_extracted)
        if step.post_transforms:
            post_vals = apply_step_transforms(step.post_transforms, variables, step_name=step.name)
            step_extracted.update(post_vals)
            extracted_all.update(post_vals)

        assertions = _evaluate_assertions(step, obs, variables)
        step_passed = all(a["passed"] for a in assertions)
        if not step_passed:
            all_passed = False

        step_results.append({
            "name": step.name,
            "method": step.method,
            "url": str(obs.get("final_url") or obs.get("request_url") or rendered_url),
            "status": int(obs.get("status") or 0),
            "content_type": str(obs.get("content_type") or ""),
            "body_sha256": str(obs.get("body_sha256") or ""),
            "evidence_ref": ev_ref or None,
            "extracted_keys": sorted(step_extracted),
            "assertions": assertions,
            "assertions_passed": step_passed,
        })
        if stop_on_assertion_failure and not step_passed:
            break

    comparison_results: list[dict[str, Any]] = []
    for comp in parsed_comps:
        base_obs = observations_by_step.get(comp.baseline_step)
        cand_obs = observations_by_step.get(comp.candidate_step)
        if base_obs is None or cand_obs is None:
            comparison_results.append({
                "name": comp.name,
                "baseline_step": comp.baseline_step,
                "candidate_step": comp.candidate_step,
                "skipped": True,
                "reason": "step_not_executed",
                "diff": None,
            })
            continue
        diff = compare_responses(
            base_obs,
            cand_obs,
            baseline_label=comp.baseline_step,
            candidate_label=comp.candidate_step,
        )
        comparison_results.append({
            "name": comp.name,
            "baseline_step": comp.baseline_step,
            "candidate_step": comp.candidate_step,
            "skipped": False,
            "diff": diff,
        })

    return {
        "steps_total": len(parsed_steps),
        "steps_executed": len(step_results),
        "all_assertions_passed": all_passed,
        "step_results": step_results,
        "comparisons": comparison_results,
        "extracted_vars": _redact_vars(extracted_all),
        "evidence_refs": evidence_refs,
    }


def add_probe_recipe_parser(sub: argparse._SubParsersAction) -> None:
    p = sub.add_parser(
        "probe-recipe",
        help="run a declarative multi-step HTTP QA recipe inside frozen scope",
    )
    p.add_argument(
        "--file", required=True,
        help="path to JSON recipe file containing 'steps' and optional 'comparisons'/'initial_vars'",
    )
    p.add_argument(
        "--scope", action="append", default=[],
        help="allowed scope entry (repeatable; defaults to step URL origins)",
    )
    p.add_argument(
        "--var", action="append", default=[],
        help="initial variable override in KEY=VALUE form (repeatable)",
    )
    p.add_argument("--session-id", default=None,
                   help="default session_id cookie jar for steps that do not set their own")
    p.add_argument("--proxy", default=None, help="optional operator proxy URL")
    p.add_argument(
        "--allow-private", action="store_true",
        help="allow private/loopback targets for local testing",
    )
    p.add_argument("--timeout", type=float, default=10.0)
    p.add_argument(
        "--stop-on-failure", action="store_true",
        help="halt execution on the first failed step assertion",
    )
    p.add_argument("--json", action="store_true", dest="as_json")


def cmd_probe_recipe(args: argparse.Namespace) -> None:
    raw_text = Path(args.file).read_text(encoding="utf-8")
    doc = json.loads(raw_text)
    if not isinstance(doc, Mapping):
        raise ProbeRecipeError("recipe file must contain a JSON object")
    steps = doc.get("steps") or []
    comparisons = doc.get("comparisons") or []
    initial_vars: dict[str, Any] = dict(doc.get("initial_vars") or {})
    for item in args.var or ():
        if "=" not in str(item):
            raise ProbeRecipeError(f"--var expects KEY=VALUE, got {item!r}")
        k, _, v = str(item).partition("=")
        initial_vars[k.strip()] = v

    default_session_id = getattr(args, "session_id", None) or doc.get("session_id") or None
    if default_session_id is not None:
        default_session_id = str(default_session_id).strip() or None

    scope = list(args.scope or ())
    if not scope:
        origins: list[str] = []
        for st in steps:
            if isinstance(st, Mapping) and st.get("url"):
                parts = urllib.parse.urlsplit(str(st["url"]))
                if parts.scheme and parts.netloc:
                    origin = f"{parts.scheme}://{parts.netloc}"
                    if origin not in origins:
                        origins.append(origin)
        scope = origins

    result = run_probe_recipe(
        steps=steps,
        comparisons=comparisons,
        initial_vars=initial_vars,
        run_scope=scope,
        default_session_id=default_session_id,
        network_guard=NetworkGuard(allow_private=bool(args.allow_private)),
        timeout=float(args.timeout),
        proxy_url=args.proxy,
        stop_on_assertion_failure=bool(args.stop_on_failure),
    )
    if args.as_json:
        print(json.dumps(result, indent=2, sort_keys=True))
        return
    print(
        f"probe-recipe: executed={result['steps_executed']}/{result['steps_total']} "
        f"assertions_ok={result['all_assertions_passed']} "
        f"comparisons={len(result['comparisons'])}"
    )
    for st in result["step_results"]:
        print(
            f"  - [{st['status']}] {st['name']} ({st['method']} {st['url']}) "
            f"ok={st['assertions_passed']}"
        )
    for comp in result["comparisons"]:
        if comp.get("skipped"):
            print(f"  * diff {comp['name']}: skipped ({comp.get('reason')})")
        else:
            verdict = (comp.get("diff") or {}).get("verdict")
            print(f"  * diff {comp['name']}: verdict={verdict}")
