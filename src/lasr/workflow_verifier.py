"""Multi-step state-machine & business-logic workflow invariant verifier.

Executes ordered HTTP workflow sequences through LASR's ``observe_http``
pipeline (inheriting frozen scope checks, NetworkGuard DNS pinning, per-actor
cookie jars, cryptographic auth fingerprints, bounded reads, and secret
redaction) and evaluates deterministic state invariants across:
- Baseline (normal) execution order
- Step-skip mutations (verifying prerequisite enforcement)
- Step-replay mutations (verifying idempotency & conservation)
- Step-reorder mutations (verifying state-machine transitions)
- Cross-actor step mutations (verifying workflow object ownership)
"""
from __future__ import annotations

import argparse
import json
import re
import urllib.parse
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

from .harness_observation import ALLOWED_METHODS, perform_observation
from .network_guard import NetworkGuard
from .secret_hygiene import redact_value

MAX_WORKFLOW_STEPS = 25
_TEMPLATE_RE = re.compile(r"\{([A-Za-z_][A-Za-z0-9_]*)\}")

# Minimal forged Next.js router state tree: routes that only authorize
# inside a server layout can still serialize their RSC payload when the
# request carries a router-state-tree header for a deeper path than the
# client would normally request.
_DEFAULT_RSC_STATE_TREE = '["",{"children":["__PAGE__",{},null,null]},null,null,true]'


def forge_rsc_headers(path: str, state_tree: str = "") -> dict[str, str]:
    """Build Next.js RSC fetch headers with a forged router state tree."""
    tree = str(state_tree or "").strip() or _DEFAULT_RSC_STATE_TREE
    return {
        "RSC": "1",
        "Next-Router-State-Tree": urllib.parse.quote(tree, safe=""),
        "Next-Url": str(path or "/"),
    }


class WorkflowError(ValueError):
    """Validation or execution error in workflow verification."""


@dataclass(frozen=True)
class WorkflowStep:
    """Single HTTP transition inside a multi-step workflow."""

    name: str
    method: str
    url: str
    headers: dict[str, str] = field(default_factory=dict)
    body: str | None = None
    json_body: Any = None
    session_id: str | None = None
    identity_label: str | None = None
    extract: dict[str, str] = field(default_factory=dict)
    expect_status: tuple[int, ...] = ()
    follow_redirects: bool = True
    rsc_forge: bool = False
    rsc_state_tree: str = ""

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> WorkflowStep:
        name = str(raw.get("name") or "").strip()
        if not name:
            raise WorkflowError("workflow step requires non-empty 'name'")
        method = str(raw.get("method") or "GET").upper()
        if method not in ALLOWED_METHODS:
            raise WorkflowError(
                f"step {name!r}: unsupported HTTP method {method!r}"
            )
        url = str(raw.get("url") or "").strip()
        if not url:
            raise WorkflowError(f"step {name!r}: requires non-empty 'url'")
        headers_raw = raw.get("headers") or {}
        if not isinstance(headers_raw, Mapping):
            raise WorkflowError(f"step {name!r}: headers must be an object")
        headers = {str(k): str(v) for k, v in headers_raw.items()}
        extract_raw = raw.get("extract") or {}
        if not isinstance(extract_raw, Mapping):
            raise WorkflowError(f"step {name!r}: extract must be an object")
        extract = {str(k): str(v) for k, v in extract_raw.items()}
        expect_raw = raw.get("expect_status") or ()
        expect_status: tuple[int, ...]
        if isinstance(expect_raw, int):
            expect_status = (expect_raw,)
        elif isinstance(expect_raw, Sequence) and not isinstance(expect_raw, str):
            expect_status = tuple(int(code) for code in expect_raw)
        else:
            raise WorkflowError(
                f"step {name!r}: expect_status must be an int or list of ints"
            )
        return cls(
            name=name,
            method=method,
            url=url,
            headers=headers,
            body=str(raw["body"]) if raw.get("body") is not None else None,
            json_body=raw.get("json_body"),
            session_id=(
                str(raw["session_id"]).strip()
                if raw.get("session_id") else None
            ),
            identity_label=(
                str(raw["identity_label"]).strip()
                if raw.get("identity_label") else None
            ),
            extract=extract,
            expect_status=expect_status,
            follow_redirects=bool(raw.get("follow_redirects", True)),
            rsc_forge=bool(raw.get("rsc_forge", False)),
            rsc_state_tree=str(raw.get("rsc_state_tree") or ""),
        )


@dataclass(frozen=True)
class InvariantRule:
    """Deterministic business-logic or state-machine invariant assertion."""

    name: str
    kind: str
    params: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> InvariantRule:
        name = str(raw.get("name") or raw.get("kind") or "").strip()
        kind = str(raw.get("kind") or "").strip()
        valid_kinds = {
            "step_status_in",
            "step_rejected",
            "var_equals",
            "var_not_equals",
            "var_gte",
            "var_lte",
            "numeric_conservation",
            "monotonic_non_increasing",
            "monotonic_non_decreasing",
        }
        if kind not in valid_kinds:
            raise WorkflowError(
                f"unknown invariant kind {kind!r}; expected one of "
                + ", ".join(sorted(valid_kinds))
            )
        params = {
            str(k): v for k, v in raw.items() if k not in {"name", "kind"}
        }
        return cls(name=name or kind, kind=kind, params=params)


def _render_str(text: str, variables: Mapping[str, Any]) -> str:
    def _sub(match: re.Match[str]) -> str:
        key = match.group(1)
        if key in variables and variables[key] is not None:
            return str(variables[key])
        return match.group(0)
    return _TEMPLATE_RE.sub(_sub, text)


def _render_obj(value: Any, variables: Mapping[str, Any]) -> Any:
    if isinstance(value, str):
        return _render_str(value, variables)
    if isinstance(value, list):
        return [_render_obj(item, variables) for item in value]
    if isinstance(value, dict):
        return {
            _render_str(str(k), variables): _render_obj(v, variables)
            for k, v in value.items()
        }
    return value


def _dot_lookup(obj: Any, path: str) -> Any:
    """Resolve a dot-separated path with optional integer list indices."""
    cur = obj
    for part in path.split("."):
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


def extract_variables(
    response: Mapping[str, Any], rules: Mapping[str, str],
) -> dict[str, Any]:
    """Extract variables from an observation response using dot/header/regex rules."""
    if not rules:
        return {}
    body_text = str(response.get("body") or "")
    parsed_json: Any = None
    try:
        parsed_json = json.loads(body_text) if body_text else None
    except Exception:
        parsed_json = None
    headers = response.get("response_headers") or {}
    lower_headers = {
        str(k).lower(): v for k, v in headers.items()
    } if isinstance(headers, Mapping) else {}

    extracted: dict[str, Any] = {}
    for var_name, expr in rules.items():
        if expr == "status":
            extracted[var_name] = response.get("status")
        elif expr.startswith("header:"):
            hname = expr.split(":", 1)[1].strip().lower()
            extracted[var_name] = lower_headers.get(hname)
        elif expr.startswith("re:"):
            pattern = expr.split(":", 1)[1]
            try:
                match = re.search(pattern, body_text)
            except re.error:
                match = None
            if match:
                extracted[var_name] = (
                    match.group(1) if match.groups() else match.group(0)
                )
        else:
            path = expr.split(":", 1)[1] if expr.startswith("json:") else expr
            val = _dot_lookup(parsed_json, path)
            if val is not None:
                extracted[var_name] = val
    return extracted


def build_transition_schedule(
    steps: Sequence[WorkflowStep],
    *,
    mode: str = "normal",
    target_step: str | None = None,
    swap_with: str | None = None,
    repeat_count: int = 2,
    alt_session_id: str | None = None,
    alt_identity_label: str | None = None,
    alt_headers: Mapping[str, str] | None = None,
) -> list[WorkflowStep]:
    """Generate a deterministic transition sequence for a workflow check mode."""
    if not steps:
        raise WorkflowError("workflow requires at least one step")
    if len(steps) > MAX_WORKFLOW_STEPS:
        raise WorkflowError(
            f"workflow exceeds maximum {MAX_WORKFLOW_STEPS} steps"
        )
    step_list = list(steps)
    name_to_idx = {s.name: i for i, s in enumerate(step_list)}

    if mode == "normal":
        return step_list

    if mode == "skip_step":
        if not target_step or target_step not in name_to_idx:
            raise WorkflowError(
                f"skip_step requires valid target_step (got {target_step!r})"
            )
        return [s for s in step_list if s.name != target_step]

    if mode == "replay_step":
        if not target_step or target_step not in name_to_idx:
            raise WorkflowError(
                f"replay_step requires valid target_step (got {target_step!r})"
            )
        repeats = max(2, min(int(repeat_count), 5))
        out: list[WorkflowStep] = []
        for s in step_list:
            out.append(s)
            if s.name == target_step:
                for n in range(2, repeats + 1):
                    out.append(WorkflowStep(
                        name=f"{s.name}__replay_{n}",
                        method=s.method,
                        url=s.url,
                        headers=dict(s.headers),
                        body=s.body,
                        json_body=s.json_body,
                        session_id=s.session_id,
                        identity_label=s.identity_label,
                        extract={
                            f"{k}__replay_{n}": v for k, v in s.extract.items()
                        },
                        expect_status=s.expect_status,
                        follow_redirects=s.follow_redirects,
                    ))
        return out

    if mode == "reorder_steps":
        if (
            not target_step or not swap_with
            or target_step not in name_to_idx
            or swap_with not in name_to_idx
        ):
            raise WorkflowError(
                "reorder_steps requires valid target_step and swap_with names"
            )
        i, j = name_to_idx[target_step], name_to_idx[swap_with]
        step_list[i], step_list[j] = step_list[j], step_list[i]
        return step_list

    if mode == "cross_actor_step":
        if not target_step or target_step not in name_to_idx:
            raise WorkflowError(
                "cross_actor_step requires valid target_step"
            )
        idx = name_to_idx[target_step]
        orig = step_list[idx]
        merged_headers = dict(orig.headers)
        if alt_headers:
            merged_headers.update({str(k): str(v) for k, v in alt_headers.items()})
        step_list[idx] = WorkflowStep(
            name=orig.name,
            method=orig.method,
            url=orig.url,
            headers=merged_headers,
            body=orig.body,
            json_body=orig.json_body,
            session_id=alt_session_id or orig.session_id,
            identity_label=alt_identity_label or "alt_actor",
            extract=dict(orig.extract),
            expect_status=orig.expect_status,
            follow_redirects=orig.follow_redirects,
        )
        return step_list

    raise WorkflowError(
        f"unsupported workflow mode {mode!r}; expected one of "
        "normal, skip_step, replay_step, reorder_steps, cross_actor_step"
    )


def _as_float(value: Any) -> float | None:
    if isinstance(value, bool) or value is None:
        return None
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def evaluate_invariants(
    invariants: Sequence[InvariantRule],
    *,
    step_traces: Sequence[Mapping[str, Any]],
    variables: Mapping[str, Any],
) -> list[dict[str, Any]]:
    """Evaluate all configured invariants against collected workflow traces."""
    by_step = {str(t.get("step")): t for t in step_traces}
    outcomes: list[dict[str, Any]] = []

    for rule in invariants:
        p = rule.params
        passed = False
        detail = ""

        if rule.kind == "step_status_in":
            step_name = str(p.get("step") or "")
            allowed = {int(c) for c in (p.get("statuses") or ())}
            trace = by_step.get(step_name)
            actual = int(trace["status"]) if trace and trace.get("status") else None
            passed = actual in allowed
            detail = f"step {step_name!r} status={actual}, expected in {sorted(allowed)}"

        elif rule.kind == "step_rejected":
            step_name = str(p.get("step") or "")
            trace = by_step.get(step_name)
            actual = int(trace["status"]) if trace and trace.get("status") else None
            passed = actual is not None and 400 <= actual < 500
            detail = (
                f"step {step_name!r} status={actual} "
                "(expected 4xx rejection for invalid transition)"
            )

        elif rule.kind == "var_equals":
            var = str(p.get("var") or "")
            expected = p.get("expected")
            actual_v = variables.get(var)
            passed = actual_v == expected
            detail = f"var {var!r}={actual_v!r}, expected {expected!r}"

        elif rule.kind == "var_not_equals":
            var = str(p.get("var") or "")
            forbidden = p.get("forbidden")
            actual_v = variables.get(var)
            passed = actual_v != forbidden
            detail = f"var {var!r}={actual_v!r}, must not equal {forbidden!r}"

        elif rule.kind == "var_gte":
            var = str(p.get("var") or "")
            bound = _as_float(p.get("min"))
            actual_f = _as_float(variables.get(var))
            passed = (
                bound is not None and actual_f is not None and actual_f >= bound
            )
            detail = f"var {var!r}={actual_f}, expected >= {bound}"

        elif rule.kind == "var_lte":
            var = str(p.get("var") or "")
            bound = _as_float(p.get("max"))
            actual_f = _as_float(variables.get(var))
            passed = (
                bound is not None and actual_f is not None and actual_f <= bound
            )
            detail = f"var {var!r}={actual_f}, expected <= {bound}"

        elif rule.kind == "numeric_conservation":
            before_vars = [str(k) for k in (p.get("before_vars") or ())]
            after_vars = [str(k) for k in (p.get("after_vars") or ())]
            expected_delta = _as_float(p.get("expected_delta"))
            if expected_delta is None:
                expected_delta = 0.0
            tol = _as_float(p.get("tolerance"))
            if tol is None:
                tol = 1e-6
            b_vals = [_as_float(variables.get(k)) for k in before_vars]
            a_vals = [_as_float(variables.get(k)) for k in after_vars]
            if (
                not before_vars or not after_vars
                or any(v is None for v in b_vals)
                or any(v is None for v in a_vals)
            ):
                passed = False
                detail = (
                    f"missing numeric variables before={before_vars} "
                    f"after={after_vars}"
                )
            else:
                b_sum = sum(v for v in b_vals if v is not None)
                a_sum = sum(v for v in a_vals if v is not None)
                delta = a_sum - b_sum
                passed = abs(delta - expected_delta) <= tol
                detail = (
                    f"before_sum={b_sum}, after_sum={a_sum}, "
                    f"delta={delta:.6g}, expected_delta={expected_delta:.6g}"
                )

        elif rule.kind in {"monotonic_non_increasing", "monotonic_non_decreasing"}:
            var_seq = [str(k) for k in (p.get("vars") or ())]
            nums = [_as_float(variables.get(k)) for k in var_seq]
            if len(nums) < 2 or any(v is None for v in nums):
                passed = False
                detail = f"insufficient numeric values for {var_seq}"
            else:
                clean = [v for v in nums if v is not None]
                if rule.kind == "monotonic_non_increasing":
                    passed = all(
                        clean[i] >= clean[i + 1] for i in range(len(clean) - 1)
                    )
                else:
                    passed = all(
                        clean[i] <= clean[i + 1] for i in range(len(clean) - 1)
                    )
                detail = f"series {var_seq}={clean}"

        outcomes.append({
            "name": rule.name,
            "kind": rule.kind,
            "passed": passed,
            "detail": detail,
        })
    return outcomes


def run_workflow_check(
    *,
    steps: Sequence[WorkflowStep | Mapping[str, Any]],
    invariants: Sequence[InvariantRule | Mapping[str, Any]] = (),
    mode: str = "normal",
    target_step: str | None = None,
    swap_with: str | None = None,
    repeat_count: int = 2,
    alt_session_id: str | None = None,
        default_session_id: str | None = None,
    alt_identity_label: str | None = None,
    alt_headers: Mapping[str, str] | None = None,
    initial_vars: Mapping[str, Any] | None = None,
    run_scope: Sequence[str] = (),
    intent_scope: Sequence[str] | None = None,
    parse_scope_entry: Any = None,
    normalize_scope_path: Any = None,
    network_guard: NetworkGuard | None = None,
    timeout: float = 10.0,
    max_bytes: int = 65_536,
    include_lasr_headers: bool = True,
    tls_impersonate: str | None = None,
    proxy_url: str | None = None,
    session_store: Any = None,
    run_id: str = "workflow-check",
    transport: Callable[[WorkflowStep, str, dict[str, str], str | None, Any], dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Run a workflow transition sequence and evaluate business-logic invariants."""
    parsed_steps = [
        s if isinstance(s, WorkflowStep) else WorkflowStep.from_dict(s)
        for s in steps
    ]
    parsed_invariants = [
        r if isinstance(r, InvariantRule) else InvariantRule.from_dict(r)
        for r in invariants
    ]
    schedule = build_transition_schedule(
        parsed_steps,
        mode=mode,
        target_step=target_step,
        swap_with=swap_with,
        repeat_count=repeat_count,
        alt_session_id=alt_session_id,
        alt_identity_label=alt_identity_label,
        alt_headers=alt_headers,
    )

    r_scope = list(run_scope)
    if not r_scope and transport is None:
        raise WorkflowError("run_scope is required when executing live HTTP steps")
    i_scope = list(intent_scope) if intent_scope is not None else list(r_scope)

    variables: dict[str, Any] = dict(initial_vars or {})
    traces: list[dict[str, Any]] = []

    for idx, step in enumerate(schedule):
        rendered_url = _render_str(step.url, variables)
        rendered_headers = {
            _render_str(k, variables): _render_str(v, variables)
            for k, v in step.headers.items()
        }
        if step.rsc_forge:
            rendered_headers.update(forge_rsc_headers(
                urllib.parse.urlsplit(rendered_url).path or "/",
                _render_str(step.rsc_state_tree, variables)
                if step.rsc_state_tree else ""))
        rendered_body = (
            _render_str(step.body, variables) if step.body is not None else None
        )
        rendered_json = (
            _render_obj(step.json_body, variables)
            if step.json_body is not None else None
        )

        if transport is not None:
            obs = transport(
                step, rendered_url, rendered_headers, rendered_body, rendered_json
            )
        else:
            p_entry = parse_scope_entry
            n_path = normalize_scope_path
            if p_entry is None or n_path is None:
                from .harness import _normalize_scope_path, _parse_scope_entry
                p_entry = p_entry or _parse_scope_entry
                n_path = n_path or _normalize_scope_path
            effective_session_id = step.session_id or default_session_id
            cookie_jar = None
            if session_store is not None and effective_session_id:
                cookie_jar = session_store.get(run_id, effective_session_id)
            obs = perform_observation(
                method=step.method,
                url=rendered_url,
                headers=rendered_headers,
                body=rendered_body,
                json_body=rendered_json,
                run_scope=r_scope,
                intent_scope=i_scope,
                parse_scope_entry=p_entry,
                normalize_scope_path=n_path,
                timeout=timeout,
                max_bytes=max_bytes,
                network_guard=network_guard,
                follow_redirects=step.follow_redirects,
                include_lasr_headers=include_lasr_headers,
                tls_impersonate=tls_impersonate,
                proxy_url=proxy_url,
                cookie_jar=cookie_jar,
                session_id=effective_session_id,
                identity_label=step.identity_label,
                fingerprint_salt=run_id,
            )

        extracted = extract_variables(obs, step.extract)
        variables.update(extracted)
        status = int(obs.get("status") or 0)
        expect_ok = (
            True if not step.expect_status else (status in step.expect_status)
        )
        traces.append({
            "index": idx,
            "step": step.name,
            "method": step.method,
            "url": obs.get("request_url") or rendered_url,
            "status": status,
            "expect_status": list(step.expect_status),
            "expect_status_ok": expect_ok,
            "body_sha256": obs.get("body_sha256", ""),
            "body_preview": str(redact_value(str(obs.get("body") or "")[:240])),
            "identity_label": obs.get("identity_label") or step.identity_label,
            "session_id": obs.get("session_id") or effective_session_id,
            "rsc_forge": bool(step.rsc_forge),
            "auth_fingerprints": obs.get("auth_fingerprints") or {},
            "extracted": redact_value(extracted),
        })

    invariant_results = evaluate_invariants(
        parsed_invariants, step_traces=traces, variables=variables
    )
    violations = [r for r in invariant_results if not r["passed"]]
    all_passed = len(violations) == 0

    return {
        "mode": mode,
        "target_step": target_step,
        "swap_with": swap_with,
        "steps_executed": len(traces),
        "invariants_checked": len(invariant_results),
        "passed": all_passed,
        "invariant_violations": violations,
        "invariant_results": invariant_results,
        "variables": redact_value(variables),
        "step_traces": traces,
        "_untrusted": True,
    }


def add_workflow_parser(sub: argparse._SubParsersAction[Any]) -> None:
    """Register ``lasr workflow-check`` CLI command."""
    p = sub.add_parser(
        "workflow-check",
        help="run a multi-step state-machine workflow & invariant verification spec",
    )
    p.add_argument("--spec", required=True,
                   help="JSON workflow spec with steps, invariants, and scope")
    p.add_argument(
        "--mode", default=None,
        choices=["normal", "skip_step", "replay_step",
                 "reorder_steps", "cross_actor_step"],
        help="override transition mutation mode from spec",
    )
    p.add_argument("--target-step", default=None,
                   help="step name targeted by skip/replay/reorder/cross-actor")
    p.add_argument("--swap-with", default=None,
                   help="second step name for reorder_steps mode")
    p.add_argument("--allow-private", action="store_true",
                   help="allow loopback/private destinations for local labs")
    p.add_argument("--json", action="store_true", help="emit structured JSON")


def cmd_workflow(args: argparse.Namespace) -> None:
    from .harness_observation import SessionJarStore

    raw = json.loads(Path(args.spec).read_text(encoding="utf-8"))
    if not isinstance(raw, Mapping):
        raise WorkflowError("workflow spec must be a JSON object")
    mode = args.mode or str(raw.get("mode") or "normal")
    target_step = args.target_step or raw.get("target_step")
    swap_with = args.swap_with or raw.get("swap_with")
    scope = list(raw.get("scope") or ())
    guard = NetworkGuard(allow_private=bool(args.allow_private))
    sessions = SessionJarStore()
    report = run_workflow_check(
        steps=raw.get("steps") or (),
        invariants=raw.get("invariants") or (),
        mode=mode,
        target_step=target_step,
        swap_with=swap_with,
        repeat_count=int(raw.get("repeat_count") or 2),
        alt_session_id=raw.get("alt_session_id"),
        alt_identity_label=raw.get("alt_identity_label"),
        alt_headers=raw.get("alt_headers"),
        initial_vars=raw.get("initial_vars"),
        run_scope=scope,
        network_guard=guard,
        timeout=float(raw.get("timeout") or 10.0),
        session_store=sessions,
    )
    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
        return
    status_str = "PASS" if report["passed"] else "VIOLATION"
    print(
        f"workflow-check [{status_str}] mode={report['mode']} "
        f"steps={report['steps_executed']} "
        f"invariants={report['invariants_checked']} "
        f"violations={len(report['invariant_violations'])}"
    )
    for item in report["invariant_results"]:
        mark = "OK" if item["passed"] else "FAIL"
        print(f"  [{mark}] {item['name']} ({item['kind']}): {item['detail']}")
