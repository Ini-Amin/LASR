"""Executable vulnerability playbooks and derived attack-chain graphs.

Playbooks are deterministic, bounded tool sequences. Every step executes
through ``ToolExecutor.execute`` so scope, policy, approval, evidence, pacing,
and budget gates apply exactly as they do to direct tool calls. The runner
records ``playbook.started``, ``playbook.step``, and ``playbook.completed``
events, and stop conditions can halt a playbook before later steps run.

``derive_attack_chains`` replays recorded findings, facts, surface inventory,
and playbook completions to build a deterministic escalation graph. This
module is stdlib-only and does no network I/O itself.
"""
from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from typing import Any, Iterable
from urllib.parse import urlsplit

from .coverage import classify_text

ESCALATION_CLASSES = (
    "info_disclosure", "recon", "misconfig", "auth", "access_control",
    "injection", "xss", "ssrf", "business_logic", "other",
)
_CLASS_RANK = {name: index for index, name in enumerate(ESCALATION_CLASSES)}
_PLACEHOLDER_RE = re.compile(r"\{\{\s*([^{}]+?)\s*\}\}")
_STATUS_OP_RE = re.compile(
    r"^status\s*(==|!=|>=|<=|>|<|in|not\s+in)\s*(.+)$", re.I)
_URL_RE = re.compile(r"https?://[^\s'\"<>)]+")
_PATH_RE = re.compile(r"(?<![\w.])/[A-Za-z0-9_\-./~%{}:]+(?:\?[^\s'\"<>)]*)?")
_METHODS = {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}


@dataclass(frozen=True)
class PlaybookStep:
    step_id: str
    tool: str
    args_template: dict[str, Any] = field(default_factory=dict)
    stop_if: Any = None


@dataclass(frozen=True)
class Playbook:
    name: str
    title: str
    vuln_class: str
    description: str
    preconditions: tuple[str, ...] = ()
    steps: tuple[PlaybookStep, ...] = ()
    finding_hint: str = ""


def builtin_playbooks() -> dict[str, Playbook]:
    """Return LASR-authored builtin playbooks keyed by name."""
    books = [
        Playbook(
            name="auth-baseline",
            title="Authentication baseline comparison",
            vuln_class="auth",
            description=("Fetch the target anonymously and as the supplied "
                         "identity to establish an authentication baseline."),
            preconditions=("Target URL returns an auth-sensitive response",),
            steps=(
                PlaybookStep("baseline", "http_request", {
                    "method": "GET", "url": "{{url}}",
                    "headers": {"X-LASR-Probe": "{{marker}}"}}),
                PlaybookStep("authenticated", "http_request", {
                    "method": "GET", "url": "{{url}}",
                    "identity": "{{identity}}",
                    "headers": {"X-LASR-Probe": "{{marker}}"}}),
            ),
            finding_hint=("Compare status and evidence hashes between the "
                          "anonymous and authenticated baseline responses.")),
        Playbook(
            name="access-control-compare",
            title="Access control identity comparison",
            vuln_class="access_control",
            description=("Request the same endpoint as anonymous and as the "
                         "supplied identity to spot access-control differences."),
            preconditions=("An operator identity is configured for comparison",
                           ),
            steps=(
                PlaybookStep("anonymous", "http_request", {
                    "method": "GET", "url": "{{url}}",
                    "headers": {"X-LASR-Probe": "{{marker}}"}}),
                PlaybookStep("authenticated", "http_request", {
                    "method": "GET", "url": "{{url}}",
                    "identity": "{{identity}}",
                    "headers": {"X-LASR-Probe": "{{marker}}"}}),
                PlaybookStep("compare", "identity_diff", {
                    "method": "GET", "url": "{{url}}"}),
            ),
            finding_hint=("A status or body difference across identities is "
                          "a candidate BOLA/BFLA finding; verify ownership.")),
        Playbook(
            name="injection-differential",
            title="Injection differential probe",
            vuln_class="injection",
            description=("Characterize first: send a benign unique marker "
                         "(no payload), record raw reflection-vs-DOM "
                         "execution as a characterization fact, and only "
                         "then vary the probe to compare status, timing, "
                         "and response hashes."),
            preconditions=("Target accepts input parameters or headers",
                           "Benign-marker characterization recorded before "
                           "any payload variant (raw vs DOM differential)",),
            steps=(
                PlaybookStep("baseline", "http_request", {
                    "method": "GET", "url": "{{url}}"}),
                PlaybookStep("probe", "http_request", {
                    "method": "GET", "url": "{{url}}",
                    "headers": {
                        "X-LASR-Probe": "{{marker}}",
                        "X-LASR-Quote": "{{marker}}'\""}}),
            ),
            finding_hint=("A status, body, or timing delta between baseline "
                          "and probe is a candidate injection signal.")),
        Playbook(
            name="xss-reflection",
            title="Marker reflection check",
            vuln_class="xss",
            description=("Send a unique LASR marker in a query parameter, "
                         "record raw reflection and DOM execution in a "
                         "characterization fact, and stop early when the "
                         "marker is reflected."),
            preconditions=("Target reflects query or header input",
                           "Benign-marker characterization (raw reflection "
                           "+ DOM execution) recorded before any XSS "
                           "payload intent",),
            steps=(
                PlaybookStep("reflected", "http_request", {
                    "method": "GET",
                    "url": "{{url}}?lasr_probe={{marker}}"},
                    stop_if={"contains": "{{marker}}"}),
                PlaybookStep("followup", "http_request", {
                    "method": "GET", "url": "{{url}}",
                    "headers": {"X-LASR-Probe": "{{marker}}"}}),
            ),
            finding_hint=("Marker reflection alone is not XSS; a finding "
                          "requires benign-marker execution evidence in "
                          "the DOM/dialog - a sink present in a bundle "
                          "is not sufficient.")),
        Playbook(
            name="ssrf-callback",
            title="Callback and redirect probe",
            vuln_class="ssrf",
            description=("Send a marker-bearing request and an optional "
                         "operator callback URL to probe server-side fetch. "
                         "Scheme selection order: http/https control first, "
                         "then cloud metadata, file://, IPv4 encodings "
                         "(decimal/octal/hex), userinfo confusion, redirect "
                         "chains; dict/gopher last (raw-protocol probes, "
                         "authorized labs only, stop at first response). "
                         "Confirm blind hits via the OOB callback."),
            preconditions=("Target accepts a URL-like parameter or redirect",),
            steps=(
                PlaybookStep("issue", "oob_issue", {
                    "label": "{{marker}}"}),
                PlaybookStep("probe", "http_request", {
                    "method": "GET", "url": "{{url}}",
                    "headers": {
                        "X-LASR-Probe": "{{marker}}",
                        "X-LASR-Callback": "{{params.callback_url}}"},
                    "follow_redirects": True}),
            ),
            finding_hint=("A callback hit or redirect to an operator URL is "
                          "the confirmation path; correlate OOB tokens.")),
        Playbook(
            name="waf-parser-differential",
            title="WAF vs backend parser differential",
            vuln_class="injection",
            description=("Distinguish WAF-layer blocking from app-layer "
                         "handling by submitting the SAME benign marker "
                         "through parser-variant transports (content-type "
                         "switching, duplicate parameters, encoding "
                         "layers, comment separators). A variant that "
                         "passes while the baseline is blocked proves a "
                         "WAF/backend parser discrepancy worth escalating; "
                         "uniform blocking indicates signature coverage, "
                         "not necessarily app-layer safety."),
            preconditions=("Benign-marker characterization recorded first",
                           "Target reflects or accepts the marker parameter",),
            steps=(
                PlaybookStep("baseline", "http_request", {
                    "method": "GET", "url": "{{url}}?q={{marker}}"}),
                PlaybookStep("content-type-switch", "http_request", {
                    "method": "POST", "url": "{{url}}",
                    "body": "{{marker}}",
                    "headers": {"Content-Type": "text/plain"}}),
                PlaybookStep("hpp-duplicate-param", "http_request", {
                    "method": "GET",
                    "url": "{{url}}?q=benign&q={{marker}}"}),
                PlaybookStep("encoding-differential", "http_request", {
                    "method": "GET",
                    "url": "{{url}}?q=%2527{{marker}}"}),
                PlaybookStep("comment-separator", "http_request", {
                    "method": "GET",
                    "url": "{{url}}?q='/***/{{marker}}"}),
                PlaybookStep("chunked-framing", "http_request", {
                    "method": "POST", "url": "{{url}}",
                    "body": "{{marker}}", "chunked": True}),
                PlaybookStep("h2-profile-differential", "http_request", {
                    "method": "GET", "url": "{{url}}?q={{marker}}",
                    "tls_impersonate": "chrome"}),
            ),
            finding_hint=("Record which variants were blocked vs reflected; "
                          "a single passing variant after a baseline block "
                          "is a parser-differential lead for the payload "
                          "intent, not a finding by itself. Chunked framing "
                          "and HTTP/2 profile steps cover the transport-"
                          "framing layer; CL.TE/TE.CL desync probes belong "
                          "to the exploit_verify smuggling mode (raw "
                          "socket timing), not this playbook.")),
        Playbook(
            name="ssti-engine-fingerprint",
            title="SSTI engine fingerprint before RCE",
            vuln_class="injection",
            description=("Identify the template engine family with benign "
                         "math probes BEFORE any RCE payload: {{7*7}} "
                         "families (Jinja2/Twig/Tornado), ${7*7} families "
                         "(Freemarker/Velocity/EL), ERB/Mako shapes. Match "
                         "the 49 response (and error dialect) to the engine, "
                         "then use that engine's cards from the ssti "
                         "payload pack - never spray generic RCE chains."),
            preconditions=("Benign-marker characterization recorded first",
                           "Input reaches a template render path",),
            steps=(
                PlaybookStep("probe-brace", "http_request", {
                    "method": "GET",
                    "url": "{{url}}?q=%7B%7B7*7%7D%7D"}),
                PlaybookStep("probe-dollar", "http_request", {
                    "method": "GET",
                    "url": "{{url}}?q=$%7B7*7%7D"}),
                PlaybookStep("probe-erb", "http_request", {
                    "method": "GET",
                    "url": "{{url}}?q=%3C%25=7*7%25%3E"}),
            ),
            finding_hint=("A 49 response fingerprints the family only; "
                          "escalate solely with that engine's technique "
                          "after benign-marker confirmation.")),
        Playbook(
            name="misconfig-headers",
            title="Security header and method check",
            vuln_class="misconfig",
            description=("Inspect response headers on GET and OPTIONS to "
                         "surface missing or permissive security posture."),
            preconditions=("Target responds over HTTP",),
            steps=(
                PlaybookStep("headers", "http_request", {
                    "method": "GET", "url": "{{url}}"}),
                PlaybookStep("options", "http_request", {
                    "method": "OPTIONS", "url": "{{url}}"}),
            ),
            finding_hint=("Missing headers or permissive OPTIONS are "
                          "low/medium findings; cite exact response headers.")),
    ]
    return {book.name: book for book in sorted(books, key=lambda item: item.name)}


def _lookup(path: str, context: dict[str, Any]) -> Any:
    current: Any = context
    for part in str(path or "").split("."):
        if isinstance(current, dict) and part in current:
            current = current[part]
        else:
            return ""
    return current


def resolve_template(value: Any, context: dict[str, Any]) -> Any:
    """Resolve {{url}}, {{identity}}, {{marker}}, {{prev.*}}, {{params.*}}."""
    if isinstance(value, str):
        whole = _PLACEHOLDER_RE.fullmatch(value.strip())
        if whole:
            resolved = _lookup(whole.group(1), context)
            if resolved is None:
                return ""
            if isinstance(resolved, (dict, list, tuple, bool, int, float)):
                return resolved
            return str(resolved)
        return _PLACEHOLDER_RE.sub(
            lambda match: str(_lookup(match.group(1), context) or ""), value)
    if isinstance(value, dict):
        return {str(key): resolve_template(item, context)
                for key, item in value.items()}
    if isinstance(value, list):
        return [resolve_template(item, context) for item in value]
    if isinstance(value, tuple):
        return [resolve_template(item, context) for item in value]
    return value


def _get_path(data: Any, path: str) -> Any:
    current = data
    for part in str(path or "").split("."):
        if isinstance(current, dict) and part in current:
            current = current[part]
        else:
            return None
    return current


def _as_int(value: Any) -> int | None:
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _parse_value_list(raw: str) -> list[int]:
    text = str(raw or "").strip().strip("[]()")
    values: list[int] = []
    for piece in text.split(","):
        parsed = _as_int(piece.strip())
        if parsed is not None:
            values.append(parsed)
    return values


def evaluate_stop(condition: Any, result: dict[str, Any],
                  context: dict[str, Any] | None = None) -> bool:
    """Evaluate a bounded stop condition against one step result."""
    if condition is None or condition is False:
        return False
    context = context or {}
    if callable(condition):
        try:
            return bool(condition(result))
        except TypeError:
            return bool(condition(result, context))
    if isinstance(condition, str):
        text = str(resolve_template(condition, context)).strip()
        if not text or text.lower() in {"never", "false"}:
            return False
        if text.lower() in {"always", "true"}:
            return True
        if text.lower() == "error":
            return bool(result.get("error"))
        if text.lower().startswith("contains:"):
            needle = text.split(":", 1)[1]
            body = result.get("body")
            hay = body if isinstance(body, str) else json.dumps(
                result, default=str, sort_keys=True)
            return bool(needle) and needle in hay
        match = _STATUS_OP_RE.match(text)
        if match:
            operator = match.group(1).lower().replace("  ", " ")
            rhs = match.group(2).strip()
            status = result.get("status")
            if operator in {"in", "not in"}:
                values = _parse_value_list(rhs)
                present = status in values
                return present if operator == "in" else not present
            expected = _as_int(rhs)
            actual = _as_int(status)
            if expected is None or actual is None:
                return False
            if operator == "==":
                return actual == expected
            if operator == "!=":
                return actual != expected
            if operator == ">=":
                return actual >= expected
            if operator == "<=":
                return actual <= expected
            if operator == ">":
                return actual > expected
            if operator == "<":
                return actual < expected
        if text in result:
            return bool(result.get(text))
        return False
    if isinstance(condition, dict):
        rules = resolve_template(condition, context)
        for key, expected in rules.items():
            if key == "error":
                has_error = bool(result.get("error"))
                if bool(expected) != has_error:
                    return False
            elif key == "status":
                if isinstance(expected, list):
                    if result.get("status") not in expected:
                        return False
                elif result.get("status") != expected:
                    return False
            elif key == "status_in":
                if result.get("status") not in (expected or []):
                    return False
            elif key == "status_not_in":
                if result.get("status") in (expected or []):
                    return False
            elif key == "contains":
                body = result.get("body")
                hay = body if isinstance(body, str) else json.dumps(
                    result, default=str, sort_keys=True)
                if str(expected) not in hay:
                    return False
            elif key == "exists":
                if not _get_path(result, str(expected)):
                    return False
            elif key == "equals":
                if isinstance(expected, dict):
                    for field_name, wanted in expected.items():
                        if _get_path(result, field_name) != wanted:
                            return False
                else:
                    if result.get("status") != expected:
                        return False
            elif key == "any":
                items = expected if isinstance(expected, list) else [expected]
                if not any(evaluate_stop(item, result, context)
                           for item in items):
                    return False
            elif key == "all":
                items = expected if isinstance(expected, list) else [expected]
                if not all(evaluate_stop(item, result, context)
                           for item in items):
                    return False
            else:
                if _get_path(result, key) != expected:
                    return False
        return True
    return bool(condition)


def _marker_for(run_id: str, playbook: Playbook, url: str,
                identity: str) -> str:
    seed = f"{run_id}|{playbook.name}|{url}|{identity}".encode("utf-8")
    return "lasr-" + hashlib.sha1(seed).hexdigest()[:12]


def _summary_step(step_id: str, tool: str, index: int,
                  result: dict[str, Any], *, dry_run: bool,
                  stopped: bool, args: Any) -> dict[str, Any]:
    item: dict[str, Any] = {
        "index": index, "step_id": step_id, "tool": tool,
        "status": result.get("status"),
        "error": result.get("error"),
        "evidence_sha256": str(result.get("evidence_sha256") or ""),
        "dry_run": dry_run, "stopped": stopped,
    }
    if dry_run:
        item["resolved_args"] = args
    return item


class PlaybookRunner:
    """Execute one playbook through ToolExecutor, recording each step."""

    def __init__(self, tools: Any, store: Any, run_id: str):
        self.tools = tools
        self.store = store
        self.run_id = run_id

    def run(self, playbook: Playbook | str, *, url: str,
            identity: str = "", params: dict[str, Any] | None = None,
            dry_run: bool = False,
            caller_context: dict[str, Any] | None = None) -> dict[str, Any]:
        if isinstance(playbook, str):
            books = builtin_playbooks()
            if playbook not in books:
                return {"error": "unknown_playbook", "playbook": playbook,
                        "available": sorted(books)}
            playbook = books[playbook]
        caller_ctx = dict(caller_context or {})
        reserve_inner = caller_ctx.get("_reserve_inner_tool")
        params = dict(params or {})
        marker = str(params.get("marker") or _marker_for(
            self.run_id, playbook, url, identity))
        context: dict[str, Any] = {
            "url": url, "identity": str(identity or ""), "marker": marker,
            "params": params, "prev": {},
        }
        self.store.append("playbook.started", {
            "run_id": self.run_id, "playbook": playbook.name,
            "title": playbook.title, "vuln_class": playbook.vuln_class,
            "url": url, "identity": str(identity or ""),
            "marker": marker, "dry_run": bool(dry_run),
            "step_count": len(playbook.steps)})
        step_summaries: list[dict[str, Any]] = []
        prev: dict[str, Any] = {}
        stopped = False
        stop_step = ""
        stop_reason: Any = None
        budget_stopped = False
        for index, step in enumerate(playbook.steps):
            context["prev"] = prev
            resolved_args = resolve_template(step.args_template, context)
            if not isinstance(resolved_args, dict):
                resolved_args = {"value": resolved_args}
            if dry_run:
                result: dict[str, Any] = {
                    "dry_run": True, "tool": step.tool,
                    "resolved_args": resolved_args}
            else:
                if callable(reserve_inner):
                    budget_error = reserve_inner(step.tool)
                    if budget_error is not None:
                        budget_stopped = True
                        stopped = True
                        stop_step = step.step_id
                        stop_reason = str(budget_error.get("error") or "budget_stopped")
                        break
                step_context = {
                    **{k: v for k, v in caller_ctx.items()
                       if k != "_reserve_inner_tool"},
                    "role": caller_ctx.get("role") or "playbook",
                    "playbook": playbook.name,
                    "step_id": step.step_id,
                }
                result = self.tools.execute(
                    step.tool, resolved_args, step_context)
                if not isinstance(result, dict):
                    result = {"result": result}
            condition_resolved = resolve_template(step.stop_if, context) \
                if step.stop_if is not None else None
            trigger = evaluate_stop(condition_resolved, result, context)
            if trigger:
                stopped = True
                stop_step = step.step_id
                stop_reason = (step.stop_if if isinstance(step.stop_if, str)
                               else "condition")
            summary = _summary_step(
                step.step_id, step.tool, index, result, dry_run=dry_run,
                stopped=trigger, args=resolved_args)
            step_summaries.append(summary)
            self.store.append("playbook.step", {
                "run_id": self.run_id, "playbook": playbook.name,
                "step_id": step.step_id, "index": index,
                "tool": step.tool, "args": resolved_args,
                "status": result.get("status"),
                "error": result.get("error"),
                "evidence_sha256": str(result.get("evidence_sha256") or ""),
                "dry_run": bool(dry_run), "stop": trigger})
            prev = result
            context["prev"] = prev
            if trigger:
                break
        completed = {
            "playbook": playbook.name, "title": playbook.title,
            "vuln_class": playbook.vuln_class, "url": url,
            "identity": str(identity or ""), "marker": marker,
            "dry_run": bool(dry_run), "steps": step_summaries,
            "steps_run": len(step_summaries), "stopped": stopped,
            "stop_step": stop_step, "stop_reason": stop_reason,
            "budget_stopped": budget_stopped,
            "finding_hint": playbook.finding_hint,
        }
        self.store.append("playbook.completed", {
            "run_id": self.run_id, "playbook": playbook.name,
            "vuln_class": playbook.vuln_class, "url": url,
            "identity": str(identity or ""), "dry_run": bool(dry_run),
            "steps_run": len(step_summaries), "stopped": stopped,
            "stop_step": stop_step,
            "evidence_hashes": [item["evidence_sha256"]
                                for item in step_summaries
                                if item.get("evidence_sha256")]})
        return completed


def _event_in_run(event: Any, run_id: str) -> bool:
    if not run_id:
        return True
    return str((event.payload or {}).get("run_id") or "") == str(run_id)


def _extract_target(text: str) -> tuple[str, str]:
    """Extract (host, path) from free text or a URL/path reference."""
    body = str(text or "")
    match = _URL_RE.search(body)
    if match:
        try:
            parsed = urlsplit(match.group(0).rstrip(".,;:"))
        except ValueError:
            parsed = None
        if parsed is not None and parsed.hostname:
            host = parsed.netloc.lower()
            return host, parsed.path.rstrip("/") or "/"
    path_match = _PATH_RE.search(body)
    if path_match:
        raw = path_match.group(0)
        try:
            parsed = urlsplit(raw)
        except ValueError:
            parsed = None
        path = parsed.path if parsed is not None else raw
        return "", (path.rstrip("/") or "/")
    return "", ""


def _normalize_path(path: str) -> str:
    text = str(path or "").strip()
    if not text:
        return "/"
    if "://" in text:
        try:
            text = urlsplit(text).path or "/"
        except ValueError:
            text = "/"
    if not text.startswith("/"):
        text = "/" + text
    text = re.sub(r"/{2,}", "/", text)
    if len(text) > 1:
        text = text.rstrip("/") or "/"
    return text


def _primary_class(classes: Iterable[str]) -> str:
    found = [name for name in classes if name in _CLASS_RANK]
    if not found:
        return "other"
    return sorted(found, key=lambda name: _CLASS_RANK[name])[0]


def _as_class_list(raw: Any) -> list[str]:
    if isinstance(raw, str):
        values = [part.strip() for part in raw.split(",") if part.strip()]
    elif isinstance(raw, (list, tuple, set)):
        values = [str(part).strip() for part in raw if str(part).strip()]
    else:
        values = []
    return [value for value in values if value in _CLASS_RANK] or ["other"]


def derive_attack_chains(store: Any, run_id: str = "") -> dict[str, Any]:
    """Derive a deterministic attack-chain graph from recorded events."""
    event_types = ["hunt.finding", "hunt.fact", "surface.inventory",
                   "playbook.completed"]
    if hasattr(store, "events_by_type"):
        events = store.events_by_type(event_types)
    else:
        events = [event for event in store.list_events(limit=1_000_000)
                  if event.event_type in event_types]
    nodes_by_id: dict[str, dict[str, Any]] = {}

    def add_node(node_id: str, kind: str, label: str, classes: list[str],
                 *, host: str = "", path: str = "",
                 attributes: dict[str, Any] | None = None) -> None:
        if not node_id or node_id in nodes_by_id:
            return
        normalized_classes = _as_class_list(classes)
        primary = _primary_class(normalized_classes)
        ordered_classes = sorted(
            normalized_classes, key=lambda name: _CLASS_RANK.get(name, 99))
        nodes_by_id[node_id] = {
            "id": node_id, "kind": kind, "label": str(label or "")[:200],
            "class": primary, "classes": ordered_classes,
            "host": str(host or "").lower(),
            "path": _normalize_path(path) if path else "",
            "attributes": dict(attributes or {}),
        }

    for event in events:
        payload = event.payload or {}
        if not _event_in_run(event, run_id):
            continue
        etype = event.event_type
        if etype == "surface.inventory":
            evidence = str(payload.get("evidence_sha256") or "")
            for spec in payload.get("endpoints") or []:
                if not isinstance(spec, dict):
                    continue
                host = str(spec.get("host") or "").lower()
                method = str(spec.get("method") or "GET").upper()
                path = _normalize_path(str(spec.get("path") or "/"))
                if not host:
                    continue
                row = f"{method} {host}{path}"
                add_node(
                    f"endpoint:{row}", "endpoint", row, ["recon"],
                    host=host, path=path,
                    attributes={
                        "row": row, "method": method, "host": host,
                        "path": path,
                        "source": str(spec.get("source") or ""),
                        "evidence_sha256": evidence})
        elif etype == "hunt.finding":
            finding_id = str(payload.get("id") or f"finding:{event.seq}")
            title = str(payload.get("title") or "")
            description = str(payload.get("description") or "")
            verification = str(payload.get("verification_method") or "")
            raw_url = ""
            endpoint = str(payload.get("endpoint") or "")
            replay = payload.get("replay_request")
            if isinstance(replay, dict):
                raw_url = str(replay.get("url") or "")
            target_text = " ".join([raw_url, endpoint, title, description])
            host, path = _extract_target(target_text)
            classes = _as_class_list(payload.get("vuln_class")) \
                if payload.get("vuln_class") else classify_text(
                    " ".join([title, description, verification]))
            add_node(
                f"finding:{finding_id}", "finding", title or finding_id,
                classes, host=host, path=path,
                attributes={
                    "severity": str(payload.get("severity") or ""),
                    "status": str(payload.get("status") or ""),
                    "evidence_sha256": str(
                        payload.get("evidence_sha256") or ""),
                    "intent_id": payload.get("intent_id")})
        elif etype == "hunt.fact":
            fact_id = str(payload.get("id") or f"fact:{event.seq}")
            text = str(payload.get("text") or "")
            host, path = _extract_target(
                " ".join([str(payload.get("source") or ""), text]))
            add_node(
                f"fact:{fact_id}", "fact", text[:120] or fact_id,
                classify_text(text), host=host, path=path,
                attributes={
                    "source": str(payload.get("source") or ""),
                    "evidence_sha256": str(
                        payload.get("evidence_sha256") or ""),
                    "intent_id": payload.get("intent_id")})
        elif etype == "playbook.completed":
            name = str(payload.get("playbook") or f"playbook:{event.seq}")
            node_id = f"playbook:{name}:{event.seq}"
            url = str(payload.get("url") or "")
            host, path = _extract_target(url)
            classes = _as_class_list(payload.get("vuln_class")) \
                if payload.get("vuln_class") else classify_text(name)
            hashes = payload.get("evidence_hashes") or []
            add_node(
                node_id, "playbook", name, classes, host=host, path=path,
                attributes={
                    "steps_run": int(payload.get("steps_run") or 0),
                    "stopped": bool(payload.get("stopped")),
                    "dry_run": bool(payload.get("dry_run")),
                    "evidence_hashes": list(hashes)})

    nodes = sorted(nodes_by_id.values(),
                   key=lambda node: (_CLASS_RANK.get(node["class"], 99),
                                     node["id"]))

    def shares_endpoint(left: dict[str, Any], right: dict[str, Any]) -> bool:
        left_path = left.get("path") or ""
        right_path = right.get("path") or ""
        if not left_path or not right_path or left_path != right_path:
            return False
        left_host = left.get("host") or ""
        right_host = right.get("host") or ""
        return not left_host or not right_host or left_host == right_host

    def shares_host(left: dict[str, Any], right: dict[str, Any]) -> bool:
        left_host = left.get("host") or ""
        right_host = right.get("host") or ""
        return bool(left_host) and left_host == right_host

    edge_map: dict[tuple[str, str, str], dict[str, Any]] = {}

    def add_edge(source: str, target: str, relation: str,
                 attributes: dict[str, Any] | None = None) -> None:
        key = (source, target, relation)
        if key not in edge_map:
            edge_map[key] = {
                "source": source, "target": target, "relation": relation,
                "attributes": dict(attributes or {})}

    capped_nodes = nodes[:250]
    for index, left in enumerate(capped_nodes):
        for right in capped_nodes[index + 1:]:
            same_endpoint = shares_endpoint(left, right)
            same_host = shares_host(left, right)
            if not same_endpoint and not same_host:
                continue
            shared = ("endpoint" if same_endpoint
                      else "host")
            if same_endpoint:
                add_edge(left["id"], right["id"], "shares_endpoint",
                         {"host": left.get("host") or right.get("host") or "",
                          "path": left.get("path") or right.get("path") or ""})
            elif same_host:
                add_edge(left["id"], right["id"], "shares_host",
                         {"host": left.get("host") or right.get("host") or ""})
            left_rank = _CLASS_RANK.get(left["class"], 99)
            right_rank = _CLASS_RANK.get(right["class"], 99)
            if left_rank == right_rank:
                continue
            if left_rank < right_rank:
                add_edge(left["id"], right["id"], "escalates_to",
                         {"from_class": left["class"],
                          "to_class": right["class"],
                          "shared": shared})
            else:
                add_edge(right["id"], left["id"], "escalates_to",
                         {"from_class": right["class"],
                          "to_class": left["class"],
                          "shared": shared})

    edges = [edge_map[key] for key in sorted(edge_map)]

    outgoing: dict[str, list[str]] = {}
    incoming: dict[str, list[str]] = {}
    for edge in edges:
        if edge["relation"] != "escalates_to":
            continue
        outgoing.setdefault(edge["source"], []).append(edge["target"])
        incoming.setdefault(edge["target"], []).append(edge["source"])
    for mapping in (outgoing, incoming):
        for key in mapping:
            mapping[key] = sorted(
                set(mapping[key]),
                key=lambda node_id: (
                    _CLASS_RANK.get(nodes_by_id[node_id]["class"], 99),
                    node_id))

    chains: list[dict[str, Any]] = []
    seen_paths: set[tuple[str, ...]] = set()
    roots = sorted(
        [node["id"] for node in capped_nodes if node["id"] not in incoming],
        key=lambda node_id: (
            _CLASS_RANK.get(nodes_by_id[node_id]["class"], 99), node_id))

    def walk(path: list[str]) -> None:
        if len(chains) >= 50:
            return
        current = path[-1]
        next_nodes = [target for target in outgoing.get(current, [])
                      if target not in path]
        if not next_nodes:
            if len(path) >= 2:
                key = tuple(path)
                if key not in seen_paths:
                    seen_paths.add(key)
                    chains.append({
                        "id": "chain:" + ">".join(key),
                        "nodes": list(path),
                        "classes": [nodes_by_id[node_id]["class"]
                                    for node_id in path],
                    })
            return
        for target in next_nodes:
            if len(path) >= 12:
                break
            walk(path + [target])

    for root in roots:
        if len(chains) >= 50:
            break
        walk([root])
    chains.sort(key=lambda chain: (len(chain["nodes"]), chain["id"]))
    summary = {
        "nodes": len(nodes), "edges": len(edges), "chains": len(chains),
        "classes": sorted({node["class"] for node in nodes},
                          key=lambda name: _CLASS_RANK.get(name, 99)),
        "kinds": sorted({node["kind"] for node in nodes}),
    }
    return {
        "nodes": nodes, "edges": edges, "chains": chains,
        "count": len(chains), "summary": summary,
    }


class AttackChainGraph:
    """Read-only projection wrapper around derived attack chains."""

    def __init__(self, data: dict[str, Any] | None = None):
        self.data = dict(data or {
            "nodes": [], "edges": [], "chains": [], "count": 0,
            "summary": {"nodes": 0, "edges": 0, "chains": 0,
                        "classes": [], "kinds": []}})

    @classmethod
    def from_store(cls, store: Any, run_id: str = "") -> "AttackChainGraph":
        return cls(derive_attack_chains(store, run_id))

    @property
    def summary(self) -> dict[str, Any]:
        return dict(self.data.get("summary") or {})

    def to_dict(self) -> dict[str, Any]:
        return {
            "nodes": list(self.data.get("nodes") or []),
            "edges": list(self.data.get("edges") or []),
            "chains": list(self.data.get("chains") or []),
            "count": int(self.data.get("count") or 0),
            "summary": self.summary,
        }
