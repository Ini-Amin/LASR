"""Conflict-preserving WAF/authorization evidence reconciliation.

Clean-room Python adaptation of the corroboration model scanned in
BaaRai/ARTEX (AGPL-3.0 design concept; no code copied). The function is an
offline pure function: it joins an approved request record against observed
receiver/WAF log rows and refuses to call a user-agent-only hit corroborated.

Verdict vocabulary:
- ``corroborated``: unique request id, source, exact origin, UTC window and
  activity all match one approved request.
- ``candidate``: user-agent matches the expected value but no approved
  request corroborates it; a user agent is self-declared, never proof.
- ``outside``: another source, or outside the approved origin/time window.
- ``unmatched``: no independent match and no matching user agent.
- ``unresolved``: duplicate ids, missing/ambiguous fields, conflicting rows.
"""
from __future__ import annotations

from collections import Counter
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlsplit

VERDICTS = ("corroborated", "candidate", "outside", "unmatched", "unresolved")


def _text(value: Any) -> str:
    return value.strip() if isinstance(value, str) else ""


def _identifier(value: Any) -> str | None:
    text = _text(value)
    return text or None


def _origin(value: Any) -> str | None:
    text = _text(value)
    if not text:
        return None
    parsed = urlsplit(text)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        return None
    if parsed.path not in {"", "/"} or parsed.query or parsed.fragment \
            or parsed.username or parsed.password:
        return None
    host = parsed.hostname.lower()
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    port = f":{parsed.port}" if parsed.port is not None else ""
    return f"{parsed.scheme}://{host}{port}"


def _utc(value: Any) -> datetime | None:
    text = _text(value)
    if not text:
        return None
    if text.endswith(("Z", "z")):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return None
    return parsed.astimezone(timezone.utc)


def _activity_from_mapping(item: dict[str, Any]) -> str | None:
    explicit = _text(item.get("activity"))
    if explicit:
        return explicit
    return None


def _objects(value: Any, name: str) -> list[dict[str, Any]]:
    if value is None:
        return []
    if not isinstance(value, list) or any(not isinstance(item, dict) for item in value):
        raise ValueError(f"{name} must be a list of objects")
    return value


def _user_agent_status(event: dict[str, Any], expected: str | None) -> str:
    value = _text(event.get("user_agent"))
    if not value:
        return "missing"
    if expected is None:
        return "indeterminate"
    return "exact" if value == expected else "different"


def reconcile_waf_evidence(run: dict[str, Any],
                           events: list[dict[str, Any]]) -> dict[str, Any]:
    """Join an approved request window against observed WAF/log rows.

    Counts are computed before scope filtering so conflicting rows remain
    visible. Rows are never dropped; every input row gets a verdict and reason.
    """
    if not isinstance(run, dict):
        raise ValueError("run must be an object")
    asset = _origin(run.get("origin"))
    source = _text(run.get("source"))
    if not asset or not source:
        raise ValueError("run requires an exact HTTP(S) origin and source")
    expected_ua = run.get("expected_user_agent")
    if expected_ua is not None:
        if not isinstance(expected_ua, str) or not expected_ua.strip():
            raise ValueError("expected_user_agent must be a nonempty value when supplied")
        expected_ua = expected_ua.strip()
    start = _utc(run.get("start_utc"))
    end = _utc(run.get("end_utc"))
    if start is None or end is None or start >= end:
        raise ValueError("run requires valid UTC timestamps with start_utc before end_utc")
    requests = _objects(run.get("requests"), "run.requests")
    if not requests:
        raise ValueError("run.requests must contain an approved activity")
    observed = _objects(events, "events")

    run_ids = Counter(_identifier(item.get("request_id")) for item in requests)
    edge_ids = Counter(_identifier(item.get("request_id"))
                       for item in observed
                       if _text(item.get("source")) == source)
    uncertain_ids = {_identifier(item.get("request_id"))
                     for item in observed
                     if not _text(item.get("source"))
                     and _identifier(item.get("request_id"))}
    approved = {_identifier(item.get("request_id")):
                _activity_from_mapping(item) for item in requests}

    counts = {verdict: 0 for verdict in VERDICTS}
    rows: list[dict[str, Any]] = []
    reasons: dict[str, str] = {}
    for number, event in enumerate(observed, 1):
        rid = _identifier(event.get("request_id"))
        ua = _user_agent_status(event, expected_ua)
        when = _utc(event.get("time"))
        where = _origin(event.get("origin"))
        what = _activity_from_mapping(event)
        action = _text(event.get("action")) or None
        event_source = _text(event.get("source"))
        verdict, reason = "unresolved", ""
        if not event_source:
            reason = "missing_source"
        elif event_source != source:
            verdict, reason = "outside", "other_source"
        elif rid is None:
            reason = "missing_request_id"
        elif edge_ids[rid] > 1 or run_ids[rid] > 1:
            reason = "duplicate_id"
        elif rid in uncertain_ids:
            reason = "ambiguous_source"
        elif not where or when is None or what is None or action is None:
            reason = "incomplete_event"
        elif where != asset or not start <= when < end:
            if rid in approved:
                reason = "conflicting_scope_or_time"
            else:
                verdict, reason = "outside", "outside_scope_or_time"
        elif rid in approved:
            if approved[rid] is None:
                reason = "incomplete_run_request"
            elif approved[rid] != what:
                reason = "conflicting_activity"
            else:
                verdict, reason = "corroborated", "request_match"
        elif ua == "exact":
            verdict, reason = "candidate", "user_agent_only"
        elif expected_ua is None or ua == "different":
            verdict, reason = "unmatched", "no_independent_match"
        elif ua == "missing":
            reason = "missing_user_agent_and_no_match"
        else:
            reason = "inconclusive_user_agent_and_no_match"

        if event_source == source and rid in approved:
            reasons[rid] = reason
        counts[verdict] += 1
        rows.append({
            "row": number, "request_id": rid, "verdict": verdict,
            "reason": reason, "user_agent": ua, "action": action,
        })

    unresolved_requests: list[dict[str, Any]] = []
    for number, request in enumerate(requests, 1):
        rid = _identifier(request.get("request_id"))
        if rid in approved and reasons.get(rid) == "request_match":
            continue
        if rid is None:
            reason = "missing_request_id"
        elif run_ids[rid] > 1:
            reason = "duplicate_id"
        elif approved[rid] is None:
            reason = "incomplete_run_request"
        else:
            reason = reasons.get(
                rid, "ambiguous_source" if rid in uncertain_ids
                else "missing_log_row")
        unresolved_requests.append({
            "row": number, "request_id": rid, "reason": reason})

    return {
        "events": rows,
        "counts": counts,
        "unresolved_requests": unresolved_requests,
        "user_agent_reference": (
            "not_provided" if expected_ua is None else "provided"),
    }
