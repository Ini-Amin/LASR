"""Bounded presentation of recorded sessions, specialists, activity and controls.

This module does not create agents, call providers or dispatch tools. Live
approval and steering queues are projected for the workspace UI; the running
hunt, classic dashboard, or CLI consumes them through the same control plane.
Mascots identify existing runtime roles; a specialist is a profile used by
worker slots, not an assertion that an independent process is currently alive.
"""

from __future__ import annotations

from collections import deque
import json
import math
import re
from typing import Any

from .dashboard_insights import project_insights
from .redaction import finalize_report_draft
from .skills import SpecialistRegistry

ACTIVITY_LIMIT = 300
SESSION_LIMIT = 100
TEXT_LIMIT = 6000
TOOL_LIMIT = 120
BROWSER_ACTION_LIMIT = 200
BROWSER_SCREENSHOT_LIMIT = 60
GRAPH_LIMIT = 80
VALIDATION_LIMIT = 20
CONTROL_LIMIT = 20
APPROVAL_ARGUMENT_LIMIT = 1200
STEERING_TEXT_LIMIT = 500
OUTCOMES = ("passed_zero_fp", "rejected_fp", "unverifiable", "no_traffic")

def _epoch(value: Any) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return 0.0
    number = float(value)
    return number if math.isfinite(number) else 0.0

def _control_approval_view(item: dict[str, Any]) -> dict[str, Any]:
    arguments = item.get("arguments")
    if isinstance(arguments, dict):
        rendered = json.dumps(
            arguments, sort_keys=True, ensure_ascii=False, default=str
        )
    elif isinstance(arguments, list):
        rendered = json.dumps(arguments, ensure_ascii=False, default=str)
    elif arguments is None:
        rendered = ""
    else:
        rendered = str(arguments)
    return {
        "request_id": _text(item.get("request_id"), 120),
        "tool": _text(item.get("tool"), 120),
        "risk_level": _text(item.get("risk_level"), 40),
        "arguments": _text(rendered, APPROVAL_ARGUMENT_LIMIT),
        "created_at": _epoch(item.get("created_at")),
    }

def _control_steering_view(item: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": _text(item.get("id"), 120),
        "command": _text(item.get("command"), 40),
        "text": _text(item.get("text"), STEERING_TEXT_LIMIT),
        "by": _text(item.get("by"), 80),
        "created_at": _epoch(item.get("created_at")),
    }

def _control_decision_view(item: dict[str, Any]) -> dict[str, Any]:
    """Match the audit-log boundary: outcome, tool label, and event time."""
    seq = item.get("seq")
    return {
        "seq": seq if isinstance(seq, int) and not isinstance(seq, bool) else 0,
        "tool": _text(item.get("tool"), 120),
        "approved": bool(item.get("approved")),
        "created_at": _text(item.get("created_at"), 64),
    }

def _controls_view(snapshot: dict[str, Any]) -> dict[str, Any]:
    approvals = snapshot.get("approvals")
    approvals = approvals if isinstance(approvals, dict) else {}
    steering = snapshot.get("steering")
    steering = steering if isinstance(steering, dict) else {}

    def records(container: dict[str, Any], key: str) -> list[dict[str, Any]]:
        value = container.get(key)
        if not isinstance(value, list):
            return []
        return [item for item in value if isinstance(item, dict)]

    pending_approvals = records(approvals, "pending")
    recent_approvals = records(approvals, "recent")
    pending_steering = records(steering, "pending")
    return {
        "available": True,
        "approvals": {
            "pending": [
                _control_approval_view(item)
                for item in pending_approvals[:CONTROL_LIMIT]
            ],
            "pending_total": len(pending_approvals),
            "recent": [
                _control_decision_view(item)
                for item in recent_approvals[-CONTROL_LIMIT:]
            ],
        },
        "steering": {
            "pending": [
                _control_steering_view(item)
                for item in pending_steering[:CONTROL_LIMIT]
            ],
            "pending_total": len(pending_steering),
        },
    }


def _validation_record(event: Any) -> dict[str, Any]:
    """Accept only internally consistent, browser-safe counts from either source."""
    pack = event.event_type == "defensive.pack_built"
    data = event.payload if pack else event.payload.get("defensive")
    row = {
        "seq": event.seq,
        "created_at": event.created_at,
        "source": "pack" if pack else "summary",
        "state": "invalid",
        "summary": None,
    }
    if not isinstance(data, dict):
        return row
    if "error" in data:
        return {**row, "state": "error"}
    raw = data.get("summary")
    if not isinstance(raw, dict):
        return row
    keys = (*OUTCOMES, "candidates", "rules_emitted", "legitimate_checked")
    counts: dict[str, Any] = {key: raw.get(key) for key in keys}
    if any(type(n) is not int or not 0 <= n < 2**53 for n in counts.values()):
        return row
    if (
        sum(counts[key] for key in OUTCOMES) != counts["candidates"]
        or counts["passed_zero_fp"] != counts["rules_emitted"]
        or counts["no_traffic"]
        != (0 if counts["legitimate_checked"] else counts["candidates"])
    ):
        return row
    return {**row, "state": "ok", "summary": counts}


def _observation(p: dict[str, Any]) -> dict[str, Any]:
    """Indicate provenance without exporting qualifiers, quotes or evidence."""
    confidence = p.get("confidence")
    return {
        "confidence": (
            confidence if confidence in ("observed", "inferred") else "unknown"
        ),
        "qualified": bool(
            p.get("identity")
            or p.get("method")
            or p.get("endpoint")
            or p.get("status") not in ("", None)
            or p.get("verdict")
        ),
        "has_reference": bool(
            re.fullmatch(r"[A-Fa-f0-9]{64}", str(p.get("evidence_sha256", "")))
        ),
        "has_quote": isinstance(p.get("quote"), str) and bool(p["quote"].strip()),
    }


def _graph_view(graph: dict[str, Any]) -> dict[str, Any]:
    """Copy labels and relationships only, excluding operational attributes."""
    raw_nodes = graph.get("nodes", [])
    nodes = [
        {
            "id": _text(n.get("id"), 300),
            "type": _text(n.get("type"), 80),
            "label": _text(n.get("label"), 240),
            "status": _text((n.get("attributes") or {}).get("status"), 80),
        }
        for n in raw_nodes[:GRAPH_LIMIT]
    ]
    ids = {n["id"] for n in nodes}
    raw_edges = graph.get("edges", [])
    edges = [
        {key: _text(e.get(key), 300) for key in ("source", "target", "relation")}
        for e in raw_edges
        if e.get("source") in ids and e.get("target") in ids
    ][:200]
    return {
        "nodes": nodes,
        "edges": edges,
        "nodes_total": len(raw_nodes),
        "edges_total": len(raw_edges),
    }


# Original presentation identities. Runtime keys stay unchanged.
IDENTITIES = {
    "planner": ("Atlas", 0),
    "reviewer": ("Sage", 1),
    "generalist": ("Orbit", 2),
    "recon": ("Scout", 3),
    "auth": ("Key", 4),
    "access_control": ("Ward", 5),
    "injection": ("Flux", 6),
    "xss": ("Pixel", 7),
    "ssrf": ("Relay", 8),
    "misconfig": ("Bolt", 9),
    "business_logic": ("Loop", 10),
    "info_disclosure": ("Veil", 11),
    "codeaudit": ("Trace", 12),
    "operator": ("You", 13),
    "system": ("LASR", 14),
}


def _text(value: Any, limit: int = TEXT_LIMIT) -> str:
    return str(value or "")[:limit]


TITLE_LIMIT = 80
_URL_PATTERN = re.compile(r"\(?\s*https?://[^\s)]+\s*\)?")


def session_title(goal: Any, fallback: Any = "") -> str:
    """Return a short single-line title for a recorded session goal."""
    text = " ".join(str(goal or "").split())
    if text:
        cleaned = _URL_PATTERN.sub(" ", text)
        cleaned = re.sub(r"\s+([.,;:!?])", r"\1", cleaned)
        cleaned = " ".join(cleaned.split())
        if cleaned:
            text = cleaned
    if not text:
        return _text(fallback, TITLE_LIMIT) or "Untitled session"
    if len(text) <= TITLE_LIMIT:
        return text
    sentence = re.split(r"(?<=[.!?])\s+", text, maxsplit=1)[0]
    if len(sentence) <= TITLE_LIMIT:
        return sentence.rstrip(" .!?") or sentence
    cut = text[:TITLE_LIMIT].rsplit(" ", 1)[0].rstrip(" ,;:-")
    return (cut or text[:TITLE_LIMIT]) + "…"


def _profile(key: str, title: str, description: str, kind: str) -> dict[str, Any]:
    name, mascot = IDENTITIES.get(key, (title or key, 15))
    return {
        "id": key,
        "name": name,
        "mascot": mascot,
        "title": title,
        "description": description,
        "kind": kind,
        "events": 0,
        "messages": 0,
        "model": "",
        "last_seen": "",
        "workers": [],
        "tasks": [],
        "status": "not_used",
    }


def agent_catalog() -> dict[str, dict[str, Any]]:
    profiles = {
        "planner": _profile(
            "planner",
            "Coordinator",
            "Plans work and brings the team's recorded results together.",
            "role",
        ),
        "reviewer": _profile(
            "reviewer",
            "Evidence reviewer",
            "Reviews the evidence behind reported findings.",
            "role",
        ),
    }
    for key, specialist in SpecialistRegistry().specialists.items():
        profiles[key] = _profile(
            key, specialist.title, specialist.description, "specialist"
        )
    return profiles


def _all_sessions(events: list[Any]) -> list[dict[str, Any]]:
    sessions: dict[str, dict[str, Any]] = {}
    for event in events:
        p = event.payload
        run_id = _text(p.get("run_id"), 200)
        if not run_id:
            continue
        session = sessions.setdefault(
            run_id,
            {
                "id": run_id,
                "title": run_id,
                "status": "recorded",
                "events": 0,
                "updated_at": "",
                "last_seq": 0,
            },
        )
        session["events"] += 1
        session["updated_at"] = event.created_at
        session["last_seq"] = event.seq
        if event.event_type == "hunt.started":
            session.update(
                title=session_title(p.get("goal"), p.get("target") or run_id),
                status="recorded",
            )
        elif event.event_type == "hunt.resumed":
            session["status"] = "running"
        elif event.event_type == "hunt.summary":
            session["status"] = _text(p.get("status") or "finished", 80)
    return sorted(sessions.values(), key=lambda s: s["last_seq"], reverse=True)

def list_sessions(events: list[Any]) -> tuple[list[dict[str, Any]], int]:
    ordered = _all_sessions(events)
    return ordered[:SESSION_LIMIT], len(ordered)

def search_sessions(
    events: list[Any],
    *,
    query: str = "",
    page: Any = 1,
    size: Any = 5,
) -> dict[str, Any]:
    """Search the complete session list and redact the browser-facing page."""
    ordered = _all_sessions(events)
    term = _text(query, 200).strip().lower()
    matches = [
        session
        for session in ordered
        if term in f"{session['title']} {session['id']}".lower()
    ]
    try:
        limit = int(size)
    except (TypeError, ValueError):
        limit = 5
    limit = max(1, min(50, limit))
    try:
        requested = int(page)
    except (TypeError, ValueError):
        requested = 1
    pages = max(1, math.ceil(len(matches) / limit))
    current = min(pages, max(1, requested))
    start = (current - 1) * limit
    payload = {
        "sessions": matches[start:start + limit],
        "sessions_total": len(ordered),
        "total": len(matches),
        "page": current,
        "pages": pages,
        "size": limit,
        "start": start,
        "query": term,
    }
    return finalize_report_draft(payload).content


def _activity_text(event_type: str, p: dict[str, Any]) -> tuple[str, str]:
    if event_type == "hunt.llm_call":
        return "message", _text(p.get("content"))
    if event_type in {"hunt.note", "hunt.fact", "hunt.hint"}:
        return "note", _text(p.get("text"))
    if event_type == "hunt.specialist_used":
        return "assignment", "Specialist assigned to this task."
    if event_type == "hunt.intent_created":
        return "task", _text(p.get("title"))
    if event_type in {
        "hunt.intent_completed",
        "hunt.intent_failed",
        "hunt.intent_blocked",
        "hunt.intent_requeued",
    }:
        return "task", _text(
            p.get("result_summary")
            or p.get("error")
            or p.get("blocked_reason")
            or p.get("title")
            or p.get("status")
        )
    if event_type in {
        "hunt.finding",
        "hunt.finding_upgraded",
        "hunt.finding_duplicate",
    }:
        return "finding", _text(p.get("title"))
    if event_type == "hunt.steer_applied" and p.get("command") == "message":
        return "message", _text(p.get("text"))
    if event_type == "hunt.summary":
        return "summary", _text(p.get("final_message") or p.get("status"))
    if event_type == "hunt.worker_error":
        return "error", _text(p.get("error"))
    return "", ""


def project_workspace(events: list[Any], snapshot: dict[str, Any], *,
                      report_chat_available: bool = False) -> dict[str, Any]:
    """Project one run and redact a browser-facing copy; never rewrite evidence.

    Unscoped events are intentionally excluded from the new workspace. Role and
    intent attribution is chronological so worker reuse cannot relabel history.
    Raw tool arguments, provider prompts and tool result bodies are not copied.
    """
    run_id = snapshot["run_id"]
    selected = [e for e in events if run_id and e.payload.get("run_id") == run_id]
    profiles = agent_catalog()
    assignments: dict[str, str] = {}
    finding_agents: dict[str, str] = {}
    activity = []
    tool_activity = []
    browser_actions: list[dict[str, Any]] = []
    screenshots: list[dict[str, Any]] = []
    validations: deque[dict[str, Any]] = deque(maxlen=VALIDATION_LIMIT)
    validation_total = observation_total = 0
    last_resumed_seq = max(
        (e.seq for e in selected if e.event_type == "hunt.resumed"), default=0)
    finished = any(
        e.event_type == "hunt.summary" and e.seq > last_resumed_seq
        for e in selected)
    for event in selected:
        p, etype = event.payload, event.event_type
        if etype == "defensive.pack_built" or (
            etype == "hunt.summary" and "defensive" in p
        ):
            validations.append(_validation_record(event))
            validation_total += 1
        intent_id = _text(
            p.get("intent_id")
            or (p.get("id") if etype == "hunt.intent_created" else ""),
            200,
        )
        specialist = _text(p.get("specialist"), 100)
        if etype in {"hunt.specialist_used", "hunt.intent_created"} and specialist:
            if specialist not in profiles:
                profiles[specialist] = _profile(
                    specialist,
                    _text(p.get("title") or specialist, 160),
                    "Custom specialist recorded in this session.",
                    "specialist",
                )
            if intent_id:
                assignments[intent_id] = specialist
        role = _text(p.get("role"), 100)
        if etype == "hunt.steer_applied":
            agent_id = "operator"
        elif role in {"planner", "reviewer"}:
            agent_id = role
        elif etype == "hunt.summary":
            agent_id = "planner"
        elif intent_id and intent_id in assignments:
            agent_id = assignments[intent_id]
        elif role == "worker" or role.startswith("worker-"):
            agent_id = "generalist"
        else:
            agent_id = "system"
        if etype == "hunt.finding" and p.get("id"):
            finding_agents[str(p["id"])] = agent_id
        profile = profiles.get(agent_id)
        if etype in {"hunt.tool_call", "hunt.tool_result"}:
            # Metadata only: never forward commands, arguments, result bodies,
            # arbitrary URLs or browser HTML into the presentation layer.
            tool_activity.append(
                {
                    "seq": event.seq,
                    "tool": _text(p.get("tool"), 120),
                    "phase": "call" if etype == "hunt.tool_call" else "result",
                    "agent_id": agent_id,
                    "intent_id": intent_id,
                    "created_at": event.created_at,
                }
            )
        if etype == "hunt.browser_action":
            digest = _text(p.get("evidence_sha256"), 64)
            valid_digest = bool(re.fullmatch(r"[0-9a-f]{64}", digest))
            entry = {
                "seq": event.seq,
                "action": _text(p.get("action"), 80),
                "agent_id": agent_id,
                "role": _text(p.get("role"), 100),
                "intent_id": intent_id,
                "worker_id": _text(p.get("worker_id"), 100),
                "tab_id": _text(p.get("tab_id"), 120),
                "url": _text(p.get("url"), 600),
                "error": _text(p.get("error"), 200),
                "created_at": event.created_at,
                "evidence_sha256": digest if valid_digest else "",
                "path": _text(p.get("path"), 300),
                "byte_length": (
                    p.get("byte_length")
                    if type(p.get("byte_length")) is int
                    and 0 <= p.get("byte_length") < 2**53
                    else 0
                ),
            }
            browser_actions.append(entry)
            if (
                entry["action"] == "screenshot"
                and valid_digest
                and len(screenshots) < BROWSER_SCREENSHOT_LIMIT
            ):
                screenshots.append(
                    {
                        "seq": event.seq,
                        "evidence_sha256": digest,
                        "url": entry["url"],
                        "worker_id": entry["worker_id"],
                        "intent_id": intent_id,
                        "path": entry["path"],
                        "byte_length": entry["byte_length"],
                        "created_at": event.created_at,
                    }
                )
        if profile is not None:
            profile["events"] += 1
            profile["last_seen"] = event.created_at
            worker = _text(p.get("worker_id"), 100)
            if worker and worker not in profile["workers"]:
                profile["workers"].append(worker)
            if etype == "hunt.llm_call":
                profile["model"] = _text(p.get("model"), 160)
        kind, content = _activity_text(etype, p)
        if not content:
            continue
        if profile is not None:
            profile["messages"] += 1
        activity.append(
            {
                "seq": event.seq,
                "agent_id": agent_id,
                "kind": kind,
                "event_type": etype,
                "created_at": event.created_at,
                "text": content,
                "intent_id": intent_id,
                "finding_id": _text(p.get("id"), 200) if kind == "finding" else "",
                "status": _text(p.get("status"), 80),
            }
        )
        if etype == "hunt.fact":
            activity[-1]["observation"] = _observation(p)
            observation_total += 1
    for task in snapshot["intents"]:
        key = assignments.get(task["id"], str(task.get("specialist") or ""))
        if key in profiles:
            profiles[key]["tasks"].append(
                {k: task[k] for k in ("id", "title", "status", "facts_written")}
            )
    for profile in profiles.values():
        profile["status"] = "recorded" if profile["events"] else "not_used"
        if finished and profile["events"]:
            profile["status"] = "complete"
        if not profile["model"] and profile["events"]:
            if profile["id"] == "planner":
                profile["model"] = snapshot["planner_model"]
            elif profile["kind"] == "specialist":
                profile["model"] = snapshot["worker_model"]
    findings = []
    for finding in snapshot["findings"]:
        item = dict(finding)
        item["agent_id"] = finding_agents.get(item["id"], "system")
        for key in (
            "title",
            "description",
            "evidence",
            "evidence_quote",
            "verification_method",
        ):
            if key in item:
                item[key] = _text(item[key])
        findings.append(item)
    sessions, total_sessions = list_sessions(events)
    last_seq = selected[-1].seq if selected else 0
    last_event_at = selected[-1].created_at if selected else ""
    public = {
        "run_id": run_id,
        "title": session_title(snapshot["goal"], snapshot["target"] or run_id),
        "goal": snapshot["goal"],
        "target": snapshot["target"],
        "status": snapshot["status"],
        "finished": finished,
        "live": {
            "status": snapshot["status"],
            "running": snapshot["status"] == "running" and not finished,
            "last_seq": last_seq,
            "last_event_at": last_event_at,
        },
        "mode": snapshot["mode"],
        "counts": snapshot["counts"],
        "last_seq": last_seq,
        "last_event_at": last_event_at,
        "agents": list(profiles.values()),
        "activity": activity[-ACTIVITY_LIMIT:],
        "activity_total": len(activity),
        "activity_limit": ACTIVITY_LIMIT,
        "review": {
            "validations": list(reversed(validations)),
            "validation_total": validation_total,
            "observation_total": observation_total,
        },
        "sessions": sessions,
        "sessions_total": total_sessions,
        "findings": findings,
        "coverage": snapshot["coverage"]["matrix"],
        "exploration": _graph_view(snapshot["graphs"]["exploration"]),
        "tool_activity": tool_activity[-TOOL_LIMIT:],
        "tool_activity_total": len(tool_activity),
        "browser": {
            "actions": browser_actions[-BROWSER_ACTION_LIMIT:],
            "total": len(browser_actions),
            "screenshots": screenshots,
        },
        "capabilities": {
            "report_chat": "model" if report_chat_available else "local_lookup",
            "terminal": "recorded_metadata",
            "browser": "recorded" if browser_actions else "unavailable",
            "steering": "control_queue",
            "approvals": "control_queue",
        },
        "controls": _controls_view(snapshot),
        # Only the final message is read directly. Nested reports, alerts and
        # settlement content must not bypass the bounded insights projection.
        "summary": {
            key: value
            for key, value in snapshot["summary"].items()
            if key
            in (
                "status",
                "final_message",
                "rounds",
                "llm_calls",
                "tool_calls",
                "cost_usd",
                "degraded",
            )
            and type(value) in (str, int, float, bool)
        },
        "insights": project_insights(selected, findings),
        "read_only": False,
    }
    return finalize_report_draft(public).content
