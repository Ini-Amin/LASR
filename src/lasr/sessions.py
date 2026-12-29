"""Reconstruct resumable hunt state from the append-only event store.

The event log is the source of truth: intents, blackboard entries, findings,
counters, and single-mode messages are replayed for one run id. Resume does
not trust any side file and never rewrites earlier events.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import urllib.parse
from typing import Any, Callable

from .store import EventStore


def _all_events(store: EventStore) -> list[Any]:
    events: list[Any] = []
    after = 0
    while True:
        batch = store.list_events(after_seq=after, limit=1000)
        if not batch:
            break
        events.extend(batch)
        after = batch[-1].seq
    return events


def _strip_run_id(payload: dict[str, Any]) -> dict[str, Any]:
    return {key: value for key, value in payload.items() if key != "run_id"}

def _synthesize_dangling_tool_results(
        messages: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], list[str]]:
    """Close assistant tool_calls that have no matching tool result.

    A crash can leave the last assistant message with tool_calls but no tool
    message. Providers reject that split exchange, and replaying the call is
    unsafe because the request may already have run. Synthesize an explicit
    unknown-outcome result instead.
    """
    rebuilt: list[dict[str, Any]] = []
    dangling: list[str] = []
    index = 0
    while index < len(messages):
        message = messages[index]
        rebuilt.append(message)
        if message.get("role") != "assistant" or not message.get("tool_calls"):
            index += 1
            continue
        seen: set[str] = set()
        cursor = index + 1
        while cursor < len(messages) and messages[cursor].get("role") == "tool":
            seen.add(str(messages[cursor].get("tool_call_id") or ""))
            rebuilt.append(messages[cursor])
            cursor += 1
        for call in message.get("tool_calls") or []:
            call_id = str(call.get("id") or "")
            if not call_id or call_id in seen:
                continue
            name = str(((call.get("function") or {}).get("name")) or "")
            rebuilt.append({
                "role": "tool", "tool_call_id": call_id,
                "content": json.dumps({
                    "error": "interrupted_unknown_outcome",
                    "status": "unknown", "tool": name,
                    "message": ("tool call was interrupted before a result "
                                "was recorded; do not assume it did not run"),
                })})
            dangling.append(call_id)
        index = cursor
    return rebuilt, dangling


def list_runs(store: EventStore) -> list[dict[str, Any]]:
    """Summarize hunt runs present in the store, newest first."""
    runs: dict[str, dict[str, Any]] = {}
    for event in _all_events(store):
        payload = event.payload or {}
        run_id = payload.get("run_id")
        if not run_id:
            continue
        entry = runs.setdefault(run_id, {
            "run_id": run_id, "mode": "", "goal": "", "target": None,
            "status": "interrupted", "resumed": False, "events": 0})
        entry["events"] += 1
        if event.event_type == "hunt.started" and not entry["goal"]:
            entry["mode"] = payload.get("mode") or ("single" if "planner_model" not in payload else "team")
            entry["goal"] = str(payload.get("goal") or "")
            entry["target"] = payload.get("target")
        elif event.event_type == "hunt.resumed":
            entry["resumed"] = True
            entry["status"] = "running"
        elif event.event_type == "hunt.summary":
            entry["status"] = str(payload.get("status") or entry["status"])
    return sorted(runs.values(), key=lambda item: item["run_id"], reverse=True)


def load_run_state(store: EventStore, run_id: str | None = None) -> dict[str, Any]:
    """Replay one hunt run into a resumable state dictionary."""
    events = _all_events(store)
    if run_id is None:
        for event in reversed(events):
            payload = event.payload or {}
            if event.event_type in {"hunt.started", "hunt.summary"} and payload.get("run_id"):
                run_id = str(payload["run_id"])
                break
    if not run_id:
        raise ValueError("no hunt run found in the database")
    run_events = [event for event in events
                  if (event.payload or {}).get("run_id") == run_id]
    if not run_events:
        raise ValueError(f"run not found: {run_id}")

    started: dict[str, Any] = {}
    summary: dict[str, Any] = {}
    manifest: dict[str, Any] = {}
    manifest_warnings: list[str] = []
    intents: dict[str, dict[str, Any]] = {}
    notes: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []
    held: list[dict[str, Any]] = []
    duplicates = 0
    messages: list[dict[str, Any]] = []
    llm_calls = 0
    tool_calls = 0
    input_tokens = 0
    output_tokens = 0
    usage_estimated = False

    for event in run_events:
        payload = event.payload or {}
        kind = event.event_type
        if kind == "hunt.started" and not started:
            started = dict(payload)
        elif kind == "hunt.summary":
            summary = dict(payload)
        elif kind == "hunt.manifest":
            manifest = _strip_run_id(payload)
            manifest_warnings = [str(code) for code in payload.get("warnings") or []]
        elif kind == "hunt.intent_created":
            raw = _strip_run_id(payload)
            intents[str(raw.get("id"))] = {
                "id": str(raw.get("id") or ""),
                "title": str(raw.get("title") or ""),
                "instruction": str(raw.get("instruction") or ""),
                "reason": str(raw.get("reason") or ""),
                "skill": str(raw.get("skill") or ""),
                "specialist": str(raw.get("specialist") or ""),
                "depends_on": list(raw.get("depends_on") or []),
                "blocked_reason": str(raw.get("blocked_reason") or ""),
                "status": "pending", "attempts": 0, "facts_written": 0,
                "result_summary": "", "error": "",
            }
        elif kind == "hunt.intent_claimed":
            intent = intents.get(str(payload.get("intent_id")))
            if intent is not None:
                intent["status"] = "running"
                intent["attempts"] = max(intent["attempts"],
                                         int(payload.get("attempt") or 0))
        elif kind in {"hunt.intent_completed", "hunt.intent_requeued",
                      "hunt.intent_failed"}:
            intent = intents.get(str(payload.get("intent_id")))
            if intent is not None:
                intent["status"] = str(payload.get("status") or intent["status"])
                intent["attempts"] = max(intent["attempts"],
                                         int(payload.get("attempt") or 0))
                intent["facts_written"] = int(payload.get("facts_written") or 0)
                if payload.get("result_summary") is not None:
                    intent["result_summary"] = str(payload.get("result_summary") or "")
                if payload.get("error") is not None:
                    intent["error"] = str(payload.get("error") or "")
        elif kind == "hunt.intent_blocked":
            intent = intents.get(str(payload.get("intent_id")))
            if intent is not None:
                intent["status"] = "blocked"
                intent["blocked_reason"] = str(payload.get("blocked_reason") or "")
                intent["result_summary"] = intent["blocked_reason"]
        elif kind == "hunt.worker_error":
            intent = intents.get(str(payload.get("intent_id")))
            if intent is not None:
                intent["error"] = str(payload.get("error") or "")
                intent["facts_written"] = int(payload.get("facts_written") or 0)
        elif kind in {"hunt.note", "hunt.fact", "hunt.hint", "hunt.reason"}:
            notes.append(_strip_run_id(payload))
        elif kind == "hunt.finding":
            finding = _strip_run_id(payload)
            if finding.get("status") == "confirmed":
                findings.append(finding)
            else:
                held.append(finding)
        elif kind == "hunt.finding_upgraded":
            duplicate = _strip_run_id(payload)
            existing_id = duplicate.get("duplicate_of")
            for index, item in enumerate(held):
                if item.get("id") == existing_id:
                    upgraded = held.pop(index)
                    for key, value in duplicate.items():
                        if key not in {"id", "duplicate_of", "run_id"}:
                            upgraded[key] = value
                    upgraded["status"] = "confirmed"
                    upgraded.pop("held_reason", None)
                    findings.append(upgraded)
                    break
        elif kind == "finding.reviewed":
            fid = str(payload.get("finding_id") or "")
            verdict = str(payload.get("verdict") or "")
            for index, item in enumerate(list(findings)):
                if str(item.get("id") or "") != fid:
                    continue
                if verdict in {"downgrade_held", "reject"}:
                    moved = findings.pop(index)
                    moved["status"] = "held"
                    reasons = payload.get("reasons") or []
                    moved["held_reason"] = (
                        "reviewer: " + ", ".join(str(r) for r in reasons))[:500]
                    held.append(moved)
                elif verdict == "uphold":
                    item["proof_level"] = 4
                break
        elif kind == "honeypot.findings_quarantined":
            intent_id = str(payload.get("intent_id") or "")
            reason = str(payload.get("reason") or "suspected decoy")
            for index in range(len(findings) - 1, -1, -1):
                item = findings[index]
                if intent_id and str(item.get("intent_id") or "") == intent_id:
                    moved = findings.pop(index)
                    moved["status"] = "suspected_decoy"
                    moved["held_reason"] = reason[:500]
                    held.append(moved)
        elif kind == "hunt.finding_duplicate":
            duplicates += 1
        elif kind == "hunt.message":
            message = payload.get("message")
            if isinstance(message, dict):
                messages.append(message)
        elif kind == "hunt.llm_call":
            llm_calls += 1
            input_tokens += int(payload.get("input_tokens") or 0)
            output_tokens += int(payload.get("output_tokens") or 0)
            usage_estimated = usage_estimated or bool(payload.get("usage_estimated"))
        elif kind == "hunt.tool_call":
            tool_calls += 1

    for intent in intents.values():
        if intent["status"] == "running":
            intent["status"] = "pending"

    if summary:
        counters = {
            "steps": int(summary.get("steps") or 0),
            "llm_calls": int(summary.get("llm_calls") or 0),
            "tool_calls": int(summary.get("tool_calls") or 0),
            "input_tokens": int(summary.get("input_tokens") or 0),
            "output_tokens": int(summary.get("output_tokens") or 0),
            "usage_estimated": bool(summary.get("usage_estimated")),
            "rounds": int(summary.get("rounds") or 0),
        }
    else:
        counters = {
            "steps": llm_calls, "llm_calls": llm_calls,
            "tool_calls": tool_calls, "input_tokens": input_tokens,
            "output_tokens": output_tokens, "usage_estimated": usage_estimated,
            "rounds": 0,
        }

    mode = str(started.get("mode") or "team")
    if "mode" not in started:
        mode = "single" if "planner_model" not in started else "team"
    messages, dangling_tool_calls = _synthesize_dangling_tool_results(messages)
    return {
        "run_id": run_id,
        "mode": mode,
        "goal": str(started.get("goal") or summary.get("goal") or ""),
        "target": started.get("target", summary.get("target")),
        "scope": list(started.get("scope") or summary.get("scope") or []),
        "workspace": started.get("workspace") or summary.get("workspace"),
        "identify": started.get("identify") or "X-Bug-Bounty: Ini-Amin",
        "status": str(summary.get("status") or "interrupted"),
        "resumable": True,
        "intents": list(intents.values()),
        "notes": notes,
        "findings": findings,
        "held_findings": held,
        "duplicate_findings": duplicates,
        "messages": messages,
        "dangling_tool_calls": dangling_tool_calls,
        "counters": counters,
        "per_role": dict(summary.get("per_role") or {}),
        "summary": summary,
        "manifest": manifest,
        "manifest_warnings": manifest_warnings,
    }


def _default_headed_capture(
    url: str,
    *,
    proxy_url: str | None = None,
    wait_fn: Callable[[str], Any] | None = None,
) -> dict[str, Any]:
    """Open headed Camoufox so a human can complete login/MFA, then return storageState."""
    from .browser import BrowserUnavailable, INSTALL_HINT, _ensure_b85_compat

    _ensure_b85_compat()
    try:
        from camoufox.sync_api import Camoufox
    except ImportError as exc:
        raise BrowserUnavailable(INSTALL_HINT) from exc

    launch: dict[str, Any] = {"headless": False, "humanize": True}
    if proxy_url:
        launch["proxy"] = {"server": proxy_url}
    prompt_fn = wait_fn or input
    with Camoufox(**launch) as browser:
        b_any: Any = browser
        owns_ctx = hasattr(b_any, "new_context")
        context = b_any.new_context() if owns_ctx else b_any
        try:
            page = context.new_page()
            page.goto(url, wait_until="domcontentloaded", timeout=60_000)
            prompt_fn(
                "Complete login/MFA in the browser window, then press Enter "
                "to save the authenticated session..."
            )
            state: Any = context.storage_state()
            return dict(state) if isinstance(state, dict) else {"cookies": [], "origins": []}
        finally:
            if owns_ctx:
                try:
                    context.close()
                except Exception:
                    pass


def capture_interactive_session(
    *,
    url: str,
    session_id: str = "default",
    out_path: str | Path | None = None,
    db_path: str | Path | None = None,
    run_id: str | None = None,
    proxy_url: str | None = None,
    capture_fn: Callable[..., dict[str, Any]] | None = None,
    wait_fn: Callable[[str], Any] | None = None,
) -> dict[str, Any]:
    """Capture an authenticated browser session interactively and persist mode-0600.

    Returns sanitized metadata only (cookie names/counts, localStorage keys);
    never prints raw cookie or token values.
    """
    parsed = urllib.parse.urlsplit(str(url or "").strip())
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError("url must be an absolute http(s) URL")
    sid = str(session_id or "default").strip()
    if not sid:
        raise ValueError("session_id must be non-empty")

    runner = capture_fn or _default_headed_capture
    state = runner(str(url).strip(), proxy_url=proxy_url, wait_fn=wait_fn)
    if not isinstance(state, dict):
        raise ValueError("capture backend did not return a storageState object")
    cookies = [c for c in (state.get("cookies") or []) if isinstance(c, dict)]
    origins = [o for o in (state.get("origins") or []) if isinstance(o, dict)]
    ls_keys: list[str] = []
    for origin in origins:
        for item in origin.get("localStorage") or ():
            if isinstance(item, dict) and item.get("name"):
                ls_keys.append(str(item["name"]))

    saved_file = ""
    if out_path is not None and str(out_path).strip():
        target = Path(out_path).expanduser()
        target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        payload = json.dumps(state, indent=2, sort_keys=True) + "\n"
        fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.chmod(target, 0o600)
        except OSError:
            pass
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(payload)
        saved_file = str(target)

    imported_summary: dict[str, Any] | None = None
    if db_path is not None and str(db_path).strip() and run_id and str(run_id).strip():
        from .harness import HarnessAdapter
        store = EventStore(str(db_path))
        try:
            adapter = HarnessAdapter(store)
            try:
                imported_summary = adapter.import_session(
                    run_id=str(run_id).strip(),
                    session_id=sid,
                    storage_state=state,
                )
            finally:
                adapter.close()
        finally:
            store.close()

    return {
        "session_id": sid,
        "url": f"{parsed.scheme}://{parsed.netloc}{parsed.path or '/'}",
        "cookie_count": len(cookies),
        "cookie_names": sorted({str(c.get("name") or "") for c in cookies if c.get("name")}),
        "local_storage_keys": sorted(set(ls_keys)),
        "saved_path": saved_file or None,
        "imported_to_run": str(run_id).strip() if imported_summary else None,
        "session_profile": (
            imported_summary.get("session_profile") if imported_summary else None
        ),
    }
