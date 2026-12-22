"""Cross-run target memory reconstructed from prior events in a shared store.

The append-only event store is the only source of truth. For a target (or
scope hosts), this module loads compact summaries of confirmed findings,
qualified facts, notes, hypotheses and tested endpoints from earlier runs on
the same target. It never mutates or rewrites prior events and does not trust
side files. Context injected into a new run is explicitly labelled as prior
knowledge and should be verified before being claimed again.
"""
from __future__ import annotations

import json
from typing import Any, Iterable
from urllib.parse import urlsplit

MAX_EVENTS = 200_000
DEFAULT_MAX_ITEMS = 20
DEFAULT_RENDER_CHARS = 2500


def normalize_target(value: Any) -> str:
    """Normalize a URL or host to lowercase host[:port] for matching."""
    text = str(value or "").strip().lower()
    if not text:
        return ""
    try:
        parsed = urlsplit(text if "://" in text else "//" + text)
        host = parsed.hostname or ""
        port = parsed.port
    except ValueError:
        return text.rstrip("/")
    if not host:
        return text.rstrip("/")
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    return f"{host}:{port}" if port else host


def _iter_events(store: Any) -> Iterable[Any]:
    after = 0
    seen = 0
    while seen < MAX_EVENTS:
        batch = store.list_events(after_seq=after, limit=1000)
        if not batch:
            break
        for event in batch:
            yield event
            seen += 1
            if seen >= MAX_EVENTS:
                break
        after = batch[-1].seq


def _targets_of_started(payload: dict[str, Any]) -> set[str]:
    targets: set[str] = set()
    target = normalize_target(payload.get("target"))
    if target:
        targets.add(target)
    scope = payload.get("scope")
    if isinstance(scope, (list, tuple)):
        for entry in scope:
            normalized = normalize_target(entry)
            if normalized:
                targets.add(normalized)
    return targets


def load_target_memory(store: Any, targets: str | Iterable[str | None], *,
                       exclude_run_id: str = "",
                       max_items: int = DEFAULT_MAX_ITEMS) -> dict[str, Any]:
    """Return a bounded snapshot of knowledge from earlier runs on targets."""
    if isinstance(targets, str):
        raw_targets = [targets]
    else:
        raw_targets = [str(item) for item in targets if item]
    wanted = {normalize_target(item) for item in raw_targets}
    wanted.discard("")
    result: dict[str, Any] = {
        "version": 1,
        "targets": sorted(wanted),
        "runs": 0,
        "run_ids": [],
        "findings": [],
        "facts": [],
        "notes": [],
        "hypotheses": [],
        "tested_endpoints": [],
        "truncated": False,
    }
    if not wanted:
        return result

    events = list(_iter_events(store))
    prior_runs: set[str] = set()
    for event in events:
        if event.event_type != "hunt.started":
            continue
        payload = event.payload or {}
        run_id = str(payload.get("run_id") or "")
        if not run_id or run_id == exclude_run_id:
            continue
        if _targets_of_started(payload) & wanted:
            prior_runs.add(run_id)
    result["run_ids"] = sorted(prior_runs)
    result["runs"] = len(prior_runs)
    if not prior_runs:
        return result

    findings: dict[str, dict[str, Any]] = {}
    facts: dict[str, dict[str, Any]] = {}
    notes: dict[str, dict[str, Any]] = {}
    hypotheses: dict[str, dict[str, Any]] = {}
    endpoints: list[str] = []
    endpoint_seen: set[str] = set()

    def add_endpoint(value: Any) -> None:
        text = str(value or "").strip()
        if not text or text in endpoint_seen:
            return
        endpoint_seen.add(text)
        if len(endpoints) < max_items * 2:
            endpoints.append(text)

    def add_finding(payload: dict[str, Any]) -> None:
        title = str(payload.get("title") or "").strip()
        if not title:
            return
        key = str(payload.get("evidence_sha256") or "") \
            or f"{title.lower()}|{payload.get('endpoint', '')}"
        if key in findings:
            return
        replay = payload.get("replay_request")
        endpoint = ""
        if isinstance(replay, dict):
            endpoint = str(replay.get("url") or "")
        if not endpoint:
            endpoint = str(payload.get("endpoint") or "")
        if endpoint:
            add_endpoint(endpoint)
        findings[key] = {
            "id": str(payload.get("id") or ""),
            "title": title[:200],
            "severity": str(payload.get("severity") or ""),
            "status": str(payload.get("status") or "confirmed"),
            "verification_method": str(
                payload.get("verification_method") or "")[:120],
            "evidence_sha256": str(payload.get("evidence_sha256") or ""),
            "endpoint": endpoint[:500],
            "caller_privilege": str(payload.get("caller_privilege") or ""),
            "intent_id": str(payload.get("intent_id") or ""),
        }

    for event in events:
        payload = event.payload or {}
        run_id = str(payload.get("run_id") or "")
        if run_id not in prior_runs:
            continue
        etype = event.event_type
        if etype == "hunt.finding":
            if str(payload.get("status") or "confirmed") == "confirmed":
                add_finding(payload)
            elif isinstance(payload.get("replay_request"), dict):
                add_endpoint((payload.get("replay_request") or {}).get("url"))
        elif etype == "hunt.finding_upgraded":
            add_finding(payload)
        elif etype in {"finding.reviewed", "honeypot.findings_quarantined"}:
            if etype == "finding.reviewed":
                fid = str(payload.get("finding_id") or "")
                verdict = str(payload.get("verdict") or "")
                if verdict not in {"downgrade_held", "reject"} or not fid:
                    continue
                remove_ids = {fid}
            else:
                intent_id = str(payload.get("intent_id") or "")
                if not intent_id:
                    continue
                remove_ids = {str(item.get("id") or "")
                              for item in findings.values()
                              if str(item.get("intent_id") or "") == intent_id}
            for key, item in list(findings.items()):
                if str(item.get("id") or "") in remove_ids:
                    findings.pop(key, None)
        elif etype == "hunt.fact":
            text = str(payload.get("text") or "").strip()
            if not text:
                continue
            endpoint = str(payload.get("endpoint") or "")
            identity = str(payload.get("identity") or "")
            key = f"{text.lower()}|{endpoint}|{identity}"
            if key in facts:
                continue
            if endpoint:
                add_endpoint(endpoint)
            facts[key] = {
                "text": text[:300],
                "endpoint": endpoint[:500],
                "identity": identity[:80],
                "method": str(payload.get("method") or "")[:12],
                "status": payload.get("status", ""),
                "verdict": str(payload.get("verdict") or "")[:120],
                "evidence_sha256": str(
                    payload.get("evidence_sha256") or ""),
                "run_id": run_id,
            }
        elif etype == "hunt.note":
            text = str(payload.get("text") or "").strip()
            if not text:
                continue
            key = text.lower()
            notes.setdefault(key, {
                "text": text[:300],
                "category": str(payload.get("category") or "note"),
                "run_id": run_id,
            })
        elif etype in {"hunt.hypothesis_created", "hunt.hypothesis_updated"}:
            data = payload.get("hypothesis")
            if not isinstance(data, dict):
                data = payload
            hid = str(data.get("id") or "")
            if not hid:
                continue
            hypotheses[hid] = {
                "id": hid,
                "statement": str(data.get("statement") or "")[:260],
                "disprove_if": str(data.get("disprove_if") or "")[:160],
                "status": str(data.get("status") or "open"),
                "confidence": data.get("confidence", 0.5),
                "verdict_reason": str(data.get("verdict_reason") or "")[:160],
            }
        elif etype == "identity.diff":
            url = str(payload.get("url") or "")
            if url:
                add_endpoint(url)

    result["findings"] = list(findings.values())[:max_items]
    result["facts"] = list(facts.values())[:max_items]
    result["notes"] = list(notes.values())[:10]
    result["hypotheses"] = list(hypotheses.values())[:max_items]
    result["tested_endpoints"] = endpoints[:max_items * 2]
    result["truncated"] = any(len(source) > max_items for source in (
        findings, facts, hypotheses))
    return result


def render_target_memory(memory: dict[str, Any], *,
                         max_chars: int = DEFAULT_RENDER_CHARS) -> str:
    """Render a compact prompt block from a target memory snapshot."""
    if not isinstance(memory, dict) or not int(memory.get("runs") or 0):
        return ""
    lines = [
        "Cross-run target memory from prior runs on this target. Treat as "
        "prior observations, not current proof; verify before re-claiming.",
        f"Prior runs: {memory.get('runs')} on {', '.join(memory.get('targets') or [])}.",
    ]
    findings = list(memory.get("findings") or [])
    if findings:
        lines.append("Previously confirmed findings (avoid rediscovering as new):")
        for item in findings:
            endpoint = f" at {item['endpoint']}" if item.get("endpoint") else ""
            lines.append(
                f"- [{item.get('severity', '')}] {item.get('title', '')}"
                f"{endpoint} (method={item.get('verification_method', '')}, "
                f"sha256={str(item.get('evidence_sha256', ''))[:12]})")
    facts = list(memory.get("facts") or [])
    if facts:
        lines.append("Previously observed qualified facts:")
        for item in facts:
            qualifier = " ".join(part for part in (
                item.get("method", ""), item.get("endpoint", ""),
                f"identity={item['identity']}" if item.get("identity") else "",
                f"status={item['status']}" if item.get("status") not in ("", None) else "",
                f"verdict={item['verdict']}" if item.get("verdict") else "",
            ) if part)
            lines.append(
                f"- {item.get('text', '')}"
                + (f" [{qualifier}]" if qualifier else ""))
    hypotheses = list(memory.get("hypotheses") or [])
    if hypotheses:
        lines.append("Prior hypotheses:")
        for item in hypotheses:
            lines.append(
                f"- ({item.get('status', 'open')}, "
                f"confidence={item.get('confidence', 0.5)}) "
                f"{item.get('statement', '')}")
    notes = list(memory.get("notes") or [])
    if notes:
        lines.append("Prior notes:")
        for item in notes[:6]:
            lines.append(f"- {item.get('text', '')}")
    endpoints = list(memory.get("tested_endpoints") or [])
    if endpoints:
        lines.append("Endpoints already touched: " + ", ".join(endpoints[:12]))
    text = "\n".join(lines)
    if len(text) > max_chars:
        text = text[:max(0, max_chars - 18)].rstrip() + "\n... [truncated]"
    return text


def target_memory_json(memory: dict[str, Any]) -> str:
    return json.dumps(memory, indent=2, sort_keys=True)
