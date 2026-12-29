"""Live loopback dashboard, approval queue, and operator steering.

The dashboard is a stdlib-only HTTP server bound to loopback. It reads the
append-only event ledger (and the small file-based control queues) and never
contacts the target or any remote asset. The default review workspace uses
packaged local assets with no CDN references. The legacy control page at
``/classic`` retains its self-contained inline CSS/JS.

Operator control is file-based so the dashboard, CLI, and a running hunt in a
different process can share it without a broker:

- ``<db>.control/approvals/pending/<request_id>.json`` is written by the
  approval gate's approver callback while it waits for a decision.
- ``<db>.control/approvals/decisions/<request_id>.json`` is written by the
  dashboard or ``lasr steer approve|deny``.
- ``<db>.control/steer/*.json`` holds queued steering commands (message,
  pause, resume, stop); the hunt consumes and archives them under
  ``steer/processed/`` and records ``hunt.steer_applied`` events.
"""
from __future__ import annotations

import hmac
import json
import os
import re
import socket
import tempfile
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from importlib.resources import files
from pathlib import Path
from typing import Any, Callable
from urllib.parse import parse_qs, unquote, urlsplit

from . import provider_settings
from .coverage import analyze_hunt
from .dashboard_actions import ActionError, DIGEST_RE, DashboardActions
from .dashboard_view import project_workspace, search_sessions
from .redaction import finalize_report_draft
from .provider_settings import SettingsError
from .providers import ProviderStore
from .store import EventStore

STEER_COMMANDS = ("message", "pause", "resume", "stop")
LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}
REQUEST_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
SAFE_EVIDENCE_IMAGE_TYPES = frozenset({
    "image/png", "image/jpeg", "image/webp", "image/gif",
})
SAFETY_DEMO_KEYS = ("status", "rounds", "llm_calls", "tool_calls",
                    "blackboard", "lab_requests", "offline", "elapsed_seconds")
WORKSPACE_ASSETS = {
    "/assets/favicon.svg": ("favicon.svg", "image/svg+xml"),
    "/assets/workspace.css": ("workspace.css", "text/css; charset=utf-8"),
    "/assets/workspace.mjs": ("workspace.mjs", "text/javascript; charset=utf-8"),
    "/assets/review.css": ("review.css", "text/css; charset=utf-8"),
    "/assets/insights.css": ("insights.css", "text/css; charset=utf-8"),
    "/assets/insights.mjs": ("insights.mjs", "text/javascript; charset=utf-8"),
    "/assets/autonomous.css": ("autonomous.css", "text/css; charset=utf-8"),
    "/assets/autonomous.mjs": ("autonomous.mjs", "text/javascript; charset=utf-8"),
    "/assets/settings.css": ("settings.css", "text/css; charset=utf-8"),
    "/assets/settings.mjs": ("settings.mjs", "text/javascript; charset=utf-8"),
    "/assets/controls.mjs": ("controls.mjs", "text/javascript; charset=utf-8"),
    "/assets/mission-workspace.css": (
        "mission-workspace.css",
        "text/css; charset=utf-8",
    ),
    "/assets/review.mjs": ("review.mjs", "text/javascript; charset=utf-8"),
    "/assets/review-data.mjs": ("review-data.mjs", "text/javascript; charset=utf-8"),
    "/assets/report-lookup.mjs": ("report-lookup.mjs", "text/javascript; charset=utf-8"),
    "/assets/workspace-graph.mjs": ("workspace-graph.mjs", "text/javascript; charset=utf-8"),
    "/assets/mascots.png": ("mascots.png", "image/png"),
}


def control_dir_for(db_path: str | Path, control_dir: str | Path | None = None) -> Path:
    if control_dir:
        return Path(control_dir).expanduser()
    return Path(str(db_path) + ".control")


def _ensure_dir(path: Path) -> Path:
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    try:
        os.chmod(path, 0o700)
    except OSError:
        pass
    return path


def _atomic_write(path: Path, payload: dict[str, Any]) -> None:
    _ensure_dir(path.parent)
    tmp = path.with_name(f"{path.name}.tmp.{os.getpid()}.{threading.get_ident()}")
    tmp.write_text(json.dumps(payload, sort_keys=True, default=str),
                   encoding="utf-8")
    try:
        os.chmod(tmp, 0o600)
    except OSError:
        pass
    os.replace(tmp, path)


def _validate_request_id(request_id: Any) -> str:
    value = str(request_id or "").strip()
    if not value or not REQUEST_ID_RE.fullmatch(value):
        raise ValueError(
            "request_id must be 1-64 characters of letters, digits, '_' or '-'")
    return value


class ApprovalQueue:
    """File-based approval queue shared by the gate, dashboard, and CLI."""

    def __init__(self, control_dir: str | Path):
        self.root = Path(control_dir)
        self.pending_dir = self.root / "approvals" / "pending"
        self.decisions_dir = self.root / "approvals" / "decisions"
        _ensure_dir(self.root)
        _ensure_dir(self.root / "approvals")
        _ensure_dir(self.pending_dir)
        _ensure_dir(self.decisions_dir)

    def request(self, payload: dict[str, Any]) -> dict[str, Any]:
        raw_id = payload.get("request_id")
        request_id = (_validate_request_id(raw_id) if raw_id is not None
                      else uuid.uuid4().hex[:12])
        record = {"request_id": request_id, "created_at": time.time(),
                  **{k: v for k, v in payload.items() if k != "request_id"}}
        _atomic_write(self.pending_dir / f"{request_id}.json", record)
        return record

    def decision(self, request_id: str) -> dict[str, Any] | None:
        try:
            safe_id = _validate_request_id(request_id)
        except ValueError:
            return None
        path = self.decisions_dir / f"{safe_id}.json"
        if not path.is_file():
            return None
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None

    def decide(self, request_id: str, approved: bool, *,
               reason: str = "", by: str = "operator") -> dict[str, Any]:
        safe_id = _validate_request_id(request_id)
        existing = self.decision(safe_id)
        if existing is not None:
            return existing
        pending_path = self.pending_dir / f"{safe_id}.json"
        if not pending_path.is_file():
            raise KeyError(f"unknown approval request: {safe_id}")
        record = {"request_id": safe_id, "approved": bool(approved),
                  "reason": str(reason or ""), "by": str(by or "operator"),
                  "decided_at": time.time()}
        _atomic_write(self.decisions_dir / f"{safe_id}.json", record)
        return record

    def pending(self) -> list[dict[str, Any]]:
        if not self.pending_dir.is_dir():
            return []
        decided: set[str] = set()
        if self.decisions_dir.is_dir():
            try:
                decided = {path.stem
                           for path in self.decisions_dir.glob("*.json")}
            except OSError:
                decided = set()
        items: list[dict[str, Any]] = []
        for path in sorted(self.pending_dir.glob("*.json")):
            request_id = path.stem
            if request_id in decided:
                continue
            try:
                record = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue
            if isinstance(record, dict):
                record.setdefault("request_id", request_id)
                items.append(record)
        items.sort(key=lambda item: float(item.get("created_at") or 0.0))
        return items

    def wait(self, request_id: str, timeout: float,
             poll: float = 0.05) -> bool | None:
        deadline = time.monotonic() + max(0.0, float(timeout))
        while True:
            decision = self.decision(request_id)
            if decision is not None:
                return bool(decision.get("approved"))
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return None
            time.sleep(min(max(0.01, poll), remaining))

    def cancel(self, request_id: str) -> None:
        try:
            safe_id = _validate_request_id(request_id)
        except ValueError:
            return
        path = self.pending_dir / f"{safe_id}.json"
        try:
            path.unlink()
        except OSError:
            pass

    def approver(self, payload: dict[str, Any]) -> bool:
        """Callback for ApprovalGate: publish pending, wait, fail closed."""
        record = self.request(payload)
        request_id = record["request_id"]
        timeout = float(payload.get("timeout_seconds", 30.0))
        decision = self.wait(request_id, timeout)
        if decision is None:
            self.cancel(request_id)
            return False
        return decision


class SteeringQueue:
    """File-based operator steering commands consumed by a running hunt."""

    def __init__(self, control_dir: str | Path):
        self.root = Path(control_dir)
        self.queue_dir = self.root / "steer"
        self.processed_dir = self.queue_dir / "processed"
        _ensure_dir(self.root)
        _ensure_dir(self.queue_dir)
        _ensure_dir(self.processed_dir)

    def submit(self, command: str, text: str = "", *, by: str = "operator",
               metadata: dict[str, Any] | None = None,
               run_id: str | None = None) -> dict[str, Any]:
        command = str(command or "").strip().lower()
        if command not in STEER_COMMANDS:
            raise ValueError(f"steer command must be one of {STEER_COMMANDS}")
        text = str(text or "").strip()
        if command == "message" and not text:
            raise ValueError("message steering requires text")
        command_id = uuid.uuid4().hex[:12]
        record = {"id": command_id, "command": command, "text": text,
                  "by": str(by or "operator"), "created_at": time.time(),
                  "metadata": dict(metadata or {})}
        target_run = str(run_id or "").strip()
        if target_run:
            record["run_id"] = target_run
        name = f"{time.time_ns():020d}-{command_id}.json"
        _atomic_write(self.queue_dir / name, record)
        return record

    def pending(self, *, run_id: str | None = None) -> list[dict[str, Any]]:
        if not self.queue_dir.is_dir():
            return []
        target = str(run_id or "").strip()
        items: list[dict[str, Any]] = []
        for path in sorted(self.queue_dir.glob("*.json")):
            try:
                record = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue
            if not isinstance(record, dict):
                continue
            owner = str(record.get("run_id") or "").strip()
            if target and owner and owner != target:
                continue
            items.append(record)
        return items

    def consume(self, *, run_id: str | None = None) -> list[dict[str, Any]]:
        if not self.queue_dir.is_dir():
            return []
        _ensure_dir(self.processed_dir)
        target = str(run_id or "").strip()
        items: list[dict[str, Any]] = []
        for path in sorted(self.queue_dir.glob("*.json")):
            try:
                record = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                record = None
            if target and isinstance(record, dict):
                owner = str(record.get("run_id") or "").strip()
                if owner and owner != target:
                    continue
            try:
                path.replace(self.processed_dir / path.name)
            except OSError:
                pass
            if isinstance(record, dict):
                items.append(record)
        return items


class ControlPlane:
    """Approval and steering queues rooted at one control directory."""

    def __init__(self, db_path: str | Path,
                 control_dir: str | Path | None = None):
        self.db_path = Path(db_path)
        self.dir = control_dir_for(self.db_path, control_dir)
        self.approvals = ApprovalQueue(self.dir)
        self.steering = SteeringQueue(self.dir)


class SteeringController:
    """Consume steering commands for one run and expose bounded state."""

    def __init__(self, control: ControlPlane, store: Any, run_id: str):
        self.control = control
        self.store = store
        self.run_id = run_id
        self._lock = threading.RLock()
        self._messages: list[dict[str, Any]] = []
        self._paused = False
        self._stop_requested = False
        self._applied_ids: set[str] = set()

    def _append(self, event_type: str, payload: dict[str, Any]) -> None:
        try:
            self.store.append(event_type, {"run_id": self.run_id, **payload})
        except Exception:
            pass

    def poll(self) -> list[dict[str, Any]]:
        with self._lock:
            commands = self.control.steering.consume(run_id=self.run_id)
            applied: list[dict[str, Any]] = []
            for command in commands:
                owner = str(command.get("run_id") or "").strip()
                if owner and owner != self.run_id:
                    continue
                command_id = str(command.get("id") or "")
                if command_id and command_id in self._applied_ids:
                    continue
                if command_id:
                    self._applied_ids.add(command_id)
                name = str(command.get("command") or "").strip().lower()
                text = str(command.get("text") or "")
                payload = {"command_id": command_id, "command": name,
                           "text": text, "by": str(command.get("by") or "operator")}
                if name == "message":
                    self._messages.append({"id": command_id, "text": text,
                                           "created_at": command.get("created_at")})
                    self._messages = self._messages[-20:]
                elif name == "pause":
                    self._paused = True
                    self._append("hunt.steer_state", {
                        "paused": True, "reason": "operator_pause"})
                elif name == "resume":
                    self._paused = False
                    self._append("hunt.steer_state", {
                        "paused": False, "reason": "operator_resume"})
                elif name == "stop":
                    self._stop_requested = True
                self._append("hunt.steer_applied", payload)
                applied.append(command)
            return applied

    @property
    def paused(self) -> bool:
        with self._lock:
            return self._paused

    @property
    def stop_requested(self) -> bool:
        with self._lock:
            return self._stop_requested

    def messages(self) -> list[dict[str, Any]]:
        with self._lock:
            return [dict(item) for item in self._messages]

    def wait_if_paused(self, *, deadline: float | None = None,
                       poll_interval: float = 0.05) -> str:
        """Block while paused; return resumed, stop, or timeout."""
        while True:
            self.poll()
            if self.stop_requested:
                return "stop"
            if not self.paused:
                return "resumed"
            if deadline is not None and time.monotonic() >= deadline:
                return "timeout"
            time.sleep(max(0.01, poll_interval))


# -- ledger snapshot ---------------------------------------------------------

def select_run_id(events: list[Any], run_id: str | None = None) -> str:
    if run_id:
        return str(run_id)
    for event in reversed(events):
        payload = getattr(event, "payload", None) or {}
        if getattr(event, "event_type", "") == "hunt.started" and payload.get("run_id"):
            return str(payload["run_id"])
    for event in reversed(events):
        payload = getattr(event, "payload", None) or {}
        if payload.get("run_id"):
            return str(payload["run_id"])
    return ""


def _event_in_run(event: Any, run_id: str) -> bool:
    if not run_id:
        return True
    payload = getattr(event, "payload", None) or {}
    return payload.get("run_id") in (None, "", run_id)


def _event_summary(event: Any) -> str:
    payload = getattr(event, "payload", None) or {}
    etype = str(getattr(event, "event_type", ""))
    if etype == "hunt.tool_call":
        return f"{payload.get('tool', '')} {json.dumps(payload.get('arguments') or {}, default=str)[:300]}"
    if etype == "hunt.tool_result":
        result = payload.get("result") or {}
        return f"{payload.get('tool', '')} {json.dumps(result, default=str)[:300]}"
    if etype in {"hunt.finding", "hunt.finding_upgraded", "hunt.finding_duplicate"}:
        return f"{payload.get('title', '')} [{payload.get('severity', '')}] {payload.get('status', '')}"
    if etype in {"hunt.fact", "hunt.hint", "hunt.reason", "hunt.note"}:
        return str(payload.get("text") or "")[:300]
    if etype == "hunt.llm_call":
        return f"{payload.get('role', '')} {str(payload.get('content') or '')[:300]}"
    if etype in {"gate.decision", "gate.approval_requested", "gate.approval_decision"}:
        return " ".join(str(payload.get(key) or "") for key in
                        ("tool", "disposition", "reason", "approved", "request_id"))[:300]
    if etype == "hunt.steer_applied":
        return f"{payload.get('command', '')} {payload.get('text', '')}"[:300]
    if etype == "traffic.paused":
        return (f"host {payload.get('host', '')} paused after "
                f"{payload.get('consecutive_blocks', '')} blocks "
                f"(status {payload.get('status', '')}) for "
                f"{payload.get('pause_seconds', '')}s")[:300]
    return json.dumps(payload, default=str)[:300]


def _decision_entry(event: Any) -> dict[str, Any] | None:
    etype = str(getattr(event, "event_type", ""))
    payload = getattr(event, "payload", None) or {}
    entry: dict[str, Any] = {
        "seq": int(getattr(event, "seq", 0) or 0),
        "created_at": str(getattr(event, "created_at", "")),
        "event_type": etype,
    }
    if etype == "gate.decision":
        entry.update({
            "tool": payload.get("tool", ""),
            "disposition": payload.get("disposition", ""),
            "reason": payload.get("reason", ""),
            "risk_level": payload.get("risk_level", ""),
            "intent_id": payload.get("intent_id", ""),
            "role": payload.get("role", ""),
            "via": payload.get("via", ""),
            "error": payload.get("error", ""),
        })
    elif etype == "gate.approval_requested":
        entry.update({
            "request_id": payload.get("request_id", ""),
            "tool": payload.get("tool", ""),
            "risk_level": payload.get("risk_level", ""),
            "intent_id": payload.get("intent_id", ""),
            "role": payload.get("role", ""),
            "timeout_seconds": payload.get("timeout_seconds"),
        })
    elif etype == "gate.approval_decision":
        entry.update({
            "request_id": payload.get("request_id", ""),
            "tool": payload.get("tool", ""),
            "approved": bool(payload.get("approved")),
            "approver": payload.get("approver", ""),
            "reason": payload.get("reason", ""),
        })
    elif etype == "gate.kill_switch":
        entry.update({"path": payload.get("path", ""),
                      "reason": payload.get("reason", "")})
    elif etype == "hunt.steer_applied":
        entry.update({
            "command": payload.get("command", ""),
            "text": payload.get("text", ""),
            "by": payload.get("by", ""),
            "command_id": payload.get("command_id", ""),
        })
    elif etype == "hunt.steer_state":
        entry.update({"paused": bool(payload.get("paused")),
                      "reason": payload.get("reason", "")})
    elif etype == "hunt.intent_rejected":
        entry.update({
            "title": payload.get("title", ""),
            "reason_code": payload.get("reason_code", ""),
            "message": payload.get("message", ""),
        })
    elif etype == "hunt.loop_guard":
        entry.update({
            "intent_id": payload.get("intent_id", ""),
            "tool": payload.get("tool", ""),
            "message": payload.get("message", ""),
            "blocked": bool(payload.get("block")),
        })
    elif etype == "hunt.scope_denied":
        entry.update({
            "host": payload.get("host", ""),
            "url": payload.get("url", ""),
            "error": payload.get("error", ""),
        })
    elif etype == "traffic.paused":
        entry.update({
            "host": payload.get("host", ""),
            "status": payload.get("status"),
            "consecutive_blocks": payload.get("consecutive_blocks"),
            "threshold": payload.get("threshold"),
            "pause_seconds": payload.get("pause_seconds"),
            "reason": payload.get("reason", ""),
        })
    else:
        return None
    return entry


_DECISION_TYPES = {
    "gate.decision", "gate.approval_requested", "gate.approval_decision",
    "gate.kill_switch", "hunt.steer_applied", "hunt.steer_state",
    "hunt.intent_rejected", "hunt.loop_guard", "hunt.scope_denied",
    "traffic.paused",
}


def _findings_from_events(events: list[Any]) -> list[dict[str, Any]]:
    findings: dict[str, dict[str, Any]] = {}
    for event in events:
        etype = str(getattr(event, "event_type", ""))
        payload = getattr(event, "payload", None) or {}
        if etype == "hunt.finding":
            fid = str(payload.get("id") or f"finding:{getattr(event, 'seq', 0)}")
            findings[fid] = {
                "id": fid,
                "title": str(payload.get("title") or ""),
                "severity": str(payload.get("severity") or ""),
                "status": str(payload.get("status") or ""),
                "description": str(payload.get("description") or ""),
                "evidence": str(payload.get("evidence") or ""),
                "verification_method": str(payload.get("verification_method") or ""),
                "verified": bool(payload.get("verified")),
                "intent_id": str(payload.get("intent_id") or ""),
                "evidence_sha256": str(payload.get("evidence_sha256") or ""),
                "evidence_quote": str(payload.get("evidence_quote") or ""),
                "held_reason": str(payload.get("held_reason") or ""),
                "role": str(payload.get("role") or ""),
                "duplicate_count": 0,
            }
        elif etype == "hunt.finding_upgraded":
            target = str(payload.get("duplicate_of") or "")
            if target in findings:
                existing = findings[target]
                existing["status"] = "confirmed"
                existing["held_reason"] = ""
                for key in ("description", "evidence", "verification_method",
                            "verified", "role", "intent_id", "evidence_sha256",
                            "evidence_quote"):
                    if key in payload:
                        existing[key] = payload[key]
                existing["duplicate_count"] = int(existing.get("duplicate_count", 0)) + 1
        elif etype == "hunt.finding_duplicate":
            target = str(payload.get("duplicate_of") or "")
            if target in findings:
                findings[target]["duplicate_count"] = int(
                    findings[target].get("duplicate_count", 0)) + 1
        elif etype == "finding.reviewed":
            fid = str(payload.get("finding_id") or "")
            if fid in findings:
                verdict = str(payload.get("verdict") or "")
                if verdict in {"downgrade_held", "reject"}:
                    findings[fid]["status"] = "held"
                    reasons = payload.get("reasons") or []
                    findings[fid]["held_reason"] = (
                        "reviewer: " + ", ".join(str(r) for r in reasons))[:500]
                elif verdict == "uphold":
                    findings[fid]["proof_level"] = 4
        elif etype == "honeypot.findings_quarantined":
            intent_id = str(payload.get("intent_id") or "")
            reason = str(payload.get("reason") or "suspected decoy")
            for finding in findings.values():
                if (finding.get("status") == "confirmed"
                        and intent_id
                        and finding.get("intent_id") == intent_id):
                    finding["status"] = "suspected_decoy"
                    finding["held_reason"] = reason[:500]
    return list(findings.values())


SNAPSHOT_GRAPH_NODES = 400
SNAPSHOT_GRAPH_EDGES = 400
SNAPSHOT_LINKS = 200


def _compact_graph_payload(graph: dict[str, Any]) -> dict[str, Any]:
    """Bound graph payloads; the UI only needs ids, labels, and status."""
    raw_nodes = list(graph.get("nodes") or [])
    nodes = []
    for node in raw_nodes[:SNAPSHOT_GRAPH_NODES]:
        attrs = node.get("attributes") or {}
        compact_attrs = {}
        if attrs.get("status"):
            compact_attrs["status"] = str(attrs["status"])[:80]
        nodes.append({
            "id": str(node.get("id") or "")[:300],
            "type": str(node.get("type") or "")[:80],
            "label": str(node.get("label") or "")[:240],
            "attributes": compact_attrs,
        })
    node_ids = {node["id"] for node in nodes}
    raw_edges = list(graph.get("edges") or [])
    edges = []
    for edge in raw_edges:
        source = str(edge.get("source") or "")[:300]
        target = str(edge.get("target") or "")[:300]
        if source in node_ids and target in node_ids:
            edges.append({
                "source": source,
                "target": target,
                "relation": str(edge.get("relation") or "")[:120],
            })
            if len(edges) >= SNAPSHOT_GRAPH_EDGES:
                break
    return {
        "kind": str(graph.get("kind") or ""),
        "nodes": nodes,
        "edges": edges,
        "nodes_total": len(raw_nodes),
        "edges_total": len(raw_edges),
    }


def _compact_matrix_payload(matrix: dict[str, Any]) -> dict[str, Any]:
    """Keep coverage statuses for the UI without per-cell intent lists."""
    rows = [str(row) for row in (matrix.get("rows") or [])]
    columns = [str(column) for column in (matrix.get("columns") or [])]
    raw_cells = matrix.get("cells") or {}
    cells = {}
    for row in rows:
        source = raw_cells.get(row) or {}
        cells[row] = {
            column: {"status": str(
                (source.get(column) or {}).get("status") or "untested")}
            for column in columns
        }
    return {
        "rows": rows,
        "columns": columns,
        "cells": cells,
        "counts": matrix.get("counts") or {},
        "coverage_ratio": matrix.get("coverage_ratio", 0.0),
        "uncovered": list(matrix.get("uncovered") or []),
    }


def build_snapshot(store: Any, run_id: str | None = None, *,
                   control: ControlPlane | None = None,
                   events: list[Any] | None = None,
                   max_decisions: int = 200,
                   max_recent_events: int = 80) -> dict[str, Any]:
    """Build a dashboard snapshot from the ledger and control queues only."""
    if events is None:
        events = store.list_events(limit=1_000_000)
    selected = select_run_id(events, run_id)
    run_events = [event for event in events if _event_in_run(event, selected)]
    started: dict[str, Any] = {}
    summary_payload: dict[str, Any] = {}
    status_override = ""
    for event in run_events:
        etype = getattr(event, "event_type", "")
        payload = getattr(event, "payload", None) or {}
        if etype == "hunt.started":
            started = payload
        elif etype == "hunt.resumed":
            # A resumed run is live again; any prior summary is stale.
            summary_payload = {}
            status_override = "running"
        elif etype == "hunt.summary":
            summary_payload = payload
            status_override = str(payload.get("status") or "finished")
    analysis = analyze_hunt(store, selected, events=events)
    intents: list[dict[str, Any]] = []
    for node in analysis.exploration_graph.nodes_of_type("intent"):
        attrs = dict(node.get("attributes") or {})
        intent_id = str(node.get("id") or "").split(":", 1)[-1]
        intents.append({
            "id": intent_id,
            "title": attrs.get("title") or node.get("label") or intent_id,
            "status": attrs.get("status") or "pending",
            "instruction": attrs.get("instruction", ""),
            "reason": attrs.get("reason", ""),
            "skill": attrs.get("skill", ""),
            "specialist": attrs.get("specialist", ""),
            "depends_on": attrs.get("depends_on", []),
            "attempts": attrs.get("attempts", 0),
            "facts_written": attrs.get("facts_written", 0),
            "blocked_reason": attrs.get("blocked_reason", ""),
            "error": attrs.get("error", ""),
            "result_summary": attrs.get("result_summary", ""),
        })
    findings = _findings_from_events(run_events)
    decisions: list[dict[str, Any]] = []
    for event in run_events:
        if getattr(event, "event_type", "") in _DECISION_TYPES:
            entry = _decision_entry(event)
            if entry is not None:
                decisions.append(entry)
    decisions_total = len(decisions)
    decisions = decisions[-max_decisions:]
    recent_events = [{
        "seq": int(getattr(event, "seq", 0) or 0),
        "event_type": str(getattr(event, "event_type", "")),
        "created_at": str(getattr(event, "created_at", "")),
        "summary": _event_summary(event),
    } for event in run_events[-max_recent_events:]]
    approval_decisions = [
        entry for entry in decisions
        if entry.get("event_type") == "gate.approval_decision"
    ][-20:]
    pending_approvals = control.approvals.pending() if control is not None else []
    pending_steering = (
        control.steering.pending(run_id=selected) if control is not None else []
    )
    status = status_override or str(summary_payload.get("status") or "")
    if not status:
        status = "running" if started else ("finished" if summary_payload else "idle")
    summary_view: dict[str, Any] = {}
    if summary_payload:
        for key in ("status", "error", "final_message", "rounds", "llm_calls",
                    "tool_calls", "cost_usd", "degraded", "alerts",
                    "delivery_completeness", "proof_summary", "reviewer",
                    "usage", "settlement", "intents_by_state"):
            if key in summary_payload:
                value = summary_payload[key]
                if key == "final_message" and isinstance(value, str):
                    value = value[:4000]
                summary_view[key] = value
    counts: dict[str, Any] = {
        "events": len(run_events),
        "intents": len(intents),
        "intents_by_state": {},
        "findings_confirmed": sum(1 for f in findings if f["status"] == "confirmed"),
        "findings_held": sum(1 for f in findings if f["status"] != "confirmed"),
        "duplicate_findings": sum(int(f.get("duplicate_count", 0)) for f in findings),
        "decisions": decisions_total,
        "pending_approvals": len(pending_approvals),
        "pending_steering": len(pending_steering),
    }
    for intent in intents:
        state = str(intent.get("status") or "pending")
        counts["intents_by_state"][state] = counts["intents_by_state"].get(state, 0) + 1
    if analysis.summary:
        counts["assets"] = analysis.summary.get("assets", {})
        counts["exploration"] = analysis.summary.get("exploration", {})
        counts["coverage_ratio"] = analysis.summary.get("matrix", {}).get("coverage_ratio", 0.0)
    return {
        "run_id": selected,
        "updated_at": time.time(),
        "status": status,
        "goal": str(started.get("goal") or analysis.summary.get("goal") or ""),
        "target": str(started.get("target") or analysis.summary.get("target") or ""),
        "scope": list(started.get("scope") or []),
        "mode": str(started.get("mode") or ""),
        "workspace": str(started.get("workspace") or ""),
        "planner_model": str(started.get("planner_model") or ""),
        "worker_model": str(started.get("worker_model") or ""),
        "counts": counts,
        "intents": intents,
        "findings": findings,
        "summary": summary_view,
        "coverage": {
            "summary": analysis.summary,
            "matrix": _compact_matrix_payload(analysis.matrix.to_dict()),
        },
        "graphs": {
            "asset": _compact_graph_payload(analysis.asset_graph.to_dict()),
            "exploration": _compact_graph_payload(
                analysis.exploration_graph.to_dict()),
            "links": [
                {key: str(link.get(key) or "") for key in
                 ("source", "target", "relation")}
                for link in list(analysis.links)[:SNAPSHOT_LINKS]
            ],
            "links_total": len(analysis.links),
        },
        "decisions": decisions,
        "approvals": {
            "pending": pending_approvals,
            "recent": approval_decisions,
        },
        "steering": {"pending": pending_steering},
        "recent_events": recent_events,
    }


# -- HTTP server -------------------------------------------------------------

DASHBOARD_HTML = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>LASR dashboard</title>
<style>
:root { color-scheme: light dark; --bg:#f6f7f9; --panel:#fff; --text:#1c2430; --muted:#5b6675; --line:#d8dee7; --accent:#1f6feb; --bad:#b42318; --ok:#18794e; }
@media (prefers-color-scheme: dark) { :root { --bg:#11151b; --panel:#171d25; --text:#e6edf3; --muted:#9aa7b5; --line:#2a3441; --accent:#58a6ff; --bad:#ff7b72; --ok:#3fb950; } }
* { box-sizing: border-box; }
body { margin:0; background:var(--bg); color:var(--text); font:14px/1.45 system-ui, -apple-system, Segoe UI, sans-serif; }
header { padding:16px 20px; border-bottom:1px solid var(--line); background:var(--panel); position:sticky; top:0; z-index:2; }
h1 { margin:0 0 4px; font-size:18px; }
h2 { margin:0 0 8px; font-size:15px; }
h3 { margin:12px 0 6px; font-size:13px; color:var(--muted); text-transform:uppercase; letter-spacing:.04em; }
main { padding:16px 20px; display:grid; gap:14px; grid-template-columns:repeat(auto-fit, minmax(340px, 1fr)); align-items:start; }
section { background:var(--panel); border:1px solid var(--line); border-radius:8px; padding:12px; min-width:0; }
.wide { grid-column:1 / -1; }
.muted { color:var(--muted); }
.row { display:flex; gap:8px; flex-wrap:wrap; align-items:center; }
button { font:inherit; padding:5px 10px; border-radius:6px; border:1px solid var(--line); background:var(--bg); color:var(--text); cursor:pointer; }
button.primary { background:var(--accent); border-color:var(--accent); color:#fff; }
button.danger { border-color:var(--bad); color:var(--bad); }
input[type=text] { font:inherit; padding:5px 8px; border-radius:6px; border:1px solid var(--line); background:var(--bg); color:var(--text); flex:1; min-width:120px; }
table { border-collapse:collapse; width:100%; font-size:12.5px; }
th, td { border:1px solid var(--line); padding:4px 6px; text-align:left; vertical-align:top; word-break:break-word; }
th { background:var(--bg); position:sticky; top:0; }
.scroll { overflow:auto; max-height:360px; }
.badge { display:inline-block; padding:1px 6px; border-radius:10px; border:1px solid var(--line); font-size:11.5px; }
.badge.ok { color:var(--ok); border-color:var(--ok); }
.badge.bad { color:var(--bad); border-color:var(--bad); }
pre { margin:0; white-space:pre-wrap; word-break:break-word; font:12px/1.4 ui-monospace, SFMono-Regular, Menlo, monospace; }
ul { margin:0; padding-left:18px; }
li { margin:2px 0; }
.cell-untested { color:var(--muted); }
.cell-tested { color:var(--ok); }
.cell-blocked { color:#9a6700; }
.cell-finding { color:var(--bad); font-weight:600; }
</style>
</head>
<body>
<header>
  <h1>LASR live dashboard</h1>
  <div id="meta" class="muted">Loading ledger...</div>
</header>
<main>
  <section id="approvals"><h2>Approval queue</h2><div id="approvals-body" class="muted">None pending.</div></section>
  <section id="steering"><h2>Operator steering</h2>
    <div class="row">
      <button onclick="steer('pause')">Pause</button>
      <button onclick="steer('resume')">Resume</button>
      <button class="danger" onclick="steer('stop')">Stop</button>
    </div>
    <div class="row" style="margin-top:8px">
      <input id="steer-text" type="text" placeholder="Message to the planner">
      <button class="primary" onclick="sendMessage()">Send</button>
    </div>
    <div id="steering-body" class="muted" style="margin-top:8px">No queued commands.</div>
  </section>
  <section><h2>Intents</h2><div id="intents" class="scroll muted">No intents.</div></section>
  <section><h2>Findings</h2><div id="findings" class="scroll muted">No findings.</div></section>
  <section class="wide"><h2>Coverage matrix</h2><div id="coverage" class="scroll muted">No coverage.</div></section>
  <section><h2>Asset graph</h2><div id="asset-graph" class="scroll muted">No assets.</div></section>
  <section><h2>Exploration graph</h2><div id="exploration-graph" class="scroll muted">No exploration.</div></section>
  <section><h2>Decision log</h2><div id="decisions" class="scroll muted">No decisions.</div></section>
  <section><h2>Recent events</h2><div id="events" class="scroll muted">No events.</div></section>
</main>
<script>
const $ = (id) => document.getElementById(id);
function el(tag, attrs, ...children) {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(attrs || {})) {
    if (key === 'class') node.className = value;
    else if (key === 'text') node.textContent = value;
    else node.setAttribute(key, value);
  }
  for (const child of children) {
    if (child === null || child === undefined) continue;
    node.appendChild(typeof child === 'string' ? document.createTextNode(child) : child);
  }
  return node;
}
function clear(node) { node.replaceChildren(); }
function table(headers, rows) {
  const t = el('table');
  const thead = el('thead');
  const tr = el('tr');
  for (const h of headers) tr.appendChild(el('th', {text: h}));
  thead.appendChild(tr); t.appendChild(thead);
  const tbody = el('tbody');
  for (const row of rows) {
    const r = el('tr');
    for (const cell of row) {
      const td = el('td');
      if (cell instanceof Node) td.appendChild(cell);
      else td.textContent = cell === null || cell === undefined ? '' : String(cell);
      r.appendChild(td);
    }
    tbody.appendChild(r);
  }
  t.appendChild(tbody);
  return t;
}
function badge(text, cls) { return el('span', {class: 'badge ' + (cls || ''), text: String(text)}); }
function renderApprovals(data) {
  const body = $('approvals-body'); clear(body);
  const pending = (data.approvals && data.approvals.pending) || [];
  if (!pending.length) body.appendChild(el('div', {class: 'muted', text: 'None pending.'}));
  for (const item of pending) {
    const box = el('div', {style: 'border:1px solid var(--line);border-radius:6px;padding:8px;margin-bottom:8px'});
    box.appendChild(el('div', {}, badge(item.tool || 'tool', 'bad'), ' ', badge(item.risk_level || '', ''), ' ', el('span', {class: 'muted', text: item.request_id || ''})));
    box.appendChild(el('pre', {text: JSON.stringify(item.arguments || {}, null, 1)}));
    const row = el('div', {class: 'row', style: 'margin-top:6px'});
    const approve = el('button', {class: 'primary', text: 'Approve'});
    approve.onclick = () => decide(item.request_id, true);
    const deny = el('button', {class: 'danger', text: 'Deny'});
    deny.onclick = () => decide(item.request_id, false);
    row.appendChild(approve); row.appendChild(deny); box.appendChild(row);
    body.appendChild(box);
  }
  const recent = (data.approvals && data.approvals.recent) || [];
  if (recent.length) {
    body.appendChild(el('h3', {text: 'Recent approval decisions'}));
    body.appendChild(table(['seq', 'tool', 'approved', 'approver', 'reason'],
      recent.slice().reverse().map(d => [d.seq, d.tool || '', d.approved ? 'yes' : 'no', d.approver || '', d.reason || ''])));
  }
}
function renderSteering(data) {
  const body = $('steering-body'); clear(body);
  const pending = (data.steering && data.steering.pending) || [];
  if (!pending.length) { body.appendChild(el('div', {class: 'muted', text: 'No queued commands.'})); return; }
  body.appendChild(table(['command', 'text', 'by'],
    pending.map(c => [c.command || '', c.text || '', c.by || ''])));
}
function renderIntents(data) {
  const node = $('intents'); clear(node);
  if (!data.intents.length) { node.appendChild(el('div', {class: 'muted', text: 'No intents.'})); return; }
  node.appendChild(table(['id', 'status', 'title', 'skill', 'specialist', 'facts', 'note'],
    data.intents.map(i => [i.id, badge(i.status, i.status === 'done' ? 'ok' : (i.status === 'blocked' || i.status === 'failed' ? 'bad' : '')), i.title, i.skill || '', i.specialist || '', i.facts_written || 0, i.blocked_reason || i.error || i.result_summary || ''])));
}
function renderFindings(data) {
  const node = $('findings'); clear(node);
  if (!data.findings.length) { node.appendChild(el('div', {class: 'muted', text: 'No findings.'})); return; }
  node.appendChild(table(['status', 'severity', 'title', 'duplicates', 'evidence'],
    data.findings.map(f => [badge(f.status, f.status === 'confirmed' ? 'ok' : 'bad'), f.severity, f.title, f.duplicate_count || 0, (f.evidence_sha256 || '').slice(0, 12)])));
}
function renderCoverage(data) {
  const node = $('coverage'); clear(node);
  const matrix = data.coverage && data.coverage.matrix;
  if (!matrix || !matrix.rows || !matrix.rows.length) { node.appendChild(el('div', {class: 'muted', text: 'No coverage.'})); return; }
  const columns = matrix.columns || [];
  const rows = matrix.rows.map(row => {
    const cells = matrix.cells[row] || {};
    return [row, ...columns.map(col => {
      const status = (cells[col] && cells[col].status) || 'untested';
      const symbol = status === 'finding' ? 'F' : status === 'blocked' ? 'B' : status === 'tested' ? 'T' : '.';
      return el('span', {class: 'cell-' + status, text: symbol});
    })];
  });
  node.appendChild(table(['asset', ...columns], rows));
  node.appendChild(el('div', {class: 'muted', style: 'margin-top:6px', text: 'Legend: . untested, T tested, B blocked, F finding'}));
}
function renderGraph(id, graph) {
  const node = $(id); clear(node);
  const nodes = (graph && graph.nodes) || [];
  const edges = (graph && graph.edges) || [];
  if (!nodes.length && !edges.length) { node.appendChild(el('div', {class: 'muted', text: 'No graph data.'})); return; }
  node.appendChild(el('div', {class: 'muted', text: nodes.length + ' nodes, ' + edges.length + ' edges'}));
  node.appendChild(table(['type', 'label', 'id'], nodes.slice(0, 200).map(n => [n.type || '', n.label || '', n.id || ''])));
  if (edges.length) node.appendChild(table(['source', 'relation', 'target'], edges.slice(0, 200).map(e => [e.source || '', e.relation || '', e.target || ''])));
}
function renderDecisions(data) {
  const node = $('decisions'); clear(node);
  if (!data.decisions.length) { node.appendChild(el('div', {class: 'muted', text: 'No decisions.'})); return; }
  node.appendChild(table(['seq', 'type', 'detail'], data.decisions.slice().reverse().map(d => {
    const detail = d.event_type === 'gate.decision' ? [d.tool, d.disposition, d.reason].filter(Boolean).join(' ') :
      d.event_type === 'gate.approval_decision' ? [d.tool, d.approved ? 'approved' : 'denied', d.approver, d.reason].filter(Boolean).join(' ') :
      d.event_type === 'hunt.steer_applied' ? [d.command, d.text, d.by].filter(Boolean).join(' ') :
      d.event_type === 'hunt.scope_denied' ? [d.host, d.url, d.error].filter(Boolean).join(' ') :
      d.event_type === 'traffic.paused' ? ['host ' + (d.host || ''), 'status ' + (d.status || ''), 'blocks ' + (d.consecutive_blocks || ''), 'paused ' + (d.pause_seconds || '') + 's'].join(' ') :
      [d.title, d.reason_code, d.message, d.tool, d.message].filter(Boolean).join(' ');
    return [d.seq, d.event_type, detail];
  })));
}
function renderEvents(data) {
  const node = $('events'); clear(node);
  if (!data.recent_events.length) { node.appendChild(el('div', {class: 'muted', text: 'No events.'})); return; }
  node.appendChild(table(['seq', 'type', 'summary'], data.recent_events.slice().reverse().map(e => [e.seq, e.event_type, e.summary])));
}
function render() {
  const data = window.__lasr;
  if (!data) return;
  $('meta').textContent = 'run ' + (data.run_id || '-') + ' | status ' + data.status + ' | goal ' + (data.goal || '-') + ' | target ' + (data.target || '-') + ' | events ' + data.counts.events + ' | findings ' + data.counts.findings_confirmed + ' confirmed / ' + data.counts.findings_held + ' held | coverage ' + (data.counts.coverage_ratio || 0);
  renderApprovals(data); renderSteering(data); renderIntents(data); renderFindings(data);
  renderCoverage(data); renderGraph('asset-graph', data.graphs.asset); renderGraph('exploration-graph', data.graphs.exploration);
  renderDecisions(data); renderEvents(data);
}
async function refresh() {
  try {
    const response = await fetch('/api/state', {cache: 'no-store'});
    if (!response.ok) return;
    window.__lasr = await response.json();
    render();
  } catch (err) { /* keep last snapshot */ }
}
async function decide(requestId, approved) {
  await fetch('/api/approvals/' + encodeURIComponent(requestId), {
    method: 'POST', headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({approved: approved, reason: 'dashboard operator decision'})
  });
  refresh();
}
async function steer(command, text) {
  await fetch('/api/steer', {
    method: 'POST', headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({command: command, text: text || '', run_id: (window.__lasr && window.__lasr.run_id) || ''})
  });
  refresh();
}
function sendMessage() {
  const input = $('steer-text');
  const text = input.value.trim();
  if (!text) return;
  steer('message', text).then(() => { input.value = ''; });
}
refresh();
const source = new EventSource('/api/events');
source.addEventListener('hello', refresh);
source.addEventListener('ledger', refresh);
setInterval(refresh, 5000);
</script>
</body>
</html>
"""


class _DashboardHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, server_address: tuple[str, int], handler: Any,
                 dashboard: "DashboardServer"):
        if ":" in str(server_address[0]):
            self.address_family = socket.AF_INET6
        super().__init__(server_address, handler)
        self.dashboard = dashboard


class DashboardServer:
    """Loopback HTTP dashboard with SSE and file-based operator controls."""

    def __init__(self, db_path: str | Path, *, host: str = "127.0.0.1",
                 port: int = 0, control_dir: str | Path | None = None,
                 run_id: str | None = None, poll_interval: float = 0.5,
                 providers_path: str | Path | None = None,
                 evidence_key: str | bytes | None = None,
                 provider_factory: Callable[[str, Any, float], Any] | None = None,
                 action_timeout: float | None = None,
                 auth_token: str | None = None):
        if host not in LOOPBACK_HOSTS:
            raise ValueError("dashboard binds loopback only (127.0.0.1, localhost, or ::1)")
        self.db_path = Path(db_path)
        self.host = "127.0.0.1" if host == "localhost" else host
        self.port = int(port)
        self.run_id = run_id
        raw_token = (auth_token if auth_token is not None
                     else os.environ.get("LASR_DASHBOARD_TOKEN", ""))
        self.auth_token = str(raw_token or "").strip() or None
        self.control = ControlPlane(self.db_path, control_dir)
        self.providers_path = (Path(providers_path)
                               if providers_path is not None else None)
        self.evidence_key = evidence_key
        self.actions = DashboardActions(
            self.db_path, evidence_key=evidence_key,
            control_dir=self.control.dir,
            provider_factory=provider_factory, timeout=action_timeout)
        self.poll_interval = max(0.05, float(poll_interval))
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._started = False
        self._events_cache: list[Any] = []
        self._events_seq = 0
        self._events_lock = threading.Lock()
        self.server = _DashboardHTTPServer((self.host, self.port), _Handler, self)
        self.port = int(self.server.server_address[1])

    @property
    def base_url(self) -> str:
        host = f"[{self.host}]" if ":" in self.host else self.host
        return f"http://{host}:{self.port}"

    def start(self) -> "DashboardServer":
        self._started = True
        self._thread = threading.Thread(target=self.server.serve_forever,
                                        name="lasr-dashboard", daemon=True)
        self._thread.start()
        return self

    def close(self) -> None:
        self._stop.set()
        if self._started:
            self.server.shutdown()
        self.server.server_close()
        if self._thread is not None:
            self._thread.join(timeout=2.0)
        self.actions.close()

    def _cached_events(self) -> list[Any]:
        """Read only newly appended ledger rows; dashboards poll repeatedly."""
        with self._events_lock:
            store = EventStore(self.db_path, evidence_key=self.evidence_key)
            try:
                latest = store.max_seq()
                if latest < self._events_seq:
                    self._events_cache = []
                    self._events_seq = 0
                if latest > self._events_seq:
                    fresh = store.list_events(
                        after_seq=self._events_seq, limit=1_000_000)
                    if fresh:
                        self._events_cache.extend(fresh)
                        self._events_seq = fresh[-1].seq
                return list(self._events_cache)
            finally:
                store.close()

    def snapshot(self) -> dict[str, Any]:
        events = self._cached_events()
        store = EventStore(self.db_path, evidence_key=self.evidence_key)
        try:
            return build_snapshot(store, self.run_id, control=self.control,
                                  events=events)
        finally:
            store.close()

    def sessions_page(self, query: str = "", page: Any = 1,
                      size: Any = 5) -> dict[str, Any]:
        """Search and page sessions across the full ledger, redacted for UI."""
        events = self._cached_events()
        return search_sessions(events, query=query, page=page, size=size)

    def provider_store(self) -> ProviderStore:
        if self.providers_path is not None:
            return ProviderStore(self.providers_path)
        return ProviderStore()

    def latest_provider_health(self) -> dict[str, Any]:
        """Read ``provider_health`` from the latest recorded hunt summary."""
        store = EventStore(self.db_path, evidence_key=self.evidence_key)
        try:
            events = store.events_by_type("hunt.summary")
        finally:
            store.close()
        if not events:
            return {}
        payload = events[-1].payload
        health = payload.get("provider_health") if isinstance(payload, dict) else None
        return health if isinstance(health, dict) else {}

    def workspace_snapshot(self, run_id: str | None = None) -> dict[str, Any]:
        """Read a session without modifying the running dashboard's selection."""
        events = self._cached_events()
        store = EventStore(self.db_path, evidence_key=self.evidence_key)
        try:
            selected = select_run_id(events, run_id or self.run_id)
            scoped = [event for event in events if event.payload.get("run_id") == selected]
            if selected and not scoped:
                raise KeyError("Unknown session")
            snapshot = build_snapshot(
                store, selected, events=scoped, control=self.control)
            chat_available = self.actions.chat_available(self.provider_store())
            return project_workspace(
                events, snapshot, report_chat_available=chat_available)
        finally:
            store.close()

    def evidence_blob(self, digest: str,
                      run_id: str = "") -> tuple[bytes, str]:
        """Return one screenshot blob, enforcing run provenance."""
        store = EventStore(self.db_path, evidence_key=self.evidence_key)
        try:
            provenance = store.evidence_provenance(digest)
            if not provenance:
                raise KeyError("Unknown evidence")
            if run_id and not any(row.get("run_id") == run_id
                                  for row in provenance):
                raise KeyError("Unknown evidence")
            record = store.get_evidence_with_media_type(digest)
            if record is None:
                raise KeyError("Unknown evidence")
            return record
        finally:
            store.close()

    def harness_runs(self) -> dict[str, Any]:
        """List harness runs recorded in the database."""
        from .harness import HarnessAdapter
        store = EventStore(self.db_path, evidence_key=self.evidence_key)
        try:
            adapter = HarnessAdapter(store)
            try:
                return adapter.list_runs()
            finally:
                adapter.close()
        finally:
            store.close()

    def harness_status(self, run_id: str | None = None) -> dict[str, Any]:
        """Return live harness run status, active leases, leads, blockers, and sitemap summary."""
        from .harness import HarnessAdapter
        store = EventStore(self.db_path, evidence_key=self.evidence_key)
        try:
            adapter = HarnessAdapter(store)
            try:
                runs_info = adapter.list_runs()
                selected = str(run_id or self.run_id or "").strip()
                if not selected and runs_info.get("runs"):
                    selected = str(runs_info["runs"][0]["run_id"])
                if not selected:
                    return {
                        "run_id": "",
                        "runs": runs_info.get("runs") or [],
                        "status": None,
                        "sitemap": None,
                    }
                st = adapter.status(selected)
                smap = adapter.sitemap(run_id=selected, limit=200)
                return {
                    "run_id": selected,
                    "runs": runs_info.get("runs") or [],
                    "status": st,
                    "sitemap": smap,
                }
            finally:
                adapter.close()
        finally:
            store.close()


def _safety_demo_summary() -> dict[str, Any]:
    from .safety_lab import run_safety_demo
    with tempfile.TemporaryDirectory(prefix="lasr-safety-demo-") as tmp:
        result = run_safety_demo(Path(tmp) / "demo.db", Path(tmp) / "workspace")
    summary = {key: result.get(key) for key in SAFETY_DEMO_KEYS}
    summary["ok"] = result.get("status") == "finished"
    return summary


def _is_loopback_hostname(hostname: str | None) -> bool:
    host = (hostname or "").strip().lower().rstrip(".")
    return host in {"127.0.0.1", "localhost", "::1"}


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    @property
    def dashboard(self) -> DashboardServer:
        return self.server.dashboard  # type: ignore[attr-defined]

    def log_message(self, *args: Any) -> None:
        pass

    def _same_dashboard_origin(self, raw_url: str) -> bool:
        try:
            parsed = urlsplit(raw_url)
            port = parsed.port
        except ValueError:
            return False
        if parsed.scheme != "http" or not _is_loopback_hostname(parsed.hostname):
            return False
        effective_port = port if port is not None else 80
        return effective_port == self.dashboard.port

    def _check_auth(self, *, required: bool = False) -> bool:
        expected = self.dashboard.auth_token
        if not expected or not required:
            return True
        bearer = (self.headers.get("Authorization") or "").strip()
        presented = ""
        if bearer.lower().startswith("bearer "):
            presented = bearer[7:].strip()
        if not presented:
            presented = (self.headers.get("X-LASR-Token") or "").strip()
        if not presented or not hmac.compare_digest(presented, expected):
            self._reject(401, {"error": "dashboard auth token required"})
            return False
        return True

    def _check_origin(self, *, mutating: bool = False) -> bool:
        host_header = self.headers.get("Host", "")
        try:
            parsed_host = urlsplit("//" + host_header)
            hostname = parsed_host.hostname
            host_port = parsed_host.port
        except ValueError:
            hostname = None
            host_port = None
        if not _is_loopback_hostname(hostname):
            self._reject(403, {"error": "loopback Host header required"})
            return False
        if host_port is not None and host_port != self.dashboard.port:
            self._reject(403, {"error": "dashboard Host port mismatch"})
            return False
        origin = self.headers.get("Origin")
        if origin:
            if not self._same_dashboard_origin(origin):
                self._reject(403, {"error": "loopback Origin required"})
                return False
        if mutating:
            fetch_site = (self.headers.get("Sec-Fetch-Site") or "").strip().lower()
            if fetch_site in {"cross-site", "same-site"}:
                self._reject(403, {"error": "cross-site request blocked"})
                return False
            referer = self.headers.get("Referer")
            if not origin and referer and not self._same_dashboard_origin(referer):
                self._reject(403, {"error": "same-origin loopback Referer required"})
                return False
        if not self._check_auth(required=mutating):
            return False
        return True

    def _reject(self, status: int, payload: dict[str, Any]) -> None:
        """Send an error and close the connection so an unread body cannot be
        parsed as a smuggled follow-up request on this keep-alive socket."""
        self.close_connection = True
        self._send_json(status, payload)

    def _send_bytes(self, status: int, body: bytes, content_type: str,
                    extra: dict[str, str] | None = None) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        if self.close_connection and not (extra and any(
                key.lower() == "connection" for key in extra)):
            self.send_header("Connection", "close")
        if extra:
            for key, value in extra.items():
                self.send_header(key, value)
        self.end_headers()
        self.wfile.write(body)

    def _send_json(self, status: int, payload: Any) -> None:
        body = json.dumps(payload, default=str).encode("utf-8")
        self._send_bytes(status, body, "application/json; charset=utf-8")

    def _send_html(self) -> None:
        csp = ("default-src 'self'; style-src 'unsafe-inline'; "
               "script-src 'unsafe-inline'; connect-src 'self'; "
               "img-src 'self' data:; base-uri 'none'; form-action 'self'; "
               "frame-ancestors 'none'")
        self._send_bytes(200, DASHBOARD_HTML.encode("utf-8"),
                         "text/html; charset=utf-8",
                         {"Content-Security-Policy": csp,
                          "X-Frame-Options": "DENY"})

    def _send_harness_html(self) -> None:
        csp = ("default-src 'self'; style-src 'unsafe-inline'; "
               "script-src 'unsafe-inline'; connect-src 'self'; "
               "base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
        html_doc = (
            "<!doctype html><html lang='en'><head><meta charset='utf-8'>"
            "<title>LASR Live Harness Monitor</title>"
            "<style>body{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;"
            "background:#0d1117;color:#c9d1d9;margin:20px;font-size:13px}"
            "h1,h2{color:#f0f6fc;margin:0 0 10px}section{background:#161b22;"
            "border:1px solid #30363d;border-radius:6px;padding:12px;margin-bottom:14px}"
            "table{width:100%;border-collapse:collapse}th,td{text-align:left;"
            "padding:6px 8px;border-bottom:1px solid #21262d}"
            ".pill{display:inline-block;padding:2px 6px;border-radius:4px;"
            "background:#21262d;color:#58a6ff;margin-right:6px}</style></head>"
            "<body><h1>LASR Live Harness Monitor</h1>"
            "<div id='meta'>Loading...</div>"
            "<section><h2>Intents &amp; Active Leases</h2><div id='intents'></div></section>"
            "<section><h2>Leads &amp; Blockers</h2><div id='leads'></div></section>"
            "<section><h2>Unified SiteMap</h2><div id='sitemap'></div></section>"
            "<script>async function refresh(){const q=new URLSearchParams(location.search);"
            "const rid=q.get('run_id')||'';"
            "const r=await fetch('/api/harness/status'+(rid?'?run_id='+encodeURIComponent(rid):''));"
            "if(!r.ok){document.getElementById('meta').textContent='Error '+r.status;return;}"
            "const d=await r.json();const st=d.status;const sm=d.sitemap;"
            "if(!st){document.getElementById('meta').textContent='No harness runs recorded yet.';return;}"
            "const mu=st.measured_usage||{};"
            "document.getElementById('meta').textContent="
            "`Run: ${st.run_id} | Target: ${st.target} | Obs: ${mu.observations||0} | "
            "429/503: ${mu.rate_limited_count||0} | Endpoints: ${(sm&&sm.total_endpoints)||0}`;"
            "const it=document.getElementById('intents');it.textContent='';"
            "const tbl=document.createElement('table');"
            "tbl.innerHTML='<tr><th>Intent</th><th>Status</th><th>Lease</th><th>Obs</th><th>Usage</th></tr>';"
            "for(const i of (st.intents||[])){const tr=document.createElement('tr');"
            "for(const v of [i.intent_id,i.status,i.lease_owner||'-',String(i.measured_observations||0),"
            "`${(i.usage_total&&i.usage_total.tool_calls)||0}/${(i.budget&&i.budget.tool_calls)||0}`]){"
            "const td=document.createElement('td');td.textContent=v;tr.appendChild(td);}tbl.appendChild(tr);}"
            "it.appendChild(tbl);"
            "const ld=document.getElementById('leads');ld.textContent="
            "`Leads: ${(st.leads||[]).length} | Blocked intents: ${(st.blockers_summary&&st.blockers_summary.blocked_intents)||0}`;"
            "const smEl=document.getElementById('sitemap');smEl.textContent="
            "`Hosts: ${((sm&&sm.hosts)||[]).join(', ')} | Observed: ${(sm&&sm.observed_live_count)||0} | "
            "AuthZ untested: ${(sm&&sm.authz_untested_count)||0}`;}"
            "refresh();setInterval(refresh,3000);</script></body></html>"
        )
        self._send_bytes(200, html_doc.encode("utf-8"),
                         "text/html; charset=utf-8",
                         {"Content-Security-Policy": csp,
                          "X-Frame-Options": "DENY"})

    def _read_json(self) -> dict[str, Any] | None:
        raw_content_type = (self.headers.get("Content-Type") or "").strip()
        if raw_content_type:
            media_type = raw_content_type.split(";", 1)[0].strip().lower()
            if media_type != "application/json":
                self._reject(415, {"error": "Content-Type must be application/json"})
                return None
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = 0
        if length < 0 or length > 1_000_000:
            self._reject(413, {"error": "request body too large"})
            return None
        raw = self.rfile.read(length) if length else b"{}"
        try:
            payload = json.loads(raw.decode("utf-8") or "{}")
        except (ValueError, UnicodeDecodeError):
            self._reject(400, {"error": "invalid JSON body"})
            return None
        if not isinstance(payload, dict):
            self._reject(400, {"error": "JSON object required"})
            return None
        return payload

    def _send_service(self, action: Callable[[], Any]) -> None:
        try:
            result = action()
        except SettingsError as exc:
            self._send_json(exc.status, {"error": str(exc)})
        except Exception:
            self._send_json(500, {"error": "unexpected server error"})
        else:
            self._send_json(200, result)

    def _send_action(self, action: Callable[[], Any]) -> None:
        try:
            result = action()
        except ActionError as exc:
            self._send_json(exc.status, {"error": str(exc), **exc.extra})
        except Exception:
            self._send_json(500, {"error": "unexpected server error"})
        else:
            self._send_json(200, result)

    def _handle_settings_get(self, path: str) -> bool:
        if path == "/api/settings":
            store = self.dashboard.provider_store()
            health = self.dashboard.latest_provider_health()
            self._send_service(lambda: provider_settings.redacted_settings(
                store, runtime_health=health))
            return True
        if path == "/api/routing":
            store = self.dashboard.provider_store()
            self._send_service(
                lambda: provider_settings.get_routing(store))
            return True
        prefix = "/api/connections/"
        if path.startswith(prefix) and path.endswith("/models"):
            raw_name = path[len(prefix):-len("/models")]
            if raw_name and "/" not in raw_name:
                name = unquote(raw_name)
                store = self.dashboard.provider_store()
                self._send_service(lambda: provider_settings.connection_models(
                    store, name))
                return True
        return False

    def _handle_settings_post(self, path: str,
                              payload: dict[str, Any]) -> bool:
        store = self.dashboard.provider_store()
        if path == "/api/setup":
            reviewer = payload.get("reviewer_enabled", True)
            connection_draft: Any = payload.get("connection")
            model_draft: Any = payload.get("model")
            self._send_service(lambda: provider_settings.atomic_setup(
                store, connection_draft, model_draft, reviewer))
            return True
        if path == "/api/connections":
            self._send_service(
                lambda: provider_settings.create_connection(store, payload))
            return True
        if path == "/api/connections/probe":
            self._send_service(
                lambda: provider_settings.probe_connection(store, payload))
            return True
        if path == "/api/models":
            self._send_service(
                lambda: provider_settings.create_model(store, payload))
            return True
        if path == "/api/safety-demo":
            self._send_service(_safety_demo_summary)
            return True
        prefix = "/api/connections/"
        if path.startswith(prefix) and path.endswith("/clone"):
            raw_name = path[len(prefix):-len("/clone")]
            if raw_name and "/" not in raw_name:
                name = unquote(raw_name)
                self._send_service(lambda: provider_settings.clone_connection(
                    store, name, payload))
                return True
        prefix = "/api/models/"
        if path.startswith(prefix) and path.endswith("/test"):
            raw_name = path[len(prefix):-len("/test")]
            if raw_name and "/" not in raw_name:
                name = unquote(raw_name)
                self._send_service(
                    lambda: provider_settings.test_model(store, name))
                return True
        return False

    def _handle_settings_put(self, path: str,
                             payload: dict[str, Any]) -> bool:
        store = self.dashboard.provider_store()
        if path == "/api/routing":
            self._send_service(
                lambda: provider_settings.save_routing(store, payload))
            return True
        prefix = "/api/connections/"
        if path.startswith(prefix):
            raw_name = path[len(prefix):]
            if raw_name and "/" not in raw_name:
                name = unquote(raw_name)
                self._send_service(
                    lambda: provider_settings.update_connection(
                        store, name, payload))
                return True
        prefix = "/api/models/"
        if path.startswith(prefix):
            raw_name = path[len(prefix):]
            if raw_name and "/" not in raw_name:
                name = unquote(raw_name)
                self._send_service(
                    lambda: provider_settings.update_model(
                        store, name, payload))
                return True
        return False

    def _handle_settings_delete(self, path: str) -> bool:
        store = self.dashboard.provider_store()
        prefix = "/api/connections/"
        if path.startswith(prefix):
            raw_name = path[len(prefix):]
            if raw_name and "/" not in raw_name:
                name = unquote(raw_name)
                self._send_service(
                    lambda: provider_settings.delete_connection(store, name))
                return True
        prefix = "/api/models/"
        if path.startswith(prefix):
            raw_name = path[len(prefix):]
            if raw_name and "/" not in raw_name:
                name = unquote(raw_name)
                self._send_service(
                    lambda: provider_settings.delete_model(store, name))
                return True
        return False

    def do_GET(self) -> None:  # noqa: N802
        path = urlsplit(self.path).path
        prefix = "/api/connections/"
        mutating = (path.startswith(prefix) and path.endswith("/models")
                    and "/" not in path[len(prefix):-len("/models")])
        if not self._check_origin(mutating=mutating):
            return
        if path.startswith("/api/") and path != "/api/health":
            if not self._check_auth(required=True):
                return
        if path == "/":
            csp = (
                "default-src 'self'; script-src 'self'; style-src 'self'; "
                "connect-src 'self'; img-src 'self'; object-src 'none'; "
                "base-uri 'none'; frame-ancestors 'none'; form-action 'none'"
            )
            body = files("lasr").joinpath("dashboard_assets/index.html").read_bytes()
            self._send_bytes(200, body, "text/html; charset=utf-8",
                             {"Content-Security-Policy": csp})
        elif path == "/classic":
            self._send_html()
        elif path == "/harness":
            self._send_harness_html()
        elif path == "/api/harness/runs":
            self._send_service(self.dashboard.harness_runs)
        elif path == "/api/harness/status":
            requested = parse_qs(urlsplit(self.path).query).get("run_id", [""])[0]
            try:
                payload = self.dashboard.harness_status(requested[:200] or None)
            except Exception as exc:
                self._send_json(404, {"error": str(exc)})
                return
            self._send_json(200, payload)
        elif path in WORKSPACE_ASSETS:
            filename, content_type = WORKSPACE_ASSETS[path]
            body = files("lasr").joinpath("dashboard_assets", filename).read_bytes()
            self._send_bytes(200, body, content_type)
        elif path == "/api/workspace":
            requested = parse_qs(urlsplit(self.path).query).get("run_id", [""])[0]
            try:
                snapshot = self.dashboard.workspace_snapshot(requested[:200] or None)
            except KeyError:
                self._send_json(404, {"error": "Unknown session"})
                return
            self._send_json(200, snapshot)
        elif path == "/api/team":
            self._send_service(lambda: self.dashboard.actions.team_catalog(
                self.dashboard.provider_store()))
        elif path.startswith("/api/evidence/"):
            digest = path[len("/api/evidence/"):]
            if not DIGEST_RE.fullmatch(digest):
                self._send_json(404, {"error": "Unknown evidence"})
                return
            run_id = parse_qs(urlsplit(self.path).query).get("run_id", [""])[0]
            try:
                content, media_type = self.dashboard.evidence_blob(
                    digest, run_id[:200])
            except KeyError:
                self._send_json(404, {"error": "Unknown evidence"})
                return
            except Exception:
                self._send_json(500, {"error": "unexpected server error"})
                return
            base_type = media_type.split(";", 1)[0].strip().lower()
            if base_type not in SAFE_EVIDENCE_IMAGE_TYPES:
                self._send_json(415, {"error": "evidence is not a supported raster image"})
                return
            self._send_bytes(
                200, content, base_type,
                {"Content-Security-Policy": "default-src 'none'; sandbox",
                 "Content-Disposition": "inline"})
        elif path == "/api/sessions":
            params = parse_qs(urlsplit(self.path).query)
            query = (params.get("q") or params.get("query") or [""])[0]
            page = params.get("page", ["1"])[0]
            size = params.get("size", ["5"])[0]
            self._send_json(200, self.dashboard.sessions_page(query, page, size))
        elif path == "/api/state":
            self._send_json(200, finalize_report_draft(
                self.dashboard.snapshot()).content)
        elif path == "/api/coverage":
            snapshot = self.dashboard.snapshot()
            self._send_json(200, snapshot["coverage"])
        elif path == "/api/graph":
            snapshot = self.dashboard.snapshot()
            self._send_json(200, snapshot["graphs"])
        elif path == "/api/approvals":
            snapshot = self.dashboard.snapshot()
            self._send_json(200, finalize_report_draft(
                snapshot["approvals"]).content)
        elif path == "/api/steering":
            snapshot = self.dashboard.snapshot()
            self._send_json(200, finalize_report_draft(
                snapshot["steering"]).content)
        elif path == "/api/events":
            self._stream_events()
        elif path == "/api/health":
            self._send_json(200, {"ok": True})
        elif self._handle_settings_get(path):
            pass
        else:
            self._send_json(404, {"error": "not found"})

    def do_POST(self) -> None:  # noqa: N802
        if not self._check_origin(mutating=True):
            return
        path = urlsplit(self.path).path
        payload = self._read_json()
        if payload is None:
            return
        if path == "/api/steer":
            try:
                target_run = str(
                    payload.get("run_id") or self.dashboard.run_id or ""
                ).strip()
                record = self.dashboard.control.steering.submit(
                    str(payload.get("command") or ""),
                    str(payload.get("text") or ""),
                    by=str(payload.get("by") or "operator"),
                    run_id=target_run or None)
            except ValueError as exc:
                self._send_json(400, {"error": str(exc)})
                return
            self._send_json(200, {"queued": True, "command": record})
            return
        if path == "/api/approvals" or path.startswith("/api/approvals/"):
            request_id = (unquote(path.split("/api/approvals/", 1)[1])
                          if path.startswith("/api/approvals/") else "")
            request_id = request_id or str(payload.get("request_id") or "")
            if "approved" not in payload:
                self._send_json(400, {"error": "approved boolean is required"})
                return
            try:
                decision = self.dashboard.control.approvals.decide(
                    request_id, bool(payload.get("approved")),
                    reason=str(payload.get("reason") or ""),
                    by=str(payload.get("by") or "operator"))
            except KeyError as exc:
                self._send_json(404, {"error": str(exc)})
                return
            except ValueError as exc:
                self._send_json(400, {"error": str(exc)})
                return
            self._send_json(200, {"decided": True, "decision": decision})
            return
        if path == "/api/hunt":
            self._send_action(lambda: self.dashboard.actions.launch_hunt(
                self.dashboard.provider_store(), payload))
            return
        if path == "/api/chat":
            self._send_action(lambda: self.dashboard.actions.chat(
                self.dashboard.provider_store(), payload))
            return
        if self._handle_settings_post(path, payload):
            return
        self._send_json(404, {"error": "not found"})

    def do_PUT(self) -> None:  # noqa: N802
        if not self._check_origin(mutating=True):
            return
        path = urlsplit(self.path).path
        payload = self._read_json()
        if payload is None:
            return
        if self._handle_settings_put(path, payload):
            return
        self._send_json(404, {"error": "not found"})

    def do_DELETE(self) -> None:  # noqa: N802
        if not self._check_origin(mutating=True):
            return
        try:
            if int(self.headers.get("Content-Length") or 0) > 0:
                self.close_connection = True
        except ValueError:
            self.close_connection = True
        path = urlsplit(self.path).path
        if self._handle_settings_delete(path):
            return
        self._send_json(404, {"error": "not found"})

    def _stream_events(self) -> None:
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Connection", "close")
        self.send_header("X-Accel-Buffering", "no")
        self.end_headers()
        self.close_connection = True
        store = EventStore(self.dashboard.db_path, evidence_key=self.dashboard.evidence_key)
        try:
            events = store.list_events(limit=1_000_000)
            run_id = select_run_id(events, self.dashboard.run_id)
            last_seq = events[-1].seq if events else 0
            hello = {"run_id": run_id, "last_seq": last_seq,
                     "poll_interval": self.dashboard.poll_interval}
            self.wfile.write(f"event: hello\ndata: {json.dumps(hello)}\n\n".encode("utf-8"))
            self.wfile.flush()
            last_keepalive = time.monotonic()
            while not self.dashboard._stop.is_set():
                new_events = store.list_events(after_seq=last_seq, limit=500)
                if new_events:
                    for event in new_events:
                        last_seq = max(last_seq, event.seq)
                        if not _event_in_run(event, run_id):
                            continue
                        payload = {"seq": event.seq,
                                   "event_type": event.event_type,
                                   "created_at": event.created_at,
                                   "payload": finalize_report_draft(
                                       event.payload).content}
                        self.wfile.write(
                            f"event: ledger\ndata: {json.dumps(payload, default=str)}\n\n".encode("utf-8"))
                    self.wfile.flush()
                if time.monotonic() - last_keepalive >= 15:
                    self.wfile.write(b": keepalive\n\n")
                    self.wfile.flush()
                    last_keepalive = time.monotonic()
                time.sleep(self.dashboard.poll_interval)
        except (BrokenPipeError, ConnectionResetError, OSError):
            pass
        finally:
            store.close()


def serve_dashboard(db_path: str | Path, *, host: str = "127.0.0.1",
                    port: int = 8787, control_dir: str | Path | None = None,
                    run_id: str | None = None,
                    poll_interval: float = 0.5,
                    providers_path: str | Path | None = None,
                    auth_token: str | None = None) -> None:
    server = DashboardServer(db_path, host=host, port=port,
                             control_dir=control_dir, run_id=run_id,
                             poll_interval=poll_interval,
                             providers_path=providers_path,
                             auth_token=auth_token)
    print(f"LASR dashboard listening on {server.base_url}")
    print(f"Ledger: {server.db_path}  Control: {server.control.dir}")
    try:
        server.server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.close()

