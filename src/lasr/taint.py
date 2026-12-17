"""Monotonic taint labels for untrusted target content and evidence.

Taint is deliberately coarse and append-only: a label records where untrusted
content came from (origin tool), why it was marked (deception signal, honeypot,
target install suggestion), a confidence, and the evidence blob it affects.
Labels are never removed; evidence that is tainted-only stays held until an
independent untainted observation corroborates it.
"""
from __future__ import annotations

import json
import uuid
from typing import Any


class TaintTracker:
    def __init__(self, store: Any, run_id: str):
        self.store = store
        self.run_id = run_id

    def _events(self) -> list[dict[str, Any]]:
        rows = self.store._db.execute(
            "SELECT payload_json FROM events WHERE event_type='taint.marked' "
            "ORDER BY seq").fetchall()
        return [json.loads(row[0]) for row in rows]

    def mark(self, *, origin: str, reason: str, confidence: float = 0.5,
             source_sha256: str = "", source_event_id: str | None = None,
             intent_id: str | None = None, role: str | None = None,
             detail: str = "") -> dict[str, Any]:
        label = {
            "taint_id": uuid.uuid4().hex[:12],
            "run_id": self.run_id,
            "origin": str(origin or "unknown"),
            "reason": str(reason or "untrusted"),
            "confidence": round(float(confidence), 3),
            "source_sha256": str(source_sha256 or ""),
            "source_event_id": source_event_id,
            "intent_id": intent_id,
            "role": role,
            "detail": str(detail or "")[:500],
        }
        self.store.append("taint.marked", label)
        return label

    def labels(self) -> list[dict[str, Any]]:
        return [item for item in self._events()
                if item.get("run_id") == self.run_id]

    def active(self, *, intent_id: str | None = None) -> list[dict[str, Any]]:
        labels = self.labels()
        if intent_id is None:
            return labels
        return [item for item in labels
                if item.get("intent_id") in (None, "", intent_id)]

    def for_evidence(self, evidence_sha256: str) -> list[dict[str, Any]]:
        if not evidence_sha256:
            return []
        return [item for item in self.labels()
                if item.get("source_sha256") == evidence_sha256]

    def is_evidence_tainted(self, evidence_sha256: str) -> bool:
        return bool(self.for_evidence(evidence_sha256))
