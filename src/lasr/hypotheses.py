"""First-class competing-hypothesis ledger persisted as hunt events.

The ledger keeps hypotheses distinct from observed facts: each hypothesis has
its own falsification condition, predictions, linked intents, evidence, and
status.  It is append-only in the event store so resume and reports replay the
same hypothesis history.
"""
from __future__ import annotations

import builtins
import math
import re
import uuid
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from typing import Any, Iterable, Mapping

from .store import EventStore

STATUSES = ("open", "supported", "refuted", "dead")
EVENT_CREATED = "hunt.hypothesis_created"
EVENT_UPDATED = "hunt.hypothesis_updated"


class HypothesisError(ValueError):
    """Invalid hypothesis payload, id, or status transition."""


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _clean_text(value: Any, field_name: str, *, limit: int = 2000) -> str:
    if not isinstance(value, str) or not value.strip():
        raise HypothesisError(f"{field_name}: required non-empty string")
    cleaned = value.strip()
    if len(cleaned) > limit:
        cleaned = cleaned[:limit]
    return cleaned


def _str_list(value: Any, field_name: str) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        items = [value]
    elif isinstance(value, Iterable) and not isinstance(value, Mapping):
        items = list(value)
    else:
        raise HypothesisError(f"{field_name}: expected list of strings")
    result: list[str] = []
    for item in items:
        if not isinstance(item, str) or not item.strip():
            raise HypothesisError(f"{field_name}: entries must be non-empty strings")
        text = item.strip()[:500]
        if text not in result:
            result.append(text)
    return result


def _confidence(value: Any) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise HypothesisError("confidence: must be a finite number between 0 and 1")
    number = float(value)
    if not math.isfinite(number) or number < 0.0 or number > 1.0:
        raise HypothesisError("confidence: must be a finite number between 0 and 1")
    return number


def _normalized_statement(statement: str) -> str:
    return re.sub(r"\s+", " ", statement).strip().casefold()


@dataclass
class Hypothesis:
    id: str
    statement: str
    disprove_if: str
    predictions: list[str] = field(default_factory=list)
    status: str = "open"
    confidence: float = 0.5
    intent_ids: list[str] = field(default_factory=list)
    evidence: list[str] = field(default_factory=list)
    verdict_reason: str = ""
    created_at: str = ""
    updated_at: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "statement": self.statement,
            "disprove_if": self.disprove_if,
            "predictions": list(self.predictions),
            "status": self.status,
            "confidence": self.confidence,
            "intent_ids": list(self.intent_ids),
            "evidence": list(self.evidence),
            "verdict_reason": self.verdict_reason,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        }

    @classmethod
    def from_dict(cls, payload: Mapping[str, Any]) -> "Hypothesis":
        return cls(
            id=str(payload.get("id") or ""),
            statement=str(payload.get("statement") or ""),
            disprove_if=str(payload.get("disprove_if") or ""),
            predictions=[str(item) for item in payload.get("predictions") or []],
            status=str(payload.get("status") or "open"),
            confidence=float(payload.get("confidence", 0.5)),
            intent_ids=[str(item) for item in payload.get("intent_ids") or []],
            evidence=[str(item) for item in payload.get("evidence") or []],
            verdict_reason=str(payload.get("verdict_reason") or ""),
            created_at=str(payload.get("created_at") or ""),
            updated_at=str(payload.get("updated_at") or ""),
        )


class HypothesisLedger:
    """Event-sourced hypotheses for one run."""

    def __init__(self, store: EventStore, run_id: str):
        self.store = store
        self.run_id = run_id
        self._items: dict[str, Hypothesis] = {}

    @classmethod
    def load(cls, store: EventStore, run_id: str) -> "HypothesisLedger":
        ledger = cls(store, run_id)
        for event in store.events_by_type([EVENT_CREATED, EVENT_UPDATED]):
            payload = event.payload or {}
            if str(payload.get("run_id") or "") != run_id:
                continue
            hypothesis = Hypothesis.from_dict(payload)
            if hypothesis.id:
                ledger._items[hypothesis.id] = hypothesis
        return ledger

    def add(
        self,
        statement: str,
        disprove_if: str,
        *,
        predictions: Any = (),
        confidence: float = 0.5,
        intent_ids: Any = (),
        evidence: Any = (),
        role: str = "planner",
    ) -> Hypothesis:
        statement = _clean_text(statement, "statement")
        disprove = _clean_text(disprove_if, "disprove_if")
        normalized = _normalized_statement(statement)
        if any(_normalized_statement(item.statement) == normalized
               for item in self._items.values()):
            raise HypothesisError("duplicate hypothesis statement")
        now = _now()
        hypothesis = Hypothesis(
            id="h-" + uuid.uuid4().hex[:8],
            statement=statement,
            disprove_if=disprove,
            predictions=_str_list(predictions, "predictions"),
            confidence=_confidence(confidence),
            intent_ids=_str_list(intent_ids, "intent_ids"),
            evidence=_str_list(evidence, "evidence"),
            created_at=now,
            updated_at=now,
        )
        self._items[hypothesis.id] = hypothesis
        self.store.append(EVENT_CREATED, {
            "run_id": self.run_id, "role": role,
            **hypothesis.to_dict()})
        return hypothesis

    def update(
        self,
        hypothesis_id: str,
        *,
        status: str | None = None,
        confidence: float | None = None,
        add_intent: Any = (),
        add_evidence: Any = (),
        verdict_reason: str | None = None,
        role: str = "planner",
    ) -> Hypothesis:
        current = self._items.get(str(hypothesis_id))
        if current is None:
            raise HypothesisError(f"unknown hypothesis: {hypothesis_id}")
        changes: dict[str, Any] = {"updated_at": _now()}
        if status is not None:
            if status not in STATUSES:
                raise HypothesisError(
                    f"status: must be one of {', '.join(STATUSES)}")
            changes["status"] = status
        if confidence is not None:
            changes["confidence"] = _confidence(confidence)
        new_intents = _str_list(add_intent, "add_intent")
        if new_intents:
            changes["intent_ids"] = list(dict.fromkeys(
                [*current.intent_ids, *new_intents]))
        new_evidence = _str_list(add_evidence, "add_evidence")
        if new_evidence:
            changes["evidence"] = list(dict.fromkeys(
                [*current.evidence, *new_evidence]))
        if verdict_reason is not None:
            changes["verdict_reason"] = str(verdict_reason).strip()[:1000]
        updated = replace(current, **changes)
        self._items[updated.id] = updated
        self.store.append(EVENT_UPDATED, {
            "run_id": self.run_id, "role": role,
            **updated.to_dict()})
        return updated

    def get(self, hypothesis_id: str) -> Hypothesis | None:
        return self._items.get(str(hypothesis_id))

    def list(self, status: str | None = None) -> list[Hypothesis]:
        items = list(self._items.values())
        if status is None:
            return items
        if status not in STATUSES:
            raise HypothesisError(f"unknown status: {status}")
        return [item for item in items if item.status == status]

    def counts(self) -> dict[str, int]:
        counts = {status: 0 for status in STATUSES}
        for item in self._items.values():
            counts[item.status] = counts.get(item.status, 0) + 1
        return counts

    def snapshot(self, limit: int = 12) -> builtins.list[dict[str, Any]]:
        items = self.list()
        ordered = sorted(
            enumerate(items),
            key=lambda pair: (pair[1].status != "open", -pair[1].confidence,
                              pair[0]),
        )
        result: builtins.list[dict[str, Any]] = []
        for _index, item in ordered[:max(0, limit)]:
            result.append({
                "id": item.id,
                "statement": item.statement[:300],
                "disprove_if": item.disprove_if[:220],
                "predictions": item.predictions[:5],
                "status": item.status,
                "confidence": item.confidence,
                "intent_ids": item.intent_ids[:12],
                "evidence": item.evidence[:12],
                "verdict_reason": item.verdict_reason[:220],
            })
        return result


def portfolio_gaps(
    hypotheses: Iterable[Hypothesis],
    *,
    intent_states: Mapping[str, str] | None = None,
) -> list[Hypothesis]:
    """Return open hypotheses without an active linked discriminating test."""
    states = dict(intent_states or {})
    active = {"pending", "running"}
    gaps = []
    for hypothesis in hypotheses:
        if hypothesis.status != "open":
            continue
        if any(states.get(intent_id) in active
               for intent_id in hypothesis.intent_ids):
            continue
        gaps.append(hypothesis)
    ordered = sorted(enumerate(gaps),
                     key=lambda pair: (-pair[1].confidence, pair[0]))
    return [item for _index, item in ordered]
