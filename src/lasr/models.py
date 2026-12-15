from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True)
class EventRecord:
    seq: int
    event_id: str
    event_type: str
    created_at: str
    payload: dict[str, Any]
    previous_hash: str
    event_hash: str
    idempotency_key: str | None = None


@dataclass(frozen=True)
class GraphNode:
    node_id: str
    node_type: str
    label: str
    attributes: dict[str, Any] = field(default_factory=dict)
    source_revision: str | None = None
    stale: bool = False
    graph_kind: str = "generic"


@dataclass(frozen=True)
class GraphEdge:
    source_id: str
    target_id: str
    relation: str
    attributes: dict[str, Any] = field(default_factory=dict)
    graph_kind: str = "generic"


@dataclass(frozen=True)
class ContextItem:
    item_id: str
    category: str
    content: str
    relevance: float = 0.5
    freshness: float = 1.0
    confidence: float = 1.0
    mandatory: bool = False
    trust: str = "untrusted_evidence"
    source_id: str | None = None
    source_revision: str | None = None
    current_revision: str | None = None
    depends_on: tuple[str, ...] = ()
    provenance_refs: tuple[str, ...] = ()
    summary: str | None = None

    @property
    def stale(self) -> bool:
        return self.source_revision is not None and self.current_revision is not None and self.source_revision != self.current_revision

    @property
    def token_estimate(self) -> int:
        """Provider-independent fallback estimate; use a Tokenizer for billing-grade counts."""
        return max(1, (len(self.render()) + 3) // 4)

    def render(self) -> str:
        body = self.summary if self.summary else self.content
        refs = f"\nDerived from: {', '.join(self.provenance_refs)}" if self.provenance_refs else ""
        stale = " STALE" if self.stale else ""
        return f"[{self.trust}:{self.category}:{self.item_id}{stale}]{refs}\n{body}"


@dataclass(frozen=True)
class ContextPlan:
    selected: tuple[ContextItem, ...]
    omitted_ids: tuple[str, ...]
    token_budget: int
    estimated_tokens: int
    over_budget: bool
    warnings: tuple[str, ...] = ()
    tokenizer_name: str = "char/4-approx"
    tokenizer_exact: bool = False

    def render(self) -> str:
        return "\n\n".join(item.render() for item in self.selected)


@dataclass(frozen=True)
class Intent:
    intent_id: str
    goal_id: str
    parent_ref: str
    description: str
    expected_utility: float
    confidence: float
    estimated_cost: int
    created_order: int = 0

    @property
    def priority(self) -> float:
        return max(0.0, self.expected_utility) * max(0.0, self.confidence) / max(1, self.estimated_cost)
