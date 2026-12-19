"""Runtime wiring for context compilation and extractive history digests.

Both the team engine and the single-loop engine share these helpers. The
default tokenizer stays the honest char/4 heuristic; exact tokenizers remain
optional dependencies.
"""
from __future__ import annotations

import re
from typing import Any, Mapping

from .compaction import ExtractiveCompactor
from .context import ContextCompiler
from .models import ContextItem

DEFAULT_RUNTIME_TOKENIZER = "char/4-approx"
COMPILED_STATE_PREFIX = "[compiled state]"

_CRITICAL_TOKEN = re.compile(
    r"https?://[^\s\"'<>]+"
    r"|[A-Z]{2,}[A-Z0-9_-]*"
    r"|\d{2,}"
    r"|/[A-Za-z0-9_./-]+"
    r"|[A-Za-z_][A-Za-z0-9_.-]*=[^\s\"'<>]+"
)
_CRITICAL_STOP = {
    "HTTP", "HTTPS", "JSON", "API", "URL", "URI", "GET", "POST", "PUT",
    "PATCH", "DELETE", "HEAD", "OPTIONS", "TRUE", "FALSE", "NULL", "NONE",
    "THE", "AND", "FOR", "WITH", "FROM", "THIS", "THAT", "NOT", "BUT",
}
_MARKED_LINE = re.compile(
    r"(?i)\b(fact|finding|verified|evidence|status|error|http|note|"
    r"endpoint|admin|flag|token|sha256|result|quote|response)\b"
)


def tokens_for_chars(char_budget: int) -> int:
    """Convert a character budget to the char/4 token heuristic budget."""
    return max(1, (max(1, int(char_budget)) + 3) // 4)


def _confidence(value: Any, default: float = 0.6) -> float:
    if isinstance(value, (int, float)):
        return max(0.0, min(1.0, float(value)))
    return {
        "high": 0.9, "medium": 0.6, "low": 0.3, "verified": 0.95,
        "observed": 0.9, "inferred": 0.5,
    }.get(str(value or "").strip().lower(), default)


def _entry_item(entry: Mapping[str, Any], *, raw_id: str,
                mandatory: bool) -> ContextItem:
    text = str(entry.get("text") or "").strip()
    kind = str(entry.get("kind") or entry.get("category") or "note")
    relevance = {
        "fact": 0.9, "finding": 1.0, "hint": 0.5, "reason": 0.4, "note": 0.6,
    }.get(kind, 0.55)
    if entry.get("evidence_sha256"):
        relevance = min(1.0, relevance + 0.1)
    if entry.get("verdict") or entry.get("status") not in (None, ""):
        relevance = min(1.0, relevance + 0.05)
    evidence = str(entry.get("evidence_sha256") or "")
    return ContextItem(
        item_id=f"entry:{raw_id}",
        category=kind,
        content=text,
        relevance=relevance,
        freshness=1.0,
        confidence=_confidence(entry.get("confidence")),
        mandatory=mandatory,
        trust="untrusted_evidence",
        provenance_refs=(evidence,) if evidence else (),
    )


def _finding_item(finding: Mapping[str, Any], *, raw_id: str,
                  depends_on: tuple[str, ...] = ()) -> ContextItem:
    title = str(finding.get("title") or "").strip()
    status = str(finding.get("status") or "held")
    severity = str(finding.get("severity") or "")
    evidence = str(finding.get("evidence") or "")
    confirmed = status == "confirmed"
    return ContextItem(
        item_id=f"finding:{raw_id}",
        category="finding",
        content=f"{title} [{severity}/{status}] {evidence}".strip(),
        relevance=1.0 if confirmed else 0.75,
        freshness=1.0,
        confidence=0.95 if confirmed else 0.7,
        trust="candidate_finding",
        depends_on=depends_on,
        provenance_refs=(str(finding.get("evidence_sha256") or ""),)
        if finding.get("evidence_sha256") else (),
    )


def compile_state_buckets(
    buckets: Mapping[str, list[dict[str, Any]]],
    findings: list[dict[str, Any]] | None = None,
    *,
    char_budget: int,
    mandatory_buckets: set[str] | None = None,
    compiler: ContextCompiler | None = None,
) -> tuple[dict[str, list[dict[str, Any]]], list[dict[str, Any]], dict[str, Any]]:
    """Select blackboard/finding entries through ContextCompiler.

    Buckets preserve their input order. Entries in a mandatory bucket are
    always retained (the compiler warns when they exceed the budget). Entries
    without text are kept as-is so metadata-only records never disappear.
    """
    compiler = compiler or ContextCompiler()
    mandatory_buckets = set(mandatory_buckets or ())
    plans: list[tuple[str, int, dict[str, Any], str, bool]] = []
    mandatory_ids: set[str] = set()
    for bucket, entries in buckets.items():
        for index, entry in enumerate(entries):
            if not isinstance(entry, dict):
                continue
            raw_id = str(entry.get("id") or f"anon-{index}")
            item_id = f"entry:{raw_id}"
            mandatory = bucket in mandatory_buckets
            plans.append((bucket, index, entry, item_id, mandatory))
            if mandatory:
                mandatory_ids.add(item_id)

    items: list[ContextItem] = []
    seen: set[str] = set()
    skipped: set[tuple[str, int]] = set()
    evidence_to_item: dict[str, str] = {}
    for bucket, index, entry, item_id, _mandatory in plans:
        text = str(entry.get("text") or "").strip()
        if not text:
            skipped.add((bucket, index))
            continue
        if item_id in seen:
            continue
        raw_id = str(entry.get("id") or f"anon-{index}")
        item = _entry_item(entry, raw_id=raw_id,
                           mandatory=item_id in mandatory_ids)
        seen.add(item_id)
        items.append(item)
        evidence = str(entry.get("evidence_sha256") or "")
        if evidence:
            evidence_to_item.setdefault(evidence, item_id)

    finding_plans: list[tuple[int, dict[str, Any], str | None]] = []
    for index, finding in enumerate(findings or []):
        if not isinstance(finding, dict):
            continue
        title = str(finding.get("title") or "").strip()
        if not title:
            finding_plans.append((index, finding, None))
            continue
        raw_id = str(finding.get("id") or f"anon-{index}")
        item_id = f"finding:{raw_id}"
        if item_id in seen:
            finding_plans.append((index, finding, item_id))
            continue
        evidence = str(finding.get("evidence_sha256") or "")
        deps = (evidence_to_item[evidence],) \
            if evidence and evidence in evidence_to_item else ()
        item = _finding_item(finding, raw_id=raw_id, depends_on=deps)
        seen.add(item_id)
        items.append(item)
        finding_plans.append((index, finding, item_id))

    token_budget = tokens_for_chars(char_budget)
    if items:
        plan = compiler.compile(items, token_budget)
        selected_ids = {item.item_id for item in plan.selected}
        stats: dict[str, Any] = {
            "method": "ContextCompiler",
            "token_budget": plan.token_budget,
            "estimated_tokens": plan.estimated_tokens,
            "selected": len(plan.selected),
            "omitted": len(plan.omitted_ids),
            "over_budget": plan.over_budget,
            "warnings": list(plan.warnings),
            "tokenizer": plan.tokenizer_name,
            "tokenizer_exact": plan.tokenizer_exact,
        }
    else:
        selected_ids = set()
        stats = {
            "method": "ContextCompiler",
            "token_budget": token_budget,
            "estimated_tokens": 0,
            "selected": 0,
            "omitted": 0,
            "over_budget": False,
            "warnings": [],
            "tokenizer": DEFAULT_RUNTIME_TOKENIZER,
            "tokenizer_exact": False,
        }

    selected_buckets: dict[str, list[dict[str, Any]]] = {
        bucket: [] for bucket in buckets
    }
    for bucket, index, entry, item_id, _mandatory in plans:
        if (bucket, index) in skipped or item_id in selected_ids:
            selected_buckets[bucket].append(entry)
    selected_findings: list[dict[str, Any]] = []
    for _index, finding, item_id in finding_plans:
        if item_id is None or item_id in selected_ids:
            selected_findings.append(finding)
    return selected_buckets, selected_findings, stats


def critical_tokens(text: str) -> set[str]:
    """Extract fact-like tokens for before/after compaction retention."""
    tokens = set()
    for match in _CRITICAL_TOKEN.findall(text or ""):
        if len(match) < 3:
            continue
        if match.upper() in _CRITICAL_STOP:
            continue
        tokens.add(match)
    return tokens


def _digest_summary(content: str, limit: int = 240) -> str:
    lines = [line.strip() for line in content.splitlines() if line.strip()]
    if not lines:
        return content[:limit]
    marked = [line for line in lines if _MARKED_LINE.search(line)]
    chosen: list[str] = []
    for line in marked + lines:
        if line in chosen:
            continue
        chosen.append(line)
        if len(" | ".join(chosen)) >= limit:
            break
    return " | ".join(chosen)[:limit]


def history_digest(
    removed: list[dict[str, Any]],
    *,
    max_chars: int,
    digest_id: str,
    retained_text: str = "",
) -> tuple[str, dict[str, Any]]:
    """Build a provenance-preserving digest for dropped history messages."""
    items: list[ContextItem] = []
    for index, message in enumerate(removed):
        content = message.get("content")
        if not isinstance(content, str):
            content = str(content or "")
        content = content.strip()
        if not content:
            continue
        role = str(message.get("role") or "message")
        relevance = {"user": 0.9, "assistant": 0.8, "tool": 0.6}.get(role, 0.5)
        relevance = min(1.0, relevance + 0.01 * (index + 1))
        refs: list[str] = []
        if message.get("tool_call_id"):
            refs.append(f"tool_call_id:{message['tool_call_id']}")
        for call in message.get("tool_calls") or []:
            if isinstance(call, dict) and call.get("id"):
                refs.append(f"tool_call:{call['id']}")
        items.append(ContextItem(
            item_id=f"msg:{index}:{role}",
            category=f"history_{role}",
            content=content[:4000],
            summary=_digest_summary(content),
            relevance=relevance,
            freshness=1.0,
            confidence=0.6,
            trust="derived_history",
            provenance_refs=tuple(refs) or (f"message:{index}",),
        ))
    if not items:
        return "", {
            "digest_id": digest_id, "messages": 0, "source_ids": [],
            "critical_terms_before": 0, "critical_terms_retained": 0,
            "retention_ratio": 1.0,
        }
    digest = ExtractiveCompactor().compact(
        items, digest_id=digest_id, max_chars=max(160, int(max_chars)))
    text = digest.render()
    before: set[str] = set()
    for message in removed:
        content = message.get("content")
        if isinstance(content, str):
            before |= critical_tokens(content)
    after = critical_tokens(text) | critical_tokens(retained_text)
    retained = len(before & after)
    return text, {
        "digest_id": digest_id,
        "messages": len(items),
        "source_ids": list(digest.provenance_refs),
        "critical_terms_before": len(before),
        "critical_terms_retained": retained,
        "retention_ratio": round(retained / len(before), 4) if before else 1.0,
    }
