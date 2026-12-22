"""Offline knowledge routing, citation, and ablation evaluation.

Pure, deterministic helpers for Plan task E. They read the event store or a
supplied SourceIndex and never call a network service or an LLM. The
knowledge_ablation harness is an offline retrieval ablation over supplied
cases, not an LLM answer-quality benchmark: it measures whether the routed
source covers expected sources and how large a context string built from
matched chunks would be. Token counts use the character heuristic from
lasr.tokenizers (4 chars per token estimate), not a provider tokenizer.
"""
from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from typing import Any

from .knowledge import SourceIndex, select_chunks
from .models import ContextItem
from .retrieval import BM25Index, HybridRetriever, LocalHashingEmbeddingBackend
from .tokenizers import CharacterHeuristicTokenizer

_TOKENIZER = CharacterHeuristicTokenizer()


def _round(value: float) -> float:
    return round(float(value), 4)


def _rate(numerator: int, denominator: int) -> float:
    return _round(numerator / denominator) if denominator else 0.0


def _read_events(store: Any) -> list[tuple[str, dict[str, Any]]]:
    """Read all events using list_events, with a SQLite fallback."""
    if not hasattr(store, "list_events"):
        rows = store._db.execute(
            "SELECT event_type, payload_json FROM events ORDER BY seq").fetchall()
        events: list[tuple[str, dict[str, Any]]] = []
        for row in rows:
            event_type = row[0] if isinstance(row, (tuple, list)) else row["event_type"]
            raw = row[1] if isinstance(row, (tuple, list)) else row["payload_json"]
            try:
                payload = json.loads(raw)
            except (TypeError, ValueError):
                continue
            if isinstance(payload, dict):
                events.append((str(event_type), payload))
        return events
    events = []
    after = 0
    while True:
        try:
            batch = store.list_events(after_seq=after, limit=1000)
        except TypeError:
            batch = store.list_events(limit=1_000_000)
        if not batch:
            break
        for event in batch:
            payload = getattr(event, "payload", None)
            if isinstance(payload, dict):
                events.append((str(event.event_type), payload))
        last_seq = getattr(batch[-1], "seq", None)
        if (len(batch) < 1000 or not isinstance(last_seq, int)
                or last_seq <= after):
            break
        after = last_seq
    return events


def _source_aliases(index: Any) -> dict[str, str]:
    aliases: dict[str, str] = {}
    entries = getattr(index, "entries", None)
    if not isinstance(entries, Mapping):
        return aliases
    for name, entry in entries.items():
        canonical = str(getattr(entry, "name", name) or name).strip().lower()
        aliases[canonical] = canonical
        entry_id = str(getattr(entry, "id", "") or "").strip().lower()
        if entry_id:
            aliases[entry_id] = canonical
    return aliases


def _canonical_source(value: Any, aliases: Mapping[str, str]) -> str:
    text = str(value or "").strip().lower()
    if not text:
        return ""
    return aliases.get(text, text)


def _expected_sources(raw: Any, aliases: Mapping[str, str]) -> list[str]:
    if raw is None:
        return []
    if isinstance(raw, str):
        items: Sequence[Any] = [raw]
    elif isinstance(raw, (list, tuple, set)):
        items = list(raw)
    else:
        items = [raw]
    normalized = [
        _canonical_source(item, aliases) for item in items]
    return sorted({item for item in normalized if item})


def _rank_sources(index: Any, query: str, bug_class: str,
                  k: int) -> list[str]:
    """Return the deterministic SourceIndex ranking up to k names.

    Mirrors SourceIndex.select scoring (BM25 primary, local hashing embeddings
    fused with RRF, exact bug-class bonus) so Hit Rate and Precision can use
    more than the single selected entry when the index exposes entries.
    """
    entries = getattr(index, "entries", None)
    query_text = " ".join(
        part for part in (str(query or "").strip(),
                          str(bug_class or "").strip()) if part)
    if isinstance(entries, Mapping) and entries:
        if not query_text:
            return []
        items = [
            ContextItem(item_id=entry.name, category="source_manifest",
                        content=entry.routing_text(),
                        summary=entry.routing_text())
            for entry in (entries[name] for name in sorted(entries))
        ]
        lexical = dict(BM25Index(items).search(query_text))
        if not lexical:
            return []
        hybrid_scores: dict[str, float] = {}
        try:
            hits = HybridRetriever(
                embedding_backend=LocalHashingEmbeddingBackend()
            ).retrieve(query_text, items)
            hybrid_scores = {hit.item_id: hit.score for hit in hits}
        except Exception:
            hybrid_scores = {}
        max_lexical = max(lexical.values()) or 1.0
        wanted_class = str(bug_class or "").strip().lower()
        scores: dict[str, float] = {}
        for item_id, lexical_score in lexical.items():
            entry = entries[item_id]
            base = hybrid_scores.get(item_id, lexical_score / max_lexical)
            class_match = bool(wanted_class) and (
                entry.bug_class == wanted_class
                or wanted_class in entry.bug_classes)
            scores[item_id] = base + (1.0 if class_match else 0.0)
        ranked = sorted(scores.items(), key=lambda pair: (-pair[1], pair[0]))
        if not ranked or ranked[0][1] <= 0:
            return []
        return [name for name, _score in ranked[:k]]
    select = getattr(index, "select", None)
    if select is None:
        return []
    selected = select(query, bug_class=bug_class)
    if selected is None:
        return []
    return [str(selected.name).strip().lower()]


def _ranked_with_select(index: Any, query: str, bug_class: str,
                        k: int) -> tuple[str, list[str]]:
    selected = None
    select = getattr(index, "select", None)
    if select is not None:
        selected = select(query, bug_class=bug_class)
    selected_name = (
        str(selected.name).strip().lower() if selected is not None else "")
    ranked = _rank_sources(index, query, bug_class, k)
    if selected_name:
        if selected_name in ranked:
            ranked = [selected_name] + [
                name for name in ranked if name != selected_name]
        else:
            ranked = [selected_name] + ranked
        ranked = ranked[:k]
    elif selected is not None:
        ranked = []
    return selected_name, ranked


def retrieval_metrics(index: Any, cases: Sequence[Mapping[str, Any]],
                      k: int = 3) -> dict[str, Any]:
    """Compute Hit Rate@K, Precision@K, and MRR over retrieval cases."""
    if not isinstance(k, int) or isinstance(k, bool) or k < 1:
        raise ValueError("k must be an integer >= 1")
    aliases = _source_aliases(index)
    case_list = list(cases or [])
    rows: list[dict[str, Any]] = []
    hit_total = 0
    precision_total = 0.0
    reciprocal_total = 0.0
    for case in case_list:
        if not isinstance(case, Mapping):
            raise ValueError("each retrieval case must be a mapping")
        query = str(case.get("query") or "")
        bug_class = str(case.get("bug_class") or "")
        expected = _expected_sources(case.get("expected"), aliases)
        expected_set = set(expected)
        selected_name, ranked = _ranked_with_select(
            index, query, bug_class, k)
        ranked_canonical = [
            _canonical_source(name, aliases) for name in ranked]
        relevant = [name for name in ranked_canonical if name in expected_set]
        hit = bool(relevant)
        # Precision@K is normalized by k, not by how many items the index
        # happened to return, so a single lucky hit is not scored as 1.0.
        precision = _rate(len(relevant), k)
        reciprocal = 0.0
        for position, name in enumerate(ranked_canonical, start=1):
            if name in expected_set:
                reciprocal = _round(1.0 / position)
                break
        rows.append({
            "query": query,
            "bug_class": bug_class,
            "expected": expected,
            "selected": selected_name,
            "ranked": ranked_canonical,
            "hit": hit,
            "precision": precision,
            "reciprocal_rank": reciprocal,
        })
        hit_total += 1 if hit else 0
        precision_total += precision
        reciprocal_total += reciprocal
    total = len(rows)
    return {
        "k": k,
        "n": total,
        "hit_rate_at_k": _rate(hit_total, total),
        "precision_at_k": _round(precision_total / total) if total else 0.0,
        "mrr": _round(reciprocal_total / total) if total else 0.0,
        "rows": rows,
    }


def _normalize_refs(raw: Any) -> list[str]:
    if raw is None:
        return []
    if isinstance(raw, str):
        items: Sequence[Any] = [raw]
    elif isinstance(raw, (list, tuple, set)):
        items = list(raw)
    else:
        items = [raw]
    refs: list[str] = []
    for item in items:
        text = str(item or "").strip().lower()
        if text and text not in refs:
            refs.append(text)
    return refs


def _finding_verified(payload: Mapping[str, Any]) -> bool:
    if "verified" in payload and isinstance(payload.get("verified"), bool):
        return bool(payload.get("verified"))
    return str(payload.get("claimed_status") or "").strip().lower() == "verified"


def _chunks_returned(payload: Mapping[str, Any]) -> int:
    value = payload.get("chunks_returned")
    if isinstance(value, bool):
        return 0
    try:
        return max(0, int(value or 0))
    except (TypeError, ValueError):
        return 0


def citation_metrics(store: Any, run_id: str | None = None) -> dict[str, Any]:
    """Compute citation coverage, correctness, utilization, and query hits."""
    routes_selected = 0
    sources_fetched = 0
    chunks_returned = 0
    fetched_sources: set[str] = set()
    aliases: dict[str, str] = {}
    route_events: list[dict[str, Any]] = []
    router_fetches: list[dict[str, Any]] = []
    findings: dict[str, dict[str, Any]] = {}
    finding_order: list[str] = []

    for event_index, (event_type, payload) in enumerate(_read_events(store)):
        if run_id is not None and str(payload.get("run_id") or "") != run_id:
            continue
        if event_type == "knowledge.route_selected":
            routes_selected += 1
            selected = str(payload.get("selected") or "").strip().lower()
            route_events.append({
                "query": str(payload.get("query") or ""),
                "selected": selected,
                "intent_id": str(payload.get("intent_id") or "").strip(),
            })
        elif event_type == "knowledge.source_fetched":
            sources_fetched += 1
            chunks_returned += _chunks_returned(payload)
            name = str(payload.get("name") or "").strip().lower()
            if name:
                fetched_sources.add(name)
                aliases[name] = name
                url = str(payload.get("source_url") or "").strip().lower()
                if url:
                    aliases.setdefault(url, name)
                sha = str(payload.get("sha256") or "").strip().lower()
                if sha:
                    aliases.setdefault(sha, name)
                if str(payload.get("selected_by") or "").strip().lower() == "router":
                    router_fetches.append({
                        "query": str(payload.get("query") or ""),
                        "selected": name,
                        "intent_id": str(payload.get("intent_id") or "").strip(),
                    })
                explicit_expected = _normalize_refs(
                    payload.get("expected_sources"))
                intent_id = str(payload.get("intent_id") or "").strip()
                if explicit_expected and intent_id:
                    expected_by_intent.setdefault(
                        intent_id, set()).update(
                            aliases.get(ref, ref) for ref in explicit_expected)
        elif event_type == "hunt.finding":
            finding_id = str(
                payload.get("id") or f"__event_{event_index}").strip()
            if finding_id not in findings:
                finding_order.append(finding_id)
                findings[finding_id] = {
                    "refs": [],
                    "status": "",
                    "verified": False,
                    "intent_id": "",
                }
            record = findings[finding_id]
            record["status"] = str(payload.get("status") or "").strip().lower()
            record["verified"] = _finding_verified(payload)
            record["intent_id"] = str(
                payload.get("intent_id") or "").strip()
            for ref in _normalize_refs(payload.get("source_refs")):
                if ref not in record["refs"]:
                    record["refs"].append(ref)
        elif event_type == "hunt.finding_upgraded":
            finding_id = str(
                payload.get("duplicate_of") or payload.get("id") or "").strip()
            if not finding_id:
                continue
            if finding_id not in findings:
                finding_order.append(finding_id)
                findings[finding_id] = {
                    "refs": [],
                    "status": "confirmed",
                    "verified": True,
                    "intent_id": str(
                        payload.get("intent_id") or "").strip(),
                }
            record = findings[finding_id]
            record["status"] = "confirmed"
            record["verified"] = True
            if payload.get("intent_id"):
                record["intent_id"] = str(payload.get("intent_id")).strip()
            for ref in _normalize_refs(payload.get("source_refs")):
                if ref not in record["refs"]:
                    record["refs"].append(ref)

    findings_total = len(findings)
    findings_with_refs = 0
    cited_refs_total = 0
    cited_refs_resolved = 0
    cited_fetched_sources: set[str] = set()
    unsupported = 0
    # Ground truth for "did the router pick a relevant source" must not come
    # from the model's own citations: that is circular (the router is graded
    # against the answer it produced). Use the source the router actually
    # fetched for the intent, plus any explicit expected_sources supplied by
    # the caller.
    expected_by_intent: dict[str, set[str]] = {}

    for finding_id in finding_order:
        record = findings[finding_id]
        refs = record["refs"]
        if not refs:
            continue
        findings_with_refs += 1
        confirmed = (
            record["status"] == "confirmed"
            or (not record["status"] and record["verified"] is True))
        if not confirmed:
            unsupported += 1
        for ref in refs:
            cited_refs_total += 1
            canonical = aliases.get(ref)
            if canonical and canonical in fetched_sources:
                cited_refs_resolved += 1
                cited_fetched_sources.add(canonical)

    route_eval_source = route_events if route_events else router_fetches
    if not expected_by_intent:
        # No caller-supplied ground truth: fall back to the source the router
        # actually fetched for the intent, which at least measures
        # route/fetch consistency without grading the router against the
        # model's own citations.
        for fetch in router_fetches:
            intent_id = str(fetch.get("intent_id") or "").strip()
            selected = str(fetch.get("selected") or "").strip()
            if intent_id and selected:
                expected_by_intent.setdefault(intent_id, set()).add(selected)
    query_evals = 0
    query_hits = 0
    for route in route_eval_source:
        selected = str(route.get("selected") or "").strip().lower()
        intent_id = str(route.get("intent_id") or "").strip()
        expected = expected_by_intent.get(intent_id) if intent_id else None
        if not selected or not expected:
            continue
        canonical_expected = {
            aliases.get(ref, ref) for ref in expected}
        canonical_selected = aliases.get(selected, selected)
        query_evals += 1
        if canonical_selected in canonical_expected:
            query_hits += 1

    return {
        "routes_selected": routes_selected,
        "sources_fetched": sources_fetched,
        "chunks_returned": chunks_returned,
        "findings_total": findings_total,
        "findings_with_source_refs": findings_with_refs,
        "citation_coverage": _rate(findings_with_refs, findings_total),
        "cited_refs_total": cited_refs_total,
        "cited_refs_resolved_to_fetched": cited_refs_resolved,
        "citation_correctness": _rate(cited_refs_resolved, cited_refs_total),
        "knowledge_utilization_rate": _rate(
            len(cited_fetched_sources), len(fetched_sources)),
        "unsupported_claim_rate": _rate(unsupported, findings_with_refs),
        "hit_rate_at_k": _rate(query_hits, query_evals),
        "precision_at_k": _rate(query_hits, query_evals),
        "routed_queries_evaluated": query_evals,
        "unique_fetched_sources": len(fetched_sources),
        "unique_cited_fetched_sources": len(cited_fetched_sources),
    }


def _mentions_source(text: str, canonical: str, index: Any) -> bool:
    if not text or not canonical:
        return False
    lowered = text.lower()
    if canonical in lowered:
        return True
    entries = getattr(index, "entries", None)
    if isinstance(entries, Mapping):
        entry = entries.get(canonical)
        if entry is not None:
            entry_id = str(getattr(entry, "id", "") or "").strip().lower()
            if entry_id and entry_id in lowered:
                return True
    return False


def knowledge_ablation(cases: Sequence[Mapping[str, Any]],
                       index: Any = None) -> dict[str, Any]:
    """Run a deterministic offline retrieval ablation over supplied cases.

    This is not an LLM benchmark. With knowledge disabled, no source context
    is added (only an optional baseline_context string supplied by the case).
    With knowledge enabled, the index router selects one source and matched
    chunks are assembled into a context string. Coverage measures how many
    expected sources appear in the enabled routed context vs the disabled
    baseline context. Context chars and token estimates are summed across
    cases. Token estimates use a 4-characters-per-token heuristic.
    """
    if index is None:
        index = SourceIndex.load_curated()
    aliases = _source_aliases(index)
    case_list = list(cases or [])
    rows: list[dict[str, Any]] = []
    coverage_on_total = 0.0
    coverage_off_total = 0.0
    context_chars_on_total = 0
    context_chars_off_total = 0
    token_on_total = 0
    token_off_total = 0

    for case in case_list:
        if not isinstance(case, Mapping):
            raise ValueError("each ablation case must be a mapping")
        query = str(case.get("query") or "")
        bug_class = str(case.get("bug_class") or "")
        expected = _expected_sources(case.get("expected"), aliases)
        baseline_context = str(case.get("baseline_context") or "")
        baseline_answer_tokens = case.get("baseline_answer_tokens")
        if (not isinstance(baseline_answer_tokens, int)
                or isinstance(baseline_answer_tokens, bool)
                or baseline_answer_tokens < 0):
            baseline_answer_tokens = 0

        selected_name, _ranked = _ranked_with_select(
            index, query, bug_class, 1)
        selected_entry = None
        if selected_name:
            select = getattr(index, "select", None)
            if select is not None:
                selected_entry = select(query, bug_class=bug_class)
        context_on = ""
        if selected_entry is not None:
            source_text = ""
            source_texts = case.get("source_texts")
            if isinstance(source_texts, Mapping):
                for key in (selected_entry.name, selected_entry.id):
                    value = source_texts.get(key)
                    if isinstance(value, str) and value.strip():
                        source_text = value
                        break
            if not source_text:
                source_text = selected_entry.routing_text()
            matched = select_chunks(
                source_text,
                query or f"{selected_entry.use} {selected_entry.when_used}",
                limit=3)
            chunks = [str(hit.get("text") or "") for hit in matched
                      if str(hit.get("text") or "")]
            context_on = "\n".join(
                [f"Source: {selected_entry.name}"]
                + chunks)
            selected_name = selected_entry.name

        covered_on = sum(
            1 for source in expected
            if source == selected_name
            or _mentions_source(context_on, source, index))
        covered_off = sum(
            1 for source in expected
            if _mentions_source(baseline_context, source, index))
        coverage_on = _rate(covered_on, len(expected))
        coverage_off = _rate(covered_off, len(expected))
        context_chars_on = len(context_on)
        context_chars_off = len(baseline_context)
        token_on = _TOKENIZER.count(context_on)
        token_off = _TOKENIZER.count(baseline_context)
        row = {
            "query": query,
            "bug_class": bug_class,
            "expected": expected,
            "selected": selected_name,
            "expected_source_coverage_on": coverage_on,
            "expected_source_coverage_off": coverage_off,
            "quality_delta": _round(coverage_on - coverage_off),
            "context_chars_on": context_chars_on,
            "context_chars_off": context_chars_off,
            "token_estimate_on": token_on,
            "token_estimate_off": token_off,
            "baseline_answer_tokens": baseline_answer_tokens,
            "total_token_estimate_on": baseline_answer_tokens + token_on,
            "total_token_estimate_off": baseline_answer_tokens + token_off,
            "context_on": context_on,
        }
        rows.append(row)
        coverage_on_total += coverage_on
        coverage_off_total += coverage_off
        context_chars_on_total += context_chars_on
        context_chars_off_total += context_chars_off
        token_on_total += token_on
        token_off_total += token_off

    total = len(rows)
    mean_coverage_on = _round(coverage_on_total / total) if total else 0.0
    mean_coverage_off = _round(coverage_off_total / total) if total else 0.0
    return {
        "n": total,
        "kind": "offline_retrieval_ablation",
        "is_llm_benchmark": False,
        "honesty_note": (
            "Offline deterministic retrieval ablation over supplied cases; "
            "not an LLM or answer-quality benchmark."),
        "expected_source_coverage_on": mean_coverage_on,
        "expected_source_coverage_off": mean_coverage_off,
        "quality_delta": _round(mean_coverage_on - mean_coverage_off),
        "context_chars_on": context_chars_on_total,
        "context_chars_off": context_chars_off_total,
        "context_chars_on_mean": _rate(
            context_chars_on_total, total) if total else 0.0,
        "context_chars_off_mean": _rate(
            context_chars_off_total, total) if total else 0.0,
        "token_estimate_on": token_on_total,
        "token_estimate_off": token_off_total,
        "token_estimate_on_mean": _rate(
            token_on_total, total) if total else 0.0,
        "token_estimate_off_mean": _rate(
            token_off_total, total) if total else 0.0,
        "rows": rows,
    }
