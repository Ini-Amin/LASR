from __future__ import annotations

import re

from collections.abc import Iterable

from .output import FRAME_CLOSE, FRAME_OPEN, frame_untrusted
from .models import ContextItem


class ExtractiveCompactor:
    """Create a derived digest without rewriting source evidence."""

    def compact(self, items: Iterable[ContextItem], *, digest_id: str, max_chars: int = 1200) -> ContextItem:
        if max_chars < 80:
            raise ValueError("max_chars must be at least 80")
        source_items = list(items)
        if not source_items:
            raise ValueError("at least one source item is required")
        if any(item.mandatory for item in source_items):
            raise ValueError("mandatory context must never be compacted")
        if any(item.stale for item in source_items):
            raise ValueError("stale items must be revalidated or excluded before compaction")
        header = "DERIVED DIGEST — summary only; not original evidence. Sources are listed by ID."
        # A budget barely above the minimum must still yield one reference,
        # so fall back to a shorter header instead of going negative.
        if max_chars < len(header) + 40:
            header = "DERIVED DIGEST — summary only."
        lines: list[str] = [header]
        refs: list[str] = []
        extra_refs: list[str] = []
        remaining = max(0, max_chars - len(header) - 1)
        ordered = sorted(source_items, key=lambda x: (x.relevance * x.confidence, x.freshness, x.item_id), reverse=True)
        for item in ordered:
            tag = f"- [{item.item_id} | {item.category} | {item.trust}] "
            is_tool = ":tool" in item.item_id or item.category == "history_tool"
            if is_tool:
                overhead = (len(FRAME_OPEN.format(nonce="0" * 16,
                                                  tool="derived_tool_digest"))
                            + len(FRAME_CLOSE.format(nonce="0" * 16)) + 2)
                if remaining >= len(tag) + overhead + 20:
                    inner = (item.summary or item.content).strip().replace("\n", " ")
                    inner = inner[:min(240, remaining - len(tag) - overhead)]
                    snippet, _nonce = frame_untrusted(
                        inner, tool="derived_tool_digest")
                else:
                    hashes = re.findall(r"\b[0-9a-f]{64}\b",
                                        str(item.content or ""))[:2]
                    snippet = "[tool result omitted; see evidence store]"
                    if hashes:
                        snippet += " evidence_sha256=" + ",".join(hashes)
            else:
                snippet = (item.summary or item.content).strip().replace("\n", " ")[:240]
            line = tag + snippet
            if len(line) > remaining:
                if remaining <= len(f"- [{item.item_id}] …") or remaining < 2:
                    continue
                line = line[:remaining - 1].rstrip() + "…"
            lines.append(line)
            refs.append(item.item_id)
            for ref in item.provenance_refs:
                if ref and ref != item.item_id and ref not in refs \
                        and ref not in extra_refs and len(extra_refs) < 32:
                    extra_refs.append(ref)
            remaining -= len(line) + 1
            if remaining <= 0:
                break
        if not refs:
            raise ValueError("max_chars is too small to include a source reference")
        return ContextItem(digest_id, "memory_digest", "\n".join(lines),
                           relevance=sum(x.relevance for x in source_items) / len(source_items),
                           freshness=min(x.freshness for x in source_items),
                           confidence=min(x.confidence for x in source_items),
                           trust="derived_digest",
                           provenance_refs=tuple(refs + extra_refs))
