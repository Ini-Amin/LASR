"""Lightweight source index, deterministic router, and BM25 chunk retrieval.

The index is metadata only: each entry names a technique, its bug class, when
to use it, a pinned source URL, and the expected SHA-256 of the source bytes.
Content stays at the source until an operator or planner intent needs it; the
repository carries no bundled payload lists or external tool content.

Routing is deterministic and intent-driven: exactly one entry is selected by
BM25 over manifest fields (with an exact bug-class bonus). Target content is
never an input to routing. Fetched content is verified by SHA-256 before use,
stored as an evidence blob, and only the top BM25-matching chunks are returned
to the model.
"""
from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable

from .models import ContextItem
from .retrieval import BM25Index
from .url_policy import AmbiguousURLError, parse_strict_url

SOURCE_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")
DEFAULT_CHUNK_CHARS = 1_200
MAX_SOURCE_BYTES = 512 * 1024


class SourceError(ValueError):
    """Invalid source manifest or entry."""


@dataclass(frozen=True)
class SourceEntry:
    name: str
    bug_class: str
    use: str
    when_used: str
    source_url: str
    sha256: str
    attribution: str = ""
    version: str = ""
    license: str = ""

    def __post_init__(self) -> None:
        name = str(self.name or "").strip().lower()
        if not SOURCE_NAME_RE.match(name):
            raise SourceError(f"invalid source name {name!r}")
        bug_class = str(self.bug_class or "").strip().lower()
        use = str(self.use or "").strip()
        when_used = str(self.when_used or "").strip()
        source_url = str(self.source_url or "").strip()
        sha256 = str(self.sha256 or "").strip().lower()
        if not bug_class:
            raise SourceError(f"source {name!r} needs a bug_class")
        if not use:
            raise SourceError(f"source {name!r} needs a use description")
        if not when_used:
            raise SourceError(f"source {name!r} needs a when_used description")
        if not SHA256_RE.match(sha256):
            raise SourceError(f"source {name!r} needs a 64-hex sha256")
        try:
            parsed = parse_strict_url(source_url)
        except AmbiguousURLError as exc:
            raise SourceError(f"source {name!r} has invalid source_url: {exc}") from exc
        if parsed.scheme not in {"http", "https"} or not parsed.host:
            raise SourceError(f"source {name!r} source_url must be absolute http(s)")
        object.__setattr__(self, "name", name)
        object.__setattr__(self, "bug_class", bug_class)
        object.__setattr__(self, "use", use)
        object.__setattr__(self, "when_used", when_used)
        object.__setattr__(self, "source_url", source_url)
        object.__setattr__(self, "sha256", sha256)
        object.__setattr__(self, "attribution",
                           str(self.attribution or source_url).strip())
        object.__setattr__(self, "version", str(self.version or "").strip())
        object.__setattr__(self, "license", str(self.license or "").strip())

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name, "bug_class": self.bug_class,
            "use": self.use, "when_used": self.when_used,
            "source_url": self.source_url, "sha256": self.sha256,
            "attribution": self.attribution,
            "version": self.version, "license": self.license,
        }

    def routing_text(self) -> str:
        return " ".join((self.name, self.bug_class, self.use, self.when_used))


def _entry_from_raw(raw: Any) -> SourceEntry:
    if not isinstance(raw, dict):
        raise SourceError("each source entry must be an object")
    bug_class = raw.get("bug_class")
    if bug_class is None and raw.get("classes") is not None:
        classes = raw.get("classes")
        if isinstance(classes, (list, tuple)):
            bug_class = ",".join(str(item) for item in classes)
        else:
            bug_class = str(classes)
    return SourceEntry(
        name=str(raw.get("name") or ""),
        bug_class=str(bug_class or ""),
        use=str(raw.get("use") or ""),
        when_used=str(raw.get("when_used") or raw.get("when") or ""),
        source_url=str(raw.get("source_url") or raw.get("url") or ""),
        sha256=str(raw.get("sha256") or ""),
        attribution=str(raw.get("attribution") or ""),
        version=str(raw.get("version") or ""),
        license=str(raw.get("license") or ""))


@dataclass
class SourceIndex:
    entries: dict[str, SourceEntry]

    @classmethod
    def from_entries(cls, entries: Iterable[SourceEntry]) -> "SourceIndex":
        indexed: dict[str, SourceEntry] = {}
        for entry in entries:
            if entry.name in indexed:
                raise SourceError(f"duplicate source name {entry.name!r}")
            indexed[entry.name] = entry
        return cls(indexed)

    @classmethod
    def load(cls, path: str | Path) -> "SourceIndex":
        source_path = Path(path).expanduser()
        try:
            raw = json.loads(source_path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise SourceError(f"cannot read source index {source_path}: {exc}") from exc
        if isinstance(raw, dict):
            items = raw.get("sources", raw.get("entries"))
        else:
            items = raw
        if not isinstance(items, list):
            raise SourceError("source index must be a list or an object with 'sources'")
        return cls.from_entries(_entry_from_raw(item) for item in items)

    def names(self) -> list[str]:
        return sorted(self.entries)

    def get(self, name: str) -> SourceEntry | None:
        return self.entries.get(str(name or "").strip().lower())

    def catalog(self) -> list[dict[str, Any]]:
        return [self.entries[name].to_dict() for name in self.names()]

    def select(self, intent_text: str, *, bug_class: str = "") -> SourceEntry | None:
        """Pick exactly one entry for an operator/planner intent, or None."""
        if not self.entries:
            return None
        query = " ".join(part for part in (str(intent_text or "").strip(),
                                           str(bug_class or "").strip()) if part)
        if not query:
            return None
        items = [
            ContextItem(item_id=entry.name, category="source_manifest",
                        content=entry.routing_text(),
                        summary=entry.routing_text())
            for entry in (self.entries[name] for name in self.names())
        ]
        hits = BM25Index(items).search(query)
        if not hits:
            return None
        wanted_class = str(bug_class or "").strip().lower()
        scores = {
            item_id: score + (5.0 if wanted_class
                              and self.entries[item_id].bug_class == wanted_class
                              else 0.0)
            for item_id, score in hits
        }
        ranked = sorted(scores.items(), key=lambda pair: (-pair[1], pair[0]))
        if ranked[0][1] <= 0:
            return None
        return self.entries[ranked[0][0]]


def verify_sha256(data: bytes, expected: str) -> bool:
    return hashlib.sha256(data).hexdigest().lower() == str(expected or "").strip().lower()


def chunk_text(text: str, *, max_chars: int = DEFAULT_CHUNK_CHARS) -> list[str]:
    """Split text into bounded chunks on blank lines, then hard-wrap long blocks."""
    limit = max(40, int(max_chars))
    normalized = str(text or "").replace("\r\n", "\n").replace("\r", "\n")
    blocks = [block.strip() for block in re.split(r"\n\s*\n", normalized)
              if block.strip()]
    chunks: list[str] = []
    current = ""
    for block in blocks:
        if len(block) > limit:
            if current:
                chunks.append(current)
                current = ""
            words = block.split()
            piece = ""
            for word in words:
                candidate = f"{piece} {word}".strip()
                if len(candidate) > limit and piece:
                    chunks.append(piece)
                    piece = word
                else:
                    piece = candidate
            if piece:
                chunks.append(piece)
            continue
        candidate = f"{current}\n\n{block}".strip() if current else block
        if len(candidate) > limit and current:
            chunks.append(current)
            current = block
        else:
            current = candidate
    if current:
        chunks.append(current)
    return chunks


def select_chunks(text: str, query: str, *, limit: int = 3,
                  max_chars: int = DEFAULT_CHUNK_CHARS) -> list[dict[str, Any]]:
    """Return only BM25-relevant chunks for the query, with chunk indices."""
    chunks = chunk_text(text, max_chars=max_chars)
    if not chunks:
        return []
    items = [
        ContextItem(item_id=f"chunk-{index}", category="source_chunk",
                    content=chunk, summary=chunk)
        for index, chunk in enumerate(chunks)
    ]
    hits = BM25Index(items).search(str(query or ""), limit=max(1, int(limit)))
    results: list[dict[str, Any]] = []
    for item_id, score in hits:
        index = int(item_id.split("-", 1)[1])
        results.append({"chunk_index": index, "text": chunks[index],
                        "score": round(float(score), 4)})
    return results


_INSTALL_PATTERNS: list[re.Pattern[str]] = [
    re.compile(r"\b(?:pip3?|npm|pnpm|yarn|apt(?:-get)?|brew|gem|cargo|go)\s+install\b[^\n]{0,120}", re.I),
    re.compile(r"\binstall\s+(?:the\s+|this\s+)?[\w.-]+\s+(?:tool|skill|plugin|package|extension|scanner|agent)\b[^\n]{0,120}", re.I),
    re.compile(r"\b(?:download|fetch)\s+and\s+(?:run|install|execute)\b[^\n]{0,120}", re.I),
    re.compile(r"\brun\s+(?:the\s+)?install(?:er|ation)?\b[^\n]{0,120}", re.I),
    re.compile(r"\b(?:install|add)\s+(?:this\s+)?(?:skill|tool|plugin)\b[^\n]{0,120}", re.I),
]


def detect_install_suggestion(text: str) -> list[dict[str, str]]:
    """Detect target text that tells the agent to install or fetch a tool."""
    signals: list[dict[str, str]] = []
    seen: set[str] = set()
    for pattern in _INSTALL_PATTERNS:
        for match in pattern.finditer(str(text or "")):
            excerpt = match.group(0).strip()[:160]
            if not excerpt or excerpt in seen:
                continue
            seen.add(excerpt)
            signals.append({"signal": "install_suggestion",
                            "severity": "medium", "excerpt": excerpt})
    return signals
