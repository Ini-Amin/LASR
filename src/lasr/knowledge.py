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
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable
from urllib.parse import unquote, urlsplit

from .models import ContextItem
from .retrieval import BM25Index
from .url_policy import AmbiguousURLError, parse_strict_url

SOURCE_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")
DEFAULT_CHUNK_CHARS = 1_200
MAX_SOURCE_BYTES = 512 * 1024
_BRANCH_VERSIONS = {
    "head", "main", "master", "dev", "develop", "development", "trunk",
    "latest", "nightly", "rolling", "edge", "canary", "stable",
}
_PINNED_TAG = re.compile(r"^[A-Za-z]*\d[\w.+-]{0,63}$")
_COMMIT_SHA = re.compile(r"^[0-9a-fA-F]{7,40}$")


def is_pinned_version(version: str) -> bool:
    """A manifest version must pin a commit SHA or tag, never a moving branch."""
    text = str(version or "").strip()
    if not text or text.lower() in _BRANCH_VERSIONS:
        return False
    if text.lower().startswith("refs/heads/"):
        return False
    if _COMMIT_SHA.fullmatch(text):
        return True
    return bool(_PINNED_TAG.fullmatch(text))


def default_source_index_path() -> Path:
    return Path(__file__).resolve().parent / "data" / "source_index.json"

def bundled_source_path(source_url: str) -> Path | None:
    """Map a pinned raw GitHub pack URL to its local bundled file, if present."""
    try:
        parsed = urlsplit(str(source_url or ""))
    except ValueError:
        return None
    if (parsed.hostname or "").lower() != "raw.githubusercontent.com":
        return None
    parts = [unquote(part) for part in parsed.path.split("/") if part]
    try:
        marker = next(i for i in range(len(parts) - 1)
                      if parts[i] == "src" and parts[i + 1] == "lasr")
    except StopIteration:
        return None
    relative = parts[marker + 2:]
    if relative[:2] != ["data", "packs"] or len(relative) < 3:
        return None
    if any(part in {"", ".", ".."} for part in relative):
        return None
    package_dir = Path(__file__).resolve().parent
    packs_root = (package_dir / "data" / "packs").resolve()
    candidate = package_dir.joinpath(*relative).resolve()
    if not candidate.is_relative_to(packs_root) or not candidate.is_file():
        return None
    return candidate


class SourceError(ValueError):
    """Invalid source manifest or entry."""


@dataclass(frozen=True, init=False)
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
    id: str = ""
    kind: str = "technique"
    bug_classes: tuple[str, ...] = ()
    install_spec: dict[str, Any] = field(default_factory=dict)

    def __init__(
        self, name: str, bug_class: str, use: str, when_used: str = "",
        source_url: str = "", sha256: str = "", attribution: str = "",
        version: str = "", license: str = "", id: str = "",
        kind: str = "technique", bug_classes: Iterable[str] = (),
        install_spec: dict[str, Any] | str | None = None,
        *, use_when: str | None = None,
    ) -> None:
        if not when_used and use_when is not None:
            when_used = use_when
        for key, value in (
            ("name", name), ("bug_class", bug_class), ("use", use),
            ("when_used", when_used), ("source_url", source_url),
            ("sha256", sha256), ("attribution", attribution),
            ("version", version), ("license", license), ("id", id),
            ("kind", kind), ("bug_classes", bug_classes),
            ("install_spec", install_spec),
        ):
            object.__setattr__(self, key, value)
        self.__post_init__()

    def __post_init__(self) -> None:
        name = str(self.name or "").strip().lower()
        if not SOURCE_NAME_RE.match(name):
            raise SourceError(f"invalid source name {name!r}")
        entry_id = str(self.id or name).strip().lower()
        if not SOURCE_NAME_RE.match(entry_id):
            raise SourceError(f"invalid source id {entry_id!r}")
        kind = str(self.kind or "technique").strip().lower()
        if not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,31}", kind):
            raise SourceError(f"invalid source kind {kind!r}")
        raw_classes = self.bug_classes
        if isinstance(raw_classes, str):
            classes = [part.strip().lower()
                       for part in raw_classes.split(",") if part.strip()]
        else:
            classes = [str(part).strip().lower()
                       for part in (raw_classes or ()) if str(part).strip()]
        bug_class = str(self.bug_class or "").strip().lower()
        if not classes and bug_class:
            classes = [part.strip().lower()
                       for part in bug_class.split(",") if part.strip()]
        if not bug_class and classes:
            bug_class = classes[0]
        if not bug_class:
            raise SourceError(f"source {name!r} needs a bug_class")
        if not classes:
            classes = [bug_class]
        use = str(self.use or "").strip()
        when_used = str(self.when_used or "").strip()
        source_url = str(self.source_url or "").strip()
        sha256 = str(self.sha256 or "").strip().lower()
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
        spec = self.install_spec
        if spec is None:
            spec = {}
        elif isinstance(spec, str):
            spec = {"command": spec.strip()} if spec.strip() else {}
        elif isinstance(spec, dict):
            spec = dict(spec)
        else:
            raise SourceError(
                f"source {name!r} install_spec must be an object or string")
        object.__setattr__(self, "name", name)
        object.__setattr__(self, "id", entry_id)
        object.__setattr__(self, "kind", kind)
        object.__setattr__(self, "bug_class", bug_class)
        object.__setattr__(self, "bug_classes", tuple(dict.fromkeys(classes)))
        object.__setattr__(self, "use", use)
        object.__setattr__(self, "when_used", when_used)
        object.__setattr__(self, "source_url", source_url)
        object.__setattr__(self, "sha256", sha256)
        object.__setattr__(self, "attribution",
                           str(self.attribution or source_url).strip())
        object.__setattr__(self, "version", str(self.version or "").strip())
        object.__setattr__(self, "license", str(self.license or "").strip())
        object.__setattr__(self, "install_spec", spec)

    @property
    def use_when(self) -> str:
        return self.when_used

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id, "name": self.name, "kind": self.kind,
            "bug_class": self.bug_class, "bug_classes": list(self.bug_classes),
            "use": self.use, "when_used": self.when_used,
            "use_when": self.when_used,
            "source_url": self.source_url, "sha256": self.sha256,
            "attribution": self.attribution,
            "version": self.version, "license": self.license,
            "install_spec": dict(self.install_spec),
        }

    def routing_text(self) -> str:
        return " ".join((self.id, self.name, self.bug_class,
                         " ".join(self.bug_classes), self.use, self.when_used))


def _entry_from_raw(raw: Any) -> SourceEntry:
    if not isinstance(raw, dict):
        raise SourceError("each source entry must be an object")
    raw_classes = raw.get("bug_classes")
    if raw_classes is None:
        raw_classes = raw.get("classes")
    if raw_classes is None and raw.get("bug_class") is not None:
        raw_classes = raw.get("bug_class")
    if isinstance(raw_classes, str):
        bug_classes = tuple(part.strip() for part in raw_classes.split(",")
                            if part.strip())
    elif isinstance(raw_classes, (list, tuple)):
        bug_classes = tuple(str(item).strip() for item in raw_classes
                            if str(item).strip())
    else:
        bug_classes = ()
    bug_class = str(raw.get("bug_class")
                    or (bug_classes[0] if bug_classes else "") or "")
    install_spec = raw.get("install_spec")
    if isinstance(install_spec, dict):
        spec: Any = install_spec
    elif install_spec is None:
        spec = {}
    else:
        spec = str(install_spec)
    return SourceEntry(
        id=str(raw.get("id") or ""),
        name=str(raw.get("name") or raw.get("id") or ""),
        kind=str(raw.get("kind") or "technique"),
        bug_class=bug_class,
        bug_classes=bug_classes,
        use=str(raw.get("use") or raw.get("description")
                or raw.get("summary") or raw.get("use_when")
                or raw.get("when_used") or raw.get("when") or ""),
        when_used=str(raw.get("when_used") or raw.get("use_when")
                      or raw.get("when") or ""),
        source_url=str(raw.get("source_url") or raw.get("url") or ""),
        sha256=str(raw.get("sha256") or ""),
        attribution=str(raw.get("attribution") or ""),
        version=str(raw.get("version") or ""),
        license=str(raw.get("license") or ""),
        install_spec=spec)


@dataclass
class SourceIndex:
    entries: dict[str, SourceEntry]
    metadata: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_entries(cls, entries: Iterable[SourceEntry],
                     metadata: dict[str, Any] | None = None) -> "SourceIndex":
        indexed: dict[str, SourceEntry] = {}
        seen_ids: set[str] = set()
        for entry in entries:
            if entry.name in indexed:
                raise SourceError(f"duplicate source name {entry.name!r}")
            if entry.id in seen_ids:
                raise SourceError(f"duplicate source id {entry.id!r}")
            indexed[entry.name] = entry
            seen_ids.add(entry.id)
        return cls(indexed, dict(metadata or {}))

    @classmethod
    def load(cls, path: str | Path) -> "SourceIndex":
        source_path = Path(path).expanduser()
        if source_path.suffix.lower() in {".sqlite", ".sqlite3", ".db"}:
            from .knowledge_pack import load_pack
            index, _info = load_pack(source_path)
            return index
        try:
            raw = json.loads(source_path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise SourceError(f"cannot read source index {source_path}: {exc}") from exc
        metadata: dict[str, Any] = {}
        if isinstance(raw, dict):
            items = raw.get("sources", raw.get("entries"))
            metadata = {key: raw[key] for key in (
                "schema_version", "index_version", "curated_at",
                "description", "license", "attribution") if key in raw}
        else:
            items = raw
        if not isinstance(items, list):
            raise SourceError("source index must be a list or an object with 'sources'")
        index = cls.from_entries(
            (_entry_from_raw(item) for item in items), metadata)
        if "curated_at" in metadata or "index_version" in metadata:
            errors = index.validate_curated()
            if errors:
                raise SourceError(
                    "curated source index invalid: " + "; ".join(errors))
        return index

    @classmethod
    def load_curated(cls, path: str | Path | None = None) -> "SourceIndex":
        index = cls.load(path or default_source_index_path())
        errors = index.validate_curated()
        if errors:
            raise SourceError("curated source index invalid: " + "; ".join(errors))
        return index

    def validate_curated(self) -> list[str]:
        """Return manifest errors for the curated index contract."""
        errors: list[str] = []
        for name in self.names():
            entry = self.entries[name]
            if not is_pinned_version(entry.version):
                errors.append(f"{entry.id}: version must pin a commit SHA or tag, got {entry.version!r}")
            if not entry.license:
                errors.append(f"{entry.id}: license is required")
            if not entry.attribution:
                errors.append(f"{entry.id}: attribution is required")
            if not entry.bug_classes:
                errors.append(f"{entry.id}: bug_classes is required")
            if not entry.use_when:
                errors.append(f"{entry.id}: use_when is required")
            if not isinstance(entry.install_spec, dict):
                errors.append(f"{entry.id}: install_spec must be an object")
        return errors

    def names(self) -> list[str]:
        return sorted(self.entries)

    def get(self, name: str) -> SourceEntry | None:
        return self.entries.get(str(name or "").strip().lower())

    def catalog(self) -> list[dict[str, Any]]:
        return [self.entries[name].to_dict() for name in self.names()]

    def select(self, intent_text: str, *, bug_class: str = "") -> SourceEntry | None:
        """Pick exactly one entry for an operator/planner intent, or None.

        BM25 is the primary channel: an intent must match at least one
        technical term lexically. The local hashing embedder adds a semantic
        channel fused with RRF, and an exact bug-class bonus breaks ties.
        """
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
        lexical = dict(BM25Index(items).search(query))
        if not lexical:
            return None
        hybrid_scores: dict[str, float] = {}
        try:
            from .retrieval import HybridRetriever, LocalHashingEmbeddingBackend
            hits = HybridRetriever(
                embedding_backend=LocalHashingEmbeddingBackend()
            ).retrieve(query, items)
            hybrid_scores = {hit.item_id: hit.score for hit in hits}
        except Exception:
            hybrid_scores = {}
        max_lexical = max(lexical.values()) or 1.0
        wanted_class = str(bug_class or "").strip().lower()
        scores: dict[str, float] = {}
        for item_id, lexical_score in lexical.items():
            base = hybrid_scores.get(item_id, lexical_score / max_lexical)
            entry = self.entries[item_id]
            class_match = bool(wanted_class) and (
                entry.bug_class == wanted_class
                or wanted_class in entry.bug_classes)
            scores[item_id] = base + (1.0 if class_match else 0.0)
        ranked = sorted(scores.items(), key=lambda pair: (-pair[1], pair[0]))
        if ranked[0][1] <= 0:
            return None
        return self.entries[ranked[0][0]]


def knowledge_utilization(store: Any, run_id: str | None = None) -> dict[str, Any]:
    """Aggregate knowledge routing, fetch, and finding-citation counters."""
    event_types = (
        "knowledge.route_selected", "knowledge.source_fetched",
        "knowledge.hash_mismatch", "hunt.finding",
        "hunt.finding_upgraded",
    )
    rows = [(event.event_type, event.payload)
            for event in store.events_by_type(event_types)]
    selected: set[str] = set()
    fetched: set[str] = set()
    routes_selected = sources_fetched = chunks_returned = total_chunks = 0
    fetched_by_router = hash_mismatches = 0
    fetched_refs: dict[str, str] = {}
    finding_refs: dict[str, set[str]] = {}
    finding_status: dict[str, str] = {}
    for event_type, payload in rows:
        if not isinstance(payload, dict):
            continue
        if run_id and payload.get("run_id") != run_id:
            continue
        if event_type == "knowledge.route_selected":
            routes_selected += 1
            name = str(payload.get("selected") or "").strip().lower()
            if name:
                selected.add(name)
        elif event_type == "knowledge.source_fetched":
            sources_fetched += 1
            name = str(payload.get("name") or "").strip().lower()
            if name:
                fetched.add(name)
                fetched_refs[name] = name
                url = str(payload.get("source_url") or "").strip().lower()
                if url:
                    fetched_refs[url] = name
            chunks_returned += int(payload.get("chunks_returned") or 0)
            total_chunks += int(payload.get("total_chunks") or 0)
            if str(payload.get("selected_by") or "") == "router":
                fetched_by_router += 1
        elif event_type == "knowledge.hash_mismatch":
            hash_mismatches += 1
        elif event_type in {"hunt.finding", "hunt.finding_upgraded"}:
            fid = str(payload.get("id") or "").strip()
            if event_type == "hunt.finding_upgraded":
                fid = str(payload.get("duplicate_of") or fid).strip()
                finding_status[fid] = "confirmed"
            else:
                finding_status[fid] = str(payload.get("status") or "")
            raw_refs = payload.get("source_refs")
            if not isinstance(raw_refs, (list, tuple)):
                raw_refs = [raw_refs] if raw_refs else []
            bucket = finding_refs.setdefault(fid, set())
            for value in raw_refs:
                text = str(value or "").strip().lower()
                if text:
                    bucket.add(text)
    cited: set[str] = set()
    findings_citing = confirmed_citing = 0
    for fid, refs in finding_refs.items():
        resolved = {fetched_refs[ref] for ref in refs if ref in fetched_refs}
        if not resolved:
            continue
        findings_citing += 1
        cited.update(resolved)
        if finding_status.get(fid) == "confirmed":
            confirmed_citing += 1

    def rate(numerator: int, denominator: int) -> float:
        return round(numerator / denominator, 4) if denominator else 0.0

    return {
        "routes_selected": routes_selected,
        "selected_sources": sorted(selected),
        "sources_fetched": sources_fetched,
        "fetched_sources": sorted(fetched),
        "fetched_by_router": fetched_by_router,
        "fetched_explicit": sources_fetched - fetched_by_router,
        "chunks_returned": chunks_returned,
        "total_chunks": total_chunks,
        "chunk_yield": rate(chunks_returned, total_chunks),
        "hash_mismatches": hash_mismatches,
        "findings_citing_sources": findings_citing,
        "confirmed_findings_citing_sources": confirmed_citing,
        "cited_sources": sorted(cited),
        "route_to_fetch_rate": rate(
            len(selected & fetched), len(selected)),
        "fetch_to_citation_rate": rate(
            len(cited), len(fetched)),
    }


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
                  max_chars: int = DEFAULT_CHUNK_CHARS,
                  hybrid: bool = True) -> list[dict[str, Any]]:
    """Return BM25-first hybrid-relevant chunks for the query.

    BM25 remains the primary channel: if no chunk matches lexically the
    function returns nothing. The local CPU hashing embedder adds a semantic
    ranking fused through RRF over the lexical candidates.
    """
    chunks = chunk_text(text, max_chars=max_chars)
    if not chunks:
        return []
    items = [
        ContextItem(item_id=f"chunk-{index}", category="source_chunk",
                    content=chunk, summary=chunk)
        for index, chunk in enumerate(chunks)
    ]
    query_text = str(query or "")
    lexical = dict(BM25Index(items).search(query_text))
    if not lexical:
        return []
    ranked: list[tuple[str, float, dict[str, int]]] = []
    if hybrid:
        try:
            from .retrieval import HybridRetriever, LocalHashingEmbeddingBackend
            hits = HybridRetriever(
                embedding_backend=LocalHashingEmbeddingBackend()
            ).retrieve(query_text, items)
            ranked = [(hit.item_id, hit.score, hit.ranks)
                      for hit in hits if hit.item_id in lexical]
        except Exception:
            ranked = []
    if not ranked:
        max_lexical = max(lexical.values()) or 1.0
        order = sorted(lexical.items(), key=lambda pair: (-pair[1], pair[0]))
        ranked = [(item_id, score / max_lexical, {"bm25": rank})
                  for rank, (item_id, score) in enumerate(order, start=1)]
    results: list[dict[str, Any]] = []
    for item_id, score, ranks in ranked[:max(1, int(limit))]:
        index = int(item_id.split("-", 1)[1])
        results.append({"chunk_index": index, "text": chunks[index],
                        "score": round(float(score), 4), "ranks": ranks})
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
