"""Read-only typed retrieval and bounded relations for bundled pack data.

The existing :mod:`lasr.packs` API deliberately addresses whole files. This
module adds entry-level behavior: knowledge records, expert checklists, and
quick taxonomy records become stable typed nodes with functional public IDs.
Original files remain the only source of their content.

No pack document is executed.  In particular, router/reference edges describe
navigation only; commands mentioned by third-party documents are inert text.

Public typed IDs use native ``knowledge.*``, ``expert.*``, and ``taxonomy.*``
names.  The existing sidecar remains a legacy-ID interchange format: its node
and edge IDs are canonicalized in memory, without changing source item paths,
provenance, attribution, hashes, or original file content.
"""
from __future__ import annotations

from collections import deque
from dataclasses import dataclass
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import re
import unicodedata
from typing import Any, Iterable

from .packs import MAX_READ_CHARS, PackError, PackItem, PackLibrary

PACK_RELATIONS_SCHEMA_VERSION = 1
DEFAULT_PACK_RELATIONS_PATH = (
    Path(__file__).resolve().parent / "data" / "pack_relations.json"
)
DEFAULT_PACKS_ROOT = Path(__file__).resolve().parent / "data" / "packs"
MAX_GRAPH_DEPTH = 4
MAX_GRAPH_NODES = 64
MAX_GRAPH_EDGES = 256
_RELATION_KINDS = frozenset({"depends_on", "references", "neighbor", "alias"})
_POJUN_KEYS = frozenset({"title", "description", "detail", "checks", "tags"})
_ARTEX_SCHEMAS: dict[str, dict[str, Any]] = {
    "cwe": {
        "item_id": "artex/data/cwe.json",
        "domain": "cwe",
        "pattern": re.compile(r"CWE-\d+"),
    },
    "attack": {
        "item_id": "artex/data/attack.json",
        "domain": "mitre-attack",
        "pattern": re.compile(r"T\d{4}(?:\.\d{3})?"),
    },
    "wstg": {
        "item_id": "artex/data/wstg.json",
        "domain": "wstg",
        "pattern": re.compile(r"WSTG-[A-Z]{4}-\d{2}"),
    },
}
_TAXONOMY_ALIASES = {
    "cwe": "cwe",
    "attack": "attack",
    "att&ck": "attack",
    "attck": "attack",
    "mitre-attack": "attack",
    "mitre_attack": "attack",
    "wstg": "wstg",
    "owasp-wstg": "wstg",
}
_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_./&:-]{0,240}$")


_GRAPH_OPERATIONS = {
    "domain_entry": "domain_entry", "pojun_entry": "domain_entry",
    "search_domain_entries": "search_domain_entries",
    "search_pojun": "search_domain_entries",
    "expert": "expert", "plumb_expert": "expert",
    "taxonomy": "taxonomy", "artex": "taxonomy",
    "expand": "expand",
}


def canonical_graph_operation(name: Any) -> str:
    """Return the current native operation name, or an empty string when invalid."""
    return _GRAPH_OPERATIONS.get(str(name or "").strip().casefold(), "")


class PackGraphError(PackError):
    """Base error for invalid relations or failed typed resolution."""


class UnknownNodeError(PackGraphError):
    """A requested typed ID or exact taxonomy identifier does not exist."""


class MissingDependencyError(PackGraphError):
    """Required original data is absent or unreadable."""

    def __init__(self, message: str, missing: Iterable[dict[str, Any]] = ()):
        super().__init__(message)
        self.missing_dependencies = tuple(deepcopy(list(missing)))


class RelationValidationError(PackGraphError):
    """The relation sidecar is malformed or stale relative to its sources."""


@dataclass(frozen=True)
class _TypedNode:
    id: str
    kind: str
    domain: str
    source_item_id: str
    source_sha256: str
    source_index: int = -1
    source_key: str = ""
    taxonomy: str = ""
    external_id: str = ""


@dataclass(frozen=True)
class _Edge:
    source: str
    target: str
    kind: str
    optional: bool = False
    context: tuple[str, ...] = ()
    rationale: str = ""

    @classmethod
    def from_raw(cls, raw: Any) -> "_Edge":
        if not isinstance(raw, dict):
            raise RelationValidationError("each relation edge must be an object")
        source = _canonical_graph_id(_valid_id(raw.get("source"), field="edge source"))
        target = _canonical_graph_id(_valid_id(raw.get("target"), field="edge target"))
        kind = raw.get("kind")
        if kind not in _RELATION_KINDS:
            raise RelationValidationError(f"invalid relation kind: {kind!r}")
        optional = raw.get("optional", False)
        if not isinstance(optional, bool):
            raise RelationValidationError("edge optional must be a bool")
        context_raw = raw.get("context", [])
        if not isinstance(context_raw, list) or not all(
            isinstance(term, str) and term.strip() for term in context_raw
        ):
            raise RelationValidationError("edge context must be non-empty strings")
        rationale = raw.get("rationale", "")
        if not isinstance(rationale, str):
            raise RelationValidationError("edge rationale must be a string")
        return cls(
            source=source,
            target=target,
            kind=kind,
            optional=optional,
            context=tuple(dict.fromkeys(term.strip().casefold() for term in context_raw)),
            rationale=rationale.strip(),
        )


def _valid_id(value: Any, *, field: str = "node id") -> str:
    if not isinstance(value, str) or not _ID_RE.fullmatch(value):
        raise RelationValidationError(f"invalid {field}: {value!r}")
    if any(part in {"", ".", ".."} for part in value.split("/")):
        raise RelationValidationError(f"invalid {field} path: {value!r}")
    return value


def canonical_pojun_domain(domain: str) -> str:
    """Return the physical Pojun domain name used in stable IDs."""
    cleaned = unicodedata.normalize("NFKC", str(domain or "")).strip().casefold()
    if cleaned and not cleaned.startswith("kb-"):
        cleaned = "kb-" + cleaned
    if not re.fullmatch(r"kb-[a-z0-9]+(?:-[a-z0-9]+)*", cleaned):
        raise UnknownNodeError(f"invalid Pojun domain: {domain!r}")
    return cleaned


def pojun_entry_id(domain: str, title: str) -> str:
    """Derive a readable, collision-resistant ID from canonical domain + title.

    The digest is over the original (NFKC-normalized) domain and title rather
    than the lossy ASCII slug.  It therefore also covers non-ASCII titles and
    titles whose punctuation differs but whose slugs coincide.
    """
    canonical_domain = canonical_pojun_domain(domain)
    normalized_title = unicodedata.normalize("NFKC", str(title or ""))
    if not normalized_title.strip():
        raise UnknownNodeError("Pojun title must be non-empty")
    identity = canonical_domain + "\0" + normalized_title
    digest = hashlib.sha256(identity.encode("utf-8")).hexdigest()[:12]
    ascii_title = (
        unicodedata.normalize("NFKD", normalized_title)
        .encode("ascii", "ignore")
        .decode("ascii")
        .casefold()
    )
    slug = re.sub(r"[^a-z0-9]+", "-", ascii_title).strip("-")[:64].strip("-")
    return f"pojun.{canonical_domain}.{slug or 'entry'}-{digest}"


def knowledge_entry_id(domain: str, title: str) -> str:
    """Return the canonical public ID for one original domain-knowledge entry."""
    return "knowledge." + pojun_entry_id(domain, title).removeprefix("pojun.")


def plumb_expert_id(expert: str) -> str:
    """Return the stable typed ID for a roster key (idempotent for typed IDs)."""
    cleaned = str(expert or "").strip()
    if cleaned.startswith("expert."):
        cleaned = cleaned.removeprefix("expert.")
    if cleaned.startswith("plumb.expert."):
        cleaned = cleaned.removeprefix("plumb.expert.")
    if not re.fullmatch(r"[a-z0-9]+(?:_[a-z0-9]+)*", cleaned):
        raise UnknownNodeError(f"invalid Plumb expert: {expert!r}")
    return "plumb.expert." + cleaned


def expert_id(expert: str) -> str:
    """Return the canonical public ID for a roster key or legacy expert ID."""
    return "expert." + plumb_expert_id(expert).removeprefix("plumb.expert.")


def artex_record_id(taxonomy: str, external_id: str) -> str:
    """Return a typed ARTEX ID without claiming coverage outside its quick map."""
    normalized = _TAXONOMY_ALIASES.get(str(taxonomy or "").strip().casefold())
    if normalized is None:
        raise UnknownNodeError(f"unknown ARTEX taxonomy: {taxonomy!r}")
    candidate = str(external_id or "").strip().upper()
    if not _ARTEX_SCHEMAS[normalized]["pattern"].fullmatch(candidate):
        raise UnknownNodeError(f"invalid {normalized} identifier: {external_id!r}")
    return f"artex.{normalized}.{candidate}"


def taxonomy_record_id(taxonomy: str, external_id: str) -> str:
    """Return ``taxonomy.<family>/<id>`` for an installed quick-map record."""
    legacy = artex_record_id(taxonomy, external_id)
    family, record_id = legacy.removeprefix("artex.").split(".", 1)
    return f"taxonomy.{family}/{record_id}"


def _canonical_graph_id(node_id: str) -> str:
    """Translate legacy typed IDs while leaving pack item IDs byte-for-byte intact."""
    if node_id.startswith("pojun."):
        parts = node_id.split(".")
        if len(parts) == 3:
            return f"knowledge.{parts[1]}.{parts[2]}"
    if node_id.startswith("plumb.expert."):
        roster_key = node_id.removeprefix("plumb.expert.")
        if re.fullmatch(r"[a-z0-9]+(?:_[a-z0-9]+)*", roster_key):
            return "expert." + roster_key
    if node_id.startswith("artex."):
        parts = node_id.split(".", 2)
        if len(parts) == 3 and parts[1] in _ARTEX_SCHEMAS:
            return f"taxonomy.{parts[1]}/{parts[2]}"
    return node_id


def _missing(source: str, target: str, kind: str, reason: str) -> dict[str, str]:
    return {"source": source, "target": target, "kind": kind, "reason": reason}


class PackGraph:
    """Validated read-only typed graph over an existing :class:`PackLibrary`.

    Expansion defaults to required dependencies plus curated references, with a
    maximum depth of four and at most 64 nodes.  Domain/kind allowlists apply to
    optional references, never to required dependencies, so filtering cannot
    silently make a dependency closure incomplete.
    """

    def __init__(self, library: PackLibrary, relations: dict[str, Any]):
        self.library = library
        if not isinstance(relations, dict):
            raise RelationValidationError("pack relations must be an object")
        if relations.get("schema_version") != PACK_RELATIONS_SCHEMA_VERSION:
            raise RelationValidationError("unsupported pack_relations schema_version")
        raw_nodes = relations.get("nodes")
        raw_edges = relations.get("edges")
        if not isinstance(raw_nodes, list) or not isinstance(raw_edges, list):
            raise RelationValidationError("pack relations require nodes and edges lists")
        self._nodes = self._parse_nodes(raw_nodes)
        self._edges = tuple(_Edge.from_raw(raw) for raw in raw_edges)
        self._outgoing: dict[str, list[_Edge]] = {}
        self._incoming: dict[str, list[_Edge]] = {}
        seen_edges: set[tuple[str, str, str]] = set()
        for edge in self._edges:
            key = (edge.source, edge.target, edge.kind)
            if key in seen_edges:
                raise RelationValidationError(f"duplicate relation edge: {key!r}")
            seen_edges.add(key)
            self._outgoing.setdefault(edge.source, []).append(edge)
            self._incoming.setdefault(edge.target, []).append(edge)
        for edges in self._outgoing.values():
            edges.sort(key=lambda edge: (edge.kind, edge.target))
        for edges in self._incoming.values():
            edges.sort(key=lambda edge: (edge.kind, edge.source))
        self._global_missing = self._validate_sources()
        pojun = [node for node in self._nodes.values() if node.kind == "pojun.entry"]
        if len(pojun) != 33 or len({node.domain for node in pojun}) != 11:
            raise RelationValidationError("Pojun graph must contain 33 entries in 11 domains")

    @classmethod
    def load(
        cls,
        root: str | Path | None = None,
        relations_path: str | Path | None = None,
        *,
        verify: bool = True,
    ) -> "PackGraph":
        """Load verified current packs and the generated read-only sidecar."""
        library = PackLibrary.load(root, verify=verify)
        path = Path(relations_path) if relations_path is not None else DEFAULT_PACK_RELATIONS_PATH
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise RelationValidationError(f"invalid pack relations {path}: {exc}") from exc
        return cls(library, raw)

    def _parse_nodes(self, raw_nodes: list[Any]) -> dict[str, _TypedNode]:
        parsed: dict[str, _TypedNode] = {}
        for raw in raw_nodes:
            if not isinstance(raw, dict):
                raise RelationValidationError("each relation node must be an object")
            source_node_id = _valid_id(raw.get("id"))
            node_id = _canonical_graph_id(source_node_id)
            if node_id in parsed:
                raise RelationValidationError(
                    f"duplicate canonical typed node: {node_id} "
                    f"(while loading {source_node_id})"
                )
            kind = raw.get("kind")
            if kind not in {"pojun.entry", "plumb.expert", "artex.record"}:
                raise RelationValidationError(f"invalid typed node kind: {kind!r}")
            domain = raw.get("domain")
            if not isinstance(domain, str) or not domain.strip():
                raise RelationValidationError(f"node {node_id} domain must be non-empty")
            source = raw.get("source")
            if not isinstance(source, dict):
                raise RelationValidationError(f"node {node_id} requires a source object")
            item_id = _valid_id(source.get("item_id"), field="source item_id")
            sha256 = source.get("sha256")
            if not isinstance(sha256, str) or not re.fullmatch(r"[0-9a-f]{64}", sha256):
                raise RelationValidationError(f"node {node_id} has invalid source sha256")
            source_index = source.get("index", -1)
            source_key = source.get("key", "")
            if type(source_index) is not int or source_index < -1:
                raise RelationValidationError(f"node {node_id} has invalid source index")
            if not isinstance(source_key, str):
                raise RelationValidationError(f"node {node_id} source key must be a string")
            taxonomy = raw.get("taxonomy", "")
            external_id = raw.get("external_id", "")
            if not isinstance(taxonomy, str) or not isinstance(external_id, str):
                raise RelationValidationError(f"node {node_id} taxonomy fields must be strings")
            parsed[node_id] = _TypedNode(
                id=node_id,
                kind=kind,
                domain=domain.strip(),
                source_item_id=item_id,
                source_sha256=sha256,
                source_index=source_index,
                source_key=source_key,
                taxonomy=taxonomy,
                external_id=external_id,
            )
        return parsed

    def _item(self, item_id: str) -> PackItem:
        try:
            return self.library.get_item(item_id)
        except PackError as exc:
            raise MissingDependencyError(
                f"missing pack item: {item_id}",
                (_missing("", item_id, "source", str(exc)),),
            ) from exc

    def _json_source(self, node: _TypedNode) -> Any:
        item = self._item(node.source_item_id)
        if item.sha256 != node.source_sha256:
            raise RelationValidationError(
                f"stale relation source hash for {node.id}: {node.source_item_id}"
            )
        try:
            response = self.library.read(item.id, max_chars=MAX_READ_CHARS)
        except PackError as exc:
            raise MissingDependencyError(
                f"unreadable source for {node.id}: {item.id}",
                (_missing(node.id, item.id, "source", str(exc)),),
            ) from exc
        if response.get("truncated"):
            raise MissingDependencyError(
                f"JSON source exceeds the verified read bound: {item.id}",
                (_missing(node.id, item.id, "source", "source_too_large"),),
            )
        try:
            return json.loads(response["content"])
        except (KeyError, ValueError) as exc:
            raise MissingDependencyError(
                f"invalid JSON source for {node.id}: {item.id}: {exc}",
                (_missing(node.id, item.id, "source", "invalid_json"),),
            ) from exc

    def _validate_sources(self) -> tuple[dict[str, str], ...]:
        missing: list[dict[str, str]] = []
        for node in self._nodes.values():
            item = self._item(node.source_item_id)
            if item.sha256 != node.source_sha256:
                raise RelationValidationError(
                    f"stale relation source hash for {node.id}: {node.source_item_id}"
                )
            data = self._json_source(node)
            if node.kind == "pojun.entry":
                self._validate_pojun_node(node, data)
            elif node.kind == "plumb.expert":
                self._validate_plumb_node(node, data)
            else:
                self._validate_artex_node(node, data)
        for edge in self._edges:
            for endpoint in (edge.source, edge.target):
                if endpoint in self._nodes:
                    continue
                try:
                    self.library.get_item(endpoint)
                except PackError as exc:
                    missing.append(_missing(edge.source, endpoint, edge.kind, str(exc)))
        return tuple(missing)

    def _validate_pojun_node(self, node: _TypedNode, data: Any) -> None:
        if not isinstance(data, list) or not 0 <= node.source_index < len(data):
            raise RelationValidationError(f"invalid Pojun source index for {node.id}")
        entry = data[node.source_index]
        if not isinstance(entry, dict) or set(entry) != _POJUN_KEYS:
            raise RelationValidationError(f"Pojun entry fields changed for {node.id}")
        if not all(isinstance(entry[key], str) and entry[key].strip()
                   for key in ("title", "description", "detail")):
            raise RelationValidationError(f"invalid Pojun text fields for {node.id}")
        if not isinstance(entry["checks"], list) or not entry["checks"] or not all(
            isinstance(check, str) and check.strip() for check in entry["checks"]
        ):
            raise RelationValidationError(f"invalid Pojun checks for {node.id}")
        if not isinstance(entry["tags"], list) or not all(
            isinstance(tag, str) and tag.strip() for tag in entry["tags"]
        ):
            raise RelationValidationError(f"invalid Pojun tags for {node.id}")
        expected_id = knowledge_entry_id(node.domain, entry["title"])
        expected_source = f"pojun/kb-packs/{node.domain}/entries.json"
        if node.id != expected_id or node.source_item_id != expected_source:
            raise RelationValidationError(f"Pojun typed identity/source mismatch for {node.id}")

    def _validate_plumb_node(self, node: _TypedNode, data: Any) -> None:
        if node.id != expert_id(node.source_key):
            raise RelationValidationError(f"Plumb typed identity mismatch for {node.id}")
        if node.source_item_id != "plumb/experts/roster.json":
            raise RelationValidationError(f"invalid Plumb roster source for {node.id}")
        roster = data.get("experts") if isinstance(data, dict) else None
        roster_entry = roster.get(node.source_key) if isinstance(roster, dict) else None
        if not isinstance(roster_entry, dict) or set(roster_entry) != {"title", "purpose"}:
            raise RelationValidationError(f"missing/invalid roster entry for {node.id}")
        if not all(isinstance(roster_entry[key], str) and roster_entry[key].strip()
                   for key in ("title", "purpose")):
            raise RelationValidationError(f"invalid roster text for {node.id}")
        required = {
            f"plumb/experts/{node.source_key}/AGENTS.md",
            f"plumb/experts/{node.source_key}/checks.md",
        }
        actual = {
            edge.target for edge in self._outgoing.get(node.id, ())
            if edge.kind == "depends_on"
        }
        if not required.issubset(actual):
            raise RelationValidationError(f"missing AGENTS/checks relations for {node.id}")

    def _validate_artex_node(self, node: _TypedNode, data: Any) -> None:
        schema = _ARTEX_SCHEMAS.get(node.taxonomy)
        if schema is None or node.domain != schema["domain"]:
            raise RelationValidationError(f"invalid ARTEX taxonomy/domain for {node.id}")
        if node.source_item_id != schema["item_id"]:
            raise RelationValidationError(f"invalid ARTEX source for {node.id}")
        if not isinstance(data, dict) or not isinstance(data.get("items"), list):
            raise RelationValidationError(f"invalid ARTEX map for {node.id}")
        if not 0 <= node.source_index < len(data["items"]):
            raise RelationValidationError(f"invalid ARTEX source index for {node.id}")
        record = data["items"][node.source_index]
        if not isinstance(record, dict) or record.get("id") != node.external_id:
            raise RelationValidationError(f"invalid ARTEX record for {node.id}")
        if node.id != taxonomy_record_id(node.taxonomy, node.external_id):
            raise RelationValidationError(f"ARTEX typed identity mismatch for {node.id}")

    def list_domain_entries(self, *, domain: str = "") -> list[dict[str, Any]]:
        """List typed Pojun identities without duplicating entry field values."""
        canonical = canonical_pojun_domain(domain) if domain else ""
        nodes = sorted(
            (node for node in self._nodes.values()
             if node.kind == "pojun.entry" and (not canonical or node.domain == canonical)),
            key=lambda node: (node.domain, node.source_index, node.id),
        )
        return [
            {
                "id": node.id,
                "kind": node.kind,
                "domain": node.domain,
                "source_item_id": node.source_item_id,
                "source_index": node.source_index,
                "title": self._pojun_record(node)["title"],
            }
            for node in nodes
        ]

    def list_pojun_entries(self, *, domain: str = "") -> list[dict[str, Any]]:
        """Compatibility wrapper; returned node IDs are canonical native IDs."""
        return self.list_domain_entries(domain=domain)

    def _pojun_record(self, node: _TypedNode) -> dict[str, Any]:
        data = self._json_source(node)
        self._validate_pojun_node(node, data)
        return deepcopy(data[node.source_index])

    def read_domain_entry(self, entry_id: str, *, include_neighbors: bool = True) -> dict[str, Any]:
        """Return exactly one original JSON object and its adjacent entries.

        No review, source, taxonomy, or prerequisite fields are added to the
        original object.  Relations remain outside it under ``references``.
        """
        node = self._nodes.get(_canonical_graph_id(entry_id))
        if node is None or node.kind != "pojun.entry":
            raise UnknownNodeError(f"unknown Pojun entry ID: {entry_id!r}")
        entry = self._pojun_record(node)
        neighbors: list[dict[str, Any]] = []
        if include_neighbors:
            adjacent = [
                edge for edge in self._outgoing.get(node.id, ())
                if edge.kind == "neighbor"
            ]
            for edge in adjacent:
                other = self._nodes.get(edge.target)
                if other is None:
                    continue
                value = self._pojun_record(other)
                neighbors.append({
                    "id": other.id,
                    "domain": other.domain,
                    "source_index": other.source_index,
                    "entry": value,
                })
            neighbors.sort(key=lambda value: value["source_index"])
        return {
            "id": node.id,
            "kind": node.kind,
            "domain": node.domain,
            "source_item_id": node.source_item_id,
            "source_index": node.source_index,
            "source_sha256": node.source_sha256,
            "title": entry["title"],
            "entry": entry,
            "neighbors": neighbors,
            "references": self._reference_ids(node.id),
            "executable": False,
        }

    def read_pojun_entry(
        self, entry_id: str, *, include_neighbors: bool = True
    ) -> dict[str, Any]:
        """Compatibility wrapper accepting both legacy and canonical entry IDs."""
        return self.read_domain_entry(entry_id, include_neighbors=include_neighbors)

    def pojun_entry(
        self, entry_id: str, *, include_neighbors: bool = True
    ) -> dict[str, Any]:
        """Legacy operation-name wrapper for :meth:`read_domain_entry`."""
        return self.read_domain_entry(entry_id, include_neighbors=include_neighbors)

    def search_domain_entries(
        self,
        query: str,
        *,
        domain: str = "",
        limit: int = 5,
    ) -> list[dict[str, Any]]:
        """Search actual objects without a corpus-wide fallback.

        ``match_score`` is the local lexical relevance count (title hits=4,
        other hits=1, full-phrase=4), not vulnerability confidence or a
        claim about overall retrieval performance.
        """
        if type(limit) is not int or not 1 <= limit <= 20:
            raise PackGraphError("Pojun search limit must be an integer from 1 to 20")
        cleaned = " ".join(str(query or "").split()).casefold()
        if not cleaned:
            return []
        tokens = re.findall(r"[a-z0-9_]+|[\u4e00-\u9fff]+", cleaned)
        if not tokens:
            return []
        hits: list[tuple[int, int, str, dict[str, Any]]] = []
        for summary in self.list_domain_entries(domain=domain):
            resolved = self.read_domain_entry(summary["id"], include_neighbors=False)
            entry = resolved["entry"]
            haystack = "\n".join([
                entry["title"], entry["description"], entry["detail"],
                *entry["checks"], *entry["tags"], resolved["domain"],
            ]).casefold()
            if not all(token in haystack for token in tokens):
                continue
            score = sum(4 for token in tokens if token in entry["title"].casefold())
            score += sum(1 for token in tokens if token in haystack)
            if cleaned in haystack:
                score += 4
            hits.append((-score, resolved["source_index"], resolved["id"], resolved))
        hits.sort(key=lambda value: value[:3])
        return [
            {**value[3], "match_score": -value[0]}
            for value in hits[:limit]
        ]

    def search_pojun(
        self,
        query: str,
        *,
        domain: str = "",
        limit: int = 5,
    ) -> list[dict[str, Any]]:
        """Compatibility wrapper returning canonical native entry IDs."""
        return self.search_domain_entries(query, domain=domain, limit=limit)

    def _reference_ids(self, node_id: str) -> list[str]:
        return [
            edge.target for edge in self._outgoing.get(node_id, ())
            if edge.kind == "references"
        ]

    def _read_required_item(self, owner: str, item_id: str) -> dict[str, Any]:
        # Required AGENTS/checks are resolved directly as well as represented as
        # edges; only a missing edge for this requested artifact is fatal here.
        direct_missing = self._node_info(item_id) is None
        related_missing = any(
            edge.target == item_id
            and edge.kind == "depends_on"
            and self._node_info(edge.target) is None
            for edge in self._outgoing.get(owner, ())
        )
        missing_ids = {item_id} if direct_missing or related_missing else set()
        if missing_ids:
            raise MissingDependencyError(
                f"missing required Plumb data for {owner}: {', '.join(sorted(missing_ids))}",
                tuple(
                    _missing(owner, target, "depends_on", "target_not_installed")
                    for target in sorted(missing_ids)
                ),
            )
        try:
            response = self.library.read(item_id, max_chars=MAX_READ_CHARS)
        except PackError as exc:
            raise MissingDependencyError(
                f"missing required Plumb data for {owner}: {item_id}",
                (_missing(owner, item_id, "depends_on", str(exc)),),
            ) from exc
        if response.get("truncated"):
            raise MissingDependencyError(
                f"required Plumb data exceeds the verified read bound: {item_id}",
                (_missing(owner, item_id, "depends_on", "source_too_large"),),
            )
        return response

    def resolve_expert(self, expert: str, *, context: str = "") -> dict[str, Any]:
        """Resolve one roster expert to its exact AGENTS/checks and a playbook.

        Playbooks are selected only from validated curated edges.  A non-empty
        context that matches none is an explicit error; this never falls back to
        searching or returning the whole Plumb corpus.
        """
        typed_id = expert_id(expert)
        node = self._nodes.get(typed_id)
        if node is None or node.kind != "plumb.expert":
            raise UnknownNodeError(f"unknown Plumb expert: {expert!r}")
        data = self._json_source(node)
        roster = data["experts"][node.source_key]
        agents_id = f"plumb/experts/{node.source_key}/AGENTS.md"
        checks_id = f"plumb/experts/{node.source_key}/checks.md"
        agents = self._read_required_item(node.id, agents_id)
        checks = self._read_required_item(node.id, checks_id)
        playbook_edges = [
            edge for edge in self._outgoing.get(node.id, ())
            if edge.kind == "references"
            and edge.target.startswith("plumb/playbooks/")
        ]
        available = [edge.target for edge in playbook_edges]
        playbook: dict[str, Any] | None = None
        if context.strip():
            query = " ".join(context.casefold().split())
            matching = [
                edge for edge in playbook_edges
                if all(term in query for term in edge.context)
            ]
            if not matching:
                raise UnknownNodeError(
                    f"no curated playbook for {node.id} and context {context!r}"
                )
            if len(matching) > 1:
                raise PackGraphError(
                    f"ambiguous curated playbook context for {node.id}: {context!r}"
                )
            playbook_edges = matching
        if len(playbook_edges) == 1:
            target = playbook_edges[0].target
            try:
                playbook = self.library.read(target, max_chars=MAX_READ_CHARS)
            except PackError as exc:
                raise MissingDependencyError(
                    f"missing curated playbook for {node.id}: {target}",
                    (_missing(node.id, target, "references", str(exc)),),
                ) from exc
            if playbook.get("truncated"):
                raise MissingDependencyError(
                    f"curated playbook exceeds the verified read bound: {target}",
                    (_missing(node.id, target, "references", "source_too_large"),),
                )
        elif len(playbook_edges) > 1:
            # Multiple context-free candidates are ambiguous by design.
            playbook = None
        return {
            "id": node.id,
            "kind": node.kind,
            "domain": node.domain,
            "expert": node.source_key,
            "roster": deepcopy(roster),
            "agents": agents,
            "checks": checks,
            "playbook": playbook,
            "available_playbooks": available,
            "taxonomy_references": [
                edge.target for edge in self._outgoing.get(node.id, ())
                if edge.kind == "references" and edge.target.startswith("taxonomy.")
            ],
            "executable": False,
        }

    def resolve_plumb_expert(self, expert: str, *, context: str = "") -> dict[str, Any]:
        """Compatibility wrapper accepting roster keys and legacy expert IDs."""
        return self.resolve_expert(expert, context=context)

    def plumb_expert(self, expert: str, *, context: str = "") -> dict[str, Any]:
        """Legacy operation-name wrapper for :meth:`resolve_expert`."""
        return self.resolve_expert(expert, context=context)

    def resolve_taxonomy(self, reference: str, *, taxonomy: str = "") -> dict[str, Any]:
        """Resolve an exact ID from the installed 12/12/10-record quick maps."""
        candidate = str(reference or "").strip()
        inferred_taxonomy = ""
        external_id = candidate.upper()
        if candidate.casefold().startswith("artex."):
            parts = candidate.split(".", 2)
            if len(parts) != 3:
                raise UnknownNodeError(f"invalid ARTEX typed ID: {reference!r}")
            inferred_taxonomy, external_id = parts[1], parts[2].upper()
        elif candidate.casefold().startswith("taxonomy."):
            typed_path = candidate[len("taxonomy."):]
            parts = typed_path.split("/") if "/" in typed_path else typed_path.split(".", 1)
            if len(parts) != 2:
                raise UnknownNodeError(f"invalid taxonomy typed ID: {reference!r}")
            inferred_taxonomy, external_id = parts[0], parts[1].upper()
        elif candidate.upper().startswith("CWE-"):
            inferred_taxonomy = "cwe"
        elif candidate.upper().startswith("WSTG-"):
            inferred_taxonomy = "wstg"
        elif re.fullmatch(r"T\d{4}(?:\.\d{3})?", candidate.upper()):
            inferred_taxonomy = "attack"
        selected = taxonomy or inferred_taxonomy
        typed_id = taxonomy_record_id(selected, external_id)
        node = self._nodes.get(typed_id)
        if node is None or node.kind != "artex.record":
            raise UnknownNodeError(
                f"ARTEX quick map has no exact record for {reference!r}; "
                "no full-taxonomy fallback is available"
            )
        data = self._json_source(node)
        self._validate_artex_node(node, data)
        record = deepcopy(data["items"][node.source_index])
        references = sorted({
            edge.source for edge in self._incoming.get(node.id, ())
            if edge.kind == "references"
        } | set(self._reference_ids(node.id)))
        return {
            "id": node.id,
            "kind": node.kind,
            "taxonomy": node.taxonomy,
            "domain": node.domain,
            "external_id": node.external_id,
            "record": record,
            "source": {
                "item_id": node.source_item_id,
                "source_index": node.source_index,
                "sha256": node.source_sha256,
                "schema_version": data.get("schema_version"),
                "title": data.get("title"),
                "description": data.get("description"),
            },
            "coverage": {
                "kind": "curated_quick_map",
                "complete_taxonomy": False,
                "installed_records": len(data["items"]),
            },
            "references": references,
            "executable": False,
        }

    def resolve_artex(self, reference: str, *, taxonomy: str = "") -> dict[str, Any]:
        """Compatibility wrapper accepting legacy IDs and returning canonical IDs."""
        return self.resolve_taxonomy(reference, taxonomy=taxonomy)

    def artex(self, reference: str, *, taxonomy: str = "") -> dict[str, Any]:
        """Legacy operation-name wrapper for :meth:`resolve_taxonomy`."""
        return self.resolve_taxonomy(reference, taxonomy=taxonomy)

    def missing_dependencies(self) -> list[dict[str, Any]]:
        """Return unresolved installed-sidecar references; none are hidden."""
        return deepcopy(list(self._global_missing))

    def validate(self) -> dict[str, Any]:
        """Return source/reference counts and an explicit missing-data report."""
        by_kind: dict[str, int] = {}
        for node in self._nodes.values():
            by_kind[node.kind] = by_kind.get(node.kind, 0) + 1
        missing = self.missing_dependencies()
        return {
            "ok": not any(item["kind"] == "depends_on" for item in missing),
            "schema_version": PACK_RELATIONS_SCHEMA_VERSION,
            "typed_nodes": len(self._nodes),
            "nodes_by_kind": dict(sorted(by_kind.items())),
            "edges": len(self._edges),
            "missing_dependencies": missing,
            "execution": "read_only_reference_graph",
        }

    def _node_info(self, node_id: str) -> dict[str, Any] | None:
        typed = self._nodes.get(node_id)
        if typed is not None:
            return {
                "id": typed.id,
                "kind": typed.kind,
                "domain": typed.domain,
                "source_item_id": typed.source_item_id,
                "source_index": typed.source_index,
            }
        try:
            item = self.library.get_item(node_id)
        except PackError:
            return None
        return {
            "id": item.id,
            "kind": f"pack.item.{item.kind}",
            "domain": item.domain,
            "title": item.title,
            "pack": item.pack,
            "path": item.path,
            "sha256": item.sha256,
            "bytes": item.bytes,
        }

    def _describe(self, node_id: str, *, include_content: bool) -> dict[str, Any]:
        info = self._node_info(node_id)
        if info is None:
            raise UnknownNodeError(f"unknown graph node: {node_id!r}")
        node = self._nodes.get(node_id)
        if node is not None:
            if node.kind == "pojun.entry":
                info["entry"] = self._pojun_record(node)
                info["title"] = info["entry"]["title"]
            elif node.kind == "plumb.expert":
                data = self._json_source(node)
                info["expert"] = node.source_key
                info["roster"] = deepcopy(data["experts"][node.source_key])
                info["title"] = info["roster"]["title"]
                if include_content:
                    info["agents"] = self._read_required_item(
                        node.id, f"plumb/experts/{node.source_key}/AGENTS.md"
                    )["content"]
                    info["checks"] = self._read_required_item(
                        node.id, f"plumb/experts/{node.source_key}/checks.md"
                    )["content"]
            else:
                data = self._json_source(node)
                info["taxonomy"] = node.taxonomy
                info["external_id"] = node.external_id
                info["record"] = deepcopy(data["items"][node.source_index])
                info["complete_taxonomy"] = False
        elif include_content:
            response = self.library.read(node_id, max_chars=MAX_READ_CHARS)
            info["content"] = response["content"]
            info["truncated"] = response["truncated"]
        info["executable"] = False
        return info

    def expand(
        self,
        start_id: str,
        *,
        max_depth: int = 2,
        max_nodes: int = 32,
        max_edges: int = 128,
        allowed_kinds: Iterable[str] | None = None,
        allowed_domains: Iterable[str] | None = None,
        allowed_relations: Iterable[str] = ("depends_on", "references"),
        include_content: bool = False,
    ) -> dict[str, Any]:
        """Return deterministic bounded BFS closure with cycle/missing reports."""
        for value, upper, name in (
            (max_depth, MAX_GRAPH_DEPTH, "max_depth"),
            (max_nodes, MAX_GRAPH_NODES, "max_nodes"),
            (max_edges, MAX_GRAPH_EDGES, "max_edges"),
        ):
            if type(value) is not int or value < (0 if name == "max_depth" else 1) or value > upper:
                raise PackGraphError(f"{name} must be within its production bound 0..{upper}")
        relations = frozenset(allowed_relations)
        unknown_relations = relations - _RELATION_KINDS
        if unknown_relations:
            raise PackGraphError(f"unknown relation filter: {sorted(unknown_relations)!r}")
        kind_filter = frozenset(allowed_kinds) if allowed_kinds is not None else None
        domain_filter = (
            frozenset(str(domain).casefold() for domain in allowed_domains)
            if allowed_domains is not None else None
        )
        requested_id = start_id
        start_id = _canonical_graph_id(start_id)
        if self._node_info(start_id) is None:
            raise UnknownNodeError(f"unknown graph root: {requested_id!r}")
        queue: deque[str] = deque([start_id])
        depths = {start_id: 0}
        paths: dict[str, tuple[str, ...]] = {start_id: (start_id,)}
        order: list[str] = []
        traversed: list[dict[str, Any]] = []
        missing: list[dict[str, Any]] = []
        cycles: list[dict[str, Any]] = []
        skipped: list[dict[str, Any]] = []
        truncated = False
        while queue:
            current = queue.popleft()
            if current in order:
                continue
            if len(order) >= max_nodes:
                truncated = True
                break
            depth = depths[current]
            order.append(current)
            if depth >= max_depth or truncated:
                continue
            for edge in self._outgoing.get(current, ()):
                if edge.kind not in relations:
                    continue
                if len(traversed) >= max_edges:
                    truncated = True
                    break
                target_info = self._node_info(edge.target)
                if target_info is None:
                    item = _missing(current, edge.target, edge.kind, "target_not_installed")
                    if item not in missing:
                        missing.append(item)
                    continue
                if edge.kind == "references" and kind_filter is not None and target_info["kind"] not in kind_filter:
                    skipped.append(_missing(current, edge.target, edge.kind, "kind_not_allowed"))
                    continue
                if edge.kind == "references" and domain_filter is not None and target_info["domain"].casefold() not in domain_filter:
                    skipped.append(_missing(current, edge.target, edge.kind, "domain_not_allowed"))
                    continue
                traversed.append({
                    "source": current,
                    "target": edge.target,
                    "kind": edge.kind,
                    "optional": edge.optional,
                    "rationale": edge.rationale,
                })
                ancestors = paths[current]
                if edge.target in ancestors:
                    cycles.append({"source": current, "target": edge.target, "kind": edge.kind})
                    continue
                if edge.target not in depths:
                    if len(depths) >= max_nodes:
                        truncated = True
                        continue
                    depths[edge.target] = depth + 1
                    paths[edge.target] = ancestors + (edge.target,)
                    queue.append(edge.target)
        nodes = [
            dict(self._describe(node_id, include_content=include_content), depth=depths[node_id])
            for node_id in order
        ]
        return {
            "root": start_id,
            "nodes": nodes,
            "node_ids": order,
            "edges": traversed,
            "missing_dependencies": missing,
            "skipped_references": skipped,
            "cycles": cycles,
            "truncated": truncated,
            "max_depth": max_depth,
            "max_nodes": max_nodes,
            "max_edges": max_edges,
            "executable": False,
        }
