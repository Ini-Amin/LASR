from __future__ import annotations

import hashlib
from dataclasses import dataclass
from pathlib import Path

from .git_adapter import GitRevisionAdapter, GitSnapshot
from .graph import GraphProjection
from .store import EventStore


@dataclass(frozen=True)
class ParsedSymbol:
    name: str
    qualified_name: str
    kind: str
    start_line: int
    end_line: int


@dataclass(frozen=True)
class ParsedCall:
    owner_qualified_name: str | None
    callee: str
    line: int
    column: int


@dataclass(frozen=True)
class ParsedPythonFile:
    symbols: tuple[ParsedSymbol, ...]
    calls: tuple[ParsedCall, ...]


class TreeSitterPythonParser:
    """Extract Python declarations and lexical call sites; not a full semantic CPG."""

    def __init__(self):
        try:
            from tree_sitter import Language, Parser
            import tree_sitter_python
        except ImportError as exc:
            raise RuntimeError("install LASR with the [codegraph] extra to use Tree-sitter") from exc
        language = Language(tree_sitter_python.language())
        try:
            self._parser = Parser(language)
        except TypeError:
            self._parser = Parser()
            self._parser.language = language

    def parse(self, source: bytes) -> ParsedPythonFile:
        tree = self._parser.parse(source)
        symbols: list[ParsedSymbol] = []
        calls: list[ParsedCall] = []

        def text(node) -> str:
            return source[node.start_byte:node.end_byte].decode("utf-8", errors="replace")

        def visit(node, scopes: tuple[str, ...], owner: str | None) -> None:
            next_scopes, next_owner = scopes, owner
            if node.type in {"function_definition", "class_definition"}:
                name_node = node.child_by_field_name("name")
                if name_node is not None:
                    name = text(name_node)
                    qualified = ".".join((*scopes, name))
                    kind = "class" if node.type == "class_definition" else ("method" if scopes else "function")
                    symbols.append(ParsedSymbol(name, qualified, kind,
                                                 node.start_point.row + 1, node.end_point.row + 1))
                    next_scopes = (*scopes, name)
                    next_owner = qualified
            if node.type == "call":
                function_node = node.child_by_field_name("function")
                if function_node is not None:
                    calls.append(ParsedCall(owner, text(function_node).strip(),
                                            node.start_point.row + 1, node.start_point.column + 1))
            for child in node.children:
                visit(child, next_scopes, next_owner)

        visit(tree.root_node, (), None)
        return ParsedPythonFile(tuple(symbols), tuple(calls))


class CodeGraphProjection(GraphProjection):
    allowed_node_types = frozenset({"repository", "file", "module", "class", "function", "method",
                                    "callsite", "parameter", "variable", "source", "sink"})

    def __init__(self, store: EventStore):
        super().__init__(store, "code")

    def upsert_node(self, node_id: str, node_type: str, label: str,
                    attributes: dict | None = None, source_revision: str | None = None):
        if node_type not in self.allowed_node_types:
            raise ValueError(f"{node_type!r} is not valid in the code graph")
        return super().upsert_node(node_id, node_type, label, attributes, source_revision)


class CodeGraphIndexer:
    """Incrementally index local Python source into a graph projection."""

    def __init__(self, graph: CodeGraphProjection, parser: TreeSitterPythonParser | None = None,
                 git_adapter: GitRevisionAdapter | None = None):
        if graph.graph_kind != "code":
            raise ValueError("CodeGraphIndexer requires a CodeGraphProjection")
        self.graph = graph
        self.parser = parser or TreeSitterPythonParser()
        self.git_adapter = git_adapter or GitRevisionAdapter()

    @staticmethod
    def _repo_key(root: Path) -> str:
        return hashlib.sha256(str(root).encode()).hexdigest()[:12]

    def _existing_hashes(self, root: Path) -> dict[str, str]:
        result = {}
        for node in self.graph.list_nodes(node_type="file"):
            attrs = node.attributes
            if attrs.get("repository_root") == str(root) and attrs.get("content_sha256"):
                result[str(attrs["path"])] = str(attrs["content_sha256"])
        return result

    def _delete_file_nodes(self, root: Path, relative: str) -> None:
        for node in self.graph.list_nodes():
            if node.attributes.get("repository_root") == str(root) and node.attributes.get("path") == relative:
                self.graph.delete_node(node.node_id)

    def index_file(self, root: Path, relative: str, expected_hash: str, revision: str) -> int:
        candidate = root / relative
        if candidate.is_symlink():
            raise ValueError(f"refusing to index symlink: {relative}")
        resolved = candidate.resolve(strict=True)
        resolved.relative_to(root)
        if not resolved.is_file() or resolved.suffix.lower() != ".py":
            self._delete_file_nodes(root, relative)
            return 0
        source = resolved.read_bytes()
        digest = hashlib.sha256(source).hexdigest()
        if digest != expected_hash:
            raise RuntimeError(f"source changed during indexing: {relative}")
        existing = next((n for n in self.graph.list_nodes("file")
                         if n.attributes.get("repository_root") == str(root)
                         and n.attributes.get("path") == relative
                         and n.attributes.get("content_sha256") == digest), None)
        if existing is not None:
            return 0
        self._delete_file_nodes(root, relative)
        parsed = self.parser.parse(source)
        repo_key = self._repo_key(root)
        file_id = f"code:file:{repo_key}:{relative}"
        self.graph.upsert_node(file_id, "file", relative,
                               {"path": relative, "repository_root": str(root),
                                "content_sha256": digest, "repository_revision": revision},
                               source_revision=digest)
        symbol_ids: dict[str, list[str]] = {}
        qualified_ids: dict[str, str] = {}
        for symbol in parsed.symbols:
            symbol_id = f"code:symbol:{repo_key}:{relative}:{symbol.qualified_name}"
            symbol_ids.setdefault(symbol.name, []).append(symbol_id)
            qualified_ids[symbol.qualified_name] = symbol_id
            self.graph.upsert_node(
                symbol_id, symbol.kind, symbol.qualified_name,
                {"path": relative, "repository_root": str(root), "content_sha256": digest,
                 "name": symbol.name, "qualified_name": symbol.qualified_name,
                 "start_line": symbol.start_line, "end_line": symbol.end_line},
                source_revision=digest)
            self.graph.add_edge(file_id, symbol_id, "defines")
        for call in parsed.calls:
            call_id = f"code:call:{repo_key}:{relative}:{call.line}:{call.column}:{call.callee}"
            self.graph.upsert_node(
                call_id, "callsite", call.callee,
                {"path": relative, "repository_root": str(root), "content_sha256": digest,
                 "callee": call.callee, "line": call.line, "column": call.column},
                source_revision=digest)
            owner_id = qualified_ids.get(call.owner_qualified_name or "", file_id)
            self.graph.add_edge(owner_id, call_id, "contains_call")
            short_name = call.callee.split(".")[-1]
            targets = symbol_ids.get(short_name, [])
            if len(targets) == 1:
                self.graph.add_edge(call_id, targets[0], "resolves_to")
        return 1

    def index_repository(self, repository: str | Path) -> GitSnapshot:
        root = Path(repository).expanduser().resolve(strict=True)
        previous = self._existing_hashes(root)
        snapshot = self.git_adapter.snapshot(root, previous)
        for relative in snapshot.removed:
            self._delete_file_nodes(root, relative)
        for relative in snapshot.changed:
            if relative.lower().endswith(".py"):
                self.index_file(root, relative, snapshot.files[relative], snapshot.commit)
            else:
                self._delete_file_nodes(root, relative)
        return snapshot
