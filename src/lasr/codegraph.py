from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .git_adapter import GitRevisionAdapter, GitSnapshot
from .graph import GraphProjection
from .store import EventStore

LANGUAGE_EXTENSIONS: dict[str, str] = {
    ".py": "python",
    ".js": "javascript", ".mjs": "javascript", ".cjs": "javascript",
    ".jsx": "javascript",
    ".ts": "typescript", ".tsx": "typescript",
    ".go": "go",
    ".rs": "rust",
    ".java": "java",
    ".c": "c", ".h": "c",
    ".cc": "cpp", ".cpp": "cpp", ".cxx": "cpp", ".hpp": "cpp",
    ".rb": "ruby",
}

LANGUAGE_MODULES: dict[str, str] = {
    "python": "tree_sitter_python",
    "javascript": "tree_sitter_javascript",
    "typescript": "tree_sitter_typescript",
    "go": "tree_sitter_go",
    "rust": "tree_sitter_rust",
    "java": "tree_sitter_java",
    "c": "tree_sitter_c",
    "cpp": "tree_sitter_cpp",
    "ruby": "tree_sitter_ruby",
}

DECLARATION_NODES: dict[str, dict[str, str]] = {
    "python": {"function_definition": "function", "class_definition": "class"},
    "javascript": {
        "function_declaration": "function", "function_expression": "function",
        "arrow_function": "function", "method_definition": "method",
        "class_declaration": "class", "class_expression": "class"},
    "typescript": {
        "function_declaration": "function", "function_expression": "function",
        "arrow_function": "function", "method_definition": "method",
        "method_signature": "method", "class_declaration": "class",
        "class_expression": "class", "interface_declaration": "class"},
    "go": {"function_declaration": "function", "method_declaration": "method",
           "type_spec": "class"},
    "rust": {"function_item": "function", "struct_item": "class",
             "enum_item": "class", "trait_item": "class"},
    "java": {"class_declaration": "class", "interface_declaration": "class",
             "enum_declaration": "class", "method_declaration": "method",
             "constructor_declaration": "method"},
    "c": {"function_definition": "function", "struct_specifier": "class"},
    "cpp": {"function_definition": "function", "class_specifier": "class",
            "struct_specifier": "class"},
    "ruby": {"method": "method", "singleton_method": "method",
             "class": "class", "module": "class"},
}

CALL_NODES: dict[str, frozenset[str]] = {
    "python": frozenset({"call"}),
    "javascript": frozenset({"call_expression", "new_expression"}),
    "typescript": frozenset({"call_expression", "new_expression"}),
    "go": frozenset({"call_expression"}),
    "rust": frozenset({"call_expression"}),
    "java": frozenset({"method_invocation", "object_creation_expression"}),
    "c": frozenset({"call_expression"}),
    "cpp": frozenset({"call_expression"}),
    "ruby": frozenset({"call", "command"}),
}


def language_for_path(path: str | Path) -> str | None:
    return LANGUAGE_EXTENSIONS.get(Path(str(path)).suffix.lower())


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


ParsedFile = ParsedPythonFile

@dataclass(frozen=True)
class TaintHint:
    """Heuristic source/sink co-occurrence hint, not a data-flow proof."""

    kind: str
    name: str
    path: str
    line: int
    column: int
    owner_qualified_name: str | None
    excerpt: str
    heuristic: bool = True
    confidence: str = "low"

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind, "name": self.name, "path": self.path,
            "line": self.line, "column": self.column,
            "owner_qualified_name": self.owner_qualified_name,
            "excerpt": self.excerpt, "heuristic": self.heuristic,
            "confidence": self.confidence,
        }

# Lexical source/sink patterns for heuristic taint hints. These are
# intentionally broad and language-agnostic; every hint is labelled
# heuristic with low confidence and is never treated as a flow proof.
TAINT_SOURCE_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\brequest\.(?:args|form|json|values|GET|POST|files|data)\b"),
    re.compile(r"\breq\.(?:query|body|params|cookies|headers)\b"),
    re.compile(r"\bsys\.argv\b"),
    re.compile(r"\bos\.environ\b"),
    re.compile(r"\bprocess\.env\b"),
    re.compile(r"\bsys\.stdin\b"),
    re.compile(r"\binput\s*\("),
    re.compile(r"\$_(?:GET|POST|REQUEST|COOKIE|SERVER)\b"),
    re.compile(r"\b(?:window\.)?location\.(?:search|hash|href)\b"),
    re.compile(r"\bdocument\.location\b"),
    re.compile(r"\bevent\.target\.value\b"),
    re.compile(r"\bparams\s*\["),
    re.compile(r"\bcgi\.FieldStorage\b"),
)

TAINT_SINK_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\beval\s*\("),
    re.compile(r"\bexec\s*\("),
    re.compile(r"\bos\.system\s*\("),
    re.compile(r"\bsubprocess\.(?:run|call|Popen|check_output|check_call)\s*\("),
    re.compile(r"\bshell\s*=\s*True\b"),
    re.compile(r"\bpickle\.loads?\s*\("),
    re.compile(r"\byaml\.load\s*\("),
    re.compile(r"\brender_template_string\s*\("),
    re.compile(r"\.innerHTML\b"),
    re.compile(r"\bdocument\.write\s*\("),
    re.compile(r"\.(?:execute|executemany|raw|query)\s*\("),
    re.compile(r"\bchild_process\.(?:exec|execSync|spawn|spawnSync)\s*\("),
    re.compile(r"\bRuntime\.getRuntime\(\)\.exec\s*\("),
    re.compile(r"(?<![.\w])(?:system|popen)\s*\("),
)

def _infer_owners(lines: list[str], language: str) -> dict[int, str | None]:
    owners: dict[int, str | None] = {}
    if language == "python":
        current: str | None = None
        indent = -1
        for number, line in enumerate(lines, 1):
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                owners[number] = current
                continue
            line_indent = len(line) - len(line.lstrip())
            if current is not None and line_indent <= indent:
                current, indent = None, -1
            match = re.match(r"(?:async\s+)?def\s+([A-Za-z_]\w*)", stripped)
            if match:
                current, indent = match.group(1), line_indent
            owners[number] = current
        return owners
    current = None
    depth = 0
    start_depth = 0
    for number, line in enumerate(lines, 1):
        stripped = line.strip()
        if current is None:
            match = (re.search(r"\bfunction\s+([A-Za-z_$][\w$]*)\s*\(", stripped)
                     or re.search(
                         r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*"
                         r"(?:async\s*)?(?:function|\([^)]*\)\s*=>)", stripped))
            if match:
                current, start_depth = match.group(1), depth
        owners[number] = current
        depth += stripped.count("{") - stripped.count("}")
        if current is not None and depth <= start_depth and "}" in stripped:
            current = None
    return owners

def _owner_map(lines: list[str], symbols: tuple[ParsedSymbol, ...],
               language: str) -> dict[int, str | None]:
    if not symbols:
        return _infer_owners(lines, language)
    owners: dict[int, str | None] = {}
    for number in range(1, len(lines) + 1):
        candidates = [symbol for symbol in symbols
                      if symbol.start_line <= number <= symbol.end_line]
        if candidates:
            best = min(candidates,
                       key=lambda symbol: (symbol.end_line - symbol.start_line,
                                           -symbol.start_line))
            owners[number] = best.qualified_name
        else:
            owners[number] = None
    return owners

def _hint_name(match: re.Match[str]) -> str:
    return match.group(0).strip().lstrip(".").rstrip("([").strip()

def extract_taint_hints(source: bytes, language: str = "python",
                        symbols: tuple[ParsedSymbol, ...] = (),
                        *, path: str = "", limit: int = 200) -> tuple[TaintHint, ...]:
    """Extract lexical source/sink hints; every hint is heuristic and low confidence."""
    text = source.decode("utf-8", errors="replace")
    lines = text.splitlines()
    owners = _owner_map(lines, symbols, language)
    hints: list[TaintHint] = []
    seen: set[tuple[str, str, int, int]] = set()
    for number, line in enumerate(lines, 1):
        stripped = line.strip()
        if not stripped or stripped.startswith(("#", "//", "/*", "*")):
            continue
        for kind, patterns in (("source", TAINT_SOURCE_PATTERNS),
                               ("sink", TAINT_SINK_PATTERNS)):
            for pattern in patterns:
                for match in pattern.finditer(line):
                    name = _hint_name(match)
                    if not name:
                        continue
                    column = match.start() + 1
                    key = (kind, name, number, column)
                    if key in seen:
                        continue
                    seen.add(key)
                    hints.append(TaintHint(
                        kind=kind, name=name, path=path, line=number,
                        column=column, owner_qualified_name=owners.get(number),
                        excerpt=stripped[:200]))
                    if len(hints) >= limit:
                        return tuple(sorted(
                            hints, key=lambda hint: (hint.line, hint.column,
                                                     hint.kind, hint.name)))
    return tuple(sorted(hints, key=lambda hint: (hint.line, hint.column,
                                                 hint.kind, hint.name)))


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


class TreeSitterMultiParser:
    """Tree-sitter frontends for Python and optional extra language grammars.

    Grammars are loaded lazily from their ``tree_sitter_<lang>`` packages.
    A missing grammar raises RuntimeError from ``parse`` and is reported as
    unsupported by ``supports``. Extraction is lexical (declarations and call
    sites), the same depth as the Python parser, not a semantic CPG.
    """

    def __init__(self, modules: dict[str, Any] | None = None):
        self._modules = modules or {}
        self._parsers: dict[str, Any] = {}

    def _load(self, language: str) -> Any:
        if language in self._parsers:
            return self._parsers[language]
        if language not in LANGUAGE_MODULES:
            raise RuntimeError(f"unsupported language: {language}")
        try:
            from tree_sitter import Language, Parser
        except ImportError as exc:
            raise RuntimeError(
                "install LASR with the [codegraph] extra to use Tree-sitter") from exc
        module = self._modules.get(language)
        if module is None:
            try:
                module = __import__(LANGUAGE_MODULES[language])
            except ImportError as exc:
                raise RuntimeError(
                    f"install {LANGUAGE_MODULES[language]} to index {language} files") from exc
        language_object = Language(module.language())
        try:
            parser = Parser(language_object)
        except TypeError:
            parser = Parser()
            parser.language = language_object
        self._parsers[language] = parser
        return parser

    def supports(self, language: str) -> bool:
        try:
            self._load(language)
        except RuntimeError:
            return False
        return True

    @staticmethod
    def _text(source: bytes, node: Any) -> str:
        return source[node.start_byte:node.end_byte].decode("utf-8", errors="replace")

    def _identifier(self, source: bytes, node: Any, depth: int = 0) -> str | None:
        if node is None or depth > 8:
            return None
        if node.type in {"identifier", "field_identifier", "type_identifier",
                         "property_identifier", "constant"}:
            return self._text(source, node).strip()
        for field in ("declarator", "name", "function", "type"):
            child = node.child_by_field_name(field)
            if child is not None:
                found = self._identifier(source, child, depth + 1)
                if found:
                    return found
        return None

    def _declaration_name(self, source: bytes, node: Any) -> str | None:
        name_node = node.child_by_field_name("name")
        if name_node is not None:
            return self._text(source, name_node).strip()
        if node.type in {"arrow_function", "function_expression", "class_expression"}:
            parent = getattr(node, "parent", None)
            if parent is not None:
                for field in ("name", "left"):
                    candidate = parent.child_by_field_name(field)
                    if candidate is not None:
                        return self._text(source, candidate).strip()
        declarator = node.child_by_field_name("declarator")
        if declarator is not None:
            return self._identifier(source, declarator)
        return None

    def _call_name(self, source: bytes, node: Any) -> str | None:
        for field in ("function", "name", "method"):
            child = node.child_by_field_name(field)
            if child is not None:
                return self._text(source, child).strip()
        return None

    def parse(self, source: bytes, language: str = "python") -> ParsedPythonFile:
        parser = self._load(language)
        tree = parser.parse(source)
        symbols: list[ParsedSymbol] = []
        calls: list[ParsedCall] = []
        declarations = DECLARATION_NODES.get(language, {})
        call_types = CALL_NODES.get(language, frozenset())

        def visit(node: Any, scopes: tuple[str, ...], owner: str | None) -> None:
            next_scopes, next_owner = scopes, owner
            if node.type in declarations:
                name = self._declaration_name(source, node)
                if name:
                    qualified = ".".join((*scopes, name))
                    kind = declarations[node.type]
                    if kind == "function" and scopes:
                        kind = "method"
                    symbols.append(ParsedSymbol(
                        name, qualified, kind,
                        node.start_point.row + 1, node.end_point.row + 1))
                    next_scopes = (*scopes, name)
                    next_owner = qualified
            if node.type in call_types:
                callee = self._call_name(source, node)
                if callee:
                    calls.append(ParsedCall(
                        owner, callee, node.start_point.row + 1,
                        node.start_point.column + 1))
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
    """Incrementally index local source files into a graph projection.

    Python is always supported when the [codegraph] extra is installed.
    Additional languages are indexed when their tree-sitter grammar package
    is installed; unsupported files are skipped and recorded in ``skipped``.
    """

    def __init__(self, graph: CodeGraphProjection, parser: Any = None,
                 git_adapter: GitRevisionAdapter | None = None):
        if graph.graph_kind != "code":
            raise ValueError("CodeGraphIndexer requires a CodeGraphProjection")
        self.graph = graph
        self.parser = parser or TreeSitterMultiParser()
        self.git_adapter = git_adapter or GitRevisionAdapter()
        self.skipped: dict[str, str] = {}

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

    def _parse(self, source: bytes, language: str) -> ParsedPythonFile:
        try:
            return self.parser.parse(source, language=language)
        except TypeError:
            if language != "python":
                raise RuntimeError(f"parser does not support {language}")
            return self.parser.parse(source)

    def index_file(self, root: Path, relative: str, expected_hash: str, revision: str) -> int:
        candidate = root / relative
        if candidate.is_symlink():
            raise ValueError(f"refusing to index symlink: {relative}")
        resolved = candidate.resolve(strict=True)
        resolved.relative_to(root)
        language = language_for_path(relative)
        if not resolved.is_file() or language is None:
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
        try:
            parsed = self._parse(source, language)
        except RuntimeError as exc:
            self.skipped[relative] = str(exc)
            self._delete_file_nodes(root, relative)
            return 0
        self.skipped.pop(relative, None)
        self._delete_file_nodes(root, relative)
        repo_key = self._repo_key(root)
        file_id = f"code:file:{repo_key}:{relative}"
        self.graph.upsert_node(file_id, "file", relative,
                               {"path": relative, "repository_root": str(root),
                                "content_sha256": digest, "repository_revision": revision,
                                "language": language},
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
                 "language": language,
                 "start_line": symbol.start_line, "end_line": symbol.end_line},
                source_revision=digest)
            self.graph.add_edge(file_id, symbol_id, "defines")
        for call in parsed.calls:
            call_id = f"code:call:{repo_key}:{relative}:{call.line}:{call.column}:{call.callee}"
            self.graph.upsert_node(
                call_id, "callsite", call.callee,
                {"path": relative, "repository_root": str(root), "content_sha256": digest,
                 "language": language,
                 "callee": call.callee, "line": call.line, "column": call.column},
                source_revision=digest)
            owner_id = qualified_ids.get(call.owner_qualified_name or "", file_id)
            self.graph.add_edge(owner_id, call_id, "contains_call")
            short_name = call.callee.split(".")[-1]
            targets = symbol_ids.get(short_name, [])
            if len(targets) == 1:
                self.graph.add_edge(call_id, targets[0], "resolves_to")
        self._index_taint_hints(root, relative, digest, language, repo_key,
                                file_id, qualified_ids, source, parsed.symbols)
        return 1

    def _index_taint_hints(self, root: Path, relative: str, digest: str,
                           language: str, repo_key: str, file_id: str,
                           qualified_ids: dict[str, str], source: bytes,
                           symbols: tuple[ParsedSymbol, ...]) -> None:
        hints = extract_taint_hints(source, language, symbols, path=relative)
        if not hints:
            return
        node_ids: dict[int, str] = {}
        groups: dict[str, dict[str, list[str]]] = {}
        for index, hint in enumerate(hints):
            safe_name = re.sub(r"[^a-zA-Z0-9_.-]+", "_", hint.name)[:60]
            node_id = (f"code:taint:{repo_key}:{relative}:{hint.kind}:"
                       f"{hint.line}:{hint.column}:{safe_name}")
            node_ids[index] = node_id
            self.graph.upsert_node(
                node_id, hint.kind, f"{hint.name} @ {relative}:{hint.line}",
                {"path": relative, "repository_root": str(root),
                 "content_sha256": digest, "language": language,
                 "kind": hint.kind, "name": hint.name,
                 "line": hint.line, "column": hint.column,
                 "excerpt": hint.excerpt,
                 "owner_qualified_name": hint.owner_qualified_name,
                 "heuristic": True, "confidence": "low"},
                source_revision=digest)
            owner_key = hint.owner_qualified_name or ""
            owner_id = qualified_ids.get(owner_key, file_id)
            relation = "contains_source" if hint.kind == "source" else "contains_sink"
            self.graph.add_edge(owner_id, node_id, relation,
                                {"heuristic": True, "confidence": "low"})
            bucket = groups.setdefault(owner_key, {"source": [], "sink": []})
            bucket[hint.kind].append(node_id)
        for bucket in groups.values():
            pairs = 0
            for source_id in bucket["source"]:
                for sink_id in bucket["sink"]:
                    if pairs >= 16:
                        break
                    self.graph.add_edge(
                        source_id, sink_id, "heuristic_taint",
                        {"heuristic": True, "confidence": "low",
                         "reason": ("lexical co-occurrence of source and sink "
                                    "in the same function/file; heuristic hint "
                                    "only, not data-flow proof")})
                    pairs += 1

    def index_repository(self, repository: str | Path) -> GitSnapshot:
        root = Path(repository).expanduser().resolve(strict=True)
        previous = self._existing_hashes(root)
        snapshot = self.git_adapter.snapshot(root, previous)
        for relative in snapshot.removed:
            self._delete_file_nodes(root, relative)
        for relative in snapshot.changed:
            if language_for_path(relative) is not None:
                self.index_file(root, relative, snapshot.files[relative], snapshot.commit)
            else:
                self._delete_file_nodes(root, relative)
        return snapshot
