from __future__ import annotations

import hashlib
import posixpath
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .git_adapter import GitRevisionAdapter, GitSnapshot
from .graph import GraphProjection
from .models import ContextItem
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
class ParsedImport:
    module: str
    names: tuple[str, ...] = ()
    alias: str | None = None
    line: int = 0
    column: int = 0
    kind: str = "import"

    @property
    def imported_names(self) -> tuple[str, ...]:
        return self.names


@dataclass(frozen=True)
class ParsedPythonFile:
    symbols: tuple[ParsedSymbol, ...]
    calls: tuple[ParsedCall, ...]
    imports: tuple[ParsedImport, ...] = ()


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
            "label": "heuristic, not proof",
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


def _line_imports_python(lines: list[str]) -> list[ParsedImport]:
    imports: list[ParsedImport] = []
    index = 0
    from_re = re.compile(r"^(\s*)from\s+([.\w]+)\s+import\s+(.+)$")
    import_re = re.compile(r"^(\s*)import\s+(.+)$")
    while index < len(lines):
        line = lines[index]
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            index += 1
            continue
        match = from_re.match(line)
        if match:
            indent, module, rest = match.groups()
            line_number = index + 1
            while "(" in rest and ")" not in rest and index + 1 < len(lines):
                index += 1
                rest += " " + lines[index].strip()
            if "#" in rest:
                rest = rest.split("#", 1)[0]
            body = rest.strip().strip("()")
            names: list[str] = []
            alias: str | None = None
            for piece in body.split(","):
                item = piece.strip()
                if not item:
                    continue
                alias_match = re.match(r"([A-Za-z_]\w*|\*)\s+as\s+([A-Za-z_]\w*)$", item)
                if alias_match:
                    names.append(alias_match.group(1))
                    if len(body.split(",")) == 1:
                        alias = alias_match.group(2)
                elif re.match(r"^[A-Za-z_]\w*$|^\*$", item):
                    names.append(item)
            if names:
                imports.append(ParsedImport(
                    module=module, names=tuple(names), alias=alias,
                    line=line_number, column=len(indent) + 1, kind="from"))
            index += 1
            continue
        match = import_re.match(line)
        if match:
            indent, rest = match.groups()
            if "#" in rest:
                rest = rest.split("#", 1)[0]
            for piece in rest.split(","):
                item = piece.strip()
                alias_match = re.match(
                    r"([A-Za-z_][\w.]*)\s+as\s+([A-Za-z_]\w*)$", item)
                if alias_match:
                    imports.append(ParsedImport(
                        module=alias_match.group(1), alias=alias_match.group(2),
                        line=index + 1, column=len(indent) + 1, kind="import"))
                elif re.match(r"^[A-Za-z_][\w.]*$", item):
                    imports.append(ParsedImport(
                        module=item, line=index + 1,
                        column=len(indent) + 1, kind="import"))
        index += 1
    return imports


def _clause_names(clause: str) -> tuple[tuple[str, ...], str | None]:
    names: list[str] = []
    alias: str | None = None
    star = re.search(r"\*\s+as\s+([A-Za-z_$][\w$]*)", clause)
    if star:
        names.append("*")
        alias = star.group(1)
    brace = re.search(r"\{([^}]*)\}", clause)
    if brace:
        for piece in brace.group(1).split(","):
            item = piece.strip()
            if not item:
                continue
            pair = re.match(
                r"([A-Za-z_$][\w$]*)\s+as\s+([A-Za-z_$][\w$]*)$", item)
            if pair:
                names.append(pair.group(1))
                if alias is None and len(brace.group(1).split(",")) == 1:
                    alias = pair.group(2)
            elif re.match(r"^[A-Za-z_$][\w$]*$", item):
                names.append(item)
    if not brace and not star:
        default = re.match(r"^\s*([A-Za-z_$][\w$]*)", clause)
        if default:
            names.append(default.group(1))
    return tuple(names), alias


def _line_imports_javascript(lines: list[str]) -> list[ParsedImport]:
    imports: list[ParsedImport] = []
    from_re = re.compile(
        r"^(\s*)import\s+(?!\()(.+?)\s+from\s+['\"]([^'\"]+)['\"]")
    side_effect_re = re.compile(r"^(\s*)import\s+['\"]([^'\"]+)['\"]")
    require_re = re.compile(
        r"^\s*(?:(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*)?"
        r"require\s*\(\s*['\"]([^'\"]+)['\"]\s*\)")
    dynamic_re = re.compile(r"import\s*\(\s*['\"]([^'\"]+)['\"]\s*\)")
    for number, line in enumerate(lines, 1):
        stripped = line.strip()
        if not stripped or stripped.startswith(("//", "/*", "*")):
            continue
        match = from_re.match(line)
        if match:
            indent, clause, module = match.groups()
            names, alias = _clause_names(clause)
            imports.append(ParsedImport(
                module=module, names=names, alias=alias, line=number,
                column=len(indent) + 1, kind="import"))
            continue
        match = side_effect_re.match(line)
        if match:
            indent, module = match.groups()
            imports.append(ParsedImport(
                module=module, line=number, column=len(indent) + 1,
                kind="import"))
            continue
        match = require_re.search(line)
        if match:
            alias, module = match.groups()
            imports.append(ParsedImport(
                module=module, alias=alias, line=number,
                column=match.start() + 1, kind="require"))
            continue
        match = dynamic_re.search(line)
        if match:
            imports.append(ParsedImport(
                module=match.group(1), line=number, column=match.start() + 1,
                kind="import"))
    return imports


def _line_imports_go(lines: list[str]) -> list[ParsedImport]:
    imports: list[ParsedImport] = []
    in_block = False
    single_re = re.compile(
        r"^(\s*)import\s+(?:(\.|[A-Za-z_]\w*)\s+)?\"([^\"]+)\"")
    block_item_re = re.compile(
        r"^(\s*)(?:(\.|[A-Za-z_]\w*)\s+)?\"([^\"]+)\"")
    for number, line in enumerate(lines, 1):
        stripped = line.strip()
        if not stripped or stripped.startswith("//"):
            continue
        if in_block:
            if stripped.startswith(")"):
                in_block = False
                continue
            match = block_item_re.match(line)
            if match:
                indent, alias, module = match.groups()
                imports.append(ParsedImport(
                    module=module, alias=alias if alias != "." else None,
                    line=number, column=len(indent) + 1, kind="import"))
            continue
        match = single_re.match(line)
        if match:
            indent, alias, module = match.groups()
            imports.append(ParsedImport(
                module=module, alias=alias if alias != "." else None,
                line=number, column=len(indent) + 1, kind="import"))
            continue
        if re.match(r"^\s*import\s*\($", line):
            in_block = True
    return imports


def _line_imports_rust(lines: list[str]) -> list[ParsedImport]:
    imports: list[ParsedImport] = []
    use_re = re.compile(r"^(\s*)(?:pub\s+)?use\s+([^;]+);")
    for number, line in enumerate(lines, 1):
        stripped = line.strip()
        if not stripped or stripped.startswith("//"):
            continue
        match = use_re.match(line)
        if not match:
            continue
        indent, body = match.groups()
        body = body.strip()
        alias: str | None = None
        alias_match = re.match(r"(.+?)\s+as\s+([A-Za-z_]\w*)$", body)
        if alias_match:
            body, alias = alias_match.groups()
        names: list[str] = []
        module = body
        brace = re.match(r"^(.*?)::\{([^}]*)\}$", body)
        if brace:
            module = brace.group(1).strip()
            for piece in brace.group(2).split(","):
                item = piece.strip()
                if not item:
                    continue
                if " as " in item:
                    raw, _ = item.split(" as ", 1)
                    names.append(raw.strip())
                else:
                    names.append(item)
        else:
            names.append(body.split("::")[-1])
        imports.append(ParsedImport(
            module=module, names=tuple(names), alias=alias, line=number,
            column=len(indent) + 1, kind="use"))
    return imports


def _line_imports_java(lines: list[str]) -> list[ParsedImport]:
    imports: list[ParsedImport] = []
    pattern = re.compile(
        r"^(\s*)import\s+(?:static\s+)?([\w.]+(?:\.\*)?)\s*;")
    for number, line in enumerate(lines, 1):
        stripped = line.strip()
        if not stripped or stripped.startswith(("//", "/*", "*")):
            continue
        match = pattern.match(line)
        if not match:
            continue
        indent, module = match.groups()
        names = ("*",) if module.endswith(".*") else (module.split(".")[-1],)
        imports.append(ParsedImport(
            module=module, names=names, line=number,
            column=len(indent) + 1, kind="import"))
    return imports


def _line_imports_c(lines: list[str]) -> list[ParsedImport]:
    imports: list[ParsedImport] = []
    pattern = re.compile(r"^\s*#\s*include\s*([<\"])([^>\"]+)[>\"]")
    for number, line in enumerate(lines, 1):
        match = pattern.match(line)
        if not match:
            continue
        delimiter, module = match.groups()
        imports.append(ParsedImport(
            module=module, line=number, column=match.start() + 1,
            kind="include" if delimiter == '"' else "include_system"))
    return imports


def _line_imports_ruby(lines: list[str]) -> list[ParsedImport]:
    imports: list[ParsedImport] = []
    pattern = re.compile(
        r"^(\s*)require(?:_relative)?\s+['\"]([^'\"]+)['\"]")
    for number, line in enumerate(lines, 1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        match = pattern.match(line)
        if not match:
            continue
        indent, module = match.groups()
        kind = "require_relative" if "require_relative" in stripped else "require"
        imports.append(ParsedImport(
            module=module, line=number, column=len(indent) + 1, kind=kind))
    return imports


def extract_imports(source: bytes, language: str = "python") -> tuple[ParsedImport, ...]:
    """Extract import statements lexically; resolution is a separate graph step."""
    text = source.decode("utf-8", errors="replace")
    lines = text.splitlines()
    if language == "python":
        result = _line_imports_python(lines)
    elif language in {"javascript", "typescript"}:
        result = _line_imports_javascript(lines)
    elif language == "go":
        result = _line_imports_go(lines)
    elif language == "rust":
        result = _line_imports_rust(lines)
    elif language == "java":
        result = _line_imports_java(lines)
    elif language in {"c", "cpp"}:
        result = _line_imports_c(lines)
    elif language == "ruby":
        result = _line_imports_ruby(lines)
    else:
        result = []
    return tuple(sorted(result, key=lambda item: (
        item.line, item.column, item.module, item.names, item.alias or "")))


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
        return ParsedPythonFile(tuple(symbols), tuple(calls),
                                extract_imports(source, "python"))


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
        return ParsedPythonFile(tuple(symbols), tuple(calls),
                                extract_imports(source, language))


def _module_name_for_path(relative: str, language: str) -> str:
    path = posixpath.normpath(relative.replace("\\", "/"))
    if language == "python":
        if path.endswith(".py"):
            path = path[:-3]
        parts = path.split("/")
        if parts and parts[-1] == "__init__":
            parts = parts[:-1]
        return ".".join(part for part in parts if part)
    if language == "java":
        if path.endswith(".java"):
            path = path[:-5]
        return path.replace("/", ".")
    suffix = posixpath.splitext(path)[1]
    return path[:-len(suffix)] if suffix else path


def _resolve_import_target(importer_path: str, language: str, imp: ParsedImport,
                           records: list[dict[str, Any]]) -> dict[str, Any] | None:
    """Resolve one import conservatively to a unique local module/file record."""
    by_path = {record["path"]: record for record in records}

    def unique(matches: list[dict[str, Any]]) -> dict[str, Any] | None:
        distinct = {match["module_id"]: match for match in matches}
        if len(distinct) == 1:
            return next(iter(distinct.values()))
        return None

    if language == "python":
        py_by_name: dict[str, list[dict[str, Any]]] = {}
        for record in records:
            if record["language"] == "python":
                py_by_name.setdefault(record["module_name"], []).append(record)
        module = imp.module
        if module.startswith("."):
            dots = len(module) - len(module.lstrip("."))
            rest = module[dots:]
            parts = [part for part in posixpath.dirname(importer_path).split("/") if part]
            up = max(0, dots - 1)
            if up:
                parts = parts[:-up]
            tail = [part for part in rest.split(".") if part]
            target = ".".join((*parts, *tail))
        else:
            target = module
        candidates = []
        for name in imp.names:
            if name and name != "*" and target:
                candidates.append(f"{target}.{name}")
            elif name and name != "*":
                candidates.append(name)
        if target:
            candidates.append(target)
        for candidate in candidates:
            matches = py_by_name.get(candidate, [])
            if matches:
                return unique(matches)
        return None

    if language in {"javascript", "typescript"}:
        module = imp.module
        if module.startswith("."):
            target = posixpath.normpath(
                posixpath.join(posixpath.dirname(importer_path), module))
        else:
            target = posixpath.normpath(module.lstrip("./"))
        extensions = (".js", ".ts", ".jsx", ".tsx", ".mjs", ".cjs")
        candidates = [target]
        candidates.extend(target + ext for ext in extensions)
        candidates.extend(posixpath.join(target, "index" + ext)
                          for ext in extensions)
        for candidate in candidates:
            if candidate in by_path:
                return by_path[candidate]
        matches = [record for record in records
                   if record["language"] in {"javascript", "typescript"}
                   and record["module_name"] == target]
        return unique(matches)

    if language == "go":
        module = imp.module
        matches = []
        for record in records:
            if record["language"] != "go":
                continue
            directory = posixpath.dirname(record["path"])
            if (directory == module
                    or (directory and module.endswith("/" + directory))
                    or (directory and directory.endswith("/" + module))):
                matches.append(record)
        if not matches:
            return None
        distinct_dirs = {posixpath.dirname(match["path"]) for match in matches}
        if len(distinct_dirs) == 1:
            return sorted(matches, key=lambda item: item["path"])[0]
        return unique(matches)

    if language == "rust":
        module = imp.module
        for prefix in ("crate::", "self::", "super::"):
            if module.startswith(prefix):
                module = module[len(prefix):]
        path = module.replace("::", "/")
        candidates = [path + ".rs", posixpath.join(path, "mod.rs")]
        for candidate in candidates:
            if candidate in by_path:
                return by_path[candidate]
        matches = [record for record in records
                   if record["language"] == "rust"
                   and record["module_name"] == module]
        return unique(matches)

    if language == "java":
        module = imp.module
        if module.endswith(".*"):
            module = module[:-2]
        path = module.replace(".", "/") + ".java"
        for record in records:
            if record["language"] == "java" and (
                    record["path"] == path or record["path"].endswith("/" + path)):
                return record
        return None

    if language in {"c", "cpp"}:
        module = imp.module.replace("\\", "/")
        relative_target = posixpath.normpath(
            posixpath.join(posixpath.dirname(importer_path), module))
        for candidate in (relative_target, posixpath.normpath(module)):
            if candidate in by_path:
                return by_path[candidate]
        matches = [record for record in records
                   if record["language"] in {"c", "cpp"}
                   and record["path"].endswith("/" + module)]
        return unique(matches)

    if language == "ruby":
        module = imp.module
        if imp.kind == "require_relative":
            base = posixpath.normpath(
                posixpath.join(posixpath.dirname(importer_path), module))
        else:
            base = module
        candidates = [base, base + ".rb",
                      posixpath.normpath(posixpath.join(
                          posixpath.dirname(importer_path), base + ".rb"))]
        for candidate in candidates:
            if candidate in by_path:
                return by_path[candidate]
        matches = [record for record in records
                   if record["language"] == "ruby"
                   and record["module_name"] == base]
        return unique(matches)

    return None


def graph_context_items(graph: CodeGraphProjection, seed_node_ids: list[str] | tuple[str, ...],
                        limit: int = 40) -> list[ContextItem]:
    """Build ContextItem objects from graph nodes and neighbors for retrieval."""
    if limit < 1:
        raise ValueError("limit must be positive")
    distances: dict[str, int] = {}
    for seed in seed_node_ids:
        for node_id, distance in graph.distance_map([seed], max_depth=2).items():
            if node_id not in distances or distance < distances[node_id]:
                distances[node_id] = distance
    ordered = sorted(((distance, node_id) for node_id, distance in distances.items()))[:limit]
    selected_ids = {node_id for _, node_id in ordered}
    adjacency: dict[str, set[str]] = {}
    rows = graph.store._db.execute(
        "SELECT source_id,target_id FROM graph_edges WHERE graph_kind=?",
        (graph.graph_kind,)).fetchall()
    for row in rows:
        adjacency.setdefault(row["source_id"], set()).add(row["target_id"])
        adjacency.setdefault(row["target_id"], set()).add(row["source_id"])
    items: list[ContextItem] = []
    for distance, node_id in ordered:
        node = graph.get_node(node_id)
        if node is None:
            continue
        attrs = node.attributes
        parts = [node.label]
        location = attrs.get("path")
        line = attrs.get("line", attrs.get("start_line"))
        if location:
            parts.append(f"{location}:{line}" if line else str(location))
        if attrs.get("callee"):
            parts.append(f"calls {attrs['callee']}")
        if attrs.get("excerpt"):
            parts.append(str(attrs["excerpt"]))
        refs = [node.node_id]
        if location:
            refs.append(str(location))
        depends = tuple(sorted(
            other for other in adjacency.get(node_id, ())
            if other in selected_ids and distances.get(other, distance) < distance))
        items.append(ContextItem(
            item_id=node.node_id,
            category=node.node_type,
            content=" | ".join(parts),
            relevance=round(1.0 / (1.0 + distance), 4),
            confidence=0.8 if distance == 0 else 0.6,
            source_revision=node.source_revision,
            current_revision=node.source_revision,
            depends_on=depends,
            provenance_refs=tuple(refs),
        ))
    return items


_IDENTIFIER_TOKEN = re.compile(r"[A-Za-z_][A-Za-z0-9_]{2,}")
_SEED_TYPE_PRIORITY = {
    "function": 0, "method": 0, "class": 0,
    "file": 1, "module": 1,
    "callsite": 2, "source": 2, "sink": 2,
    "parameter": 3, "variable": 3,
}


def seed_node_ids(graph: CodeGraphProjection, root: str | Path,
                  query_text: str, *, limit: int = 8) -> list[str]:
    """Pick code-graph node seeds for a query within one repository root."""
    if limit < 1:
        raise ValueError("limit must be positive")
    tokens = {token.lower() for token in _IDENTIFIER_TOKEN.findall(query_text or "")}
    if not tokens:
        return []
    resolved = str(Path(root).expanduser().resolve())
    ranked: list[tuple[int, int, str]] = []
    for node in graph.list_nodes():
        attrs = node.attributes
        if str(attrs.get("repository_root") or "") != resolved:
            continue
        haystack_parts = [
            node.label,
            str(attrs.get("qualified_name") or ""),
            str(attrs.get("name") or ""),
            str(attrs.get("path") or ""),
            str(attrs.get("callee") or ""),
        ]
        haystack = " ".join(haystack_parts).lower()
        matched = sum(1 for token in tokens if token in haystack)
        if not matched:
            continue
        priority = _SEED_TYPE_PRIORITY.get(node.node_type, 4)
        ranked.append((-matched, priority, node.node_id))
    ranked.sort()
    return [node_id for _, _, node_id in ranked[:limit]]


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
        self.invalidated: dict[str, dict[str, Any]] = {}
        self.last_invalidation: dict[str, Any] = {}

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
        imports = parsed.imports or extract_imports(source, language)
        module_name = _module_name_for_path(relative, language)
        module_id = f"code:module:{repo_key}:{relative}"
        import_records = [
            {"module": imp.module, "names": list(imp.names),
             "alias": imp.alias, "line": imp.line, "column": imp.column,
             "kind": imp.kind}
            for imp in imports
        ]
        self.graph.upsert_node(
            module_id, "module", module_name,
            {"path": relative, "repository_root": str(root),
             "content_sha256": digest, "language": language,
             "module_name": module_name, "import_modules": sorted(
                 {imp.module for imp in imports}),
             "imports_metadata": import_records, "unresolved_imports": []},
            source_revision=digest)
        self.graph.add_edge(file_id, module_id, "defines_module")
        qualified_ids: dict[str, str] = {}
        for symbol in parsed.symbols:
            symbol_id = f"code:symbol:{repo_key}:{relative}:{symbol.qualified_name}"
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

    def _collect_dependents(self, root: Path, affected: list[str], *,
                            match_names: bool = False) -> tuple[list[str], list[str]]:
        repo_root = str(root)
        affected_paths = set(affected)
        nodes = {node.node_id: node for node in self.graph.list_nodes()
                 if node.attributes.get("repository_root") == repo_root}
        affected_symbols = {
            node_id for node_id, node in nodes.items()
            if node.node_type in {"function", "method", "class"}
            and node.attributes.get("path") in affected_paths}
        affected_modules = {
            node_id for node_id, node in nodes.items()
            if node.node_type in {"file", "module"}
            and node.attributes.get("path") in affected_paths}
        affected_names = {
            str(node.attributes.get("name", node.label))
            for node in nodes.values()
            if node.node_type in {"function", "method", "class"}
            and node.attributes.get("path") in affected_paths}
        dependent_files: set[str] = set()
        dependent_nodes: set[str] = set()
        for edge in self.graph.export_state()["edges"]:
            relation = edge["relation"]
            source_id = edge["source_id"]
            target_id = edge["target_id"]
            if relation == "resolves_to" and target_id in affected_symbols:
                pass
            elif relation == "imports" and target_id in affected_modules:
                pass
            else:
                continue
            source = nodes.get(source_id)
            if source is None:
                continue
            path = str(source.attributes.get("path", ""))
            if path and path not in affected_paths:
                dependent_files.add(path)
                dependent_nodes.add(source_id)
        if match_names and affected_names:
            for node in nodes.values():
                if node.node_type != "callsite":
                    continue
                path = str(node.attributes.get("path", ""))
                if not path or path in affected_paths:
                    continue
                callee = str(node.attributes.get("callee", ""))
                if callee.split(".")[-1] in affected_names:
                    dependent_files.add(path)
                    dependent_nodes.add(node.node_id)
        return sorted(dependent_files), sorted(dependent_nodes)

    def _resolve_repository(self, root: Path) -> None:
        repo_root = str(root)
        repo_key = self._repo_key(root)
        module_nodes = [node for node in self.graph.list_nodes("module")
                        if node.attributes.get("repository_root") == repo_root]
        records = [{
            "module_id": node.node_id,
            "file_id": f"code:file:{repo_key}:{node.attributes.get('path', '')}",
            "path": str(node.attributes.get("path", "")),
            "language": str(node.attributes.get("language", "")),
            "module_name": str(node.attributes.get(
                "module_name", _module_name_for_path(
                    str(node.attributes.get("path", "")),
                    str(node.attributes.get("language", ""))))),
        } for node in module_nodes]
        with self.graph.store._db:
            self.graph.store._db.execute(
                "DELETE FROM graph_edges WHERE graph_kind=? AND relation='imports' "
                "AND (source_id LIKE ? OR source_id LIKE ?)",
                (self.graph.graph_kind, f"code:module:{repo_key}:%",
                 f"code:file:{repo_key}:%"))
        for node in module_nodes:
            attrs = node.attributes
            path = str(attrs.get("path", ""))
            language = str(attrs.get("language", ""))
            unresolved: list[dict[str, Any]] = []
            for item in attrs.get("imports_metadata", []):
                if not isinstance(item, dict) or not item.get("module"):
                    continue
                imp = ParsedImport(
                    module=str(item["module"]),
                    names=tuple(str(name) for name in item.get("names", [])),
                    alias=item.get("alias"),
                    line=int(item.get("line", 0)),
                    column=int(item.get("column", 0)),
                    kind=str(item.get("kind", "import")))
                target = _resolve_import_target(path, language, imp, records)
                if target is None:
                    unresolved.append({
                        "module": imp.module, "line": imp.line,
                        "column": imp.column, "kind": imp.kind})
                    continue
                self.graph.add_edge(
                    node.node_id, target["module_id"], "imports",
                    {"module": imp.module, "names": list(imp.names),
                     "alias": imp.alias, "line": imp.line,
                     "column": imp.column, "resolved_file": target["path"],
                     "resolved_module": target["module_name"]})
            if attrs.get("unresolved_imports", []) != unresolved:
                new_attrs = dict(attrs)
                new_attrs["unresolved_imports"] = unresolved
                self.graph.upsert_node(
                    node.node_id, "module", node.label, new_attrs,
                    source_revision=node.source_revision)
        with self.graph.store._db:
            self.graph.store._db.execute(
                "DELETE FROM graph_edges WHERE graph_kind=? AND relation='resolves_to' "
                "AND source_id LIKE ?",
                (self.graph.graph_kind, f"code:call:{repo_key}:%"))
        symbols = [node for node in self.graph.list_nodes()
                   if node.attributes.get("repository_root") == repo_root
                   and node.node_type in {"function", "method", "class"}]
        by_short: dict[str, list[str]] = {}
        by_qualified: dict[str, list[str]] = {}
        for symbol in symbols:
            name = str(symbol.attributes.get("name", symbol.label))
            qualified = str(symbol.attributes.get("qualified_name", symbol.label))
            by_short.setdefault(name, []).append(symbol.node_id)
            by_qualified.setdefault(qualified, []).append(symbol.node_id)
        for call in self.graph.list_nodes("callsite"):
            if call.attributes.get("repository_root") != repo_root:
                continue
            callee = str(call.attributes.get("callee", "")).strip()
            if not callee:
                continue
            short_name = callee.split(".")[-1]
            target: str | None = None
            resolution = ""
            qualified_matches = by_qualified.get(callee, [])
            if len(qualified_matches) == 1:
                target = qualified_matches[0]
                resolution = "qualified_unique"
            else:
                short_matches = by_short.get(short_name, [])
                if len(short_matches) == 1:
                    target = short_matches[0]
                    resolution = "unique_short_name"
            if target is not None:
                self.graph.add_edge(call.node_id, target, "resolves_to",
                                    {"resolution": resolution,
                                     "conservative": True})

    def derived_references(self, references: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Mark derived findings/evidence references stale after a re-index.

        Each reference may carry ``path`` or ``paths`` (repository-relative).
        A reference is stale when any referenced path changed, was removed, or
        is a dependent of a changed file. Unrelated references are not
        returned; callers decide how to quarantine or re-verify stale items.
        """
        invalidation = self.last_invalidation
        affected = set(invalidation.get("changed") or [])
        affected.update(invalidation.get("removed") or [])
        affected.update(invalidation.get("dependent_files") or [])
        for entry in self.invalidated.values():
            affected.update(entry.get("dependent_files") or [])
        stale: list[dict[str, Any]] = []
        for reference in references or []:
            if not isinstance(reference, dict):
                continue
            paths = reference.get("paths")
            if not paths:
                single = reference.get("path")
                paths = [single] if single else []
            hits = sorted({str(path) for path in paths if str(path) in affected})
            if not hits:
                continue
            stale.append({
                **reference,
                "stale": True,
                "reason": "code_changed_or_dependent",
                "affected_paths": hits,
            })
        return stale

    def index_repository(self, repository: str | Path) -> GitSnapshot:
        root = Path(repository).expanduser().resolve(strict=True)
        previous = self._existing_hashes(root)
        snapshot = self.git_adapter.snapshot(root, previous)
        self.invalidated = {}
        affected = list(snapshot.changed) + list(snapshot.removed)
        dependent_files: set[str] = set()
        dependent_nodes: set[str] = set()
        for relative in affected:
            files, nodes = self._collect_dependents(root, [relative])
            change = "removed" if relative in snapshot.removed else "changed"
            self.invalidated[relative] = {
                "change": change,
                "dependent_files": files,
                "dependent_nodes": nodes,
            }
            dependent_files.update(files)
            dependent_nodes.update(nodes)
        for relative in snapshot.removed:
            self._delete_file_nodes(root, relative)
        for relative in snapshot.changed:
            if language_for_path(relative) is not None:
                self.index_file(root, relative, snapshot.files[relative], snapshot.commit)
            else:
                self._delete_file_nodes(root, relative)
        for relative in affected:
            files, nodes = self._collect_dependents(
                root, [relative], match_names=True)
            entry = self.invalidated[relative]
            entry["dependent_files"] = sorted(
                set(entry["dependent_files"]) | set(files))
            entry["dependent_nodes"] = sorted(
                set(entry["dependent_nodes"]) | set(nodes))
            dependent_files.update(files)
            dependent_nodes.update(nodes)
        self._resolve_repository(root)
        for relative in sorted(dependent_files):
            if relative not in affected:
                self.invalidated[relative] = {
                    "change": "dependent",
                    "dependent_files": [],
                    "dependent_nodes": sorted(dependent_nodes),
                }
        self.last_invalidation = {
            "changed": list(snapshot.changed),
            "removed": list(snapshot.removed),
            "dependent_files": sorted(dependent_files),
            "dependent_nodes": sorted(dependent_nodes),
        }
        return snapshot
