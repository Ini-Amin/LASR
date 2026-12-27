from __future__ import annotations

import contextlib
import hashlib
import posixpath
import heapq
import re
from dataclasses import dataclass, field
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
    name_aliases: dict[str, str] = field(default_factory=dict)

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
    by_start = sorted(symbols, key=lambda symbol: symbol.start_line)
    heap: list[tuple[int, int, str, int]] = []
    index = 0
    total = len(by_start)
    for number in range(1, len(lines) + 1):
        while index < total and by_start[index].start_line <= number:
            symbol = by_start[index]
            heapq.heappush(heap, (symbol.end_line - symbol.start_line,
                                   -symbol.start_line,
                                   symbol.qualified_name, symbol.end_line))
            index += 1
        while heap and heap[0][3] < number:
            heapq.heappop(heap)
        owners[number] = heap[0][2] if heap else None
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
            name_aliases: dict[str, str] = {}
            pieces = [piece.strip() for piece in body.split(",")
                      if piece.strip()]
            for item in pieces:
                alias_match = re.match(
                    r"([A-Za-z_]\w*|\*)\s+as\s+([A-Za-z_]\w*)$", item)
                if alias_match:
                    original, local = alias_match.groups()
                    names.append(original)
                    name_aliases[original] = local
                    if len(pieces) == 1:
                        alias = local
                elif re.match(r"^[A-Za-z_]\w*$|^\*$", item):
                    names.append(item)
            if names:
                imports.append(ParsedImport(
                    module=module, names=tuple(names), alias=alias,
                    line=line_number, column=len(indent) + 1, kind="from",
                    name_aliases=name_aliases))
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


def _clause_names(clause: str
                   ) -> tuple[tuple[str, ...], str | None, dict[str, str]]:
    names: list[str] = []
    alias: str | None = None
    aliases: dict[str, str] = {}
    if clause.strip() == "*":
        return ("*",), None, {}
    star = re.search(r"\*\s+as\s+([A-Za-z_$][\w$]*)", clause)
    if star:
        names.append("*")
        alias = star.group(1)
        aliases["*"] = alias
    brace = re.search(r"\{([^}]*)\}", clause)
    if brace:
        pieces = [piece.strip() for piece in brace.group(1).split(",")
                  if piece.strip()]
        for item in pieces:
            pair = re.match(
                r"([A-Za-z_$][\w$]*)\s+as\s+([A-Za-z_$][\w$]*)$", item)
            if pair:
                original, local = pair.groups()
                names.append(original)
                aliases[original] = local
                if alias is None and len(pieces) == 1:
                    alias = local
            elif re.match(r"^[A-Za-z_$][\w$]*$", item):
                names.append(item)
    if not brace and not star:
        default = re.match(r"^\s*([A-Za-z_$][\w$]*)", clause)
        if default:
            names.append(default.group(1))
    return tuple(names), alias, aliases

def _strip_block_comments(lines: list[str]) -> list[str]:
    """Blank C-style block comments while preserving line numbering."""
    output: list[str] = []
    in_block = False
    for line in lines:
        pieces: list[str] = []
        index = 0
        while index < len(line):
            if in_block:
                end = line.find("*/", index)
                if end == -1:
                    pieces.append(" " * (len(line) - index))
                    index = len(line)
                else:
                    pieces.append(" " * (end + 2 - index))
                    index = end + 2
                    in_block = False
                continue
            start = line.find("/*", index)
            if start == -1:
                pieces.append(line[index:])
                break
            pieces.append(line[index:start])
            end = line.find("*/", start + 2)
            if end == -1:
                pieces.append(" " * (len(line) - start))
                index = len(line)
                in_block = True
            else:
                pieces.append(" " * (end + 2 - start))
                index = end + 2
        output.append("".join(pieces))
    return output


def _statement_complete(text: str) -> bool:
    """True when quotes and brackets balance (so no continuation is needed)."""
    depth = 0
    quote: str | None = None
    index = 0
    while index < len(text):
        char = text[index]
        if quote:
            if char == "\\":
                index += 2
                continue
            if char == quote:
                quote = None
        elif char in "'\"`":
            quote = char
        elif char in "{[(":
            depth += 1
        elif char in "}])":
            depth -= 1
        index += 1
    return quote is None and depth <= 0


def _line_imports_javascript(lines: list[str]) -> list[ParsedImport]:
    imports: list[ParsedImport] = []
    from_re = re.compile(
        r"^(\s*)import\s+(?!\()(.+?)\s+from\s+['\"]([^'\"]+)['\"]",
        re.S)
    side_effect_re = re.compile(r"^(\s*)import\s+['\"]([^'\"]+)['\"]")
    reexport_re = re.compile(
        r"^(\s*)export\s+(.+?)\s+from\s+['\"]([^'\"]+)['\"]", re.S)
    require_re = re.compile(
        r"^\s*(?:(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*)?"
        r"require\s*\(\s*['\"]([^'\"]+)['\"]\s*\)", re.S)
    dynamic_re = re.compile(r"import\s*\(\s*['\"]([^'\"]+)['\"]\s*\)", re.S)
    index = 0
    while index < len(lines):
        start = index + 1
        line = lines[index]
        stripped = line.strip()
        index += 1
        if not stripped or stripped.startswith(("//", "*")):
            continue
        if re.match(r"^\s*(?:import|export)\b", line) or "require" in line \
                or "import(" in line:
            # Join multi-line clauses (``import {\n a,\n b,\n} from 'x'``).
            joined = 0
            while not _statement_complete(line) and index < len(lines) \
                    and joined < 40:
                line += " " + lines[index].strip()
                index += 1
                joined += 1
        match = from_re.match(line)
        if match:
            indent, clause, module = match.groups()
            names, alias, aliases = _clause_names(clause)
            imports.append(ParsedImport(
                module=module, names=names, alias=alias, line=start,
                column=len(indent) + 1, kind="import", name_aliases=aliases))
            continue
        match = reexport_re.match(line)
        if match:
            indent, clause, module = match.groups()
            names, alias, aliases = _clause_names(clause)
            imports.append(ParsedImport(
                module=module, names=names, alias=alias, line=start,
                column=len(indent) + 1, kind="reexport",
                name_aliases=aliases))
            continue
        match = side_effect_re.match(line)
        if match:
            indent, module = match.groups()
            imports.append(ParsedImport(
                module=module, line=start, column=len(indent) + 1,
                kind="import"))
            continue
        match = require_re.search(line)
        if match:
            alias, module = match.groups()
            imports.append(ParsedImport(
                module=module, alias=alias, line=start,
                column=match.start() + 1, kind="require"))
            continue
        match = dynamic_re.search(line)
        if match:
            imports.append(ParsedImport(
                module=match.group(1), line=start, column=match.start() + 1,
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
        if re.match(r"^\s*import\s*\(\s*(?://.*)?$", line):
            in_block = True
    return imports


def _line_imports_rust(lines: list[str]) -> list[ParsedImport]:
    imports: list[ParsedImport] = []
    use_re = re.compile(r"^(\s*)(?:pub\s+)?use\s+([^;]+);", re.S)
    index = 0
    while index < len(lines):
        start = index + 1
        line = lines[index]
        stripped = line.strip()
        index += 1
        if not stripped or stripped.startswith("//"):
            continue
        if re.match(r"^\s*(?:pub\s+)?use\b", line):
            # ``use foo::{\n a,\n b,\n};`` spans several physical lines.
            while ";" not in line and index < len(lines):
                line += " " + lines[index].strip()
                index += 1
        match = use_re.match(line)
        if not match:
            continue
        number = start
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
        r"^(\s*)import\s+(?:static\s+)?([\w.\s]+?(?:\.\*)?)\s*;", re.S)
    index = 0
    while index < len(lines):
        start = index + 1
        line = lines[index]
        stripped = line.strip()
        index += 1
        if not stripped or stripped.startswith(("//", "*")):
            continue
        if re.match(r"^\s*import\b", line):
            while ";" not in line and index < len(lines):
                line += " " + lines[index].strip()
                index += 1
        match = pattern.match(line)
        if not match:
            continue
        number = start
        indent, module = match.groups()
        module = "".join(module.split())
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
    if language in {"javascript", "typescript", "go", "rust", "java", "c", "cpp"}:
        lines = _strip_block_comments(lines)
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
        language_object = Language(self._language_capability(module, language))
        try:
            parser = Parser(language_object)
        except TypeError:
            parser = Parser()
            parser.language = language_object
        self._parsers[language] = parser
        return parser

    @staticmethod
    def _language_capability(module: Any, language: str) -> Any:
        """Return a tree-sitter ``Language`` across package API variants.

        ``tree_sitter_typescript`` exposes ``language_typescript()`` and
        ``language_tsx()`` instead of a generic ``language()``; older packages
        expose ``language()`` or a pre-built ``language`` attribute.
        """
        factory = getattr(module, "language", None)
        if callable(factory):
            try:
                return factory()
            except TypeError:
                pass
        candidates = [f"language_{language}"]
        if language == "typescript":
            candidates.append("language_tsx")
        for attribute in candidates:
            candidate = getattr(module, attribute, None)
            if callable(candidate):
                return candidate()
        if factory is not None and not callable(factory):
            return factory
        raise RuntimeError(
            f"{LANGUAGE_MODULES.get(language, language)} exposes no language "
            f"capability for {language}")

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
        for field_name in ("declarator", "name", "function", "type"):
            child = node.child_by_field_name(field_name)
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
                for field_name in ("name", "left"):
                    candidate = parent.child_by_field_name(field_name)
                    if candidate is not None:
                        return self._text(source, candidate).strip()
        declarator = node.child_by_field_name("declarator")
        if declarator is not None:
            return self._identifier(source, declarator)
        return None

    def _call_name(self, source: bytes, node: Any) -> str | None:
        # JS/TS ``new Foo()`` and Java ``new Foo()`` keep the constructor form.
        if node.type == "new_expression":
            constructor = node.child_by_field_name("constructor")
            if constructor is not None:
                return "new " + self._text(source, constructor).strip()
        if node.type == "object_creation_expression":
            type_node = node.child_by_field_name("type")
            if type_node is not None:
                return "new " + self._text(source, type_node).strip()
        # Java method_invocation carries receiver and name as separate fields.
        receiver = node.child_by_field_name("object")
        name_node = node.child_by_field_name("name")
        if receiver is not None and name_node is not None:
            return (f"{self._text(source, receiver).strip()}."
                    f"{self._text(source, name_node).strip()}")
        for field_name in ("function", "name", "method"):
            child = node.child_by_field_name(field_name)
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


_CONSTRUCTOR_CALL_RE = re.compile(
    r"^([A-Za-z_]\w*)\(\)\.(.+)$")


class _SemanticResolver:
    """Conservative import and receiver-aware call resolution for one repo.

    Only resolves what the import bindings and receiver owner make
    unambiguous. Candidate ambiguity and unknown receivers are reported to
    the caller instead of guessing a globally unique short name.
    """

    def __init__(self, records: list[dict[str, Any]],
                 break_symbols: list[dict[str, Any]]):
        self.records = records
        self.by_path = {record["path"]: record for record in records}
        self.modules_by_name: dict[tuple[str, str], list[dict[str, Any]]] = {}
        for record in records:
            self.modules_by_name.setdefault(
                (record["language"], record["module_name"]), []).append(record)
        self.symbols: dict[str, dict[str, dict[str, Any]]] = {}
        self.short_names: dict[str, list[dict[str, Any]]] = {}
        for item in break_symbols:
            path = item["path"]
            qualified = item["qualified_name"]
            self.symbols.setdefault(path, {})[qualified] = item
            self.short_names.setdefault(item["name"], []).append(item)
        self._imports: dict[str, tuple[ParsedImport, ...]] = {}

    def _record(self, path: str) -> dict[str, Any] | None:
        return self.by_path.get(path)

    def _imports_for(self, record: dict[str, Any]) -> tuple[ParsedImport, ...]:
        path = record["path"]
        cached = self._imports.get(path)
        if cached is not None:
            return cached
        parsed: list[ParsedImport] = []
        for item in record.get("imports_metadata", []):
            if not isinstance(item, dict) or not item.get("module"):
                continue
            parsed.append(ParsedImport(
                module=str(item["module"]),
                names=tuple(str(name) for name in item.get("names", [])),
                alias=item.get("alias"),
                line=int(item.get("line", 0)),
                column=int(item.get("column", 0)),
                kind=str(item.get("kind", "import")),
                name_aliases={str(k): str(v) for k, v in
                              (item.get("name_aliases") or {}).items()}))
        self._imports[path] = tuple(parsed)
        return self._imports[path]

    def _target(self, record: dict[str, Any],
                imp: ParsedImport) -> dict[str, Any] | None:
        return _resolve_import_target(
            record["path"], record["language"], imp, self.records)

    def _module_by_name(self, language: str, name: str
                        ) -> dict[str, Any] | None:
        matches = self.modules_by_name.get((language, name), [])
        distinct = {item["module_id"]: item for item in matches}
        if len(distinct) == 1:
            return next(iter(distinct.values()))
        return None

    @staticmethod
    def _symbol_result(record: dict[str, Any],
                       item: dict[str, Any]) -> dict[str, Any]:
        return {"kind": "symbol", "path": item["path"],
                "qualified_name": item["qualified_name"],
                "node_id": item["node_id"],
                "symbol_kind": item.get("kind", ""),
                "record": record}

    @staticmethod
    def _module_result(record: dict[str, Any]) -> dict[str, Any]:
        return {"kind": "module", "path": record["path"], "record": record}

    def _symbol_in_path(self, path: str, qualified: str
                        ) -> dict[str, Any] | None:
        item = self.symbols.get(path, {}).get(qualified)
        if item is None:
            return None
        record = self._record(path)
        if record is None:
            return None
        return self._symbol_result(record, item)

    def _resolve_exported(self, record: dict[str, Any], name: str,
                          depth: int = 0,
                          visited: set[tuple[str, str]] | None = None
                          ) -> dict[str, Any] | None:
        if depth > 8 or not name:
            return None
        key = (record["path"], name)
        seen = set() if visited is None else visited
        if key in seen:
            return None
        seen.add(key)
        direct = self._symbol_in_path(record["path"], name)
        if direct is not None:
            return direct
        language = record["language"]
        for imp in self._imports_for(record):
            if imp.kind in {"import", "require"} and not imp.names:
                if language == "python":
                    local = imp.alias or imp.module.split(".")[0]
                else:
                    local = imp.alias or ""
                if not local or local != name:
                    continue
                target = self._target(record, imp)
                if target is None:
                    continue
                if language == "python" and imp.alias is None \
                        and "." in imp.module:
                    root = self._module_by_name(
                        language, imp.module.split(".")[0])
                    if root is not None:
                        return self._module_result(root)
                return self._module_result(target)
            for original in imp.names:
                if original == "*":
                    target = self._target(record, imp)
                    if target is None:
                        continue
                    if imp.kind in {"reexport", "from"}:
                        found = self._resolve_exported(
                            target, name, depth + 1, seen)
                        if found is not None:
                            return found
                    if imp.alias and imp.alias == name and imp.kind in {
                            "import", "require"}:
                        return self._module_result(target)
                    continue
                local = imp.name_aliases.get(original, original)
                if len(imp.names) == 1 and imp.alias and \
                        original not in imp.name_aliases:
                    local = imp.alias
                if imp.kind == "reexport":
                    if local != name:
                        continue
                    target = self._target(record, imp)
                    if target is not None:
                        found = self._resolve_exported(
                            target, original, depth + 1, seen)
                        if found is not None:
                            return found
                    continue
                if local != name:
                    continue
                target = self._target(record, imp)
                if target is None:
                    continue
                found = self._resolve_exported(
                    target, original, depth + 1, seen)
                if found is not None:
                    return found
                if imp.kind == "from" or language == "python":
                    submodule = self._module_by_name(
                        language, f"{target['module_name']}.{original}")
                    if submodule is not None:
                        return self._module_result(submodule)
        return None

    def _resolve_local(self, record: dict[str, Any],
                       name: str) -> dict[str, Any] | None:
        direct = self._symbol_in_path(record["path"], name)
        if direct is not None:
            return direct
        return self._resolve_exported(record, name)

    def _method_in_class(self, class_result: dict[str, Any],
                         rest: tuple[str, ...]) -> dict[str, Any] | None:
        if not rest:
            return None
        qualified = f"{class_result['qualified_name']}.{'.'.join(rest)}"
        return self._symbol_in_path(class_result["path"], qualified)

    def _resolve_attr_path(self, record: dict[str, Any],
                           parts: tuple[str, ...]) -> dict[str, Any] | None:
        if not parts:
            return None
        base = self._resolve_local(record, parts[0])
        if base is None:
            return None
        if len(parts) == 1:
            return base
        if base["kind"] == "symbol":
            if base.get("symbol_kind") == "class":
                return self._method_in_class(base, parts[1:])
            return None
        return self._resolve_attr_path(base["record"], parts[1:])

    def _symbol_language(self, item: dict[str, Any]) -> str:
        record = self.by_path.get(str(item.get("path") or ""))
        return str(record.get("language") or "") if record else ""

    def _resolve_global_bare(self, name: str, language: str = ""
                             ) -> dict[str, Any]:
        # A bare name must never resolve into a symbol from another language:
        # Python ``run()`` and Go ``run()`` are unrelated definitions.
        qualified = [item for table in self.symbols.values()
                     for key, item in table.items() if key == name
                     and (not language
                          or self._symbol_language(item) == language)]
        if len(qualified) == 1:
            return {"status": "resolved", "resolution": "qualified_unique",
                    "target": qualified[0], "candidates": []}
        if len(qualified) > 1:
            return {"status": "ambiguous", "resolution": "ambiguous",
                    "target": None, "candidates": [
                        item["node_id"] for item in qualified[:8]],
                    "reason": "multiple_qualified_candidates"}
        short = [item for item in self.short_names.get(name, [])
                 if not language or self._symbol_language(item) == language]
        distinct = {item["node_id"]: item for item in short}
        if len(distinct) == 1:
            item = next(iter(distinct.values()))
            return {"status": "resolved", "resolution": "unique_short_name",
                    "target": item, "candidates": []}
        if len(distinct) > 1:
            return {"status": "ambiguous", "resolution": "ambiguous",
                    "target": None,
                    "candidates": [item["node_id"]
                                   for item in list(distinct.values())[:8]],
                    "reason": "multiple_same_name_symbols"}
        return {"status": "unresolved", "resolution": "unresolved",
                "target": None, "candidates": [],
                "reason": "no_matching_symbol"}

    def _resolve_dotted(self, record: dict[str, Any],
                        parts: list[str]) -> dict[str, Any]:
        base = self._resolve_local(record, parts[0])
        local_symbol = self._symbol_in_path(record["path"], parts[0])
        if base is not None:
            if base["kind"] == "symbol":
                if len(parts) == 1:
                    resolution = ("local_symbol" if local_symbol is not None
                                  else "imported_symbol")
                    return {"status": "resolved", "resolution": resolution,
                            "target": base, "candidates": []}
                if base.get("symbol_kind") == "class":
                    method = self._method_in_class(base, tuple(parts[1:]))
                    if method is not None:
                        resolution = ("local_class_method"
                                      if local_symbol is not None
                                      else "imported_class_method")
                        return {"status": "resolved", "resolution": resolution,
                                "target": method, "candidates": []}
                    return {"status": "unresolved",
                            "resolution": "unresolved", "target": None,
                            "candidates": [], "reason": "method_not_found"}
                return {"status": "unresolved", "resolution": "unresolved",
                        "target": None, "candidates": [],
                        "reason": "receiver_not_a_class"}
            if base["kind"] == "module":
                found = self._resolve_attr_path(base["record"], tuple(parts[1:]))
                if found is not None and found["kind"] == "symbol":
                    return {"status": "resolved",
                            "resolution": "imported_module_symbol",
                            "target": found, "candidates": []}
                return {"status": "unresolved", "resolution": "unresolved",
                        "target": None, "candidates": [],
                        "reason": "module_attribute_not_found"}
        for imp in self._imports_for(record):
            if imp.kind not in {"import", "require"}:
                continue
            prefix: tuple[str, ...]
            if imp.alias:
                prefix = (imp.alias,)
            elif record["language"] == "python" and imp.kind == "import":
                prefix = tuple(imp.module.split("."))
            else:
                continue
            if len(parts) <= len(prefix) or \
                    tuple(parts[:len(prefix)]) != prefix:
                continue
            target = self._target(record, imp)
            if target is None:
                continue
            found = self._resolve_attr_path(target, tuple(parts[len(prefix):]))
            if found is not None and found["kind"] == "symbol":
                return {"status": "resolved",
                        "resolution": "imported_module_symbol",
                        "target": found, "candidates": []}
        language = str(record.get("language") or "")
        qualified = [item for table in self.symbols.values()
                     for key, item in table.items()
                     if key == ".".join(parts)
                     and (not language
                          or self._symbol_language(item) == language)]
        if len(qualified) == 1:
            return {"status": "resolved", "resolution": "qualified_unique",
                    "target": qualified[0], "candidates": []}
        if len(qualified) > 1:
            return {"status": "ambiguous", "resolution": "ambiguous",
                    "target": None,
                    "candidates": [item["node_id"] for item in qualified[:8]],
                    "reason": "multiple_qualified_candidates"}
        return {"status": "unresolved", "resolution": "unresolved",
                "target": None, "candidates": [],
                "reason": "unknown_receiver"}

    def resolve_call(self, attrs: dict[str, Any]) -> dict[str, Any]:
        callee = str(attrs.get("callee") or "").strip()
        path = str(attrs.get("path") or "")
        record = self._record(path)
        if record is None or not callee:
            return {"status": "unresolved", "resolution": "unresolved",
                    "target": None, "candidates": [],
                    "reason": "missing_callsite_context"}
        owner = str(attrs.get("owner_qualified_name") or "")
        constructor = _CONSTRUCTOR_CALL_RE.match(callee)
        if constructor:
            class_name, rest = constructor.groups()
            base = self._resolve_local(record, class_name)
            if base is not None and base["kind"] == "symbol" \
                    and base.get("symbol_kind") == "class":
                target = self._method_in_class(base, tuple(rest.split(".")))
                if target is not None:
                    return {"status": "resolved",
                            "resolution": "constructor_class_method",
                            "target": target, "candidates": []}
                return {"status": "unresolved", "resolution": "unresolved",
                        "target": None, "candidates": [],
                        "reason": "constructor_method_not_found"}
            return {"status": "unresolved", "resolution": "unresolved",
                    "target": None, "candidates": [],
                    "reason": "constructor_receiver_unknown"}
        parts = [part for part in callee.split(".") if part]
        if not parts:
            return {"status": "unresolved", "resolution": "unresolved",
                    "target": None, "candidates": [],
                    "reason": "empty_callee"}
        if parts[0] in {"self", "cls"}:
            if "." in owner and len(parts) > 1:
                class_qualified = owner.rsplit(".", 1)[0]
                target = self._symbol_in_path(
                    path, f"{class_qualified}.{'.'.join(parts[1:])}")
                if target is not None:
                    return {"status": "resolved",
                            "resolution": ("self_method" if parts[0] == "self"
                                           else "cls_method"),
                            "target": target, "candidates": []}
            return {"status": "unresolved", "resolution": "unresolved",
                    "target": None, "candidates": [],
                    "reason": "self_receiver_owner_unknown"}
        if len(parts) == 1:
            local_symbol = self._symbol_in_path(path, parts[0])
            if local_symbol is not None:
                return {"status": "resolved", "resolution": "local_symbol",
                        "target": local_symbol, "candidates": []}
            imported = self._resolve_exported(record, parts[0])
            if imported is not None and imported["kind"] == "symbol":
                return {"status": "resolved", "resolution": "imported_symbol",
                        "target": imported, "candidates": []}
            if imported is not None:
                return {"status": "unresolved", "resolution": "unresolved",
                        "target": None, "candidates": [],
                        "reason": "module_not_callable"}
            return self._resolve_global_bare(parts[0], record["language"])
        return self._resolve_dotted(record, parts)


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
    # Authoritative revision is the current file node, so a symbol left behind
    # by an older index still reports as stale against the live file.
    file_revisions: dict[tuple[str, str], str] = {}
    for file_node in graph.list_nodes("file"):
        file_attrs = file_node.attributes
        file_revisions[(str(file_attrs.get("repository_root") or ""),
                        str(file_attrs.get("path") or ""))] = \
            str(file_node.source_revision or "")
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
            current_revision=file_revisions.get(
                (str(attrs.get("repository_root") or ""),
                 str(location or "")), node.source_revision),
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
             "kind": imp.kind,
             "name_aliases": dict(imp.name_aliases)}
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
                 "callee": call.callee, "line": call.line, "column": call.column,
                 "owner_qualified_name": call.owner_qualified_name},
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

    def _delete_edges(self, sql: str, params: tuple[Any, ...]) -> None:
        """Delete projected edges under the store lock, never raw unlocked SQL."""
        store = self.graph.store
        lock = getattr(store, "_lock", None)
        guard = lock if lock is not None else contextlib.nullcontext()
        with guard:
            with store._db:
                store._db.execute(sql, params)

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
            "imports_metadata": list(
                node.attributes.get("imports_metadata", []) or []),
        } for node in module_nodes]
        self._delete_edges(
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
                    kind=str(item.get("kind", "import")),
                    name_aliases={str(k): str(v) for k, v in
                                  (item.get("name_aliases") or {}).items()})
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
        self._delete_edges(
            "DELETE FROM graph_edges WHERE graph_kind=? AND relation='resolves_to' "
            "AND source_id LIKE ?",
            (self.graph.graph_kind, f"code:call:{repo_key}:%"))
        symbol_records = [
            {"node_id": node.node_id,
             "path": str(node.attributes.get("path", "")),
             "qualified_name": str(node.attributes.get(
                 "qualified_name", node.label)),
             "name": str(node.attributes.get("name", node.label)),
             "kind": node.node_type}
            for node in self.graph.list_nodes()
            if node.attributes.get("repository_root") == repo_root
            and node.node_type in {"function", "method", "class"}]
        resolver = _SemanticResolver(records, symbol_records)
        for call in self.graph.list_nodes("callsite"):
            if call.attributes.get("repository_root") != repo_root:
                continue
            outcome = resolver.resolve_call(call.attributes)
            target = outcome.get("target")
            status = str(outcome.get("status") or "unresolved")
            new_attrs = dict(call.attributes)
            new_attrs["resolution_status"] = status
            new_attrs["resolution"] = str(
                outcome.get("resolution") or status)
            new_attrs["resolution_candidates"] = list(
                outcome.get("candidates") or [])
            new_attrs["resolution_reason"] = str(
                outcome.get("reason") or "")
            if status == "resolved" and isinstance(target, dict):
                self.graph.add_edge(
                    call.node_id, str(target["node_id"]), "resolves_to",
                    {"resolution": new_attrs["resolution"],
                     "conservative": True})
            if any(call.attributes.get(key) != value for key, value in
                   (("resolution_status", new_attrs["resolution_status"]),
                    ("resolution", new_attrs["resolution"]),
                    ("resolution_candidates",
                     new_attrs["resolution_candidates"]),
                    ("resolution_reason", new_attrs["resolution_reason"]))):
                self.graph.upsert_node(
                    call.node_id, "callsite", call.label, new_attrs,
                    source_revision=call.source_revision)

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
