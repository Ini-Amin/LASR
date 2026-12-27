from __future__ import annotations

import ast
import contextlib
import hashlib
import heapq
import os
import posixpath
import re
import subprocess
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


# ---------------------------------------------------------------------------
# Whitebox SAST Analyzers (stdlib-only, offline)
# ---------------------------------------------------------------------------

_SAST_SKIP_DIRS = frozenset({
    ".git", "node_modules", ".venv", "venv", "__pycache__",
    ".tox", ".mypy_cache", ".pytest_cache", "dist", "build",
    "vendor", "target",
})
_SAST_TEST_DIRS = frozenset({"tests", "test", "__tests__", "spec", "fixtures"})
_MUTATING_HTTP_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})

_PUBLIC_ROUTE_SEGMENTS = frozenset({
    "login", "signin", "sign-in", "sign_in",
    "logout", "signout", "sign-out", "sign_out",
    "register", "signup", "sign-up", "sign_up",
    "health", "healthz", "health-check", "health_check", "healthcheck",
    "live", "livez", "liveness",
    "ready", "readyz", "readiness",
    "ping", "pong", "metrics", "status", "version",
    "favicon.ico", "robots.txt", "sitemap.xml",
    "openapi.json", "swagger", "docs", "redoc",
    "forgot-password", "forgot_password", "reset-password", "reset_password",
    "verify-email", "verify_email",
})
_PUBLIC_ROUTE_PREFIXES = (
    "/.well-known/", "/public/", "/static/", "/assets/", "/oauth/",
    "/auth/login", "/auth/logout", "/auth/register", "/auth/signup",
    "/auth/callback", "/auth/token", "/auth/refresh",
)

_AUTH_MARKER_RE = re.compile(
    r"\b(?:"
    r"login_required|permission_required|permissions_required|jwt_required|"
    r"auth_required|require_auth|requires_auth|authenticated|is_authenticated|"
    r"isAuthenticated|authenticate|Authenticate|authentication|Authentication|"
    r"authMiddleware|AuthMiddleware|auth_middleware|"
    r"authGuard|AuthGuard|auth_guard|requireAuth|RequireAuth|requiresAuth|RequiresAuth|"
    r"withAuth|WithAuth|with_auth|ensureAuth|EnsureAuth|ensure_auth|"
    r"checkAuth|CheckAuth|check_auth|checkPermission|CheckPermission|"
    r"check_permission|has_permission|require_permission|requirePermission|RequirePermission|"
    r"require_admin|requireAdmin|RequireAdmin|admin_required|staff_member_required|"
    r"roles_required|role_required|require_role|requireRole|RequireRole|require_user|"
    r"requireUser|RequireUser|require_login|requireLogin|RequireLogin|"
    r"token_required|api_key_required|"
    r"verify_token|verifyToken|VerifyToken|verify_jwt|verifyJwt|verifyJWT|VerifyJWT|"
    r"verify_auth|verifyAuth|VerifyAuth|validate_token|validateToken|ValidateToken|"
    r"get_current_user|get_current_active_user|current_user|currentUser|getServerSession|"
    r"getSession|permission_classes|IsAuthenticated|IsAdminUser|"
    r"oauth2_scheme|http_bearer|api_key_header|passport\.authenticate|"
    r"protectRoute|UseGuards"
    r")\b"
)
_AUTH_SUFFIX_RE = re.compile(
    r"\b([A-Za-z_]\w*(?:Auth|AuthMiddleware|AuthGuard|Authentication|"
    r"Authorize|Permission|Permissions|_auth|_auth_required|_authenticated))\b"
)
_FASTAPI_DEP_RE = re.compile(
    r"\b(Depends|Security)\s*\(\s*([A-Za-z_][\w.]*)"
)
_FASTAPI_DEP_AUTH_HINT_RE = re.compile(
    r"(?:auth|user|admin|role|perm|token|jwt|session|key|login|bearer|oauth|guard)",
    re.I,
)
_INLINE_HTTP_401_RE = re.compile(
    r"\b(?:abort\s*\(\s*(?:401|403)\b|status_code\s*=\s*(?:401|403)\b|"
    r"StatusUnauthorized|StatusForbidden|status\s*\(\s*(?:401|403)\s*\))"
)


def _is_sast_test_path(rel_path: str) -> bool:
    posix = rel_path.replace("\\", "/")
    parts = posix.split("/")
    if any(part in _SAST_TEST_DIRS for part in parts[:-1]):
        return True
    name = parts[-1].lower()
    return (
        name.startswith("test_")
        or name.endswith(("_test.py", "_test.go", ".test.js", ".test.ts",
                          ".test.jsx", ".test.tsx", ".spec.js", ".spec.ts",
                          ".spec.jsx", ".spec.tsx"))
    )


def _strip_line_comment_preserving_strings(line: str) -> str:
    quote: str | None = None
    i = 0
    n = len(line)
    while i < n:
        ch = line[i]
        if quote:
            if ch == "\\":
                i += 2
                continue
            if ch == quote:
                quote = None
        else:
            if ch in "'\"`":
                quote = ch
            elif ch == "/" and i + 1 < n and line[i + 1] == "/":
                return line[:i]
        i += 1
    return line


def _join_route_path(prefix: str, path: str) -> str:
    p1 = (prefix or "").strip()
    p2 = (path or "").strip()
    if not p1:
        return p2 or "/"
    if not p2 or p2 == "/":
        return p1 if p1.startswith("/") else "/" + p1
    combined = "/" + "/".join(
        seg for seg in (*p1.strip("/").split("/"), *p2.strip("/").split("/"))
        if seg
    )
    return combined or "/"


def _is_public_route(method: str, path: str) -> bool:
    upper_method = (method or "GET").upper()
    if upper_method in {"OPTIONS", "HEAD"}:
        return True
    clean = (path or "").split("?", 1)[0].strip().lower()
    if clean in {"", "/"} and upper_method == "GET":
        return True
    for prefix in _PUBLIC_ROUTE_PREFIXES:
        if clean.startswith(prefix) or clean == prefix.rstrip("/"):
            return True
    segments = [seg for seg in clean.strip("/").split("/") if seg]
    if not segments:
        return upper_method == "GET"
    if segments[-1] in _PUBLIC_ROUTE_SEGMENTS:
        return True
    if segments[0] in {"health", "healthz", "metrics", "ping", "ready", "readyz"}:
        return True
    return False


def _extract_auth_markers(text: str, *, include_401: bool = False) -> list[str]:
    markers: list[str] = []
    seen: set[str] = set()

    def add(marker: str) -> None:
        item = marker.strip()
        if item and item not in seen:
            seen.add(item)
            markers.append(item)

    def _collect_dep(match: re.Match[str]) -> str:
        kind, target = match.groups()
        if (_AUTH_MARKER_RE.search(target)
                or _AUTH_SUFFIX_RE.search(target)
                or _FASTAPI_DEP_AUTH_HINT_RE.search(target)):
            add(f"{kind}({target})")
            return " " * len(match.group(0))
        return match.group(0)

    masked = _FASTAPI_DEP_RE.sub(_collect_dep, text)
    for match in _AUTH_MARKER_RE.finditer(masked):
        add(match.group(0))
    for match in _AUTH_SUFFIX_RE.finditer(masked):
        add(match.group(1))
    if include_401 and _INLINE_HTTP_401_RE.search(text):
        add("http_401_403_guard")
    return markers


def _balanced_call_slice(lines: list[str], start_idx: int, start_col: int,
                         *, max_lines: int = 25) -> tuple[str, int]:
    """Return balanced parentheses body starting at the opening '('."""
    chunks: list[str] = []
    depth = 0
    quote: str | None = None
    started = False
    limit = min(len(lines), start_idx + max_lines)
    for idx in range(start_idx, limit):
        line = lines[idx]
        col_start = start_col if idx == start_idx else 0
        pos = col_start
        while pos < len(line):
            ch = line[pos]
            if quote:
                chunks.append(ch)
                if ch == "\\":
                    if pos + 1 < len(line):
                        chunks.append(line[pos + 1])
                    pos += 2
                    continue
                if ch == quote:
                    quote = None
            else:
                if ch in "'\"`":
                    quote = ch
                    chunks.append(ch)
                elif ch == "(":
                    depth += 1
                    started = True
                    chunks.append(ch)
                elif ch == ")":
                    depth -= 1
                    chunks.append(ch)
                    if started and depth <= 0:
                        return "".join(chunks), idx + 1
                elif started:
                    chunks.append(ch)
            pos += 1
        if started:
            chunks.append("\n")
    return "".join(chunks), limit


def _split_top_level_args(inner: str) -> list[str]:
    """Split comma-separated call arguments respecting nesting and quotes."""
    args: list[str] = []
    buf: list[str] = []
    depth = 0
    quote: str | None = None
    i = 0
    n = len(inner)
    while i < n:
        ch = inner[i]
        if quote:
            buf.append(ch)
            if ch == "\\":
                if i + 1 < n:
                    buf.append(inner[i + 1])
                i += 2
                continue
            if ch == quote:
                quote = None
        else:
            if ch in "'\"`":
                quote = ch
                buf.append(ch)
            elif ch in "([{":
                depth += 1
                buf.append(ch)
            elif ch in ")]}":
                depth = max(0, depth - 1)
                buf.append(ch)
            elif ch == "," and depth == 0:
                piece = "".join(buf).strip()
                if piece:
                    args.append(piece)
                buf = []
                i += 1
                continue
            else:
                buf.append(ch)
        i += 1
    tail = "".join(buf).strip()
    if tail:
        args.append(tail)
    return args


def _strip_string_literal(expr: str) -> str | None:
    s = expr.strip()
    if len(s) >= 2 and s[0] == s[-1] and s[0] in ("'", '"', "`"):
        return s[1:-1]
    return None


def _extract_code_functions(source_text: str, language: str) -> list[dict[str, Any]]:
    """Extract function/method spans cleanly using stdlib AST or brace scan."""
    lines = source_text.splitlines()
    if language == "python":
        try:
            tree = ast.parse(source_text)
        except SyntaxError:
            tree = None
        if tree is not None:
            functions: list[dict[str, Any]] = []

            def visit(node: ast.AST, scopes: tuple[str, ...]) -> None:
                for child in ast.iter_child_nodes(node):
                    if isinstance(child, ast.ClassDef):
                        visit(child, (*scopes, child.name))
                    elif isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        dec_lines = [d.lineno for d in child.decorator_list]
                        header_start = min([*dec_lines, child.lineno])
                        end_line = child.end_lineno or child.lineno
                        qname = ".".join((*scopes, child.name))
                        functions.append({
                            "name": child.name,
                            "qualified_name": qname,
                            "header_start_line": header_start,
                            "start_line": child.lineno,
                            "end_line": end_line,
                            "text": "\n".join(lines[header_start - 1:end_line]),
                            "node": child,
                        })
                        visit(child, (*scopes, child.name))

            visit(tree, ())
            functions.sort(key=lambda item: (item["start_line"], item["qualified_name"]))
            return functions
        # Fallback for Python files with syntax errors
        owners = _infer_owners(lines, "python")
        grouped: dict[str, list[int]] = {}
        for line_no, owner in owners.items():
            if owner:
                grouped.setdefault(owner, []).append(line_no)
        out: list[dict[str, Any]] = []
        for owner, nums in grouped.items():
            s_line, e_line = min(nums), max(nums)
            out.append({
                "name": owner.split(".")[-1],
                "qualified_name": owner,
                "header_start_line": s_line,
                "start_line": s_line,
                "end_line": e_line,
                "text": "\n".join(lines[s_line - 1:e_line]),
            })
        return out

    if language in {"javascript", "typescript", "go"}:
        comment_free = [
            _strip_line_comment_preserving_strings(line)
            for line in _strip_block_comments(lines)
        ]
        if language == "go":
            header_re = re.compile(
                r"^\s*func\s+(?:\([^)]+\)\s*)?([A-Za-z_]\w*)\s*\(")
        else:
            header_re = re.compile(
                r"^\s*(?:export\s+(?:default\s+)?)?(?:async\s+)?function\s+"
                r"([A-Za-z_$][\w$]*)\s*\(|"
                r"^\s*(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*"
                r"(?:async\s*)?(?:function\b|\([^)]*\)\s*=>|[A-Za-z_$][\w$]*\s*=>)"
            )
        functions = []
        idx = 0
        total = len(lines)
        while idx < total:
            clean_line = comment_free[idx]
            match = header_re.match(clean_line)
            if not match:
                idx += 1
                continue
            name = next((grp for grp in match.groups() if grp), "")
            if not name:
                idx += 1
                continue
            start_line = idx + 1
            depth = 0
            saw_open = False
            end_idx = idx
            for scan in range(idx, total):
                line_scan = comment_free[scan]
                quote: str | None = None
                j = 0
                while j < len(line_scan):
                    ch = line_scan[j]
                    if quote:
                        if ch == "\\":
                            j += 2
                            continue
                        if ch == quote:
                            quote = None
                    else:
                        if ch in "'\"`":
                            quote = ch
                        elif ch == "{":
                            depth += 1
                            saw_open = True
                        elif ch == "}":
                            depth -= 1
                    j += 1
                end_idx = scan
                if saw_open and depth <= 0:
                    break
            end_line = end_idx + 1
            functions.append({
                "name": name,
                "qualified_name": name,
                "header_start_line": start_line,
                "start_line": start_line,
                "end_line": end_line,
                "text": "\n".join(lines[start_line - 1:end_line]),
            })
            idx = end_idx + 1
        return functions

    return []


@dataclass(frozen=True)
class _RouteRecord:
    file: str
    line: int
    method: str
    path: str
    router: str
    group_key: str
    auth_markers: tuple[str, ...]


def _extract_python_routes(rel_path: str, text: str) -> list[_RouteRecord]:
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return []
    lines = text.splitlines()
    router_prefixes: dict[str, str] = {}
    router_auth: dict[str, list[str]] = {}

    def add_router_auth(var_name: str, markers: list[str]) -> None:
        if not markers:
            return
        bucket = router_auth.setdefault(var_name, [])
        for marker in markers:
            if marker not in bucket:
                bucket.append(marker)

    # First pass: APIRouter/Blueprint definitions and before_request hooks.
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and len(node.targets) == 1:
            target = node.targets[0]
            if isinstance(target, ast.Name) and isinstance(node.value, ast.Call):
                callee_name = ""
                if isinstance(node.value.func, ast.Name):
                    callee_name = node.value.func.id
                elif isinstance(node.value.func, ast.Attribute):
                    callee_name = node.value.func.attr
                if callee_name in {"APIRouter", "Blueprint", "Router", "FastAPI"}:
                    for kw in node.value.keywords:
                        if kw.arg in {"prefix", "url_prefix"} and isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, str):
                            router_prefixes[target.id] = kw.value.value
                        elif kw.arg == "dependencies":
                            seg = ast.get_source_segment(text, kw.value) or ""
                            add_router_auth(target.id, _extract_auth_markers(seg))
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for dec in node.decorator_list:
                if isinstance(dec, ast.Attribute) and dec.attr == "before_request":
                    seg = "\n".join(lines[node.lineno - 1:min(node.end_lineno or node.lineno, node.lineno + 15)])
                    markers = _extract_auth_markers(seg, include_401=True)
                    if markers and isinstance(dec.value, ast.Name):
                        add_router_auth(dec.value.id, markers)

    routes: list[_RouteRecord] = []
    http_methods = {"get", "post", "put", "patch", "delete", "options", "head"}
    route_attrs = http_methods | {"route", "api_route"}

    def visit_fn(node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        other_dec_markers: list[str] = []
        route_decs: list[tuple[int, str, str, list[str], list[str]]] = []

        for dec in node.decorator_list:
            dec_src = ast.get_source_segment(text, dec) or ""
            is_route = False
            if isinstance(dec, ast.Call) and isinstance(dec.func, ast.Attribute):
                attr = dec.func.attr
                if attr in route_attrs:
                    router_var = ast.get_source_segment(text, dec.func.value) or "app"
                    raw_path = ""
                    if dec.args and isinstance(dec.args[0], ast.Constant) and isinstance(dec.args[0].value, str):
                        raw_path = dec.args[0].value
                    methods: list[str] = []
                    extra_markers: list[str] = []
                    for kw in dec.keywords:
                        if kw.arg == "path" and not raw_path and isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, str):
                            raw_path = kw.value.value
                        elif kw.arg == "methods" and isinstance(kw.value, (ast.List, ast.Tuple, ast.Set)):
                            for elt in kw.value.elts:
                                if isinstance(elt, ast.Constant) and isinstance(elt.value, str):
                                    methods.append(elt.value.upper())
                        elif kw.arg == "dependencies":
                            dep_src = ast.get_source_segment(text, kw.value) or ""
                            extra_markers.extend(_extract_auth_markers(dep_src))
                    if not methods:
                        methods = [attr.upper()] if attr in http_methods else ["GET"]
                    if raw_path:
                        is_route = True
                        route_decs.append((
                            dec.lineno, router_var, raw_path, methods, extra_markers
                        ))
            if not is_route and dec_src:
                other_dec_markers.extend(_extract_auth_markers(dec_src))

        if not route_decs:
            return

        sig_end = node.body[0].lineno - 1 if node.body else node.lineno
        sig_text = "\n".join(lines[node.lineno - 1:max(node.lineno, sig_end)])
        sig_markers = _extract_auth_markers(sig_text)

        body_start = node.body[0].lineno if node.body else node.lineno + 1
        body_end = min(node.end_lineno or body_start, body_start + 12)
        body_head = "\n".join(lines[body_start - 1:body_end])
        body_markers = _extract_auth_markers(body_head, include_401=True)

        for dec_line, router_var, raw_path, methods, dec_markers in route_decs:
            base_var = router_var.split(".")[0]
            prefix = router_prefixes.get(base_var, "")
            full_path = _join_route_path(prefix, raw_path)
            combined: list[str] = []
            for marker in (*router_auth.get(base_var, ()), *other_dec_markers,
                           *dec_markers, *sig_markers, *body_markers):
                if marker not in combined:
                    combined.append(marker)
            router_label = (
                f"{router_var} ({prefix})" if prefix else router_var
            )
            group_key = f"{rel_path}:{router_var}"
            for method in methods:
                routes.append(_RouteRecord(
                    file=rel_path,
                    line=dec_line,
                    method=method,
                    path=full_path,
                    router=router_label,
                    group_key=group_key,
                    auth_markers=tuple(combined),
                ))

    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            visit_fn(node)

    # Also inspect Django urlpatterns path()/re_path() registrations.
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        func_name = ""
        if isinstance(node.func, ast.Name):
            func_name = node.func.id
        elif isinstance(node.func, ast.Attribute):
            func_name = node.func.attr
        if func_name not in {"path", "re_path"} or len(node.args) < 2:
            continue
        if not (isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str)):
            continue
        route_str = "/" + node.args[0].value.lstrip("/")
        view_src = ast.get_source_segment(text, node.args[1]) or ""
        markers = _extract_auth_markers(view_src)
        routes.append(_RouteRecord(
            file=rel_path,
            line=node.lineno,
            method="ANY",
            path=route_str,
            router="urlpatterns",
            group_key=f"{rel_path}:urlpatterns",
            auth_markers=tuple(markers),
        ))
    return routes


def _extract_js_routes(rel_path: str, text: str, language: str) -> list[_RouteRecord]:
    lines = text.splitlines()
    clean_lines = [
        _strip_line_comment_preserving_strings(line)
        for line in _strip_block_comments(lines)
    ]
    funcs = {
        fn["name"]: fn["text"]
        for fn in _extract_code_functions(text, language)
    }

    # Detect Next.js App Router API files: .../api/.../route.{ts,js,tsx,jsx}
    posix_parts = rel_path.replace("\\", "/").split("/")
    stem = Path(posix_parts[-1]).stem.lower()
    if stem == "route" and ("api" in posix_parts or "app" in posix_parts):
        route_parts: list[str] = []
        if "app" in posix_parts:
            idx = posix_parts.index("app")
            route_parts = [
                part for part in posix_parts[idx + 1:-1]
                if not (part.startswith("(") and part.endswith(")"))
            ]
        elif "api" in posix_parts:
            idx = posix_parts.index("api")
            route_parts = posix_parts[idx:-1]
        route_path = "/" + "/".join(route_parts) if route_parts else "/"
        ns_parts = [p for p in route_parts[:2] if not p.startswith("[")]
        group_ns = "/" + "/".join(ns_parts) if ns_parts else "/"
        next_routes: list[_RouteRecord] = []
        next_fn_re = re.compile(
            r"^\s*export\s+(?:async\s+)?function\s+(GET|POST|PUT|PATCH|DELETE)\b|"
            r"^\s*export\s+const\s+(GET|POST|PUT|PATCH|DELETE)\s*="
        )
        for i, line in enumerate(clean_lines):
            m = next_fn_re.match(line)
            if not m:
                continue
            method = next(g for g in m.groups() if g)
            snippet = "\n".join(lines[i:min(len(lines), i + 20)])
            markers = _extract_auth_markers(snippet, include_401=True)
            next_routes.append(_RouteRecord(
                file=rel_path,
                line=i + 1,
                method=method.upper(),
                path=route_path,
                router=f"nextjs:{group_ns}",
                group_key=f"nextjs:{group_ns}",
                auth_markers=tuple(markers),
            ))
        return next_routes

    router_use_history: dict[str, list[tuple[int, list[str]]]] = {}
    mount_prefixes: dict[str, str] = {}
    mount_auth: dict[str, list[str]] = {}

    use_re = re.compile(r"\b([A-Za-z_$][\w$]*)\s*\.\s*(use|addHook)\s*\(")
    for i, line in enumerate(clean_lines):
        for match in use_re.finditer(line):
            var_name, method_name = match.groups()
            call_body, _ = _balanced_call_slice(clean_lines, i, match.end() - 1)
            inner = call_body.strip()
            if inner.startswith("(") and inner.endswith(")"):
                inner = inner[1:-1]
            args = _split_top_level_args(inner)
            if not args:
                continue
            if method_name == "addHook":
                hook_type = _strip_string_literal(args[0]) or ""
                if hook_type in {"onRequest", "preHandler", "preValidation"} and len(args) > 1:
                    markers = _extract_auth_markers(" ".join(args[1:]))
                    if markers:
                        router_use_history.setdefault(var_name, []).append((i + 1, markers))
                continue
            first_path = _strip_string_literal(args[0])
            if first_path is not None and len(args) >= 2:
                # Possible sub-router mount: app.use("/admin", requireAuth, adminRouter)
                last_arg = args[-1].strip()
                if re.match(r"^[A-Za-z_$][\w$]*$", last_arg):
                    mount_prefixes[last_arg] = first_path
                    mw_markers = _extract_auth_markers(" ".join(args[1:-1]))
                    if mw_markers:
                        mount_auth.setdefault(last_arg, []).extend(mw_markers)
                elif first_path in {"/", "*"}:
                    mw_markers = _extract_auth_markers(" ".join(args[1:]))
                    if mw_markers:
                        router_use_history.setdefault(var_name, []).append((i + 1, mw_markers))
            else:
                mw_markers = _extract_auth_markers(inner)
                if mw_markers:
                    router_use_history.setdefault(var_name, []).append((i + 1, mw_markers))

    route_re = re.compile(
        r"\b([A-Za-z_$][\w$]*)\s*\.\s*(get|post|put|patch|delete|all|del)\s*\("
    )
    routes: list[_RouteRecord] = []
    for i, line in enumerate(clean_lines):
        for match in route_re.finditer(line):
            router_var, raw_method = match.groups()
            call_body, end_line = _balanced_call_slice(clean_lines, i, match.end() - 1)
            inner = call_body.strip()
            if inner.startswith("(") and inner.endswith(")"):
                inner = inner[1:-1]
            args = _split_top_level_args(inner)
            if len(args) < 2:
                continue
            raw_path = _strip_string_literal(args[0])
            if not raw_path or not raw_path.startswith("/"):
                continue
            rest = args[1:]
            # Collect auth markers from middleware args & inline handler body.
            arg_markers = _extract_auth_markers(" , ".join(rest), include_401=True)
            handler_markers: list[str] = []
            last_arg = rest[-1].strip()
            if re.match(r"^[A-Za-z_$][\w$]*$", last_arg) and last_arg in funcs:
                handler_markers = _extract_auth_markers(funcs[last_arg], include_401=True)
            inherited: list[str] = []
            for use_line, mw_markers in router_use_history.get(router_var, ()):
                if use_line < i + 1:
                    inherited.extend(mw_markers)
            inherited.extend(mount_auth.get(router_var, ()))

            combined: list[str] = []
            for marker in (*inherited, *arg_markers, *handler_markers):
                if marker not in combined:
                    combined.append(marker)

            prefix = mount_prefixes.get(router_var, "")
            full_path = _join_route_path(prefix, raw_path)
            norm_method = "DELETE" if raw_method.lower() == "del" else raw_method.upper()
            router_label = f"{router_var} ({prefix})" if prefix else router_var
            routes.append(_RouteRecord(
                file=rel_path,
                line=i + 1,
                method=norm_method,
                path=full_path,
                router=router_label,
                group_key=f"{rel_path}:{router_var}",
                auth_markers=tuple(combined),
            ))
    return routes


def _extract_go_routes(rel_path: str, text: str) -> list[_RouteRecord]:
    lines = text.splitlines()
    clean_lines = [
        _strip_line_comment_preserving_strings(line)
        for line in _strip_block_comments(lines)
    ]
    funcs = {
        fn["name"]: fn["text"]
        for fn in _extract_code_functions(text, "go")
    }
    group_prefixes: dict[str, str] = {}
    group_use_history: dict[str, list[tuple[int, list[str]]]] = {}

    group_re = re.compile(
        r"^\s*([A-Za-z_]\w*)\s*:?=\s*([A-Za-z_]\w*)\s*\.\s*Group\s*\("
    )
    use_re = re.compile(r"\b([A-Za-z_]\w*)\s*\.\s*Use\s*\(")
    for i, line in enumerate(clean_lines):
        gm = group_re.match(line)
        if gm:
            child_var, parent_var = gm.groups()
            call_body, _ = _balanced_call_slice(clean_lines, i, line.find("(", gm.end() - 1))
            inner = call_body.strip()[1:-1] if call_body.strip().startswith("(") else call_body
            args = _split_top_level_args(inner)
            if args:
                grp_path = _strip_string_literal(args[0]) or ""
                parent_prefix = group_prefixes.get(parent_var, "")
                group_prefixes[child_var] = _join_route_path(parent_prefix, grp_path)
                mw = _extract_auth_markers(" , ".join(args[1:]))
                if mw:
                    group_use_history.setdefault(child_var, []).append((i + 1, mw))
        for um in use_re.finditer(line):
            var_name = um.group(1)
            call_body, _ = _balanced_call_slice(clean_lines, i, um.end() - 1)
            mw = _extract_auth_markers(call_body)
            if mw:
                group_use_history.setdefault(var_name, []).append((i + 1, mw))

    route_re = re.compile(
        r"\b([A-Za-z_]\w*)\s*\.\s*"
        r"(GET|POST|PUT|PATCH|DELETE|Get|Post|Put|Patch|Delete|HandleFunc|Handle)\s*\("
    )
    routes: list[_RouteRecord] = []
    for i, line in enumerate(clean_lines):
        for match in route_re.finditer(line):
            router_var, method_tok = match.groups()
            call_body, _ = _balanced_call_slice(clean_lines, i, match.end() - 1)
            inner = call_body.strip()
            if inner.startswith("(") and inner.endswith(")"):
                inner = inner[1:-1]
            args = _split_top_level_args(inner)
            if len(args) < 2:
                continue
            raw_path = _strip_string_literal(args[0])
            if not raw_path or not raw_path.startswith("/"):
                continue
            rest = args[1:]
            arg_markers = _extract_auth_markers(" , ".join(rest), include_401=True)
            handler_markers: list[str] = []
            handler_expr = rest[-1].strip()
            if re.match(r"^[A-Za-z_]\w*$", handler_expr) and handler_expr in funcs:
                handler_markers = _extract_auth_markers(funcs[handler_expr], include_401=True)
            inherited: list[str] = []
            for use_line, mw in group_use_history.get(router_var, ()):
                if use_line < i + 1:
                    inherited.extend(mw)
            combined: list[str] = []
            for marker in (*inherited, *arg_markers, *handler_markers):
                if marker not in combined:
                    combined.append(marker)
            prefix = group_prefixes.get(router_var, "")
            full_path = _join_route_path(prefix, raw_path)
            norm_method = "ANY" if method_tok in {"HandleFunc", "Handle"} else method_tok.upper()
            router_label = f"{router_var} ({prefix})" if prefix else router_var
            routes.append(_RouteRecord(
                file=rel_path,
                line=i + 1,
                method=norm_method,
                path=full_path,
                router=router_label,
                group_key=f"{rel_path}:{router_var}",
                auth_markers=tuple(combined),
            ))
    return routes


def _shares_resource_prefix(path: str, peer_paths: list[str]) -> bool:
    parts = [p for p in path.split("?")[0].strip("/").split("/") if p]
    if not parts:
        return False
    head = parts[0]
    for peer in peer_paths:
        peer_parts = [p for p in peer.split("?")[0].strip("/").split("/") if p]
        if not peer_parts:
            continue
        if len(parts) >= 2 and len(peer_parts) >= 2 and parts[:2] == peer_parts[:2]:
            return True
        if head == peer_parts[0] and head not in {"api", "v1", "v2"}:
            return True
    return False


def find_auth_middleware_outliers(
    repo_root: Path | str, *, max_files: int = 500,
) -> list[dict[str, Any]]:
    """Find routes missing auth decorators/middleware present on sibling routes.

    Scans Python (FastAPI/Flask/Django), JS/TS (Express/Fastify/Next.js), and
    Go (Gin/Echo/Chi/net-http) route definitions offline without external deps.
    """
    if max_files < 1:
        raise ValueError("max_files must be positive")
    try:
        root = Path(repo_root).expanduser().resolve(strict=True)
    except OSError as exc:
        raise ValueError(f"repo_root is not accessible: {repo_root}") from exc
    if not root.is_dir():
        raise ValueError("repo_root must be a directory")

    route_extensions = {
        ".py": "python",
        ".js": "javascript", ".mjs": "javascript", ".cjs": "javascript", ".jsx": "javascript",
        ".ts": "typescript", ".tsx": "typescript",
        ".go": "go",
    }
    routes: list[_RouteRecord] = []
    scanned = 0

    for dirpath, dirnames, filenames in os.walk(root, topdown=True, followlinks=False):
        dirnames[:] = sorted(
            name for name in dirnames
            if name not in _SAST_SKIP_DIRS and name not in _SAST_TEST_DIRS
            and not (Path(dirpath) / name).is_symlink()
        )
        for filename in sorted(filenames):
            if scanned >= max_files:
                break
            path = Path(dirpath) / filename
            if path.is_symlink():
                continue
            lang = route_extensions.get(path.suffix.lower())
            if lang is None:
                continue
            try:
                rel = path.relative_to(root).as_posix()
            except ValueError:
                continue
            if _is_sast_test_path(rel):
                continue
            try:
                if path.stat().st_size > 1_000_000:
                    continue
                text = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            scanned += 1
            if lang == "python":
                routes.extend(_extract_python_routes(rel, text))
            elif lang in {"javascript", "typescript"}:
                routes.extend(_extract_js_routes(rel, text, lang))
            elif lang == "go":
                routes.extend(_extract_go_routes(rel, text))
        if scanned >= max_files:
            break

    groups: dict[str, list[_RouteRecord]] = {}
    for route in routes:
        groups.setdefault(route.group_key, []).append(route)

    outliers: list[dict[str, Any]] = []
    for group_routes in groups.values():
        non_public = [
            r for r in group_routes if not _is_public_route(r.method, r.path)
        ]
        protected = [r for r in non_public if r.auth_markers]
        unprotected = [r for r in non_public if not r.auth_markers]
        if not protected or not unprotected:
            continue

        peer_markers = sorted({
            marker for r in protected for marker in r.auth_markers
        })
        protected_paths = [r.path for r in protected]

        for route in unprotected:
            shares_prefix = _shares_resource_prefix(route.path, protected_paths)
            is_mutating = route.method in _MUTATING_HTTP_METHODS
            if not (
                len(protected) >= 2
                or len(protected) >= len(unprotected)
                or is_mutating
                or shares_prefix
            ):
                continue
            high_conf = (
                (len(protected) >= 2 or len(protected) > len(unprotected))
                and (is_mutating or shares_prefix)
            )
            confidence = "high" if high_conf else "medium"
            outliers.append({
                "file": route.file,
                "line": route.line,
                "method": route.method,
                "path": route.path,
                "router": route.router,
                "peer_auth_markers": peer_markers,
                "confidence": confidence,
                "reason": (
                    f"{route.method} {route.path} on {route.router} omits auth "
                    f"decorator/middleware present on {len(protected)} sibling "
                    f"route(s): {', '.join(peer_markers[:4])}"
                ),
            })

    outliers.sort(key=lambda item: (item["file"], item["line"], item["method"], item["path"]))
    return outliers


_SAFE_GIT_REF_RE = re.compile(r"^[A-Za-z0-9_@][A-Za-z0-9_./@^~:-]{0,255}$")
_HUNK_HEADER_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@")

# (pattern, canonical_guard_name, category, related_sink_categories)
_PATCH_GUARD_RULES: tuple[tuple[re.Pattern[str], str, str, frozenset[str]], ...] = (
    (re.compile(r"\bhmac\.compare_digest\b"), "hmac.compare_digest", "constant_time", frozenset({"secret_compare"})),
    (re.compile(r"\bcompare_digest\b"), "compare_digest", "constant_time", frozenset({"secret_compare"})),
    (re.compile(r"\btimingSafeEqual\b"), "timingSafeEqual", "constant_time", frozenset({"secret_compare"})),
    (re.compile(r"\bConstantTimeCompare\b"), "ConstantTimeCompare", "constant_time", frozenset({"secret_compare"})),
    (re.compile(r"\bis_relative_to\b"), "is_relative_to", "path_traversal", frozenset({"file_read", "file_write", "path_join"})),
    (re.compile(r"\bcommonpath\b"), "commonpath", "path_traversal", frozenset({"file_read", "file_write", "path_join"})),
    (re.compile(r"\bstartswith\b"), "startswith", "path_traversal", frozenset({"file_read", "file_write", "path_join"})),
    (re.compile(r"\bstartsWith\b"), "startsWith", "path_traversal", frozenset({"file_read", "file_write", "path_join"})),
    (re.compile(r"\brealpath\b"), "realpath", "path_traversal", frozenset({"file_read", "file_write", "path_join"})),
    (re.compile(r"\babspath\b"), "abspath", "path_traversal", frozenset({"file_read", "file_write", "path_join"})),
    (re.compile(r"\bnormpath\b"), "normpath", "path_traversal", frozenset({"file_read", "file_write", "path_join"})),
    (re.compile(r"\b(?:Path|path)\.resolve\b|\.resolve\s*\("), "resolve", "path_traversal", frozenset({"file_read", "file_write", "path_join"})),
    (re.compile(r"\bfilepath\.(?:Clean|Rel)\b|\bpath\.Clean\b"), "filepath.Clean", "path_traversal", frozenset({"file_read", "file_write", "path_join"})),
    (re.compile(r"\bsecure_filename\b"), "secure_filename", "path_traversal", frozenset({"file_read", "file_write", "path_join"})),
    (re.compile(r"\bhtml\.escape\b|\bmarkupsafe\.escape\b"), "html.escape", "xss_sanitization", frozenset({"html_sink", "template_sink"})),
    (re.compile(r"\bDOMPurify\.sanitize\b|\bbleach\.clean\b"), "sanitize", "xss_sanitization", frozenset({"html_sink", "template_sink"})),
    (re.compile(r"\b(?:escapeHtml|escape_html|sanitize|sanitize_html|escape)\b"), "escape_or_sanitize", "xss_sanitization", frozenset({"html_sink", "template_sink"})),
    (re.compile(r"\bshlex\.(?:quote|split)\b"), "shlex.quote", "command_injection", frozenset({"cmd_exec"})),
    (re.compile(r"\bshell\s*=\s*False\b"), "shell=False", "command_injection", frozenset({"cmd_exec"})),
    (re.compile(r"\b(?:allowlist|allowed_hosts|is_safe_url|validate_url)\b"), "allowlist", "allowlist_ssrf", frozenset({"http_client", "url_open"})),
    (re.compile(r"\byaml\.safe_load\b|\bsafe_load\b|\bast\.literal_eval\b"), "safe_load", "deserialization", frozenset({"deserial_sink"})),
    (_AUTH_MARKER_RE, "auth_check", "auth", frozenset({"route_handler", "db_query", "file_read", "file_write", "cmd_exec"})),
)
_PATH_CONTAINMENT_GUARDS = frozenset({
    "is_relative_to", "commonpath", "startswith", "startsWith", "filepath.Clean", "secure_filename",
})

# (pattern, canonical_sink_name, category)
_PATCH_SINK_RULES: tuple[tuple[re.Pattern[str], str, str], ...] = (
    (re.compile(r"\bopen\s*\("), "open", "file_read"),
    (re.compile(r"\b(?:send_file|send_from_directory)\s*\("), "send_file", "file_read"),
    (re.compile(r"\bos\.path\.join\s*\("), "os.path.join", "path_join"),
    (re.compile(r"\bpath\.join\s*\("), "path.join", "path_join"),
    (re.compile(r"\b(?:os\.(?:remove|unlink|rename)|shutil\.\w+)\s*\("), "file_write", "file_write"),
    (re.compile(r"\bfs\.(?:readFile|readFileSync|createReadStream)\s*\("), "fs.readFile", "file_read"),
    (re.compile(r"\bfs\.(?:writeFile|writeFileSync|unlink|rm)\s*\("), "fs.writeFile", "file_write"),
    (re.compile(r"\b(?:os\.(?:Open|ReadFile)|http\.ServeFile)\s*\("), "os.ReadFile", "file_read"),
    (re.compile(r"\b(?:eval|exec)\s*\("), "eval_exec", "cmd_exec"),
    (re.compile(r"\b(?:os\.system|os\.popen|subprocess\.(?:run|call|Popen|check_output|check_call))\s*\("), "subprocess", "cmd_exec"),
    (re.compile(r"\bchild_process\.(?:exec|execSync|spawn|spawnSync)\s*\("), "child_process", "cmd_exec"),
    (re.compile(r"\bexec\.Command\s*\("), "exec.Command", "cmd_exec"),
    (re.compile(r"\.(?:execute|executemany|raw|query|Query|Exec)\s*\("), "db.execute", "db_query"),
    (re.compile(r"\brender_template_string\s*\("), "render_template_string", "template_sink"),
    (re.compile(r"\.(?:innerHTML|outerHTML)\b|\bdocument\.write\s*\(|\bdangerouslySetInnerHTML\b"), "innerHTML", "html_sink"),
    (re.compile(r"\b(?:pickle\.loads?|yaml\.load|marshal\.loads)\s*\("), "unsafe_deserialize", "deserial_sink"),
    (re.compile(r"\b(?:requests\.(?:get|post|put|delete|request)|urllib\.request\.urlopen|urlopen|httpx\.\w+|fetch|axios\.\w+|http\.(?:Get|Post))\s*\("), "http_client", "http_client"),
    (re.compile(r"\b(?:token|secret|signature|sig|hmac|digest|api_key|password)\s*(?:==|!=)"), "secret_compare", "secret_compare"),
    (re.compile(r"@(?:app|router|bp)\.(?:route|get|post|put|patch|delete)\s*\(|\b(?:app|router)\.(?:get|post|put|patch|delete)\s*\("), "route_handler", "route_handler"),
)


def _validate_git_ref(ref: str, label: str = "ref") -> str:
    value = str(ref or "").strip()
    if not value:
        raise ValueError(f"{label} must be non-empty")
    if value.startswith("-"):
        raise ValueError(
            f"invalid git {label} {value!r}: leading '-' is not allowed")
    if ".." in value or any(ch.isspace() or ord(ch) < 32 for ch in value):
        raise ValueError(f"invalid git {label} {value!r}")
    if not _SAFE_GIT_REF_RE.match(value):
        raise ValueError(f"invalid git {label} {value!r}")
    return value


def _run_offline_git(root: Path, *args: str) -> bytes:
    env = dict(os.environ)
    env.update({
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_COUNT": "0",
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_OPTIONAL_LOCKS": "0",
    })
    try:
        result = subprocess.run(
            ["git", "-c", "core.fsmonitor=false",
             "-c", "core.hooksPath=/dev/null",
             "-C", str(root), *args],
            check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            shell=False, env=env,
        )
    except (OSError, subprocess.CalledProcessError) as exc:
        detail = ""
        if isinstance(exc, subprocess.CalledProcessError) and exc.stderr:
            detail = ": " + exc.stderr.decode("utf-8", "replace").strip()
        raise ValueError(f"offline git command failed{detail}") from exc
    return result.stdout


def _extract_guards_from_text(text: str) -> dict[str, tuple[str, frozenset[str]]]:
    """Return ``{guard_token: (category, related_sink_categories)}``."""
    found: dict[str, tuple[str, frozenset[str]]] = {}
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith(("#", "//", "/*", "*")):
            continue
        covered_spans: list[tuple[int, int]] = []
        for pattern, canonical, category, related in _PATCH_GUARD_RULES:
            for match in pattern.finditer(line):
                span = (match.start(), match.end())
                if any(s <= span[0] and span[1] <= e for s, e in covered_spans):
                    continue
                covered_spans.append(span)
                token = (
                    match.group(0).strip()
                    if canonical in {"auth_check", "escape_or_sanitize"}
                    else canonical
                )
                found.setdefault(token, (category, related))
    return found


def _extract_sinks_from_text(text: str) -> tuple[set[str], set[str]]:
    """Return ``(sink_names, sink_categories)``."""
    sink_names: set[str] = set()
    sink_cats: set[str] = set()
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith(("#", "//", "/*", "*")):
            continue
        for pattern, name, category in _PATCH_SINK_RULES:
            if pattern.search(line):
                sink_names.add(name)
                sink_cats.add(category)
    return sink_names, sink_cats


def _parse_unified_diff(diff_text: str) -> dict[str, list[dict[str, Any]]]:
    """Parse ``git diff --unified=3`` output into per-file hunks."""
    files: dict[str, list[dict[str, Any]]] = {}
    current_file: str | None = None
    current_hunk: dict[str, Any] | None = None
    new_line = 0
    for line in diff_text.splitlines():
        if line.startswith("diff --git "):
            current_hunk = None
            current_file = None
            continue
        if line.startswith("+++ "):
            target = line[4:].strip()
            if target == "/dev/null":
                current_file = None
            elif target.startswith("b/"):
                current_file = target[2:]
            else:
                current_file = target
            continue
        if line.startswith("--- "):
            continue
        hunk_match = _HUNK_HEADER_RE.match(line)
        if hunk_match and current_file is not None:
            new_line = int(hunk_match.group(1))
            current_hunk = {
                "added": [],
                "removed": [],
            }
            files.setdefault(current_file, []).append(current_hunk)
            continue
        if current_hunk is None or current_file is None:
            continue
        if line.startswith("+"):
            current_hunk["added"].append((new_line, line[1:]))
            new_line += 1
        elif line.startswith("-"):
            current_hunk["removed"].append(line[1:])
        elif line.startswith(" "):
            new_line += 1
    return files


def _sibling_is_guarded(
    category: str, added_tokens: set[str], sib_guards: dict[str, tuple[str, frozenset[str]]],
) -> bool:
    sib_tokens = set(sib_guards)
    sib_categories = {cat for cat, _ in sib_guards.values()}
    if category == "path_traversal":
        if added_tokens & _PATH_CONTAINMENT_GUARDS:
            return bool(sib_tokens & _PATH_CONTAINMENT_GUARDS)
        return category in sib_categories
    if added_tokens & sib_tokens:
        return True
    return category in sib_categories


def find_patch_diff_siblings(
    repo_root: Path | str,
    *,
    base_ref: str = "HEAD~1",
    target_ref: str = "HEAD",
) -> dict[str, Any]:
    """Extract security guards added in a git diff and find unpatched siblings.

    Runs offline on local git repositories, strictly validates git refs against
    leading-dash flag injection, parses ``git diff --unified=3``, and inspects
    sibling functions in the same file/directory sharing matching dangerous sinks.
    """
    safe_base = _validate_git_ref(base_ref, "base_ref")
    safe_target = _validate_git_ref(target_ref, "target_ref")
    try:
        root = Path(repo_root).expanduser().resolve(strict=True)
    except OSError as exc:
        raise ValueError(f"repo_root is not accessible: {repo_root}") from exc
    if not root.is_dir():
        raise ValueError("repo_root must be a directory")

    _run_offline_git(root, "rev-parse", "--verify", f"{safe_base}^{{commit}}")
    _run_offline_git(root, "rev-parse", "--verify", f"{safe_target}^{{commit}}")

    diff_text = _run_offline_git(
        root, "diff", "--no-color", "--no-ext-diff", "--unified=3",
        safe_base, safe_target, "--",
    ).decode("utf-8", "replace")

    hunks_by_file = _parse_unified_diff(diff_text)
    file_cache: dict[str, tuple[str, list[dict[str, Any]]]] = {}

    def load_target_file(rel_path: str) -> tuple[str, list[dict[str, Any]]]:
        cached = file_cache.get(rel_path)
        if cached is not None:
            return cached
        lang = language_for_path(rel_path)
        if lang is None:
            file_cache[rel_path] = ("", [])
            return "", []
        try:
            content = _run_offline_git(
                root, "show", f"{safe_target}:{rel_path}",
            ).decode("utf-8", "replace")
        except ValueError:
            file_cache[rel_path] = ("", [])
            return "", []
        fns = _extract_code_functions(content, lang)
        file_cache[rel_path] = (content, fns)
        return content, fns

    # Identify patched functions and the newly added guards inside each.
    patched_records: list[dict[str, Any]] = []
    patched_fn_keys: set[tuple[str, str, int]] = set()

    for rel_path, hunks in sorted(hunks_by_file.items()):
        if language_for_path(rel_path) is None or _is_sast_test_path(rel_path):
            continue
        content, fns = load_target_file(rel_path)
        if not content:
            continue
        per_fn: dict[tuple[str, int], dict[str, Any]] = {}
        for hunk in hunks:
            removed_guards = _extract_guards_from_text("\n".join(hunk["removed"]))
            for line_no, added_line in hunk["added"]:
                added_guards = _extract_guards_from_text(added_line)
                new_guards = {
                    tok: meta for tok, meta in added_guards.items()
                    if tok not in removed_guards
                }
                if not new_guards:
                    continue
                owner = next(
                    (fn for fn in fns
                     if fn["header_start_line"] <= line_no <= fn["end_line"]),
                    None,
                )
                fn_name = owner["qualified_name"] if owner else "<module>"
                fn_line = owner["start_line"] if owner else line_no
                fn_text = owner["text"] if owner else added_line
                entry = per_fn.setdefault((fn_name, fn_line), {
                    "file": rel_path,
                    "function": fn_name,
                    "line": fn_line,
                    "text": fn_text,
                    "guards": {},
                })
                entry["guards"].update(new_guards)
                if owner is not None:
                    patched_fn_keys.add((rel_path, fn_name, fn_line))

        for entry in per_fn.values():
            sinks, sink_cats = _extract_sinks_from_text(entry["text"])
            categories = sorted({cat for cat, _ in entry["guards"].values()})
            patched_records.append({
                "file": entry["file"],
                "function": entry["function"],
                "line": entry["line"],
                "guards": entry["guards"],
                "tokens": sorted(entry["guards"]),
                "categories": categories,
                "sinks": sorted(sinks),
                "sink_categories": sink_cats,
            })

    # Discover candidate sibling files in each patched file's directory.
    dir_files_cache: dict[str, list[str]] = {}

    def dir_candidates(directory: str) -> list[str]:
        if directory in dir_files_cache:
            return dir_files_cache[directory]
        args = ["ls-tree", "-r", "--name-only", safe_target]
        if directory:
            args.extend(["--", directory])
        try:
            raw_list = _run_offline_git(root, *args).decode("utf-8", "replace")
        except ValueError:
            dir_files_cache[directory] = []
            return []
        candidates = [
            p for p in raw_list.splitlines()
            if p and language_for_path(p) is not None and not _is_sast_test_path(p)
        ][:100]
        dir_files_cache[directory] = candidates
        return candidates

    siblings: list[dict[str, Any]] = []
    seen_findings: set[tuple[str, str, int, str]] = set()

    for patched in patched_records:
        patched_file = patched["file"]
        patched_dir = posixpath.dirname(patched_file)
        candidate_files = sorted({patched_file, *dir_candidates(patched_dir)})
        patched_sinks = set(patched["sinks"])
        patched_sink_cats: set[str] = patched["sink_categories"]
        by_cat: dict[str, tuple[set[str], frozenset[str]]] = {}
        for tok, (cat, related) in patched["guards"].items():
            toks, rel_cats = by_cat.setdefault(cat, (set(), related))
            toks.add(tok)
            by_cat[cat] = (toks, rel_cats | related)

        for cand_file in candidate_files:
            _, cand_fns = load_target_file(cand_file)
            for sib in cand_fns:
                sib_key = (cand_file, sib["qualified_name"], sib["start_line"])
                if sib_key in patched_fn_keys:
                    continue
                sib_sinks, sib_sink_cats = _extract_sinks_from_text(sib["text"])
                if not sib_sinks:
                    continue
                shared_sinks = sorted(patched_sinks & sib_sinks)
                shared_cats = patched_sink_cats & sib_sink_cats
                related_cats = frozenset().union(
                    *(rel for _, rel in by_cat.values())
                )
                if not shared_sinks and not shared_cats:
                    if patched_sinks or not (sib_sink_cats & related_cats):
                        continue

                sib_guards = _extract_guards_from_text(sib["text"])
                missing_tokens: list[str] = []
                missing_cats: list[str] = []
                for cat, (cat_tokens, cat_related) in sorted(by_cat.items()):
                    # Only require a guard when the sibling's sinks intersect the
                    # patched function's sinks or that guard category's sinks.
                    if not (
                        (sib_sink_cats & cat_related)
                        or (sib_sink_cats & patched_sink_cats)
                    ):
                        continue
                    if not _sibling_is_guarded(cat, cat_tokens, sib_guards):
                        missing_cats.append(cat)
                        missing_tokens.extend(sorted(cat_tokens))

                if not missing_tokens:
                    continue

                dedup_key = (
                    cand_file, sib["qualified_name"], sib["start_line"],
                    ",".join(sorted(set(missing_tokens))),
                )
                if dedup_key in seen_findings:
                    continue
                seen_findings.add(dedup_key)

                matched_display = shared_sinks or sorted(sib_sinks)
                same_file = cand_file == patched_file
                confidence = (
                    "high"
                    if (shared_sinks and (same_file or len(shared_sinks) >= 2))
                    else "medium"
                )
                siblings.append({
                    "file": cand_file,
                    "function": sib["qualified_name"],
                    "line": sib["start_line"],
                    "patched_file": patched_file,
                    "patched_function": patched["function"],
                    "missing_guards": sorted(set(missing_tokens)),
                    "guard_categories": sorted(set(missing_cats)),
                    "shared_sinks": matched_display,
                    "confidence": confidence,
                    "reason": (
                        f"sibling function {sib['qualified_name']} in "
                        f"{cand_file}:{sib['start_line']} uses matching sink(s) "
                        f"({', '.join(matched_display[:4])}) without guard(s) added "
                        f"to {patched['function']} "
                        f"({', '.join(sorted(set(missing_tokens))[:4])})"
                    ),
                })

    siblings.sort(key=lambda item: (
        0 if item["confidence"] == "high" else 1,
        item["file"], item["line"], item["function"],
    ))
    guard_summary = [
        {
            "file": item["file"],
            "function": item["function"],
            "line": item["line"],
            "tokens": item["tokens"],
            "categories": item["categories"],
            "sinks": item["sinks"],
        }
        for item in patched_records
    ]
    return {
        "base_ref": safe_base,
        "target_ref": safe_target,
        "changed_files": sorted(hunks_by_file),
        "guards": guard_summary,
        "siblings": siblings,
        "count": len(siblings),
    }
