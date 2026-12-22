"""Hermetic tests for multi-language CodeGraph dispatch and fallbacks."""
from __future__ import annotations

import subprocess

from lasr.codegraph import (CodeGraphIndexer, CodeGraphProjection,
                            ParsedCall, ParsedPythonFile, ParsedSymbol,
                            TreeSitterMultiParser, TreeSitterPythonParser,
                            extract_imports, graph_context_items,
                            language_for_path)
from lasr.store import EventStore


def _git(root, *args):
    subprocess.run(["git", "-C", str(root), *args], check=True,
                   stdout=subprocess.PIPE, stderr=subprocess.PIPE, shell=False)


def test_language_for_path_covers_registered_extensions():
    assert language_for_path("src/app.py") == "python"
    assert language_for_path("web/app.tsx") == "typescript"
    assert language_for_path("cmd/main.go") == "go"
    assert language_for_path("lib.rs") == "rust"
    assert language_for_path("Main.java") == "java"
    assert language_for_path("native.c") == "c"
    assert language_for_path("native.cpp") == "cpp"
    assert language_for_path("script.rb") == "ruby"
    assert language_for_path("README.md") is None


def test_multi_parser_matches_python_parser():
    source = b"class Greeter:\n    def hello(self):\n        return helper()\n\ndef helper():\n    return 1\n"
    expected = TreeSitterPythonParser().parse(source)
    actual = TreeSitterMultiParser().parse(source, language="python")
    assert actual.symbols == expected.symbols
    assert actual.calls == expected.calls
    assert [s.qualified_name for s in actual.symbols] == [
        "Greeter", "Greeter.hello", "helper"]


class _FakeMultiParser:
    def __init__(self):
        self.languages: list[str] = []

    def parse(self, source: bytes, language: str = "python") -> ParsedPythonFile:
        self.languages.append(language)
        return ParsedPythonFile(
            symbols=(ParsedSymbol("handler", "handler", "function", 1, 3),),
            calls=(ParsedCall("handler", "fetch", 2, 3),))


class _MissingGrammarParser:
    def parse(self, source: bytes, language: str = "python") -> ParsedPythonFile:
        raise RuntimeError(f"install grammar for {language}")


def test_indexer_dispatches_by_extension_and_records_language(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init")
    _git(repo, "config", "user.name", "LASR Tests")
    _git(repo, "config", "user.email", "lasr-tests@example.invalid")
    (repo / "app.js").write_text("function handler() { fetch(); }\n", encoding="utf-8")
    (repo / "notes.md").write_text("# notes\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "initial")
    store = EventStore(tmp_path / "code.db")
    graph = CodeGraphProjection(store)
    parser = _FakeMultiParser()
    indexer = CodeGraphIndexer(graph, parser=parser)
    snapshot = indexer.index_repository(repo)
    assert "app.js" in snapshot.changed
    assert parser.languages == ["javascript"]
    repo_key = indexer._repo_key(repo.resolve())
    file_node = graph.get_node(f"code:file:{repo_key}:app.js")
    assert file_node is not None and file_node.attributes["language"] == "javascript"
    symbol = graph.get_node(f"code:symbol:{repo_key}:app.js:handler")
    assert symbol is not None and symbol.node_type == "function"
    assert graph.get_node(f"code:call:{repo_key}:app.js:2:3:fetch") is not None
    assert indexer.skipped == {}
    store.close()


def test_missing_grammar_skips_file_and_records_reason(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init")
    _git(repo, "config", "user.name", "LASR Tests")
    _git(repo, "config", "user.email", "lasr-tests@example.invalid")
    (repo / "main.go").write_text("package main\nfunc main() {}\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "initial")
    store = EventStore(tmp_path / "code.db")
    graph = CodeGraphProjection(store)
    indexer = CodeGraphIndexer(graph, parser=_MissingGrammarParser())
    indexer.index_repository(repo)
    assert "main.go" in indexer.skipped
    assert "grammar" in indexer.skipped["main.go"]
    repo_key = indexer._repo_key(repo.resolve())
    assert graph.get_node(f"code:file:{repo_key}:main.go") is None
    store.close()

def test_semantic_resolver_resolves_relative_ts_imports_and_reexports():
    from lasr.codegraph import (_SemanticResolver, _module_name_for_path,
                                extract_imports)
    sources = {
        "src/util.ts": "export function format(value) {\n    return value;\n}\n",
        "src/index.ts": ("export { format as fmt } from './util';\n"
                         "export * from './util';\n"),
        "src/app.ts": ("import { fmt } from './index'\n"
                       "import * as util from './index'\n"
                       "import { format } from './util'\n\n"
                       "export function run() {\n"
                       "    fmt()\n"
                       "    util.fmt()\n"
                       "    format()\n"
                       "    unknown.save()\n"
                       "}\n"),
    }
    key = "tsrepo000001"
    records = []
    for path, source in sources.items():
        imports = extract_imports(source.encode(), "typescript")
        records.append({
            "module_id": f"code:module:{key}:{path}",
            "file_id": f"code:file:{key}:{path}",
            "path": path,
            "language": "typescript",
            "module_name": _module_name_for_path(path, "typescript"),
            "imports_metadata": [{
                "module": imp.module, "names": list(imp.names),
                "alias": imp.alias, "kind": imp.kind, "line": imp.line,
                "column": imp.column,
                "name_aliases": dict(imp.name_aliases),
            } for imp in imports],
        })
    format_symbol = {
        "node_id": f"code:symbol:{key}:src/util.ts:format",
        "path": "src/util.ts", "qualified_name": "format",
        "name": "format", "kind": "function"}
    resolver = _SemanticResolver(records, [format_symbol])

    def resolve(callee):
        return resolver.resolve_call({
            "path": "src/app.ts", "callee": callee,
            "owner_qualified_name": "run", "language": "typescript"})

    imported = resolve("fmt")
    assert imported["status"] == "resolved"
    assert imported["resolution"] == "imported_symbol"
    assert imported["target"]["node_id"] == format_symbol["node_id"]

    namespaced = resolve("util.fmt")
    assert namespaced["status"] == "resolved"
    assert namespaced["target"]["node_id"] == format_symbol["node_id"]

    direct = resolve("format")
    assert direct["status"] == "resolved"
    assert direct["target"]["node_id"] == format_symbol["node_id"]

    unknown = resolve("unknown.save")
    assert unknown["status"] == "unresolved"
    assert unknown["reason"] == "unknown_receiver"

    # Direct relative import target resolution also finds sibling TS files.
    app_record = next(r for r in records if r["path"] == "src/app.ts")
    relative = next(imp for imp in extract_imports(
        sources["src/app.ts"].encode(), "typescript")
        if imp.module == "./util")
    from lasr.codegraph import _resolve_import_target
    target = _resolve_import_target(
        app_record["path"], "typescript", relative, records)
    assert target is not None and target["path"] == "src/util.ts"


class _FakeNode:
    def __init__(self, node_type, fields=None, start=0, end=0):
        self.type = node_type
        self._fields = fields or {}
        self.start_byte = start
        self.end_byte = end

    def child_by_field_name(self, name):
        return self._fields.get(name)


def test_call_name_preserves_constructors_and_receivers():
    parser = TreeSitterMultiParser(modules={})
    source = b"new Widget() obj.save()"
    new_expr = _FakeNode("new_expression",
                         {"constructor": _FakeNode("identifier", start=4, end=10)})
    assert parser._call_name(source, new_expr) == "new Widget"
    java_new = _FakeNode("object_creation_expression",
                         {"type": _FakeNode("type_identifier", start=4, end=10)})
    assert parser._call_name(source, java_new) == "new Widget"
    invocation = _FakeNode("method_invocation", {
        "object": _FakeNode("identifier", start=13, end=16),
        "name": _FakeNode("identifier", start=17, end=21)})
    assert parser._call_name(source, invocation) == "obj.save"


def test_multiline_imports_and_block_comments_are_parsed():
    js = (b"/* import blocked from 'blocked' */\n"
          b"import {\n  alpha,\n  beta as b,\n} from './mod'\n"
          b"export { gamma } from './other'\n")
    imports = {item.module: item for item in extract_imports(js, "javascript")}
    assert imports["./mod"].names == ("alpha", "beta")
    assert imports["./mod"].line == 2
    assert imports["./other"].names == ("gamma",)
    assert "blocked" not in imports

    rust = (b"use std::collections::{\n    HashMap,\n    HashSet,\n};\n"
            b"// use fake::Thing;\n")
    parsed = extract_imports(rust, "rust")
    assert [(item.module, item.names) for item in parsed] == [
        ("std::collections", ("HashMap", "HashSet"))]


def test_bare_name_resolution_never_crosses_languages():
    from lasr.codegraph import _SemanticResolver
    records = [
        {"path": "app.py", "language": "python", "module_name": "app",
         "module_id": "code:module:k:app.py",
         "file_id": "code:file:k:app.py", "imports_metadata": []},
        {"path": "main.go", "language": "go", "module_name": "main",
         "module_id": "code:module:k:main.go",
         "file_id": "code:file:k:main.go", "imports_metadata": []},
    ]
    symbols = [
        {"node_id": "code:symbol:k:app.py:run", "path": "app.py",
         "qualified_name": "run", "name": "run", "kind": "function"},
        {"node_id": "code:symbol:k:main.go:run", "path": "main.go",
         "qualified_name": "run", "name": "run", "kind": "function"},
    ]
    resolver = _SemanticResolver(records, symbols)
    resolved = resolver._resolve_global_bare("run", "python")
    assert resolved["status"] == "resolved"
    assert resolved["target"]["node_id"] == "code:symbol:k:app.py:run"
    ambiguous = resolver._resolve_global_bare("run")
    assert ambiguous["status"] == "ambiguous"


def test_graph_context_items_use_live_file_revision(tmp_path):
    store = EventStore(tmp_path / "code.db")
    graph = CodeGraphProjection(store)
    root = str(tmp_path / "repo")
    graph.upsert_node("code:file:k:app.py", "file", "app.py",
                      {"repository_root": root, "path": "app.py"},
                      source_revision="rev2")
    graph.upsert_node("code:symbol:k:app.py:run", "function", "run",
                      {"repository_root": root, "path": "app.py",
                       "qualified_name": "run"},
                      source_revision="rev1")
    items = {item.item_id: item for item in graph_context_items(
        graph, ["code:symbol:k:app.py:run", "code:file:k:app.py"])}
    symbol = items["code:symbol:k:app.py:run"]
    assert symbol.source_revision == "rev1"
    assert symbol.current_revision == "rev2"
    store.close()
