"""Hermetic tests for multi-language CodeGraph dispatch and fallbacks."""
from __future__ import annotations

import subprocess

from lasr.codegraph import (CodeGraphIndexer, CodeGraphProjection,
                            ParsedCall, ParsedPythonFile, ParsedSymbol,
                            TreeSitterMultiParser, TreeSitterPythonParser,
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
