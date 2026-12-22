"""Tests for P6 module resolution, taint adapters, and benchmark metrics."""
from __future__ import annotations

import subprocess

from lasr.benchmark import run_benchmark
from lasr.codegraph import (CodeGraphIndexer, CodeGraphProjection,
                            ParsedImport, extract_imports,
                            graph_context_items)
from lasr.models import ContextItem
from lasr.retrieval import HybridRetriever
from lasr.store import EventStore
from lasr.taint import (HeuristicTaintAdapter, PythonDataFlowAdapter,
                        TaintAdapter)


def _git(root, *args):
    subprocess.run(["git", "-C", str(root), *args], check=True,
                   stdout=subprocess.PIPE, stderr=subprocess.PIPE, shell=False)


def _init_repo(root):
    root.mkdir()
    _git(root, "init")
    _git(root, "config", "user.name", "LASR Tests")
    _git(root, "config", "user.email", "lasr-tests@example.invalid")


def test_extract_imports_covers_registered_languages():
    python_imports = extract_imports(
        b"import os as operating_system\n"
        b"from pkg.mod import alpha as a\n", "python")
    assert ParsedImport("os", alias="operating_system", line=1, column=1) in python_imports
    assert any(item.module == "pkg.mod" and item.names == ("alpha",)
               and item.alias == "a" and item.line == 2
               for item in python_imports)

    js_imports = extract_imports(
        b"import { fetchThing as ft } from './util.js';\n"
        b"const lib = require('./lib');\n", "javascript")
    assert any(item.module == "./util.js" and item.names == ("fetchThing",)
               and item.alias == "ft" for item in js_imports)
    assert any(item.module == "./lib" and item.alias == "lib"
               for item in js_imports)

    go_imports = extract_imports(
        b'package main\nimport (\n  "fmt"\n  api "example.com/app/api"\n)\n',
        "go")
    assert any(item.module == "fmt" for item in go_imports)
    assert any(item.module == "example.com/app/api" and item.alias == "api"
               for item in go_imports)

    rust_imports = extract_imports(
        b"use crate::util::helper as h;\n", "rust")
    assert any(item.module == "crate::util::helper" and item.alias == "h"
               and item.names == ("helper",) for item in rust_imports)

    java_imports = extract_imports(
        b"import com.example.Service;\n", "java")
    assert any(item.module == "com.example.Service"
               and item.names == ("Service",) for item in java_imports)

    c_imports = extract_imports(
        b'#include "local.h"\n#include <stdio.h>\n', "c")
    assert any(item.module == "local.h" and item.kind == "include"
               for item in c_imports)
    assert any(item.module == "stdio.h" and item.kind == "include_system"
               for item in c_imports)

    ruby_imports = extract_imports(
        b"require_relative 'helper'\n", "ruby")
    assert any(item.module == "helper" and item.kind == "require_relative"
               for item in ruby_imports)


def test_module_nodes_import_edges_and_conservative_call_resolution(tmp_path):
    repo = tmp_path / "repo"
    _init_repo(repo)
    (repo / "pkg").mkdir()
    (repo / "pkg" / "__init__.py").write_text("", encoding="utf-8")
    (repo / "pkg" / "helpers.py").write_text(
        "def unique_helper():\n    return 1\n\n"
        "def kept_symbol():\n    return 4\n", encoding="utf-8")
    (repo / "pkg" / "other.py").write_text(
        "def other_only():\n    return 2\n", encoding="utf-8")
    (repo / "app.py").write_text(
        "from pkg.helpers import kept_symbol\n"
        "from missing import nothing\n\n"
        "def main():\n"
        "    kept_symbol()\n"
        "    unique_helper()\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "initial")
    store = EventStore(tmp_path / "code.db")
    graph = CodeGraphProjection(store)
    indexer = CodeGraphIndexer(graph)
    indexer.index_repository(repo)
    repo_key = indexer._repo_key(repo.resolve())

    module = graph.get_node(f"code:module:{repo_key}:app.py")
    assert module is not None and module.node_type == "module"
    assert module.attributes["module_name"] == "app"
    assert any(item["module"] == "missing"
               for item in module.attributes["unresolved_imports"])

    import_edges = [edge for edge in graph.export_state()["edges"]
                    if edge["relation"] == "imports"]
    assert len(import_edges) == 1
    assert import_edges[0]["source_id"] == f"code:module:{repo_key}:app.py"
    assert import_edges[0]["target_id"] == f"code:module:{repo_key}:pkg/helpers.py"

    imported_call = graph.get_node(
        f"code:call:{repo_key}:app.py:5:5:kept_symbol")
    assert imported_call is not None
    imported_edges = [edge for edge in graph.export_state()["edges"]
                      if edge["relation"] == "resolves_to"
                      and edge["source_id"] == imported_call.node_id]
    assert len(imported_edges) == 1
    assert imported_edges[0]["target_id"] == (
        f"code:symbol:{repo_key}:pkg/helpers.py:kept_symbol")

    call = graph.get_node(f"code:call:{repo_key}:app.py:6:5:unique_helper")
    assert call is not None
    resolves = [edge for edge in graph.export_state()["edges"]
                if edge["relation"] == "resolves_to"
                and edge["source_id"] == call.node_id]
    assert len(resolves) == 1
    assert resolves[0]["target_id"] == (
        f"code:symbol:{repo_key}:pkg/helpers.py:unique_helper")

    # Adding an ambiguous symbol invalidates the unqualified dependent call and
    # removes the stale resolves_to edge; the imported call stays precise.
    (repo / "pkg" / "other.py").write_text(
        "def other_only():\n    return 2\n\n"
        "def unique_helper():\n    return 3\n", encoding="utf-8")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-m", "make ambiguous")
    indexer.index_repository(repo)
    resolves = [edge for edge in graph.export_state()["edges"]
                if edge["relation"] == "resolves_to"
                and edge["source_id"] == call.node_id]
    assert resolves == []
    ambiguous_call = graph.get_node(
        f"code:call:{repo_key}:app.py:6:5:unique_helper")
    assert ambiguous_call is not None
    assert ambiguous_call.attributes["resolution_status"] == "ambiguous"
    assert len(ambiguous_call.attributes["resolution_candidates"]) == 2
    imported_edges = [edge for edge in graph.export_state()["edges"]
                      if edge["relation"] == "resolves_to"
                      and edge["source_id"] == imported_call.node_id]
    assert len(imported_edges) == 1
    assert "pkg/other.py" in indexer.invalidated
    assert "app.py" in indexer.invalidated["pkg/other.py"]["dependent_files"]
    assert "app.py" in indexer.invalidated
    assert "app.py" in indexer.last_invalidation["dependent_files"]
    store.close()


def test_graph_context_items_have_provenance_and_feed_graph_scores(tmp_path):
    repo = tmp_path / "repo"
    _init_repo(repo)
    (repo / "app.py").write_text(
        "def helper():\n    return 1\n\n"
        "def main():\n    return helper()\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "initial")
    store = EventStore(tmp_path / "code.db")
    graph = CodeGraphProjection(store)
    indexer = CodeGraphIndexer(graph)
    indexer.index_repository(repo)
    repo_key = indexer._repo_key(repo.resolve())
    seed = f"code:symbol:{repo_key}:app.py:main"

    items = graph_context_items(graph, [seed], limit=10)
    assert items and all(isinstance(item, ContextItem) for item in items)
    assert items[0].item_id == seed
    assert items[0].provenance_refs
    assert all(isinstance(item.depends_on, tuple) for item in items)
    mapping = {item.item_id: item.item_id for item in items}
    scores = HybridRetriever.graph_scores(graph, [seed], mapping)
    assert scores and seed in scores
    store.close()


def test_heuristic_and_dataflow_taint_adapters_are_isolated():
    heuristic: TaintAdapter = HeuristicTaintAdapter()
    hints = heuristic.analyze(
        b"def handler():\n    user = request.args.get('q')\n    return eval(user)\n",
        "python", path="app.py")
    assert {item["kind"] for item in hints} == {"source", "sink"}
    assert all(item["heuristic"] is True for item in hints)
    assert all(item["confidence"] == "low" for item in hints)
    assert all(item["label"] == "heuristic, not proof" for item in hints)

    adapter = PythonDataFlowAdapter()
    flowing = adapter.analyze(
        b"def handler():\n"
        b"    user = request.args.get('q')\n"
        b"    alias = user\n"
        b"    return eval(alias)\n",
        "python", path="app.py")
    assert len(flowing) == 1
    finding = flowing[0]
    assert finding["kind"] == "dataflow"
    assert finding["sink"] == "eval"
    assert finding["tainted_variables"] == ["alias"]
    assert finding["heuristic"] is True
    assert finding["confidence"] in {"low", "medium"}
    assert finding["label"] == "heuristic, not proof"
    assert finding["owner_qualified_name"] == "handler"
    assert finding["path"] == "app.py"

    not_flowing = adapter.analyze(
        b"def handler():\n"
        b"    user = request.args.get('q')\n"
        b"    safe = 'constant'\n"
        b"    return eval(safe)\n",
        "python", path="app.py")
    assert not_flowing == ()
    assert adapter.analyze(b"eval(x)\n", "javascript") == ()
    assert adapter.analyze(b"def broken(:\n", "python") == ()


def test_dataflow_taint_rejects_loop_literals_sinks_and_kills_labels():
    adapter = PythonDataFlowAdapter()

    # A constant iterable does not taint the loop variable.
    loop_literal = adapter.analyze(
        b"def run(cursor):\n"
        b"    for tbl in ('users', 'orders'):\n"
        b"        cursor.execute('select * from ' + tbl)\n",
        "python", path="db.py")
    assert loop_literal == ()

    # Prose inside a string argument is not a sink; the callable is.
    prose = adapter.analyze(
        b"def log(user_input):\n"
        b"    user_input = request.args.get('q')\n"
        b"    logger.info('avoid eval(x)', user_input)\n",
        "python", path="app.py")
    assert prose == ()

    # Clean reassignment kills the taint label.
    killed = adapter.analyze(
        b"def handler():\n"
        b"    user = request.args.get('q')\n"
        b"    user = 'safe'\n"
        b"    return eval(user)\n",
        "python", path="app.py")
    assert killed == ()

    # A quoted source pattern does not taint the variable.
    quoted = adapter.analyze(
        b"def handler():\n"
        b"    safe = 'request.args'\n"
        b"    return eval(safe)\n",
        "python", path="app.py")
    assert quoted == ()

    # Subscript assignment taints the container, never the index variable.
    subscript = adapter.analyze(
        b"def handler():\n"
        b"    idx = 0\n"
        b"    data = {}\n"
        b"    data[idx] = request.args.get('q')\n"
        b"    return eval(idx)\n",
        "python", path="app.py")
    assert subscript == ()

    # Walrus assignments propagate taint inside an expression.
    walrus = adapter.analyze(
        b"def handler():\n"
        b"    if (user := request.args.get('q')):\n"
        b"        return eval(user)\n",
        "python", path="app.py")
    assert len(walrus) == 1
    assert walrus[0]["sink"] == "eval"
    assert walrus[0]["tainted_variables"] == ["user"]


def test_offline_benchmark_reports_stale_mandatory_size_latency_and_recall():
    result = run_benchmark(token_budget=350)
    assert result["cases"] == 3
    assert result["mean_expected_context_recall"] >= 0.8
    assert result["stale_optional_excluded"] is True
    assert result["mandatory_context_retained"] is True
    assert result["mandatory_ids"]
    assert result["tokenizer_status"] in {"exact", "approximate"}
    assert "lexical_recall_at_5" in result
    assert "hybrid_recall_at_5" in result
    assert result["retrieval_modes"] == ["lexical", "hybrid-local-hashing"]
    assert result["mean_context_chars"] > 0
    assert result["mean_estimated_tokens"] > 0
    assert result["mean_latency_ms"] >= 0
    for row in result["rows"]:
        assert row["estimated_tokens"] <= 350
        assert row["context_chars"] > 0
        assert row["latency_ms"] >= 0
        assert row["stale_optional_excluded"] is True
        assert row["mandatory_context_retained"] is True
        assert "lexical_recall_at_5" in row
        assert "hybrid_recall_at_5" in row

def test_indexer_marks_dependent_findings_and_evidence_references_stale(tmp_path):
    repo = tmp_path / "repo"
    _init_repo(repo)
    (repo / "app.py").write_text(
        "def helper():\n    return 1\n\ndef main():\n    return helper()\n",
        encoding="utf-8")
    (repo / "other.py").write_text(
        "from app import helper\n\ndef run():\n    return helper()\n",
        encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "initial")
    store = EventStore(tmp_path / "code.db")
    graph = CodeGraphProjection(store)
    indexer = CodeGraphIndexer(graph)
    indexer.index_repository(repo)
    (repo / "app.py").write_text(
        "def helper():\n    return 2\n\ndef main():\n    return helper()\n",
        encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "change helper")
    indexer.index_repository(repo)
    references = [
        {"kind": "finding", "id": "f1", "path": "app.py"},
        {"kind": "finding", "id": "f2", "paths": ["other.py"]},
        {"kind": "evidence", "id": "e1", "path": "unrelated.txt"},
    ]
    stale = indexer.derived_references(references)
    by_id = {item["id"]: item for item in stale}
    assert by_id["f1"]["stale"] is True
    assert by_id["f1"]["affected_paths"] == ["app.py"]
    assert by_id["f2"]["stale"] is True
    assert "unrelated.txt" not in {p for item in stale for p in item["affected_paths"]}
    assert stale and all(item["reason"] == "code_changed_or_dependent" for item in stale)
    store.close()
