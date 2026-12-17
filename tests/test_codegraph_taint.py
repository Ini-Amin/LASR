"""Hermetic tests for heuristic taint hints in the CodeGraph index."""
from __future__ import annotations

import subprocess

from lasr.codegraph import (CodeGraphIndexer, CodeGraphProjection,
                            extract_taint_hints)
from lasr.store import EventStore


def _git(root, *args):
    subprocess.run(["git", "-C", str(root), *args], check=True,
                   stdout=subprocess.PIPE, stderr=subprocess.PIPE, shell=False)


def test_extract_taint_hints_labels_source_sink_and_owner():
    source = b"""from flask import request

def handler():
    user = request.args.get("q")
    return eval(user)
"""
    hints = extract_taint_hints(source, "python")
    sources = [hint for hint in hints if hint.kind == "source"]
    sinks = [hint for hint in hints if hint.kind == "sink"]
    assert sources and sources[0].name == "request.args"
    assert sources[0].owner_qualified_name == "handler"
    assert sources[0].line == 4
    assert sources[0].heuristic is True
    assert sources[0].confidence == "low"
    assert sinks and sinks[0].name == "eval"
    assert sinks[0].owner_qualified_name == "handler"
    assert sinks[0].line == 5
    assert sinks[0].heuristic is True
    assert sinks[0].confidence == "low"


def test_extract_taint_hints_supports_js_patterns_and_ignores_comments():
    source = b"""function handler(req) {
  // request.args in a comment is not a hint
  const q = req.query.q;
  return eval(q);
}
"""
    hints = extract_taint_hints(source, "javascript")
    assert {hint.name for hint in hints} == {"req.query", "eval"}
    assert all(hint.owner_qualified_name == "handler" for hint in hints)


def test_codegraph_indexes_heuristic_taint_nodes_and_edges(tmp_path):
    repo = tmp_path / "sample"
    repo.mkdir()
    _git(repo, "init")
    _git(repo, "config", "user.name", "LASR Tests")
    _git(repo, "config", "user.email", "lasr-tests@example.invalid")
    (repo / "app.py").write_text(
        "import os\n\n"
        "def handler():\n"
        "    cmd = os.environ.get('CMD')\n"
        "    return os.system(cmd)\n",
        encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "initial")
    store = EventStore(tmp_path / "codegraph.db")
    graph = CodeGraphProjection(store)
    indexer = CodeGraphIndexer(graph)
    indexer.index_repository(repo)
    sources = graph.list_nodes("source")
    sinks = graph.list_nodes("sink")
    assert len(sources) == 1 and len(sinks) == 1
    assert sources[0].attributes["heuristic"] is True
    assert sources[0].attributes["confidence"] == "low"
    assert sources[0].attributes["name"] == "os.environ"
    assert sinks[0].attributes["name"] == "os.system"
    assert sinks[0].attributes["heuristic"] is True
    edges = [edge for edge in graph.export_state()["edges"]
             if edge["relation"] == "heuristic_taint"]
    assert len(edges) == 1
    assert edges[0]["source_id"] == sources[0].node_id
    assert edges[0]["target_id"] == sinks[0].node_id
    attrs = __import__("json").loads(edges[0]["attributes_json"])
    assert attrs["heuristic"] is True
    assert attrs["confidence"] == "low"
    assert "not data-flow proof" in attrs["reason"]
    # Changing the file removes the stale taint nodes.
    (repo / "app.py").write_text("def handler():\n    return 1\n", encoding="utf-8")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-m", "remove taint")
    indexer.index_repository(repo)
    assert graph.list_nodes("source") == []
    assert graph.list_nodes("sink") == []
    store.close()


def test_codegraph_no_taint_hints_for_plain_code(tmp_path):
    repo = tmp_path / "plain"
    repo.mkdir()
    _git(repo, "init")
    _git(repo, "config", "user.name", "LASR Tests")
    _git(repo, "config", "user.email", "lasr-tests@example.invalid")
    (repo / "app.py").write_text("def add(a, b):\n    return a + b\n",
                                 encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "initial")
    store = EventStore(tmp_path / "plain.db")
    graph = CodeGraphProjection(store)
    CodeGraphIndexer(graph).index_repository(repo)
    assert graph.list_nodes("source") == []
    assert graph.list_nodes("sink") == []
    store.close()
