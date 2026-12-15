import subprocess

from lasr.codegraph import CodeGraphIndexer, TreeSitterPythonParser
from lasr.graph import GraphProjection
from lasr.store import EventStore


def _git(root, *args):
    subprocess.run(["git", "-C", str(root), *args], check=True, stdout=subprocess.PIPE,
                   stderr=subprocess.PIPE, shell=False)


def test_tree_sitter_extracts_symbols_and_calls():
    parser = TreeSitterPythonParser()
    parsed = parser.parse(b"def alpha():\n    beta()\n\ndef beta():\n    return 1\n")
    assert [symbol.name for symbol in parsed.symbols] == ["alpha", "beta"]
    assert parsed.calls[0].callee == "beta"
    assert parsed.calls[0].owner_qualified_name == "alpha"


def test_incremental_codegraph_updates_changed_and_removed_files(tmp_path):
    repo = tmp_path / "sample"
    repo.mkdir()
    _git(repo, "init")
    _git(repo, "config", "user.name", "LASR Tests")
    _git(repo, "config", "user.email", "lasr-tests@example.invalid")
    (repo / "app.py").write_text("def alpha():\n    beta()\n\ndef beta():\n    return 1\n", encoding="utf-8")
    (repo / "old.py").write_text("def old_function():\n    return 0\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "initial")
    store = EventStore(tmp_path / "codegraph.db")
    graph = GraphProjection(store, graph_kind="code")
    indexer = CodeGraphIndexer(graph)
    first = indexer.index_repository(repo)
    assert set(first.changed) == {"app.py", "old.py"}
    assert graph.get_node("code:symbol:app.py:alpha") is not None
    assert graph.get_node("code:symbol:app.py:beta") is not None
    assert graph.get_node("code:symbol:old.py:old_function") is not None
    (repo / "app.py").write_text("def alpha():\n    gamma()\n\ndef gamma():\n    return 2\n", encoding="utf-8")
    (repo / "old.py").unlink()
    _git(repo, "add", "-A")
    _git(repo, "commit", "-m", "update")
    second = indexer.index_repository(repo)
    assert second.changed == ("app.py",)
    assert second.removed == ("old.py",)
    assert graph.get_node("code:symbol:app.py:beta") is None
    assert graph.get_node("code:symbol:app.py:gamma") is not None
    assert graph.get_node("code:file:old.py") is None
    store.close()
