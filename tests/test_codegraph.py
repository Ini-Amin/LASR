import subprocess

from lasr.codegraph import CodeGraphIndexer, CodeGraphProjection, TreeSitterPythonParser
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
    graph = CodeGraphProjection(store)
    indexer = CodeGraphIndexer(graph)
    first = indexer.index_repository(repo)
    assert set(first.changed) == {"app.py", "old.py"}
    assert graph.get_node("code:symbol:" + indexer._repo_key(repo.resolve()) + ":app.py:alpha") is not None
    assert graph.get_node("code:symbol:" + indexer._repo_key(repo.resolve()) + ":app.py:beta") is not None
    assert graph.get_node("code:symbol:" + indexer._repo_key(repo.resolve()) + ":old.py:old_function") is not None
    (repo / "app.py").write_text("def alpha():\n    gamma()\n\ndef gamma():\n    return 2\n", encoding="utf-8")
    (repo / "old.py").unlink()
    _git(repo, "add", "-A")
    _git(repo, "commit", "-m", "update")
    second = indexer.index_repository(repo)
    assert second.changed == ("app.py",)
    assert second.removed == ("old.py",)
    assert graph.get_node("code:symbol:" + indexer._repo_key(repo.resolve()) + ":app.py:beta") is None
    assert graph.get_node("code:symbol:" + indexer._repo_key(repo.resolve()) + ":app.py:gamma") is not None
    assert graph.get_node("code:file:" + indexer._repo_key(repo.resolve()) + ":old.py") is None
    store.close()


def test_multiple_repositories_do_not_collide(tmp_path):
    store = EventStore(tmp_path / "multi.db")
    graph = CodeGraphProjection(store)
    indexer = CodeGraphIndexer(graph)
    repo_ids = []
    for name in ("one", "two"):
        repo = tmp_path / name
        repo.mkdir()
        _git(repo, "init")
        _git(repo, "config", "user.name", "LASR Tests")
        _git(repo, "config", "user.email", "lasr-tests@example.invalid")
        (repo / "app.py").write_text(f"def {name}_handler():\n    return 1\n", encoding="utf-8")
        _git(repo, "add", ".")
        _git(repo, "commit", "-m", "initial")
        indexer.index_repository(repo)
        repo_ids.append(indexer._repo_key(repo.resolve()))
    assert len(set(repo_ids)) == 2
    assert graph.get_node(f"code:file:{repo_ids[0]}:app.py") is not None
    assert graph.get_node(f"code:file:{repo_ids[1]}:app.py") is not None
    store.close()
