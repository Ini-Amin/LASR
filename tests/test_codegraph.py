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

def test_semantic_resolution_reexports_receivers_and_ambiguity(tmp_path):
    repo = tmp_path / "pkgrepo"
    repo.mkdir()
    _git(repo, "init")
    _git(repo, "config", "user.name", "LASR Tests")
    _git(repo, "config", "user.email", "lasr-tests@example.invalid")
    (repo / "pkg").mkdir()
    (repo / "pkg" / "__init__.py").write_text(
        "from .models import User\n", encoding="utf-8")
    (repo / "pkg" / "models.py").write_text(
        "def helper():\n"
        "    return 1\n\n"
        "class User:\n"
        "    def save(self):\n"
        "        return self.validate()\n\n"
        "    def validate(self):\n"
        "        return helper()\n\n"
        "class Other:\n"
        "    def save(self):\n"
        "        return 2\n", encoding="utf-8")
    (repo / "pkg" / "service.py").write_text(
        "from . import User\n"
        "from .models import helper as h\n\n"
        "def execute():\n"
        "    User()\n"
        "    User.save(User)\n"
        "    User().save()\n"
        "    h()\n\n"
        "def ambiguous():\n"
        "    save()\n\n"
        "def missing_method():\n"
        "    User.missing()\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "initial")
    store = EventStore(tmp_path / "semantic.db")
    graph = CodeGraphProjection(store)
    indexer = CodeGraphIndexer(graph)
    indexer.index_repository(repo)
    key = indexer._repo_key(repo.resolve())

    def edges_for(call_id):
        call = graph.get_node(call_id)
        assert call is not None, call_id
        return call, [edge for edge in graph.export_state()["edges"]
                      if edge["relation"] == "resolves_to"
                      and edge["source_id"] == call_id]

    symbol = f"code:symbol:{key}:pkg/models.py:"
    call, edges = edges_for(f"code:call:{key}:pkg/service.py:5:5:User")
    assert edges[0]["target_id"] == symbol + "User"
    assert call.attributes["resolution"] == "imported_symbol"

    call, edges = edges_for(f"code:call:{key}:pkg/service.py:6:5:User.save")
    assert edges[0]["target_id"] == symbol + "User.save"
    assert call.attributes["resolution"] == "imported_class_method"

    call, edges = edges_for(f"code:call:{key}:pkg/service.py:7:5:User().save")
    assert edges[0]["target_id"] == symbol + "User.save"
    assert call.attributes["resolution"] == "constructor_class_method"

    call, edges = edges_for(f"code:call:{key}:pkg/service.py:8:5:h")
    assert edges[0]["target_id"] == symbol + "helper"
    assert call.attributes["resolution"] == "imported_symbol"

    call, edges = edges_for(f"code:call:{key}:pkg/models.py:6:16:self.validate")
    assert edges[0]["target_id"] == symbol + "User.validate"
    assert call.attributes["resolution"] == "self_method"

    call, edges = edges_for(f"code:call:{key}:pkg/models.py:9:16:helper")
    assert edges[0]["target_id"] == symbol + "helper"
    assert call.attributes["resolution"] == "local_symbol"

    # Same-name methods on different classes stay unresolved for a bare call.
    call, edges = edges_for(f"code:call:{key}:pkg/service.py:11:5:save")
    assert edges == []
    assert call.attributes["resolution_status"] == "ambiguous"
    assert len(call.attributes["resolution_candidates"]) == 2

    call, edges = edges_for(f"code:call:{key}:pkg/service.py:14:5:User.missing")
    assert edges == []
    assert call.attributes["resolution_status"] == "unresolved"
    assert call.attributes["resolution_reason"] == "method_not_found"
    store.close()
