"""Tests for the curated knowledge index, hybrid retrieval, and SQLite pack."""
from __future__ import annotations

import json
import sqlite3

import pytest

from lasr.knowledge import (SourceEntry, SourceIndex, is_pinned_version,
                            select_chunks)
from lasr.knowledge_pack import (KnowledgePackError, SCHEMA_VERSION,
                                 build_pack, load_pack, rollback_pack,
                                 update_pack, verify_pack)
from lasr.retrieval import HybridRetriever, LocalHashingEmbeddingBackend


def test_curated_index_is_valid_and_has_20_to_50_entries():
    index = SourceIndex.load_curated()
    assert 20 <= len(index.entries) <= 50
    assert index.validate_curated() == []
    assert index.metadata.get("curated_at") == "2026-12-19"
    for entry in index.entries.values():
        assert entry.id and entry.name and entry.kind
        assert entry.bug_classes and entry.use_when
        assert entry.license and entry.attribution
        assert is_pinned_version(entry.version)
        assert entry.source_url.startswith("https://")
        assert len(entry.sha256) == 64
        assert isinstance(entry.install_spec, dict)


def test_version_pin_validation_rejects_branch_names():
    assert is_pinned_version("79787a7335397f0d78820fbc33cac7f252579710")
    assert is_pinned_version("79787a7")
    assert is_pinned_version("v1.2.3")
    assert is_pinned_version("2026.12.19")
    for value in ("", "HEAD", "main", "master", "latest", "dev",
                  "refs/heads/main"):
        assert not is_pinned_version(value), value


def test_curated_router_selects_exactly_one_entry_for_bug_class():
    index = SourceIndex.load_curated()
    sqli = index.select("test SQL injection in the login parameter",
                        bug_class="sqli")
    assert sqli is not None
    assert "sqli" in sqli.bug_classes or sqli.bug_class == "sqli"
    idor = index.select("check IDOR by changing the user object id",
                        bug_class="idor")
    assert idor is not None
    assert "idor" in idor.bug_classes
    assert index.select("zzzqqq xyzzy frobnicate") is None


def test_source_entry_new_manifest_fields_round_trip():
    entry = SourceEntry(
        id="sqli-demo", name="sqli_demo", kind="technique",
        bug_class="sqli", bug_classes=("sqli", "injection"),
        use="Probe SQL query construction", use_when="a parameter reaches SQL",
        source_url="https://example.test/sqli.md", sha256="a" * 64,
        version="v1.2.3", license="LASR-Original",
        attribution="LASR contributors",
        install_spec={"mode": "fetch_source", "name": "sqli_demo"})
    assert entry.id == "sqli-demo"
    assert entry.use_when == "a parameter reaches SQL"
    assert entry.bug_class == "sqli"
    data = entry.to_dict()
    for key in ("id", "name", "kind", "bug_classes", "use_when",
                "source_url", "version", "sha256", "license",
                "attribution", "install_spec"):
        assert key in data
    index = SourceIndex.from_entries([entry])
    assert index.validate_curated() == []
    bad = SourceEntry(
        id="bad-version", name="bad_version", bug_class="sqli",
        use="u", when_used="w", source_url="https://example.test/x",
        sha256="b" * 64, version="main", license="", attribution="")
    errors = SourceIndex.from_entries([bad]).validate_curated()
    assert any("version must pin" in error for error in errors)
    assert any("license is required" in error for error in errors)


def test_local_hashing_embedding_is_deterministic_cpu_and_hybrid_ranks():
    backend = LocalHashingEmbeddingBackend()
    first = backend.embed(["SQL injection union select payload"])
    second = backend.embed(["SQL injection union select payload"])
    assert first == second
    assert len(first[0]) == 256
    assert any(value != 0 for value in first[0])
    items = [
        {"item_id": "sql", "content": "SQL injection union select payload"},
        {"item_id": "css", "content": "stylesheet colors and layout"},
    ]
    from lasr.models import ContextItem
    context_items = [ContextItem(item["item_id"], "fact", item["content"])
                     for item in items]
    hits = HybridRetriever(embedding_backend=backend).retrieve(
        "union select SQL injection", context_items, limit=2)
    assert hits[0].item_id == "sql"
    assert "bm25" in hits[0].ranks
    assert "semantic" in hits[0].ranks


def test_select_chunks_reports_bm25_and_semantic_ranks():
    text = ("# SQL injection\n\nUse union select payloads and boolean "
            "differential probes in query parameters.\n\n"
            "# Styling\n\nCSS colors and layout rules for the frontend.")
    hits = select_chunks(text, "union select payload", limit=1)
    assert len(hits) == 1
    assert "union select" in hits[0]["text"].lower()
    assert "bm25" in hits[0]["ranks"]
    assert select_chunks(text, "zzzqqq xyzzy", limit=1) == []


def test_sqlite_pack_build_verify_update_and_rollback(tmp_path):
    curated = SourceIndex.load_curated()
    entries = [curated.entries[name] for name in curated.names()[:3]]
    index = SourceIndex.from_entries(entries, {"index_version": "2026.12.19"})
    pack = tmp_path / "knowledge.db"
    info = build_pack(pack, index, pack_version="2026.12.19",
                      provenance={"source": "unit-test"})
    assert info["schema_version"] == SCHEMA_VERSION
    assert info["entry_count"] == 3
    assert len(info["content_sha256"]) == 64
    verified = verify_pack(pack)
    assert verified["pack_version"] == "2026.12.19"
    assert verified["provenance"]["source"] == "unit-test"
    loaded, loaded_info = load_pack(pack)
    assert loaded.names() == index.names()
    assert loaded.metadata["content_sha256"] == info["content_sha256"]
    assert loaded_info["schema_version"] == SCHEMA_VERSION
    # SourceIndex.load detects the SQLite pack suffix.
    via_load = SourceIndex.load(pack)
    assert via_load.names() == index.names()

    # Tampering with an entry must fail the content hash check.
    connection = sqlite3.connect(pack)
    with connection:
        connection.execute("UPDATE entries SET use_text='tampered' WHERE name=?",
                           (index.names()[0],))
    connection.close()
    with pytest.raises(KnowledgePackError, match="hash mismatch"):
        load_pack(pack)

    # Rebuild and test atomic update plus rollback.
    build_pack(pack, index, pack_version="2026.12.19",
               provenance={"source": "unit-test"})
    updated_index = SourceIndex.from_entries(
        entries, {"index_version": "2026.12.20"})
    update_info = update_pack(pack, updated_index,
                              pack_version="2026.12.20",
                              provenance={"reason": "update test"})
    assert update_info["previous_content_sha256"] == info["content_sha256"]
    assert pack.with_name(pack.name + ".bak").exists()
    assert load_pack(pack)[1]["pack_version"] == "2026.12.20"
    rolled = rollback_pack(pack)
    assert rolled["pack_version"] == "2026.12.19"
    assert not pack.with_name(pack.name + ".bak").exists()
    assert load_pack(pack)[1]["content_sha256"] == info["content_sha256"]


def test_hunt_config_uses_curated_index_by_default(tmp_path, monkeypatch):
    from lasr.engine import HuntConfig
    from lasr.knowledge import default_source_index_path

    monkeypatch.delenv("LASR_SOURCE_INDEX", raising=False)
    config = HuntConfig(goal="audit target", workspace=tmp_path / "ws")
    assert config.source_index_path == str(default_source_index_path())
    disabled = HuntConfig(goal="audit target", workspace=tmp_path / "ws",
                          disable_source_index=True)
    assert disabled.source_index_path is None
    monkeypatch.setenv("LASR_SOURCE_INDEX", "off")
    assert HuntConfig(goal="audit target",
                      workspace=tmp_path / "ws").source_index_path is None
    monkeypatch.setenv("LASR_SOURCE_INDEX", "/tmp/custom-sources.json")
    assert HuntConfig(goal="audit target",
                      workspace=tmp_path / "ws").source_index_path == \
        "/tmp/custom-sources.json"


def test_sqlite_pack_rejects_wrong_schema_version(tmp_path):
    curated = SourceIndex.load_curated()
    entries = [curated.entries[name] for name in curated.names()[:2]]
    index = SourceIndex.from_entries(entries, {"index_version": "2026.12.19"})
    pack = tmp_path / "knowledge.db"
    build_pack(pack, index, pack_version="2026.12.19")
    connection = sqlite3.connect(pack)
    with connection:
        connection.execute("UPDATE meta SET value='999' WHERE key='schema_version'")
    connection.close()
    with pytest.raises(KnowledgePackError, match="schema_version"):
        load_pack(pack)
