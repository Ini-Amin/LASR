from __future__ import annotations

from copy import deepcopy
import hashlib
import json
from pathlib import Path
import subprocess
import sys

import pytest

from lasr.pack_graph import (
    DEFAULT_PACK_RELATIONS_PATH,
    MAX_GRAPH_DEPTH,
    MissingDependencyError,
    PackGraph,
    PackGraphError,
    RelationValidationError,
    UnknownNodeError,
    expert_id,
    knowledge_entry_id,
    taxonomy_record_id,
)
from lasr.packs import PackError


EXPECTED_ORIGINAL_INVENTORY_SHA256 = {
    "plumb": "480a6f99b444975080aae967bccb88030155dabdef8ffad8cc580e8c799c578e",
    "pojun": "70d84bd816f76f384294a49e8569045927d25b5a525ab7b7da4e694a8d73258c",
    "redcat": "37a14a0b38eb6b420699417fe11875edf78f7b9569f4dcf1cce4cd611d4ab936",
    "artex": "722ba2cdc6b926dfce94be87aaacf2d2500f5b819b567f6235a36539cb07f8f7",
    "decepticon": "45f5604ba60b1f5a5aaba098e9b6f15e4d46ea3273d102eb0d12d5a690a36e86",
}
ORIGINAL_PACKS = frozenset(EXPECTED_ORIGINAL_INVENTORY_SHA256)
OBJECT_ENTRY_ID = knowledge_entry_id(
    "kb-web-api", "Object-level authorization and mass assignment"
)
LEGACY_OBJECT_ENTRY_ID = OBJECT_ENTRY_ID.replace("knowledge.", "pojun.", 1)
GRAPHQL_ENTRY_ID = knowledge_entry_id("web-api", "GraphQL and batch endpoint abuse")


@pytest.fixture(scope="module")
def graph() -> PackGraph:
    return PackGraph.load()


def _entries(graph: PackGraph, domain: str) -> list[dict]:
    response = graph.library.read(
        f"pojun/kb-packs/{domain}/entries.json", max_chars=20_000
    )
    assert response["truncated"] is False
    return json.loads(response["content"])


def test_all_33_pojun_ids_derive_from_real_domain_and_title(graph: PackGraph) -> None:
    listed = graph.list_domain_entries()
    assert len(listed) == 33
    assert len({item["id"] for item in listed}) == 33
    domains = {item["domain"] for item in listed}
    assert len(domains) == 11
    assert all(item["kind"] == "pojun.entry" for item in listed)
    assert all(item["id"].startswith("knowledge.") for item in listed)
    assert not any(item["id"].startswith("pojun.") for item in listed)

    by_id = {item["id"]: item for item in listed}
    seen: set[str] = set()
    for domain in sorted(domains):
        originals = _entries(graph, domain)
        assert len(originals) == 3
        for index, original in enumerate(originals):
            typed_id = knowledge_entry_id(domain, original["title"])
            assert typed_id == knowledge_entry_id(domain.removeprefix("kb-"), original["title"])
            assert typed_id not in seen
            seen.add(typed_id)
            summary = by_id[typed_id]
            assert summary["source_index"] == index
            resolved = graph.read_domain_entry(typed_id)
            assert resolved["entry"] == original
            assert set(resolved["entry"]) == {
                "title", "description", "detail", "checks", "tags"
            }
            expected_neighbors = [
                neighbor for neighbor in (index - 1, index + 1)
                if 0 <= neighbor < len(originals)
            ]
            assert [n["source_index"] for n in resolved["neighbors"]] == expected_neighbors
            assert [n["entry"] for n in resolved["neighbors"]] == [
                originals[neighbor] for neighbor in expected_neighbors
            ]
            assert all(n["id"].startswith("knowledge.") for n in resolved["neighbors"])
            without_neighbors = graph.read_domain_entry(
                typed_id, include_neighbors=False
            )
            assert without_neighbors["neighbors"] == []
            assert without_neighbors["entry"] == original


def test_pojun_search_returns_one_exact_entry_not_a_json_blob(graph: PackGraph) -> None:
    hits = graph.search_domain_entries(
        "GraphQL batch endpoint abuse", domain="web-api", limit=1
    )
    assert len(hits) == 1
    assert hits[0]["id"] == GRAPHQL_ENTRY_ID
    assert hits[0]["entry"] == _entries(graph, "kb-web-api")[2]
    assert graph.search_domain_entries("nonexistent coined phrase", domain="web-api") == []
    assert graph.search_domain_entries("   ") == []
    with pytest.raises(PackGraphError):
        graph.search_domain_entries("GraphQL", limit=0)


def test_legacy_methods_and_ids_return_identical_canonical_results(
    graph: PackGraph,
) -> None:
    expected_entry = graph.read_domain_entry(OBJECT_ENTRY_ID)
    assert graph.read_pojun_entry(LEGACY_OBJECT_ENTRY_ID) == expected_entry
    assert graph.pojun_entry(OBJECT_ENTRY_ID) == expected_entry
    assert graph.list_pojun_entries(domain="web-api") == graph.list_domain_entries(
        domain="web-api"
    )
    assert graph.search_pojun("GraphQL", domain="web-api") == graph.search_domain_entries(
        "GraphQL", domain="web-api"
    )

    expected_expert = graph.resolve_expert("expert.vuln_ssrf")
    assert graph.resolve_plumb_expert("plumb.expert.vuln_ssrf") == expected_expert
    assert graph.plumb_expert("vuln_ssrf") == expected_expert

    expected_taxonomy = graph.resolve_taxonomy("taxonomy.cwe/CWE-862")
    assert graph.resolve_artex("artex.cwe.CWE-862") == expected_taxonomy
    assert graph.artex("taxonomy.cwe/CWE-862") == expected_taxonomy
    assert graph.resolve_taxonomy("TAXONOMY.CWE/cwe-862") == expected_taxonomy

    expected_closure = graph.expand(OBJECT_ENTRY_ID, max_depth=3, max_nodes=16)
    legacy_closure = graph.expand(LEGACY_OBJECT_ENTRY_ID, max_depth=3, max_nodes=16)
    assert legacy_closure == expected_closure
    assert legacy_closure["root"] == OBJECT_ENTRY_ID
    for edge in legacy_closure["edges"]:
        assert not edge["source"].startswith(("pojun.", "plumb.expert.", "artex."))
        assert not edge["target"].startswith(("pojun.", "plumb.expert.", "artex."))


@pytest.mark.parametrize(
    "bad_id",
    [
        "knowledge.kb-web-api.not-a-real-entry",
        "pojun.kb-web-api.not-a-real-entry",
        "pojun/web-api/0",
        GRAPHQL_ENTRY_ID.replace("kb-web-api", "kb-other-domain"),
    ],
)
def test_wrong_pojun_ids_fail_explicitly(graph: PackGraph, bad_id: str) -> None:
    with pytest.raises(UnknownNodeError, match="unknown Pojun entry ID"):
        graph.read_domain_entry(bad_id)


def test_plumb_roster_resolves_actual_agents_checks_and_curated_playbook(
    graph: PackGraph,
) -> None:
    resolved = graph.resolve_expert("vuln_ssrf")
    assert resolved["id"] == expert_id("vuln_ssrf") == "expert.vuln_ssrf"
    assert resolved["agents"]["item_id"] == "plumb/experts/vuln_ssrf/AGENTS.md"
    assert resolved["checks"]["item_id"] == "plumb/experts/vuln_ssrf/checks.md"
    assert resolved["playbook"]["item_id"] == "plumb/playbooks/ssrf-cloud-metadata.md"
    assert resolved["taxonomy_references"] == ["taxonomy.cwe/CWE-918"]
    assert resolved["roster"] == json.loads(
        graph.library.read("plumb/experts/roster.json", max_chars=20_000)["content"]
    )["experts"]["vuln_ssrf"]
    for key in ("agents", "checks", "playbook"):
        item_id = resolved[key]["item_id"]
        assert resolved[key]["content"] == graph.library.read(
            item_id, max_chars=20_000
        )["content"]
        assert resolved[key]["truncated"] is False
    assert graph.resolve_expert(
        "plumb.expert.vuln_ssrf", context="SSRF cloud metadata"
    )["playbook"]["item_id"] == "plumb/playbooks/ssrf-cloud-metadata.md"
    assert graph.resolve_expert("poc_author")["playbook"] is None
    with pytest.raises(UnknownNodeError, match="no curated playbook"):
        graph.resolve_expert("vuln_ssrf", context="unrelated taxonomy")
    with pytest.raises(UnknownNodeError, match="unknown Plumb expert"):
        graph.resolve_expert("vuln_not_in_roster")


def test_missing_plumb_data_is_an_error_not_whole_corpus_fallback(
    graph: PackGraph, monkeypatch: pytest.MonkeyPatch
) -> None:
    original_read = graph.library.read

    def missing_checks(item_id: str, **kwargs):
        if item_id == "plumb/experts/vuln_ssrf/checks.md":
            raise PackError("reference file is missing: checks.md")
        return original_read(item_id, **kwargs)

    def unexpected_search(*args, **kwargs):
        raise AssertionError("whole-corpus fallback must not be called")

    monkeypatch.setattr(graph.library, "read", missing_checks)
    monkeypatch.setattr(graph.library, "search", unexpected_search)
    with pytest.raises(MissingDependencyError) as caught:
        graph.resolve_expert("vuln_ssrf")
    assert caught.value.missing_dependencies[0]["target"].endswith("/checks.md")


def test_artex_exact_resolvers_use_only_installed_quick_map_records(
    graph: PackGraph,
) -> None:
    expected_counts = {"attack": 12, "cwe": 12, "wstg": 10}
    for taxonomy, expected_count in expected_counts.items():
        source = graph.library.read(f"artex/data/{taxonomy}.json", max_chars=20_000)
        data = json.loads(source["content"])
        assert len(data["items"]) == expected_count
        for original in data["items"]:
            resolved = graph.resolve_taxonomy(original["id"], taxonomy=taxonomy)
            assert resolved["id"] == taxonomy_record_id(taxonomy, original["id"])
            assert resolved["record"] == original
            assert resolved["coverage"] == {
                "kind": "curated_quick_map",
                "complete_taxonomy": False,
                "installed_records": expected_count,
            }
            assert resolved["source"]["item_id"] == f"artex/data/{taxonomy}.json"
    assert graph.resolve_taxonomy("T1190")["id"] == "taxonomy.attack/T1190"
    horizontal_cwe = graph.resolve_taxonomy("cwe-862")
    assert horizontal_cwe["id"] == "taxonomy.cwe/CWE-862"
    assert "expert.vuln_authz_horizontal" in horizontal_cwe["references"]
    attack = graph.resolve_taxonomy("T1190", taxonomy="mitre-attack")
    assert attack["record"]["tactic"] == "Initial Access"
    for missing in ("CWE-99999", "T9999", "WSTG-ATHZ-99", "artex.cwe.CWE-1"):
        with pytest.raises(UnknownNodeError, match="no exact record|invalid"):
            graph.resolve_taxonomy(missing)
    with pytest.raises(UnknownNodeError):
        graph.resolve_taxonomy("T1190", taxonomy="cwe")


def test_exact_request_dependency_and_reference_closure(graph: PackGraph) -> None:
    dependency_only = graph.expand(
        "expert.vuln_authz_horizontal",
        max_depth=2,
        allowed_relations={"depends_on"},
    )
    assert dependency_only["node_ids"] == [
        "expert.vuln_authz_horizontal",
        "plumb/experts/roster.json",
        "plumb/experts/vuln_authz_horizontal/AGENTS.md",
        "plumb/experts/vuln_authz_horizontal/checks.md",
    ]
    assert dependency_only["missing_dependencies"] == []
    assert dependency_only["truncated"] is False

    requested = graph.read_domain_entry(OBJECT_ENTRY_ID)
    closure = graph.expand(OBJECT_ENTRY_ID, max_depth=3, max_nodes=16)
    assert requested["entry"] == closure["nodes"][0]["entry"]
    assert closure["node_ids"] == [
        OBJECT_ENTRY_ID,
        "pojun/kb-packs/kb-web-api/entries.json",
        "expert.vuln_authz_horizontal",
        "plumb/experts/roster.json",
        "plumb/experts/vuln_authz_horizontal/AGENTS.md",
        "plumb/experts/vuln_authz_horizontal/checks.md",
        "plumb/playbooks/idor-bola-state-matrix.md",
        "taxonomy.cwe/CWE-862",
        "taxonomy.wstg/WSTG-ATHZ-01",
        "artex/data/cwe.json",
        "artex/data/wstg.json",
    ]
    assert closure["missing_dependencies"] == []
    assert closure["truncated"] is False
    assert all(node["executable"] is False for node in closure["nodes"])


def test_reference_filters_do_not_hide_required_dependencies(graph: PackGraph) -> None:
    result = graph.expand(
        OBJECT_ENTRY_ID,
        max_depth=2,
        allowed_domains={"offensive-audit"},
    )
    assert "pojun/kb-packs/kb-web-api/entries.json" in result["node_ids"]
    assert "plumb/experts/vuln_authz_horizontal/checks.md" in result["node_ids"]
    assert "taxonomy.cwe/CWE-862" not in result["node_ids"]
    assert result["missing_dependencies"] == []
    assert {item["reason"] for item in result["skipped_references"]} == {
        "domain_not_allowed"
    }
    kind_filtered = graph.expand(
        OBJECT_ENTRY_ID,
        max_depth=2,
        allowed_kinds={"plumb.expert", "pack.item.playbook"},
    )
    assert "plumb/playbooks/idor-bola-state-matrix.md" in kind_filtered["node_ids"]
    assert "taxonomy.cwe/CWE-862" not in kind_filtered["node_ids"]
    assert "kind_not_allowed" in {
        item["reason"] for item in kind_filtered["skipped_references"]
    }
    assert "pojun/kb-packs/kb-web-api/entries.json" in kind_filtered["node_ids"]


def test_cycles_and_limits_are_bounded_and_reported(graph: PackGraph) -> None:
    result = graph.expand(
        OBJECT_ENTRY_ID,
        max_depth=3,
        max_nodes=4,
        allowed_relations={"neighbor"},
    )
    assert len(result["nodes"]) == 3
    assert result["cycles"]
    assert len(result["node_ids"]) == len(set(result["node_ids"]))
    assert result["truncated"] is False
    with pytest.raises(PackGraphError, match="production bound"):
        graph.expand(OBJECT_ENTRY_ID, max_depth=MAX_GRAPH_DEPTH + 1)
    with pytest.raises(UnknownNodeError, match="unknown graph root"):
        graph.expand("pojun.kb-web-api.absent-entry")


def test_missing_required_and_optional_dependencies_are_nonempty_reports(
    graph: PackGraph,
) -> None:
    raw = json.loads(DEFAULT_PACK_RELATIONS_PATH.read_text(encoding="utf-8"))
    raw["edges"].append({
        "source": OBJECT_ENTRY_ID,
        "target": "plumb/experts/not-installed/checks.md",
        "kind": "depends_on",
        "optional": False,
        "rationale": "test-only missing dependency",
    })
    raw["edges"].append({
        "source": OBJECT_ENTRY_ID,
        "target": "claude-bug-bounty/skills/not-installed/SKILL.md",
        "kind": "references",
        "optional": True,
        "rationale": "test-only absent optional catalog",
    })
    broken = PackGraph(graph.library, raw)
    validation = broken.validate()
    assert validation["ok"] is False
    assert len(validation["missing_dependencies"]) == 2
    result = broken.expand(OBJECT_ENTRY_ID, max_depth=1)
    assert {(item["target"], item["kind"]) for item in result["missing_dependencies"]} == {
        ("plumb/experts/not-installed/checks.md", "depends_on"),
        ("claude-bug-bounty/skills/not-installed/SKILL.md", "references"),
    }
    lexical_only_root = broken.expand("claude-bug-bounty/SKILL.md", max_depth=2)
    assert lexical_only_root["node_ids"] == [
        "claude-bug-bounty/SKILL.md",
        "claude-bug-bounty/skills/bb-methodology/SKILL.md",
    ]
    assert OBJECT_ENTRY_ID not in lexical_only_root["node_ids"]
    # Adding the reference makes its dependency edge reachable and visible.
    raw["edges"].append({
        "source": "claude-bug-bounty/SKILL.md",
        "target": OBJECT_ENTRY_ID,
        "kind": "references",
        "optional": True,
        "rationale": "test-only dependency reachability",
    })
    reachable = PackGraph(graph.library, raw).expand(
        "claude-bug-bounty/SKILL.md", max_depth=2
    )
    assert "plumb/experts/not-installed/checks.md" in {
        item["target"] for item in reachable["missing_dependencies"]
    }


def test_unknown_legacy_typed_reference_is_reported_with_canonical_id(
    graph: PackGraph,
) -> None:
    raw = json.loads(DEFAULT_PACK_RELATIONS_PATH.read_text(encoding="utf-8"))
    raw["edges"].append({
        "source": LEGACY_OBJECT_ENTRY_ID,
        "target": "artex.cwe.CWE-1",
        "kind": "references",
        "optional": True,
        "rationale": "test-only unknown legacy typed reference",
    })
    broken = PackGraph(graph.library, raw)
    expected = {
        "source": OBJECT_ENTRY_ID,
        "target": "taxonomy.cwe/CWE-1",
        "kind": "references",
        "reason": "target_not_installed",
    }
    # Global validation preserves the library lookup reason; expansion uses its
    # stable target_not_installed diagnostic for the same absent relation.
    validation = broken.missing_dependencies()
    assert validation[-1]["source"] == OBJECT_ENTRY_ID
    assert validation[-1]["target"] == "taxonomy.cwe/CWE-1"
    assert expected in broken.expand(LEGACY_OBJECT_ENTRY_ID, max_depth=1)[
        "missing_dependencies"
    ]


def test_legacy_and_canonical_node_aliases_cannot_create_duplicate_nodes(
    graph: PackGraph,
) -> None:
    raw = json.loads(DEFAULT_PACK_RELATIONS_PATH.read_text(encoding="utf-8"))
    duplicate = deepcopy(next(
        node for node in raw["nodes"] if node["id"] == LEGACY_OBJECT_ENTRY_ID
    ))
    duplicate["id"] = OBJECT_ENTRY_ID
    raw["nodes"].append(duplicate)
    with pytest.raises(RelationValidationError, match="duplicate canonical typed node"):
        PackGraph(graph.library, raw)


def test_legacy_and_canonical_edge_aliases_cannot_create_duplicate_edges(
    graph: PackGraph,
) -> None:
    raw = json.loads(DEFAULT_PACK_RELATIONS_PATH.read_text(encoding="utf-8"))
    duplicate = deepcopy(next(
        edge for edge in raw["edges"]
        if edge["source"] == LEGACY_OBJECT_ENTRY_ID and edge["kind"] == "neighbor"
    ))
    duplicate["source"] = OBJECT_ENTRY_ID
    duplicate["target"] = duplicate["target"].replace("pojun.", "knowledge.", 1)
    raw["edges"].append(duplicate)
    with pytest.raises(RelationValidationError, match="duplicate relation edge"):
        PackGraph(graph.library, raw)


def test_installed_cbb_and_cred_router_edges_are_static_and_validated(
    graph: PackGraph,
) -> None:
    cbb = graph.expand(
        "claude-bug-bounty/SKILL.md",
        max_depth=1,
        allowed_relations={"references"},
    )
    assert cbb["node_ids"] == [
        "claude-bug-bounty/SKILL.md",
        "claude-bug-bounty/skills/bb-methodology/SKILL.md",
    ]
    cred = graph.expand(
        "claude-red/MINDMAP.md",
        max_depth=1,
        allowed_relations={"references"},
    )
    assert cred["node_ids"] == [
        "claude-red/MINDMAP.md",
        "claude-red/Skills/web/offensive-graphql/SKILL.md",
        "claude-red/Skills/web/offensive-idor/SKILL.md",
    ]
    for result in (cbb, cred):
        assert result["missing_dependencies"] == []
        assert result["executable"] is False
        assert all(edge["kind"] == "references" for edge in result["edges"])
        assert all(edge["optional"] is True for edge in result["edges"])
        assert all(node["executable"] is False for node in result["nodes"])
        assert all("content" not in node for node in result["nodes"])


def test_eng_config_case_property_copied_semantics_beats_blob_only_lookup(
    graph: PackGraph,
) -> None:
    """One engine/config-style case: exact request -> exact object + closure."""
    case = {
        "query": "GraphQL batch endpoint abuse",
        "config": {"domain": "web-api", "max_depth": 2, "max_nodes": 16},
    }
    old_blob = json.loads(graph.library.read(
        "pojun/kb-packs/kb-web-api/entries.json", max_chars=20_000
    )["content"])
    assert len(old_blob) == 3  # The original read API cannot select index two.
    selected = graph.search_domain_entries(
        case["query"], domain=case["config"]["domain"], limit=1
    )
    assert len(selected) == 1
    assert selected[0]["entry"] == old_blob[2]
    assert selected[0]["entry"] != old_blob[0]
    result = graph.expand(
        selected[0]["id"],
        max_depth=case["config"]["max_depth"],
        max_nodes=case["config"]["max_nodes"],
    )
    assert result["node_ids"][0] == GRAPHQL_ENTRY_ID
    assert "plumb/playbooks/graphql-depth-authz.md" in result["node_ids"]
    assert "claude-bug-bounty/skills/graphql-audit/SKILL.md" in result["node_ids"]
    assert "claude-red/Skills/web/offensive-graphql/SKILL.md" in result["node_ids"]
    assert result["missing_dependencies"] == []
    assert result["truncated"] is False


def test_relation_sidecar_rejects_stale_original_hash(graph: PackGraph) -> None:
    raw = json.loads(DEFAULT_PACK_RELATIONS_PATH.read_text(encoding="utf-8"))
    manipulated = deepcopy(raw)
    node = next(
        node for node in manipulated["nodes"] if node["id"] == LEGACY_OBJECT_ENTRY_ID
    )
    node["source"]["sha256"] = "0" * 64
    with pytest.raises(RelationValidationError, match="stale relation source hash"):
        PackGraph(graph.library, manipulated)
    assert json.loads(DEFAULT_PACK_RELATIONS_PATH.read_text(encoding="utf-8")) == raw


def test_original_pack_sha256_inventory_is_honest_and_unchanged(
    graph: PackGraph,
) -> None:
    manifest = json.loads(
        (graph.library.root / "manifest.json").read_text(encoding="utf-8")
    )
    original_items = [item for item in manifest["items"] if item["pack"] in ORIGINAL_PACKS]
    assert len(original_items) == 232
    before = {
        item["path"]: (graph.library.root / item["path"]).read_bytes()
        for item in original_items
    }
    for pack, expected in EXPECTED_ORIGINAL_INVENTORY_SHA256.items():
        inventory = "".join(
            item["sha256"] for item in original_items if item["pack"] == pack
        )
        assert hashlib.sha256(inventory.encode("ascii")).hexdigest() == expected
    for path, raw in before.items():
        item = next(item for item in original_items if item["path"] == path)
        assert len(raw) == item["bytes"]
        assert hashlib.sha256(raw).hexdigest() == item["sha256"]

    # Exercise the actual resolvers before repeating the independent disk census.
    graph.read_domain_entry(OBJECT_ENTRY_ID)
    graph.resolve_expert("vuln_ssrf")
    graph.resolve_taxonomy("CWE-918")
    graph.expand(OBJECT_ENTRY_ID, max_depth=3)
    after = {
        item["path"]: (graph.library.root / item["path"]).read_bytes()
        for item in original_items
    }
    assert after == before


def test_generated_sidecar_check_is_current_and_deterministic() -> None:
    repository = Path(__file__).resolve().parents[1]
    command = [sys.executable, "scripts/build_pack_graph.py", "--check"]
    first = subprocess.run(
        command, cwd=repository, check=True, capture_output=True, text=True
    )
    second = subprocess.run(
        command, cwd=repository, check=True, capture_output=True, text=True
    )
    assert first.stdout == second.stdout
    report = json.loads(first.stdout)
    assert report == {
        "check": True,
        "edges": 290,
        "ok": True,
        "omitted_optional_references": 0,
        "typed_nodes": 118,
    }
