import json
import subprocess
import sys

import pytest

from lasr.packs import PackError, PackLibrary
from lasr.store import EventStore
from lasr.tools import HuntScope, ToolExecutor


def test_all_items_have_version_stage_prereqs_and_contract():
    lib = PackLibrary.load()
    assert lib.verify()["ok"] is True
    items = lib.items()
    assert len(items) == 1015
    assert all(item.version and item.prerequisites
               and item.verification_contract for item in items)
    assert {item.stage for item in items} == {"starter", "guided", "advanced"}
    data = lib.get_item("lasr-specialists/playbooks/php-hunter.md").to_dict()
    assert data["version"] == "1.0.0" and data["stage"] == "guided"
    assert "written authorization" in data["prerequisites"]


def test_rules_kind_and_stage_filters():
    lib = PackLibrary.load()
    rules = lib.items(kind="rules")
    assert len(rules) == 6
    assert all(item.path.startswith("lasr-rules/rules/") for item in rules)
    hits = lib.search("scope", kind="rules", limit=10)
    assert hits and all(hit["kind"] == "rules" for hit in hits)
    assert all(hit["version"] and hit["stage"] for hit in hits)
    starter = lib.search("hunt", stage="starter", limit=10)
    assert starter and all(hit["stage"] == "starter" for hit in starter)
    read = lib.read(rules[0].id, max_chars=50_000)
    assert read["stage"] == "guided" and read["verification_contract"]
    parsed = json.loads(read["content"])
    assert parsed["rules"] and all(r["action"] for r in parsed["rules"])


def test_cli_pack_filters_and_tool_schema(tmp_path):
    cmd = [sys.executable, "-m", "lasr.cli", "packs", "search", "scope",
           "--kind", "rules", "--json"]
    out = subprocess.run(cmd, capture_output=True, text=True, check=True)
    results = json.loads(out.stdout)["results"]
    assert results and all(r["kind"] == "rules" for r in results)
    store = EventStore(tmp_path / "e.db")
    try:
        tools = ToolExecutor(store=store, run_id="cat",
                             workspace=tmp_path / "ws",
                             scope=HuntScope.build("http://127.0.0.1:9"),
                             approval_mode="allow")
        found = tools.execute("search_packs", {
            "query": "jwt", "pack": "lasr-specialists",
            "stage": "guided", "limit": 3})
        assert found.get("error") is None and found["results"]
        bad = tools.execute("search_packs", {"query": "jwt", "stage": "bogus"})
        assert bad.get("error") == "invalid_stage"
    finally:
        store.close()


def test_invalid_stage_in_manifest_is_rejected(tmp_path):
    from lasr.packs import _item_from_raw
    raw = {
        "id": "x/y.md", "pack": "plumb", "kind": "skill", "title": "T",
        "description": "", "domain": "d", "path": "x/y.md",
        "source_path": "s", "source_url": "u", "source_commit": "c",
        "license": "LASR-Original", "attribution": "LASR",
        "sha256": "a" * 64, "bytes": 1, "stage": "wizard",
    }
    with pytest.raises(PackError, match="invalid stage"):
        _item_from_raw(raw, {"plumb": type("P", (), {"id": "plumb"})()})
