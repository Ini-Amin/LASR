import json
import subprocess
import sys
from collections import Counter

from lasr.packs import PackLibrary
from lasr.tools import HuntScope, ToolExecutor
from lasr.store import EventStore


def test_web3_pack_is_verified_and_complete():
    lib = PackLibrary.load()
    assert lib.verify()["ok"] is True
    assert "lasr-web3" in {p["id"] for p in lib.packs()}
    items = lib.items(pack="lasr-web3")
    assert len(items) == 7
    assert Counter(item.kind for item in items) == Counter({
        "skill": 2, "knowledge": 1, "playbook": 1,
        "expert": 1, "reference": 1, "taxonomy": 1})
    hits = lib.search("reentrancy oracle flash loan", pack="lasr-web3", limit=5)
    assert hits
    assert any("knowledge/entries.json" in hit["id"] for hit in hits)


def test_web3_knowledge_and_swc_taxonomy_shape():
    lib = PackLibrary.load()
    kb = json.loads(lib.read(
        "lasr-web3/knowledge/entries.json", max_chars=50_000)["content"])
    assert len(kb) == 8
    assert all(entry.get("checks") and entry.get("tags") for entry in kb)
    titles = " ".join(entry["title"].lower() for entry in kb)
    for term in ("reentrancy", "authorization", "arithmetic", "proxy",
                 "oracle", "signature", "ordering", "gas"):
        assert term in titles
    swc = json.loads(lib.read("lasr-web3/taxonomy/swc.json",
                              max_chars=50_000)["content"])
    assert swc["schema_version"] == 1 and len(swc["items"]) >= 6
    assert all(item.get("cwe") and item.get("check") for item in swc["items"])


def test_web3_pack_is_methodology_only():
    lib = PackLibrary.load()
    content = "\n".join(
        lib.read(item.id, max_chars=50_000)["content"]
        for item in lib.items(pack="lasr-web3"))
    lowered = content.lower()
    for forbidden in ("pragma solidity", "hardhat.config", "private_key=",
                      "mnemonic phrase", "rpc url", "0xdeadbeef"):
        assert forbidden not in lowered


def test_web3_cli_and_pack_tools(tmp_path):
    cmd = [sys.executable, "-m", "lasr.cli", "packs", "search",
           "reentrancy", "--pack", "lasr-web3", "--json"]
    out = subprocess.run(cmd, capture_output=True, text=True, check=True)
    assert any("lasr-web3" in hit["id"]
               for hit in json.loads(out.stdout)["results"])
    store = EventStore(tmp_path / "e.db")
    try:
        tools = ToolExecutor(store=store, run_id="w3",
                             workspace=tmp_path / "ws",
                             scope=HuntScope.build("http://127.0.0.1:9"),
                             approval_mode="allow")
        found = tools.execute("search_packs", {
            "query": "flash loan oracle", "pack": "lasr-web3", "limit": 3})
        assert found.get("error") is None and found.get("results")
        read = tools.execute("read_pack", {
            "item_id": "lasr-web3/skills/standard/analyst/smart-contract/SKILL.md"})
        assert "Smart Contract Security Assessment" in read.get("content", "")
    finally:
        store.close()
