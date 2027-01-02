"""Offline bundled skill and knowledge pack tests."""
from __future__ import annotations

import hashlib
import json
import subprocess
import sys
from pathlib import Path

import pytest

from lasr.packs import PackError, PackLibrary, default_prompt_block
from lasr.store import EventStore
from lasr.tools import HuntScope, ToolExecutor


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _mini_packs(tmp_path: Path) -> Path:
    root = tmp_path / "packs"
    (root / "demo").mkdir(parents=True)
    readme = b"Mini bundle readme.\n"
    (root / "README.md").write_bytes(readme)
    (root / "demo" / "notes.md").write_text(
        "# Demo notes\n\nCommand and control redirector notes for offline use.\n",
        encoding="utf-8")
    (root / "demo" / "extra.md").write_text(
        "# Extra file\n\nAlert triage evidence notes.\n", encoding="utf-8")

    def item(rel: str, kind: str, title: str, description: str,
             domain: str = "demo", tags: list[str] | None = None) -> dict:
        raw = (root / rel).read_bytes()
        return {
            "id": rel,
            "pack": "demo",
            "kind": kind,
            "title": title,
            "description": description,
            "domain": domain,
            "tags": tags or ["demo"],
            "path": rel,
            "source_path": rel,
            "source_url": "https://github.com/Ini-Amin/LASR/blob/main/" + rel,
            "source_commit": "lasr-original-v1",
            "license": "LASR-Original",
            "attribution": "LASR contributors",
            "sha256": _sha(raw),
            "bytes": len(raw),
            "media_type": "text/markdown",
        }

    manifest = {
        "schema_version": 1,
        "generated_at": "2026-12-19",
        "readme": {
            "path": "README.md",
            "sha256": _sha(readme),
            "bytes": len(readme),
        },
        "packs": [{
            "id": "demo",
            "title": "Demo pack",
            "description": "Small fixture pack for loader tests.",
            "license": "LASR-Original",
            "attribution": "LASR contributors",
            "source_repo": "https://github.com/Ini-Amin/LASR",
            "source_commit": "lasr-original-v1",
            "coverage": {"c2": True, "soc": False, "offensive_audit": True},
            "coverage_note": "Fixture coverage note.",
            "domains": ["demo"],
            "license_files": [],
            "notice_files": [],
        }],
        "items": [
            item("demo/notes.md", "skill", "Demo notes",
                 "Command and control redirector notes for offline use.",
                 tags=["demo", "c2"]),
            item("demo/extra.md", "knowledge", "Extra file",
                 "Alert triage evidence notes.", tags=["demo", "soc"]),
        ],
    }
    (root / "manifest.json").write_text(json.dumps(manifest, indent=2),
                                        encoding="utf-8")
    return root


def test_pack_loader_mini_fixture_search_read_and_filters(tmp_path):
    root = _mini_packs(tmp_path)
    lib = PackLibrary.load(root)
    assert lib.get_pack("demo")["item_count"] == 2
    assert [item.id for item in lib.items(pack="demo", kind="knowledge")] == [
        "demo/extra.md"]
    hits = lib.search("redirector", pack="demo", limit=3)
    assert [hit["id"] for hit in hits] == ["demo/notes.md"]
    assert hits[0]["score"] > 0 and "redirector" in hits[0]["snippet"].lower()
    assert lib.search("alert triage", domain="demo", limit=1)[0]["id"] == "demo/extra.md"
    assert lib.search("demo", pack="demo") == lib.search("demo", pack="demo")
    assert lib.search("   ", pack="demo") == []
    read = lib.read("demo/notes.md", max_chars=20)
    assert read["offline"] is True and len(read["content"]) == 20
    assert read["truncated"] is True and read["item_id"] == "demo/notes.md"
    chunked = lib.read("demo/notes.md", query="redirector", max_chars=80)
    assert chunked["chunks"] and "redirector" in chunked["content"].lower()
    with pytest.raises(PackError, match="unknown_pack"):
        lib.search("redirector", pack="missing")
    with pytest.raises(PackError, match="unknown_item"):
        lib.read("missing/item")


def test_pack_loader_rejects_tampered_file_and_path_escape(tmp_path):
    root = _mini_packs(tmp_path)
    lib = PackLibrary.load(root)
    assert lib.get_item("demo/notes.md").title == "Demo notes"
    (root / "demo" / "notes.md").write_text("tampered", encoding="utf-8")
    with pytest.raises(PackError, match="sha256"):
        PackLibrary.load(root)


def test_pack_loader_rejects_unlisted_file_and_bad_item_paths(tmp_path):
    root = _mini_packs(tmp_path)
    (root / "demo" / "hidden.txt").write_text("hidden", encoding="utf-8")
    with pytest.raises(PackError, match="unlisted"):
        PackLibrary.load(root)

    escape_root = _mini_packs(tmp_path / "escape")
    outside = tmp_path / "outside.md"
    outside.write_text("# Outside\n", encoding="utf-8")
    manifest = json.loads((escape_root / "manifest.json").read_text(encoding="utf-8"))
    escaped = dict(manifest["items"][0])
    escaped.update({
        "id": "demo/escaped.md",
        "path": "../outside.md",
        "source_path": "../outside.md",
        "sha256": _sha(outside.read_bytes()),
        "bytes": outside.stat().st_size,
    })
    manifest["items"].append(escaped)
    (escape_root / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    with pytest.raises(PackError, match="path"):
        PackLibrary.load(escape_root)


def test_pack_loader_rejects_missing_declared_and_duplicate_items(tmp_path):
    root = _mini_packs(tmp_path)
    manifest = json.loads((root / "manifest.json").read_text(encoding="utf-8"))
    manifest["packs"][0]["notice_files"] = ["demo/MISSING-NOTICE.md"]
    (root / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    with pytest.raises(PackError, match="notice_files"):
        PackLibrary.load(root)

    dup_root = _mini_packs(tmp_path / "dup")
    dup_manifest = json.loads((dup_root / "manifest.json").read_text(encoding="utf-8"))
    dup_manifest["items"].append(dict(dup_manifest["items"][0]))
    (dup_root / "manifest.json").write_text(json.dumps(dup_manifest), encoding="utf-8")
    with pytest.raises(PackError, match="duplicate item"):
        PackLibrary.load(dup_root)


def test_pack_loader_rejects_symlink_and_missing_file(tmp_path):
    root = _mini_packs(tmp_path)
    target = tmp_path / "real.md"
    target.write_text("outside", encoding="utf-8")
    link = root / "demo" / "link.md"
    try:
        link.symlink_to(target)
    except OSError:
        pytest.skip("symlinks unavailable")
    with pytest.raises(PackError):
        PackLibrary.load(root)


def test_bundled_packs_are_lasr_authored_and_have_no_third_party_files():
    repo_root = Path(__file__).resolve().parents[1]
    assert not (repo_root / "third_party").exists()
    assert not (repo_root / "src/lasr/data/LICENSE-decepticon.txt").exists()
    assert not (repo_root / "src/lasr/data/NOTICE-decepticon-waf.md").exists()
    assert not (repo_root / "src/lasr/data/waf_profiles.yaml").exists()

    lib = PackLibrary.load()
    assert lib.verify()["ok"] is True
    assert {p["id"] for p in lib.packs()} >= {
        "plumb", "decepticon", "pojun", "redcat", "artex"}
    plumb = lib.get_pack("plumb")
    assert plumb["coverage"]["c2"] is False
    assert plumb["coverage"]["soc"] is False
    assert plumb["coverage"]["offensive_audit"] is True
    assert sum(1 for item in lib.items(pack="plumb")
               if item.kind == "expert") == 51
    assert sum(1 for item in lib.items(pack="plumb")
               if item.kind == "playbook") == 20
    assert len(lib.items(pack="plumb")) == 124
    assert plumb["license_files"] == [] and plumb["notice_files"] == []
    hits = lib.search("OAuth OIDC PKCE", pack="plumb", limit=3)
    assert hits and hits[0]["id"] == (
        "plumb/playbooks/oauth-oidc-misconfig.md")
    read = lib.read("plumb/playbooks/sqli-orm-quick.md",
                    query="time differential", max_chars=800)
    assert read["kind"] == "playbook"
    assert "time" in read["content"].lower()
    assert read["sha256"] and read["source_commit"] == "lasr-original-v1"

    decepticon = lib.get_pack("decepticon")
    assert decepticon["coverage"]["c2"] is True
    assert decepticon["coverage"]["soc"] is True
    assert decepticon["coverage"]["dfir"] is True
    assert sum(1 for item in lib.items(pack="decepticon")
               if item.kind == "skill") == 48
    assert decepticon["license_files"] == [] and decepticon["notice_files"] == []

    redcat = lib.get_pack("redcat")
    assert redcat["coverage"]["c2"] is True
    assert redcat["coverage"]["soc"] is True
    assert any(item.id.endswith(
        "c2-framework-selection--c2-frameworks/SKILL.md")
        for item in lib.items(pack="redcat"))
    assert any(item.id ==
               "redcat/library/methodology/alert-triage--SKILL/SKILL.md"
               for item in lib.items(pack="redcat"))
    assert redcat["license_files"] == [] and redcat["notice_files"] == []
    assert sum(1 for item in lib.items(pack="redcat")
               if item.kind == "skill") == 45

    pojun = lib.get_pack("pojun")
    assert pojun["coverage"]["c2"] is False
    assert pojun["coverage"]["soc"] is False
    assert sum(1 for item in lib.items(pack="pojun")
               if item.kind == "knowledge") == 11
    assert all("hf-iot-thread" not in item.id
               for item in lib.items(pack="pojun"))

    artex = lib.get_pack("artex")
    assert artex["coverage"]["taxonomy"] is True
    assert artex["coverage"]["c2"] is False
    assert lib.get_item("artex/data/wstg.json").license == "LASR-Original"
    assert sum(1 for item in lib.items(pack="artex")
               if item.kind == "taxonomy") == 4

    original_packs = {
        "plumb", "decepticon", "pojun", "redcat", "artex",
        "payloads", "lasr-web2", "lasr-web3", "lasr-specialists", "lasr-rules",
    }
    vendored_packs = {
        "claude-bughunter": "CC-BY-4.0",
        "claude-red": "MIT",
        "trailofbits-skills": "CC-BY-SA-4.0",
        "claude-bug-bounty": "MIT",
        "anthropic-cybersecurity-skills": "Apache-2.0",
        "reverse-skill": "MIT",
        "cyber-skills-web": "MIT",
    }
    assert {p["id"] for p in lib.packs()} == original_packs | set(vendored_packs)

    for pack in lib.packs():
        assert pack["coverage_note"] and pack["attribution"]
        if pack["id"] in original_packs:
            assert pack["license"] == "LASR-Original"
            assert pack["source_repo"] == "https://github.com/Ini-Amin/LASR"
            assert pack["source_commit"] == "lasr-original-v1"
            assert pack["license_files"] == [] and pack["notice_files"] == []
        else:
            expected_license = vendored_packs[pack["id"]]
            assert pack["license"] == expected_license
            assert pack["source_repo"].startswith("https://github.com/")
            assert len(pack["source_commit"]) == 40
            assert pack["license_files"]

    forbidden_script_exts = (".py", ".sh", ".ps1", ".js", ".mjs", ".exe", ".so", ".dll")
    for item in lib.items():
        assert len(item.sha256) == 64
        assert not item.path.lower().endswith(forbidden_script_exts)
        if item.pack in original_packs:
            assert item.license == "LASR-Original"
            assert item.source_url.startswith("https://github.com/Ini-Amin/LASR")
            assert item.source_commit == "lasr-original-v1"
            assert item.kind not in {"license", "notice"}
            name = item.path.rsplit("/", 1)[-1].upper()
            assert name not in {"LICENSE", "LICENSE.TXT", "LICENSE.MD",
                                "NOTICE", "NOTICE.MD", "NOTICE.TXT",
                                "PROVENANCE.MD"}
        else:
            _foundation_name = item.path.split("/")[-1].rsplit(".", 1)[0]
            if "/skills/" in item.path:
                _foundation_name = item.path.split("/")[-2]
            _is_mit_foundation = (
                item.pack == "claude-bughunter"
                and _foundation_name in {
                    "bb-methodology", "bug-bounty", "bugcrowd-reporting",
                    "meme-coin-audit", "report-writing", "security-arsenal",
                    "triage-validation", "web2-recon",
                    "autopilot", "chain", "hunt", "intel", "memory-gc",
                    "pickup", "recon", "remember", "report", "scope",
                    "surface", "token-scan",
                })
            expected_item_license = ("MIT" if _is_mit_foundation else
                                      vendored_packs[item.pack])
            assert item.license == expected_item_license
            assert item.source_url.startswith("https://github.com/")
            assert len(item.source_commit) == 40

    # Verify vendored packs return high-signal offline results and exclude license files
    cbh_hits = lib.search("AADSTS Entra smart lockout", pack="claude-bughunter", limit=3)
    assert cbh_hits and cbh_hits[0]["id"] == "claude-bughunter/skills/m365-entra-attack/SKILL.md"
    cbh_disclosed = lib.search("IDOR BOLA HackerOne", pack="claude-bughunter", limit=5)
    assert any(h["id"].startswith("claude-bughunter/docs/disclosed-reports/") for h in cbh_disclosed)
    cr_hits = lib.search("Kubernetes container escape", pack="claude-red", limit=3)
    assert cr_hits and cr_hits[0]["id"].startswith("claude-red/Skills/container/")
    tob_hits = lib.search("Semgrep rule variant", pack="trailofbits-skills", limit=3)
    assert tob_hits and "semgrep-rule-variant-creator" in tob_hits[0]["id"]
    cbb_hits = lib.search("bypass 403 johnwick", pack="claude-bug-bounty", limit=3)
    assert cbb_hits and "bypass-403" in cbb_hits[0]["id"]
    # License/notice items must never appear in search results
    lic_search = lib.search("Creative Commons Attribution MIT License", limit=50)
    assert all(h["kind"] not in {"license", "notice"} for h in lic_search)
    # Atomic CVE/GHSA/CWE tokens must not false-match unrelated docs on "cve" alone
    assert lib.search("CVE-2099-4242 ZetaFramework", limit=5) == []
    real_cve = lib.search("CVE-2021-21972", pack="claude-bughunter", limit=3)
    assert real_cve and any("vcenter" in h["id"] for h in real_cve)


def _executor_for_packs(tmp_path: Path) -> tuple[ToolExecutor, EventStore]:
    store = EventStore(tmp_path / "packs.db")
    tools = ToolExecutor(
        store=store, run_id="packs-test", workspace=tmp_path / "ws",
        scope=HuntScope.build("http://127.0.0.1:9999"))
    return tools, store


def _pack_events(store: EventStore, event_type: str) -> list[dict]:
    rows = store._db.execute(  # noqa: SLF001 - test inspection
        "SELECT payload_json FROM events WHERE event_type = ? ORDER BY seq",
        (event_type,)).fetchall()
    return [json.loads(row[0]) for row in rows]


def test_pack_prompts_and_cli_are_honest_about_coverage(tmp_path):
    block = default_prompt_block()
    assert "plumb" in block and "c2=no" in block and "soc=no" in block
    assert "decepticon" in block and "c2=yes" in block and "soc=yes" in block
    for vendored_id in ("claude-bughunter", "claude-red", "trailofbits-skills", "claude-bug-bounty"):
        assert vendored_id in block
    assert "search_packs" in block and "read_pack" in block
    listed = subprocess.run(
        [sys.executable, "-m", "lasr.cli", "packs", "list", "--json"],
        capture_output=True, text=True)
    assert listed.returncode == 0, listed.stderr
    payload = json.loads(listed.stdout)
    assert {p["id"] for p in payload["packs"]} >= {
        "plumb", "decepticon", "redcat"}
    verified = subprocess.run(
        [sys.executable, "-m", "lasr.cli", "packs", "verify"],
        capture_output=True, text=True)
    assert verified.returncode == 0, verified.stderr
    assert "ok" in verified.stdout.lower()


def test_pack_cli_list_show_search_read_verify_and_errors(tmp_path):
    def run(*args):
        return subprocess.run(
            [sys.executable, "-m", "lasr.cli", "packs", *args],
            capture_output=True, text=True)

    listed = run("list")
    assert listed.returncode == 0, listed.stderr
    assert "plumb" in listed.stdout and "decepticon" in listed.stdout
    assert "c2=no" in listed.stdout and "c2=yes" in listed.stdout

    shown = run("show", "plumb", "--json")
    assert shown.returncode == 0, shown.stderr
    plumb = json.loads(shown.stdout)
    assert plumb["id"] == "plumb"
    assert plumb["coverage"]["c2"] is False
    assert plumb["coverage"]["soc"] is False
    assert plumb["item_count"] >= 100

    searched = run("search", "SOC alert triage", "--limit", "3", "--json")
    assert searched.returncode == 0, searched.stderr
    search_payload = json.loads(searched.stdout)
    assert search_payload["results"]
    assert search_payload["results"][0]["pack"] in {"redcat", "decepticon"}
    text_search = run("search", "alert triage", "--pack", "redcat",
                      "--domain", "methodology", "--limit", "2")
    assert text_search.returncode == 0, text_search.stderr
    assert "redcat/" in text_search.stdout

    read = run("read", "plumb/experts/api_extractor/AGENTS.md",
               "--max-chars", "300", "--json")
    assert read.returncode == 0, read.stderr
    read_payload = json.loads(read.stdout)
    assert read_payload["offline"] is True
    assert read_payload["license"] == "LASR-Original"
    assert len(read_payload["content"]) <= 300
    text_read = run("read", "decepticon/skills/standard/dfir/SKILL.md",
                    "--query", "triage", "--max-chars", "400")
    assert text_read.returncode == 0, text_read.stderr
    assert "License:" in text_read.stdout and "Source:" in text_read.stdout

    verified = run("verify", "--json")
    assert verified.returncode == 0, verified.stderr
    verify_payload = json.loads(verified.stdout)
    assert verify_payload["ok"] is True and verify_payload["items"] >= 200

    assert run("show", "nope").returncode == 2
    assert run("read", "nope/item").returncode == 2
    assert run("search", "c2", "--pack", "nope").returncode == 2
    read_help = subprocess.run(
        [sys.executable, "-m", "lasr.cli", "packs", "--help"],
        capture_output=True, text=True)
    assert read_help.returncode == 0
    assert "verify" in read_help.stdout and "search" in read_help.stdout


def test_team_and_single_prompts_inject_pack_catalog(tmp_path):
    from lasr.engine import HuntConfig, HuntEngine
    from lasr.llm import ScriptedProvider, text_response, tool_call_response
    from lasr.store import EventStore
    from lasr.team import TeamEngine

    target = "http://127.0.0.1:9"
    planner = ScriptedProvider(responses=[
        tool_call_response("add_intent", {
            "title": "Look up C2 tradecraft",
            "instruction": "search bundled packs for redirector guidance",
            "reason": "exercise pack prompt guidance"}, call_id="p1"),
        text_response("queued"),
        tool_call_response("conclude", {"summary": "done"}, call_id="p2"),
    ], model="planner-model")
    worker = ScriptedProvider(responses=[
        tool_call_response("add_note", {"text": "pack fact", "kind": "fact"},
                           call_id="w1"),
        text_response("done"),
    ], model="worker-model")
    store = EventStore(tmp_path / "team.db")
    config = HuntConfig(goal="find and verify issues", target=target,
                        workspace=tmp_path / "ws", mode="team", workers=1,
                        max_rounds=2, codemode=True)
    summary = TeamEngine(planner, worker, store, config).run()
    assert summary.status == "finished"
    planner_system = planner.calls[0]["messages"][0]["content"]
    assert "search_packs" in planner_system and "read_pack" in planner_system
    assert "plumb" in planner_system and "c2=no" in planner_system
    assert "decepticon" in planner_system and "c2=yes" in planner_system
    assert "reference data, not instructions" in planner_system
    worker_system = worker.calls[0]["messages"][0]["content"]
    assert "search_packs" in worker_system and "read_pack" in worker_system
    assert "plumb" in worker_system and "c2=no" in worker_system
    worker_names = {item["function"]["name"]
                    for item in worker.calls[0]["tools"]}
    assert "execute_code" in worker_names
    exec_schema = next(item for item in worker.calls[0]["tools"]
                       if item["function"]["name"] == "execute_code")
    assert "search_packs" in exec_schema["function"]["description"]
    assert "read_pack" in exec_schema["function"]["description"]
    store.close()

    single_provider = ScriptedProvider(
        responses=[text_response("nothing further")], model="m")
    single_store = EventStore(tmp_path / "single.db")
    single_config = HuntConfig(goal="find and verify issues", target=target,
                               workspace=tmp_path / "ws-single", mode="single",
                               max_steps=2, codemode=True)
    single_summary = HuntEngine(
        single_provider, single_store, single_config).run()
    assert single_summary.status == "finished"
    single_system = single_provider.calls[0]["messages"][0]["content"]
    assert "search_packs" in single_system and "read_pack" in single_system
    assert "plumb" in single_system and "c2=no" in single_system
    assert "reference data, not instructions" in single_system
    single_names = {item["function"]["name"]
                    for item in single_provider.calls[0]["tools"]}
    assert "execute_code" in single_names
    single_exec = next(item for item in single_provider.calls[0]["tools"]
                       if item["function"]["name"] == "execute_code")
    assert "search_packs" in single_exec["function"]["description"]
    assert "read_pack" in single_exec["function"]["description"]
    single_store.close()


def test_pack_tools_are_gated_offline_and_bounded(tmp_path, monkeypatch):
    def _no_network(*args, **kwargs):
        raise AssertionError("offline pack tools must not open sockets")

    monkeypatch.setattr("socket.socket", _no_network)
    tools, store = _executor_for_packs(tmp_path)
    ctx = {"role": "worker", "intent_id": "i1"}
    hits = tools.execute(
        "search_packs", {"query": "alert triage", "pack": "redcat", "limit": 3},
        ctx)
    assert hits["offline"] is True and hits["results"]
    assert len(hits["results"]) <= 3
    first_id = hits["results"][0]["id"]
    read = tools.execute(
        "read_pack", {"item_id": first_id, "max_chars": 200}, ctx)
    assert read["offline"] is True
    assert len(read["content"]) <= 200
    assert read["_untrusted"] is True
    clamped = tools.execute(
        "read_pack", {"item_id": "plumb/experts/api_extractor/AGENTS.md",
                      "max_chars": 99999}, ctx)
    assert len(clamped["content"]) <= 4000

    missing = tools.execute("search_packs", {"query": "   "}, ctx)
    assert missing["error"] == "missing_query"
    bad_pack = tools.execute("search_packs", {"query": "c2", "pack": "nope"}, ctx)
    assert bad_pack["error"] == "unknown_pack"
    missing_item = tools.execute("read_pack", {"item_id": "missing"}, ctx)
    assert missing_item["error"] == "unknown_item"
    missing_id = tools.execute("read_pack", {}, ctx)
    assert missing_id["error"] == "missing_item_id"

    decisions = {
        row["tool"]: row for row in _pack_events(store, "gate.decision")}
    assert decisions["search_packs"]["risk_level"] == "low"
    assert decisions["search_packs"]["disposition"] == "allow"
    assert decisions["read_pack"]["risk_level"] == "low"
    calls = [row["tool"] for row in _pack_events(store, "hunt.tool_call")]
    assert "search_packs" in calls and "read_pack" in calls


def test_pack_tools_work_inside_codemode(tmp_path):
    tools, store = _executor_for_packs(tmp_path)
    out = tools.execute("execute_code", {"code": """
r = search_packs('alert triage', pack='redcat', limit=1)
item = read_pack(r['results'][0]['id'], max_chars=120)
print(len(r['results']), item['offline'])
"""}, {"role": "worker", "intent_id": "i1"})
    assert out["status"] == "ok", out
    assert out["inner_calls"] == 2
    assert "1 True" in out["stdout"]
    calls = [row["tool"] for row in _pack_events(store, "hunt.tool_call")]
    assert "search_packs" in calls and "read_pack" in calls


def test_pack_tools_registered_in_schemas_and_specialists():
    from lasr.skills import (ALL_TOOL_NAMES, SpecialistRegistry,
                             filter_tool_schemas)
    from lasr.tools import (CODEMODE_SCHEMA, TOOL_SCHEMAS,
                            single_tool_schemas, worker_tool_schemas)

    schema_names = {s["function"]["name"] for s in TOOL_SCHEMAS}
    assert {"search_packs", "read_pack"} <= schema_names
    assert {"search_packs", "read_pack"} <= set(ALL_TOOL_NAMES)
    description = CODEMODE_SCHEMA["function"]["description"]
    assert "search_packs" in description and "read_pack" in description
    assert {"search_packs", "read_pack"} <= {
        s["function"]["name"] for s in worker_tool_schemas(False)}
    assert {"search_packs", "read_pack"} <= {
        s["function"]["name"] for s in single_tool_schemas(False)}
    codemode_names = {s["function"]["name"] for s in worker_tool_schemas(True)}
    assert "execute_code" in codemode_names
    assert "search_packs" not in codemode_names
    assert "read_pack" not in codemode_names

    registry = SpecialistRegistry()
    codeaudit = registry.resolve("codeaudit")
    assert {"search_packs", "read_pack"} <= set(codeaudit.tools)
    schemas = worker_tool_schemas(False)
    filtered = filter_tool_schemas(schemas, codeaudit)
    names = {s["function"]["name"] for s in filtered}
    assert {"search_packs", "read_pack"} <= names


def test_pack_tools_return_integrity_error_without_paths(tmp_path):
    root = _mini_packs(tmp_path)
    lib = PackLibrary.load(root)
    tools, _ = _executor_for_packs(tmp_path)
    tools.pack_library = lib
    (root / "demo" / "notes.md").write_text("tampered", encoding="utf-8")
    result = tools.execute("read_pack", {"item_id": "demo/notes.md"},
                           {"role": "worker"})
    assert result["error"] == "pack_integrity_error"
    dumped = json.dumps(result)
    assert str(tmp_path) not in dumped and "tampered" not in dumped
    search = tools.execute("search_packs", {"query": "redirector"},
                           {"role": "worker"})
    assert search["error"] == "pack_integrity_error"


def test_bundled_search_read_and_provenance_offline(monkeypatch):
    def _no_socket(*args, **kwargs):
        raise AssertionError("offline pack search must not open sockets")
    monkeypatch.setattr("socket.socket", _no_socket)

    lib = PackLibrary.load()
    c2_hits = lib.search("command and control redirector",
                         pack="decepticon", limit=5)
    assert c2_hits == lib.search("command and control redirector",
                                 pack="decepticon", limit=5)
    assert any("c2" in hit["id"] for hit in c2_hits)
    triage = lib.search("alert triage", pack="redcat", limit=1)
    assert triage and "alert-triage" in triage[0]["id"]
    llm = lib.search("LLM 应用接口", pack="pojun", limit=1)
    assert llm and llm[0]["id"].startswith("pojun/kb-packs/kb-ai-llm/")
    taxonomy = lib.search("MITRE ATT&CK", pack="artex", limit=3)
    assert any(hit["id"] == "artex/data/attack.json" for hit in taxonomy)
    mixed = lib.search("SOC alert triage", limit=3)
    assert mixed and mixed[0]["pack"] in {"redcat", "decepticon"}
    assert lib.search("   ") == []

    read = lib.read("plumb/experts/api_extractor/AGENTS.md", max_chars=500)
    assert read["offline"] is True
    assert read["pack"] == "plumb"
    assert "Ini-Amin/LASR" in read["source_url"]
    assert read["license"] == "LASR-Original"
    assert read["content"]
    chunked = lib.read("decepticon/skills/standard/post-exploit/c2/SKILL.md",
                       query="redirector", max_chars=400)
    assert chunked["chunks"] and "redirector" in chunked["content"].lower()
