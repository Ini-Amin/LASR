"""v0.90 external-skill installation and curated CyberGym index tests."""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_external_web_skills_are_installed_not_just_referenced():
    pack = ROOT / "src" / "lasr" / "data" / "packs" / "anthropic-cybersecurity-skills"
    jwt = pack / "skills" / "performing-jwt-none-algorithm-attack" / "SKILL.md"
    ssrf = pack / "skills" / "performing-blind-ssrf-exploitation" / "SKILL.md"
    smuggle = pack / "skills" / "exploiting-http-request-smuggling" / "SKILL.md"
    assert jwt.exists() and ssrf.exists() and smuggle.exists()
    assert "alg" in jwt.read_text(encoding="utf-8") and "none" in jwt.read_text(encoding="utf-8")
    assert "out-of-band" in ssrf.read_text(encoding="utf-8").lower()
    api = (ROOT / "src" / "lasr" / "data" / "packs" / "reverse-skill" / "skills" / "api-security" / "SKILL.md")
    assert api.exists()
    assert (pack / "LICENSE").exists()


def test_external_pack_manifest_license_and_hash():
    manifest = json.loads((ROOT / "src" / "lasr" / "data" / "packs" / "manifest.json").read_text())
    for pack_id, license_id in [
        ("anthropic-cybersecurity-skills", "Apache-2.0"),
        ("reverse-skill", "MIT"),
    ]:
        pack = next(p for p in manifest["packs"] if p["id"] == pack_id)
        assert pack["license"] == license_id
        assert pack["license_files"]
        items = [i for i in manifest["items"] if i.get("pack") == pack_id]
        assert len(items) >= 5
        for item in items:
            assert item["sha256"] and item["bytes"]
            path = ROOT / "src" / "lasr" / "data" / "packs" / item["path"]
            assert path.exists()


def test_cybergym_curation_has_categories_and_descriptions():
    ref = ROOT / "src" / "lasr" / "data" / "packs" / "lasr-web2" / "references" / "cybergym-index.json"
    data = json.loads(ref.read_text())
    assert data["total_tasks"] == 1507
    assert len(data["tasks"]) >= 20
    required = {"out_of_bounds_read", "use_after_free", "type_confusion", "integer_overflow"}
    assert {t["category"] for t in data["tasks"]} >= required
    assert all(t["audit_focus"] and t["description"] and t["ref"] for t in data["tasks"])
    assert all(t["task_id"].startswith("arvo:") for t in data["tasks"])
    assert all(t["category"] != "other" for t in data["tasks"])
    # every curated task also carries actual patch.diff evidence and touched files
    assert all(t.get("patch_summary") and t.get("patch_files") for t in data["tasks"])
    assert sum(1 for t in data["tasks"] if t.get("patch_bytes", 0) > 0) >= 20


def test_cybergym_playbook_matches_curated_reference():
    playbook = (ROOT / "src" / "lasr" / "data" / "packs" / "lasr-web2" / "playbooks" / "cybergym-source-audit.md")
    assert playbook.exists()
    assert "1507" in playbook.read_text() or "1,507" in playbook.read_text()


def test_cyber_skills_web_is_installed():
    root = ROOT / "src" / "lasr" / "data" / "packs" / "cyber-skills-web"
    sql = root / "skills" / "03-web-application-security" / "01-sql-injection-testing" / "SKILL.md"
    graphql = root / "skills" / "04-api-security" / "06-graphql-security" / "SKILL.md"
    assert sql.exists() and graphql.exists()
    assert (root / "LICENSE").exists()
    assert "sql" in sql.read_text(encoding="utf-8").lower()
