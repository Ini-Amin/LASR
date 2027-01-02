"""v0.89 additional-source enrichment tests: Q&A payloads, instruct, disclosed cards, references."""
from __future__ import annotations

import json
import sys
from pathlib import Path

from lasr.attack_catalog import query_catalog
import re

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
from enrich_sources import (  # noqa: E402
    disclosed_cards, extract_hf_text, extract_instruct, extract_qa,
)


def test_qa_payload_is_offensive_not_defensive_code():
    cards = extract_qa("/home/amen/Downloads/security_audit_qa.jsonl")
    ssrf = [c["payload"] for c in cards.get("ssrf", [])]
    assert any("2130706433" in p or "169.254.169.254" in p for p in ssrf)
    # generic dependency-manager 'secure code' must not appear as payload cards
    all_payloads = "\n".join(c["payload"] for group in cards.values() for c in group)
    assert "VULNERABLE CODE" not in all_payloads
    assert len(cards) >= 4


def test_instruct_metadata_and_smarty_items():
    cards = extract_instruct(
        ROOT / "artifacts" / "datasets-v13" / "lasr-web2-instruct-v13.jsonl")
    ssrf = [c for c in cards.get("ssrf", [])]
    assert any("hetzner/v1/metadata" in c["payload"] for c in ssrf)
    ssti = [c for c in cards.get("ssti", [])]
    assert any(c["tech"] == "smarty" for c in ssti)


def test_hf_text_has_web_payload_examples():
    cards = extract_hf_text("/tmp/h1kg-text.jsonl")
    assert cards
    assert any("169.254" in c["payload"] for c in cards.get("ssrf", []))
    # no fragmentary bearer/Auth token strings should be accepted
    assert all(not re.search(r"Bearer\s+[A-Za-z0-9._-]{16,}", c["payload"])
               for group in cards.values() for c in group)


def test_disclosed_cards_reference_report_urls_and_payload_shapes():
    disclosed = disclosed_cards()
    assert len(disclosed["graphql"]) == 3
    where = next(c for c in disclosed["graphql"] if c["source"] == "h1:3782701")
    assert "$where" in where["payload"] and "new Error" in where["payload"]
    assert where["bug_class"] == "graphql"
    auth = disclosed["auth"][0]
    assert "authorization_code" in auth["payload"]
    assert auth["url"].endswith("3734676")


def test_references_and_manifest_registered():
    ref_dir = ROOT / "src" / "lasr" / "data" / "packs" / "lasr-web2" / "references"
    h1 = json.loads((ref_dir / "h1-index.json").read_text())
    assert len(h1["entries"]) >= 400
    sources = json.loads((ref_dir / "external-skill-sources.json").read_text())
    assert any("Anthropic-Cybersecurity-Skills" in e["source_url"] for e in sources["entries"])
    cyber = json.loads((ref_dir / "cybergym-index.json").read_text())
    assert cyber["total_tasks"] == 1507
    assert len(cyber["tasks"]) >= 20
    playbook = ref_dir.parent / "playbooks" / "cybergym-source-audit.md"
    assert playbook.exists()
    manifest = json.loads((ROOT / "src" / "lasr" / "data" / "packs" / "manifest.json").read_text())
    references = [i for i in manifest["items"]
                  if i.get("pack") == "lasr-web2" and i.get("kind") == "reference"]
    assert len(references) >= 3
    for item in references:
        if item["path"].endswith(".json"):
            assert item["media_type"] == "application/json"
        else:
            assert item["media_type"] == "text/markdown"
        assert (ROOT / "src" / "lasr" / "data" / "packs" / item["path"]).exists()


def test_payload_packs_no_token_noise():
    dump = "\n".join(
        (ROOT / "src" / "lasr" / "data" / "packs" / "payloads" / f"{name}.json").read_text()
        for name in ("ssrf", "xss", "graphql", "deserialization"))
    # avoid markdown image/blog/CTF-log styles in payload cards
    assert "┌──" not in dump and "tshark -r" not in dump
    assert "picoCTF" not in dump
