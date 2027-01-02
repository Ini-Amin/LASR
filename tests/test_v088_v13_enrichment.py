"""v0.88 LASR enrichment tests: v13-derived payloads, lasr-web2 pack, attack catalog."""
from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

from lasr.attack_catalog import query_catalog, load_catalog
from lasr.harness_mcp import TOOLS

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
from ingest_v13 import _bug_class, _extract_cards, _payload_from_call  # noqa: E402


def test_v13_ssrf_and_graphql_extraction():
    records = [json.loads(l) for l in (
        ROOT / "artifacts" / "datasets-v13" / "lasr-web2-agent-v13.jsonl"
    ).open() if l.strip()]
    cards = _extract_cards(records)
    ssrf = [c["payload"] for c in cards.get("ssrf", [])]
    assert any("2852039166" in p for p in ssrf)
    assert any("0xA9FEA9FE" in p for p in ssrf)
    assert any("::ffff:169.254.169.254" in p for p in ssrf)
    assert any("0251.0376.0251.0376" in p for p in ssrf)
    graph = " ".join(c["payload"] for c in cards.get("graphql", []))
    assert "systemDiagnostics" in graph
    assert "negative" not in cards.get("business_logic", [{}])[0].get("payload", "")
    assert any("quantity" in c.get("payload", "") for c in cards.get("business_logic", []))
    assert not any("securityQuestion" in c.get("payload", "")
                   for c in cards.get("business_logic", []))


def test_open_redirect_and_csrf_shapes():
    payload = _payload_from_call(
        {"method": "GET", "path": "/redirect?to=https://evil.example"},
        "open_redirect")
    assert payload == ("/redirect?to=https://evil.example", "none")
    csrf = _payload_from_call(
        {"method": "DELETE", "path": "/api/users/2"}, "csrf")
    assert csrf[1] == "none"
    assert "no CSRF token" in csrf[0]


def test_login_body_not_a_payload():
    assert _payload_from_call(
        {"method": "POST", "path": "/rest/user/login",
         "body": '{"email":"x@y.z","password":"pw"}'}, "auth") is None


def test_catalog_query_filters_and_relevant_signals():
    out = query_catalog("ssrf", "metadata", limit=100)
    assert out["count"] > 0
    assert any("169.254.169.254" in e["payload"] for e in out["results"])
    gql = query_catalog("graphql", limit=100)
    assert any("systemDiagnostics" in e["payload"] for e in gql["results"])
    empty = query_catalog("not_a_real_class")
    assert empty["count"] == 0


def test_pack_manifest_entries_have_hashes_and_web2_registered():
    manifest = json.loads((ROOT / "src" / "lasr" / "data" / "packs" / "manifest.json")
                          .read_text())
    payloads = [i for i in manifest["items"] if i.get("pack") == "payloads"]
    assert len(payloads) >= 19
    assert all(i.get("sha256") and i.get("bytes") for i in payloads)
    new_card_ids = {i["id"] for i in payloads}
    assert "payloads/actuator.json" in new_card_ids
    assert "payloads/business_logic.json" in new_card_ids
    assert "payloads/mcp.json" in new_card_ids
    assert "payloads/csrf.json" in new_card_ids
    web2 = [i for i in manifest["items"] if i.get("pack") == "lasr-web2"]
    assert len(web2) >= 14
    assert any(i["path"].endswith(".md") and i["kind"] == "skill" for i in web2)
    assert any(i["kind"] == "playbook" for i in web2)
    # every newly registered Web2 document exists on disk
    for item in web2:
        assert (ROOT / "src" / "lasr" / "data" / "packs" / item["path"]).exists()


def test_cli_attack_catalog_grouped_help():
    from lasr.cli import build_parser
    from lasr.cli_ux import format_grouped_root_help
    help_text = format_grouped_root_help(build_parser(), color=False)
    assert "attack-catalog" in help_text
    assert "\nOther:\n" not in help_text


def test_tools_still_use_single_verifier_mode_source():
    assert next(t for t in TOOLS if t.get("name") == "exploit_verify")
