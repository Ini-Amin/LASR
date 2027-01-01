"""Tests for vendor WAF profiles (fallback ladder priors) and the SQLite asset->skill graph."""
from __future__ import annotations

from lasr import waf_profiles
from lasr.asset_skill_graph import (AssetSkillGraph, suggest_skills,
                                    suggest_for_url)
from lasr.waf import WafResilience


def _block(vendor: str = "cloudflare") -> list[dict]:
    return [{
        "signal": "waf_blocking", "status": 403, "vendor": vendor,
        "confidence": "high", "detail": "challenge",
        "evidence": ["header:cf-mitigated"],
    }]


def test_profiles_loaded_and_alias_resolved():
    vendors = waf_profiles.list_vendors()
    assert "cloudflare" in vendors and "aws" in vendors and "akamai" in vendors
    assert waf_profiles.vendor_key("cloudflare_turnstile") == "cloudflare"
    assert waf_profiles.vendor_key("aws_waf") == "aws"
    assert waf_profiles.vendor_key("nope_vendor") == ""
    assert waf_profiles.get_profile("cloudflare")["fallback_when_challenge"]


def test_url_transform_mobile_subdomain_and_referer_strategies():
    variants = waf_profiles.url_transform_variants(
        "https://www.example.test/path?x=1", order=["original", "mobile_subdomain"])
    assert [v["transform"] for v in variants] == ["original", "mobile_subdomain"]
    assert variants[1]["url"] == "https://m.example.test/path?x=1"
    # No www -> no mobile candidate (original only)
    only = waf_profiles.url_transform_variants("https://example.test/a")
    assert [v["transform"] for v in only] == ["original"]
    assert waf_profiles.referer_value("self_root", "https://www.example.test/p?q=1") \
        == "https://www.example.test/"
    assert waf_profiles.referer_value("google_search", "https://x") \
        == "https://www.google.com/"
    assert waf_profiles.referer_value("none", "https://x") == ""


def test_attempt_plan_orders_url_referer_tls_and_respects_avoid():
    plan = waf_profiles.attempt_plan(
        "cloudflare", url="https://www.example.test/a", max_attempts=6)
    assert plan and len(plan) <= 6
    # cloudflare grid: chrome before chrome_android, google_search before self_root
    assert plan[0]["tls_impersonate"] == "chrome"
    assert plan[0]["referer"] == "google_search"
    assert any(p["url_transform"] == "mobile_subdomain" for p in plan)
    # akamai avoid-listed firefox must come last / not before family groups
    grid = waf_profiles.tls_impersonate_grid("akamai")
    assert "firefox" not in grid[:4]
    assert waf_profiles.fallback_actions("akamai")[-1] == "playwright_real_chrome"
    assert waf_profiles.fallback_actions("unknown_vendor")


def test_profile_staleness_flags_missing_or_old_dates(tmp_path, monkeypatch):
    fresh = waf_profiles.profile_summary("cloudflare")
    assert fresh["known_profile"] is True
    assert fresh["stale"] is False
    # Missing review date -> stale
    assert waf_profiles._parse_review_date("") is None
    assert waf_profiles.profile_is_stale("unknown_vendor") is True
    # Old date via monkeypatched loader
    old = {"cloudflare": {"detectors": {},
                          "last_reviewed": "2020-01-01",
                          "fallback_when_challenge": ["operator_review"]},
           "_meta": {"last_reviewed": "2020-01-01", "max_age_days": 180}}
    monkeypatch.setattr(waf_profiles, "load_profiles", lambda path=None: old)
    assert waf_profiles.profile_is_stale("cloudflare") is True
    assert waf_profiles.profile_summary("cloudflare")["stale"] is True


def test_waf_snapshot_carries_profile_and_candidate_plan():
    waf = WafResilience()
    first = waf.observe("www.example.test", 403, {}, _block("cloudflare"),
                        url="https://www.example.test/x", now=1000.0)
    assert first["action"] == "reduce_rate"
    assert first["profile"]["vendor"] == "cloudflare"
    assert "candidate_plan" in first
    second = waf.observe("www.example.test", 403, {}, _block("cloudflare"),
                         url="https://www.example.test/x", now=1010.0)
    assert second["action"] == "tls_impersonate"
    plan = second["candidate_plan"]
    assert plan and plan[0]["url"] == "https://www.example.test/x"
    assert any(item["url"].startswith("https://m.example.test")
               for item in plan)
    helper = waf.attempt_plan("www.example.test", url="https://www.example.test/x")
    assert helper[0]["tls_impersonate"] == "chrome"
    # unknown vendor stays base ladder without profile keys
    other = waf.observe("other.test", 403, {}, _block("totally_unknown"), now=1000.0)
    assert "profile" not in other


def test_asset_skill_graph_classifies_and_pivots_sqlite(tmp_path):
    url = "https://api.example.test/oauth/authorize?client_id=1&redirect_uri=http://e"
    res = suggest_skills("endpoint", url)
    skills = {s["skill"]: s for s in res["skills"]}
    assert "hunt-oauth" in skills and skills["hunt-oauth"]["hops"] == 0
    # pivot one hop from hunt-oauth
    assert "hunt-open-redirect" in skills and skills["hunt-open-redirect"]["hops"] == 1
    assert skills["hunt-open-redirect"]["path"] == ["hunt-oauth", "hunt-open-redirect"]
    # classification for non-web signals
    jwt = suggest_skills("signal", "eyJhbGciOiJub25lIn0.eyJzdWIiOiIxIn0.sig")
    assert any(s["skill"] == "hunt-jwt-crypto" for s in jwt["skills"])
    graph = tmp_path / "graph.db"
    with AssetSkillGraph(graph) as g:
        out = g.suggest("run1", "endpoint", url)
        assert out["rules"]
        found = g.search("run1", "oauth")
        assert found["assets"] and found["assets"][0]["value"] == url
        edges = {(e["dst_kind"], e["dst_value"])
                 for e in found["assets"][0]["edges"]}
        assert ("skill", "hunt-oauth") in edges
        stat = g.stats("run1")
        assert stat["assets"] == 1 and stat["edges"] >= 3
        # no pivots option
        direct_only = g.suggest("run2", "endpoint", url,
                                include_pivots=False, record=False)
        assert all(s["hops"] == 0 for s in direct_only["skills"])
        assert g.stats()["assets"] == 1
    hints = suggest_for_url(url, signals=["access-control-allow-origin: *"])
    names = [s["skill"] for s in hints["skills"]]
    assert "hunt-oauth" in names and "hunt-cors" in names
