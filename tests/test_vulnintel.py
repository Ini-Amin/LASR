"""Offline vulnerability intelligence enrichment: KEV, EPSS, GHSA."""
from __future__ import annotations

import json
import sys

import pytest

from lasr import cli
from lasr.vulnintel import (VulnIntelError, enrich, load_epss, load_ghsa,
                            load_kev)


def _write_intel(tmp_path):
    kev = {
        "catalogVersion": "2026.12.21",
        "vulnerabilities": [
            {"cveID": "CVE-2026-0001", "vendorProject": "Acme",
             "product": "Lab", "vulnerabilityName": "Lab RCE",
             "dateAdded": "2026-01-02", "shortDescription": "remote code execution",
             "requiredAction": "patch", "dueDate": "2026-01-23",
             "knownRansomwareCampaignUse": "Known"},
            {"cveID": "CVE-2026-0002", "vendorProject": "Acme",
             "product": "Portal", "vulnerabilityName": "Portal XSS",
             "dateAdded": "2026-02-01", "shortDescription": "stored xss",
             "requiredAction": "patch", "dueDate": "2026-02-22",
             "knownRansomwareCampaignUse": "Unknown"},
        ],
    }
    epss = (
        "cve,epss,percentile\n"
        "CVE-2026-0001,0.42,0.97\n"
        "CVE-2026-0002,0.01,0.20\n"
    )
    ghsa = [
        {"ghsa_id": "GHSA-aaaa-bbbb-cccc", "cve_id": "CVE-2026-0001",
         "summary": "Acme Lab RCE", "severity": "critical",
         "cwes": [{"cwe_id": "CWE-78", "name": "OS Command Injection"}],
         "cvss": {"score": 9.8, "vector_string": "CVSS:3.1/AV:N/AC:L"}},
        {"ghsa_id": "GHSA-dddd-eeee-ffff", "cve_id": None,
         "summary": "Advisory without CVE", "severity": "moderate",
         "cwe_ids": ["CWE-79"],
         "cvss_score": 5.4},
    ]
    kev_path = tmp_path / "kev.json"
    epss_path = tmp_path / "epss.csv"
    ghsa_path = tmp_path / "ghsa.json"
    kev_path.write_text(json.dumps(kev), encoding="utf-8")
    epss_path.write_text(epss, encoding="utf-8")
    ghsa_path.write_text(json.dumps(ghsa), encoding="utf-8")
    return ghsa_path, kev_path, epss_path


def test_loaders_parse_official_style_artifacts_and_merge(tmp_path):
    ghsa_path, kev_path, epss_path = _write_intel(tmp_path)
    kev = load_kev(kev_path)
    epss = load_epss(epss_path)
    advisories = load_ghsa(ghsa_path)
    assert kev["CVE-2026-0001"]["ransomware"] is True
    assert kev["CVE-2026-0002"]["ransomware"] is False
    assert epss["CVE-2026-0001"]["epss"] == pytest.approx(0.42)
    assert len(advisories) == 2

    records = enrich(advisories, kev=kev, epss=epss)
    assert len(records) == 2
    first, second = records
    assert first["cve"] == "CVE-2026-0001"
    assert first["ghsa"] == "GHSA-aaaa-bbbb-cccc"
    assert first["kev"] is True
    assert first["epss"] == pytest.approx(0.42)
    assert first["cvss_score"] == pytest.approx(9.8)
    assert first["cwe_ids"] == ["CWE-78"]
    assert first["title"] == "Acme Lab RCE"
    assert first["priority_score"] > second["priority_score"]
    assert second["cve"] == ""
    assert second["ghsa"] == "GHSA-dddd-eeee-ffff"
    assert second["kev"] is False
    assert second["epss"] is None
    assert second["cwe_ids"] == ["CWE-79"]


def test_loaders_and_enrich_fail_closed_on_bad_input(tmp_path):
    bad_epss = tmp_path / "bad-epss.csv"
    bad_epss.write_text("cve,epss,percentile\nCVE-1,1.5,0.5\n", encoding="utf-8")
    with pytest.raises(VulnIntelError, match="EPSS"):
        load_epss(bad_epss)
    bad_kev = tmp_path / "bad-kev.json"
    bad_kev.write_text(json.dumps({"catalogVersion": "x"}), encoding="utf-8")
    with pytest.raises(VulnIntelError, match="KEV"):
        load_kev(bad_kev)
    bad_ghsa = tmp_path / "bad-ghsa.json"
    bad_ghsa.write_text("{not-json", encoding="utf-8")
    with pytest.raises(VulnIntelError, match="GHSA"):
        load_ghsa(bad_ghsa)
    with pytest.raises(VulnIntelError, match="advisories"):
        enrich({"not": "a list"})


def test_cli_vulnintel_enrich_json(tmp_path, monkeypatch, capsys):
    ghsa_path, kev_path, epss_path = _write_intel(tmp_path)
    monkeypatch.setattr(sys, "argv", [
        "lasr", "vulnintel", "enrich",
        "--ghsa", str(ghsa_path), "--kev", str(kev_path),
        "--epss", str(epss_path), "--json"])
    cli.main()
    payload = json.loads(capsys.readouterr().out)
    assert payload["schema_version"] == 1
    assert payload["count"] == 2
    assert payload["vulnerabilities"][0]["cve"] == "CVE-2026-0001"
    assert payload["vulnerabilities"][0]["kev"] is True
