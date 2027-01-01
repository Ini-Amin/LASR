"""Tests for SARIF 2.1.0 export from the LASR delivery contract."""
from __future__ import annotations

import hashlib
import json
import stat
import subprocess
import sys
from pathlib import Path

from lasr.sarif_export import (SARIF_SCHEMA, SARIF_VERSION, build_sarif,
                                normalize_cwe, write_sarif)
from lasr.store import EventStore
from lasr.tools import HuntScope, ToolExecutor

ROOT = Path(__file__).resolve().parents[1]
TARGET = "http://127.0.0.1:9"
BASELINE = hashlib.sha256(b"baseline").hexdigest()


def _seed_db(tmp_path: Path) -> Path:
    db_path = tmp_path / "lasr.db"
    store = EventStore(db_path)
    tools = ToolExecutor(store=store, run_id="r1",
                          workspace=tmp_path / "ws",
                          scope=HuntScope.build(TARGET))
    store.append("hunt.started", {
        "run_id": "r1", "goal": "find xss", "target": TARGET,
        "scope": ["127.0.0.1:9"]})
    digest = store.put_evidence(
        b"<html>reflected marker; lasr0badc0ffee dialog executed</html>", "text/html",
                                 run_id="r1", tool="http_request",
                                 tool_call_id="c1")
    store.put_evidence(b"baseline", "text/plain", run_id="r1",
                        tool="http_request", tool_call_id="c-base")
    result = tools.execute("record_finding", {
        "title": "Reflected XSS in search parameter",
        "severity": "high", "verified": True,
        "description": "The search parameter reflects unescaped HTML.",
        "evidence": "reflected marker",
        "verification_method": "replayed request, same response",
        "evidence_sha256": digest,
        "evidence_quote": "reflected marker",
        "caller_privilege": "user", "upstream_verified": True,
        "stubbed_components": [], "negative_control_sha256": BASELINE},
        {"role": "worker", "intent_id": "i1"})
    assert result["status"] == "confirmed", result
    store.close()
    return db_path


def _sample_delivery() -> dict:
    finding = {
        "id": "finding-1", "title": "Reflected XSS in search parameter",
        "severity": "high", "status": "confirmed", "proof_level": 3,
        "proof_label": "verified", "evidence_sha256": "a" * 64,
        "evidence_quote": "reflected marker", "caller_privilege": "user",
        "owasp_top10": [{"id": "A03", "year": 2021, "name": "Injection"}],
        "cwe": [{"id": "CWE-79", "name": "XSS"}],
        "wstg": ["WSTG-INPV-01"], "upstream_verified": True,
        "stubbed_components": [], "negative_control_sha256": "b" * 64,
        "replay_verified": True, "verification_method": "replayed request",
        "description": "desc", "evidence": "reflected marker",
        "intent_id": "i1", "role": "worker", "duplicate_count": 0,
        "held_reason": "", "reviewer_verdict": "",
    }
    held = {
        **finding, "id": "finding-2", "title": "Maybe SQLi",
        "severity": "medium", "status": "held", "proof_level": 1,
        "proof_label": "observed", "cwe": [{"id": "CWE-89",
                                               "name": "SQLi"}],
        "held_reason": "needs evidence",
    }
    return {
        "schema_version": 1, "generated_at": "2026-12-26T00:00:00Z",
        "run_id": "r1", "goal": "find xss", "target": TARGET,
        "status": "finished", "summary": "done",
        "findings": [finding], "held_findings": [held],
    }


def test_normalize_cwe_variants():
    assert normalize_cwe("CWE-79") == "CWE-79"
    assert normalize_cwe({"id": "CWE-89", "name": "SQLi"}) == "CWE-89"
    assert normalize_cwe("cwe: 306") == "CWE-306"
    assert normalize_cwe("306") == "CWE-306"
    assert normalize_cwe("") == ""


def test_build_sarif_structure_and_properties():
    delivery = _sample_delivery()
    document = build_sarif(delivery)
    assert document["$schema"] == SARIF_SCHEMA
    assert document["version"] == SARIF_VERSION
    run = document["runs"][0]
    driver = run["tool"]["driver"]
    assert driver["name"] == "LASR"
    assert [rule["id"] for rule in driver["rules"]] == ["CWE-79"]
    rule = driver["rules"][0]
    assert rule["defaultConfiguration"]["level"] == "error"
    assert rule["properties"]["security-severity"] == "8.0"
    assert "external/cwe/cwe-79" in rule["properties"]["tags"]
    assert len(run["results"]) == 1
    result = run["results"][0]
    assert result["ruleId"] == "CWE-79"
    assert result["ruleIndex"] == 0
    assert result["level"] == "error"
    assert "Reflected XSS in search parameter" in result["message"]["text"]
    assert "replayed request" in result["message"]["text"]
    assert result["locations"][0]["logicalLocations"][0][
        "fullyQualifiedName"] == TARGET
    assert result["partialFingerprints"]["lasrFindingId"] == "finding-1"
    props = result["properties"]["lasr"]
    assert props["severity"] == "high"
    assert props["proof_level"] == 3
    assert props["evidence_sha256"] == "a" * 64
    assert props["owasp_top10"] == ["A03"]
    assert props["wstg"] == ["WSTG-INPV-01"]
    assert props["cwe"] == ["CWE-79"]
    assert run["properties"]["lasr"]["finding_count"] == 1
    assert run["properties"]["lasr"]["held_count"] == 1


def test_build_sarif_without_cwe_uses_finding_id_and_includes_held():
    delivery = _sample_delivery()
    delivery["findings"][0]["cwe"] = []
    document = build_sarif(delivery, include_held=True)
    run = document["runs"][0]
    rule_ids = [rule["id"] for rule in run["tool"]["driver"]["rules"]]
    assert rule_ids == ["CWE-89", "LASR-finding-1"]
    results = run["results"]
    assert [r["ruleId"] for r in results] == ["LASR-finding-1", "CWE-89"]
    assert results[1]["level"] == "warning"
    assert results[1]["properties"]["lasr"]["status"] == "held"


def test_write_sarif_is_atomic_and_private(tmp_path):
    path = tmp_path / "out" / "findings.sarif"
    written = write_sarif(_sample_delivery(), path)
    assert written == path
    assert path.is_file()
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    data = json.loads(path.read_text(encoding="utf-8"))
    assert data["version"] == "2.1.0"
    # no temp files left behind
    assert [item.name for item in path.parent.iterdir()] == ["findings.sarif"]


def test_delivery_cli_writes_sarif_from_real_ledger(tmp_path):
    db_path = _seed_db(tmp_path)
    sarif_path = tmp_path / "findings.sarif"
    env = {"PYTHONPATH": str(ROOT / "src"), "PATH": "/usr/bin:/bin",
           "HOME": str(tmp_path)}
    proc = subprocess.run(
        [sys.executable, "-m", "lasr", "delivery", "--db", str(db_path),
         "--run-id", "r1", "--json", "--sarif", str(sarif_path)],
        capture_output=True, text=True, timeout=120, env=env, cwd=str(ROOT))
    assert proc.returncode == 0, proc.stderr
    assert sarif_path.is_file()
    assert stat.S_IMODE(sarif_path.stat().st_mode) == 0o600
    document = json.loads(sarif_path.read_text(encoding="utf-8"))
    results = document["runs"][0]["results"]
    assert len(results) == 1
    assert results[0]["ruleId"] == "CWE-79"
    assert results[0]["level"] == "error"
    # stdout stays the delivery JSON
    payload = json.loads(proc.stdout)
    assert payload["delivery"]["findings"][0]["id"] == results[0][
        "partialFingerprints"]["lasrFindingId"]
    # --draft + --sarif is refused (draft is unredacted)
    draft = subprocess.run(
        [sys.executable, "-m", "lasr", "delivery", "--db", str(db_path),
         "--run-id", "r1", "--draft", "--sarif", str(tmp_path / "d.sarif")],
        capture_output=True, text=True, timeout=120, env=env, cwd=str(ROOT))
    assert draft.returncode == 2
    assert "cannot be combined with --draft" in draft.stderr
    # --sarif - prints the SARIF document on stdout
    inline = subprocess.run(
        [sys.executable, "-m", "lasr", "delivery", "--db", str(db_path),
         "--run-id", "r1", "--json", "--sarif", "-"],
        capture_output=True, text=True, timeout=120, env=env, cwd=str(ROOT))
    assert inline.returncode == 0, inline.stderr
    assert '"version": "2.1.0"' in inline.stdout
