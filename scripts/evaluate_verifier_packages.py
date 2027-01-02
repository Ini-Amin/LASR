#!/usr/bin/env python3
"""Compare two selected source payload cards through the real verify_sqli.

One baseline-era card and one current-only card are tested on the same frozen,
labelled-positive case. This tests explicit sources through the actual verifier,
not a homemade oracle, a complete payload-pack benchmark, or a precision claim.
"""
from __future__ import annotations

import hashlib
import json
import subprocess
import sys
from pathlib import Path
from typing import Any

REPO = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(REPO), str(REPO / "src")]

from lasr.attack_catalog import load_catalog  # noqa: E402
from scripts.evaluate_verifier import evaluate  # noqa: E402

BASE_REVISION = "648ec81"
OLD_CARD_ID = "legacy-sqlite-union"
CURRENT_CARD_ID = "catalog-0426"
EXPECTED_OLD = "1' UNION SELECT sqlite_version(),2,3 -- -"
EXPECTED_NEW = "' UNION SELECT id, password, role FROM users--"


def _entry(card: dict[str, Any], *, source: str) -> dict[str, Any]:
    """Turn a selected data card into the explicit verifier's error-probe form."""
    assert isinstance(card, dict)
    payload = card.get("payload")
    if not isinstance(payload, str) or not payload:
        raise ValueError("selected card lacks a string payload")
    assert card.get("bug_class") == "sqli"
    assert card.get("encoding") in (None, "none")
    return {
        "id": str(card.get("id") or _derived_id(card)), "technique": "error",
        "payload": payload, "context": card.get("context", ""),
        "tech": card.get("tech", ""), "encoding": "none",
        "source": source, "source_card": card,
    }


def _derived_id(card: dict[str, Any]) -> str:
    return "legacy-" + hashlib.sha256(
        card["payload"].encode("utf-8"), usedforsecurity=False,
    ).hexdigest()[:16]


def _old_selection() -> dict[str, Any]:
    text = subprocess.check_output([
        "git", "-C", str(REPO), "show",
        f"{BASE_REVISION}:src/lasr/data/packs/payloads/sqli.json",
    ], text=True, timeout=15)
    rows = json.loads(text)
    matches = [r for r in rows if r.get("payload") == EXPECTED_OLD]
    if len(matches) != 1:
        raise ValueError("baseline literal payload does not match exactly one pinned card")
    entry = dict(matches[0])
    entry["id"] = OLD_CARD_ID
    return _entry(entry, source="baseline_payload_pack")


def _current_selection() -> tuple[dict[str, Any], set[str]]:
    cards = load_catalog(REPO / "src/lasr/data/attack_catalog.json")["entries"]
    old = json.loads(subprocess.check_output([
        "git", "-C", str(REPO), "show",
        f"{BASE_REVISION}:src/lasr/data/packs/payloads/sqli.json",
    ], text=True, timeout=15))
    old_values = {
        payload for row in old if isinstance(payload := row.get("payload"), str)
    }
    if not any(row.get("payload") == EXPECTED_NEW and row["payload"] not in old_values
               for row in cards):
        raise ValueError("current selected value is not new relative to baseline")
    matches = [r for r in cards
               if r.get("bug_class") == "sqli" and r.get("id") == CURRENT_CARD_ID
               and r.get("payload") == EXPECTED_NEW]
    if len(matches) != 1:
        raise ValueError("current card identity or literal payload drift")
    return _entry(matches[0], source="current_payload_catalog"), old_values


def compare(*, output: Path | None = None) -> dict[str, Any]:
    old_entry = _old_selection()
    new_entry, old_values = _current_selection()
    report: dict[str, Any] = {
        "evaluation_kind": "directed-single-case-selected-payload-comparison",
        "expected_case": "BenchmarkTest00026 (official positive SQLi row)",
        "selection": "one baseline-era card; one current-only card; both encoded as error probes",
        "baseline_revision": BASE_REVISION,
        "metrics_not_computed": [
            "whole-pack precision", "whole-pack recall", "false_positive_rate",
            "autonomous_discovery_accuracy", "OWASP_total_score",
        ],
        "runs": {},
    }
    for name, entry in (("baseline", old_entry), ("current", new_entry)):
        result = evaluate(payload_package=[entry])
        report["runs"][name] = result
    runs = report["runs"]
    valid = all(r.get("valid_measurement") for r in runs.values())
    report["valid_measurement"] = valid
    delivered: dict[str, Any] = {}
    for name, report_one in runs.items():
        delivered[name] = {
            "source": report_one["invocation"]["kwargs"]["payload_package"][0]["source"],
            "payload_id": report_one["candidate_selection"]["entries"][0]["id"],
            "confirmed": (report_one.get("verifier_result") or {}).get("confirmed"),
            "signals": (report_one.get("verifier_result") or {}).get("signals"),
            "requests": len(report_one.get("request_chain") or []),
            "caller_explicit_package": (
                report_one["candidate_selection"]["source"]
                == "caller explicit payload_package"
            ),
            "packet_sha256": hashlib.sha256(
                json.dumps(report_one["candidate_selection"]["entries"], sort_keys=True)
                .encode("utf-8")
            ).hexdigest(),
        }
    report["observed"] = delivered
    if valid:
        report["binary_outcome_different"] = (
            runs["baseline"]["verifier_result"]["confirmed"]
            != runs["current"]["verifier_result"]["confirmed"]
        )
        report["scope_of_result"] = (
            "One selected payload each on one labelled case; no whole-pack "
            "performance claim is supported."
        )
    if output:
        output.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return report


if __name__ == "__main__":
    target = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("/tmp/lasr-payload-package-ab.json")
    result = compare(output=target)
    print(json.dumps({
        "valid_measurement": result.get("valid_measurement"),
        "observed": result.get("observed"),
        "binary_outcome_different": result.get("binary_outcome_different"),
        "out": str(target),
    }, sort_keys=True))
    raise SystemExit(0 if result.get("valid_measurement") else 2)
