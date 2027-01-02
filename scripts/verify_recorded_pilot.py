#!/usr/bin/env python3
"""Verify a recorded official Benchmark Java positive/safe proof from LASR evidence.

This does not synthesize observations or replay stale HTTP effects as new requests.
It refuses a proof unless baseline/positive/safe cases can be linked to the
actual servlet URL, 200 response and expected fixture effect.
"""
from __future__ import annotations

import argparse
import json
import re
from pathlib import Path

from lasr.store import EventStore
from owasp_benchmark_score import Evidence, load_ground_truth, score_ground_truth

EXPECTED_SQL_ROWS = {"User01", "User02", "User03", "foo"}
REQUIRED_FILES = {
    "baseline": ("BenchmarkTest00026", lambda rows: rows == []),
    "positive": ("BenchmarkTest00026", lambda rows: set(rows) == EXPECTED_SQL_ROWS),
    "safe_negative": ("BenchmarkTest00430", lambda rows: rows == []),
}


def _row_names(body: str) -> list[str]:
    return sorted(set(re.findall(r"(?m)^\s*(User\d+|foo)\s*$", body)))


def _payload(store: EventStore, digest: str) -> dict:
    raw = store.get_evidence(digest)
    if raw is None:
        raise ValueError("no stored evidence for SHA-256 in requested group")
    payload = json.loads(raw)
    for key in ("status", "body", "final_url"):
        if key not in payload:
            raise ValueError(f"missing actual observation field: {key}")
    return payload


def verify(db: str | Path, benchmark_root: str | Path, version: str = "1") -> dict:
    store = EventStore(db)
    with store._lock:
        rows = store._db.execute("SELECT sha256 FROM evidence_blobs ORDER BY rowid").fetchall()
    digests = [row["sha256"] for row in rows]
    observations = []
    selected = {}
    for digest in digests:
        raw = store.get_evidence(digest)
        try:
            obs = json.loads(raw)
        except Exception:
            continue
        for key, (test_id, predicate) in REQUIRED_FILES.items():
            path = f"/sqli-00/{test_id}?"
            if obs.get("status") == 200 and path in str(obs.get("final_url") or ""):
                rows = _row_names(obs["body"])
                if predicate(rows):
                    selected[key] = {
                        "test_id": test_id, "evidence_ref": f"sha256:{digest}",
                        "http_status": obs["status"],
                        "fixtures_rows": rows,
                        "source_url_path": f"/sqli-00/{test_id}",
                    }
    store.close()
    missing = sorted(set(REQUIRED_FILES).difference(selected))
    if missing:
        raise ValueError(f"incomplete baseline/positive/safe proof: {missing}")
    observations.append(Evidence(
        "BenchmarkTest00026", True, "sqli", selected["positive"]["evidence_ref"].split(":", 1)[1]))
    observations.append(Evidence("BenchmarkTest00430", False, "", ""))
    truth_ = load_ground_truth(benchmark_root)
    truth_["cases"] = [x for x in truth_["cases"] if x.test_id in {"BenchmarkTest00026", "BenchmarkTest00430"}]
    report = score_ground_truth(truth_, observations)
    report["selected_evidence"] = selected
    report["proof_kind"] = "offline verification of saved actual official app HTTP observations, not fresh target responses"
    report["scope_limit"] = "one positive case plus one safe case, not all SQLi/Benchmark coverage"
    return report


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--db", required=True)
    ap.add_argument("--benchmark-root", default="/tmp/benchmark-java")
    ap.add_argument("--out")
    args = ap.parse_args()
    report = verify(args.db, args.benchmark_root)
    body = json.dumps(report, indent=2)
    print(body)
    if args.out:
        Path(args.out).write_text(body)
