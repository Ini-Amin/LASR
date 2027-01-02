#!/usr/bin/env python3
"""Score OWASP Benchmark Java observations against immutable expected-result labels.

This tool does not discover vulnerabilities, emit findings or contact a target.
It validates exact test-id/category evidence and computes confusion metrics.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class GroundTruthCase:
    test_id: str
    category: str
    vulnerable: bool
    cwe: int
    route: str


@dataclass(frozen=True)
class Evidence:
    test_id: str
    detected: bool
    category: str
    evidence_sha256: str


def _bool(text: str) -> bool:
    if text.strip().lower() == "true":
        return True
    if text.strip().lower() == "false":
        return False
    raise ValueError(f"invalid expected vulnerability label: {text!r}")


def load_ground_truth(root: str | Path) -> dict[str, Any]:
    root = Path(root)
    oracle = root / "expectedresults-1.2.csv"
    raw = oracle.read_bytes()
    cases: list[GroundTruthCase] = []
    reader = csv.reader((root / "expectedresults-1.2.csv").read_text().splitlines())
    for row in reader:
        if not row or row[0].startswith("#"):
            continue
        if not re.fullmatch(r"BenchmarkTest\d{5}", row[0]):
            raise ValueError("unexpected label format in expectedresults-1.2.csv")
        name, category, vulnerable, cwe = [x.strip() for x in row]
        source = root / "src/main/java/org/owasp/benchmark/testcode" / f"{name}.java"
        content = source.read_text()
        route_match = re.search(r'@WebServlet\s*\(\s*value\s*=\s*"([^"]+)"', content)
        if not route_match:
            raise ValueError(f"no real servlet route for {name}")
        cases.append(GroundTruthCase(
            name, category.lower(), _bool(vulnerable), int(cwe), route_match.group(1)))
    if not cases:
        raise ValueError("empty ground-truth file")
    if len({x.test_id for x in cases}) != len(cases):
        raise ValueError("duplicate labels are rejected")
    return {
        "cases": cases,
        "labels_sha256": hashlib.sha256(raw).hexdigest(),
        "source_root": str(root),
        "count": len(cases),
    }


def _required_sha(value: str) -> None:
    if not re.fullmatch(r"[0-9a-f]{64}", value or ""):
        raise ValueError("every scored detection must carry a real evidence SHA-256")


def score_ground_truth(
    truth: dict[str, Any], observations: list[Evidence]
) -> dict[str, Any]:
    cases: list[GroundTruthCase] = truth["cases"]
    by_id = {x.test_id: x for x in cases}
    seen: set[str] = set()
    counts = {"tp": 0, "fp": 0, "fn": 0, "tn": 0, "unclassified": 0}
    per_case: list[dict[str, Any]] = []
    class_mismatches: list[str] = []
    errors: list[str] = []
    for result in observations:
        c = by_id.get(result.test_id)
        if c is None:
            raise ValueError(f"observation for unknown ground-truth id: {result.test_id}")
        if result.test_id in seen:
            raise ValueError(f"duplicate observation: {result.test_id}")
        seen.add(result.test_id)
        if result.detected:
            _required_sha(result.evidence_sha256)
            if result.category != c.category:
                class_mismatches.append(result.test_id)
                kind = "fp"
                if c.vulnerable:
                    counts["fn"] += 1
            else:
                kind = "tp" if c.vulnerable else "fp"
        else:
            kind = "fn" if c.vulnerable else "tn"
        counts[kind] += 1
        per_case.append({"test_id": c.test_id, "expected_vulnerable": c.vulnerable,
                         "outcome": kind,
                         "expected_category": c.category,
                         "reported_category": result.category or None,
                         "evidence_sha256": result.evidence_sha256})
    for case in cases:
        if case.test_id not in seen:
            counts["unclassified"] += 1
            if case.vulnerable:
                counts["fn"] += 1
            per_case.append({"test_id": case.test_id, "expected_vulnerable": case.vulnerable,
                             "outcome": "unclassified", "evidence_sha256": ""})
            errors.append(f"unclassified {case.test_id}")
    tp, fp, fn, tn = counts["tp"], counts["fp"], counts["fn"], counts["tn"]
    return {
        "labels_sha256": truth["labels_sha256"],
        "evaluated_observations": len(observations),
        "ground_truth_cases": len(cases),
        "tp": tp, "fp": fp, "fn": fn, "tn": tn,
        "unclassified": counts["unclassified"],
        "precision": round(tp / (tp + fp), 6) if tp + fp else None,
        "recall_tpr": round(tp / (tp + fn), 6) if tp + fn else None,
        "false_positive_rate": round(fp / (fp + tn), 6) if fp + tn else None,
        "class_mismatches": class_mismatches,
        "errors": errors,
        "per_case": per_case,
        "scope": "exact ground-truth-id and exact category; unclassified cases shown separately",
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--benchmark-root", required=True)
    parser.add_argument("--observations", help="JSON array of {test_id,detected,category,evidence_sha256}")
    parser.add_argument("--class", dest="categories", action="append", help="restrict case selection")
    args = parser.parse_args()
    truth = load_ground_truth(args.benchmark_root)
    if args.categories:
        wanted = {x.lower() for x in args.categories}
        available = {case.category for case in truth["cases"]}
        unknown = sorted(wanted.difference(available))
        if unknown:
            parser.error(f"unknown categories: {', '.join(unknown)}")
        truth["cases"] = [case for case in truth["cases"] if case.category in wanted]
        truth["count"] = len(truth["cases"])
    classes = sorted({case.category for case in truth["cases"]})
    print(json.dumps({"case_count": truth["count"], "labels_sha256": truth["labels_sha256"],
                      "classes": classes,
                      "summary": "ground-truth labels/routes validated; no target contacted"},
                     indent=2))
    if args.observations:
        raw = json.loads(Path(args.observations).read_text())
        observations = [Evidence(**row) for row in raw]
        report = score_ground_truth(truth, observations)
        print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
