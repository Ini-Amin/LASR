#!/usr/bin/env python3
"""Bounded official OWASP Benchmark Java positive + safe LASR pilot.

Requires the real benchmark target to run in its Docker network namespace.
This is an intentionally small, independently labelled pilot, not full-suite
recall. It records raw evidence hashes and refuses to guess on failed inputs.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import urllib.parse
import uuid
from pathlib import Path

from lasr.harness import HarnessAdapter
from lasr.store import EventStore
from owasp_benchmark_score import Evidence, load_ground_truth, score_ground_truth

CASES = [
    {"id": "BenchmarkTest00026", "category": "sqli", "vulnerable": True},
    {"id": "BenchmarkTest00430", "category": "sqli", "vulnerable": False},
]
EXPECTED_PRIVILEGED_FIXTURE_ROWS = {"User01", "User02", "User03", "foo"}


def parsed_body(store: EventStore, digest: str) -> str:
    raw = store.get_evidence(digest) or b""
    try:
        # Harness evidence wraps target body, transport metadata and raw body hash.
        content = json.loads(raw.decode("utf-8"))
        if not isinstance(content, dict) or not isinstance(content.get("body"), str):
            raise ValueError("body not preserved by observation evidence")
        return content["body"]
    except ValueError as exc:
        raise ValueError("cannot parse harness target evidence body") from exc


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--benchmark-root", default="/tmp/benchmark-java")
    parser.add_argument("--base-url", default="https://localhost:18443/benchmark")
    parser.add_argument("--tls-ca-file", default="/lab-trust/ca-bundle.pem")
    parser.add_argument("--payload", default="' OR '1'='1")
    parser.add_argument("--out", default="/tmp/lasr-client-artifacts/official-pilot.json")
    args = parser.parse_args()
    url = urllib.parse.urlsplit(args.base_url)
    if url.scheme != "https" or url.hostname != "localhost":
        raise SystemExit("official pilot restricts target to localhost HTTPS")
    labels = load_ground_truth(args.benchmark_root)
    by_id = {x.test_id: x for x in labels["cases"]}
    for case in CASES:
        expected = by_id[case["id"]]
        assert expected.category == case["category"], "ground-truth-category drift"
        assert expected.vulnerable is case["vulnerable"], "ground-truth-vulnerability drift"
    base = args.base_url.rstrip("/")
    run_id = f"owasp-pilot-{uuid.uuid4().hex[:12]}"
    intent_id = "owasp-bounded-positive-negative"
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    store = EventStore(out.parent / f"{run_id}.db")
    adapter = HarnessAdapter(store)
    run_scope = [f"{url.scheme}://{url.netloc}"]
    adapter.create_run(run_id=run_id, target=run_scope[0], scope=run_scope)
    adapter.add_intent({
        "schema_version": "0.1.0", "run_id": run_id, "intent_id": intent_id,
        "idempotency_key": f"{run_id}-intent",
        "target": run_scope[0], "scope": run_scope,
        "objective": "Use actual official OWASP Java cases and independent labels to validate one positive SQLi and one safe control.",
        "constraints": ["local isolated official benchmark only", "no out-of-scope redirect"],
        "evidence_required": ["response", "negative_control"],
        "budget": {"tool_calls": 6, "minutes": 8, "tokens": 1000}, "lease_seconds": 300,
    })
    claim = adapter.claim(run_id=run_id, intent_id=intent_id,
                         worker_id="owasp-pilot-worker", idempotency_key=f"{run_id}-claim")
    outcomes: list[dict[str, object]] = []
    observations: list[Evidence] = []
    errors: list[dict[str, str]] = []
    work = [
        ("baseline", CASES[0], "x", False),
        ("positive", CASES[0], args.payload, True),
        ("safe_negative", CASES[1], args.payload, True),
    ]
    try:
        for name, case, value, count in work:
            target = (f"{base}/sqli-00/{case['id']}?"
                      + urllib.parse.urlencode({case["id"]: value}))
            observation = adapter.observe_http(
                run_id=run_id, intent_id=intent_id,
                worker_id="owasp-pilot-worker", claim_token=claim["claim_token"],
                url=target, lab_tls_ca_file=args.tls_ca_file,
                timeout=7.0, max_bytes=65536, retries=0,
                follow_redirects=False,
            )
            body = parsed_body(store, observation["sha256"])
            rows = sorted(set(re.findall(r"(?m)^\s*(User\d+|foo)\s*$", body)))
            detected = bool(
                observation["http_status"] == 200
                and EXPECTED_PRIVILEGED_FIXTURE_ROWS.issubset(set(rows)))
            outcome = {
                "name": name, "test_id": case["id"],
                "expected_vulnerable": case["vulnerable"],
                "http_status": observation["http_status"],
                "evidence_ref": observation["evidence_ref"],
                "returned_fixture_usernames": rows,
                "detected_sqli_using_exact_fixture_row_effect": detected,
            }
            outcomes.append(outcome)
            if name == "baseline" and observation["http_status"] != 200:
                report = {
                    "valid_measurement": False,
                    "status": "invalid",
                    "reason": f"baseline readiness returned HTTP {observation['http_status']}, expected 200",
                    "labels_sha256": labels["labels_sha256"],
                    "outcomes": outcomes,
                    "errors": [{"test_id": case["id"], "error": "baseline_not_ready"}],
                }
                out.write_text(json.dumps(report, indent=2))
                print(json.dumps(report))
                return 1
            if count:
                observations.append(Evidence(
                    case["id"], detected, "sqli", observation["sha256"] if detected else ""))
            print(json.dumps(outcome))
        truth = dict(labels)
        truth["cases"] = [case for case in labels["cases"] if case.test_id in {
            item["id"] for item in CASES}]
        report = score_ground_truth(truth, observations)
        try:
            report["source_commit"] = subprocess.check_output(
                ["git", "-C", args.benchmark_root, "rev-parse", "HEAD"], text=True).strip()
        except FileNotFoundError:
            head = (Path(args.benchmark_root) / ".git" / "HEAD").read_text().strip()
            report["source_commit"] = (
                (Path(args.benchmark_root) / ".git" / head.removeprefix("ref:").strip()).read_text().strip()
                if head.startswith("ref:") else head
            )
        report["tls_ca_sha256"] = hashlib.sha256(
            Path(args.tls_ca_file).read_bytes()).hexdigest()
        report["valid_measurement"] = True
        report["outcomes"] = outcomes
        report["errors"] = errors
        report["scope_note"] = (
            "Small independently labelled pilot: one positive BenchmarkTest00026 and safe BenchmarkTest00430. "
            "Recall/FPR apply only to this subset, not all 504 SQLi cases and not general LASR performance."
        )
        out.write_text(json.dumps(report, indent=2))
        print(json.dumps({k: report[k] for k in
                         ("tp", "fp", "fn", "tn", "precision", "recall_tpr", "false_positive_rate")}))
    finally:
        adapter.close()
        store.close()


if __name__ == "__main__":
    raise SystemExit(main())
