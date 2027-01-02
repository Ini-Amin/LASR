#!/usr/bin/env python3
"""Run LASR's real verify_sqli against one frozen official SQLi positive.

This is a directed verifier evaluation, not endpoint discovery or an OWASP suite
score. The official expected-result CSV supplies the label only; target Java/SQL
source is deliberately not read. Observation instrumentation delegates to the
unmodified LASR functions and records the actual request/response chain.
"""
from __future__ import annotations

import argparse
import ast
import csv
import functools
import hashlib
import inspect
import json
import subprocess
import time
import urllib.parse
from pathlib import Path
from typing import Any

from lasr import exploit_verifier as verifier
from lasr import harness_observation
from lasr.attack_catalog import CATALOG_FILE, load_catalog
from lasr.differential_oracle import compare_responses
from lasr.harness import _normalize_scope_path, _parse_scope_entry

CASE_ID = "BenchmarkTest00026"
TARGET_URL = (
    "https://localhost:8443/benchmark/sqli-00/"
    "BenchmarkTest00026"
)
SCOPE = ["https://localhost:8443"]
EXPECTED_SOURCE_COMMIT = "67d02cba2a29c55ad04dc8f721a178b96cc51204"
DEFAULT_CA = "/tmp/lasr-owasp-tls/ca-bundle.pem"
CONTAINER = "lasr-owasp-frozen"


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _error(exc: BaseException) -> dict[str, str]:
    return {"type": type(exc).__name__, "message": str(exc)[:1000]}


def read_official_label(labels: Path) -> dict[str, Any]:
    """Read only the independent CSV row, never the servlet implementation."""
    selected: list[str] | None = None
    with labels.open(newline="", encoding="utf-8") as handle:
        for row in csv.reader(handle):
            if row and row[0].strip() == CASE_ID:
                selected = [cell.strip() for cell in row]
                break
    if selected is None or len(selected) != 4:
        raise ValueError(f"missing or malformed official label for {CASE_ID}")
    test_id, category, vulnerable, cwe = selected
    if (test_id, category, vulnerable, cwe) != (CASE_ID, "sqli", "true", "89"):
        raise ValueError(f"unexpected official ground truth: {selected!r}")
    return {
        "test_id": test_id,
        "category": category,
        "expected_vulnerable": True,
        "cwe": int(cwe),
        "labels_sha256": _sha256(labels),
        "selection_basis": "official expectedresults-1.2.csv row only",
        "target_java_source_read": False,
    }


def load_directed_case(benchmark_root: Path) -> dict[str, Any]:
    labels = benchmark_root / "expectedresults-1.2.csv"
    case = read_official_label(labels)
    source_commit = subprocess.check_output(
        ["git", "-C", str(benchmark_root), "rev-parse", "HEAD"], text=True,
        timeout=10,
    ).strip()
    if source_commit != EXPECTED_SOURCE_COMMIT:
        raise ValueError(f"benchmark source identity drift: {source_commit}")
    case["source_commit"] = source_commit
    return case


def inspect_frozen_container(name: str = CONTAINER) -> dict[str, Any]:
    proc = subprocess.run(
        ["docker", "inspect", name], capture_output=True, text=True,
        timeout=15, check=False,
    )
    if proc.returncode:
        raise RuntimeError(f"docker inspect failed: {proc.stderr.strip()[:500]}")
    rows = json.loads(proc.stdout)
    if len(rows) != 1:
        raise RuntimeError("expected exactly one frozen container")
    row = rows[0]
    config = row.get("Config") or {}
    labels = config.get("Labels") or {}
    state = row.get("State") or {}
    if labels.get("org.owasp.benchmark.commit") != EXPECTED_SOURCE_COMMIT:
        raise RuntimeError("frozen image Benchmark commit label does not match")
    if labels.get("org.owasp.benchmark.mode") != (
        "intentionally-vulnerable-loopback-lab-only"
    ):
        raise RuntimeError("frozen image loopback-lab identity label is missing")
    result = {
        "name": name,
        "running": bool(state.get("Running")),
        "config_image": config.get("Image"),
        "image_id": row.get("Image"),
        "benchmark_commit": labels.get("org.owasp.benchmark.commit"),
        "benchmark_mode": labels.get("org.owasp.benchmark.mode"),
        "tomcat_version": labels.get("org.owasp.benchmark.tomcat"),
        "hsqldb_version": labels.get("org.owasp.benchmark.hsqldb"),
        "network_mode": (row.get("HostConfig") or {}).get("NetworkMode"),
    }
    if not result["running"]:
        raise RuntimeError(
            f"{name} is stopped; start the task-owned container before evaluation"
        )
    return result


def _response_summary(obs: dict[str, Any]) -> dict[str, Any]:
    body = obs.get("body")
    return {
        "status": int(obs.get("status") or 0),
        "elapsed_ms": int(obs.get("elapsed_ms") or 0),
        "body_sha256": obs.get("body_sha256"),
        "body_byte_length": int(obs.get("body_byte_length") or 0),
        "content_type": obs.get("content_type"),
        "truncated": bool(obs.get("truncated")),
        "request_url": obs.get("request_url"),
        "final_url": obs.get("final_url"),
        "final_method": obs.get("final_method"),
        "redirect_chain": obs.get("redirect_chain") or [],
        "retries_used": int(obs.get("retries_used") or 0),
        "waf_blocked": bool(obs.get("waf_blocked")),
        "body_excerpt": (body[:400] if isinstance(body, str) else None),
    }


def _readiness(ca_file: str, wait_seconds: float, timeout: float) -> dict[str, Any]:
    """Bounded readiness through LASR, with no insecure TLS or raw HTTP client."""
    url = TARGET_URL + "?" + urllib.parse.urlencode({CASE_ID: "x"})
    attempts: list[dict[str, Any]] = []
    deadline = time.monotonic() + max(0.0, wait_seconds)
    while True:
        number = len(attempts) + 1
        item: dict[str, Any] = {"attempt": number, "request_url": url}
        try:
            obs = harness_observation.perform_observation(
                method="GET", url=url, headers={}, timeout=timeout,
                max_bytes=65536, run_scope=SCOPE, intent_scope=SCOPE,
                parse_scope_entry=_parse_scope_entry,
                normalize_scope_path=_normalize_scope_path,
                retries=0, follow_redirects=False,
                lab_tls_ca_file=ca_file,
            )
            item.update(_response_summary(obs))
            attempts.append(item)
            if item["status"] == 200:
                return {"ready": True, "attempts": attempts}
        except Exception as exc:  # every failed control remains visible
            item["error"] = _error(exc)
            attempts.append(item)
        if time.monotonic() >= deadline:
            return {"ready": False, "attempts": attempts}
        time.sleep(min(2.0, max(0.05, deadline - time.monotonic())))


def _imports_attack_catalog(path: Path) -> bool:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            if any(alias.name.endswith("attack_catalog") for alias in node.names):
                return True
        elif isinstance(node, ast.ImportFrom):
            if str(node.module or "").endswith("attack_catalog"):
                return True
    return False


def _catalog_comparison(
    entries: list[dict[str, Any]], *, payload_package_supplied: bool = False,
) -> dict[str, Any]:
    path = Path(CATALOG_FILE)
    sqli_entries = [
        item for item in load_catalog().get("entries", [])
        if isinstance(item, dict) and item.get("bug_class") == "sqli"
    ]
    by_payload: dict[str, list[str]] = {}
    for item in sqli_entries:
        by_payload.setdefault(str(item.get("payload") or ""), []).append(
            str(item.get("id") or "")
        )
    overlap = [
        {
            "builtin_id": entry["id"],
            "payload": entry["payload"],
            "catalog_ids": by_payload[str(entry["payload"])],
        }
        for entry in entries
        if str(entry["payload"]) in by_payload
    ]
    verifier_path = Path(inspect.getsourcefile(verifier) or "")
    generator_path = Path(inspect.getsourcefile(verifier.generate_payloads) or "")
    return {
        "path": str(path),
        "sha256": _sha256(path),
        "sqli_entry_count": len(sqli_entries),
        "queried_sql_ids": [item.get("id") for item in sqli_entries],
        "verifier_or_generator_imports_attack_catalog": (
            _imports_attack_catalog(verifier_path)
            or _imports_attack_catalog(generator_path)
        ),
        "exact_payload_overlap": overlap,
        "overlap_is_not_consumption_evidence": True,
        "live_explicit_package_evaluation_performed": payload_package_supplied,
        "reason": (
            "verify_sqli was called with an explicit caller-selected package"
            if payload_package_supplied else
            "verify_sqli supports optional payload_package. This run used the "
            "built-in generator, not automatic catalog import."
        ),
    }


def _invocation(ca_file: str) -> dict[str, Any]:
    return {
        "url": TARGET_URL,
        "parameter": CASE_ID,
        "run_scope": list(SCOPE),
        "intent_scope": list(SCOPE),
        "inject_in": "query",
        "method": "GET",
        "dbms": "mysql",
        "columns": 4,
        "delay": 2.5,
        "baseline_value": "1",
        "max_payloads": 16,
        "timeout": 10.0,
        "max_bytes": 262144,
        "lab_tls_ca_file": ca_file,
    }


def _base_report(ca_file: str, benchmark_root: Path) -> dict[str, Any]:
    signature = inspect.signature(verifier.verify_sqli)
    source = Path(inspect.getsourcefile(verifier.verify_sqli) or "")
    return {
        "schema_version": "1.0.0",
        "evaluation_kind": "directed-real-verifier-single-official-positive",
        "status": "unclassified",
        "valid_measurement": False,
        "invocation_executed": False,
        "case": {"test_id": CASE_ID, "expected_vulnerable": True},
        "target": {"url": TARGET_URL, "run_scope": SCOPE, "intent_scope": SCOPE},
        "function": {
            "module": verifier.verify_sqli.__module__,
            "qualname": verifier.verify_sqli.__qualname__,
            "source_path": str(source),
            "source_sha256": _sha256(source),
            "signature": str(signature),
            "lab_tls_ca_file_supported": "lab_tls_ca_file" in signature.parameters,
            "payload_package_supported": "payload_package" in signature.parameters,
        },
        "tls": {
            "ca_file": ca_file,
            "ca_sha256": _sha256(Path(ca_file)),
            "verification_disabled": False,
        },
        "benchmark_root": str(benchmark_root),
        "integration_blockers": [],
        "unclassified": [],
        "metrics_not_computed": [
            "precision", "recall", "false_positive_rate", "OWASP_suite_score",
        ],
        "false_positive_measurement": {
            "performed": False,
            "reason": "No safe labelled negative case was run; no FPR is claimed.",
        },
    }


def _finish(report: dict[str, Any]) -> dict[str, Any]:
    if report["integration_blockers"] or not report.get("valid_measurement"):
        report["status"] = "unclassified"
    else:
        result = report["verifier_result"]
        report["status"] = "completed"
        report["case"]["verifier_confirmed"] = bool(result["confirmed"])
        report["case"]["outcome"] = (
            "confirmed_labelled_positive" if result["confirmed"]
            else "did_not_confirm_labelled_positive"
        )
    return report


def evaluate(
    *, ca_file: str = DEFAULT_CA, benchmark_root: Path = Path("/tmp/benchmark-java"),
    readiness_wait_seconds: float = 60.0, readiness_timeout: float = 5.0,
    container: str = CONTAINER,
    payload_package: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    report = _base_report(ca_file, benchmark_root)
    try:
        report["case"].update(load_directed_case(benchmark_root))
        report["frozen_container"] = inspect_frozen_container(container)
        readiness = _readiness(ca_file, readiness_wait_seconds, readiness_timeout)
        report["readiness"] = readiness
        for attempt in readiness["attempts"]:
            if attempt.get("status") != 200:
                report["unclassified"].append({"stage": "readiness", **attempt})
        if not readiness["ready"]:
            report["integration_blockers"].append(
                "benign baseline never returned trusted HTTPS 200; no verifier result was scored"
            )
            return _finish(report)
        if not report["function"]["lab_tls_ca_file_supported"]:
            report["integration_blockers"].append(
                "verify_sqli has no lab_tls_ca_file parameter at this revision; "
                "the safe lab is ready but the real verifier could not be invoked "
                "without weakening TLS"
            )
            return _finish(report)
        if payload_package is not None and not report["function"]["payload_package_supported"]:
            report["integration_blockers"].append(
                "verify_sqli does not support the requested explicit payload_package"
            )
            return _finish(report)
    except Exception as exc:
        report["integration_blockers"].append(_error(exc))
        return _finish(report)

    kwargs = _invocation(ca_file)
    if payload_package is not None:
        kwargs["payload_package"] = payload_package
    report["invocation"] = {
        "callable": "lasr.exploit_verifier.verify_sqli",
        "kwargs": kwargs,
    }
    request_chain: list[dict[str, Any]] = []
    observations: list[dict[str, Any]] = []
    generated: list[dict[str, Any]] = []
    original_generate = verifier.generate_payloads
    original_observe = verifier.perform_observation

    @functools.wraps(original_generate)
    def capture_generation(*args: Any, **call_kwargs: Any) -> dict[str, Any]:
        package = original_generate(*args, **call_kwargs)
        generated.append({
            "args": list(args), "kwargs": call_kwargs, "package": package,
        })
        return package

    @functools.wraps(original_observe)
    def capture_observation(**call_kwargs: Any) -> dict[str, Any]:
        index = len(request_chain)
        item: dict[str, Any] = {
            "request_index": index,
            "request": {
                key: call_kwargs.get(key) for key in (
                    "method", "url", "headers", "body", "json_body",
                    "body_base64", "run_scope", "intent_scope", "timeout",
                    "max_bytes", "retries", "lab_tls_ca_file",
                )
            },
        }
        request_chain.append(item)
        try:
            obs = original_observe(**call_kwargs)
        except Exception as exc:
            item["error"] = _error(exc)
            report["unclassified"].append({
                "stage": "verify_sqli", "request_index": index, "error": item["error"],
            })
            raise
        observations.append(obs)
        item["response"] = _response_summary(obs)
        return obs

    verifier.generate_payloads = capture_generation
    verifier.perform_observation = capture_observation
    try:
        report["invocation_executed"] = True
        result = verifier.verify_sqli(**kwargs)
        report["verifier_result"] = result
    except Exception as exc:
        report["integration_blockers"].append({"stage": "verify_sqli", **_error(exc)})
    finally:
        verifier.generate_payloads = original_generate
        verifier.perform_observation = original_observe

    report["request_chain"] = request_chain
    if payload_package is not None:
        if generated:
            report["integration_blockers"].append(
                "explicit package caused unexpected built-in generation; input ignored"
            )
        generation = None
        entries = [dict(entry) for entry in payload_package]
    else:
        if len(generated) != 1:
            report["integration_blockers"].append(
                f"expected one built-in payload generation call, observed {len(generated)}"
            )
            return _finish(report)
        generation = generated[0]
        entries = generation["package"]["payloads"]
    report["candidate_selection"] = {
        "source": (
            "caller explicit payload_package" if payload_package is not None
            else "verify_sqli -> lasr.exploit_payloads.generate_payloads"
        ),
        "invocation_args": generation["args"] if generation else [],
        "invocation_kwargs": generation["kwargs"] if generation else {},
        "generated_entry_count": len(entries),
        "generated_families": (
            generation["package"].get("families") if generation else None
        ),
        "entries": entries,
        "selection_stages": [
            "baseline first (not counted in probes)",
            "error entries until SQL error or cap",
            "primary boolean pairs",
            "time entry until delay or cap",
            "WAF-evasion pairs only after a WAF signal and no confirmation",
            "UNION entries with a derived all-NULL control until output or cap",
        ],
        "payload_package_public_parameter_supported": (
            "payload_package" in inspect.signature(verifier.verify_sqli).parameters
        ),
    }
    report["attack_catalog"] = _catalog_comparison(
        entries, payload_package_supplied=payload_package is not None,
    )

    for index, item in enumerate(request_chain):
        request = item["request"]
        values = urllib.parse.parse_qs(
            urllib.parse.urlsplit(request["url"]).query,
            keep_blank_values=True,
        ).get(CASE_ID, [])
        value = values[-1] if values else None
        ids = [entry["id"] for entry in entries if entry.get("payload") == value]
        item["injected_parameter_value"] = value
        item["candidate_ids"] = ids
        item["role"] = (
            "baseline" if index == 0 else "generated_candidate" if ids
            else "derived_control" if value and "UNION SELECT" in value
            else "unmatched"
        )
        item["probe_links"] = [
            probe_index for probe_index, probe in enumerate(
                (report.get("verifier_result") or {}).get("probes", [])
            )
            if probe.get("probe") in ids
            and probe.get("payload") == value
        ]

    report["candidate_selection"]["unrequested_candidates"] = [
        entry["id"] for entry in entries
        if not any(entry["id"] in item["candidate_ids"] for item in request_chain)
    ]
    report["candidate_selection"]["dispatch"] = [
        {
            "candidate_id": entry["id"],
            "technique": entry["technique"],
            "request_indexes": [
                item["request_index"] for item in request_chain
                if entry["id"] in item["candidate_ids"]
            ],
        }
        for entry in entries
    ]
    if "verifier_result" not in report:
        return _finish(report)
    result = report["verifier_result"]
    report["data_path_diagnostics"] = {
        "time_probes": [
            probe for probe in result["probes"] if probe.get("probe") == "sqli.time"
        ],
        "union_probes": [
            probe for probe in result["probes"]
            if str(probe.get("probe") or "").startswith("sqli.union.")
        ],
        "union_null_control_statuses": [
            item.get("response", {}).get("status", 0) for item in request_chain
            if item["role"] == "derived_control"
        ],
        "time_or_union_findings": [
            finding for finding in result["findings"]
            if finding.get("check") in {"sqli_time_based", "sqli_union_dump"}
        ],
        "http_500_probes_are_not_negative_controls": True,
    }
    all_probes_linked = all(
        any(index in item["probe_links"] for item in request_chain)
        for index in range(len(result["probes"]))
    )
    checks = {
        "all_requests_https_loopback": all(
            urllib.parse.urlsplit(item["request"]["url"]).scheme == "https"
            and urllib.parse.urlsplit(item["request"]["url"]).hostname == "localhost"
            for item in request_chain
        ),
        "all_requests_have_frozen_run_and_intent_scope": all(
            item["request"]["run_scope"] == SCOPE
            and item["request"]["intent_scope"] == SCOPE
            for item in request_chain
        ),
        "all_requests_forwarded_lab_ca": all(
            item["request"]["lab_tls_ca_file"] == ca_file
            for item in request_chain
        ),
        "one_baseline_plus_candidates_observed": bool(request_chain)
            and request_chain[0]["role"] == "baseline",
        "all_returned_probes_linked_to_real_requests": all_probes_linked,
        "finding_count_matches": result["finding_count"] == len(result["findings"]),
        "confirmed_matches_findings": result["confirmed"] == any(
            finding.get("confirmed") for finding in result["findings"]
        ),
        "probe_cap_respected": len(result["probes"]) <= kwargs["max_payloads"],
    }
    if payload_package is not None:
        checks["explicit_payload_bypassed_builtin_generation"] = generation is None
    elif generation is not None:
        checks["generator_call_is_builtin_sqli"] = generation["args"] == ["sqli"]
    report["validation"] = checks
    if not all(checks.values()):
        report["integration_blockers"].append(
            "one or more result/request-chain consistency checks failed"
        )
    if not request_chain or request_chain[0].get("response", {}).get("status") != 200:
        report["integration_blockers"].append(
            "verify_sqli's own baseline was not HTTP 200; runtime result is unclassified"
        )
    for item in request_chain:
        status = item.get("response", {}).get("status", 0)
        if status in {0, 404}:
            report["unclassified"].append({
                "stage": "runtime_probe", "request_index": item["request_index"],
                "status": status,
                "reason": "transport/path failure is not a negative control",
            })

    # Diagnostic only: identify a real changing HTTP-200 data response for the
    # built-in OR probe for which this verifier emitted no finding/signal.
    misses: list[dict[str, Any]] = []
    if observations and observations[0].get("status") == 200:
        for item in request_chain[1:]:
            if "sqli.error.5" not in item["candidate_ids"]:
                continue
            index = item["request_index"] - 1
            if not (0 <= index < len(observations)):
                continue
            obs = observations[index]
            finding = next(
                (finding for finding in result["findings"]
                 if finding.get("payload") == "' OR '1'='1"), None,
            )
            probe = next(
                (probe for probe in result["probes"]
                 if probe.get("probe") == "sqli.error.5"), None,
            )
            difference = compare_responses(observations[0], obs)
            if obs.get("status") == 200 and finding is None and not (
                probe or {}
            ).get("signal") and not difference["exact_normalized_match"]:
                misses.append({
                    "candidate_id": "sqli.error.5",
                    "request_index": item["request_index"],
                    "kind": "unconfirmed_response_differential",
                    "http_status": obs["status"],
                    "comparison_to_verifier_baseline": difference,
                    "finding_emitted": False,
                    "returned_probe": probe,
                    "response": item["response"],
                    "note": (
                        "A response difference is recorded, not promoted to a "
                        "new oracle, a false negative, or suite recall."
                    ),
                })
    report["data_probe_miss_diagnostics"] = misses
    report["valid_measurement"] = not report["integration_blockers"]
    return _finish(report)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ca-file", default=DEFAULT_CA)
    parser.add_argument("--benchmark-root", type=Path, default=Path("/tmp/benchmark-java"))
    parser.add_argument("--container", default=CONTAINER)
    parser.add_argument("--readiness-wait-seconds", type=float, default=60.0)
    parser.add_argument("--readiness-timeout", type=float, default=5.0)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    parsed = urllib.parse.urlsplit(TARGET_URL)
    if parsed.scheme != "https" or parsed.hostname != "localhost":
        raise SystemExit("evaluation is restricted to the frozen localhost HTTPS lab")
    try:
        report = evaluate(
            ca_file=args.ca_file, benchmark_root=args.benchmark_root,
            readiness_wait_seconds=args.readiness_wait_seconds,
            readiness_timeout=args.readiness_timeout, container=args.container,
        )
    except Exception as exc:
        # Invalid CLI/control inputs still produce an explicit unclassified report.
        report = {
            "schema_version": "1.0.0", "status": "unclassified",
            "valid_measurement": False, "invocation_executed": False,
            "case": {"test_id": CASE_ID, "expected_vulnerable": True},
            "integration_blockers": [_error(exc)], "unclassified": [_error(exc)],
            "metrics_not_computed": ["precision", "recall", "OWASP_suite_score"],
        }
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    print(json.dumps({
        "status": report["status"],
        "valid_measurement": report["valid_measurement"],
        "invocation_executed": report.get("invocation_executed", False),
        "confirmed": (report.get("verifier_result") or {}).get("confirmed"),
        "finding_count": (report.get("verifier_result") or {}).get("finding_count"),
        "signals": (report.get("verifier_result") or {}).get("signals"),
        "integration_blockers": report["integration_blockers"],
        "out": str(args.out),
    }, sort_keys=True))
    return 0 if report["valid_measurement"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
