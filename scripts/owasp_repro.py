#!/usr/bin/env python3
"""Exercise an intentionally source-mapped SQL fixture through HTTP transport.

This driver does not use LASR endpoint discovery or native SQLi verifiers.
Its case labels, routes, input placements, and parameters come from the local
fixture definition, so its counters are not LASR detection accuracy. Use
scripts/evaluate_verifier.py and scripts/evaluate_real_flow.py for the actual
verifier and recon adapters. This remains a small, local-only fixture repro.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
import time
import urllib.parse
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from lasr.harness import HarnessAdapter
from lasr.store import EventStore

try:
    from scripts.owasp_benchmark_score import (
        Evidence,
        GroundTruthCase,
        load_ground_truth,
        score_ground_truth,
    )
except ModuleNotFoundError:  # Direct execution puts scripts/ on sys.path.
    from owasp_benchmark_score import (
        Evidence,
        GroundTruthCase,
        load_ground_truth,
        score_ground_truth,
    )

SOURCE_COMMIT = "67d02cba2a29c55ad04dc8f721a178b96cc51204"
LABELS_SHA256 = "1809f6a690c6cf7dd6685df6ebe2eef8fe3ca93d19a7ca0ce45987ca4f5d78e1"
IMAGE_REPOSITORY = "lasr/owasp-benchmark:67d02cba"
DEFAULT_CONTAINER = "lasr-owasp-frozen"
PRIVILEGED_FIXTURE_ROWS = {"User01", "User02", "User03", "foo"}
RESULT_MARKER = "Your results are:"


@dataclass(frozen=True)
class CaseSpec:
    test_id: str
    route: str
    category: str
    vulnerable: bool
    placement: str = "query"
    method: str = "GET"
    parameter: str = ""


CASES = (
    CaseSpec("BenchmarkTest00026", "/sqli-00/BenchmarkTest00026", "sqli", True),
    CaseSpec("BenchmarkTest00512", "/sqli-01/BenchmarkTest00512", "sqli", True,
             placement="form", method="POST"),
    CaseSpec("BenchmarkTest00845", "/sqli-01/BenchmarkTest00845", "sqli", True,
             placement="raw_query"),
    CaseSpec("BenchmarkTest01008", "/sqli-02/BenchmarkTest01008", "sqli", True,
             placement="cookie", method="POST"),
    CaseSpec("BenchmarkTest01094", "/sqli-02/BenchmarkTest01094", "sqli", True,
             placement="header"),
    CaseSpec("BenchmarkTest01211", "/sqli-02/BenchmarkTest01211", "sqli", True,
             placement="header"),
    # Only a weak labelled control, not evidence of strong parameterization.
    CaseSpec("BenchmarkTest00430", "/sqli-00/BenchmarkTest00430", "sqli", False),
)


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _error_text(exc: BaseException) -> str:
    # Do not serialize exception tracebacks or adapter internals into evidence.
    return f"{type(exc).__name__}: {str(exc)[:1600]}"


def _command(args: list[str], timeout: float = 30.0) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        args, text=True, capture_output=True, timeout=timeout, check=False
    )


def source_identity(root: Path) -> dict[str, Any]:
    """Pin source, official labels and tracked target code without editing them."""
    root = root.resolve()
    revision = _command(["git", "-C", str(root), "rev-parse", "HEAD"])
    if revision.returncode:
        raise ValueError(f"cannot read official source revision: {revision.stderr.strip()}")
    commit = revision.stdout.strip()
    if commit != SOURCE_COMMIT:
        raise ValueError(f"source commit {commit} does not match pinned {SOURCE_COMMIT}")
    changed = _command(
        ["git", "-C", str(root), "diff", "--name-only", "--", ".", ":(exclude).keystore"]
    )
    if changed.returncode:
        raise ValueError(f"cannot inspect tracked source changes: {changed.stderr.strip()}")
    if changed.stdout.strip():
        raise ValueError(
            "tracked application/oracle changes other than the TLS .keystore are forbidden: "
            + ", ".join(changed.stdout.splitlines()[:20])
        )
    labels_path = root / "expectedresults-1.2.csv"
    labels_digest = _sha256(labels_path)
    if labels_digest != LABELS_SHA256:
        raise ValueError(
            f"official labels hash {labels_digest} does not match {LABELS_SHA256}"
        )
    truth = load_ground_truth(root)
    if truth["count"] != 2740:
        raise ValueError(f"expected 2740 official labels, found {truth['count']}")
    by_id = {case.test_id: case for case in truth["cases"]}
    selected: dict[str, GroundTruthCase] = {}
    spec_source_hashes: dict[str, str] = {}
    for spec in CASES:
        case = by_id.get(spec.test_id)
        if case is None:
            raise ValueError(f"official label missing: {spec.test_id}")
        if (case.category, case.vulnerable, case.route) != (
            spec.category,
            spec.vulnerable,
            spec.route,
        ):
            raise ValueError(f"official route/category/label drift: {spec.test_id}")
        selected[spec.test_id] = case
        if spec.placement not in {"query", "form", "raw_query", "cookie", "header"}:
            raise ValueError(f"unsupported request placement: {spec.placement}")
        if spec.method not in {"GET", "POST"}:
            raise ValueError(f"unsupported case method: {spec.method}")
        parameter = spec.parameter or spec.test_id
        if parameter != spec.test_id:
            raise ValueError(f"source parameter alias is not approved for {spec.test_id}")
        java_path = root / "src/main/java/org/owasp/benchmark/testcode" / f"{spec.test_id}.java"
        source_text = java_path.read_text(encoding="utf-8")
        quoted = re.escape(parameter)
        if spec.placement == "query" and not re.search(
                rf'request\.getParameter\(\s*"{quoted}"\s*\)', source_text):
            raise ValueError(f"source query getter not present in {java_path.name}")
        if spec.placement == "form" and not re.search(
                rf'map\.get\(\s*"{quoted}"\s*\)', source_text):
            raise ValueError(f"source form map getter not present in {java_path.name}")
        if spec.placement == "raw_query" and not (
                f'"{parameter}="' in source_text
                or re.search(rf'"{quoted}"\s*\+\s*"="', source_text)):
            raise ValueError(f"source raw query name not present in {java_path.name}")
        if spec.placement == "header" and not re.search(
                rf'request\.getHeaders?\(\s*"{quoted}"\s*\)', source_text):
            raise ValueError(f"source header getter not present in {java_path.name}")
        if spec.placement == "cookie" and not re.search(
                rf'theCookie\.getName\(\)\.equals\(\s*"{quoted}"\s*\)', source_text):
            raise ValueError(f"source cookie getter not present in {java_path.name}")
        spec_source_hashes[spec.test_id] = _sha256(java_path)
    return {
        "source_root": str(root),
        "source_commit": commit,
        "labels_sha256": labels_digest,
        "labels_count": truth["count"],
        "selected_ground_truth": {
            spec.test_id: {
                "route": selected[spec.test_id].route,
                "category": selected[spec.test_id].category,
                "vulnerable": selected[spec.test_id].vulnerable,
                "cwe": selected[spec.test_id].cwe,
                "request_method": spec.method,
                "request_placement": spec.placement,
                "request_parameter": spec.parameter or spec.test_id,
                "source_java_sha256": spec_source_hashes[spec.test_id],
            }
            for spec in CASES
        },
        "truth": truth,
    }


def local_base_url(value: str) -> tuple[str, str]:
    """Accept only the official HTTPS context on a loopback host."""
    url = urllib.parse.urlsplit(value)
    if (
        url.scheme != "https"
        or url.hostname not in {"localhost", "127.0.0.1", "::1"}
        or url.username is not None
        or url.password is not None
        or url.query
        or url.fragment
        or url.path.rstrip("/") != "/benchmark"
    ):
        raise ValueError("target must be https://loopback[:port]/benchmark only")
    try:
        url.port
    except ValueError as exc:
        raise ValueError("invalid target port") from exc
    base = urllib.parse.urlunsplit(url).rstrip("/")
    origin = f"https://{url.netloc}"
    return base, origin


def parsed_body(store: EventStore, digest: str) -> str:
    raw = store.get_evidence(digest) or b""
    try:
        content = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise ValueError("cannot parse HarnessAdapter observation evidence") from exc
    if not isinstance(content, dict) or not isinstance(content.get("body"), str):
        raise ValueError("HarnessAdapter observation did not preserve a response body")
    return content["body"]


def fixture_usernames(body: str) -> list[str]:
    # Official fixture usernames are emitted either alone or comma/table joined.
    # Requiring the complete known row set prevents a lone SQL/error substring
    # from counting as an exploit.
    marker_index = body.index(RESULT_MARKER) if RESULT_MARKER in body else -1
    if marker_index < 0:
        return []
    result_body = body[marker_index + len(RESULT_MARKER):]
    rows = re.finditer(r"(?m)(?:^|[\s,>])((?:User\d+|foo))(?=$|[\s,<])", result_body)
    return sorted({match.group(1) for match in rows})


def build_case_request(
    base_url: str, case: CaseSpec, value: str
) -> tuple[str, str, dict[str, str], str | None]:
    """Translate source-backed CaseSpecs without substitute parameters/encodings."""
    target = base_url + case.route
    parameter = case.parameter or case.test_id
    if case.placement == "query":
        target += "?" + urllib.parse.urlencode({parameter: value})
    elif case.placement == "raw_query":
        encoded = urllib.parse.quote(value, safe="")
        target += f"?{parameter}={encoded}"
    headers: dict[str, str] = {}
    body: str | None = None
    if case.placement == "form":
        body = urllib.parse.urlencode({parameter: value})
        headers["Content-Type"] = "application/x-www-form-urlencoded"
    elif case.placement == "cookie":
        headers["Cookie"] = f"{parameter}={urllib.parse.quote(value, safe='')}"
    elif case.placement == "header":
        headers[parameter] = urllib.parse.quote(value, safe="")
    return target, case.method, headers, body


def classify_observation(
    observation: dict[str, Any], body: str
) -> tuple[str, list[str], bool, str | None]:
    status = observation.get("http_status")
    if status != 200:
        return "unclassified", [], False, f"HTTP {status}; not a safe/vulnerable result"
    if observation.get("truncated"):
        return "unclassified", [], False, "truncated response; result marker is inconclusive"
    if RESULT_MARKER not in body:
        return "unclassified", [], False, "HTTP 200 without official result marker"
    rows = fixture_usernames(body)
    detected = PRIVILEGED_FIXTURE_ROWS.issubset(rows)
    return "classified", rows, detected, None


def container_identity(name: str) -> tuple[dict[str, Any], list[str]]:
    """Record immutable image/config identity and validate all frozen manifests."""
    errors: list[str] = []
    result: dict[str, Any] = {"container_name": name}
    inspected = _command(["docker", "inspect", "--type", "container", name])
    if inspected.returncode:
        return result, [f"container inspect failed: {inspected.stderr.strip()}"]
    try:
        item = json.loads(inspected.stdout)[0]
        config = item.get("Config") or {}
        host = item.get("HostConfig") or {}
        state = item.get("State") or {}
        result.update(
            {
                "container_id": item.get("Id"),
                "image_id": item.get("Image"),
                "configured_image": config.get("Image"),
                "created": item.get("Created"),
                "labels": config.get("Labels") or {},
                "state": {
                    key: state.get(key)
                    for key in ("Status", "Running", "ExitCode", "OOMKilled", "Error")
                },
                "network_mode": host.get("NetworkMode"),
                "port_bindings": host.get("PortBindings"),
                "mounts": [
                    {
                        "type": mount.get("Type"),
                        "source": mount.get("Source"),
                        "destination": mount.get("Destination"),
                        "read_only": mount.get("RW") is False,
                    }
                    for mount in item.get("Mounts") or []
                ],
            }
        )
        labels = result["labels"]
        if labels.get("org.owasp.benchmark.commit") != SOURCE_COMMIT:
            errors.append("running container does not carry the pinned source label")
        if labels.get("org.owasp.benchmark.mode") != "intentionally-vulnerable-loopback-lab-only":
            errors.append("container is not labelled as the scoped non-production lab")
        if state.get("Running") is not True:
            errors.append(f"container is not running: {state.get('Status')}")
        if not re.fullmatch(r"sha256:[0-9a-f]{64}", str(item.get("Image") or "")):
            errors.append("container does not expose an immutable image ID")
    except (ValueError, IndexError, TypeError) as exc:
        return result, [_error_text(exc)]

    image = _command(["docker", "image", "inspect", str(result["image_id"])])
    if image.returncode:
        errors.append(f"image inspect failed: {image.stderr.strip()}")
    else:
        try:
            image_item = json.loads(image.stdout)[0]
            result["image"] = {
                key: image_item.get(key)
                for key in ("Id", "RepoTags", "RepoDigests", "Created", "Os", "Architecture")
            }
        except (ValueError, IndexError, TypeError) as exc:
            errors.append(_error_text(exc))

    verify = _command(
        [
            "docker",
            "exec",
            name,
            "sh",
            "-c",
            "test \"$(cat /opt/owasp/source-commit.txt)\" = \"$1\" && "
            "sha256sum --quiet -c /opt/owasp/benchmark.war.sha256 && "
            "sha256sum --quiet -c /opt/owasp/hsqldb.jar.sha256 && "
            "sha256sum --quiet -c /opt/owasp/expectedresults-1.2.csv.sha256 && "
            "sha256sum --quiet -c /opt/owasp/runtime-files.sha256",
            "sh",
            SOURCE_COMMIT,
        ],
        timeout=90.0,
    )
    result["manifest_verified"] = verify.returncode == 0
    result["manifest_verification_stdout"] = verify.stdout.strip()[-2000:]
    if verify.returncode:
        errors.append(
            "frozen runtime manifest verification failed: "
            + (verify.stderr.strip() or verify.stdout.strip())[-1600:]
        )
    return result, errors


def save_container_logs(name: str, output: Path) -> dict[str, str]:
    log_path = output.with_suffix(output.suffix + ".container.log")
    try:
        logs = _command(["docker", "logs", "--timestamps", name], timeout=45.0)
        text = logs.stdout + logs.stderr
        log_path.write_text(text)
        return {
            "container_log": str(log_path),
            "container_log_sha256": hashlib.sha256(text.encode()).hexdigest(),
            "container_log_command": f"docker logs --timestamps {name}",
        }
    except (OSError, subprocess.SubprocessError) as exc:
        return {"container_log_error": _error_text(exc)}


def evaluate(
    adapter: HarnessAdapter,
    store: EventStore,
    *,
    run_id: str,
    base_url: str,
    origin: str,
    tls_ca_file: Path,
    payload: str,
    readiness_attempts: int,
    readiness_delay: float,
    timeout: float,
    identity: dict[str, Any],
    identity_errors: list[str],
    sleep: Callable[[float], None] = time.sleep,
    cases: tuple[CaseSpec, ...] | None = None,
) -> dict[str, Any]:
    """Run the exact four-request experiment through create_run/claim/observe."""
    """Run exact source-mapped requests through create_run/claim/observe."""
    if cases is None:
        cases = CASES
    if cases is None:
        cases = CASES
    if not cases:
        raise ValueError("case selection must be non-empty")
    original = {case.test_id: case for case in CASES}
    ids = [case.test_id for case in cases]
    if len(ids) != len(set(ids)):
        raise ValueError("duplicate CaseSpec id in case selection")
    for case in cases:
        if original.get(case.test_id) != case:
            raise ValueError(
                f"unsupported CaseSpec or contract override: {case.test_id}")
    if not any(not case.vulnerable for case in cases):
        raise ValueError("an explicitly labelled control case is required")
    intent_id = "owasp-source-mapped-labelled"
    worker_id = "owasp-repro-worker"
    adapter.create_run(run_id=run_id, target=origin, scope=[origin])
    adapter.add_intent(
        {
            "schema_version": "0.1.0",
            "run_id": run_id,
            "intent_id": intent_id,
            "idempotency_key": f"{run_id}-intent",
            "target": origin,
            "scope": [origin],
            "objective": (
                "Evaluate six source-mapped SQLi positive cases with per-case benign controls "
                "and one weak labelled safe case. All non-classified outcomes remain explicit."
            ),
            "constraints": [
                "loopback HTTPS official OWASP lab only",
                "no out-of-scope redirects",
                "only the source-mapped CaseSpecs admitted in this evaluation",
            ],
            "evidence_required": ["response", "negative_control"],
            "budget": {"tool_calls": 32, "minutes": 15, "tokens": 1000},
            "lease_seconds": 600,
        }
    )
    claim = adapter.claim(
        run_id=run_id,
        intent_id=intent_id,
        worker_id=worker_id,
        idempotency_key=f"{run_id}-claim",
        lease_seconds=600,
    )

    observations: list[dict[str, Any]] = []
    unclassified: list[dict[str, Any]] = []
    evidence: list[Evidence] = []

    def request(case: CaseSpec, phase: str, value: str) -> dict[str, Any]:
        target, method, case_headers, request_body = build_case_request(base_url, case, value)
        outcome: dict[str, Any] = {
            "test_id": case.test_id,
            "phase": phase,
            "method": method,
            "parameter": case.parameter or case.test_id,
            "placement": case.placement,
            "expected_vulnerable": case.vulnerable,
            "declared_value": value,
            "header_names": sorted(case_headers),
            "request_body_sha256": (
                hashlib.sha256(request_body.encode()).hexdigest()
                if request_body is not None else None
            ),
            "url": target,
        }
        try:
            observation = adapter.observe_http(
                run_id=run_id,
                intent_id=intent_id,
                worker_id=worker_id,
                claim_token=claim["claim_token"],
                url=target,
                method=method,
                headers=case_headers,
                body=request_body,
                lab_tls_ca_file=str(tls_ca_file),
                timeout=timeout,
                max_bytes=65536,
                retries=0,
                follow_redirects=False,
            )
            outcome.update(
                {
                    "http_status": observation.get("http_status"),
                    "evidence_ref": observation.get("evidence_ref"),
                    "evidence_sha256": observation.get("sha256"),
                }
            )
            body = parsed_body(store, observation["sha256"])
            state, rows, detected, reason = classify_observation(observation, body)
            if (
                state == "classified"
                and (phase in {"baseline", "safe_baseline"} or phase.startswith("readiness:"))
                and rows
            ):
                state = "unclassified"
                reason = "benign baseline returned privileged fixture rows"
            outcome.update(
                {
                    "state": state,
                    "returned_fixture_usernames": rows,
                    "detected_sqli_using_exact_fixture_row_effect": detected,
                }
            )
            if reason:
                outcome["unclassified_reason"] = reason
        except Exception as exc:  # A transport failure is data, never a negative control.
            outcome.update({"state": "unclassified", "unclassified_reason": _error_text(exc)})
        observations.append(outcome)
        if outcome["state"] == "unclassified":
            unclassified.append(
                {
                    "test_id": case.test_id,
                    "phase": phase,
                    "reason": outcome["unclassified_reason"],
                    "http_status": outcome.get("http_status"),
                    "evidence_ref": outcome.get("evidence_ref"),
                }
            )
        return outcome

    # Readiness is a positive gate: a 404/500, transport error, or wrong body
    # never permits the injection/control phase and never becomes a TN.
    ready: dict[str, Any] | None = None
    for attempt in range(1, readiness_attempts + 1):
        current = request(CASES[0], f"readiness:{attempt}", "x")
        if current["state"] == "classified":
            ready = current
            break
        if attempt < readiness_attempts:
            sleep(readiness_delay)

    planned = [
        (case, "baseline", "x", False) for case in cases if case.vulnerable
    ] + [
        (case, "positive", payload, True) for case in cases if case.vulnerable
    ]
    weak_safe = next(case for case in cases if not case.vulnerable)
    planned.extend([
        (weak_safe, "safe_baseline", "x", False),
        (weak_safe, "safe_negative", payload, True),
    ])
    measured: dict[str, dict[str, Any]] = {}
    if ready is None:
        for case, phase, _, _ in planned:
            skipped = {
                "test_id": case.test_id,
                "phase": phase,
                "reason": "not attempted: positive HTTP-200 readiness gate failed",
                "http_status": None,
                "evidence_ref": None,
            }
            unclassified.append(skipped)
    else:
        for case, phase, value, scored in planned:
            outcome = request(case, phase, value)
            if scored and outcome["state"] == "classified":
                measured[case.test_id] = outcome
                evidence.append(
                    Evidence(
                        case.test_id,
                        bool(outcome["detected_sqli_using_exact_fixture_row_effect"]),
                        case.category,
                        outcome["evidence_sha256"]
                        if outcome["detected_sqli_using_exact_fixture_row_effect"]
                        else "",
                    )
                )

    # The scorer receives exactly the selected official labels. Missing or failed
    # requests remain explicit unclassified entries (and cannot inflate TN/TP).
    truth = {
        "labels_sha256": LABELS_SHA256,
        "cases": [
            GroundTruthCase(c.test_id, c.category, c.vulnerable, 89, c.route) for c in cases
        ],
    }
    score = score_ground_truth(truth, evidence)
    valid = ready is not None and not unclassified and not identity_errors
    errors = list(identity_errors)
    if ready is None:
        errors.append("baseline readiness never returned a classified HTTP 200 response")
    if unclassified:
        errors.append(f"{len(unclassified)} request(s) unclassified; no failure was scored safe")
    return {
        "schema_version": "1.0.0",
        "run_id": run_id,
        "intent_id": intent_id,
        "adapter": "lasr.harness.HarnessAdapter#create_run/claim/observe_http",
        "tls_verification": "lab_tls_ca_file; chain and localhost hostname verification enabled",
        "tls_ca_sha256": _sha256(tls_ca_file),
        "valid_measurement": valid,
        "identity": identity,
        "identity_errors": identity_errors,
        "readiness": {
            "required": "HTTP 200 with the official result marker",
            "passed": ready is not None,
            "attempts": sum(o["phase"].startswith("readiness:") for o in observations),
        },
        "observations": observations,
        "unclassified_requests": unclassified,
        "score": score,
        "errors": errors,
        "measured_cases": sorted(measured),
        "scope_note": (
            "Six source-mapped SQLi positives plus one weak source-labelled control. "
            "All hidden or impossible transport/type outcomes are unclassified. "
            "Not a full-suite recall or general LASR accuracy result."
        ),
        "negative_control_strength": (
            "BenchmarkTest00430 is only a weak source-level labelled constant/substitution case; "
            "no validated parameter-bound strong control was established."
        ),
    }


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--benchmark-root", type=Path, default=Path("/tmp/benchmark-java"))
    parser.add_argument("--base-url", default="https://localhost:18443/benchmark")
    parser.add_argument(
        "--tls-ca-file", type=Path, default=Path("/tmp/lasr-owasp-tls/ca-bundle.pem")
    )
    parser.add_argument("--container", default=DEFAULT_CONTAINER)
    parser.add_argument("--payload", default="' OR '1'='1")
    parser.add_argument("--out", type=Path)
    parser.add_argument("--readiness-attempts", type=int, default=12)
    parser.add_argument("--readiness-delay", type=float, default=2.0)
    parser.add_argument("--timeout", type=float, default=10.0)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if not 1 <= args.readiness_attempts <= 30:
        raise SystemExit("--readiness-attempts must be between 1 and 30")
    if not 0 <= args.readiness_delay <= 30 or not 0.1 <= args.timeout <= 60:
        raise SystemExit("invalid readiness delay or HTTP timeout")
    if not args.tls_ca_file.is_file():
        raise SystemExit(f"lab CA bundle not found: {args.tls_ca_file}")
    run_id = f"owasp-repro-{uuid.uuid4().hex[:12]}"
    out = args.out or Path("/tmp/lasr-client-artifacts") / f"{run_id}.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    store_path = out.with_suffix(".db")
    store = EventStore(store_path)
    adapter = HarnessAdapter(store)
    report: dict[str, Any]
    try:
        base_url, origin = local_base_url(args.base_url)
        source = source_identity(args.benchmark_root)
        identity, identity_errors = container_identity(args.container)
        report = evaluate(
            adapter,
            store,
            run_id=run_id,
            base_url=base_url,
            origin=origin,
            tls_ca_file=args.tls_ca_file.resolve(),
            payload=args.payload,
            readiness_attempts=args.readiness_attempts,
            readiness_delay=args.readiness_delay,
            timeout=args.timeout,
            identity=identity,
            identity_errors=identity_errors,
        )
        report.update(
            {key: value for key, value in source.items() if key != "truth"}
        )
    except Exception as exc:
        report = {
            "schema_version": "1.0.0",
            "run_id": run_id,
            "valid_measurement": False,
            "status": "invalid",
            "errors": [_error_text(exc)],
            "unclassified_requests": [
                {"test_id": case.test_id, "phase": "all", "reason": "evaluation did not run"}
                for case in CASES
            ],
            "scope_note": "Invalid setup; no case was classified as safe or vulnerable.",
        }
        print(json.dumps(report, indent=2), file=sys.stderr)
    finally:
        # Preserve Catalina/HSQL failure diagnostics even when scoring fails.
        try:
            log_identity = save_container_logs(args.container, out)
            report.update(log_identity)
        except Exception as exc:  # Diagnostics must not erase the original result.
            report["container_log_error"] = _error_text(exc)
        report["event_store"] = str(store_path)
        report["generated_at"] = datetime.now(timezone.utc).isoformat()
        report["commands"] = {
            "reproduce": (
                f"PYTHONPATH=src python scripts/owasp_repro.py --out {out} "
                f"--container {args.container} --base-url {args.base_url}"
            ),
            "container_logs": f"docker logs --timestamps {args.container}",
            "container_inspect": f"docker inspect {args.container}",
        }
        out.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
        adapter.close()
        store.close()
    print(json.dumps({"report": str(out), "valid_measurement": report["valid_measurement"],
                      "score": report.get("score"), "errors": report["errors"]}, indent=2))
    return 0 if report["valid_measurement"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
