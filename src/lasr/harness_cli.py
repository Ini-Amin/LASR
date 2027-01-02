"""CLI adapter for the Harness service.

All harness commands print exactly one JSON object to stdout, on success
and on handled errors. Exit codes: 0 success, 2 validation, 3 conflict
(including idempotency conflict), 4 lease lost/conflict, 5 scope,
1 internal.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
from pathlib import Path
from typing import Any

from .harness import HarnessAdapter, HarnessConflict, HarnessError, \
    HarnessScopeError
from .leases import LeaseConflict
from .store import EventStore, IdempotencyConflict


def _summarize_status(st: dict[str, Any]) -> dict[str, Any]:
    """Compact run status view for quick operator/agent reads."""
    findings = [f for f in (st.get("findings") or []) if isinstance(f, dict)]
    usage = st.get("measured_usage") or {}
    intents: list[dict[str, Any]] = []
    for it in st.get("intents") or []:
        if not isinstance(it, dict):
            continue
        intents.append({
            "intent_id": it.get("intent_id"),
            "status": it.get("status"),
            "outcome": it.get("outcome"),
            "attempt": it.get("attempt"),
            "objective": str(it.get("objective") or "")[:120],
        })
    return {
        "schema_version": st.get("schema_version"),
        "run_id": st.get("run_id"),
        "target": st.get("target"),
        "scope_count": len(st.get("scope") or ()),
        "scope_hash": st.get("scope_hash"),
        "counts": st.get("counts"),
        "blocked_intents": st.get("blocked_intents"),
        "total_blockers": st.get("total_blockers"),
        "unique_blockers": st.get("unique_blockers"),
        "leads_count": st.get("leads_count"),
        "findings_confirmed": sum(
            1 for f in findings if f.get("status") == "confirmed"),
        "findings_held": sum(
            1 for f in findings if f.get("status") != "confirmed"),
        "observations": usage.get("observations"),
        "mutating_observations": usage.get("mutating_observations"),
        "intents": intents,
    }


def _read_json(path: str) -> dict[str, Any]:
    text = sys.stdin.read() if path == "-" else Path(path).read_text(
        encoding="utf-8")
    data = json.loads(text)
    if not isinstance(data, dict):
        raise HarnessError("JSON input must be an object")
    return data


def _read_json_list(path: str) -> list[dict[str, Any]]:
    text = sys.stdin.read() if path == "-" else Path(path).read_text(
        encoding="utf-8")
    data = json.loads(text)
    if not isinstance(data, list):
        raise HarnessError("JSON input must be a list")
    return data


def _write_mode_600(path: str, text: str) -> None:
    destination = Path(path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(
        prefix=".harness-", dir=str(destination.parent))
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(text)
            handle.flush()
        os.replace(tmp_name, destination)
        os.chmod(destination, 0o600)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def _error_payload(error: str, exc: BaseException) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "ok": False, "error": error, "message": str(exc)}
    details = getattr(exc, "details", None)
    if details:
        payload["details"] = details
        if "remaining_budget" in details:
            payload["remaining_budget"] = details["remaining_budget"]
    return payload


def _scope_values(values: list[str]) -> list[str]:
    result: list[str] = []
    for value in values:
        result.extend(part.strip() for part in value.split(",")
                      if part.strip())
    return result


def add_harness_parser(sub: argparse._SubParsersAction) -> None:
    harness = sub.add_parser(
        "harness",
        help="External-agent harness (run/intent/lease/evidence/"
             "result/status as JSON)")
    hsub = harness.add_subparsers(dest="harness_command", required=True)

    def common(parser: argparse.ArgumentParser) -> None:
        parser.add_argument("--db", default="lasr.db",
                            help="SQLite event/evidence database path")

    create = hsub.add_parser("create-run", help="create a run, freezing scope")
    common(create)
    create.add_argument("--run-id", required=True)
    create.add_argument("--target", required=True)
    create.add_argument("--scope", action="append", required=True,
                        help="scope entry, repeatable, comma lists ok")
    create.add_argument("--budget-json", help="run budget JSON object")
    create.add_argument(
        "--allow-subdomains", action="store_true",
        help="also freeze *.host subdomain entries derived from each exact "
             "host scope entry (e.g. www.example.com -> *.www.example.com)")
    create.add_argument(
        "--allow-traversal-tests", action="store_true",
        help="accept dot-segment paths (path traversal probes like /a/../b or "
             "..%%2f) as long as every normalized form stays inside the "
             "frozen scope path")

    add = hsub.add_parser("add-intent", help="add an intent from a task packet")
    common(add)
    add.add_argument("--packet", required=True,
                     help="task packet JSON file, or - for stdin")

    claim = hsub.add_parser("claim", help="claim an intent for a subagent")
    common(claim)
    claim.add_argument("--run-id", required=True)
    claim.add_argument("--intent-id", required=True)
    claim.add_argument("--worker-id", required=True)
    claim.add_argument("--idempotency-key", required=True)
    claim.add_argument("--lease-seconds", type=int)
    claim.add_argument("--claim-token", default=None)

    heartbeat = hsub.add_parser(
        "heartbeat", help="renew lease, report usage/coverage")
    common(heartbeat)
    heartbeat.add_argument("--run-id", required=True)
    heartbeat.add_argument("--intent-id", required=True)
    heartbeat.add_argument("--worker-id", required=True)
    heartbeat.add_argument("--claim-token", required=True)
    heartbeat.add_argument("--idempotency-key", required=True)
    heartbeat.add_argument("--usage-json", help="usage JSON object (cumulative for current attempt)")
    heartbeat.add_argument("--usage-delta-json", help="incremental usage_delta JSON object")
    heartbeat.add_argument("--coverage-json",
                           help="structured coverage_delta JSON list")
    heartbeat.add_argument("--lease-seconds", type=int)

    evidence = hsub.add_parser(
        "record-evidence", help="store evidence bytes for a claimed intent")
    common(evidence)
    evidence.add_argument("--run-id", required=True)
    evidence.add_argument("--intent-id", required=True)
    evidence.add_argument("--worker-id", required=True)
    evidence.add_argument("--claim-token", required=True)
    evidence.add_argument("--file", required=True)
    evidence.add_argument("--kind", required=True)
    evidence.add_argument("--media-type",
                          default="application/octet-stream")
    evidence.add_argument("--idempotency-key", required=True)

    submit = hsub.add_parser("submit-result",
                             help="submit a result packet for a claimed intent")
    common(submit)
    submit.add_argument("--result", required=True,
                        help="result packet JSON file, or - for stdin")
    submit.add_argument("--worker-id", required=True)
    submit.add_argument("--claim-token", required=True)

    release = hsub.add_parser(
        "release-claim",
        help="cleanly release an active claim lease back to pending")
    common(release)
    release.add_argument("--run-id", required=True)
    release.add_argument("--intent-id", required=True)
    release.add_argument("--worker-id", required=True)
    release.add_argument("--claim-token", required=True)
    release.add_argument("--reason", default="")
    release.add_argument("--idempotency-key", default=None)

    complete = hsub.add_parser(
        "complete-intent",
        help="atomically pre-validate, store evidence items, submit result, "
             "and release lease")
    common(complete)
    complete.add_argument("--result", required=True,
                          help="result packet JSON file, or - for stdin")
    complete.add_argument("--worker-id", required=True)
    complete.add_argument("--claim-token", required=True)
    complete.add_argument("--evidence-items", default=None,
                          help="JSON file containing evidence_items array")
    complete.add_argument("--evidence-items-json", default=None,
                          help="inline JSON array of evidence_items")

    validate_res = hsub.add_parser(
        "validate-result",
        help="dry-run validate a result packet (schema, coverage test_class, "
             "intent/run scope) before submitting")
    common(validate_res)
    validate_res.add_argument("--result", required=True,
                              help="result packet JSON file, or - for stdin")

    reopen = hsub.add_parser(
        "reopen",
        help="reopen a held/blocked intent, or stuck running intent with --force")
    common(reopen)
    reopen.add_argument("--run-id", required=True)
    reopen.add_argument("--intent-id", required=True)
    reopen.add_argument("--reason", required=True)
    reopen.add_argument("--idempotency-key", required=True)
    reopen.add_argument("--coordinator", default="coordinator")
    reopen.add_argument("--force", action="store_true",
                        help="force-release active lease on a stuck running intent")

    finding = hsub.add_parser(
        "record-finding",
        help="coordinator finding gate for a confirmed intent outcome")
    common(finding)
    finding.add_argument("--run-id", required=True)
    finding.add_argument("--intent-id", required=True)
    finding.add_argument("--finding", required=True,
                         help="finding JSON file, or - for stdin")
    finding.add_argument("--idempotency-key", required=True)

    observe = hsub.add_parser(
        "observe-http",
        help="LASR performs a bounded HTTP request in frozen scope and "
             "stores external-observation evidence")
    common(observe)
    observe.add_argument("--run-id", required=True)
    observe.add_argument("--intent-id", required=True)
    observe.add_argument("--worker-id", required=True)
    observe.add_argument("--claim-token", required=True)
    observe.add_argument("--url", required=True)
    observe.add_argument(
        "--method", default="GET",
        choices=["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"])
    observe.add_argument("--kind", default="response")
    observe.add_argument("--headers-json", help="request headers JSON object")
    observe.add_argument("--body", default=None, help="UTF-8 request body")
    observe.add_argument("--json-body", default=None,
                         help="JSON request body string (parsed & sent as JSON)")
    observe.add_argument("--body-base64", default=None,
                         help="base64-encoded request body")
    observe.add_argument("--session-id", default=None,
                         help="stateful cookie-jar session id")
    observe.add_argument("--clear-session", action="store_true")
    observe.add_argument("--identity-label", default=None,
                         help="non-secret actor label for cross-identity proofs")
    observe.add_argument("--no-follow-redirects", action="store_true")
    observe.add_argument("--no-lasr-headers", action="store_true",
                         help="omit default X-LASR-Observation header")
    observe.add_argument("--retries", type=int, default=None)
    observe.add_argument("--proxy", default=None,
                         help="operator proxy URL (http/https/socks5)")
    observe.add_argument("--tls-impersonate", default=None,
                         help="optional curl_cffi browser TLS profile (e.g. chrome)")
    observe.add_argument("--timeout", type=float, default=10.0)
    observe.add_argument("--max-bytes", type=int, default=65536)
    observe.add_argument("--idempotency-key", default=None)

    observe_batch = hsub.add_parser(
        "observe-batch",
        help="LASR performs up to 50 sequential observe_http requests inside "
             "frozen scope with pacing and stop-on-410/429/5xx")
    common(observe_batch)
    observe_batch.add_argument("--run-id", required=True)
    observe_batch.add_argument("--intent-id", required=True)
    observe_batch.add_argument("--worker-id", required=True)
    observe_batch.add_argument("--claim-token", required=True)
    observe_batch.add_argument(
        "--items", required=True,
        help="JSON list of request objects (url, optional method/headers/body/"
             "json_body/body_base64/session_id/...), or - for stdin")
    observe_batch.add_argument("--session-id", default=None,
                               help="default cookie-jar session id for items")
    observe_batch.add_argument("--min-interval-ms", type=float, default=0,
                               help="minimum start-to-start gap between items")
    observe_batch.add_argument(
        "--stop-status", action="append", type=int, default=None,
        help="HTTP status that stops the batch (repeatable; default "
             "410,429,500,502,503,504)")
    observe_batch.add_argument("--timeout", type=float, default=10.0)
    observe_batch.add_argument("--max-bytes", type=int, default=65536)
    observe_batch.add_argument("--idempotency-key", default=None)

    status = hsub.add_parser("status", help="print run status JSON")
    common(status)
    status.add_argument("--run-id", required=True)
    status.add_argument("--summary", action="store_true",
                        help="print a compact summary (counts, leads, findings, "
                             "intent list) instead of the full status JSON")

    coverage = hsub.add_parser("coverage", help="print coverage JSON")
    common(coverage)
    coverage.add_argument("--run-id", required=True)

    smap = hsub.add_parser(
        "sitemap",
        help="print unified endpoint inventory from EventStore for a run")
    common(smap)
    smap.add_argument("--run-id", required=True)
    smap.add_argument("--host", default="")
    smap.add_argument("--method", default="")
    smap.add_argument("--untested-only", action="store_true")
    smap.add_argument("--limit", type=int, default=500)

    sev = hsub.add_parser(
        "search-evidence",
        help="search across all stored EventStore observations/evidence in a run")
    common(sev)
    sev.add_argument("--run-id", required=True)
    sev.add_argument("--query", required=True)
    sev.add_argument("--regex", action="store_true")
    sev.add_argument("--host", default="")
    sev.add_argument("--method", default="")
    sev.add_argument("--status", type=int, default=None)
    sev.add_argument("--tool", default="")
    sev.add_argument("--limit", type=int, default=25)

    ehar = hsub.add_parser(
        "export-har",
        help="export a sanitized HAR 1.2 archive from a run's observations")
    common(ehar)
    ehar.add_argument("--run-id", required=True)
    ehar.add_argument("--host", default="")
    ehar.add_argument("--limit", type=int, default=200)
    ehar.add_argument("--out", default=None, help="optional output .har path (mode 0600)")

    batch = hsub.add_parser(
        "add-intents-batch",
        help="create multiple intents atomically from JSON list, plan_next, untested sitemap, or correlated leads")
    common(batch)
    batch.add_argument("--packets", default=None, help="JSON list file of task packets")
    batch.add_argument("--run-id", default=None, help="run id (for --from-plan-next / --from-sitemap-untested / --from-correlate-leads)")
    batch.add_argument("--from-sitemap-untested", action="store_true")
    batch.add_argument("--from-correlate-leads", action="store_true")
    batch.add_argument("--from-plan-next", action="store_true")
    batch.add_argument("--max-intents", type=int, default=10)

    plan = hsub.add_parser(
        "plan",
        help="synthesize a closed-loop tactical plan (scorecard, matched playbooks, ready next_actions)")
    common(plan)
    plan.add_argument("--run-id", required=True)
    plan.add_argument("--max-actions", type=int, default=10)
    plan.add_argument("--max-packs", type=int, default=6)
    plan.add_argument("--no-excerpts", action="store_true")

    quar = hsub.add_parser(
        "quarantine",
        help="evaluate passive TTDA/honeypot correlation quarantine state for a run")
    common(quar)
    quar.add_argument("--run-id", required=True)

    list_runs = hsub.add_parser("list-runs", help="list all runs in EventStore")
    common(list_runs)

    get_ev = hsub.add_parser(
        "get-evidence",
        help="read back verified evidence slice and provenance for a run")
    common(get_ev)
    get_ev.add_argument("--run-id", required=True)
    get_ev.add_argument("--evidence-ref", required=True)
    get_ev.add_argument("--offset", type=int, default=0)
    get_ev.add_argument("--max-bytes", type=int, default=16384)
    get_ev.add_argument("--no-unwrap-body", action="store_true",
                        help="return raw JSON observation envelope instead of body")

    exp_rep = hsub.add_parser(
        "export-report",
        help="export a redacted report (markdown, json, or sarif) for a run")
    common(exp_rep)
    exp_rep.add_argument("--run-id", required=True)
    exp_rep.add_argument("--format", choices=["markdown", "json", "sarif"],
                         default="markdown")
    exp_rep.add_argument("--out", default=None,
                         help="optional output path (mode 0600)")

    exp_bnd = hsub.add_parser(
        "export-bundle",
        help="export a portable self-verifying JSON audit bundle for a run")
    common(exp_bnd)
    exp_bnd.add_argument("--run-id", required=True)
    exp_bnd.add_argument("--out", default=None,
                         help="optional output path (mode 0600)")

    mcp = hsub.add_parser(
        "mcp", help="serve the harness MCP server over stdio JSON-RPC")
    common(mcp)
    mcp.add_argument("--bound-run", default=None,
                     help="reject tool calls outside this run id")
    mcp.add_argument("--bound-intent", default=None,
                     help="reject tool calls outside this intent id")
    mcp.add_argument("--bound-worker", default=None,
                     help="reject tool calls outside this worker id")
    mcp.add_argument("--local-coordinator", action="store_true",
                     help="auto-fill coordinator_token server-side for trusted local stdio hosts")
    mcp.add_argument("--toolset", default=None,
                     choices=["authz", "browser", "core", "full", "recon", "web"],
                     help="active MCP toolset profile (default: LASR_HARNESS_TOOLSET or full)")


def _dispatch(adapter: HarnessAdapter,
              args: argparse.Namespace) -> dict[str, Any]:
    command = args.harness_command
    if command == "create-run":
        budget = json.loads(args.budget_json) if args.budget_json else None
        if budget is not None and not isinstance(budget, dict):
            raise HarnessError("--budget-json must be a JSON object")
        return adapter.create_run(
            run_id=args.run_id, target=args.target,
            scope=_scope_values(args.scope), budget=budget,
            allow_subdomains=bool(getattr(args, "allow_subdomains", False)),
            allow_traversal_tests=bool(
                getattr(args, "allow_traversal_tests", False)))
    if command == "add-intent":
        return adapter.add_intent(_read_json(args.packet))
    if command == "claim":
        return adapter.claim(
            run_id=args.run_id, intent_id=args.intent_id,
            worker_id=args.worker_id,
            idempotency_key=args.idempotency_key,
            lease_seconds=args.lease_seconds,
            claim_token=args.claim_token)
    if command == "heartbeat":
        usage = json.loads(args.usage_json) if args.usage_json else None
        usage_delta = (
            json.loads(args.usage_delta_json)
            if args.usage_delta_json else None
        )
        coverage = json.loads(args.coverage_json) \
            if args.coverage_json else None
        return adapter.heartbeat(
            run_id=args.run_id, intent_id=args.intent_id,
            worker_id=args.worker_id, claim_token=args.claim_token,
            idempotency_key=args.idempotency_key, usage=usage,
            usage_delta=usage_delta,
            coverage_delta=coverage, lease_seconds=args.lease_seconds)
    if command == "record-evidence":
        return adapter.record_evidence(
            run_id=args.run_id, intent_id=args.intent_id,
            worker_id=args.worker_id, claim_token=args.claim_token,
            content=Path(args.file).read_bytes(), kind=args.kind,
            media_type=args.media_type,
            idempotency_key=args.idempotency_key)
    if command == "submit-result":
        return adapter.submit_result(
            _read_json(args.result), worker_id=args.worker_id,
            claim_token=args.claim_token)
    if command == "release-claim":
        return adapter.release_claim(
            run_id=args.run_id, intent_id=args.intent_id,
            worker_id=args.worker_id, claim_token=args.claim_token,
            reason=args.reason, idempotency_key=args.idempotency_key)
    if command == "complete-intent":
        if args.evidence_items and args.evidence_items_json:
            raise HarnessError(
                "provide at most one of --evidence-items or --evidence-items-json")
        evidence_items = None
        if args.evidence_items:
            evidence_items = _read_json_list(args.evidence_items)
        elif args.evidence_items_json:
            parsed = json.loads(args.evidence_items_json)
            if not isinstance(parsed, list):
                raise HarnessError("--evidence-items-json must be a JSON list")
            evidence_items = parsed
        return adapter.complete_intent(
            packet=_read_json(args.result), worker_id=args.worker_id,
            claim_token=args.claim_token, evidence_items=evidence_items)
    if command == "validate-result":
        return adapter.validate_result(_read_json(args.result))
    if command == "reopen":
        return adapter.reopen(
            run_id=args.run_id, intent_id=args.intent_id,
            reason=args.reason, idempotency_key=args.idempotency_key,
            coordinator=args.coordinator, force=bool(args.force))
    if command == "record-finding":
        return adapter.record_finding(
            run_id=args.run_id, intent_id=args.intent_id,
            finding=_read_json(args.finding),
            idempotency_key=args.idempotency_key)
    if command == "observe-http":
        headers = json.loads(args.headers_json) \
            if args.headers_json else None
        if headers is not None and not isinstance(headers, dict):
            raise HarnessError("--headers-json must be a JSON object")
        json_body = json.loads(args.json_body) if args.json_body else None
        return adapter.observe_http(
            run_id=args.run_id, intent_id=args.intent_id,
            worker_id=args.worker_id, claim_token=args.claim_token,
            url=args.url, idempotency_key=args.idempotency_key,
            method=args.method, kind=args.kind, headers=headers,
            body=args.body, json_body=json_body,
            body_base64=args.body_base64,
            session_id=args.session_id,
            clear_session=bool(args.clear_session),
            identity_label=args.identity_label,
            follow_redirects=not args.no_follow_redirects,
            include_lasr_headers=not args.no_lasr_headers,
            retries=args.retries, proxy_url=args.proxy,
            tls_impersonate=args.tls_impersonate,
            timeout=args.timeout, max_bytes=args.max_bytes)
    if command == "observe-batch":
        return adapter.observe_batch(
            run_id=args.run_id, intent_id=args.intent_id,
            worker_id=args.worker_id, claim_token=args.claim_token,
            items=_read_json_list(args.items),
            session_id=args.session_id,
            min_interval_ms=args.min_interval_ms,
            stop_on_statuses=args.stop_status,
            timeout=args.timeout, max_bytes=args.max_bytes,
            idempotency_key=args.idempotency_key)
    if command == "status":
        st = adapter.status(args.run_id)
        if bool(getattr(args, "summary", False)):
            return _summarize_status(st)
        return st
    if command == "coverage":
        return adapter.coverage(args.run_id)
    if command == "sitemap":
        return adapter.sitemap(
            run_id=args.run_id,
            host=str(args.host or ""),
            method=str(args.method or ""),
            untested_only=bool(args.untested_only),
            limit=int(args.limit),
        )
    if command == "search-evidence":
        return adapter.search_evidence(
            run_id=args.run_id,
            query=args.query,
            regex=bool(args.regex),
            host=str(args.host or ""),
            method=str(args.method or ""),
            status=args.status,
            tool=str(args.tool or ""),
            limit=int(args.limit),
        )
    if command == "export-har":
        res = adapter.export_har(
            run_id=args.run_id,
            host=str(args.host or ""),
            limit=int(args.limit),
        )
        if args.out:
            _write_mode_600(
                args.out, json.dumps(res["har"], indent=2, sort_keys=True) + "\n")
        return res
    if command == "add-intents-batch":
        pkts = _read_json_list(args.packets) if args.packets else None
        return adapter.add_intents_batch(
            packets=pkts,
            run_id=args.run_id,
            from_sitemap_untested=bool(args.from_sitemap_untested),
            from_correlate_leads=bool(args.from_correlate_leads),
            from_plan_next=bool(args.from_plan_next),
            max_intents=int(args.max_intents),
        )
    if command == "plan":
        return adapter.plan_next(
            run_id=args.run_id,
            max_actions=int(args.max_actions),
            max_packs=int(args.max_packs),
            include_pack_excerpts=not bool(args.no_excerpts),
        )
    if command == "quarantine":
        return adapter.quarantine_status(run_id=args.run_id)
    if command == "list-runs":
        return adapter.list_runs()
    if command == "get-evidence":
        return adapter.get_evidence(
            run_id=args.run_id, evidence_ref=args.evidence_ref,
            offset=args.offset, max_bytes=args.max_bytes,
            unwrap_body=not args.no_unwrap_body)
    if command == "export-report":
        res = adapter.export_report(run_id=args.run_id, format=args.format)
        if args.out:
            if args.format == "markdown":
                _write_mode_600(args.out, str(res["markdown"]))
            elif args.format == "sarif":
                _write_mode_600(
                    args.out,
                    json.dumps(res["sarif"], indent=2, sort_keys=True) + "\n")
            else:
                _write_mode_600(
                    args.out,
                    json.dumps(res["report"], indent=2, sort_keys=True) + "\n")
        return res
    if command == "export-bundle":
        bundle = adapter.export_bundle(run_id=args.run_id)
        if args.out:
            _write_mode_600(
                args.out, json.dumps(bundle, indent=2, sort_keys=True) + "\n")
        return bundle
    raise HarnessError(f"unknown harness command: {command}")


def cmd_harness(args: argparse.Namespace) -> None:
    if args.harness_command == "mcp":
        from .harness_mcp import serve_stdio
        serve_stdio(args.db, bound_run=args.bound_run,
                     bound_intent=args.bound_intent,
                     bound_worker=args.bound_worker,
                     local_coordinator=bool(getattr(args, "local_coordinator", False)),
                     toolset=args.toolset)
        return
    store = EventStore(args.db)
    adapter = HarnessAdapter(store)
    try:
        result = _dispatch(adapter, args)
    except LeaseConflict as exc:
        print(json.dumps(_error_payload("lease_lost", exc), sort_keys=True))
        raise SystemExit(4) from exc
    except HarnessScopeError as exc:
        print(json.dumps(_error_payload("scope", exc), sort_keys=True))
        raise SystemExit(5) from exc
    except (HarnessConflict, IdempotencyConflict) as exc:
        print(json.dumps(_error_payload("conflict", exc), sort_keys=True))
        raise SystemExit(3) from exc
    except (HarnessError, ValueError, OSError, json.JSONDecodeError) as exc:
        print(json.dumps(_error_payload("validation", exc), sort_keys=True))
        raise SystemExit(2) from exc
    except Exception as exc:  # one JSON object even for internal errors
        print(json.dumps({"ok": False, "error": "internal",
                          "message": f"{type(exc).__name__}: {exc}"},
                         sort_keys=True))
        raise SystemExit(1) from exc
    finally:
        adapter.close()
        store.close()
    print(json.dumps({"ok": True, **result}, indent=2, sort_keys=True))
