"""Typed delivery contract, proof levels, completeness gate, and repair turn.

A delivery is built deterministically from the event ledger (findings,
reviews, coverage) so it can be regenerated and audited. Model-authored
text is limited to optional repair of a contract that fails the
completeness gate; the repair turn is bounded and never invents evidence.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable

from .coverage import analyze_hunt
from .finding_policy import normalize_stubbed
from .output import terminal_safe
from .redaction import finalize_report_draft
from .triage_gate import audit_findings_triage, detect_chain_opportunities

DELIVERY_SCHEMA_VERSION = 1
PROOF_LEVELS: dict[int, str] = {
    0: "claim",
    1: "observed",
    2: "quoted",
    3: "verified",
    4: "reviewed_upheld",
}
REQUIRED_KEYS = (
    "schema_version", "run_id", "goal", "target", "status", "summary",
    "findings", "held_findings", "coverage", "matrix", "assets",
    "exploration", "proof_summary", "reviewer", "limitations", "next_steps",
    "evidence_index", "alerts",
)
REVIEW_VERDICTS = ("uphold", "downgrade_held", "reject")
_DIGEST = re.compile(r"^[0-9a-f]{64}$")


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _event_in_run(event: Any, run_id: str) -> bool:
    if not run_id:
        return True
    return event.payload.get("run_id") in (None, "", run_id)


def proof_level_for_finding(finding: dict[str, Any], store: Any = None, *,
                            verified_ids: set[str] | None = None,
                            upheld_ids: set[str] | None = None) -> int:
    """Return the highest proof level supported by the finding and ledger.

    Levels: 0 claim, 1 observed blob, 2 verbatim quote in blob, 3 independent
    verification event, 4 reviewer upheld. Evidence is re-checked first so a
    changed or missing blob downgrades even a previously verified finding.
    """
    finding_id = str(finding.get("id") or "")
    sha = str(finding.get("evidence_sha256") or "")
    quote = str(finding.get("evidence_quote") or "")
    if not sha:
        return 0
    if store is not None:
        blob = store.get_evidence(sha)
        if blob is None:
            return 0
        text = blob.decode("utf-8", errors="replace")
        base = 2 if quote and quote in text else 1
    else:
        base = 2 if quote else 1
    if base < 2:
        return base
    verdict = str(finding.get("reviewer_verdict") or "")
    if verdict in {"downgrade_held", "reject"}:
        return 2
    if (finding_id and upheld_ids and finding_id in upheld_ids) \
            or verdict == "uphold":
        return 4
    if finding.get("proof_event_id") or (finding_id and verified_ids
                                         and finding_id in verified_ids):
        return 3
    return base


def _finding_record(payload: dict[str, Any]) -> dict[str, Any]:
    owasp = list(payload.get("owasp_top10") or [])
    cwe = list(payload.get("cwe") or [])
    wstg = list(payload.get("wstg") or [])
    if not (owasp or cwe or wstg):
        from .taxonomy import classify_finding
        inferred = classify_finding(payload)
        owasp = inferred["owasp"]
        cwe = inferred["cwe"]
        wstg = inferred["wstg"]
    return {
        "id": str(payload.get("id") or ""),
        "title": str(payload.get("title") or ""),
        "severity": str(payload.get("severity") or "info"),
        "status": str(payload.get("status") or "held"),
        "description": str(payload.get("description") or ""),
        "evidence": str(payload.get("evidence") or ""),
        "verification_method": str(payload.get("verification_method") or ""),
        "verified": bool(payload.get("verified")),
        "evidence_sha256": str(payload.get("evidence_sha256") or ""),
        "evidence_quote": str(payload.get("evidence_quote") or ""),
        "caller_privilege": str(payload.get("caller_privilege") or ""),
        "owasp_top10": owasp,
        "cwe": cwe,
        "wstg": wstg,
        "upstream_verified": bool(payload.get("upstream_verified")),
        "stubbed_components": normalize_stubbed(
            payload.get("stubbed_components")),
        "negative_control_sha256": str(
            payload.get("negative_control_sha256") or ""),
        "replay_verified": payload.get("replay_verified"),
        "proof_event_id": str(payload.get("proof_event_id") or ""),
        "intent_id": payload.get("intent_id"),
        "role": payload.get("role"),
        "duplicate_count": int(payload.get("duplicate_count") or 0),
        "held_reason": str(payload.get("held_reason") or ""),
        "reviewer_verdict": "",
        "reviewer_reasons": [],
        "reviewer_missing_evidence": [],
        "reviewer_confidence": None,
        "reviewer_model": "",
    }


def _typed_finding(record: dict[str, Any], proof_level: int) -> dict[str, Any]:
    return {
        "id": record["id"],
        "title": record["title"],
        "severity": record["severity"],
        "status": record["status"],
        "proof_level": proof_level,
        "proof_label": PROOF_LEVELS.get(proof_level, "claim"),
        "evidence_sha256": record["evidence_sha256"],
        "evidence_quote": record["evidence_quote"],
        "caller_privilege": record["caller_privilege"],
        "owasp_top10": list(record.get("owasp_top10") or []),
        "cwe": list(record.get("cwe") or []),
        "wstg": list(record.get("wstg") or []),
        "upstream_verified": record["upstream_verified"],
        "stubbed_components": list(record["stubbed_components"]),
        "negative_control_sha256": record["negative_control_sha256"],
        "replay_verified": record["replay_verified"],
        "verification_method": record["verification_method"],
        "description": record["description"],
        "evidence": record["evidence"],
        "intent_id": record["intent_id"],
        "role": record["role"],
        "duplicate_count": record["duplicate_count"],
        "held_reason": record["held_reason"],
        "reviewer_verdict": record["reviewer_verdict"],
        "reviewer_reasons": list(record["reviewer_reasons"]),
        "reviewer_missing_evidence": list(record["reviewer_missing_evidence"]),
        "reviewer_confidence": record["reviewer_confidence"],
    }


def build_delivery(store: Any, run_id: str | None = None, *,
                   summary: Any = None, analysis: Any = None,
                   limitations: list[str] | None = None,
                   next_steps: list[str] | None = None,
                   events: list[Any] | None = None) -> dict[str, Any]:
    """Build the typed delivery contract from the ledger."""
    if events is None:
        events = store.list_events(limit=1_000_000)
    if analysis is None:
        analysis = analyze_hunt(store, run_id=run_id, events=events)
    selected_run = analysis.run_id or (run_id or "")
    run_events = [event for event in events
                  if _event_in_run(event, selected_run)]

    goal = ""
    target = ""
    status = "unknown"
    final_message = ""
    alerts: list[str] = []
    if summary is not None:
        goal = str(getattr(summary, "goal", "") or "")
        target = str(getattr(summary, "target", "") or "")
        status = str(getattr(summary, "status", "") or "unknown")
        final_message = str(getattr(summary, "final_message", "") or "")
        alerts = list(getattr(summary, "alerts", []) or [])

    findings: dict[str, dict[str, Any]] = {}
    order: list[str] = []
    verified_ids: set[str] = set()
    upheld_ids: set[str] = set()
    review_verdicts = {verdict: 0 for verdict in REVIEW_VERDICTS}
    review_failed = 0
    reviewer_models: list[str] = []

    for event in run_events:
        etype = event.event_type
        payload = event.payload or {}
        if etype == "hunt.started":
            goal = goal or str(payload.get("goal") or "")
            target = target or str(payload.get("target") or "")
        elif etype == "hunt.summary":
            if not final_message:
                final_message = str(payload.get("final_message") or "")
            if status == "unknown":
                status = str(payload.get("status") or "unknown")
            if not alerts:
                alerts = list(payload.get("alerts") or [])
        elif etype == "hunt.planner_concluded":
            if not final_message:
                final_message = str(payload.get("summary") or "")
        elif etype == "hunt.finding":
            finding_id = str(payload.get("id") or f"finding:{event.seq}")
            record = _finding_record({**payload, "id": finding_id})
            if finding_id not in findings:
                order.append(finding_id)
            findings[finding_id] = record
        elif etype == "hunt.finding_upgraded":
            original_id = str(payload.get("duplicate_of") or "")
            existing = findings.get(original_id)
            if existing is not None:
                for key in ("description", "evidence", "verification_method",
                            "verified", "role", "intent_id", "evidence_sha256",
                            "evidence_quote", "proof_event_id",
                            "owasp_top10", "cwe", "wstg"):
                    if key in payload:
                        existing[key] = payload[key]
                existing["status"] = "confirmed"
                existing["held_reason"] = ""
                existing["duplicate_count"] = int(
                    existing.get("duplicate_count") or 0) + 1
        elif etype == "hunt.finding_duplicate":
            original_id = str(payload.get("duplicate_of") or "")
            existing = findings.get(original_id)
            if existing is not None:
                existing["duplicate_count"] = int(
                    existing.get("duplicate_count") or 0) + 1
        elif etype == "honeypot.findings_quarantined":
            intent_id = payload.get("intent_id")
            reason = str(payload.get("reason") or "suspected decoy")
            for record in findings.values():
                if record.get("intent_id") == intent_id \
                        and record["status"] == "confirmed":
                    record["status"] = "suspected_decoy"
                    record["held_reason"] = reason
        elif etype == "finding.verified":
            finding_id = str(payload.get("finding_id") or "")
            if finding_id:
                if payload.get("verified") is False:
                    verified_ids.discard(finding_id)
                    failed_record = findings.get(finding_id)
                    if failed_record is not None:
                        failed_record["status"] = "held"
                        failed_record["proof_event_id"] = ""
                        failed_record["held_reason"] = (
                            "; ".join(str(reason)
                                       for reason in (payload.get("reasons") or []))
                            or "verification failed")
                else:
                    verified_ids.add(finding_id)
        elif etype == "finding.reviewed":
            finding_id = str(payload.get("finding_id") or "")
            verdict = str(payload.get("verdict") or "")
            if verdict in review_verdicts:
                review_verdicts[verdict] += 1
            model = str(payload.get("reviewer_model") or "")
            if model and model not in reviewer_models:
                reviewer_models.append(model)
            review_record = findings.get(finding_id)
            if review_record is not None:
                review_record["reviewer_verdict"] = verdict
                review_record["reviewer_reasons"] = list(payload.get("reasons") or [])
                review_record["reviewer_missing_evidence"] = list(
                    payload.get("missing_evidence") or [])
                review_record["reviewer_confidence"] = payload.get("confidence")
                review_record["reviewer_model"] = model
                if verdict == "uphold":
                    upheld_ids.add(finding_id)
                elif verdict in {"downgrade_held", "reject"}:
                    review_record["status"] = "held"
                    reason_text = "; ".join(review_record["reviewer_reasons"]) \
                        or "reviewer did not uphold the finding"
                    review_record["held_reason"] = f"reviewer {verdict}: {reason_text}"
        elif etype == "finding.review_failed":
            review_failed += 1

    confirmed: list[dict[str, Any]] = []
    held: list[dict[str, Any]] = []
    proof_counts = {str(level): 0 for level in PROOF_LEVELS}
    for finding_id in order:
        record = findings[finding_id]
        level = proof_level_for_finding(record, store,
                                        verified_ids=verified_ids,
                                        upheld_ids=upheld_ids)
        typed = _typed_finding(record, level)
        proof_counts[str(level)] += 1
        if record["status"] == "confirmed":
            confirmed.append(typed)
        else:
            held.append(typed)

    evidence_used: dict[str, list[str]] = {}
    for record in findings.values():
        sha = record.get("evidence_sha256") or ""
        if sha:
            evidence_used.setdefault(sha, []).append(record["id"])
    for event in run_events:
        if event.event_type in {"hunt.fact", "hunt.hint", "hunt.reason",
                                "hunt.note"}:
            sha = str((event.payload or {}).get("evidence_sha256") or "")
            if sha:
                entry_id = str((event.payload or {}).get("id") or event.seq)
                evidence_used.setdefault(sha, []).append(entry_id)
    evidence_index = []
    for sha in sorted(evidence_used):
        blob = store.get_evidence(sha)
        evidence_index.append({
            "sha256": sha,
            "exists": blob is not None,
            "size": len(blob) if blob is not None else 0,
            "used_by": sorted(set(evidence_used[sha])),
        })

    proof_summary = {
        "levels": proof_counts,
        "confirmed": len(confirmed),
        "held": len(held),
        "verified_confirmed": sum(1 for f in confirmed if f["proof_level"] >= 3),
        "reviewed_upheld": sum(1 for f in confirmed if f["proof_level"] >= 4),
        "highest_level": max((f["proof_level"] for f in (*confirmed, *held)),
                             default=0),
    }
    reviewer = {
        "verdicts": review_verdicts,
        "reviewed": sum(review_verdicts.values()),
        "failed": review_failed,
        "models": reviewer_models,
    }
    matrix = analysis.matrix.to_dict()
    coverage = dict(analysis.summary.get("matrix") or {})
    if not final_message:
        final_message = f"Hunt run ended with status {status}."
    if limitations is None:
        derived: list[str] = []
        if coverage.get("coverage_ratio", 0.0) < 1.0:
            derived.append(
                f"Coverage is incomplete: {coverage.get('covered', 0)}/"
                f"{coverage.get('cells', 0)} asset-class cells covered.")
        if held:
            derived.append(f"{len(held)} finding(s) remain held, not confirmed.")
        if any(f["proof_level"] < 3 for f in confirmed):
            derived.append("Some confirmed findings lack independent verification.")
        if review_failed:
            derived.append("Reviewer falsification failed for at least one batch.")
        if status not in {"finished"}:
            derived.append(f"Run status is {status}.")
        limitations = derived
    if next_steps is None:
        derived_steps: list[str] = []
        uncovered = coverage.get("uncovered") or []
        if uncovered:
            sample = ", ".join(f"{item['asset']} [{item['class']}]"
                               for item in uncovered[:5])
            derived_steps.append(f"Test uncovered cells: {sample}.")
        if held:
            derived_steps.append("Repair evidence for held findings and re-verify.")
        if status.startswith("budget") or status == "timeout":
            derived_steps.append("Resume the hunt with a larger budget.")
        next_steps = derived_steps

    triage_audit = audit_findings_triage(findings[fid] for fid in order)
    chain_opportunities = detect_chain_opportunities(
        store, selected_run, events=run_events)

    delivery = {
        "schema_version": DELIVERY_SCHEMA_VERSION,
        "generated_at": _now(),
        "run_id": selected_run,
        "goal": goal,
        "target": target,
        "status": status,
        "summary": final_message,
        "findings": confirmed,
        "held_findings": held,
        "coverage": coverage,
        "matrix": matrix,
        "assets": dict(analysis.summary.get("assets") or {}),
        "exploration": dict(analysis.summary.get("exploration") or {}),
        "proof_summary": proof_summary,
        "reviewer": reviewer,
        "limitations": list(limitations),
        "next_steps": list(next_steps),
        "evidence_index": evidence_index,
        "alerts": alerts,
        "triage_audit": triage_audit,
        "chain_opportunities": chain_opportunities,
    }
    return delivery


@dataclass
class CompletenessResult:
    passed: bool
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    score: float = 0.0
    checks: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {"passed": self.passed, "errors": list(self.errors),
                "warnings": list(self.warnings), "score": self.score,
                "checks": self.checks}


class CompletenessGate:
    """Deterministic checks on a typed delivery contract."""

    def __init__(self, store: Any = None):
        self.store = store

    def check(self, delivery: Any) -> CompletenessResult:
        errors: list[str] = []
        warnings: list[str] = []
        checks = 0

        def require(condition: bool, message: str) -> None:
            nonlocal checks
            checks += 1
            if not condition:
                errors.append(message)

        require(isinstance(delivery, dict), "delivery must be an object")
        if not isinstance(delivery, dict):
            return CompletenessResult(False, errors, warnings, 0.0, checks)
        for key in REQUIRED_KEYS:
            require(key in delivery, f"missing required field: {key}")
        raw_schema = delivery.get("schema_version")
        require(type(raw_schema) is int and raw_schema == DELIVERY_SCHEMA_VERSION,
                f"schema_version must be {DELIVERY_SCHEMA_VERSION}")
        require(bool(str(delivery.get("run_id") or "").strip()),
                "run_id is required")
        require(bool(str(delivery.get("goal") or "").strip()), "goal is required")
        require(bool(str(delivery.get("status") or "").strip()),
                "status is required")
        require(bool(str(delivery.get("summary") or "").strip()),
                "summary is required")
        require(isinstance(delivery.get("limitations"), list),
                "limitations must be a list")
        require(isinstance(delivery.get("next_steps"), list),
                "next_steps must be a list")
        require(isinstance(delivery.get("alerts"), list),
                "alerts must be a list")

        findings = delivery.get("findings")
        held = delivery.get("held_findings")
        require(isinstance(findings, list), "findings must be a list")
        require(isinstance(held, list), "held_findings must be a list")
        findings = findings if isinstance(findings, list) else []
        held = held if isinstance(held, list) else []

        verified_ids: set[str] = set()
        if self.store is not None:
            try:
                for event in self.store.list_events(limit=1_000_000):
                    if event.event_type == "finding.verified":
                        payload = event.payload or {}
                        if payload.get("verified") is False:
                            continue
                        fid = str(payload.get("finding_id") or "")
                        if fid:
                            verified_ids.add(fid)
            except Exception:
                pass

        for finding in findings:
            if not isinstance(finding, dict):
                require(False, "confirmed finding must be an object")
                continue
            fid = str(finding.get("id") or "?")
            require(bool(str(finding.get("title") or "").strip()),
                    f"confirmed finding {fid} missing title")
            require(finding.get("status") == "confirmed",
                    f"confirmed finding {fid} has status {finding.get('status')!r}")
            level = finding.get("proof_level")
            require(isinstance(level, int) and level >= 3,
                    f"confirmed finding {fid} requires proof_level >= 3")
            sha = str(finding.get("evidence_sha256") or "")
            require(bool(_DIGEST.fullmatch(sha)),
                    f"confirmed finding {fid} requires a SHA-256 evidence hash")
            quote = str(finding.get("evidence_quote") or "")
            require(bool(quote.strip()),
                    f"confirmed finding {fid} requires a verbatim evidence quote")
            require(bool(str(finding.get("verification_method") or "").strip()),
                    f"confirmed finding {fid} requires a verification method")
            if self.store is not None:
                blob = self.store.get_evidence(sha) if sha else None
                require(blob is not None,
                        f"confirmed finding {fid} evidence blob is missing")
                if blob is not None:
                    text = blob.decode("utf-8", errors="replace")
                    require(quote in text,
                            f"confirmed finding {fid} quote not found in evidence")
                if fid:
                    require(fid in verified_ids,
                            f"confirmed finding {fid} has no finding.verified event")
        for finding in held:
            if not isinstance(finding, dict):
                require(False, "held finding must be an object")
                continue
            fid = str(finding.get("id") or "?")
            require(bool(str(finding.get("title") or "").strip()),
                    f"held finding {fid} missing title")
            require(bool(str(finding.get("held_reason") or "").strip()
                          or str(finding.get("reviewer_verdict") or "").strip()),
                    f"held finding {fid} requires held_reason or reviewer verdict")

        coverage = delivery.get("coverage")
        matrix = delivery.get("matrix")
        require(isinstance(coverage, dict), "coverage must be an object")
        require(isinstance(matrix, dict), "matrix must be an object")
        if isinstance(matrix, dict):
            rows = matrix.get("rows")
            columns = matrix.get("columns")
            counts = matrix.get("counts")
            require(isinstance(rows, list), "matrix.rows must be a list")
            require(isinstance(columns, list), "matrix.columns must be a list")
            require(isinstance(counts, dict), "matrix.counts must be an object")
            if isinstance(rows, list) and isinstance(columns, list) \
                    and isinstance(counts, dict):
                total = len(rows) * len(columns)
                require(counts.get("total") == total,
                        "matrix.counts.total does not match rows x columns")
                status_sum = sum(int(counts.get(key) or 0) for key in
                                 ("untested", "tested", "blocked", "finding"))
                require(status_sum == total,
                        "matrix status counts do not sum to total cells")
                require(counts.get("covered") ==
                        int(counts.get("tested") or 0)
                        + int(counts.get("finding") or 0),
                        "matrix.covered does not equal tested + finding")

        proof = delivery.get("proof_summary")
        require(isinstance(proof, dict), "proof_summary must be an object")
        if isinstance(proof, dict):
            require(proof.get("confirmed") == len(findings),
                    "proof_summary.confirmed does not match findings count")
            require(proof.get("held") == len(held),
                    "proof_summary.held does not match held_findings count")
            levels = proof.get("levels")
            require(isinstance(levels, dict), "proof_summary.levels must be an object")
            if isinstance(levels, dict):
                require(sum(int(value or 0) for value in levels.values())
                        == len(findings) + len(held),
                        "proof_summary level counts do not sum to findings")
            confirmed_levels = [
                int(item.get("proof_level") or 0) for item in findings
                if isinstance(item, dict)]
            held_levels = [
                int(item.get("proof_level") or 0) for item in held
                if isinstance(item, dict)]
            if "verified_confirmed" in proof:
                require(
                    proof.get("verified_confirmed")
                    == sum(1 for level in confirmed_levels if level >= 3),
                    "proof_summary.verified_confirmed does not match findings")
            if "reviewed_upheld" in proof:
                require(
                    proof.get("reviewed_upheld")
                    == sum(1 for level in confirmed_levels if level >= 4),
                    "proof_summary.reviewed_upheld does not match findings")
            if "highest_level" in proof:
                require(
                    proof.get("highest_level")
                    == max(confirmed_levels + held_levels, default=0),
                    "proof_summary.highest_level does not match findings")
        reviewer = delivery.get("reviewer")
        require(isinstance(reviewer, dict), "reviewer must be an object")
        if isinstance(reviewer, dict):
            require(isinstance(reviewer.get("verdicts"), dict),
                    "reviewer.verdicts must be an object")

        evidence_index = delivery.get("evidence_index")
        require(isinstance(evidence_index, list),
                "evidence_index must be a list")
        if isinstance(evidence_index, list):
            for entry in evidence_index:
                if not isinstance(entry, dict):
                    require(False, "evidence_index entry must be an object")
                    continue
                sha = str(entry.get("sha256") or "")
                require(bool(_DIGEST.fullmatch(sha)),
                        f"evidence_index entry has invalid sha256: {sha[:16]}")
                if self.store is not None and sha:
                    blob = self.store.get_evidence(sha)
                    require(blob is not None,
                            f"evidence_index blob missing: {sha[:12]}")
                    if blob is not None:
                        require(entry.get("size") == len(blob),
                                f"evidence_index size mismatch: {sha[:12]}")

        score = round(max(0.0, 1.0 - len(errors) / max(1, checks)), 4)
        return CompletenessResult(not errors, errors, warnings, score, checks)


def _parse_json_object(text: str) -> dict[str, Any] | None:
    cleaned = str(text or "").strip()
    if cleaned.startswith("```"):
        cleaned = re.sub(r"^```(?:json)?\s*", "", cleaned)
        cleaned = re.sub(r"\s*```$", "", cleaned)
    start, end = cleaned.find("{"), cleaned.rfind("}")
    if start < 0 or end <= start:
        return None
    try:
        value = json.loads(cleaned[start:end + 1])
    except (ValueError, TypeError):
        return None
    return value if isinstance(value, dict) else None


def repair_delivery(provider: Any, delivery: dict[str, Any],
                    errors: list[str], *, gate: CompletenessGate | None = None,
                    reserve_llm: Callable[[], None] | None = None,
                    on_call: Callable[[Any, list[dict[str, Any]]], None] | None = None,
                    max_chars: int = 16_000) -> tuple[dict[str, Any], dict[str, Any]]:
    """One bounded repair turn for a delivery that failed the gate."""
    info: dict[str, Any] = {
        "attempted": True, "succeeded": False,
        "errors_before": list(errors), "errors_after": [],
        "model": getattr(provider, "model", ""),
    }
    system = (
        "You repair a typed LASR delivery JSON contract. Return only one JSON "
        "object with the same schema. Fix only the listed completeness errors. "
        "Do not invent findings, evidence hashes, quotes, or verification "
        "methods; keep existing evidence values verbatim. Required keys: "
        + ", ".join(REQUIRED_KEYS) + ".")
    user = json.dumps({
        "errors": list(errors),
        "delivery": delivery,
    }, default=str)[:max_chars]
    messages = [{"role": "system", "content": system},
                {"role": "user", "content": user}]
    try:
        if reserve_llm is not None:
            reserve_llm()
        response = provider.chat(messages, None)
    except Exception as exc:
        info["error"] = f"{type(exc).__name__}: {exc}"
        return delivery, info
    if on_call is not None:
        try:
            on_call(response, messages)
        except Exception:
            pass
    parsed = _parse_json_object(getattr(response, "content", ""))
    if parsed is None:
        info["errors_after"] = ["repair response was not a JSON object"]
        return delivery, info
    editable = {"goal", "summary", "limitations", "next_steps"}
    disallowed = sorted(set(parsed) - editable)
    if disallowed:
        info["errors_after"] = [
            "repair may only change presentation fields: "
            + ", ".join(disallowed[:6])]
        return delivery, info
    candidate = {**delivery,
                 **{key: parsed[key] for key in editable if key in parsed}}
    if gate is not None:
        result = gate.check(candidate)
        if not result.passed:
            info["errors_after"] = list(result.errors)
            return delivery, info
    info["succeeded"] = True
    return candidate, info


def finalize_delivery(store: Any, run_id: str, summary: Any = None, *,
                      analysis: Any = None, repair_provider: Any = None,
                      reserve_llm: Callable[[], None] | None = None,
                      on_call: Callable[[Any, list[dict[str, Any]]], None] | None = None,
                      ) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
    """Build the delivery, run the completeness gate, and optionally repair once."""
    delivery = build_delivery(store, run_id, summary=summary, analysis=analysis)
    gate = CompletenessGate(store)
    result = gate.check(delivery)
    repair_info: dict[str, Any] = {"attempted": False}
    if not result.passed and repair_provider is not None:
        delivery, repair_info = repair_delivery(
            repair_provider, delivery, result.errors, gate=gate,
            reserve_llm=reserve_llm, on_call=on_call)
        result = gate.check(delivery)
    return delivery, result.to_dict(), repair_info


def render_markdown(delivery: dict[str, Any], *, max_rows: int = 40) -> str:
    """Render a delivery contract as a human-readable Markdown report.

    The contract is redacted at this report boundary first: raw stored
    headers/cookies and credential text never reach shared markdown.
    """
    delivery = finalize_report_draft(delivery).content
    symbols = {"untested": ".", "tested": "T", "blocked": "B",
               "finding": "F"}
    lines = [f"# LASR Delivery: {delivery.get('run_id', '')}", ""]
    lines.append(f"- Goal: {delivery.get('goal', '')}")
    lines.append(f"- Target: {delivery.get('target', '')}")
    lines.append(f"- Status: {delivery.get('status', '')}")
    lines.append(f"- Schema: {delivery.get('schema_version', '')}")
    lines.append("")
    lines.append("## Summary")
    lines.append("")
    lines.append(str(delivery.get("summary") or ""))
    lines.append("")
    proof = delivery.get("proof_summary") or {}
    lines.append("## Proof summary")
    lines.append("")
    lines.append(f"- Confirmed: {proof.get('confirmed', 0)}")
    lines.append(f"- Held: {proof.get('held', 0)}")
    lines.append(f"- Verified (level 3+): {proof.get('verified_confirmed', 0)}")
    lines.append(f"- Reviewed upheld (level 4): {proof.get('reviewed_upheld', 0)}")
    lines.append(f"- Highest level: {proof.get('highest_level', 0)}")
    lines.append("")
    lines.append("## Confirmed findings")
    lines.append("")
    findings = delivery.get("findings") or []
    if not findings:
        lines.append("None.")
    for finding in findings:
        lines.append(f"### {finding.get('title', '')} ({finding.get('severity', '')})")
        lines.append("")
        lines.append(f"- ID: {finding.get('id', '')}")
        lines.append(f"- Proof level: {finding.get('proof_level', 0)} "
                     f"({finding.get('proof_label', '')})")
        lines.append(f"- Evidence SHA-256: {finding.get('evidence_sha256', '')}")
        lines.append(f"- Evidence quote: {finding.get('evidence_quote', '')}")
        lines.append(f"- Verification: {finding.get('verification_method', '')}")
        owasp = finding.get("owasp_top10") or []
        if owasp:
            lines.append("- OWASP Top 10: " + ", ".join(
                f"{item.get('id')}:2021 {item.get('name')}"
                for item in owasp if isinstance(item, dict)))
        cwe = finding.get("cwe") or []
        if cwe:
            lines.append("- CWE: " + ", ".join(
                f"{item.get('id')} {item.get('name')}"
                for item in cwe if isinstance(item, dict)))
        wstg = finding.get("wstg") or []
        if wstg:
            lines.append("- WSTG: " + ", ".join(str(item) for item in wstg))
        if finding.get("reviewer_verdict"):
            lines.append(f"- Reviewer: {finding.get('reviewer_verdict')}")
        lines.append("")
    lines.append("## Held findings")
    lines.append("")
    held = delivery.get("held_findings") or []
    if not held:
        lines.append("None.")
    for finding in held:
        lines.append(f"- {finding.get('title', '')} "
                     f"({finding.get('severity', '')}, "
                     f"proof {finding.get('proof_level', 0)}): "
                     f"{finding.get('held_reason', '')}")
    lines.append("")
    lines.append("## Coverage matrix")
    lines.append("")
    matrix = delivery.get("matrix") or {}
    rows = matrix.get("rows") or []
    columns = matrix.get("columns") or []
    cells = matrix.get("cells") or {}
    if rows and columns:
        lines.append("| asset | " + " | ".join(columns) + " |")
        lines.append("|" + "---|" * (len(columns) + 1))
        for row in rows[:max_rows]:
            values = []
            for column in columns:
                status = (cells.get(row, {}).get(column, {}) or {}).get(
                    "status", "untested")
                values.append(symbols.get(status, "."))
            lines.append(f"| {row} | " + " | ".join(values) + " |")
        if len(rows) > max_rows:
            lines.append(f"| ... {len(rows) - max_rows} more rows |"
                         + " |" * len(columns))
        lines.append("")
        lines.append("Legend: . untested, T tested, B blocked, F finding.")
    else:
        lines.append("No assets observed.")
    lines.append("")
    lines.append("## Limitations")
    lines.append("")
    limitations = delivery.get("limitations") or []
    lines.extend(f"- {item}" for item in limitations) if limitations \
        else lines.append("None recorded.")
    lines.append("")
    lines.append("## Next steps")
    lines.append("")
    steps = delivery.get("next_steps") or []
    lines.extend(f"- {item}" for item in steps) if steps \
        else lines.append("None.")
    lines.append("")
    lines.append("## Evidence index")
    lines.append("")
    index = delivery.get("evidence_index") or []
    if not index:
        lines.append("None.")
    for entry in index:
        lines.append(f"- {entry.get('sha256', '')} "
                     f"({entry.get('size', 0)} bytes, exists={entry.get('exists')}) "
                     f"used by {', '.join(entry.get('used_by') or [])}")
    return terminal_safe("\n".join(lines) + "\n")

def build_report_draft(delivery: dict[str, Any]) -> dict[str, Any]:
    """Build an unredacted report draft from verified findings only.

    Only confirmed findings with proof level 3 or higher (independent
    verification) are eligible. Held or unverified findings never enter a
    draft. Redaction is intentionally not applied here; call
    ``finalize_report_draft`` at the explicit finalization boundary.
    """
    verified = [
        dict(finding)
        for finding in (delivery.get("findings") or [])
        if isinstance(finding, dict)
        and int(finding.get("proof_level") or 0) >= 3
    ]
    return {
        "schema_version": DELIVERY_SCHEMA_VERSION,
        "generated_at": _now(),
        "draft": True,
        "redacted": False,
        "run_id": delivery.get("run_id", ""),
        "goal": delivery.get("goal", ""),
        "target": delivery.get("target", ""),
        "status": delivery.get("status", ""),
        "summary": delivery.get("summary", ""),
        "findings": verified,
        "excluded_unverified": max(
            0, len(delivery.get("findings") or []) - len(verified)),
        "held_findings": len(delivery.get("held_findings") or []),
        "limitations": list(delivery.get("limitations") or []),
    }


def render_report_draft(draft: dict[str, Any]) -> str:
    """Render an unredacted draft report for operator review."""
    lines = [
        "# LASR Report Draft (UNREDACTED)",
        "",
        "- Status: draft; apply finalization redaction before export or sharing.",
        f"- Run: {draft.get('run_id', '')}",
        f"- Target: {draft.get('target', '')}",
        f"- Goal: {draft.get('goal', '')}",
        f"- Run status: {draft.get('status', '')}",
        f"- Verified findings: {len(draft.get('findings') or [])}",
        f"- Excluded unverified: {draft.get('excluded_unverified', 0)}",
        f"- Withheld findings (not exported): {draft.get('held_findings', 0)}",
        "",
        "## Verified findings",
        "",
    ]
    findings = draft.get("findings") or []
    if not findings:
        lines.append("None.")
    for finding in findings:
        lines.append(
            f"### {finding.get('title', '')} ({finding.get('severity', '')})")
        lines.append("")
        lines.append(f"- ID: {finding.get('id', '')}")
        lines.append(f"- Proof level: {finding.get('proof_level', 0)}")
        lines.append(f"- Verification: {finding.get('verification_method', '')}")
        lines.append(f"- Evidence SHA-256: {finding.get('evidence_sha256', '')}")
        lines.append(f"- Evidence quote: {finding.get('evidence_quote', '')}")
        if finding.get("evidence"):
            lines.append(f"- Evidence: {finding.get('evidence', '')}")
        lines.append("")
    return terminal_safe("\n".join(lines) + "\n")
