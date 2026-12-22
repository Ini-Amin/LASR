"""Deterministic schema validation and model calibration aggregation.

Pure helpers for Plan task D. The validators return deterministic error
strings and never mutate their inputs. Calibration and abstention reports
read the append-only event store, filter by an optional run id, and return
plain dictionaries with stable key ordering and 4-decimal rates.
"""
from __future__ import annotations

import json
import math
import re
from collections import Counter
from collections.abc import Mapping
from typing import Any

SEVERITIES = ("info", "low", "medium", "high", "critical")
ALLOWED_CALLER_PRIVILEGES = ("anonymous", "user", "admin", "root", "cdp", "")
SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")
CONFIDENCE_BUCKETS = (
    ("0.0-0.2", 0.0, 0.2),
    ("0.2-0.4", 0.2, 0.4),
    ("0.4-0.6", 0.4, 0.6),
    ("0.6-0.8", 0.6, 0.8),
    ("0.8-1.0", 0.8, 1.0000001),
)


def _is_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def _finite_number(value: Any) -> bool:
    return _is_number(value) and math.isfinite(float(value))


def _valid_confidence(value: Any) -> float | None:
    if not _finite_number(value):
        return None
    number = float(value)
    if number < 0.0 or number > 1.0:
        return None
    return number


def _round(value: float) -> float:
    return round(float(value), 4)


def _rate(numerator: int, denominator: int) -> float:
    return _round(numerator / denominator) if denominator else 0.0


def _mean(values: list[float]) -> float:
    return _round(sum(values) / len(values)) if values else 0.0


def _model_name(value: Any) -> str:
    text = str(value or "").strip()
    return text or "unknown"


def _claimed_verified(payload: Mapping[str, Any]) -> bool:
    if "verified" in payload and isinstance(payload.get("verified"), bool):
        return bool(payload.get("verified"))
    return str(payload.get("claimed_status") or "").strip().lower() == "verified"


def _read_events(store: Any) -> list[tuple[str, dict[str, Any]]]:
    """Read all events using list_events, with a SQLite fallback."""
    if not hasattr(store, "list_events"):
        rows = store._db.execute(
            "SELECT event_type, payload_json FROM events ORDER BY seq").fetchall()
        events: list[tuple[str, dict[str, Any]]] = []
        for row in rows:
            event_type = row[0] if isinstance(row, (tuple, list)) else row["event_type"]
            raw = row[1] if isinstance(row, (tuple, list)) else row["payload_json"]
            try:
                payload = json.loads(raw)
            except (TypeError, ValueError):
                continue
            if isinstance(payload, dict):
                events.append((str(event_type), payload))
        return events
    events = []
    after = 0
    while True:
        try:
            batch = store.list_events(after_seq=after, limit=1000)
        except TypeError:
            batch = store.list_events(limit=1_000_000)
        if not batch:
            break
        for event in batch:
            payload = getattr(event, "payload", None)
            if isinstance(payload, dict):
                events.append((str(event.event_type), payload))
        last_seq = getattr(batch[-1], "seq", None)
        if (len(batch) < 1000 or not isinstance(last_seq, int)
                or last_seq <= after):
            break
        after = last_seq
    return events


def finding_schema_errors(args: Mapping[str, Any]) -> list[str]:
    """Return deterministic validation errors for a hunt.finding payload."""
    if not isinstance(args, Mapping):
        return ["finding: expected an object"]
    errors: list[str] = []

    title = args.get("title")
    if not isinstance(title, str) or not title.strip():
        errors.append("title: required non-empty string")

    severity = args.get("severity")
    if not isinstance(severity, str) or not severity.strip():
        errors.append("severity: required non-empty string")
    elif severity.strip().lower() not in SEVERITIES:
        errors.append(
            "severity: must be one of " + ", ".join(SEVERITIES))

    for field in ("verified", "upstream_verified"):
        if field in args and not isinstance(args[field], bool):
            errors.append(f"{field}: must be a boolean")

    verified = args.get("verified") is True
    claimed_status = args.get("claimed_status")
    if claimed_status not in (None, ""):
        if not isinstance(claimed_status, str) or claimed_status.strip().lower() not in {
                "verified", "unverified", "abstained"}:
            errors.append(
                "claimed_status: must be one of verified, unverified, abstained")
        elif claimed_status.strip().lower() == "verified" and not verified:
            errors.append(
                "claimed_status: verified requires verified=true with complete evidence")
        elif claimed_status.strip().lower() in {"unverified", "abstained"} and verified:
            errors.append(
                "verified: true conflicts with claimed_status="
                + claimed_status.strip().lower())
    if verified:
        for field in ("evidence", "verification_method", "evidence_quote"):
            value = args.get(field)
            if not isinstance(value, str) or not value.strip():
                errors.append(
                    f"{field}: must be a non-empty string when verified is true")

    sha = args.get("evidence_sha256")
    if sha not in (None, ""):
        if not isinstance(sha, str) or not SHA256_RE.fullmatch(sha.strip()):
            errors.append("evidence_sha256: must be a 64-character hex string")
    elif verified:
        errors.append(
            "evidence_sha256: must be a 64-character hex string when verified is true")

    if "source_refs" in args and args["source_refs"] is not None:
        refs = args["source_refs"]
        if not isinstance(refs, list):
            errors.append("source_refs: must be a list of strings")
        else:
            for index, item in enumerate(refs):
                if not isinstance(item, str):
                    errors.append(f"source_refs[{index}]: must be a string")

    if "claimed_confidence" in args and args["claimed_confidence"] is not None:
        confidence = args["claimed_confidence"]
        if not _finite_number(confidence):
            errors.append(
                "claimed_confidence: must be a finite number between 0 and 1")
        elif float(confidence) < 0.0 or float(confidence) > 1.0:
            errors.append(
                "claimed_confidence: must be a finite number between 0 and 1")

    if "caller_privilege" in args and args["caller_privilege"] is not None:
        privilege = args["caller_privilege"]
        if not isinstance(privilege, str):
            errors.append(
                "caller_privilege: must be one of anonymous, user, admin, root, cdp, or empty")
        elif privilege.strip().lower() not in ALLOWED_CALLER_PRIVILEGES:
            errors.append(
                "caller_privilege: must be one of anonymous, user, admin, root, cdp, or empty")

    if "stubbed_components" in args and args["stubbed_components"] is not None:
        stubbed = args["stubbed_components"]
        if isinstance(stubbed, str):
            pass
        elif isinstance(stubbed, list):
            for index, item in enumerate(stubbed):
                if not isinstance(item, str):
                    errors.append(
                        f"stubbed_components[{index}]: must be a string")
        else:
            errors.append(
                "stubbed_components: must be a list of strings or a string")

    if "replay_request" in args and args["replay_request"] is not None:
        replay = args["replay_request"]
        if not isinstance(replay, Mapping):
            errors.append("replay_request: must be an object")
        else:
            for field in ("method", "url"):
                value = replay.get(field)
                if not isinstance(value, str) or not value.strip():
                    errors.append(
                        f"replay_request.{field}: must be a non-empty string")
            if "headers" in replay and replay["headers"] is not None:
                headers = replay["headers"]
                if not isinstance(headers, Mapping):
                    errors.append(
                        "replay_request.headers: must be an object of strings")
                else:
                    for key, value in headers.items():
                        if not isinstance(key, str) or not isinstance(value, str):
                            errors.append(
                                "replay_request.headers: must be an object of strings")
                            break
            if "body" in replay and replay["body"] is not None:
                if not isinstance(replay["body"], str):
                    errors.append("replay_request.body: must be a string")
            if "follow_redirects" in replay and replay["follow_redirects"] is not None:
                if not isinstance(replay["follow_redirects"], bool):
                    errors.append(
                        "replay_request.follow_redirects: must be a boolean")
    return errors


def intent_schema_errors(args: Mapping[str, Any]) -> list[str]:
    """Return deterministic validation errors for an intent payload."""
    if not isinstance(args, Mapping):
        return ["intent: expected an object"]
    errors: list[str] = []

    for field in ("title", "instruction", "reason"):
        value = args.get(field)
        if not isinstance(value, str) or not value.strip():
            errors.append(f"{field}: required non-empty string")

    if "priority" in args and args["priority"] is not None:
        priority = args["priority"]
        if (not isinstance(priority, int) or isinstance(priority, bool)
                or priority < 0 or priority > 100):
            errors.append("priority: must be an integer between 0 and 100")

    if "estimated_cost" in args and args["estimated_cost"] is not None:
        cost = args["estimated_cost"]
        if not _finite_number(cost) or float(cost) < 0.0:
            errors.append(
                "estimated_cost: must be a non-negative finite number")

    if "depends_on" in args and args["depends_on"] is not None:
        deps = args["depends_on"]
        if isinstance(deps, str):
            pass
        elif isinstance(deps, list):
            for index, item in enumerate(deps):
                if not isinstance(item, str):
                    errors.append(f"depends_on[{index}]: must be a string")
        else:
            errors.append("depends_on: must be a list of strings or a string")
    return errors


def _confidence_bucket(value: float) -> str:
    for label, low, high in CONFIDENCE_BUCKETS:
        if low <= value < high:
            return label
    return CONFIDENCE_BUCKETS[-1][0]


def calibration_report(store: Any, run_id: str | None = None) -> dict[str, Any]:
    """Aggregate finding, review, and abstention calibration by model."""
    findings: dict[str, dict[str, Any]] = {}
    finding_order: list[str] = []
    abstentions: Counter[str] = Counter()
    reviewers: dict[str, dict[str, Any]] = {}

    for event_index, (event_type, payload) in enumerate(_read_events(store)):
        if run_id is not None and str(payload.get("run_id") or "") != run_id:
            continue
        if event_type == "hunt.finding":
            finding_id = str(payload.get("id") or f"__event_{event_index}").strip()
            if finding_id not in findings:
                finding_order.append(finding_id)
            findings[finding_id] = {
                "model": _model_name(payload.get("model")),
                "status": str(payload.get("status") or "").strip().lower(),
                "verified": _claimed_verified(payload),
                "confidence": _valid_confidence(payload.get("claimed_confidence")),
            }
        elif event_type == "hunt.finding_upgraded":
            finding_id = str(
                payload.get("duplicate_of") or payload.get("id") or "").strip()
            if not finding_id:
                continue
            if finding_id not in findings:
                finding_order.append(finding_id)
                findings[finding_id] = {
                    "model": _model_name(payload.get("model")),
                    "status": "confirmed",
                    "verified": _claimed_verified(payload),
                    "confidence": _valid_confidence(
                        payload.get("claimed_confidence")),
                }
            else:
                findings[finding_id]["status"] = "confirmed"
                if _claimed_verified(payload):
                    findings[finding_id]["verified"] = True
        elif event_type == "hunt.abstention":
            abstentions[_model_name(payload.get("model"))] += 1
        elif event_type == "finding.reviewed":
            reviewer = str(payload.get("reviewer_model") or "").strip() or "unknown"
            bucket = reviewers.setdefault(reviewer, {
                "reviewed_total": 0,
                "uphold": 0,
                "downgrade_held": 0,
                "reject": 0,
                "other": 0,
                "confidences_uphold": [],
                "confidences_downgrade_held": [],
            })
            bucket["reviewed_total"] += 1
            verdict = str(payload.get("verdict") or "").strip().lower()
            if verdict in ("uphold", "downgrade_held", "reject"):
                bucket[verdict] += 1
            else:
                bucket["other"] += 1
            confidence = _valid_confidence(payload.get("confidence"))
            if confidence is not None:
                if verdict == "uphold":
                    bucket["confidences_uphold"].append(confidence)
                elif verdict == "downgrade_held":
                    bucket["confidences_downgrade_held"].append(confidence)
            # Reviewer verdicts are authoritative for precision: a rejected
            # or downgraded finding is no longer a confirmed finding.
            reviewed_finding = findings.get(str(payload.get("finding_id") or ""))
            if reviewed_finding is not None:
                if verdict in ("downgrade_held", "reject"):
                    reviewed_finding["status"] = "held"
                elif verdict == "uphold":
                    reviewed_finding["status"] = "confirmed"

    grouped: dict[str, list[dict[str, Any]]] = {}
    for finding_id in finding_order:
        record = findings[finding_id]
        grouped.setdefault(record["model"], []).append(record)

    models: dict[str, dict[str, Any]] = {}
    for model in sorted(grouped):
        records = grouped[model]
        claims_total = len(records)
        claimed_verified = sum(1 for item in records if item["verified"])
        confirmed = sum(
            1 for item in records if item["status"] == "confirmed")
        # Precision can never exceed 1: count only confirmed claims that were
        # also asserted verified, not every confirmed record.
        confirmed_verified = sum(
            1 for item in records
            if item["status"] == "confirmed" and item["verified"])
        held = sum(1 for item in records if item["status"] == "held")
        unsupported = sum(
            1 for item in records
            if item["verified"] and item["status"] != "confirmed")
        confidences = [
            item["confidence"] for item in records
            if item["confidence"] is not None]
        mean_confidence = _mean(confidences)
        actual_verified_rate = _rate(confirmed, claims_total)
        buckets: dict[str, dict[str, Any]] = {}
        for label, _low, _high in CONFIDENCE_BUCKETS:
            buckets[label] = {
                "claimed": 0,
                "claimed_count": 0,
                "confirmed": 0,
                "confirmed_count": 0,
                "verified_rate": 0.0,
            }
        for item in records:
            if item["confidence"] is None:
                continue
            label = _confidence_bucket(item["confidence"])
            bucket = buckets[label]
            bucket["claimed"] += 1
            bucket["claimed_count"] += 1
            if item["status"] == "confirmed":
                bucket["confirmed"] += 1
                bucket["confirmed_count"] += 1
        for bucket in buckets.values():
            bucket["verified_rate"] = _rate(
                bucket["confirmed"], bucket["claimed"])
        models[model] = {
            "claims_total": claims_total,
            "claimed_verified": claimed_verified,
            "confirmed_findings": confirmed,
            "held_findings": held,
            "verified_precision": _rate(confirmed_verified, claimed_verified),
            "mean_claimed_confidence": mean_confidence,
            "actual_verified_rate": actual_verified_rate,
            "confidence_gap": _round(mean_confidence - actual_verified_rate),
            "unsupported_claim_rate": _rate(unsupported, claimed_verified),
            "calibration_by_bucket": buckets,
        }

    reviewer_calibration: dict[str, dict[str, Any]] = {}
    for reviewer in sorted(reviewers):
        bucket = reviewers[reviewer]
        reviewer_calibration[reviewer] = {
            "reviewed_total": bucket["reviewed_total"],
            "uphold": bucket["uphold"],
            "downgrade_held": bucket["downgrade_held"],
            "reject": bucket["reject"],
            "other": bucket["other"],
            "mean_confidence_uphold": _mean(bucket["confidences_uphold"]),
            "mean_confidence_downgrade_held": _mean(
                bucket["confidences_downgrade_held"]),
        }

    abstention_models = {
        model: abstentions[model] for model in sorted(abstentions)}
    return {
        "run_id": str(run_id or ""),
        "models": models,
        "abstentions": abstention_models,
        "total_abstentions": sum(abstentions.values()),
        "reviewer_calibration": reviewer_calibration,
    }


def _missing_evidence_list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, (list, tuple, set)):
        return [str(item) for item in value]
    if isinstance(value, str):
        return [value] if value else []
    return [str(value)]


def abstention_summary(store: Any,
                       run_id: str | None = None) -> dict[str, Any]:
    """Summarize hunt.abstention events by model, status, and intent."""
    by_model: Counter[str] = Counter()
    by_status: Counter[str] = Counter()
    by_intent: Counter[str] = Counter()
    entries: list[dict[str, Any]] = []
    for _event_index, (event_type, payload) in enumerate(_read_events(store)):
        if event_type != "hunt.abstention":
            continue
        if run_id is not None and str(payload.get("run_id") or "") != run_id:
            continue
        model = _model_name(payload.get("model"))
        status = str(payload.get("status") or "").strip() or "unknown"
        intent = str(payload.get("intent_id") or "").strip() or "unknown"
        entry = {
            "run_id": str(payload.get("run_id") or ""),
            "intent_id": str(payload.get("intent_id") or ""),
            "model": model,
            "reason": str(payload.get("reason") or ""),
            "missing_evidence": _missing_evidence_list(
                payload.get("missing_evidence")),
            "status": status,
        }
        entries.append(entry)
        by_model[model] += 1
        by_status[status] += 1
        by_intent[intent] += 1
    return {
        "total": len(entries),
        "by_model": {key: by_model[key] for key in sorted(by_model)},
        "by_status": {key: by_status[key] for key in sorted(by_status)},
        "by_intent": {key: by_intent[key] for key in sorted(by_intent)},
        "entries": entries,
    }
