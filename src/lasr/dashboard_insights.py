"""Bounded, read-only summaries for the workspace. Never load evidence bodies."""

from collections import deque
import math
import re
from typing import Any

AUDIT_LIMIT = 200
EVIDENCE_LIMIT = 200
GROUP_LIMIT = 40
ROLES = ("planner", "worker", "reviewer", "repair", "settlement", "single")
VERDICTS = ("uphold", "downgrade_held", "reject")


def _obj(value):
    return value if isinstance(value, dict) else {}


def _list(value):
    return value if isinstance(value, list) else []


def _count(value):
    return value if type(value) is int and 0 <= value < 2**53 else None


def _number(value):
    if type(value) in (int, float) and 0 <= value < 2**53 and math.isfinite(value):
        return value
    return None


def _flag(value):
    return value if type(value) is bool else None


def _counts(raw, *fields):
    return {key: _count(raw.get(key)) for key in fields}


def _label(value):
    # Exclude provider URLs, account details and paths from row labels.
    if isinstance(value, str) and re.fullmatch(r"[\w.:-]{1,96}", value):
        return value
    return "Other"


def _groups(raw):
    groups = []
    for name, row in _obj(raw).items():
        if not isinstance(row, dict):
            continue
        cost = _number(row.get("cost_usd"))
        if row.get("priced") is False and not cost:
            cost = None
        groups.append(
            {
                "name": _label(name),
                "calls": _count(row.get("calls", row.get("llm_calls"))),
                **_counts(row, "input_tokens", "output_tokens"),
                "cost_usd": cost,
            }
        )
    groups.sort(key=lambda r: r["calls"] or 0, reverse=True)
    return {"items": groups[:GROUP_LIMIT], "total": len(groups)}


def _aggregate_calls(calls):
    """Aggregate usage across every hunt.llm_call event (resume-safe)."""
    rows = [c for c in calls if isinstance(c, dict)]
    if not rows:
        return None
    if not any(
        _count(c.get("input_tokens")) is not None
        or _count(c.get("output_tokens")) is not None
        for c in rows
    ):
        return None
    all_input = all(_count(c.get("input_tokens")) is not None for c in rows)
    all_output = all(_count(c.get("output_tokens")) is not None for c in rows)
    all_cached = all(
        _count(c.get("cached_input_tokens")) is not None for c in rows)
    costs = [_number(c.get("cost_usd")) for c in rows]
    known_costs = [value for value in costs if value is not None]
    unpriced_calls = sum(
        1 for c, cost in zip(rows, costs)
        if cost is None or c.get("priced") is False
    )
    all_cost = all(
        cost is not None and c.get("priced") is not False
        for c, cost in zip(rows, costs)
    )
    agg = {
        "_rows": len(rows),
        "input_tokens": (
            _count(sum(_count(c.get("input_tokens")) for c in rows))
            if all_input else None),
        "output_tokens": (
            _count(sum(_count(c.get("output_tokens")) for c in rows))
            if all_output else None),
        "cached_input_tokens": (
            _count(sum(_count(c.get("cached_input_tokens")) for c in rows))
            if all_cached else None),
        "cost_usd": _number(sum(known_costs)) if all_cost else None,
        "estimated": any(c.get("usage_estimated") is True for c in rows),
        "unpriced_calls": unpriced_calls,
        "by_role": None,
        "by_model": None,
    }
    if any(c.get("role") for c in rows):
        by_role = {}
        for c, cost in zip(rows, costs):
            name = str(c.get("role") or "unknown")
            row = by_role.setdefault(name, {"calls": 0, "input_tokens": 0,
                                            "output_tokens": 0, "cost_usd": 0.0,
                                            "priced": True})
            row["calls"] += 1
            if _count(c.get("input_tokens")) is not None:
                row["input_tokens"] += _count(c.get("input_tokens"))
            if _count(c.get("output_tokens")) is not None:
                row["output_tokens"] += _count(c.get("output_tokens"))
            if cost is not None and c.get("priced") is not False:
                row["cost_usd"] += cost
            else:
                row["priced"] = False
        agg["by_role"] = by_role
    if any(c.get("model") for c in rows):
        by_model = {}
        for c, cost in zip(rows, costs):
            name = str(c.get("model") or "unknown")
            row = by_model.setdefault(name, {"calls": 0, "cost_usd": 0.0,
                                             "priced": True})
            row["calls"] += 1
            if cost is not None and c.get("priced") is not False:
                row["cost_usd"] += cost
            else:
                row["priced"] = False
        agg["by_model"] = by_model
    return agg


def _merge_group_views(primary, fallback):
    merged = {item["name"]: dict(item) for item in fallback.get("items", [])}
    for item in primary.get("items", []):
        name = item["name"]
        existing = merged.get(name)
        if existing is None:
            merged[name] = dict(item)
            continue
        combined = dict(existing)
        for field in ("calls", "input_tokens", "output_tokens"):
            if item.get(field) is not None:
                combined[field] = item[field]
        if item.get("cost_usd") is not None:
            combined["cost_usd"] = item["cost_usd"]
        merged[name] = combined
    items = sorted(merged.values(), key=lambda r: r.get("calls") or 0,
                   reverse=True)
    return {"items": items[:GROUP_LIMIT], "total": len(merged)}


def _usage(summary, calls):
    usd = _obj(summary.get("usd")) or _obj(summary.get("usage"))
    usage = {
        **_counts(usd, "cached_input_tokens", "priced_calls", "unpriced_calls"),
        "cost_usd": _number(usd.get("cost_usd", summary.get("cost_usd"))),
        "max_cost_usd": _number(usd.get("max_cost_usd")),
        "estimated": _flag(summary.get("usage_estimated")),
        "roles": _groups(usd.get("by_role") or summary.get("per_role")),
        "models": _groups(usd.get("by_model")),
        "calls": _count(usd.get("calls", summary.get("llm_calls"))),
        "partial": False,
    }
    if not summary and calls:
        usage.update(
            calls=len(calls),
            partial=True,
            estimated=any(c.get("usage_estimated") is True for c in calls),
        )
    for key in ("input_tokens", "output_tokens"):
        usage[key] = _count(usd.get(key, summary.get(key)))
        if not summary and calls and all(_count(c.get(key)) is not None for c in calls):
            usage[key] = _count(sum(c[key] for c in calls))
    agg = _aggregate_calls(calls)
    if agg is not None:
        if agg.get("unpriced_calls") is not None:
            current = _count(usage.get("unpriced_calls"))
            usage["unpriced_calls"] = (
                agg["unpriced_calls"] if current is None
                else max(current, agg["unpriced_calls"])
            )
        if not summary:
            if agg["input_tokens"] is not None:
                usage["input_tokens"] = agg["input_tokens"]
            if agg["output_tokens"] is not None:
                usage["output_tokens"] = agg["output_tokens"]
            if agg["cached_input_tokens"] is not None:
                usage["cached_input_tokens"] = agg["cached_input_tokens"]
            if agg["cost_usd"] is not None:
                usage["cost_usd"] = agg["cost_usd"]
            if agg["by_role"] is not None:
                usage["roles"] = _merge_group_views(
                    _groups(agg["by_role"]), usage["roles"])
            if agg["by_model"] is not None:
                usage["models"] = _merge_group_views(
                    _groups(agg["by_model"]), usage["models"])
        else:
            # A summary only describes the current process/phase. When call
            # events carry token data, aggregate the whole run across resume,
            # keeping known summary role/model costs when calls lack pricing.
            usage["calls"] = agg.get("_rows") or usage["calls"]
            if agg["input_tokens"] is not None:
                usage["input_tokens"] = agg["input_tokens"]
            if agg["output_tokens"] is not None:
                usage["output_tokens"] = agg["output_tokens"]
            if agg["cached_input_tokens"] is not None:
                usage["cached_input_tokens"] = agg["cached_input_tokens"]
            if agg["cost_usd"] is not None:
                usage["cost_usd"] = agg["cost_usd"]
            if agg["by_role"] is not None:
                usage["roles"] = _merge_group_views(
                    _groups(agg["by_role"]), usage["roles"])
            if agg["by_model"] is not None:
                usage["models"] = _merge_group_views(
                    _groups(agg["by_model"]), usage["models"])
    return usage


def _health(summary, disk):
    providers = _obj(summary.get("provider_health"))
    if providers and not any(role in providers for role in ROLES):
        providers = {"single": providers}
    items = []
    for role in ROLES:
        if not isinstance(providers.get(role), dict):
            continue
        p = providers[role]
        breaker = _obj(p.get("breaker")).get("state")
        items.append(
            {
                "role": role,
                **_counts(p, "primary_failures", "fallback_calls", "fallback_failures"),
                **_counts(_obj(p.get("concurrency")), "max_active", "max_concurrency"),
                "breaker": (
                    breaker if breaker in ("closed", "open", "half_open") else None
                ),
            }
        )
    status = _obj(summary.get("disk")) or disk
    return {
        "providers": items,
        "degraded": _flag(summary.get("degraded")),
        "alerts": (
            len(summary["alerts"]) if isinstance(summary.get("alerts"), list) else None
        ),
        "disk": {
            **_counts(
                status,
                "workspace_bytes",
                "db_bytes",
                "evidence_bytes",
                "spill_bytes",
                "spill_files",
                "free_bytes",
                "max_workspace_bytes",
                "max_db_bytes",
            ),
            "over_budget": _flag(status.get("over_budget")),
        },
    }


def _quality(summary, delivery, checks):
    proof = _obj(summary.get("proof_summary")) or _obj(delivery.get("proof_summary"))
    reviewer = _obj(summary.get("reviewer")) or _obj(delivery.get("reviewer"))
    score = _number(checks.get("score"))
    levels = _counts(_obj(proof.get("levels")), "0", "1", "2", "3", "4")
    return {
        "passed": _flag(checks.get("passed")),
        "score": score if score is not None and score <= 1 else None,
        "checks": _count(checks.get("checks")),
        "errors": (
            len(checks["errors"]) if isinstance(checks.get("errors"), list) else None
        ),
        "warnings": (
            len(checks["warnings"])
            if isinstance(checks.get("warnings"), list)
            else None
        ),
        "levels": list(levels.values()),
        **_counts(proof, "verified_confirmed", "reviewed_upheld"),
        **_counts(reviewer, "reviewed", "failed"),
        "verdicts": _counts(_obj(reviewer.get("verdicts")), *VERDICTS),
    }


def _evidence(delivery, findings):
    index = delivery.get("evidence_index")
    # Resolve links only to findings already visible in this exact session.
    links = {}
    for f in findings:
        sha = f.get("evidence_sha256")
        if isinstance(sha, str) and re.fullmatch(r"[0-9a-fA-F]{64}", sha):
            links.setdefault(sha.lower(), []).append(f["id"])
    indexed = isinstance(index, list)
    rows = _list(index) if indexed else [{"sha256": sha} for sha in links]
    items = []
    invalid = missing = present = 0
    for raw in rows:
        row = _obj(raw)
        sha = row.get("sha256")
        if not isinstance(sha, str) or not re.fullmatch(r"[0-9a-fA-F]{64}", sha):
            invalid += 1
            continue
        exists = _flag(row.get("exists"))
        missing += int(exists is False)
        present += int(exists is True)
        if len(items) < EVIDENCE_LIMIT:
            items.append(
                {
                    "sha256": sha.lower(),
                    "exists": exists,
                    "size": _count(row.get("size")),
                    "references": (
                        len(row["used_by"])
                        if isinstance(row.get("used_by"), list)
                        else None
                    ),
                    "findings": links.get(sha.lower(), [])[:10],
                }
            )
    return {
        "items": items,
        "total": len(rows) - invalid,
        "invalid": invalid,
        "missing": missing,
        "present": present,
        "indexed": indexed,
    }


def _audit(event):
    p, kind = event.payload, event.event_type
    if kind == "gate.decision":
        value = p.get("disposition")
        return "policy", (
            value
            if value in ("allow", "restrict", "deny", "block", "approval_timeout")
            else "recorded"
        )
    if kind == "gate.approval_decision":
        value = _flag(p.get("approved"))
        return "approval", (
            "recorded" if value is None else "approved" if value else "declined"
        )
    if kind == "gate.approval_requested":
        return "approval", "requested"
    if kind == "gate.kill_switch":
        return "policy", "kill_switch"
    if kind == "finding.reviewed":
        value = p.get("verdict")
        return "review", value if value in VERDICTS else "recorded"
    if kind == "finding.review_failed":
        return "review", "failed"
    if kind == "hunt.degraded":
        reason = p.get("reason")
        return "health", (
            reason
            if reason
            in (
                "disk_budget_exceeded",
                "event_append_failed",
                "reviewer_failed",
                "delivery_failed",
                "cost_budget_exceeded",
                "provider_circuit_open",
                "settlement_failed",
                "disk_error",
                "defensive_failed",
                "provider_fallback",
                "provider_failure",
                "coverage_failed",
            )
            else "degraded"
        )
    return None


def project_insights(events: list[Any], findings: list[dict]) -> dict:
    """Events have already been filtered by exact run ID in project_workspace."""
    summary: dict[str, Any] = {}
    delivery: dict[str, Any] = {}
    disk: dict[str, Any] = {}
    checks: dict[str, Any] = {}
    calls = []
    audit: deque[dict[str, Any]] = deque(maxlen=AUDIT_LIMIT)
    totals = {"policy": 0, "approval": 0, "review": 0, "health": 0}
    for event in events:
        p = event.payload
        if event.event_type == "hunt.resumed":
            # Ignore a stale summary/delivery from the prior interrupted run;
            # calls still aggregate across every phase.
            summary, delivery, checks = {}, {}, {}
        elif event.event_type == "hunt.summary":
            summary = p
        elif event.event_type == "hunt.llm_call":
            calls.append(p)
        elif event.event_type == "hunt.delivery":
            delivery = _obj(p.get("delivery"))
            checks = _obj(p.get("completeness"))
        elif event.event_type == "hunt.disk":
            disk = _obj(p.get("status"))
        result = _audit(event)
        if result:
            group, status = result
            totals[group] += 1
            audit.append(
                {
                    "seq": event.seq,
                    "created_at": event.created_at,
                    "group": group,
                    "status": status,
                }
            )
    delivery = _obj(summary.get("delivery")) or delivery
    checks = _obj(summary.get("delivery_completeness")) or checks
    return {
        "elapsed_seconds": _number(summary.get("elapsed_seconds")),
        "usage": _usage(summary, calls),
        "health": _health(summary, disk),
        "quality": _quality(summary, delivery, checks),
        "evidence": _evidence(delivery, findings),
        "audit": {"items": list(reversed(audit)), "totals": totals},
    }
