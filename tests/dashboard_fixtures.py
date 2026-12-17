"""Synthetic review data only; no engine, provider, network target or tool run."""

from lasr.store import EventStore


def seed_workspace(path, *, insights=False):
    store = EventStore(path)

    def record(kind, **payload):
        return store.append(kind, {"run_id": "review-current", **payload})

    store.append(
        "hunt.started",
        {
            "run_id": "review-previous",
            "goal": "Earlier documentation review",
            "mode": "team",
        },
    )
    store.append(
        "hunt.note",
        {
            "run_id": "review-previous",
            "role": "planner",
            "text": "Previous session only.",
        },
    )
    store.append(
        "hunt.summary",
        {
            "run_id": "review-previous",
            "status": "finished",
            "final_message": "Earlier review complete.",
        },
    )
    record(
        "hunt.started",
        goal="A clearer picture of the codebase.",
        mode="team",
        target="local review fixture",
        planner_model="review-planner",
        worker_model="review-worker",
    )
    record(
        "hunt.llm_call",
        role="planner",
        model="review-planner",
        content="Let’s bring the review together. Scout has mapped the supplied documentation, Trace is reviewing source structure, and Sage will check the evidence behind the report. Everything below is a synthetic UI fixture.",
    )
    record(
        "hunt.intent_created",
        id="review-docs",
        role="planner",
        title="Map the supplied documentation",
        specialist="recon",
        status="pending",
    )
    record(
        "hunt.intent_claimed", intent_id="review-docs", worker_id="worker-1", attempt=1
    )
    record(
        "hunt.specialist_used",
        intent_id="review-docs",
        worker_id="worker-1",
        specialist="recon",
        title="Recon specialist",
    )
    record(
        "hunt.note",
        intent_id="review-docs",
        role="worker",
        text="The documentation separates architecture, evaluation records, and the review workspace. I’ve recorded those boundaries so the report has a clear structure.",
    )
    record(
        "hunt.tool_call",
        intent_id="review-docs",
        role="worker",
        tool="read_file",
        arguments={"path": "docs/architecture.md"},
    )
    record(
        "hunt.tool_result",
        intent_id="review-docs",
        role="worker",
        tool="read_file",
        result={"ok": True, "text": "Synthetic documentation."},
    )
    record(
        "hunt.fact",
        intent_id="review-docs",
        role="worker",
        text="Documentation boundaries recorded.",
    )
    record(
        "hunt.intent_completed",
        intent_id="review-docs",
        title="Map the supplied documentation",
        status="done",
        facts_written=3,
        result_summary="Documentation map recorded with three supporting references.",
    )
    record(
        "hunt.intent_created",
        id="review-code",
        role="planner",
        title="Review dashboard presentation code",
        specialist="codeaudit",
        depends_on=["review-docs"],
        status="pending",
    )
    record(
        "hunt.intent_claimed", intent_id="review-code", worker_id="worker-1", attempt=1
    )
    record(
        "hunt.specialist_used",
        intent_id="review-code",
        worker_id="worker-1",
        specialist="codeaudit",
        title="Code audit specialist",
    )
    record(
        "hunt.llm_call",
        intent_id="review-code",
        role="worker",
        model="review-worker",
        content="The workspace should preserve the reviewer’s context when fresh data arrives. I’m checking empty states, errors, and whether session-specific notes remain attached to the right session.",
    )
    record(
        "hunt.note",
        intent_id="review-code",
        role="worker",
        text="A failed refresh should keep the last successful snapshot and label it stale. The interface should never present old data as a new session.",
    )
    record(
        "hunt.tool_call",
        intent_id="review-code",
        role="worker",
        tool="read_file",
        arguments={"path": "src/dashboard.py"},
    )
    record(
        "hunt.tool_result",
        intent_id="review-code",
        role="worker",
        tool="read_file",
        result={"ok": True, "text": "Synthetic source review."},
    )
    record(
        "hunt.fact",
        intent_id="review-code",
        role="worker",
        confidence="observed",
        evidence_sha256="a" * 64,
        quote="Private fixture quote",
        verdict="recorded",
        text="Refresh state and source attribution reviewed.",
    )
    record(
        "hunt.finding",
        id="review-finding-1",
        intent_id="review-code",
        role="worker",
        title="Refresh failures need a visible state",
        severity="low",
        status="confirmed",
        description="The previous interface kept its old snapshot without telling the reviewer when refreshing failed. This is synthetic review data, not a security finding.",
        evidence="UI fixture: retained snapshot with an explicit stale-data message.",
        evidence_sha256="a" * 64,
        evidence_quote="Showing the last successful snapshot.",
        verified=True,
        verification_method="Synthetic UI review",
    )
    record(
        "hunt.intent_completed",
        intent_id="review-code",
        title="Review dashboard presentation code",
        status="done",
        facts_written=2,
        result_summary="Presentation review complete; one usability finding recorded.",
    )
    record(
        "hunt.llm_call",
        role="reviewer",
        model="review-checker",
        content="The recorded observation supports the usability finding. Keep the evidence visible beside the conversation, and distinguish a saved session from a currently running process.",
    )
    if insights:
        for status in ["allow", "restrict", "allow", "allow", "deny", "allow"]:
            record("gate.decision", disposition=status, reason="private-gate-detail")
        record("gate.approval_requested", request_id="private-ref")
        record("gate.approval_decision", approved=False, approver="private-name")
        record("hunt.degraded", reason="provider_fallback", detail="private-details")
        record("finding.reviewed", finding_id="review-finding-1", verdict="uphold")
    record(
        "hunt.summary",
        status="finished",
        **(insights_summary() if insights else {}),
        final_message="Review complete. The team recorded a documentation map and one interface finding. Open a finding to inspect its evidence, or select a teammate to follow their contributions.",
    )
    store.close()


def insights_summary():
    """Synthetic totals for a completed session. No provider or tool calls."""
    return {
        "elapsed_seconds": 942.17,
        "llm_calls": 36,
        "usage_estimated": True,
        "usd": {
            "calls": 36,
            "cost_usd": 1.428,
            "max_cost_usd": 3,
            "priced_calls": 36,
            "unpriced_calls": 0,
            "input_tokens": 74820,
            "output_tokens": 12900,
            "cached_input_tokens": 28450,
            "by_role": {
                "worker": dict(
                    calls=20, input_tokens=40000, output_tokens=7600, cost_usd=0.82
                ),
                "planner": dict(
                    calls=10, input_tokens=25320, output_tokens=4100, cost_usd=0.43
                ),
                "reviewer": dict(
                    calls=6, input_tokens=9500, output_tokens=1200, cost_usd=0.178
                ),
            },
            "by_model": {
                "review-worker": dict(calls=20, cost_usd=0.82),
                "review-planner": dict(calls=16, cost_usd=0.608),
            },
            "prices_source": "private-prices-path",
        },
        "degraded": True,
        "alerts": ["private-alert"],
        "provider_health": {
            "worker": dict(
                primary_failures=1,
                fallback_calls=1,
                fallback_failures=0,
                breaker={"state": "closed"},
                concurrency={"max_active": 3, "max_concurrency": 4},
            ),
            "planner": dict(
                primary_failures=0,
                fallback_calls=0,
                fallback_failures=0,
                breaker={"state": "closed"},
                concurrency={"max_active": 1, "max_concurrency": 2},
            ),
        },
        "disk": dict(
            workspace_bytes=51 << 20,
            db_bytes=6 << 20,
            evidence_bytes=5 << 20,
            max_workspace_bytes=128 << 20,
            max_db_bytes=32 << 20,
            spill_files=2,
            spill_bytes=9024,
            free_bytes=24 << 30,
        ),
        "proof_summary": {
            "levels": {"0": 0, "1": 0, "2": 0, "3": 0, "4": 1},
            "reviewed_upheld": 1,
            "verified_confirmed": 1,
        },
        "reviewer": {
            "reviewed": 1,
            "failed": 0,
            "verdicts": {"uphold": 1, "reject": 0, "downgrade_held": 0},
        },
        "delivery_completeness": {
            "checks": 32,
            "passed": True,
            "score": 1,
            "errors": [],
            "warnings": ["private-warning"],
        },
        "delivery": {
            "evidence_index": [
                dict(
                    sha256=d * 64,
                    exists=d != "e",
                    size=4096 if d != "e" else 0,
                    used_by=["private-ref"],
                )
                for d in "abcde"
            ]
        },
        "settlement": {"content": "private-settlement"},
    }


def seed_review(path, *, insights=False):
    """Add two historical results and return a synthetic local pack for UI checks."""
    seed_workspace(path, insights=insights)
    run_id = "review-current"
    initial = dict(
        candidates=6,
        passed_zero_fp=0,
        rejected_fp=0,
        unverifiable=0,
        no_traffic=6,
        legitimate_checked=0,
        rules_emitted=0,
    )
    summary = dict(
        candidates=6,
        passed_zero_fp=3,
        rejected_fp=2,
        unverifiable=1,
        no_traffic=0,
        legitimate_checked=128,
        rules_emitted=3,
    )
    store = EventStore(path)
    try:
        store.append(
            "hunt.fact",
            {
                "run_id": run_id,
                "role": "reviewer",
                "confidence": "inferred",
                "text": "A persistent notice may help reviewers distinguish saved records from recent updates.",
            },
        )
        for counts in (initial, summary):
            store.append("defensive.pack_built", {"run_id": run_id, "summary": counts})
    finally:
        store.close()
    pack = {
        "schema_version": 1,
        "run_id": run_id,
        "summary": summary,
        "candidates": [],
        "rules": [],
    }
    for i, verdict in enumerate(
        [
            "reject_fp",
            "unverifiable",
            "pass_zero_fp",
            "reject_fp",
            "pass_zero_fp",
            "pass_zero_fp",
        ]
    ):
        key = f"def-{i:012x}"
        source = "review-finding-1" if i == 0 else f"other-{i}"
        result = dict(
            candidate_id=key,
            source_finding_id=source,
            verdict=verdict,
            legitimate_checked=128,
            false_positives=2 if verdict == "reject_fp" else 0,
            unverifiable=1 if verdict == "unverifiable" else 0,
            false_positive_labels=(
                ["private-file-only"] if verdict == "reject_fp" else []
            ),
        )
        pack["candidates"].append(
            dict(id=key, source_finding_id=source, validation=result)
        )
        if verdict == "pass_zero_fp":
            pack["rules"].append(
                dict(
                    id=key,
                    source_finding_id=source,
                    validation=dict(legitimate_checked=128, false_positives=0),
                )
            )
    return pack
