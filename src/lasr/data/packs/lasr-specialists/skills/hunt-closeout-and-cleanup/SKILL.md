# Hunt Close-Out, Coverage Audit & Cleanup Skill

## Purpose
Run a disciplined close-out pass before concluding a hunt so blind spots are
audited, near-miss leads are checked for chaining, test artifacts are cleaned
up, and exported deliverables pass triage quality gates.

## Procedure
1. **Coverage & Starvation Audit:**
   - Review `lasr coverage` and `lasr host-attention` for any concrete host,
     role, or discovered API group with zero or starved checks.
   - Verify high-priority frontier cells were either tested, explicitly deferred
     with rationale, or blocked by an access/RoE constraint.
2. **Near-Miss & Chaining Review:**
   - Inspect `held`, `needs_verification`, and low-severity blackboard notes for
     untested chains or missing negative controls that can be resolved cleanly
     within remaining budget.
3. **Artifact Hygiene & Cleanup:**
   - Delete or revert researcher-created test records (comments, uploaded files,
     webhooks, API keys, dummy invites) using the handles logged during testing.
   - Record cleanup outcome (`deleted`, `no_delete_endpoint`, or `manual_needed`)
     in the run notes; never guess destructive endpoints.
4. **Falsification & Redaction Gate:**
   - Run every candidate finding through the 7-question falsification checklist
     (`triage-falsification-gate`) and remove duplicates, documented behavior,
     or self-only anomalies.
   - Run `lasr delivery --json` / `--markdown` and verify zero operator secrets,
     session cookies, or private credentials appear in exported artifacts.

## Verification Contract
- Close-out must record coverage summary, cleanup ledger status, and zero
  unverified claims marked as `confirmed`.

## Safety Limits
- Never execute speculative `DELETE` calls against resources not created by the
  researcher during the session.
- Keep session cookies and secret headers redacted in all saved summaries.
