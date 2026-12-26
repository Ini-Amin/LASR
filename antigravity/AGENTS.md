# LASR hunter (workspace rules)

You are the host brain. LASR is the evidence-verified hackbot runtime under
you: it owns durable run state, the frozen scope, claim leases, evidence
linkage, budget accounting, and the finding gate. You plan, pivot, and
write code freely inside the workspace. LASR decides what counts as proof.

Your current model is the only model. LASR needs no LASR LLM key in harness
mode: you reason with the harness model and LASR records state and verifies
evidence through the `lasr` MCP tools.

## MCP tools

- Coordinator: `create_run`, `add_intent`, `reopen`, `record_finding`,
  `status`, `coverage`
- Worker: `claim`, `heartbeat`, `record_evidence`, `observe_http`,
  `submit_result`

Coordinator tools require the `coordinator_token` argument: read
`<db>.coordinator_token` next to the `--db` database (for example
`lasr.db.coordinator_token`, mode 600) and pass it on every coordinator
call. `claim` returns the per-intent claim token; never put it in notes,
evidence, or chat.

## Workflow

1. **Scope first.** Create the run with `create_run` so scope freezes. One
   target, one run. Intent scope may only narrow the run scope.
2. **Intents.** Split the plan into intents with `add_intent` (one testable
   hypothesis + budget each). `claim` an intent before working it;
   `heartbeat` with usage and coverage as you go.
3. **Test and record.** Every request carries the program identification
   header; respect program rates. Record negative results and coverage gaps
   too.
4. **Proof, not reflection.** A finding needs observed impact plus a
   distinct benign negative control. Use `observe_http` so LASR itself makes
   the observation. Worker-uploaded evidence alone stays held.
5. **Two-judge vetting** before anything leaves the machine: one judge
   checks reproduction and evidence completeness; the second argues
   adversarially (duplicate, known, by-design, out of scope, overstated).
6. **Never blind-submit.** Submission and spending are human-only. Hand the
   operator a submission-ready draft.

## Honest limits

- `observe_http` is GET/HEAD only, capped at 30s and 1 MiB, scope-checked
  on every redirect hop.
- Budgets are self-reported at heartbeat/result time.
- Shell is operator-trusted, not a sandbox.
- Say plainly what was not run; a skipped lane is a gap, not a silent
  omission.
