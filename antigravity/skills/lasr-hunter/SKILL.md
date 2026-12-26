---
name: lasr-hunter
description: Drive a LASR harness hunt through the lasr MCP server: frozen scope, intents, claim leases, evidence, HTTP observation, coverage, budgets, and the finding gate.
---

# LASR hunter skill

The host agent (and its model) is the brain; LASR is the durable state,
scope, evidence and verification gate. Never rebuild LASR state in chat.

## Tools

| Tool | Role | Needs |
|---|---|---|
| `create_run` | Freeze target + scope | coordinator_token |
| `add_intent` | Add an intent from a task packet | coordinator_token |
| `claim` | Claim an intent, returns claim token | run_id, intent_id, worker_id, idempotency_key |
| `heartbeat` | Renew lease, report usage/coverage | claim_token |
| `record_evidence` | Store worker evidence bytes | claim_token |
| `observe_http` | LASR performs a bounded GET/HEAD in frozen scope | claim_token |
| `submit_result` | Submit the intent result packet | claim_token |
| `reopen` | Reopen a held/blocked intent | coordinator_token |
| `record_finding` | Finding gate for a confirmed intent | coordinator_token |
| `status` / `coverage` | Projections for a run | run_id |

The coordinator token is the content of `<db>.coordinator_token` next to
the `--db` database (mode 600).

## Loop

1. `create_run` with the exact program scope; scope is frozen.
2. `add_intent` per testable hypothesis, then `claim` it. Keep the claim
   token private.
3. Do the testing inside intent scope; `heartbeat` usage and coverage.
4. Use `observe_http` for external-observation evidence (GET/HEAD, GET/HEAD
   only, redirects rechecked, private addresses blocked unless explicitly
   scoped loopback).
5. Submit one result packet (`confirmed|held|rejected|blocked`).
   A confirmed outcome needs evidence refs plus a distinct negative
   control, both already linked to the intent.
6. As coordinator, `record_finding` only after the intent outcome is
   confirmed. The verifier checks the verbatim quote in external evidence.
7. Read `status` and `coverage` from LASR, never from worker narrative.
   Reopen held/blocked intents with a recorded reason that removes the
   blocker; terminal intents cannot reopen.

## Hard stops

- Never widen the frozen scope; a denied URL is a stop signal, not a prompt
  to try a synonym or direct socket.
- Never submit to a program or spend money: human-only.
- Never paste secrets, claim tokens, or raw credentials into packets, chat,
  or evidence.
