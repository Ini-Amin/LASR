# LASR Hardening Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Ship the remaining LASR runtime features in priority order on top of the codemode commit, each with hermetic tests, honest docs, and a commit.

**Architecture:** Keep the event store canonical, SQLite projections rebuildable, and all tool execution behind one `ToolExecutor.execute` gate. New behavior is added as focused stdlib modules wired into the existing engine/CLI rather than rewriting the planner/worker loop.

**Tech Stack:** Python 3.11+, stdlib, SQLite, pytest. Optional extras remain optional.

**Spec:** User prompt 16 Dec 2026 (priority list after codemode).

## Global Constraints

- Scope allowlist, identification header, counterdeception, evidence, and budgets enforced at one gate for all tools including shell and codemode inner calls.
- Identification header cannot be removed, overwritten, or spoofed by model or script.
- Target output is untrusted, framed with a fresh nonce per result, and stays framed after compaction.
- Confirmed/verified findings require hash-bound evidence and a verbatim quote.
- Secrets never printed, logged, stored in events/spills/bundles, or committed. Config files mode 600 in mode 700 dirs.
- No auto-approve-all, no prompt-only scope, no unsandboxed mode promoted as safe.
- Docs use no em dash. Stdlib-first. UI loopback-only, zero CDN, reads ledger only.

## Tasks

- [ ] Task 1: Provider profiles and `lasr init` (`providers.py`, CLI, tests).
- [ ] Task 2: Single explainable execution gate, strict URL matcher, discovered/approved hosts, kill switch, approval modes (`gate.py`, `tools.py`, tests).
- [ ] Task 3: Output choke point with nonce framing, owner-only spill, secret hygiene (`output.py`, `tools.py`, `engine.py`, tests).
- [ ] Task 4: Fact/Hint/Reason primitives, intent admission and loop guards (`blackboard.py`, `team.py`, CLI, tests).
- [ ] Task 5: Dual asset/exploration graph and coverage matrix (`coverage.py`, CLI, tests).
- [ ] Task 6: Typed delivery contract, repair turn, completeness gate, proof levels, matrix view, reviewer falsification (`delivery.py`, `reviewer.py`, tests).
- [ ] Task 7: Resource and reliability: disk budget, cleanup, provider concurrency, fallback circuit breaker, degradation, USD ledger, settlement turn (`reliability.py`, tests).
- [ ] Task 8: Skill playbooks, specialists, trace search, semantic dedup (`skills.py`, tests).
- [ ] Task 9: Live loopback dashboard with SSE, approval queue, decision log, coverage, graph, plus CLI steering (`dashboard.py`, tests).
- [ ] Task 10: Runtime security: never-list, sandbox limits, traffic recording proxy pipeline (`runtime_security.py`, `proxy.py`, tests).
- [ ] Task 11: Safety lab, offline demo, beginner path, benchmark records, diff_identity, mutation leases, multi-language CodeGraph, resumable sessions (`safety_lab.py`, tests).
- [ ] Task 12: Honest README/docs update, full suite, release gate, commit and push.
