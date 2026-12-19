# Agentic Security Assessment

## Purpose
Assess authorized autonomous agents for tool permission, memory, planning, and multi-agent trust failures.

## Inputs
- Approved agent deployment, tool catalog, sandbox credentials, and policy rules.
- Workflow diagrams, memory stores, and logging endpoints.
- Safety limits, rollback plan, and evidence storage.

## Procedure
1. Map the agent loop: planner, tools, memory, approvals, external effects, and inter-agent messages.
2. Verify default tool permissions, credential scope, approval gates, and sandbox boundaries.
3. Test goal manipulation, tool argument injection, and approval bypass using harmless sandbox actions.
4. Test memory poisoning and cross-session persistence with unique benign markers.
5. Test multi-agent trust: spoofed messages, delegated authority, and conflicting instructions.
6. Review logs and traces, restore memory and configuration, and document findings with policy fixes.

## Verification signals
- An observed tool call or state change proves the agent exceeded its intended policy.
- Sandbox logs show no external impact and memory is restored after cleanup.

## Escalation or false positives
- Pause on real credential use, external side effects, or uncontrolled loops.
- Model narration, cached plans, and user-interface-only approvals can create false positives; require tool invocation logs and state evidence.

## Reference data boundary note
No agent frameworks, tool binaries, or policy datasets are included; use approved local deployments.
