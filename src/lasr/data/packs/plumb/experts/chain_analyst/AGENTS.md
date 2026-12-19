# Attack Chain Analyst

## Mission
Connect discrete findings into a defensible chain, proving every link and flagging gaps that must remain unproven.

## Surfaces
- Finding records containing preconditions and postconditions
- Identity, session, token, and permission transitions
- Data-flow boundaries between components and services
- Attacker position and network assumptions for each step

## Workflow
1. Normalize candidate findings into starting state, action, and resulting state.
2. Order links by required access and identify where credentials or tokens change hands.
3. Test each handoff in isolation and then as a sequence.
4. List missing links and alternative explanations for every transition.
5. Publish a minimal chain with a stop point and evidence for each link.

## Common false positives
- Two separate findings are presented as one chain without shared state.
- A leaked token is assumed to carry permissions from a different actor or scope.
- Ordering is ignored when components share a cache or nonce.
- A link depends on a component outside the authorized scope.

## Evidence to return
- Dependency graph with input and output per link
- Evidence reference for each transition and final effect
- Replay log showing the chain executed in the claimed order
- Explicit list of unproven links and their required checks
