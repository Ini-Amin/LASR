# Incident Containment

**Domain:** methodology - containing an active breach while preserving evidence and business function.

## Purpose
Stop attacker activity and prevent spread with deliberate, reversible actions that keep evidence intact. Containment balances security, operational impact, and the risk of tipping off the adversary.

## When to use
- Active malicious activity is confirmed or strongly suspected.
- Malware, lateral movement, or unauthorized access is spreading.
- A responder must choose between immediate isolation and monitored containment.

## Workflow
1. Confirm scope, affected assets, identities, and attacker access paths with available evidence.
2. Define containment options per asset: network isolation, account lock, session revocation, DNS or proxy blocks.
3. Assess business impact and evidence preservation effect for each option before acting.
4. Identify approval requirements and notify decision makers with a concise recommendation.
5. Execute containment in an order that avoids cutting off forensic access or alerting the adversary prematurely.
6. Verify containment through telemetry and direct checks on the isolated systems.
7. Monitor for re-entry attempts, alternate channels, and newly affected hosts.
8. Document every action, timestamp, owner, and observed result.

## Signals and validation
- Attacker callbacks and unauthorized logons cease while legitimate operations continue.
- Isolated hosts remain reachable for forensic collection or remote response tools.
- Revoked sessions and reset credentials are no longer accepted.
- No new hosts or identities show the same compromise pattern after containment.

## Pitfalls
- Powering off hosts and losing volatile evidence.
- Mass credential resets without sequencing, which can lock out responders or leave attacker sessions alive.
- Blocking a single IOC while the adversary uses another channel.
- Isolating systems in a way that breaks remote forensic access and forces a harder response.

## Output contract
- Containment plan with options considered, approvals, and risk tradeoffs.
- Action log with timestamps, operator, asset, method, and outcome.
- Verification evidence for each containment action.
- Residual risk notes and prerequisites for eradication and recovery.
