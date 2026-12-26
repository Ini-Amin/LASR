# Severity matrix

Severity follows demonstrated impact. Before drafting, run the
pre-report gate. If every answer is no, do not report; keep the note.
Half findings are reported only after the combination chain completes.

## Pre-report gate

1. Can an attacker reach it without already owning the victim account?
2. Does it touch another user's data, money, or session?
3. Does it break a rule the program itself states?
4. Is the impact observed, not inferred from a scanner label?
5. Is there a benign negative control that stays clean?
6. Would a triager reproduce it from the draft alone?
7. Is it novel for this program, not a known or duplicate issue?

## Mapping

- Critical: unauthenticated or low-privilege path to fund theft or
  freeze, mass data exposure, auth bypass, or remote code execution.
  Gate answers 1, 2, and 4 must be yes with evidence.
- High: one victim's account, funds, or private data compromised by
  another user; stored XSS in an admin or shared surface; privilege
  escalation to a materially stronger role.
- Medium: limited data exposure, reflected XSS with realistic delivery,
  CSRF on a meaningful state change, logic flaw with bounded loss.
- Low: self-XSS with a plausible chain starter, minor information leak,
  rate-limit gaps without demonstrated abuse.
- Informational: hardening without a concrete exploit path. Record it,
  do not report it as a vulnerability.

## Draft rules

- Justify severity in the title: actor, action, victim, impact.
- Separate observed behavior, potential impact, and limitations. Never
  state an unobserved capability as fact.
- One clean evidence update beats three partial ones. Then stop and let
  the operator decide on submission.
