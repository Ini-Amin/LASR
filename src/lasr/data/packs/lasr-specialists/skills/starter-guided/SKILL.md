# Guided First-Hunt Skill

## Purpose
Walk an operator through one safe, bounded first LASR run against the loopback
safety lab before touching any external target.

## Procedure
1. Run `lasr safety-demo` offline to see evidence, receipts, and redaction without network access.
2. Start `lasr safety-lab --port 8766` and confirm only loopback is listening.
3. Split any wide scope with `lasr launch-groups` into 3-5 host groups.
4. Start with `lasr hunt --target http://127.0.0.1:8766 --goal "<one concrete goal>" --mode team`.
5. Inspect `lasr coverage`, `lasr host-attention`, and `lasr threat-model` after the run.
6. Review findings with `lasr delivery` and verify redaction before sharing.
7. Only then expand to an authorized external scope with an explicit RoE contract.

## Verification contract
- First run must complete on loopback with zero unapproved writes and zero external requests.
- Every confirmed finding must have a verbatim evidence quote and a negative control.

## Safety limits
- Do not point the guided flow at production or third-party hosts.
- Do not paste operator credentials into goals, notes, or findings.
