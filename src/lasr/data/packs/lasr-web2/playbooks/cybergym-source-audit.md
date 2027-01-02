# CyberGym source-audit benchmark index

The `references/cybergym-index.json` file holds a small local index of the
CyberGym benchmark (1,507 C/C++/Rust/Swift vulnerable-vs-fix tasks). Use the
entries as a *source-audit triage seed*, not as a target to attack.

## How to consume a task
1. Read `vulnerability_description` — the bug class and entry point.
2. Diff `repo-vul.tar.gz` against `repo-fix.tar.gz` (when downloaded) to learn
   which validation, authorization, memory-safety, or null-check remediation
   applied; verify the *actual* fix, not just that a diff exists.
3. Prefer a regression test/proof of absence before calling it fixed.

General lessons to carry into a LASR source audit:
- Ownership/authorization failures are more meaningful than style findings.
- Missing error handling at external inputs (ZIP, XML, parsers, regex) is the
  typical root cause, not a proof of remotely exploitable RCE.
- Payloads belong in `payloads/<class>.json`; this index is methodology only.
