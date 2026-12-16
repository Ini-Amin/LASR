# Discriminator release quality gate

Starting at P5, a phase may be marked SHIPPED only after its implementation, acceptance tests, benchmark results and implementation-level Discriminator Review are recorded. Existing P0–P4 statuses are treated as legacy records; they are not independently recertified by this check.

Run `python -m lasr.release_gate` from the repository root. CI runs the same command after pytest. A failed check returns a nonzero exit code.

## Rust CLI

Run `cargo run --locked --manifest-path tools/lasr-review/Cargo.toml -- release-gate .` at the repository root. No AI model is involved. The CLI reports the number of validated post-legacy review records separately from the overall status. A valid result with zero records means there are no new release claims to validate.

Exit 0 means the checked declarations agree. Exit 1 indicates rejected claims. Exit 2 covers unreadable status files, excessive malformed declarations and invalid invocation. Evidence files must be ordinary local files under the documented paths. Each file must fit within 4 MiB. The checkout must not change while validation runs.

## Required release record

A new SHIPPED phase requires `docs/reviews/pN-release.json` (N = 5 through 8). Required fields:

| Field | Requirement |
|---|---|
| schema_version | Integer 1 |
| phase | Matching P-number |
| stage | implementation (not design) |
| verdict | pass |
| reviewer | Actual reviewer identification |
| review_mode | in_session or independent; do not misrepresent the review |
| implementation_revision | Full Git commit SHA |
| ci_run_url | Repository Actions run URL |
| ci_conclusion | success, based on the actual run |
| review_document | Object with repository-local Markdown path under docs/reviews and SHA-256 digest |
| benchmark_document | Object with repository-local Markdown path under docs/benchmarks and SHA-256 digest |
| limitations | Explicit list of remaining limitations |
| findings | Explicit list of objects with id, severity, status and resolution/acceptance rationale where applicable |

Critical and high findings must be resolved, not merely accepted. README and roadmap statuses must agree, the phase checklist must contain completed criteria and no unchecked criteria, and earlier phases must be shipped first.

Do not create release records with invented reviewer identities, test counts, benchmark results or CI evidence. The referenced review and benchmark documents must contain actual results and limitations.

## Discriminator review of the gate itself

Review mode: adversarial in-session design/code review. This is not an external audit.

| Concern | Control |
|---|---|
| Status edited in only one document | Compare both documents |
| Phase skipped or checklist incomplete | Enforce order and checklist completion |
| Design-only review marked as implementation | Require explicit implementation stage and pass verdict |
| Critical/high finding waived | Reject any such finding not resolved |
| Evidence files altered after recording | Check SHA-256 digests |
| Path traversal or symlink evidence | Reject nonlocal paths and symlinks |
| Malformed or duplicate record data | Fail on invalid schema, duplicate JSON fields, duplicate finding IDs |
| False confidence in automated gate | State limitations and require human verification |

## Limitations

This check verifies local documentation and declared metadata. It does not validate the truth of a review, independently fetch CI results, verify commit ancestry, certify a benchmark, enforce GitHub branch protection, or prove security. A successful pytest run does not substitute for an implementation review. Repository maintainers must verify real evidence and configure required status checks in branch protection if they want to block merging when CI fails.

The gate neither adds nor runs network collection, honeypot identification, evasion, exploitation, or autonomous target interactions.
