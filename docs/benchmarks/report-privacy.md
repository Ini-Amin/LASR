# Offline report privacy evaluation

This evaluation compares the current explicit report/task finalization code with the pinned LASR baseline 27ed5fb1872076df8c7a57a23c1f23f9bf068d8e. It uses only synthetic strings and locally constructed reports. No targets, credentials, model agents, network interactions or Sec-ACE tasks are used.

## Evaluation design

24 synthetic report cases are evaluated with both report-draft and completed-task finalization (48 observations). The sensitive subset checks whether predefined artificial secrets disappear from serialized output. The benign subset checks for exact content preservation. Both subsets require unchanged source objects and valid output digests. The baseline and current revision run the exact same fixtures in CI. Only counts and case identifiers are printed.

The initial cases were selected after reviewing the prior implementation; this is a targeted regression evaluation, not a blind or representative holdout. It must not be presented as a real-world detection rate or official Sec-ACE score.

## Discriminator review (in-session)

- Quoted credential fields in serialized text require separate masking rules.
- URI user information is removed at finalization, not during evidence collection.
- Non-Bearer/Basic authorization header values may contain multiple sensitive parameters and are masked.
- Common structured secret-access-key and signing-key field names are handled.
- Benign fixtures, source preservation, and output hashes are checked with the same corpus.
- Redaction remains heuristic; unfamiliar encodings, arbitrary free-text secrets and other formats can still leak. Human review remains necessary.

Results: inspect the matching CI run's PRIVACY_EVAL lines. No official GHSA/Defense run or phase completion is claimed.

## Sec-ACE preflight

On the ChatGPT execution environment checked for this review: Docker and Podman binaries, Docker socket, local Sec-ACE data and model-provider credentials were unavailable. Direct network resolution to GitHub also failed. The published Sec-ACE harness revision was 42492585352c91c528fed11d6b99a0b3e963ed29. The official GHSA evaluation requires its dataset and Docker for grading; the model run additionally needs a configured provider. These are execution blockers in that environment, not benchmark failures or evidence about LASR effectiveness.

Sources: https://github.com/cisco-foundation-ai/Sec-ACE/blob/42492585352c91c528fed11d6b99a0b3e963ed29/docs/GHSA.md and docs/DATA_ACCESS.md.
