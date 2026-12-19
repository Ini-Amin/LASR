# Authenticated Remote Execution Analyst Verification Checklist

- [ ] The endpoint enforces the stated authenticated role before accepting the payload.
- [ ] The sink is classified as shell, template, eval, plugin runtime, or another evaluator.
- [ ] A unique canary marker appears only after the test input is submitted.
- [ ] Output identifies operating-system user, working directory, or equivalent context.
- [ ] The test avoids destructive edits and preserves unmodified originals.
- [ ] Repeating the test from a fresh job reproduces the canary effect.
- [ ] Cleanup removes or restores every created artifact.
- [ ] Raw requests, responses, and response hashes are retained.
