# Bend P0–P7 verification harness

`verify_p0_p7.bend` is an offline verification orchestrator written in the
Bend language (checked with Bend 2.0.41). Run it from the repository root:

```bash
bend verification/verify_p0_p7.bend
```

It performs these checks and exits non-zero if any fails:

1. Parses `docs/roadmap.md` and `README.md` in pure Bend code and asserts that
   P0–P5 are `SHIPPED` in both documents while P6–P7 remain `PLANNED` and
   unfinished release claims are not misrepresented.
2. Runs the full Python test suite with loopback proxy variables unset.
3. Runs the Node dashboard/report test files.
4. Runs `python -m lasr.release_gate` to check release records and checklist
   consistency.
5. Runs the offline report privacy evaluation.
6. Runs the P5 TTDA synthetic benchmark and checks its acceptance exit code.
7. Runs `verification/cross_model_regression.py` on the same bounded task
   slice with two synthetic offline models, writes
   `.bend-verify/cross-model.json`, and checks the per-dimension capability
   matrix has expected dimensions and no composite score. The output is
   labeled `synthetic_offline_fixture_not_real_model_evidence`; it tests the
   harness and matrix, not real model quality.

Outputs from this harness go to the ignored `.bend-verify/` directory.

Scope and honesty: this harness re-runs existing repository evidence. It does
not make P6 or P7 shipped, independently audit the Python implementation, or
certify field security performance. P6 and P7 have partial implementations and
incomplete acceptance checklists; a passing run verifies the implemented
regressions and the declared phase boundaries, not completed P6/P7 goals.
