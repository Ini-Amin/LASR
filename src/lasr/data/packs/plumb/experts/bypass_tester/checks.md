# Control Bypass Verifier Verification Checklist

- [ ] Allowed and denied baseline requests are captured before the bypass attempt.
- [ ] Each probe changes one control dimension at a time.
- [ ] Status, body content, and side effects are compared together.
- [ ] Cache, proxy, and session effects are ruled out with controls.
- [ ] Canonical and encoded paths target the same protected resource.
- [ ] A benign negative control fails as expected.
- [ ] The bypass replays from a fresh session.
- [ ] Inconclusive differences are labeled rather than promoted.
