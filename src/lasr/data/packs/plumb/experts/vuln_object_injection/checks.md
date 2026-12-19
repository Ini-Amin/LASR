# Object Injection Auditor Verification Checklist

- [ ] Accepted fields and restricted properties are identified.
- [ ] Baseline object state is captured before injection.
- [ ] Each request adds one property or key path.
- [ ] Read-back confirms whether state changed.
- [ ] Sensitive fields such as owner, role, and status are included.
- [ ] Nested objects, arrays, and dotted keys are tested.
- [ ] Persistence is confirmed through a fresh request.
- [ ] The test object is restored after verification.
