# Business Logic Auditor Verification Checklist

- [ ] The intended business invariant is documented before testing.
- [ ] The sequence crosses one boundary at a time.
- [ ] State changes are checked in the ledger, orders, or quota records.
- [ ] Concurrent or repeated requests are tested where relevant.
- [ ] Rounding, retries, and eventual consistency are excluded as explanations.
- [ ] The effect persists after refresh and delayed reconciliation.
- [ ] Test account balance and records are restored.
- [ ] Impact is stated in business units rather than generic severity.
