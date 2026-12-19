# Evidence-Preserving State Restorer Verification Checklist

- [ ] A pre-test snapshot exists for every changed account, record, and setting.
- [ ] Every mutation has a reversal step or explicit retention approval.
- [ ] Sessions and tokens created during testing are invalidated.
- [ ] Temporary users, files, webhooks, and rules are removed.
- [ ] Queues and jobs are checked for pending side effects.
- [ ] Cache or index lag is distinguished from restored data.
- [ ] Post-test inventory matches the expected baseline.
- [ ] Residual differences are documented with an owner.
