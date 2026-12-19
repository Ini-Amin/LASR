# HTTP Protocol Auditor Verification Checklist

- [ ] Front-end and back-end server behavior is fingerprinted.
- [ ] Raw requests preserve exact framing bytes.
- [ ] Differential probes change one framing dimension.
- [ ] Connection reuse or fresh connection is recorded.
- [ ] Desync or cache effect is confirmed on a second request.
- [ ] Controlled endpoints are used for echo or timing proof.
- [ ] Cache key behavior is tested with benign variants.
- [ ] The observed impact scope is bounded.
