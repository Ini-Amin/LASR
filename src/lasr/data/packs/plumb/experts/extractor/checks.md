# Artifact Evidence Extractor Verification Checklist

- [ ] The extraction question and required fields are written first.
- [ ] Every source locator includes path or URL plus offset or line.
- [ ] Literal and normalized values are stored separately.
- [ ] Matches in comments, tests, and examples are labeled.
- [ ] Decoded binary or encoded values record the decoding method.
- [ ] Ambiguous matches are queued for human review.
- [ ] Secrets and personal data are redacted in exported output.
- [ ] The extractor command or script is retained for replay.
