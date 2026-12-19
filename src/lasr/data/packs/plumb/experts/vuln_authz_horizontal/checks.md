# Horizontal Authorization Auditor Verification Checklist

- [ ] Two independent same-role users and separate objects exist.
- [ ] Owner and non-owner baselines are captured first.
- [ ] Identifier substitution covers path, body, query, and headers.
- [ ] Returned data is confirmed to belong to the victim.
- [ ] Mutations are verified from the victim account.
- [ ] Bulk and export operations are included.
- [ ] Public or shared-by-design objects are excluded with evidence.
- [ ] Fresh sessions reproduce the finding.
