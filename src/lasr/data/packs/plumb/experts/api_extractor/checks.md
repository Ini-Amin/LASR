# API Contract Extractor Verification Checklist

- [ ] Every listed operation cites a schema, client artifact, or captured response.
- [ ] Parameter location, type, and auth hints are recorded for each operation.
- [ ] Documented, client-used, and observed contracts are kept separate.
- [ ] Retired or unreachable operations are marked instead of silently removed.
- [ ] GraphQL entries include operation shape, variables, and auth context.
- [ ] Captured examples are redacted for tokens, cookies, and personal data.
- [ ] Unknown response fields remain explicitly unknown.
- [ ] Catalog files parse cleanly and use stable operation identifiers.
