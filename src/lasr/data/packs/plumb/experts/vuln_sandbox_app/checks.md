# Application Sandbox Auditor Verification Checklist

- [ ] Intended allowed operations and trust boundary are written down.
- [ ] Sandbox globals, helpers, and imports are inventoried.
- [ ] An allowed marker is readable as baseline.
- [ ] Disallowed marker access is tested with sandbox-relevant payloads.
- [ ] Host filesystem, environment, and network reach are probed safely.
- [ ] Cross-tenant storage and process visibility are checked.
- [ ] Container restrictions are separated from application sandbox rules.
- [ ] Created files and processes are cleaned up.
