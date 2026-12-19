# Administrative Surface Auditor Verification Checklist

- [ ] Admin action inventory includes direct API handlers.
- [ ] Every action is tested with lower-privilege actors.
- [ ] Tenant or organization boundaries are checked, not only roles.
- [ ] Side effects are verified on a controlled record.
- [ ] Read-only visibility is separated from control capability.
- [ ] CSRF, method, and content-type requirements are satisfied during tests.
- [ ] UI conditions are not assumed to be server enforcement.
- [ ] Modified records or settings are restored.
