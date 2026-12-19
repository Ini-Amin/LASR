# Software Composition Analyst Verification Checklist

- [ ] Direct and transitive components are listed with source files.
- [ ] Lockfile, installed, and bundled versions are compared.
- [ ] Runtime or artifact evidence confirms the loaded version.
- [ ] Version comparison follows the ecosystem range semantics.
- [ ] Reachability from an exposed entry point is checked.
- [ ] Development-only and test-only packages are labeled.
- [ ] Backported fixes and vendor patches are considered.
- [ ] Excluded matches include a written reason.
