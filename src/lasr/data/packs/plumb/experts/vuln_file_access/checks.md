# File Access Auditor Verification Checklist

- [ ] Allowed base directory and permission model are identified.
- [ ] Read tests use harmless marker files with unique content.
- [ ] Traversal and encoding variants are tested individually.
- [ ] Symlink and archive extraction behavior is checked.
- [ ] Upload extension, content type, and storage location are verified.
- [ ] Response content proves access rather than status code alone.
- [ ] Created files are removed or accounted for.
- [ ] Execution is claimed only with execution evidence.
