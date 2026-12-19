# XML External Entity Auditor Verification Checklist

- [ ] XML endpoint, content type, and parser library are identified.
- [ ] Internal entity expansion confirms the parser processes entities.
- [ ] External entity testing uses a controlled callback listener.
- [ ] Local file read uses a harmless readable marker file.
- [ ] XInclude and parameter entities are tested independently.
- [ ] Disabled declarations are distinguished from egress failure.
- [ ] Reflection and error-based leaks are checked separately.
- [ ] Payloads are saved with parser version and raw response.
