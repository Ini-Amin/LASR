# Code Execution Auditor Verification Checklist

- [ ] The sink is identified in code, configuration, or runtime evidence.
- [ ] The input path to the sink is traced across transforms.
- [ ] A harmless canary proves evaluation or execution.
- [ ] Execution context and privilege are shown with read-only output.
- [ ] Quoting and filter constraints match the final payload.
- [ ] The payload works again on a fresh run.
- [ ] Canary files or records are cleaned up.
- [ ] Reflected-only responses are not called execution.
