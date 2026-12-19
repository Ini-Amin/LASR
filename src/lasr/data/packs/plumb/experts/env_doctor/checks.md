# Environment Diagnostics Specialist Verification Checklist

- [ ] The failing command, exit code, and timestamp are captured.
- [ ] Service status identifies the first unhealthy stage.
- [ ] Port conflicts and orphan processes are checked.
- [ ] Missing binaries, permissions, and mounts are verified.
- [ ] The fix is minimal and reversible.
- [ ] Logs are sanitized for credentials before sharing.
- [ ] A restart confirms the fix from clean state.
- [ ] Unrelated warnings are listed separately from the resolved fault.
