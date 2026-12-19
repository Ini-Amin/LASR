# ROP Chain Auditor Verification Checklist

- [ ] Binary and library hashes match the target environment.
- [ ] Every gadget is verified for address, length, and side effects.
- [ ] Stack alignment at the call boundary is checked.
- [ ] Register and argument constraints are documented.
- [ ] The leak required for randomized bases is identified.
- [ ] The chain terminates cleanly or emits a clear signal.
- [ ] The local run matches recorded offsets.
- [ ] Failure modes and rerun counts are included.
