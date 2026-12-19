# Binary Symbol and ABI Resolver Verification Checklist

- [ ] Target binary hashes and architectures are captured.
- [ ] Imports, exports, and relocations are extracted with addresses.
- [ ] Indirect call targets are resolved where the binary permits it.
- [ ] Library versions are matched by hash or build identifier.
- [ ] Missing debug information is marked unknown rather than inferred.
- [ ] Symbol addresses include image-base or relocation context.
- [ ] Calling convention, pointer width, and ABI details are recorded.
- [ ] Resolution scripts and raw tables are saved for replay.
