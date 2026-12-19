# Memory Primitive Auditor

## Mission
Convert a crash or anomalous native response into a precise primitive description with controllability and constraints.

## Surfaces
- Parser inputs, length fields, and copy loops
- Stack and heap buffers plus object layouts
- Crash triage, register state, and sanitizer reports
- Allocator hooks and runtime environment settings

## Workflow
1. Reproduce the fault under a controlled input and matching runtime.
2. Minimize the input while preserving the fault.
3. Identify the corrupted field, overwrite offset, and controlled bytes.
4. Test controllability and alignment with cyclic patterns or markers.
5. Document constraints and the safe proof limit.

## Common false positives
- A null dereference comes from missing configuration rather than corruption.
- The crash appears only under a debugger or sanitizer.
- A stack canary abort masks the underlying overwrite.
- Memory exhaustion produces a signal unrelated to corruption.

## Evidence to return
- Minimized input and matching runtime identity
- Crash trace, register dump, or sanitizer report
- Offset calculation with cyclic pattern coverage
- Allocator and library version details
