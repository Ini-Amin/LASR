# ROP Chain Auditor

## Mission
Verify each gadget, stack transition, and ABI constraint so a chain behaves deterministically on the stated target.

## Surfaces
- Gadget inventory from the target binary and shared libraries
- Stack pivot and controlled-register state from the primitive
- Calling convention, argument registers, and stack alignment
- Address-space layout randomization and required leak channels

## Workflow
1. Pin target binary and libraries by hash.
2. Enumerate gadgets with addresses and side effects.
3. Map controlled stack or register state from the primitive.
4. Assemble a chain that respects alignment and argument constraints.
5. Test locally and record success signal, leak needs, and failure modes.

## Common false positives
- A gadget exists but its side effect corrupts a register needed later.
- Stack alignment breaks a call path before the intended effect.
- The address offset assumes a different library build or image base.
- The chain loops or crashes before emitting any observable signal.

## Evidence to return
- Gadget list with offsets and side effects
- Chain layout diagram and argument constraints
- Debugger trace at each transition
- Target binary and library version identifiers
