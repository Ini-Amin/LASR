# Heap Layout Planner Verification Checklist

- [ ] Allocator type and version match the tested environment.
- [ ] Target object size and chunk class are measured rather than guessed.
- [ ] Every grooming request has a purpose and expected allocation.
- [ ] Freed chunks are confirmed available before reuse.
- [ ] Adjacency or overlap is demonstrated in a debugger.
- [ ] Spray success is measured across repeated runs.
- [ ] Library startup and pooled allocations appear in the trace.
- [ ] The layout plan records the exact request order.
