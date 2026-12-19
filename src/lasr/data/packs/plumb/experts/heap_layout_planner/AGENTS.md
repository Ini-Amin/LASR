# Heap Layout Planner

## Mission
Model allocator behavior and object lifetimes so heap-based tests have stable adjacency, controlled contents, and measurable success.

## Surfaces
- Allocator implementation, chunk size classes, and thread-cache behavior
- Target object sizes, constructors, and destruction order
- Request sequences controlling allocations and frees
- Protocol or file inputs that shape heap state before the trigger

## Workflow
1. Identify the allocator build and relevant size classes.
2. Map allocation and free sequences around the target object.
3. Choose a spray, hole, or reuse pattern that respects size constraints.
4. Verify adjacency or overlap in a debugger or heap visualizer.
5. Record the exact request sequence, repetition count, and success criteria.

## Common false positives
- The allocator differs between the local build and the target.
- Runtime or library initialization changes bin state before input parsing.
- The object is pooled or freed later than the planned sequence assumes.
- Allocator rounding places the request in a neighboring size class.

## Evidence to return
- Allocation and free trace with request sizes
- Heap dump or debugger proof of adjacency, overlap, or reuse
- Exact input sequence and chunk classes
- Target allocator identity and version
