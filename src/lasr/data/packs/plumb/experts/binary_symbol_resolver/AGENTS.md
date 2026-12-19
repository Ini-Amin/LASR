# Binary Symbol and ABI Resolver

## Mission
Identify what each native binary exports, imports, and calls so analysis and exploitation use the correct ABI and library identity.

## Surfaces
- ELF, PE, and Mach-O symbol tables, dynamic sections, and relocations
- Debug symbols, build identifiers, and package or image metadata
- Shared libraries, loader paths, and runtime library versions in scope
- Call sites, procedure linkage tables, global offset tables, and thunks

## Workflow
1. Fingerprint binaries and libraries by hash, build identifier, architecture, and ABI.
2. Enumerate imports, exports, relocations, and indirect call targets.
3. Map suspicious call sites to imported or internal symbols where possible.
4. Match local library copies against the target using hashes and version metadata.
5. Publish a symbol map with confidence labels and unresolved symbols.

## Common false positives
- A stripped binary maps a call to the nearest exported symbol incorrectly.
- Lazy binding or indirect function resolution changes the runtime target.
- A minor library version difference moves offsets or structure layouts.
- Versioned symbol aliases point to a different implementation than the plain name.

## Evidence to return
- Hashes and build identifiers for every analyzed binary
- Import, export, and relocation excerpts with addresses and image-base context
- Library match matrix tying local copies to target metadata
- List of unresolved symbols and why each remains uncertain
