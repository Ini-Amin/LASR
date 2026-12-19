# Shellcode Analysis

**Domain:** weaponization - analyzing shellcode and loaders.

## Purpose
Identify shellcode purpose, architecture, API resolution, encoded payloads, and network behavior. Analysis must account for self-modification and loader context.

## When to use
- Raw shellcode, encoded blobs, or loader-embedded stages need analysis.
- A memory region or exploit payload must be characterized.
- Building detection for shellcode loaders and stagers.

## Workflow
1. Preserve the artifact and record extraction source, offset, and hashes.
2. Determine architecture, bitness, and likely entry conditions.
3. Disassemble statically and identify position-independent patterns and API resolution methods.
4. Use emulation or a debugger with hooks to trace execution and catch self-modification.
5. Trace decoder loops and dump decoded stages at each transition.
6. Record API calls, memory permission changes, and string or config extraction.
7. Analyze network behavior in an isolated environment where emulation is insufficient.
8. Map observed behavior to capabilities and known family patterns.

## Signals and validation
- Decoded stage appears at a plausible memory location with valid instructions or structures.
- Emulation trace shows expected API resolution and memory writes.
- Extracted strings or config fields match observed callbacks or file actions.
- Static and dynamic results agree on architecture and major behavior.

## Pitfalls
- Analyzing with the wrong architecture or bitness and misreading instructions.
- Missing dynamic API resolution and therefore missing most behavior.
- Trusting emulation alone when unsupported instructions or anti-analysis checks exist.
- Dumping too early and capturing partially decoded code.

## Output contract
- Artifact metadata, architecture, and extraction source.
- Disassembly and emulation notes with key addresses or offsets.
- Extracted stages, configuration, and API/network behavior summary.
- Indicators, capability assessment, and confidence.
