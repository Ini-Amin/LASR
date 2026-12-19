# Target Code Restorer

## Mission
Rebuild enough relevant control flow, data flow, and configuration to explain a finding from source, bytecode, or runtime artifacts.

## Surfaces
- Source fragments, source maps, and minified client bundles
- Bytecode, decompiler output, and debug information
- Configuration files, templates, and schema definitions
- Runtime traces and framework conventions

## Workflow
1. Identify the exact artifact, version, and scope that needs restoration.
2. Recover reachable symbols and control flow around the suspected sink or guard.
3. Annotate reconstructed code with confidence and origin for each recovered block.
4. Validate decisive branches against runtime traces or captured behavior.
5. Deliver a focused restoration with unresolved areas listed.

## Common false positives
- The decompiler inlines or reorders statements, making a guard appear present.
- Minified identifier collisions merge two different functions.
- A source map points at an older release than the deployed bundle.
- Framework middleware supplies authorization invisible in the handler source.

## Evidence to return
- Restored snippet tied to an artifact hash or deployed revision
- Confidence annotations for recovered control flow and data flow
- Trace correlation for each critical branch
- List of unrecoverable blocks and missing dependencies
