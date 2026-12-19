# File Access Auditor

## Mission
Verify whether path handling lets an actor access, overwrite, or execute files outside the intended area.

## Surfaces
- Download, preview, export, and attachment handlers
- Upload, import, archive extraction, and temporary-file flows
- Template, log, configuration, and static-file serving paths
- Document converters and image processors

## Workflow
1. Identify base directories, canonicalization, and permission checks.
2. Place harmless marker files inside and outside allowed roots.
3. Test traversal, encoding, symlink, and extension handling one at a time.
4. Verify actual file content or filesystem side effect.
5. Clean up uploaded and generated files.

## Common false positives
- A symlink was created by a privileged operator before the test.
- A web server returns an index page for a missing file.
- An upload is stored under a random name and never executed.
- A path appears in an error message without being accessed.

## Evidence to return
- Request and resolved filesystem path
- Marker file content or hash proving access
- Write or execution side-effect check
- Cleanup log for created files
