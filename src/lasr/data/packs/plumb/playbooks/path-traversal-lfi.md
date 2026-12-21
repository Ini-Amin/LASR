# Path traversal and local file inclusion playbook

## Use when
Parameters name files, templates, reports, languages, themes, downloads, or
export paths. Also test endpoints that accept object keys or storage paths.

## Baseline
1. Request a known benign file or parameter value and record the response
   length, status, and content hash.
2. Try a non-existent value to capture the missing-file error shape.
3. Determine the base directory or URL prefix from errors, headers, or download
   links. Do not guess deep absolute paths before confirming the relative depth.

## Traversal battery
1. Use encoded and double-encoded dot-dot segments, mixed slashes, and Windows
   separators where relevant. Keep each variant isolated and compare to the
   missing-file baseline.
2. Target files that are safe to read and stable in size, such as the target
   application's public configuration asset or a known static file, before
   reading sensitive system files.
3. For LFI, test wrappers or filters only if the framework language supports
   them and the engine error confirms inclusion. Quote the exact included
   output content.
4. For download endpoints, check whether Content-Disposition filename and path
   are both controllable and whether the response reads outside the upload dir.
5. For template or locale selection, test traversal plus a benign template
   extension to detect directory traversal without needing code execution.
6. Narrow by prefix: confirm whether the parameter is appended to a base path
   or treated as absolute, because that changes the traversal depth.

## Verification
- Baseline, traversal probe, and missing-file control responses.
- Quote a stable file marker from the response, not just a 200 status.
- Record URL, encoding used, and whether the response came from cache.

## False positives
- Application returns a default page for every unknown path with status 200.
- Web server normalizes dot segments before the application sees them.
- Filename appears in an HTML attribute but content came from another endpoint.
- Error message includes the requested path, which is reflection not inclusion.
