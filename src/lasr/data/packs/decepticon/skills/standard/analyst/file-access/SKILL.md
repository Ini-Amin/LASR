# File Access and Inclusion Assessment

## Purpose
Validate path traversal, local or remote file inclusion, and file read issues with bounded evidence and safe paths.

## Inputs
- Approved endpoints that accept file names, templates, or paths, plus test accounts.
- Controlled files, callback host, and operating system or web server context.
- Cleanup and evidence rules.

## Procedure
1. Map parameters that select files, templates, language packs, logs, or downloads.
2. Establish baseline with a known allowed file and record canonical path behavior.
3. Test traversal and encoding variants with harmless read-only target files that contain no sensitive data.
4. Check wrapper behavior, absolute paths, extension filters, and null-byte or truncation handling where relevant.
5. Validate inclusion with a controlled local marker or approved remote callback; avoid writing to production unless approved.
6. Clean up uploaded markers, record raw responses, and recommend canonicalization and allowlists.

## Verification signals
- Returned content matches a controlled fixture and differs from the baseline response.
- Server error and access logs confirm the requested path and response code.

## Escalation or false positives
- Stop and notify if sensitive configuration or credential files are exposed; preserve the response as evidence.
- Simulated error pages, directory listings, and cached downloads can create false positives; compare file hashes and multiple paths.

## Reference data boundary note
No traversal wordlists, fixture files, or server configurations are bundled; use approved local test files.
