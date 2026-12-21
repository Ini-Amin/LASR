# File upload bypass playbook

## Use when
The target accepts avatars, attachments, imports, media, templates, or archive
uploads, or exposes a download endpoint that serves user-uploaded files.

## Map the pipeline
1. Upload a small benign text and image file as a legitimate identity. Record
   the stored URL, filename, content type, size, and any transformation or
   thumbnail path.
2. Determine whether files are served inline, downloaded, or processed by a
   parser. Inline script-capable types and parser routes are higher impact.
3. Check the filename returned by the server and whether the client-supplied
   extension is preserved.

## Bypass battery
- Double extension, trailing dot or space, case variation, and alternate
  executable extensions only where the server runtime can execute them.
- MIME type mismatch: set the declared Content-Type while keeping file bytes,
  and invert it to see which side the server trusts.
- Magic byte prefixing: prepend an image header to a payload to pass content
  sniffing, then check how the file is served.
- SVG or HTML uploads when served inline: confirm rendered script or event
  handler execution in a browser context and quote the served response.
- Archive uploads: test bounded zip or tar path traversal entries and confirm
  extraction path through a downloadable artifact, not local disk theory.
- Filename injection: quotes, CRLF, null byte, and long names to see if headers
  or stored paths are influenced.
- Size and count limits: check whether a second upload replaces the first and
  whether validation runs before or after storage.

## Verification
- Keep the uploaded bytes hash, server response URL, and a follow-up GET.
- For code execution, prove with a minimal marker in an isolated target path.
- For cross-user impact, retrieve the uploaded artifact as another identity.
- For XSS via SVG or HTML, capture rendered DOM evidence or response body.

## False positives
- Server serves every upload with Content-Disposition attachment and a safe
  nosniff header, preventing inline execution.
- Image re-encoding strips payload bytes before storage.
- Extension is sanitized to an allowlisted extension even if URL shows original.
- File is stored on a CDN on a separate origin with no credentials or cookies.
