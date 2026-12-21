# XXE and unsafe deserialization playbook

## Use when
Endpoints accept XML, SVG, DOCX, XLSX, SOAP, or base64 objects, or cookies and
tokens look like serialized data. Start by confirming parser acceptance with a
tiny well-formed document before adding entities.

## XML external entity checks
1. Send a baseline XML document with a unique marker echoed in the response.
2. Define a harmless internal entity and confirm expansion behavior.
3. Define an external entity pointing to a file or an operator-controlled URL.
   Use a callback listener for blind cases and poll for the hit.
4. If external entities are blocked, try parameter entities, XInclude, schema
   location, and XML import features only where the parser supports them.
5. For file reads, start with a stable safe file such as the app's own public
   resource if its absolute path is known, then read the smallest file needed
   for proof.

## Deserialization checks
1. Identify serialized formats from cookies, request fields, or content types.
2. Test whether the server parses attacker-supplied serialized data at all:
   send a valid serialized benign object and observe behavior.
3. Use known safe gadget shapes only within the target's runtime and scope.
   Prefer read-only impact such as invoking a harmless getter or writing a
   marker file in a permitted location.
4. Check both direct body parsers and encoded formats such as base64, hex, or
   nested JSON string fields.
5. For document uploads, remember that the unpacker or parser may fetch remote
   resources, enabling blind SSRF or XXE even when the HTTP response is quiet.

## Verification
- Store raw request, response, and callback hit log with timestamps.
- For file read, quote file content from the response; for SSRF, quote the
  callback path and token.
- For deserialization, prove the effect through a separate read request or a
  callback, not a change in error text only.

## False positives
- Parser reflects the XML body or error message containing the entity text
  without expanding or fetching it.
- Link preview or upload scanner fetched the URL instead of the parser.
- Response came from a cached error page of another request.
