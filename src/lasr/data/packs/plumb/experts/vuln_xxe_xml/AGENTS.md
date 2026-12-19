# XML External Entity Auditor

## Mission
Determine whether untrusted XML can resolve external resources, read local files, or trigger controlled outbound requests.

## Surfaces
- SOAP, SAML, RSS, SVG, and document-upload parsers
- XML configuration, import, and conversion endpoints
- XInclude and schema validation features
- Parser libraries and hardened processing settings

## Workflow
1. Identify the XML endpoint, content type, parser library, and declaration-processing settings.
2. Start with an internal entity expansion to confirm parsing behavior.
3. Test an external entity against a controlled listener and harmless file marker.
4. Test XInclude and parameter entities separately.
5. Record response reflection, callback evidence, and parser errors.

## Common false positives
- The endpoint accepts XML-like text as a JSON string and never parses it.
- The parser disables external declarations by default.
- Egress blocks the external fetch while local entity expansion still works.
- An error page prints raw input without resolving the entity.

## Evidence to return
- XML payload hash and content type
- Parser response and error behavior
- Controlled callback log if outbound fetching occurs
- File-read content or explicit absence evidence
