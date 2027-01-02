# Payload filter-evasion playbook

Many vulnerable applications are patched in levels. Test raw payloads, then exact filters — not generic URL mutation.

## LFI
- Raw `filename=application-unsafe.properties`.
- Relative traversal `fileName=../../application-unsafe.properties`.
- Encoded slashes and dot segments (`..%2F`, `%2e%2e%2f`).
- Compare level responses: filter-controlled fix (`../` rejection) vs real file contents.

## Command injection
- `127.0.0.1; id` and encoded `%20%26%20echo%20<marker>` in ping-style parameters.
- Append only; do not assume host allowlisting prevents arbitrary commands.

## Marker discipline
- Include a unique command marker (uid/echo output) or a boolean/time signal, not just a 200 status.
