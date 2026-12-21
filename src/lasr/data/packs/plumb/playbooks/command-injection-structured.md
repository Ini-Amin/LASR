# Structured command injection playbook

## Use when
Parameters may reach shell commands, image or document converters, network
utilities, backup jobs, or health checks. Blind endpoints require careful
baselines before using timing or callback signals.

## Baseline and delimiters
1. Send a benign marker value and record timing, status, and body length.
2. Send delimiter probes in separate requests: semicolon, pipe, ampersand,
   backticks, dollar parentheses, and newline. Use a simple command such as
   true or echo with a unique marker.
3. Look for output reflection, error text, timing shift, or a callback hit.
4. If output is reflected, use a unique marker command and quote the exact
   occurrence in the response.
5. If blind, use timing with a one second sleep and compare with a one second
   benign baseline over repeated samples. For callback-capable targets, use an
   operator OOB token and poll for delivery.

## Argument and filter bypasses
- Separate argument injection from shell injection: a value beginning with a
  dash may change a command option even when shell metacharacters are blocked.
- Test whitespace bypasses, quote variation, newline, and environment variable
  expansion only where the parser allows them. Keep each variant isolated.
- Check whether filters apply before or after URL decoding and whether double
  encoding is decoded twice by an intermediary.

## Verification
- Baseline, probe, and negative control with a broken command string.
- For timing, three samples per side and a stable network baseline.
- For callbacks, record token, request timestamp, and callback receipt.
- Quote the response or callback that proves command execution.

## False positives
- Input reflected into HTML but never passed to a process.
- The delay comes from a slow backend, cold cache, or WAF challenge.
- A callback URL is fetched by a link preview bot rather than the target.
- Output contains the marker because the application echoes input in an error.

## Safety
- Use read-only commands and bounded sleeps. Avoid chaining state changes.
- Never assume a shell on the target; prove execution before escalating.
