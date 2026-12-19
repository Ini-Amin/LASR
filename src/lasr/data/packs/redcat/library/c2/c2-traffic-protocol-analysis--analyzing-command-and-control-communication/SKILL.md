# C2 Traffic Protocol Analysis

**Domain:** c2 - analyzing command-and-control communication from packet captures and logs.

## Purpose
Characterize how an implant communicates: transport, framing, timing, encryption indicators, tasking exchange, and fallback channels. The result should support detection and emulation, not just a flow label.

## When to use
- A packet capture or proxy log contains suspected beaconing.
- An analyst needs to distinguish C2 from telemetry, update checks, or health probes.
- Detection engineering needs protocol details to write robust rules.

## Workflow
1. Isolate candidate flows by host, destination, port, and time window.
2. Establish a baseline of normal traffic from the same host and compare cadence, size, and destinations.
3. Inspect TLS metadata: SNI, certificate issuer and validity, ALPN, and handshake fingerprint.
4. Decode any plaintext segments and look for request identifiers, session tokens, or command envelopes.
5. Measure beacon intervals, jitter, packet sizes, and retry behavior across multiple sessions.
6. Map server responses to likely tasking: shell commands, file chunks, configuration updates.
7. Check for secondary channels such as DNS lookups, fallback hosts, or alternate ports.
8. Correlate the flow with host process and log evidence to confirm the responsible binary.

## Signals and validation
- Repetition across sessions with jitter consistent with a configured sleep interval.
- Request structure that carries host identifiers, task output, or chunked payload lengths.
- Certificate or SNI patterns that do not match the claimed service.
- Absence of normal browser or application follow-up requests such as subordinate resources.

## Pitfalls
- Labeling any periodic connection as C2 without checking update, telemetry, and NTP behavior.
- Ignoring jitter and assuming fixed intervals; many implants randomize timing.
- Analyzing one short capture and missing long-poll, fallback, or dormant channels.
- Overfitting detection to a single URI, header, or user agent that the operator can change.

## Output contract
- Protocol profile: transport, framing, encoding, timing, and authentication indicators.
- Session timeline with request and response examples, observed sizes, and intervals.
- Indicator list suitable for hunting rules with context and confidence.
- Detection hypotheses and gaps that require endpoint or proxy telemetry.
