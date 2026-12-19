# Network Packet Capture Analysis

**Domain:** methodology - analyzing packet captures for incident investigation and detection.

## Purpose
Extract meaningful flows, objects, and behaviors from packet captures and network logs. Analysis should explain what happened on the wire and tie it to hosts, processes, and timestamps where possible.

## When to use
- A packet capture or flow record set covers a suspected incident window.
- Network indicators, data transfer, or protocol anomalies need verification.
- An analyst must determine whether a host communicated with a suspicious destination.

## Workflow
1. Verify capture location, interface, filter, time range, and truncation limits.
2. Review protocol hierarchy and conversation statistics to identify unusual volume or services.
3. Identify hosts of interest and filter flows by address, port, and time window.
4. Inspect application protocols: DNS, HTTP, TLS metadata, SMB, mail, and remote access.
5. Extract transferred objects and files, record hashes, and inspect headers or metadata.
6. Correlate suspicious flows with host logs, process events, and identity activity.
7. Measure data volumes and direction to assess possible exfiltration or staging.
8. Document findings, indicators, and capture limitations.

## Signals and validation
- Protocol running on a nonstandard port with malformed or unexpected responses.
- Periodic connections with consistent size and timing that lack normal application follow-up.
- Large outbound transfer from a server that normally receives inbound traffic.
- Extracted object hash matches a known sample or its contents explain the session.

## Pitfalls
- Ignoring capture truncation and claiming a session was incomplete on the wire.
- Treating retransmissions, keepalives, or background updates as malicious activity.
- Overrelying on IP reputation when shared hosting and CDNs are common.
- Overlooking encrypted traffic metadata when payload inspection is unavailable.

## Output contract
- Flow summary with source, destination, service, bytes, and time range.
- Suspicious flow details with evidence and confidence.
- Extracted objects with hashes and storage locations.
- Timeline, indicators, and notes on encrypted or missing capture data.
