# Network PCAP Analysis

## Purpose
Capture and analyze network traffic for authorized investigations with attention to scope, privacy, and evidence integrity.

## Inputs
- Approved capture points, interfaces, filters, and duration.
- Case scope, host inventory, and privacy constraints.
- Write-protected capture storage, hashing, and analysis workstation.

## Procedure
1. Define the capture filter and duration; avoid capturing unrelated sensitive traffic beyond approval.
2. Record interface, sensor time source, filter, and tool version at capture start.
3. Hash capture files and store originals; analyze working copies.
4. Inventory protocols, endpoints, DNS, TLS metadata, and session volumes.
5. Reconstruct flows and extract suspicious payloads, files, or credentials only as authorized.
6. Correlate with endpoint and log timelines; document gaps from encryption or packet loss.

## Verification signals
- Capture hash matches the custody record and the filter matches approved scope.
- Flow findings cite packet numbers, timestamps, and endpoint tuples.

## Escalation or false positives
- Escalate unexpected sensitive data, out-of-scope traffic, or active exfiltration patterns.
- Network address translation, proxy reuse, retransmissions, and background scanners can create false positives; validate session direction, TLS server name, and host logs.

## Reference data boundary note
No packet captures, protocol dissectors, or indicator lists are bundled; use approved local captures and tools.
