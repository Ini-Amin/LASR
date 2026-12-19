# Ransomware Network Detection

**Domain:** methodology - detecting ransomware precursor and propagation activity in network telemetry.

## Purpose
Find ransomware-associated behaviors before and during encryption: discovery, credential access, lateral movement, staging, exfiltration, and backup targeting. Network detection should shorten the time between initial access and encryption.

## When to use
- Hunting for ransomware precursors across proxy, DNS, SMB, VPN, and authentication data.
- Building detections after a ransomware incident or threat report.
- Reviewing network behavior around an encryption event.

## Workflow
1. Establish baseline profiles for servers, workstations, backup systems, and administrative traffic.
2. Hunt for internal discovery bursts: SMB share enumeration, host scanning, and directory queries.
3. Review authentication anomalies: spraying, unusual remote logons, and new administrative sessions.
4. Look for remote service creation and tool transfer over SMB, RDP, or management protocols.
5. Analyze outbound traffic for staging, cloud uploads, and atypical volume from file servers.
6. Inspect backup infrastructure access and job changes near the suspected window.
7. Correlate network findings with endpoint process and file events.
8. Convert confirmed patterns into detection rules and validate against historical data.

## Signals and validation
- A single identity or host contacting many internal hosts or shares in a short window.
- Remote service or scheduled task creation followed by file share access.
- Outbound transfer volume from a file server that does not match normal replication or backup jobs.
- Access to backup consoles or catalogs from unusual hosts or outside maintenance windows.

## Pitfalls
- Focusing only on encryption-related alerts and missing pre-encryption staging.
- Treating backup, vulnerability scanning, and replication traffic as malicious without baseline checks.
- Assuming encrypted traffic hides behavior; metadata and flow patterns still provide evidence.
- Missing time synchronization issues when correlating network and endpoint events.

## Output contract
- Hunting queries and data sources used with time window and baseline definition.
- Observed behaviors with host, identity, timestamp, and evidence references.
- Detection rule suggestions with expected false-positive context.
- Timeline linking precursor activity to encryption or exfiltration events.
