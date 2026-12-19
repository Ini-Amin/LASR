# DNS Exfiltration Detection

**Domain:** exfiltration - detecting data exfiltration over DNS.

## Purpose
Identify DNS tunneling and exfiltration by analyzing query patterns, label structure, volume, and resolver behavior. Detection requires baseline awareness of legitimate high-volume DNS activity.

## When to use
- Outbound data loss over DNS is suspected or must be hunted.
- DNS logs or packet captures show unusual query names, rates, or record types.
- Building detection for DNS tunneling tools and malware channels.

## Workflow
1. Identify available DNS data sources: resolver logs, endpoint DNS events, or packet capture.
2. Establish baselines by client, query type, label length, entropy, and time of day.
3. Analyze query name structure for long labels, high entropy, encoded subdomains, and repeated parent domains.
4. Measure query rate, unique subdomain count, response size, and record type distribution.
5. Look for TXT, NULL, SRV, or other record types used to carry data.
6. Correlate suspicious DNS clients with proxy, endpoint, and identity telemetry.
7. Estimate exfiltrated volume from label payload capacity and session timing.
8. Test candidate patterns against known legitimate services and tune thresholds.

## Signals and validation
- A client sends many unique long, high-entropy labels under one domain in a short window.
- Query type and response sizes differ from normal web browsing patterns.
- The same client shows other suspicious activity such as script execution or unusual processes.
- DNS traffic bypasses or differs from the configured corporate resolver.

## Pitfalls
- Labeling CDN, analytics, antivirus, or update domains as tunneling based on length alone.
- Missing DNS over HTTPS traffic that never reaches resolver logs.
- Overfitting thresholds to one environment without checking legitimate long labels.
- Ignoring low-and-slow exfiltration spread across long periods.

## Output contract
- Detection queries and baseline definitions with thresholds.
- Suspicious client and domain list with query examples and timestamps.
- Estimated data volume and confidence range.
- Indicators, correlated host evidence, and tuning notes.
