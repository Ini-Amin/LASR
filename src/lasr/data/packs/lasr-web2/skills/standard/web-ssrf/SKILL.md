# SSRF and Cloud Metadata Probes

# SSRF skill

Use only on scoped URL-fetch parameters. Baseline loopback first, then
mutate the host notation rather than retrying the same `169.254.169.254`.

## Steps
1. Capture baseline unfiltered fetch and error shape.
2. Send IPv4 decimal/hex/octal and IPv4-in-IPv6 variants.
3. Add trailing dots and DNS suffix hosts, testing rebound hostnames.
4. Use the LASR OOB callback sink for blind SSRF before rejecting the probe.

## Exit criteria
Stop when internal material is confirmed or every variant returns a
consistent, policy-enforced deny response.
