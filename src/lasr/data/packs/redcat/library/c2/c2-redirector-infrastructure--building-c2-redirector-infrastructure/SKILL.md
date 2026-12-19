# C2 Redirector Infrastructure

**Domain:** c2 - building redirector infrastructure to front command-and-control traffic.

## Purpose
Design redirectors that separate the team server from target-facing traffic, blend callbacks with expected protocols, and filter unsolicited scanners. The redirector is a control point, not a decorative proxy.

## When to use
- The team server must not be directly reachable from target networks.
- Callbacks need profile filtering, protocol translation, or distribution across multiple front ends.
- Existing infrastructure shows scanner noise, blacklisting, or single-point failure.

## Workflow
1. Document target egress expectations for the chosen protocol and port.
2. Select a fronting pattern: reverse proxy, cloud edge function, CDN, or dedicated relay host.
3. Define allow rules for URI path, method, headers, user agent, source geography, and ASN where justified.
4. Place the team server behind restrictive ingress rules that accept traffic only from redirectors.
5. Configure TLS certificates and ensure the observed certificate chain matches the cover traffic story.
6. Test legitimate callback, invalid request rejection, failover between redirectors, and log capture.
7. Record DNS, certificate, and cloud resource ownership for teardown and rotation.

## Signals and validation
- Valid callbacks reach the team server while invalid requests receive plausible cover responses.
- Direct scans of the team server address fail or return a non-identifying default response.
- Redirector logs show rejected request reasons with source address and timestamp.
- Failover test moves traffic to the secondary front without losing the active session.

## Pitfalls
- Leaving default proxy or CDN headers that reveal the fronting product.
- Creating an open redirect pattern that attackers or scanners can abuse.
- Exposing the origin address through DNS history, certificate transparency, or misconfigured records.
- Depending on a single redirector or a single cloud region with no tested recovery path.

## Output contract
- Topology diagram with target, redirector, and team server trust boundaries.
- Request filtering rules with justification for each allow and deny condition.
- Certificate and DNS inventory with rotation and teardown notes.
- Validation evidence: callback success, rejection behavior, direct-access failure, failover result.
