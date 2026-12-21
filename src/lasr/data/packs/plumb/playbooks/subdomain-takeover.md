# Subdomain takeover playbook

## Use when
The organization owns domains with many DNS records pointing to external
services (storage, app hosting, proxy, helpdesk, CI, docs, email tools). Only
test hosts inside the authorized scope.

## Discovery
1. Enumerate in-scope subdomains from certificates, DNS, passive sources, and
   observed URLs.
2. Resolve each host and classify records: CNAME, A, AAAA, NS, MX, TXT.
3. Flag dangling CNAME chains whose target resolves to a provider with no
   active resource claiming that name. Common signals are provider-specific
   404, unclaimed domain, or no such bucket pages.
4. Check NS delegations and apex records only if takeover is plausible and the
   scope permits claiming the resource.

## Confirmation
1. Claim a dangling resource with the smallest provider tier allowed by the
   rules of engagement, or use the provider's claim interface if available.
2. Do not take over an active customer resource; verify the name is unclaimed
   before creating it.
3. Serve a unique harmless marker file and retrieve it through the original
   public hostname over the expected scheme.
4. Record the DNS evidence before and after, plus the HTTP response carrying
   your marker.
5. Check cookie scope and CORS impact carefully, but keep the claim short and
   restore or release the resource after proving control.

## Chain potential
- Cookie tossing or host-only cookie scope if sibling hosts share a parent
  cookie domain.
- OAuth redirect allowlists that trust the hostname or sibling domains.
- Email or password reset links pointing at the taken-over hostname.
- CORS trusted origins that include wildcard subdomains.

## Verification
- DNS lookup output, provider claim proof, and HTTP GET via the original host
  returning your exact marker and hash.
- Repeat at least once from a different resolver or network view.

## False positives
- Provider serves a parked page for every missing hostname but does not allow
  claiming without an existing account.
- DNS record is stale only at one resolver; verify across two resolvers.
- Wildcard DNS causes hostname to resolve to a catch-all service.
- Host is claimed by another tenant that simply returns 404 on root but owns it.
