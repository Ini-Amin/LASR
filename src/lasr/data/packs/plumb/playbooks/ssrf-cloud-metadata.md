# SSRF and cloud metadata playbook

## Use when
The target accepts a URL, host, webhook, image source, feed, redirect target,
proxy endpoint, or document import. Start with a loopback or operator callback
destination that proves server-side fetching.

## Confirmation
1. Issue an OOB token and supply its callback URL in one parameter.
2. Poll for a hit and correlate token, timestamp, and the request path. A hit
   from the target is proof of server-side fetch. Keep the raw callback log.
3. If callbacks are blocked, use a loopback URL with a port you can control and
   compare response differences, or a timing delta against an unreachable host.
4. Verify whether redirects are followed by pointing to an operator endpoint
   that issues a redirect to a second listener.

## Cloud metadata targets
- Test cloud metadata endpoints only on targets that appear cloud-hosted and
  only when in-scope. Start with a metadata endpoint that returns a small
  identity or region field before requesting credential paths.
- Try common address forms and hostname aliases if the first form is filtered.
- Read only the smallest field needed to prove access; do not dump full
  credential documents unless the goal requires it.
- Check headers and methods supported by the metadata service through the SSRF
  sink; mention whether method or header control exists.

## Filter bypass checks
- URL parser confusion: userinfo, encoded delimiters, alternate ports, mixed
  case hostnames, and redirect chains.
- Decimal, octal, or integer host encodings only if you can distinguish allowed
  internal ranges from deny rules.
- DNS rebinding only if you control a short TTL domain and can verify both
  resolution phases. Record TTL and answers.
- Protocol smuggling (gopher, file) only where the client library supports it.

## Verification
- Callback hit log or metadata response body quoted in full.
- Baseline request with an external allowed URL as negative control.
- For blind SSRF, show a timing difference across repeated samples.

## False positives
- Link preview bot or email scanner fetched the URL, not the target process.
- WAF or proxy fetched the URL while the application never saw the response.
- Target allows only http while your payload used https (or the reverse).
- Callback hit was a favicon or health probe unrelated to your token.
