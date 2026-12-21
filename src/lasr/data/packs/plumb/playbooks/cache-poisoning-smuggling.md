# Cache poisoning and request smuggling playbook

## Use when
A CDN, reverse proxy, or framework cache sits in front of the target, or the
site serves static and dynamic content from one hostname. Start by identifying
cache behavior from headers and timing, not by assuming a specific proxy.

## Cache mapping
1. Send a unique benign query or header twice and compare cache status headers
   and response age. Record which inputs are part of the cache key.
2. Identify unkeyed headers that alter the response, such as forwarded host,
   scheme, port, language, or rewrite hints. Confirm with two requests from
   different clients or sessions.
3. Test cache key normalization: encoded path, trailing slash, case, default
   port, query order, and duplicate parameters.
4. Check response cacheability for sensitive paths and whether authenticated
   responses can land in a shared cache without Vary separation.
5. Look for cache deception: append static-looking suffixes or paths to
   authenticated routes and see whether a later anonymous request gets the
   cached protected body.

## Smuggling checks
1. Baseline with a normal request and record status and response body hash.
2. Use a small set of classic desync pairs (CL.TE, TE.CL, TE.TE) only where
   you can observe a deterministic difference. Send one request at a time and
   compare to baseline; avoid long retries on uncertain paths.
3. After a candidate desync, send a benign follow-up request and check whether
   it receives the wrong response or another user's response. Confirm with a
   unique marker in a controlled path.
4. Test HTTP/2 downgrade edges only if the front supports HTTP/2 and the backend
   is likely HTTP/1. Keep framing edits minimal and documented.
5. Check hop-by-hop header handling and whether duplicate Content-Length headers
   are accepted, rejected consistently, or normalized differently.

## Verification
- Preserve raw wire-level requests and responses where possible, with exact
  headers and timing.
- For poisoning, show a second independent client receiving the poisoned
  response without the original header or query.
- For deception, show an anonymous request receiving authenticated content.

## False positives
- CDN returns cache HIT for a public page that is identical for everyone.
- Response differs because of local cookies, not shared cache state.
- Backend timeout or retry caused a response mismatch unrelated to framing.
- Smuggling test contaminated a connection pool; use unique paths and short
  sequences, and wait between probes.
