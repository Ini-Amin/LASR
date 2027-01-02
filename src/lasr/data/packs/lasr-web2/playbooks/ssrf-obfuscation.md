# SSRF metadata and obfuscation playbook

When a backend fetches `url=`, `fileurl=`, `image=`, or similar values, a
failed direct internal request is *not* proof that the target is safe; it
may only be host-filtered. Vary one dimension at a time.

## Baseline
1. Request a public URL control you own.
2. Request the raw metadata/internal URL (`169.254.169.254/latest/...`).
3. Observe whether the backend requires a host allowlist.

## Obfuscation matrix
- Decimal integer of `169.254.169.254` (`2852039166`).
- Hex `0xA9FEA9FE` and each-part octal `0251.0376.0251.0376`.
- DNS rebinding/wildcard DNS suffix (e.g. `169.254.169.254.nip.io`).
- IPv4-in-IPv6 `[::ffff:169.254.169.254]`, fully expanded `[0:0:0:0:0:ffff:169.254.169.254]`, and URL-encoded brackets (`%5B...%5D`).
- Trailing-dot FQDN (`169.254.169.254.`).

## Verification
- Compare responses across variants; note body differences (credentials vs `"Provided URL not valid"`).
- Blind sink? Point one variant at the LASR OOB sink URL and wait for a callback.
- Each variant needs its own exact bytes; a single 200 proves nothing.
