# Optional request pacing

`perform_observation` and `HarnessAdapter.observe_http` accept an optional
`request_jitter_ms` maximum. The minimum and maximum supported values are 0 and
2,000 milliseconds. The default is 0 (disabled). An operator can instead set:

```text
LASR_REQUEST_JITTER_MS=100
```

Setting the argument to 0 explicitly disables the environment value for that
call. Invalid, negative, non-finite, boolean, or oversized values fail before an
HTTP connection is attempted.

The selected delay is drawn from 0 through the configured maximum. It is inserted
after URL and scope validation, never to bypass those controls. The kill switch
is checked after the wait too. Retry-After directives remain authoritative;
retry jitter is bounded by the remaining deadline and is not used to shorten a
server-requested wait.

The HTTP observations distinguish three timings:

- `elapsed_ms`: transport/request time excluding the injected jitter;
- `total_elapsed_ms`: request time including that jitter;
- `pacing_ms`: the configured jitter actually applied to the initial request and
  retries. Existing exponential retry/backoff is not labeled as injected jitter.

`request_jitter_ms` records the configured maximum. The same maximum is included
in the request fingerprint, while the random draw itself is not used as a request
identifier. Session-refresh requests preserve this configuration.

This is optional, operator-controlled traffic pacing for authorized research.
It does not guarantee avoidance of a WAF, an IP-reputation block, or rate limits,
and does not expand the allowed scope. The controls above cover HTTP observations
and session refresh; they do not implicitly cover raw HTTP/2 or internal browser
transports.
