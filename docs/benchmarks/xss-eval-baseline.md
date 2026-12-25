# LASR XSS eval (ground truth)

- Generated: 2026-12-25T16:28:47.095990+00:00
- Target: local labeled target (127.0.0.1, ephemeral)
- Duration: 598.039s, requests: 643, browser confirms: 141, browser navigations: 114
- Confirmed: 15, suspect: 0 (suspect is not a detection), reflected: 8, false confirmed: 0
- Blind victim: hook=stdlib-simulator visits=597 errors=0 callbacks_fired=1

- core: TP=14 FP=0 FN=1 TN=6 unmatched=0 precision=1.000 recall=0.933 F1=0.966
- hard: TP=1 FP=0 FN=0 TN=2 unmatched=0 precision=1.000 recall=1.000 F1=1.000

## Cases

| Case | Tier | Type | Expected | Outcome | Suspect | Reflected | Discovery |
|---|---|---|---|---|---|---|---|
| reflected-html | core | reflected | confirmed | TP | 0 | 0 | crawl |
| reflected-attr-dq | core | reflected | confirmed | TP | 0 | 0 | crawl |
| reflected-attr-sq | core | reflected | confirmed | TP | 0 | 0 | crawl |
| reflected-script | core | reflected | confirmed | TP | 0 | 0 | crawl |
| reflected-textarea | core | reflected | confirmed | TP | 0 | 0 | crawl |
| reflected-escaped | core | reflected | clean | TN | 0 | 1 | crawl |
| get-form | core | reflected | confirmed | TP | 0 | 0 | crawl |
| dom-fragment-innerhtml | core | dom | confirmed | TP | 0 | 0 | crawl |
| dom-textcontent | core | dom | clean | TN | 0 | 1 | crawl |
| post-reflected | core | post-reflected | confirmed | TP | 0 | 0 | crawl |
| stored-guestbook | core | stored | confirmed | TP | 0 | 0 | crawl |
| stored-escaped | core | stored | clean | TN | 0 | 1 | crawl |
| api-json-stored | core | stored-api | confirmed | FN | 0 | 1 | openapi |
| api-sanitized | core | stored-api | clean | TN | 0 | 1 | openapi |
| blind-admin | core | blind | confirmed | TP | 0 | 0 | assisted-victim |
| postmessage-vuln | core | postmessage | confirmed | TP | 0 | 0 | crawl |
| postmessage-origin-checked | core | postmessage | clean | TN | 0 | 0 | crawl |
| header-user-agent | core | header | confirmed | TP | 0 | 0 | crawl |
| header-user-agent-escaped | core | header | clean | TN | 0 | 1 | crawl |
| graphql-stored | core | graphql | confirmed | TP | 0 | 0 | crawl |
| upload-svg | core | upload | confirmed | TP | 0 | 0 | crawl |
| hard-keyword-removal | hard | reflected | confirmed | TP | 0 | 0 | crawl |
| hard-encode-angle | hard | reflected | clean | TN | 0 | 1 | crawl |
| hard-csp | hard | reflected | clean | TN | 0 | 1 | crawl |

Notes: core metrics are the headline; hard tier is reported separately and never merged into core. Suspect findings are recorded per case but count as neither TP nor FP. Unmatched confirmed findings count against core precision.
