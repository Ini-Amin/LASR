# Server-Side Request Forgery Auditor Verification Checklist

- [ ] URL input and server-side fetch behavior are confirmed.
- [ ] The controlled listener receives a request with an identifiable token.
- [ ] Redirect, DNS, and IP-literal validation rules are tested separately.
- [ ] Response reflection, file write, and blind effects are classified.
- [ ] Egress restrictions and proxy settings are considered.
- [ ] Internal target probes use only approved paths and methods.
- [ ] Metadata or localhost tests avoid unsafe state-changing requests.
- [ ] Fetch logs and written or uploaded files are cleaned up.
