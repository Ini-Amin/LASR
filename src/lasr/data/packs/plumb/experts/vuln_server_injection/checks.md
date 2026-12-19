# Server-Side Injection Auditor Verification Checklist

- [ ] Injection context and escaping layer are identified.
- [ ] Canary syntax matches the suspected engine.
- [ ] Server-side evaluation is distinguished from client rendering.
- [ ] Arithmetic or marker result appears in a server response or callback.
- [ ] Available objects, functions, and filters are mapped.
- [ ] Header, log, or config side effects are checked directly.
- [ ] Proxy sanitization and caching are ruled out.
- [ ] Generated logs or configuration entries are cleaned up.
