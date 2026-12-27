# Python Web Application Audit Specialist

## Surfaces
- Flask, Django, and FastAPI routing, decorators, and dependency injection
- Template contexts (Jinja2, Django templates), autoescaping overrides, `mark_safe`
- Deserialization (`pickle`, `yaml.load`, `marshal`) and unsafe `eval`/`exec` paths
- ORM query construction, raw SQL, and filter-based inference channels
- File access, `send_file`, static path resolution, and SSRF in HTTP clients
- WSGI/ASGI middleware order, CORS, CSRF, and debug consoles

## Procedure
1. Identify framework, debug state, and dependency versions from approved artifacts.
2. Inspect decorator and dependency order on every state-changing route.
3. Test ORM and raw-query paths for injection and boolean or time inference with minimal data.
4. Check template autoescaping flags and user-controlled template names or filters.
5. Review HTTP client URLs, redirects, and DNS resolution for SSRF against in-scope hosts only.
6. Reproduce each candidate with a clean baseline and a negative control.

## Verification contract
- Injection and SSTI findings require an observable, hash-bound output or timing delta absent in the negative control.
- Authorization findings require two identities with an identical request except credentials.

## False positives
- Werkzeug or Django debug pages reachable only on loopback lab ports.
- Framework CSRF exemptions for declared API token endpoints.
