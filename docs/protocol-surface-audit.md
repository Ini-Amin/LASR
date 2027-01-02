# Frozen OWASP Benchmark protocol-surface audit

## Result

The frozen `lasr-owasp-frozen` instance has **three confirmed frozen-lab loopback TCP listeners**:

1. HTTPS/HTTP/1.1 on `127.0.0.1:8443`;
2. HSQLDB's native client/server listener on `127.0.0.1:9001`; and
3. Tomcat's shutdown/control listener on `127.0.0.1:8205`, which is infrastructure rather than a Benchmark application attack endpoint.

The HTTPS listener **did not negotiate HTTP/2**. No application WebSocket endpoint was found. The source contains an optional standalone LDAP server and HTTP LDAP-injection servlets, but **no LDAP listener was present at the source-declared port**, so no LDAP bind was attempted.

LASR already has guard-qualified native HTTP, specialized HTTP/2, and WebSocket clients. No guard-qualified native HSQLDB-wire, LDAP-wire, AJP, or Tomcat-control client was found. LDAP-injection and SQL-injection payload support over HTTP must not be counted as native LDAP or database protocol support.

This is an exposure and capability audit only. **No protocol vulnerability was identified or claimed.**

## Evidence boundary

Snapshot inspected:

- Benchmark source: `/tmp/benchmark-java`, commit `67d02cba2a29c55ad04dc8f721a178b96cc51204`.
- Container: `lasr-owasp-frozen`, image `lasr/owasp-benchmark:67d02cba`, image ID `sha256:3421d2ff371c558c6027ecaf9328926d807b488e22aafab09daae9ce031a94aa`.
- The container uses Docker host networking and has no published-port mappings. Docker metadata declares `8443/tcp`; the launcher and Tomcat configuration declare the additional HSQLDB and control listeners below.

Methods were read-only source/Docker inspection, exact socket-filter checks for explicitly declared ports, bounded verified HTTPS base-page requests, and TLS ALPN negotiations. No port range was scanned and no external host was contacted. No Benchmark/source-pack code was generated or run. No HSQLDB query, WebSocket upgrade, LDAP bind, or Tomcat control command was sent. LASR implementation and existing tests were read but not executed.

Because no exhaustive host-listener enumeration was performed, absence statements below concern the declared Benchmark fixture and source, not unrelated host services.

## Confirmed exposure and LASR support

### 1. HTTPS / HTTP/1.1 — exposed and supported

**Actually confirmed**

- `/tmp/benchmark-java/src/config/local/server.xml:64` configures one active connector at `127.0.0.1:8443` with `protocol="HTTP/1.1"` and TLS. The alternate cleartext connector is commented out.
- An exact socket check showed a listening socket on IPv4 loopback port `8443` (displayed by `ss` as IPv4-mapped `[::ffff:127.0.0.1]:8443`). `docker top` identified the frozen Tomcat process.
- An HTTP/2-capable `curl --http2` request to `https://localhost:8443/benchmark/`, using the existing lab CA bundle, returned HTTP `200`, reported `http_version=1.1`, connected to `127.0.0.1:8443`, and passed certificate verification.
- A separate TLS handshake offering `h2,http/1.1` negotiated TLS 1.3 and reported **`No ALPN negotiated`**. This confirms TLS 1.3 for that handshake, not that other TLS versions are disabled.

**LASR support present**

- `observe_http` is explicitly described as bounded to frozen run and intent scope in [harness_mcp.py](../src/lasr/harness_mcp.py#L294C5).
- [url_policy.py](../src/lasr/url_policy.py#L71C1) accepts only absolute HTTP(S) URLs, and [network_guard.py](../src/lasr/network_guard.py#L132C5) performs scope-aware address validation.
- Therefore ordinary Benchmark HTTP test routes, including routes that internally exercise SQL or LDAP sinks, are within LASR's existing guarded HTTP transport model when their exact HTTPS origin is scoped.

### 2. HTTP/2 — LASR support present; no target endpoint confirmed

**Actually confirmed**

- The active Tomcat connector declares HTTP/1.1 and no HTTP/2 upgrade configuration. Source searches found no HTTP/2 server configuration in the Benchmark runtime source/config inspected.
- The live HTTPS request negotiated HTTP/1.1 and the TLS handshake selected no ALPN protocol. This is negative evidence for HTTP/2 **on the declared HTTPS listener**, not a claim about arbitrary other hosts or ports.

**LASR support present, with a precise capability boundary**

- [protocol_transport.py](../src/lasr/protocol_transport.py#L214C5) implements a native HTTP/2 single-packet concurrency transport. It enforces frozen run/intent scope and `NetworkGuard` address checks at lines 238-266.
- [harness.py](../src/lasr/harness.py#L4835C13) exposes that transport through guarded `race_check` with both run and intent scope.
- This proves a specialized native H2 concurrency client exists; it does not by itself imply a general H2 crawler or every possible H2 audit. Neither that client nor the optional H2 verifier paths were exercised against the frozen lab because the listener did not negotiate H2.

### 3. HSQLDB native TCP — exposed; native guarded LASR support absent

**Actually confirmed**

- [runTomcat.sh](../lab/owasp/runTomcat.sh#L28C1) launches `org.hsqldb.Server` explicitly at `127.0.0.1:9001`.
- The exact socket check showed `[::ffff:127.0.0.1]:9001` in `LISTEN` state.
- `docker top` independently showed the corresponding `org.hsqldb.Server` process with the same loopback address and port.
- This confirms the listener's socket and owning process identity. It does **not** claim a successful HSQLDB authentication, query, or protocol negotiation; none was attempted.

**LASR support absent for the native wire protocol**

- No HSQLDB protocol codec/client or HSQLDB run/intent-scope adapter was found in LASR's Python runtime.
- The shared `NetworkGuard` can protect a socket destination, but that reusable guard is not an HSQLDB protocol implementation.
- Existing SQL-injection verification through `observe_http`/HTTP verifiers exercises SQL sinks through web routes and is not native HSQLDB-wire coverage.
- Consequently this listener is a real non-HTTP exposure, but there is currently no defensible claim of native guarded LASR HSQLDB testing or of any HSQLDB vulnerability.

### 4. WebSocket — LASR support present; no Benchmark endpoint found

**Actually confirmed**

- Searches of Benchmark runtime source, `pom.xml`, and deployment files found no WebSocket annotations, endpoint registrations, or relevant application configuration.
- No WebSocket URL is declared by the frozen fixture, so no speculative upgrade request was sent. This does not assert that Tomcat as a generic server could never host WebSockets; it states that this Benchmark application declares none.

**LASR support present**

- [protocol_transport.py](../src/lasr/protocol_transport.py#L488C5) implements an RFC 6455 `ws://`/`wss://` handshake and bounded frame observer.
- Lines 522-545 map the WebSocket endpoint to its HTTP equivalent, enforce run and intent scope, and invoke `NetworkGuard`.
- [harness.py](../src/lasr/harness.py#L5751C9) exposes guarded `observe_websocket`, and [harness_mcp.py](../src/lasr/harness_mcp.py#L602C12) registers it as an MCP tool.
- Thus WebSocket is **not** a missing LASR transport. What is missing in this frozen Benchmark image is a target application endpoint on which to use it.

### 5. Tomcat shutdown/control TCP — exposed infrastructure; no test support claimed

- `/tmp/benchmark-java/src/config/local/server.xml:20` configures the Tomcat server control port `8205`.
- An exact socket check confirmed `[::ffff:127.0.0.1]:8205` listening, alongside the running Tomcat process.
- No bytes were sent to this port: the control command is state-changing and was outside this read-only audit.
- No LASR Tomcat-control client was found. This listener should be inventoried as local infrastructure, **not** repurposed as a generic TCP vulnerability fixture or counted as a confirmed vulnerability.

### 6. LDAP — source availability is not live exposure

- `/tmp/benchmark-java/src/main/java/org/owasp/benchmark/helpers/LDAPServer.java` defines a standalone server with source-declared port `10389`; its `main` starts that helper.
- The frozen [runTomcat.sh](../lab/owasp/runTomcat.sh) starts only HSQLDB and Tomcat. `docker top` showed no LDAP process, and the exact `10389` socket check returned no listener.
- Therefore no anonymous root-DSE bind was attempted. The optional helper's presence in the source tree is not proof of a running LDAP service.
- In contrast, LDAP-injection cases are HTTP servlets. For example, `/tmp/benchmark-java/src/main/java/org/owasp/benchmark/testcode/BenchmarkTest00012.java:27` declares `@WebServlet("/ldapi-00/BenchmarkTest00012")`, receives an HTTP header, and invokes `LDAPManager` internally. That is an **HTTP-delivered LDAP-injection test case**, not native LDAP network exposure.
- LASR LDAP taxonomy/skill and HTTP injection coverage do not supply a native guarded LDAP client. No native LDAP support or LDAP vulnerability is claimed here.

## Other explicit non-exposures

- The AJP connector at port `8009` is commented out in `/tmp/benchmark-java/src/config/local/server.xml:83-84`; it was not treated as an exposed service and no AJP probe was made.
- The cleartext HTTP connector example is also commented out. The confirmed Benchmark web entry point for this frozen instance is HTTPS on `8443`.

## Defensible, explicitly scoped validation paths

These are bounded validation options, not newly discovered target features or findings:

1. **HTTP/2 and WebSocket client conformance:** LASR already contains minimal loopback fixtures. [test_phase5_engines.py](../tests/test_phase5_engines.py#L168C5) binds an H2C fixture to `127.0.0.1` with an OS-assigned port, and lines 230-308 do the same for RFC 6455 WebSocket. The full-harness test derives its scope from the exact allocated loopback origins at lines 611-615. Reusing only those loopback fixtures with identical run and intent scopes is defensible; opening arbitrary host ports is not. These tests were inspected, not run, during this audit.
2. **Native HSQLDB support, if later implemented:** the existing `127.0.0.1:9001` HSQLDB listener is a concrete fixture for a read-only protocol handshake/health observation. Any such client must pin that exact loopback endpoint and service identity in both run and intent scope. Merely allowing arbitrary TCP ports, or treating a successful socket connection as a vulnerability, would not establish protocol coverage.
3. **Native LDAP testing:** first requires a separate fixture that explicitly binds LDAP to loopback and an exact LDAP scope/client adapter. Do not simply start the source helper as though it were already a frozen loopback service: the current launcher omits it, and its transport is constructed by port alone rather than by an explicit loopback address in the code inspected. An anonymous root-DSE query is a reasonable minimal read-only proof only after such an explicitly scoped listener actually exists.
4. **Tomcat control port:** keep `8205` out of protocol-vulnerability fixtures. No shutdown/control command is needed to prove LASR web protocol coverage.

## Coverage conclusion for the coordinator

- **Usable now against this frozen image:** guarded HTTPS/HTTP/1.1 testing, including HTTP-delivered Benchmark vulnerability cases.
- **Real but not natively supported by LASR:** loopback HSQLDB on `9001`; no native guarded HSQLDB client was found.
- **Supported by LASR but not exposed by this Benchmark application:** HTTP/2 and WebSocket.
- **Present only as optional source/helper or HTTP attack semantics, not a live native service:** LDAP.
- **Inventory-only infrastructure:** Tomcat control on `8205`; no state-changing probe or vulnerability claim.

No extra protocol endpoint should be added to LASR target scope merely because a port number appears in source. Require an actual loopback listener, identified owning service, exact run/intent scope, and a protocol-aware guarded client before recording protocol coverage.
