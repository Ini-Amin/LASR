"""Tests for deterministic SPA/Next.js/JS surface parsing and token hygiene."""
from __future__ import annotations

import json
import time

from lasr.surface import (
    MAX_CLIENT_TOKENS,
    MAX_ENDPOINTS,
    MAX_GRAPHQL_OPS,
    MAX_POSTMESSAGE_LISTENERS,
    MAX_ROLE_FLAGS,
    MAX_SNIPPET_CHARS,
    MAX_SPA_CHUNKS,
    MAX_SPA_ROUTES,
    MAX_SURFACE_HINTS,
    SurfaceGraph,
    classify_client_tokens,
    extract_js_assets,
    parse_html,
    parse_js,
    parse_response,
    parse_spa_metadata,
)


def test_next_data_extraction_dynamic_routes_and_huge_props_bound():
    huge_items = [{"id": i, "blob": "x" * 200} for i in range(600)]
    secret_query_val = "SuperSecretSessionValue998877"
    next_payload = {
        "props": {
            "pageProps": {
                "items": huge_items,
                "secretProp": "should_never_be_dumped_in_next_data",
            }
        },
        "page": "/orgs/[orgId]/docs/[...slug]",
        "query": {"orgId": "42", "slug": "getting-started", "token": secret_query_val},
        "buildId": "build-abc123",
        "assetPrefix": "https://cdn.example.test",
        "gssp": True,
        "isFallback": False,
    }
    html = (
        "<!doctype html><html><head>"
        "<script src='/_next/static/chunks/main-111.js'></script>"
        "<script type='application/json' id='__NEXT_DATA__'>"
        f"{json.dumps(next_payload)}"
        "</script></head><body>ok</body></html>"
    )
    meta = parse_spa_metadata(html, "https://app.example.test/orgs/42/docs/getting-started")
    assert meta["framework"] == "nextjs"
    nd = meta["next_data"]
    assert nd is not None
    assert nd["present"] is True
    assert nd["page"] == "/orgs/[orgId]/docs/[...slug]"
    assert nd["normalized_page"] == "/orgs/{orgId}/docs/{slug}"
    assert nd["build_id"] == "build-abc123"
    assert nd["query_keys"] == ["orgId", "slug", "token"]
    assert nd["gssp"] is True
    serialized_meta = json.dumps(meta)
    assert "should_never_be_dumped_in_next_data" not in serialized_meta
    assert secret_query_val not in serialized_meta
    assert "props" not in nd
    assert "/orgs/{orgId}/docs/{slug}" in meta["routes"]

    inv = parse_html("https://app.example.test/orgs/42/docs/getting-started", html)
    by_path = {ep["path"]: ep for ep in inv["endpoints"]}
    assert "/orgs/{orgId}/docs/{slug}" in by_path
    param_locs = {p["name"]: p["location"] for p in by_path["/orgs/{orgId}/docs/{slug}"]["params"]}
    assert param_locs == {"orgId": "path", "slug": "path", "token": "query"}
    assert "/_next/data/build-abc123/orgs/{orgId}/docs/{slug}.json" in by_path
    assert secret_query_val not in json.dumps(inv)


def test_next_data_oversized_fallback_and_catchall_route():
    # Exceeds MAX_NEXT_DATA_JSON_CHARS (500k) so head/tail fallback runs safely.
    filler = "A" * 520_000
    raw = (
        '{"props":{"pageProps":{"big":"' + filler + '"}},'
        '"page":"/shop/[[...categories]]","query":{"categories":"shoes","sort":"asc"},'
        '"buildId":"huge-build-9","gssp":true}'
    )
    html = f'<html><script id="__NEXT_DATA__">{raw}</script></html>'
    meta = parse_spa_metadata(html, "https://shop.example.test/shop/shoes")
    nd = meta["next_data"]
    assert nd is not None
    assert nd["page"] == "/shop/[[...categories]]"
    assert nd["normalized_page"] == "/shop/{categories}"
    assert nd["build_id"] == "huge-build-9"
    assert nd["query_keys"] == ["categories", "sort"]
    assert nd["gssp"] is True
    assert filler not in json.dumps(meta)


def test_build_manifest_chunks_vite_webpack_and_rsc_markers():
    manifest_js = """
    self.__BUILD_MANIFEST = (function(a) {
      return {
        __rewrites: { afterFiles: [], beforeFiles: [], fallback: [] },
        "/": [a, "static/chunks/pages/index-1111.js"],
        "/admin/audit": [a, "static/chunks/pages/admin/audit-2222.js"],
        "/users/[id]": [a, "static/chunks/pages/users/[id]-3333.js"],
        sortedPages: ["/", "/admin/audit", "/users/[id]"]
      };
    })("static/chunks/framework-0000.js");
    const fetchData = () => fetch(`/_next/data/${buildId}/users/[id].json`, {
      headers: { "Next-Action": "action", "Accept": "text/x-component" }
    });
    const ref = createServerReference("40abcdef1234567890abcdef1234567890abcdef");
    """
    meta = parse_spa_metadata(
        manifest_js, "https://app.example.test/_next/static/b1/_buildManifest.js"
    )
    assert meta["framework"] == "nextjs"
    assert "/" in meta["routes"]
    assert "/admin/audit" in meta["routes"]
    assert "/users/{id}" in meta["routes"]
    assert "https://app.example.test/_next/static/chunks/pages/users/[id]-3333.js" in meta["chunks"]
    assert "https://app.example.test/_next/static/chunks/framework-0000.js" in meta["chunks"]
    assert "/_next/static/b1/static/chunks/" not in json.dumps(meta["chunks"])
    assert {"Next-Action", "/_next/data/", "createServerReference", "text/x-component"} <= set(meta["markers"])
    assert "40abcdef1234567890abcdef1234567890abcdef" in meta["server_actions"]
    assert "https://app.example.test/_next/data/{param}/users/{id}.json" in meta["next_data_urls"]

    js_inv = parse_js(
        "https://app.example.test/_next/static/b1/_buildManifest.js", manifest_js
    )
    js_paths = {ep["path"] for ep in js_inv["endpoints"]}
    assert "/admin/audit" in js_paths
    assert "/users/{id}" in js_paths
    assert "/_next/data/{param}/users/{id}.json" in js_paths
    # Static .js chunks must NOT leak into parse_js endpoints.
    assert not any(path.endswith(".js") for path in js_paths)

    vite_html = """
    <html><head>
      <script type="module" src="/assets/index-abc123.js"></script>
      <link rel="modulepreload" href="/assets/vendor-def456.js">
    </head><body>
      <script>
        const deps = __vite__mapDeps([0], () => ["assets/AdminView-999.js"]);
        import("./chunks/billing.chunk.mjs");
        import(/* webpackChunkName: "reports" */ "./reports.chunk.js");
      </script>
    </body></html>
    """
    vite_meta = parse_spa_metadata(vite_html, "https://vite.example.test/app")
    assert vite_meta["framework"] == "vite"
    assert "https://vite.example.test/assets/index-abc123.js" in vite_meta["chunks"]
    assert "https://vite.example.test/assets/vendor-def456.js" in vite_meta["chunks"]
    assert "https://vite.example.test/assets/AdminView-999.js" in vite_meta["chunks"]
    assert "https://vite.example.test/chunks/billing.chunk.mjs" in vite_meta["chunks"]
    assert "https://vite.example.test/reports.chunk.js" in vite_meta["chunks"]

    js_assets = extract_js_assets(
        "https://vite.example.test/assets/index-abc123.js",
        {"Content-Type": "application/javascript"},
        '__vite__mapDeps([0],()=>["assets/AdminView-999.js"]);import("./lazy.mjs");',
    )
    assert "https://vite.example.test/assets/AdminView-999.js" in js_assets
    assert "https://vite.example.test/assets/lazy.mjs" in js_assets


def test_postmessage_listener_detection_and_origin_guard_isolation():
    secret_near_listener = "sk_" + "live_" + "51ListenerLeakTestSecret99999999"
    js = f"""
    // 1. Unsafe inline listener without origin check + DOM sink + adjacent secret.
    window.addEventListener("message", (ev) => {{
      const ignored = window.location.origin;
      const k = "{secret_near_listener}";
      document.getElementById("out").innerHTML = ev.data + ignored + k;
    }});
    // 2. Immediately adjacent safe listener with strict origin check.
    window.addEventListener("message", function(event) {{
      if (event.origin !== "https://trusted.example") return;
      processSafe(event.data);
    }});
    // 3. Immediately following unsafe listener (must NOT inherit #2's origin check).
    window.addEventListener("message", (msg) => {{
      eval(msg.data);
    }});
    // 4. Weak origin check on window.onmessage.
    window.onmessage = function(e) {{
      if (!e.origin.includes("example.test")) return;
      applyConfig(e.data);
    }};
    // 5. Named handler declared earlier with destructured origin check.
    function handleWidgetMessage(evt) {{
      const {{ origin, data }} = evt;
      if ("https://widget.example" !== origin) return;
      render(data);
    }}
    window.addEventListener("message", handleWidgetMessage);
    """
    meta = parse_spa_metadata(js, "https://app.example.test/bundle.js")
    listeners = meta["postmessage_listeners"]
    assert len(listeners) == 5

    assert listeners[0]["kind"] == "addEventListener"
    assert listeners[0]["has_origin_check"] is False
    assert listeners[0]["origin_check_kind"] == "none"
    assert listeners[0]["has_sink_hint"] is True
    assert len(listeners[0]["snippet"]) <= MAX_SNIPPET_CHARS
    assert secret_near_listener not in json.dumps(meta)

    assert listeners[1]["kind"] == "addEventListener"
    assert listeners[1]["has_origin_check"] is True
    assert listeners[1]["origin_check_kind"] == "strict"

    assert listeners[2]["kind"] == "addEventListener"
    assert listeners[2]["has_origin_check"] is False
    assert listeners[2]["origin_check_kind"] == "none"
    assert listeners[2]["has_sink_hint"] is True

    assert listeners[3]["kind"] == "onmessage"
    assert listeners[3]["has_origin_check"] is True
    assert listeners[3]["origin_check_kind"] == "weak"

    assert listeners[4]["kind"] == "addEventListener"
    assert listeners[4]["has_origin_check"] is True
    assert listeners[4]["origin_check_kind"] == "strict"

    pm_hints = [h for h in meta["surface_hints"] if h["kind"] == "postmessage_listener"]
    high_pm = [h for h in pm_hints if h["priority"] == "high"]
    assert len(high_pm) == 3  # #1 unguarded, #3 unguarded, #4 weak


def test_graphql_operations_and_role_feature_hints():
    js = """
    // Natural prose/DOM words that must NOT be parsed as GraphQL operations:
    const el = document.querySelector("#app");
    const obs = new MutationObserver(() => {});
    const note = "query selector and mutation observer helper";

    const Q1 = gql`
      query GetBillingAccount($orgId: ID!) {
        billingAccount(orgId: $orgId) { plan balance }
      }
    `;
    const M1 = "mutation PromoteMemberToAdmin($id:ID!){\npromoteMember(id:$id){ok}\n}";
    const S1 = `subscription OnAuditEvent { auditEvent { id } }`;
    fetch("/graphql", { body: JSON.stringify({ operationName: "ExportAllInvoices" }) });

    function AdminPanel({ user, features }) {
      const len = features.length;
      const mapped = features.map((x) => x);
      if (isAdmin(user) || hasRole(user, "owner") || canEdit(user)
          || user.role === "superadmin"
          || featureFlags.adminImpersonation
          || useFeatureFlag("beta_billing_override")) {
        return renderAdmin(len, mapped);
      }
      return null;
    }
    """
    meta = parse_spa_metadata(js, "https://app.example.test/static/app.js")
    gql_ops = {(op["type"], op["name"]) for op in meta["graphql_operations"]}
    assert ("query", "GetBillingAccount") in gql_ops
    assert ("mutation", "PromoteAdmin") not in gql_ops
    assert ("mutation", "PromoteMemberToAdmin") in gql_ops
    assert ("subscription", "OnAuditEvent") in gql_ops
    assert ("operation", "ExportAllInvoices") in gql_ops
    assert not any(op["name"] in {"selector", "observer"} for op in meta["graphql_operations"])

    role_names = {(r["kind"], r["name"]) for r in meta["role_checks"]}
    assert ("role_check", "isAdmin") in role_names
    assert ("role_check", "hasRole") in role_names
    assert ("role_check", "canEdit") in role_names
    assert ("role_check", "role==superadmin") in role_names
    assert ("feature_flag", "adminImpersonation") in role_names
    assert ("feature_flag", "beta_billing_override") in role_names
    assert ("feature_flag", "length") not in role_names
    assert ("feature_flag", "map") not in role_names

    hints = meta["surface_hints"]
    assert any(h["kind"] == "graphql_operation" and h["name"] == "PromoteMemberToAdmin"
               and h["priority"] == "high" and h["vuln_class"] == "access_control"
               for h in hints)
    assert any(h["kind"] == "role_check" and h["name"] == "isAdmin"
               and h["vuln_class"] == "access_control" and h["priority"] == "high"
               for h in hints)


def test_classify_client_tokens_distinguishes_public_vs_privileged_with_zero_secret_leak():
    secrets = {
        "aws_akia": "AK" + "IAIOSFODNN7EXAMPLE",
        "aws_asia": "AS" + "IAIOSFODNN7EXAMPL2",
        "stripe_sk": "sk_" + "live_" + "51TestSecretStripeValue12345678",
        "stripe_rk": "rk_" + "live_" + "51RestrictedStripeVal98765432",
        "ghp": "gh" + "p_" + "ABCDEF1234567890abcdef1234567890ABCD",
        "gh_pat": "github_" + "pat_" + "11ABCDEFG0123456789_ZYXWVUTSRQPONMLKJIHGFEDCBA",
        "pem_body": "MIIEowIBAAKCAQEAtotallyFakePrivateKeyMaterialXYZ",
        "slack": "xox" + "b-" + "123456789012-1234567890123-AbCdEfGhIjKlMnOpQrStUvWx",
        "llm": "sk-" + "proj-" + "OpenAISecretTokenValue1234567890abcdef",
        "mapbox_sk": "sk." + "eyJ1IjoiYWRtaW4iLCJhIjoiY2xrIn0.SecretMapboxSig12345",
        "db_pass": "ProdDbSecretPass98765",
    }
    publics = {
        "stripe_pk_live": "pk_" + "live_" + "51PublicStripePublishableKey12345",
        "stripe_pk_test": "pk_" + "test_" + "51TestStripePublishableKey67890",
        "gmaps": "AI" + "zaSyDummyGoogleMapsPublicKey1234567890",
        "firebase": "AI" + "zaSyDummyFirebasePublicWebKey987654321",
        "sentry_key": "0123456789abcdef0123456789abcdef",
        "mapbox_pk": "pk." + "eyJ1IjoicHVibGljIiwiYSI6ImNsayJ9.PublicMapboxSig12345",
    }
    pem_hdr = "-----BEGIN " + "RSA PRIVATE KEY-----"
    pem_ftr = "-----END " + "RSA PRIVATE KEY-----"
    pem_block = f"{pem_hdr}\n{secrets['pem_body']}\n{pem_ftr}"
    bundle = f"""
    const stripePub = "{publics['stripe_pk_live']}";
    const stripeTestPub = "{publics['stripe_pk_test']}";
    const mapsScript = "https://maps.googleapis.com/maps/api/js?key={publics['gmaps']}";
    const firebaseConfig = {{ apiKey: "{publics['firebase']}", authDomain: "app.firebaseapp.com" }};
    const sentryDsn = "https://{publics['sentry_key']}@o12345.ingest.sentry.io/67890";
    const mapboxPub = "{publics['mapbox_pk']}";
    const pubKeyPem = "-----BEGIN PUBLIC KEY-----\\nMIIBIjANBgkqhkiG9w0BAQEF\\n-----END PUBLIC KEY-----";

    const leakedAws = "{secrets['aws_akia']}";
    const leakedSts = "{secrets['aws_asia']}";
    const leakedStripe = "{secrets['stripe_sk']}";
    const leakedStripeRk = "{secrets['stripe_rk']}";
    const leakedGhp = "{secrets['ghp']}";
    const leakedPat = "{secrets['gh_pat']}";
    const leakedPem = `{pem_block}`;
    const leakedSlack = "{secrets['slack']}";
    const leakedLlm = "{secrets['llm']}";
    const leakedMapbox = "{secrets['mapbox_sk']}";
    const leakedDb = "postgres://appuser:{secrets['db_pass']}@db.internal:5432/prod";
    """

    tokens = classify_client_tokens(bundle)
    assert tokens == classify_client_tokens(bundle)  # deterministic

    by_type = {}
    for item in tokens:
        by_type.setdefault(item["token_type"], []).append(item)

    # Public client config -> reportable is False
    for pub_type in (
        "stripe_publishable_key",
        "google_maps_public_key",
        "firebase_public_api_key",
        "public_sentry_dsn",
        "mapbox_public_token",
    ):
        assert pub_type in by_type, f"missing {pub_type}"
        for entry in by_type[pub_type]:
            assert entry["classification"] == "public_client_config"
            assert entry["reportable"] is False
            assert "..." in entry["redacted_preview"]
            assert len(entry["sha256_prefix"]) == 12
            assert entry["length"] > 0

    assert len(by_type["stripe_publishable_key"]) == 2

    # Privileged secrets -> reportable is True
    for priv_type in (
        "aws_access_key_id",
        "stripe_secret_key",
        "stripe_restricted_key",
        "github_token",
        "pem_private_key",
        "slack_token",
        "api_secret_key",
        "mapbox_secret_token",
        "database_uri_credential",
    ):
        assert priv_type in by_type, f"missing {priv_type}"
        for entry in by_type[priv_type]:
            assert entry["classification"] == "privileged_secret"
            assert entry["reportable"] is True
            assert "..." in entry["redacted_preview"]
            assert len(entry["sha256_prefix"]) == 12
            assert entry["length"] > 0

    # CRITICAL HYGIENE: NO raw secret or raw token string anywhere in outputs!
    outputs_to_check = [
        tokens,
        parse_spa_metadata(bundle, "https://app.example.test/app.js"),
        parse_js("https://app.example.test/app.js", bundle),
        parse_response(
            "https://app.example.test/app.js",
            200,
            {"Content-Type": "application/javascript"},
            bundle,
        ),
    ]
    for out in outputs_to_check:
        dumped = json.dumps(out)
        for name, val in {**secrets, **publics}.items():
            assert val not in dumped, f"raw token {name} leaked in output"
        assert pem_hdr not in dumped


def test_parse_response_and_surface_graph_integration():
    html = """<!doctype html><html><head>
      <script src="/_next/static/chunks/app-123.js"></script>
      <script src="/_next/static/b42/_buildManifest.js"></script>
      <script id="__NEXT_DATA__" type="application/json">
        {"props":{"pageProps":{}},"page":"/account/[id]","query":{"id":"1"},"buildId":"b42","gssp":true}
      </script>
    </head><body>
      <script>
        window.addEventListener("message", (e) => { eval(e.data); });
        const pk = "pk_live_51PublicKeyForClient123456789";
      </script>
    </body></html>"""
    inv = parse_response(
        "https://portal.example.test/account/1",
        200,
        {"Content-Type": "text/html; charset=utf-8"},
        html,
    )
    assert inv["document"] == "html"
    assert inv["recognized"] is True
    assert inv["spa_metadata"]["framework"] == "nextjs"
    assert any(h["kind"] == "postmessage_listener" for h in inv["surface_hints"])
    assert len(inv["client_tokens"]) == 1
    assert inv["client_tokens"][0]["classification"] == "public_client_config"
    assert inv["client_tokens"][0]["reportable"] is False

    graph = SurfaceGraph().merge_inventory(inv).to_dict()
    assert "GET portal.example.test/account/{id}" in graph["endpoint_rows"]
    assert "GET portal.example.test/_next/data/b42/account/{id}.json" in graph["endpoint_rows"]


def test_redos_resistance_and_output_bounds():
    # Adversarial inputs that would hang catastrophic-backtracking regexes.
    adversarial = (
        '<script id="__NEXT_DATA__" ' + 'x="1" ' * 400
        + 'href="' + ('/a' * 2000)
        + 'import(/* ' + ('*' * 0) + ('a' * 2000) + ' */ "'
        + '-----BEGIN ' + ('A ' * 1000)
        + 'query ' + ('a' * 5000)
        + 'window.addEventListener("message", ' + ('(' * 2000)
        + 'https://' + ('a' * 5000)
    )
    start = time.monotonic()
    meta = parse_spa_metadata(adversarial, "https://example.test/")
    tokens = classify_client_tokens(adversarial)
    elapsed = time.monotonic() - start
    assert elapsed < 0.5
    assert isinstance(meta["surface_hints"], list)
    assert tokens == []

    # Scale/bound check on massive bundle with hundreds of routes/chunks/listeners/tokens.
    stripe_pfx = "sk_" + "live_" + "51SecretKeyValue"
    lines = []
    for i in range(250):
        lines.append(f'fetch("/api/v1/resource_{i}");')
        lines.append(f'"/_next/static/chunks/chunk_{i}_abcdef.js";')
        lines.append(f'"/routes/item_{i}/[id_{i}]";')
        lines.append(f'window.addEventListener("message", (e) => {{ x{i} = e.data; }});')
        lines.append(f'const q{i} = "query OpName{i}($id: ID!) {{ node(id: $id) {{ id }} }}";')
        lines.append(f'if (isAdmin_{i}) {{}}')
        lines.append(f'const s{i} = "{stripe_pfx}{i:04d}ABCDEF1234";')
    huge_js = "\n".join(lines)

    start = time.monotonic()
    inv = parse_js("https://scale.example.test/app.js", huge_js)
    elapsed = time.monotonic() - start
    assert elapsed < 1.0
    assert len(inv["endpoints"]) <= MAX_ENDPOINTS
    assert len(inv["spa_metadata"]["routes"]) <= MAX_SPA_ROUTES
    assert len(inv["spa_metadata"]["chunks"]) <= MAX_SPA_CHUNKS
    assert len(inv["spa_metadata"]["postmessage_listeners"]) <= MAX_POSTMESSAGE_LISTENERS
    assert len(inv["spa_metadata"]["graphql_operations"]) <= MAX_GRAPHQL_OPS
    assert len(inv["spa_metadata"]["role_checks"]) <= MAX_ROLE_FLAGS
    assert len(inv["surface_hints"]) <= MAX_SURFACE_HINTS
    assert len(inv["client_tokens"]) <= MAX_CLIENT_TOKENS
    assert stripe_pfx not in json.dumps(inv)


def test_edge_cases_invalid_next_data_userinfo_and_status_filtering():
    broken_html = '<html><script id="__NEXT_DATA__" type="application/json">{broken</script></html>'
    meta_broken = parse_spa_metadata(broken_html, "https://example.test/")
    assert meta_broken["next_data"] is None

    # Empty base_url resolves relative chunks deterministically without error,
    # and Next-Action hex headers populate server_actions.
    action_id = "0123456789abcdef0123456789abcdef01234567"
    js_action = (
        f'fetch("/", {{ headers: {{ "Next-Action": "{action_id}" }} }});'
        'const chunk = "static/chunks/app/admin/page-123.js";'
    )
    meta_empty_base = parse_spa_metadata(js_action, "")
    assert action_id in meta_empty_base["server_actions"]
    assert "/_next/static/chunks/app/admin/page-123.js" in meta_empty_base["chunks"]

    # URL userinfo credentials in JS/HTML must never leak into hosts/endpoints.
    query_secret = "sk_" + "live_" + "51QuerySecret12345678"
    url_cred_js = (
        f'const u = "https://svcuser:TopSecretUrlPass123@internal.example.test'
        f'/v1/sync?api_key={query_secret}";'
    )
    inv = parse_js("https://app.example.test/app.js", url_cred_js)
    dumped = json.dumps(inv)
    assert "TopSecretUrlPass123" not in dumped
    assert "svcuser" not in dumped
    assert query_secret not in dumped
    assert "internal.example.test" in inv["hosts"]

    # Non-2xx responses must not emit SPA endpoints.
    blocked = parse_response(
        "https://portal.example.test/admin",
        403,
        {"Content-Type": "text/html"},
        '<script id="__NEXT_DATA__">{"page":"/admin/[id]","buildId":"b1"}</script>',
    )
    assert blocked["endpoints"] == []
    assert blocked["recognized"] is False
