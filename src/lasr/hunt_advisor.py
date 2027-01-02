"""Closed-loop tactical assessment planner over LASR EventStore telemetry.

Pure Python standard-library, 100% offline advisor that fuses every
signal already recorded in a LASR run:
- ``HarnessAdapter.status`` & ``session_health``
- ``HarnessAdapter.sitemap`` (in-scope endpoints, params, methods, untested authz)
- ``component_matcher.match_run_components`` (fingerprinted tech & offline CVEs)
- ``EventStore`` artifacts (HTTP headers/bodies, JS inventories, schema audits,
  binary artifacts, BLE GATT frames, WAF/rate-limit signals)
- ``lead_correlator.correlate_store_run`` (multi-signal correlation chains)
- ``frontier.rank_expansions`` (per-identity blind-spot frontier)
- ``PackLibrary`` (bundled knowledge/skill items) & ``SkillRegistry``
- ``LessonStore`` (cross-hunt lessons)

Outputs a deterministic, secret-redacted plan containing:
1. ``detected_stack`` & ``surface_profile``
2. ``utilization_scorecard`` (applicable vs exercised audit lanes & missed tools)
3. ``matched_playbooks`` (top relevant items from bundled packs +
   exact ``research_knowledge(item_id=...)`` calls and focused excerpts)
4. ``matched_skills`` & ``matched_lessons``
5. ``next_actions`` (prioritized, ready-to-execute LASR tool calls pre-filled
   with discovered in-scope URLs, parameters, and active session IDs)
6. ``recommended_intents`` (knowledge-enriched intent blueprints consumable
   by ``add_intents_batch(from_plan_next=True)``)
"""
from __future__ import annotations

import json
import re
from typing import Any, Mapping, Sequence
from urllib.parse import urlsplit

from .packs import PackError, PackLibrary, get_default_pack_library
from .secret_hygiene import redact_value

_PRIORITY_RANK: dict[str, int] = {
    "critical": 0,
    "high": 1,
    "medium": 2,
    "low": 3,
    "info": 4,
}

_MUTATING_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})

_OBJECT_ID_PATH_RE = re.compile(
    r"/(?:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|"
    r"\{[^/}]+\}|:[a-zA-Z_][a-zA-Z0-9_]*|\d{1,12})(?:/|$)",
    re.IGNORECASE,
)
_AUTH_PATH_RE = re.compile(
    r"/(?:oauth|oidc|openid|auth|sso|authorize|callback|token|login|realms|saml)(?:/|$)",
    re.IGNORECASE,
)
_GRAPHQL_PATH_RE = re.compile(r"/(?:graphql|gql|api/graphql)(?:/|$)", re.IGNORECASE)
_WORKFLOW_PATH_RE = re.compile(
    r"/(?:checkout|orders?|cart|payments?|pay|refunds?|transfers?|withdraw|"
    r"payouts?|redeem|coupons?|vouchers?|promos?|credits?|quota|balance|"
    r"wallet|billing|subscriptions?|invite|approve|confirm|claim)(?:/|$)",
    re.IGNORECASE,
)
_UPLOAD_PATH_RE = re.compile(
    r"/(?:uploads?|files?|attachments?|avatars?|media|imports?|documents?)(?:/|$)",
    re.IGNORECASE,
)
_RESET_REDIRECT_RE = re.compile(
    r"/(?:reset[-_]?password|forgot[-_]?password|magic[-_]?link|invit(?:e|ations?)|"
    r"redirect|sso|logout|callback)(?:/|$)",
    re.IGNORECASE,
)
_URL_FETCH_PARAM_RE = re.compile(
    r"\b(?:url|uri|webhook|callback|fetch|import|proxy|preview|feed|endpoint|dest|target)\b",
    re.IGNORECASE,
)
_SECOND_ORDER_PATH_RE = re.compile(
    r"/(?:profile|bio|comments?|notes?|tickets?|messages?|settings|account|webhooks?)(?:/|$)",
    re.IGNORECASE,
)
_WS_PATH_RE = re.compile(r"/(?:ws|wss|websocket|socket\.io|cable)(?:/|$)", re.IGNORECASE)

_STACK_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("nextjs", re.compile(r"/_next/|x-nextjs|next-action|createServerReference|\bnext\.?js\b", re.I)),
    ("graphql", re.compile(r"/graphql\b|__schema|__typename|\bgraphql\b", re.I)),
    ("oauth_oidc", re.compile(r"/oauth|/oidc|/authorize|/\.well-known/openid|code_challenge|redirect_uri", re.I)),
    ("jwt", re.compile(r"\bjwt\b|eyJ[A-Za-z0-9_-]{10,}\.eyJ|jwks\.json", re.I)),
    ("keycloak", re.compile(r"/realms/|keycloak|kc_restart|auth_session_id", re.I)),
    ("whmcs", re.compile(r"whmcs|clientarea\.php|dologin\.php|cart\.php", re.I)),
    ("sfcc", re.compile(r"/on/demandware\.store/|dwac_|dwsid|sfcc|demandware", re.I)),
    ("wordpress", re.compile(r"/wp-json/|/wp-content/|/wp-admin/|xmlrpc\.php|\bwordpress\b", re.I)),
    ("spring", re.compile(r"/actuator|jsessionid|whitelabel error page|\bspring\b", re.I)),
    ("django", re.compile(r"csrftoken|django|__debug__", re.I)),
    ("express", re.compile(r"x-powered-by:\s*express|connect\.sid|\bexpress\b", re.I)),
    ("laravel", re.compile(r"laravel_session|xsrf-token|\blaravel\b", re.I)),
    ("rails", re.compile(r"_rails_|actiondispatch|authenticity_token", re.I)),
    ("cloudflare", re.compile(r"cf-ray|cf-cache-status|__cf_bm|cloudflare", re.I)),
    ("nginx", re.compile(r"\bnginx\b", re.I)),
    ("react", re.compile(r"__react|react-dom|reactroot|data-reactroot", re.I)),
    ("websocket", re.compile(r"\bws://|\bwss://|/socket\.io|upgrade:\s*websocket", re.I)),
    ("ble_gatt", re.compile(r"\bble://|\bble:[0-9a-f:]{4,}|\bgatt\b", re.I)),
    ("firmware_binary", re.compile(r"elf binary|squashfs|u-boot|lzma|firmware|bootloader", re.I)),
)

_LANE_TO_PACK_QUERY: dict[str, str] = {
    "cross_actor_read_replay": "IDOR BOLA broken object level authorization multi tenant",
    "cross_actor_write_restore": "IDOR write authorization object ownership state modification",
    "auth_hygiene": "OAuth OIDC PKCE JWT SAML redirect_uri authentication",
    "graphql_hygiene": "GraphQL introspection batching authorization mutation",
    "cache_isolation": "web cache poisoning deception Vary unkeyed header",
    "csrf_compliance": "CSRF SameSite anti-CSRF origin validation",
    "cspt_compliance": "CSPT client side path traversal dynamic fetch",
    "workflow_invariants": "business logic workflow state skip payment coupon",
    "concurrency_idempotency": "race condition TOCTOU single packet idempotency",
    "upload_isolation": "file upload content disposition SVG origin isolation",
    "redirect_host_hygiene": "host header password reset open redirect allowlist",
    "second_order_markers": "second order stored XSS marker propagation",
    "egress_ssrf_boundary": "SSRF metadata IMDS egress DNS pinning webhook",
    "js_audit": "JavaScript bundle sourcemap postMessage prototype pollution DOM sink",
    "web_hygiene": "HTTP security headers CSP framing HSTS CORS",
    "schema_audit": "OpenAPI Swagger shadow endpoint undocumented API",
    "component_cve": "component fingerprinting CVE advisory verification",
    "websocket_audit": "WebSocket CSWSH origin check message authorization",
    "binary_artifact_audit": "firmware ELF binary reverse engineering strings secrets",
    "ble_gatt_audit": "BLE GATT Bluetooth characteristic IoT embedded",
}

_STACK_TO_PACK_QUERY: dict[str, str] = {
    "nextjs": "Next.js RSC server actions middleware authorization",
    "graphql": "graphql",
    "oauth_oidc": "OAuth OIDC PKCE state redirect_uri",
    "jwt": "JWT JWK kid alg signature verification",
    "keycloak": "Keycloak OIDC OAuth realm token SSO",
    "whmcs": "WHMCS billing session CSRF authorization",
    "sfcc": "SFCC Demandware Commerce Cloud e-commerce",
    "wordpress": "WordPress REST API xmlrpc nonce authorization",
    "spring": "Spring Boot actuator SpEL authorization",
    "django": "Django CSRF template ORM authorization",
    "laravel": "Laravel session serialization CSRF",
    "ble_gatt": "BLE GATT Bluetooth IoT hardware",
    "firmware_binary": "firmware ELF squashfs OTA bootloader embedded",
}


class HuntAdvisorError(ValueError):
    """Error during offline hunt plan synthesis."""


def _endpoint_url(host: str, path: str, default_scheme: str = "https") -> str:
    clean_host = str(host or "").strip()
    clean_path = "/" + str(path or "/").lstrip("/")
    if not clean_host:
        return clean_path
    if "://" in clean_host:
        return clean_host.rstrip("/") + clean_path
    if clean_host.startswith("ble:"):
        return f"ble://{clean_host[4:]}{clean_path}"
    scheme = "http" if clean_host.startswith(("127.0.0.1", "localhost", "[::1]")) else default_scheme
    return f"{scheme}://{clean_host}{clean_path}"


def _extract_exercised_tools(store: Any, run_id: str) -> tuple[set[str], dict[str, Any]]:
    """Inspect EventStore evidence records to see which tools and signals ran."""
    exercised: set[str] = set()
    telemetry: dict[str, Any] = {
        "js_findings": [],
        "js_next_actions": 0,
        "js_graphql_ops": [],
        "js_cspt_paths": [],
        "cache_urls": [],
        "waf_blocked_urls": [],
        "tls_impersonate_used": False,
        "binary_artifacts": [],
        "ble_devices": [],
        "csrf_checked": False,
        "cspt_checked": False,
        "upload_hygiene_checked": False,
        "redirect_hygiene_checked": False,
        "headers_hygiene_checked": False,
        "raw_stack_blobs": [],
        "arsenal_tools": [],
    }

    tool_map = {
        "harness_http_observation": "observe_http",
        "harness_js_analysis": "analyze_js",
        "harness_js_audit": "analyze_js",
        "harness_js_sourcemap_recovery": "analyze_js",
        "harness_schema_audit": "audit_schema",
        "harness_web_hygiene": "audit_web_hygiene",
        "harness_compliance_audit": "audit_compliance",
        "harness_auth_audit": "auth_audit",
        "harness_graphql_audit": "audit_graphql",
        "harness_cache_audit": "audit_cache",
        "harness_replay_matrix": "replay_matrix",
        "harness_write_restore": "verify_write_restore",
        "harness_concurrency_check": "race_check",
        "harness_race_check": "race_check",
        "harness_workflow_check": "verify_workflow",
        "harness_workflow_verifier": "verify_workflow",
        "harness_probe_recipe": "run_probe_recipe",
        "harness_browser_observation": "observe_browser",
        "harness_ws_observation": "observe_websocket",
        "harness_websocket_observation": "observe_websocket",
        "harness_ble_observation": "observe_ble",
        "harness_artifact_ingest": "ingest_artifacts",
        "harness_binary_artifact": "ingest_artifacts",
        "harness_source_audit": "analyze_source",
        "harness_marker_scan": "track_marker",
        "harness_component_match": "match_components",
    }

    for ev in store.events_by_type("harness.evidence_recorded"):
        pl = ev.payload or {}
        if pl.get("run_id") != run_id:
            continue
        src = str(pl.get("source") or "")
        tool = str(pl.get("tool") or "")
        if tool in tool_map:
            exercised.add(tool_map[tool])
        elif tool.startswith("harness_compliance_"):
            exercised.add("audit_compliance")
            sub_mode = tool.split("harness_compliance_", 1)[1].lower()
            if sub_mode == "csrf":
                telemetry["csrf_checked"] = True
            elif sub_mode == "cspt":
                telemetry["cspt_checked"] = True
        elif tool.startswith("harness_hygiene_"):
            exercised.add("audit_web_hygiene")
            sub_mode = tool.split("harness_hygiene_", 1)[1].lower()
            if sub_mode == "upload_isolation":
                telemetry["upload_hygiene_checked"] = True
            elif sub_mode == "redirect_host":
                telemetry["redirect_hygiene_checked"] = True
            elif sub_mode == "headers":
                telemetry["headers_hygiene_checked"] = True
        elif tool.startswith("harness_exploit_"):
            exercised.add("exploit_verify")
        if src == "binary_artifact":
            exercised.add("ingest_artifacts")
        elif src == "ble_observation":
            exercised.add("observe_ble")
        elif src == "http_observation" and not tool:
            exercised.add("observe_http")

        raw_ref = str(pl.get("evidence_ref") or pl.get("sha256") or "")
        sha = raw_ref.split(":", 1)[1] if ":" in raw_ref else raw_ref
        ev_ref = f"sha256:{sha}" if sha else ""
        raw = store.get_evidence(sha) if sha and hasattr(store, "get_evidence") else None
        doc: dict[str, Any] = {}
        if raw:
            try:
                parsed = json.loads(raw.decode("utf-8", "replace"))
                if isinstance(parsed, dict):
                    doc = (
                        parsed["result"]
                        if isinstance(parsed.get("result"), dict)
                        else parsed
                    )
            except (ValueError, TypeError):
                doc = {}

        if tool in {"", "harness_http_observation"} and src == "http_observation":
            req_url = str(doc.get("request_url") or doc.get("url") or pl.get("url") or "")
            if doc.get("tls_impersonate"):
                telemetry["tls_impersonate_used"] = True
            if doc.get("waf_blocked"):
                if req_url and req_url not in telemetry["waf_blocked_urls"]:
                    telemetry["waf_blocked_urls"].append(req_url)
            resp_hdrs = doc.get("response_headers") or {}
            if isinstance(resp_hdrs, Mapping):
                hdr_blob = " ".join(f"{k}: {v}" for k, v in resp_hdrs.items())
                telemetry["raw_stack_blobs"].append(hdr_blob[:600])
                lower_hdrs = {str(k).lower(): str(v) for k, v in resp_hdrs.items()}
                if any(
                    k in lower_hdrs
                    for k in ("x-cache", "cf-cache-status", "x-varnish", "surrogate-control", "age")
                ) or "public" in lower_hdrs.get("cache-control", "").lower():
                    if req_url and req_url not in telemetry["cache_urls"]:
                        telemetry["cache_urls"].append(req_url)
            body_preview = str(doc.get("body") or "")[:600]
            if body_preview:
                telemetry["raw_stack_blobs"].append(body_preview)
        elif tool in {"harness_js_analysis", "harness_js_audit"}:
            inventory = doc.get("inventory")
            inv = inventory if isinstance(inventory, Mapping) else {}
            telemetry["js_next_actions"] += len(inv.get("next_actions") or ())
            for op in (inv.get("graphql_ops") or ())[:20]:
                if str(op) not in telemetry["js_graphql_ops"]:
                    telemetry["js_graphql_ops"].append(str(op))
            for jf in (doc.get("findings") or ())[:40]:
                if not isinstance(jf, Mapping) or jf.get("vendor_library"):
                    continue
                telemetry["js_findings"].append(dict(jf))
                if str(jf.get("check") or "") == "dynamic_fetch_path_template":
                    src_url = str(doc.get("url") or jf.get("source") or "")
                    if src_url and src_url not in telemetry["js_cspt_paths"]:
                        telemetry["js_cspt_paths"].append(src_url)
            telemetry["raw_stack_blobs"].append(json.dumps(inv, default=str)[:800])
        elif src == "binary_artifact" or tool == "harness_artifact_ingest":
            telemetry["binary_artifacts"].append({
                "filename": pl.get("filename") or doc.get("filename"),
                "magic_type": pl.get("magic_type") or doc.get("magic_type"),
                "size_bytes": pl.get("size_bytes") or doc.get("size_bytes"),
                "entropy": pl.get("entropy") or doc.get("entropy"),
                "evidence_ref": ev_ref,
            })
            telemetry["raw_stack_blobs"].append(
                f"{pl.get('magic_type') or doc.get('magic_type') or ''} {pl.get('filename') or doc.get('filename') or ''}"
            )
        elif src == "ble_observation" or tool == "harness_ble_observation":
            dev = str(pl.get("device_address") or doc.get("device_address") or "")
            if dev and dev not in telemetry["ble_devices"]:
                telemetry["ble_devices"].append(dev)
            telemetry["raw_stack_blobs"].append(f"ble://{dev} gatt")

    # Also detect marker/component/diff/OOB events if recorded in ledger
    for ev_type, tool_name in (
        ("harness.marker_issued", "track_marker"),
        ("harness.oob_issued", "oob_issue"),
    ):
        for ev in store.events_by_type(ev_type):
            if (ev.payload or {}).get("run_id") == run_id:
                exercised.add(tool_name)
                break

    # Offline payload/knowledge arsenal usage (payload_lookup, compose_payload,
    # exploit_payloads, research_knowledge) recorded by the MCP server.
    for ev in store.events_by_type("hunt.arsenal_used"):
        pl = ev.payload or {}
        if pl.get("run_id") != run_id:
            continue
        tool = str(pl.get("tool") or "")
        if tool:
            exercised.add(tool)
            if tool not in telemetry["arsenal_tools"]:
                telemetry["arsenal_tools"].append(tool)

    return exercised, telemetry


def _scope_subdomain_gaps(
    store: Any, run_id: str, scope: Sequence[str],
) -> list[dict[str, Any]]:
    """Find browser-observed subdomains of scope hosts that the frozen scope misses.

    Example: scope has ``www.example.com`` while the page's own API calls hit
    ``core.www.example.com``. The run then cannot call that API via
    observe_http (outside frozen scope). Reported as advice only (the scope is
    immutable): recreate the run with ``--allow-subdomains`` or add the host.
    """
    try:
        from .harness import _parse_scope_entry
        from .harness_observation import _host_port
        from .roe import _host_matches
    except Exception:
        return []
    patterns: list[str] = []
    exact_bases: list[str] = []
    for raw in scope:
        entry = _parse_scope_entry(str(raw))
        if entry["kind"] != "host" or not entry["host"]:
            continue
        host, _port = _host_port(entry["host"])
        host = host.strip().lower().rstrip(".")
        if not host:
            continue
        patterns.append(host)
        if not host.startswith("*.") and "." in host:
            exact_bases.append(host)
    if not exact_bases:
        return []
    observed: set[str] = set()
    for ev in store.events_by_type("browser.network"):
        pl = ev.payload or {}
        if pl.get("run_id") != run_id:
            continue
        for rec in pl.get("records") or ():
            if not isinstance(rec, Mapping):
                continue
            url = str(rec.get("url") or "")
            if "://" not in url:
                continue
            try:
                host = (urlsplit(url).hostname or "").lower().rstrip(".")
            except Exception:
                continue
            if host:
                observed.add(host)
    gaps: dict[str, list[str]] = {}
    for host in sorted(observed):
        if any(_host_matches(host, pat) for pat in patterns):
            continue
        for base in exact_bases:
            if host.endswith("." + base):
                gaps.setdefault(base, []).append(host)
                break
    return [
        {
            "scope_host": base,
            "observed_hosts": hosts,
            "hint": (
                f"browser traffic went to {', '.join(hosts[:3])} while the frozen "
                f"scope only covers {base}. The scope is immutable: for the next "
                f"run pass --allow-subdomains (MCP/CLI) or add the host explicitly "
                f"so observe_http can call it directly."),
        }
        for base, hosts in gaps.items()
    ]


def _detect_stack(
    *,
    target: str,
    scope: Sequence[str],
    endpoints: Sequence[Mapping[str, Any]],
    components: Sequence[Mapping[str, Any]],
    telemetry: Mapping[str, Any],
) -> list[str]:
    stack: list[str] = []

    def _add(name: str) -> None:
        clean = str(name or "").strip().lower()
        if clean and clean not in stack:
            stack.append(clean)

    for comp in components:
        if isinstance(comp, Mapping) and comp.get("name"):
            _add(str(comp["name"]))

    corpus_parts: list[str] = [str(target or ""), " ".join(str(s) for s in scope)]
    for ep in endpoints[:120]:
        corpus_parts.append(f"{ep.get('host', '')}{ep.get('path', '')}")
    corpus_parts.extend(str(b) for b in (telemetry.get("raw_stack_blobs") or ())[:40])
    corpus = "\n".join(corpus_parts)

    for label, pattern in _STACK_PATTERNS:
        if pattern.search(corpus):
            _add(label)

    if telemetry.get("js_next_actions"):
        _add("nextjs")
    if telemetry.get("js_graphql_ops"):
        _add("graphql")
    if telemetry.get("binary_artifacts"):
        _add("firmware_binary")
    if telemetry.get("ble_devices") or any(str(s).lower().startswith("ble:") for s in scope):
        _add("ble_gatt")

    return stack


def _upgrade_to_typed_pack_results(
    by_id: dict[str, dict[str, Any]], queries: list[tuple[str, str]],
) -> None:
    """Route exact typed reads only for sources already selected lexically."""
    from .pack_graph import PackGraph, PackGraphError
    try:
        graph = PackGraph.load()
    except PackGraphError:
        return
    for reason, query in queries:
        try:
            hits = graph.search_domain_entries(query, limit=3)
        except PackGraphError:
            continue
        for hit in hits:
            old = by_id.get(hit["source_item_id"])
            if old is None:
                # Use the actual lexical match score from the graph, not an
                # invented zero score or a preference for this source type.
                old = {
                    "item_id": hit["id"], "id": hit["id"],
                    "score": hit["match_score"],
                    "matched_reasons": [reason], "query_used": query,
                    "title": hit["title"], "domain": hit["domain"],
                    "read_call": {"tool": "research_knowledge", "arguments": {}},
                }
                by_id[hit["source_item_id"]] = old
            elif old.get("kind") == "typed.entry":
                continue
            if reason not in old.get("matched_reasons", []):
                old.setdefault("matched_reasons", []).append(reason)
            old["id"] = hit["id"]
            old["kind"] = "typed.entry"
            old["typed_entry"] = hit["entry"]
            old["source_item_id"] = hit["source_item_id"]
            old["source_sha256"] = hit["source_sha256"]
            old["title"] = hit["title"]
            old["read_call"]["arguments"].update({
                "item_id": hit["id"], "operation": "domain_entry",
                "include_neighbors": False,
            })


def _match_packs_for_plan(
    *,
    stack: Sequence[str],
    missed_lanes: Sequence[str],
    correlations: Sequence[Mapping[str, Any]],
    pack_library: PackLibrary | None,
    max_packs: int,
    include_excerpts: bool,
) -> list[dict[str, Any]]:
    try:
        lib = pack_library or get_default_pack_library()
    except PackError:
        return []

    queries: list[tuple[str, str]] = []
    for lane in missed_lanes[:6]:
        q = _LANE_TO_PACK_QUERY.get(lane)
        if q:
            queries.append((f"missed_lane:{lane}", q))
    for tech in stack[:6]:
        q = _STACK_TO_PACK_QUERY.get(tech)
        if q:
            queries.append((f"detected_stack:{tech}", q))
        elif len(tech) >= 3:
            queries.append((f"detected_stack:{tech}", f"{tech} security audit authorization"))
    for corr in correlations[:4]:
        title = str(corr.get("title") or "").strip()
        rid = str(corr.get("rule_id") or "correlation")
        if title:
            queries.append((f"correlation:{rid}", title))

    if not queries:
        queries.append(("baseline", "API authorization authentication OWASP verification"))

    by_id: dict[str, dict[str, Any]] = {}
    for reason, q in queries[:10]:
        try:
            hits = lib.search(q, limit=3)
        except PackError:
            continue
        for hit in hits:
            hid = str(hit.get("id") or "")
            if not hid:
                continue
            existing = by_id.get(hid)
            if existing is None:
                by_id[hid] = {
                    "item_id": hid,
                    "pack": hit.get("pack"),
                    "kind": hit.get("kind"),
                    "title": hit.get("title"),
                    "domain": hit.get("domain"),
                    "score": float(hit.get("score") or 0.0),
                    "matched_reasons": [reason],
                    "query_used": q,
                    "snippet": hit.get("snippet"),
                    "read_call": {
                        "tool": "research_knowledge",
                        "arguments": {"item_id": hid},
                    },
                }
            else:
                if reason not in existing["matched_reasons"]:
                    existing["matched_reasons"].append(reason)
                existing["score"] = max(existing["score"], float(hit.get("score") or 0.0)) + 2.5

    # If a blob contains an exact typed node, expose its real read operation.
    _upgrade_to_typed_pack_results(by_id, queries)

    ranked = sorted(
        by_id.values(),
        key=lambda item: (-item["score"], str(item.get("pack") or ""), item["item_id"]),
    )

    # Diversity across packs in final plan recommendations
    cap = max(1, min(int(max_packs), 12))
    chosen: list[dict[str, Any]] = []
    overflow: list[dict[str, Any]] = []
    pack_counts: dict[str, int] = {}
    per_pack_limit = max(2, (cap + 1) // 2)
    for item in ranked:
        pid = str(item.get("pack") or "")
        if len(chosen) == 0 or pack_counts.get(pid, 0) < per_pack_limit:
            chosen.append(item)
            pack_counts[pid] = pack_counts.get(pid, 0) + 1
            if len(chosen) >= cap:
                break
        else:
            overflow.append(item)
    if len(chosen) < cap:
        chosen.extend(overflow[: cap - len(chosen)])

    if include_excerpts:
        for item in chosen[: min(3, len(chosen))]:
            if isinstance(item.get("typed_entry"), dict):
                entry = item["typed_entry"]
                text = "\n".join([
                    entry.get("title", ""), entry.get("description", ""),
                    entry.get("detail", ""),
                    *(entry.get("checks") or []),
                ])
                item["excerpt"] = text[:900]
                item["total_chars"] = len(text)
                continue
            try:
                doc = lib.read(
                    item["item_id"],
                    query=str(item.get("query_used") or ""),
                    max_chars=900,
                )
                item["excerpt"] = doc.get("content")
                item["total_chars"] = doc.get("total_chars")
            except PackError:
                pass
    for item in chosen:
        item.pop("query_used", None)
        item["score"] = round(float(item["score"]), 2)
    return chosen


def _match_skills_for_plan(stack: Sequence[str], missed_lanes: Sequence[str]) -> list[dict[str, Any]]:
    try:
        from .skills import SkillLibrary
        reg = SkillLibrary.load()
    except Exception:
        return []
    query_terms = set(
        re.findall(r"[a-z0-9]+", " ".join(list(stack) + list(missed_lanes)).lower())
    )
    scored: list[tuple[float, Any]] = []
    for name in reg.names():
        sk = reg.get(name)
        if sk is None:
            continue
        blob = " ".join((sk.name, sk.title, sk.description, " ".join(sk.classes))).lower()
        hits = sum(1 for t in query_terms if len(t) >= 3 and t in blob)
        if hits:
            scored.append((float(hits), sk))
    scored.sort(key=lambda pair: (-pair[0], pair[1].name))
    return [
        {
            "name": sk.name,
            "title": sk.title,
            "description": sk.description,
            "classes": list(sk.classes),
            "read_call": {"tool": "research_knowledge", "arguments": {"skill": sk.name}},
        }
        for _score, sk in scored[:4]
    ]


def synthesize_hunt_plan(
    store: Any,
    run_id: str,
    *,
    max_actions: int = 10,
    max_packs: int = 6,
    include_pack_excerpts: bool = True,
    pack_library: PackLibrary | None = None,
) -> dict[str, Any]:
    """Synthesize a closed-loop tactical assessment plan from all run EventStore data."""
    if not isinstance(run_id, str) or not run_id.strip():
        raise HuntAdvisorError("run_id must be a non-empty string")
    from .harness import HarnessAdapter, HarnessError
    from .lead_correlator import correlate_store_run

    adapter = HarnessAdapter(store)
    try:
        status_data = adapter.status(run_id, include_tactical_summary=False)
        sitemap_data = adapter.sitemap(run_id=run_id, limit=300)
        corr_data = correlate_store_run(store, run_id)
    except HarnessError as exc:
        raise HuntAdvisorError(str(exc)) from exc

    try:
        comp_data = adapter.match_components(run_id=run_id, allow_online=False)
    except Exception:
        comp_data = {"components": [], "vulnerabilities": []}

    target = str(status_data.get("target") or "")
    scope = list(status_data.get("scope") or ())
    endpoints = list(sitemap_data.get("endpoints") or ())
    components = list(comp_data.get("components") or ())
    component_vulns = list(comp_data.get("vulnerabilities") or ())
    session_health = list(status_data.get("session_health") or ())
    healthy_sessions = [
        str(s["session_id"]) for s in session_health
        if isinstance(s, Mapping) and s.get("session_id") and not s.get("expired")
    ]
    expired_sessions = [
        dict(s) for s in session_health
        if isinstance(s, Mapping) and s.get("expired")
    ]

    exercised_tools, telemetry = _extract_exercised_tools(store, run_id)
    if components:
        exercised_tools.add("match_components")
    scope_gaps = _scope_subdomain_gaps(store, run_id, scope)
    stack = _detect_stack(
        target=target,
        scope=scope,
        endpoints=endpoints,
        components=components,
        telemetry=telemetry,
    )

    is_ble_scope = any(str(s).lower().startswith("ble:") for s in scope)
    has_http_scope = any(not str(s).lower().startswith("ble:") for s in scope)
    default_scheme = "http" if target.startswith("http://") else "https"
    base_url = target if "://" in target else (f"{default_scheme}://{target}" if target and not target.startswith("ble:") else "")

    # Classify discovered endpoints by tactical role
    param_eps: list[dict[str, Any]] = []
    mutating_eps: list[dict[str, Any]] = []
    mutating_id_eps: list[dict[str, Any]] = []
    auth_eps: list[dict[str, Any]] = []
    graphql_eps: list[dict[str, Any]] = []
    workflow_eps: list[dict[str, Any]] = []
    upload_eps: list[dict[str, Any]] = []
    reset_eps: list[dict[str, Any]] = []
    url_fetch_eps: list[dict[str, Any]] = []
    second_order_eps: list[dict[str, Any]] = []
    ws_eps: list[dict[str, Any]] = []
    untested_authz_eps: list[dict[str, Any]] = []

    for ep in endpoints:
        if not isinstance(ep, Mapping):
            continue
        ep_dict = dict(ep)
        host = str(ep.get("host") or "")
        path = str(ep.get("path") or "/")
        method = str(ep.get("method") or "GET").upper()
        params = [str(p) for p in (ep.get("params") or ())]
        if host.startswith("ble:"):
            continue
        if not ep.get("authz_tested"):
            untested_authz_eps.append(ep_dict)
        if _OBJECT_ID_PATH_RE.search(path) or any(
            re.search(r"(?:^|_)id$|uuid|account|user|order|tenant|org", p, re.I)
            for p in params
        ):
            param_eps.append(ep_dict)
            if method in _MUTATING_METHODS:
                mutating_id_eps.append(ep_dict)
        if method in _MUTATING_METHODS:
            mutating_eps.append(ep_dict)
        if _AUTH_PATH_RE.search(path):
            auth_eps.append(ep_dict)
        if _GRAPHQL_PATH_RE.search(path):
            graphql_eps.append(ep_dict)
        if _WORKFLOW_PATH_RE.search(path):
            workflow_eps.append(ep_dict)
        if _UPLOAD_PATH_RE.search(path):
            upload_eps.append(ep_dict)
        if _RESET_REDIRECT_RE.search(path) or any(
            re.search(r"redirect|next|return|continue|goto", p, re.I) for p in params
        ):
            reset_eps.append(ep_dict)
        if _URL_FETCH_PARAM_RE.search(path) or any(_URL_FETCH_PARAM_RE.search(p) for p in params):
            url_fetch_eps.append(ep_dict)
        if _SECOND_ORDER_PATH_RE.search(path):
            second_order_eps.append(ep_dict)
        if _WS_PATH_RE.search(path):
            ws_eps.append(ep_dict)

    # Determine applicable vs exercised lanes for the Utilization Scorecard
    applicable_lanes: list[str] = []
    exercised_lanes: list[str] = []

    def _register_lane(lane_id: str, applicable: bool, exercised_cond: bool) -> None:
        if not applicable:
            return
        if lane_id not in applicable_lanes:
            applicable_lanes.append(lane_id)
        if exercised_cond and lane_id not in exercised_lanes:
            exercised_lanes.append(lane_id)

    _register_lane("js_audit", has_http_scope, "analyze_js" in exercised_tools)
    _register_lane("web_hygiene", has_http_scope, "audit_web_hygiene" in exercised_tools)
    _register_lane("component_cve", has_http_scope, bool(components) or "match_components" in exercised_tools)
    _register_lane("schema_audit", has_http_scope and len(endpoints) >= 2, "audit_schema" in exercised_tools)
    _register_lane(
        "cross_actor_read_replay",
        bool(param_eps or (untested_authz_eps and len(healthy_sessions) >= 1)),
        "replay_matrix" in exercised_tools,
    )
    _register_lane(
        "cross_actor_write_restore",
        bool(mutating_id_eps or (mutating_eps and len(healthy_sessions) >= 2)),
        "verify_write_restore" in exercised_tools,
    )
    _register_lane(
        "auth_hygiene",
        bool(auth_eps or "oauth_oidc" in stack or "jwt" in stack or "keycloak" in stack),
        "auth_audit" in exercised_tools,
    )
    _register_lane(
        "graphql_hygiene",
        bool(graphql_eps or telemetry["js_graphql_ops"] or "graphql" in stack),
        "audit_graphql" in exercised_tools,
    )
    _register_lane(
        "cache_isolation",
        bool(telemetry["cache_urls"] or "cloudflare" in stack),
        "audit_cache" in exercised_tools,
    )
    _register_lane(
        "csrf_compliance",
        bool(mutating_eps),
        bool(telemetry["csrf_checked"]),
    )
    _register_lane(
        "cspt_compliance",
        bool(telemetry["js_cspt_paths"]),
        bool(telemetry["cspt_checked"]),
    )
    _register_lane(
        "workflow_invariants",
        bool(workflow_eps),
        "verify_workflow" in exercised_tools,
    )
    _register_lane(
        "concurrency_idempotency",
        bool(workflow_eps),
        "race_check" in exercised_tools,
    )
    _register_lane(
        "upload_isolation",
        bool(upload_eps),
        bool(telemetry["upload_hygiene_checked"]),
    )
    _register_lane(
        "redirect_host_hygiene",
        bool(reset_eps),
        bool(telemetry["redirect_hygiene_checked"]),
    )
    _register_lane(
        "second_order_markers",
        bool(second_order_eps),
        "track_marker" in exercised_tools,
    )
    _register_lane(
        "egress_ssrf_boundary",
        bool(url_fetch_eps),
        "oob_issue" in exercised_tools or "exploit_verify" in exercised_tools,
    )
    _register_lane(
        "websocket_audit",
        bool(ws_eps or "websocket" in stack),
        "observe_websocket" in exercised_tools,
    )
    _register_lane(
        "binary_artifact_audit",
        bool(telemetry["binary_artifacts"] or "firmware_binary" in stack),
        bool(telemetry["binary_artifacts"]),
    )
    _register_lane(
        "ble_gatt_audit",
        bool(is_ble_scope or telemetry["ble_devices"]),
        "observe_ble" in exercised_tools,
    )
    _register_lane(
        "payload_crafting",
        bool(has_http_scope and (param_eps or url_fetch_eps or reset_eps)),
        any(tool in exercised_tools for tool in (
            "payload_lookup", "compose_payload", "exploit_payloads",
            "exploit_verify", "research_knowledge")),
    )

    missed_lanes = [lane for lane in applicable_lanes if lane not in exercised_lanes]
    util_pct = (
        round((len(exercised_lanes) / len(applicable_lanes)) * 100.0, 1)
        if applicable_lanes else 100.0
    )

    correlations = list(corr_data.get("correlations") or ())
    matched_packs = _match_packs_for_plan(
        stack=stack,
        missed_lanes=missed_lanes,
        correlations=correlations,
        pack_library=pack_library,
        max_packs=max_packs,
        include_excerpts=include_pack_excerpts,
    )
    matched_skills = _match_skills_for_plan(stack, missed_lanes)

    # Recall cross-hunt lessons + prior Git-backed distilled memory (FTS5 BM25)
    matched_lessons: list[dict[str, Any]] = []
    prior_target_memory: list[dict[str, Any]] = []
    try:
        lesson_query = " ".join([target, *stack[:6]]).strip()
        if lesson_query:
            matched_lessons = adapter._lesson_store().recall(
                lesson_query, limit=4, min_score=1.5
            )
            from .git_memory import open_active_memory_store
            mem_store = open_active_memory_store()
            if mem_store is not None:
                try:
                    prior_target_memory = mem_store.search(lesson_query, limit=5)
                finally:
                    mem_store.close()
    except Exception:
        matched_lessons = matched_lessons or []
        prior_target_memory = []

    def _pack_refs_for(lane_id: str) -> list[str]:
        tag = f"missed_lane:{lane_id}"
        refs = [
            p["item_id"] for p in matched_packs
            if tag in (p.get("matched_reasons") or ())
        ]
        if not refs and matched_packs:
            refs = [matched_packs[0]["item_id"]]
        return refs[:2]

    # Build prioritized executable next_actions with real pre-filled arguments
    actions: list[dict[str, Any]] = []

    def _add_action(
        *,
        priority: str,
        lane: str,
        title: str,
        rationale: str,
        tool: str,
        ready_arguments: dict[str, Any],
        knowledge_refs: list[str] | None = None,
    ) -> None:
        actions.append({
            "priority": priority,
            "lane": lane,
            "title": title,
            "rationale": rationale,
            "tool": tool,
            "ready_arguments": ready_arguments,
            "knowledge_refs": knowledge_refs if knowledge_refs is not None else _pack_refs_for(lane),
        })

    # 1. Operational blockers (expired sessions / WAF pivot)
    if expired_sessions:
        exp_names = [str(s.get("session_id")) for s in expired_sessions]
        _add_action(
            priority="critical",
            lane="session_health",
            title=f"Refresh expired session(s): {', '.join(exp_names)}",
            rationale=(
                "Persisted cookies or JWTs are expired; authenticated checks "
                "will fail or return 302/401 until refreshed."
            ),
            tool="observe_browser",
            ready_arguments={
                "run_id": run_id,
                "intent_id": "<intent_id>",
                "worker_id": "<worker_id>",
                "action": "manual_login",
                "action_args": {
                    "url": base_url or target,
                    "session_id": exp_names[0],
                    "timeout_seconds": 180,
                },
            },
            knowledge_refs=[],
        )

    if telemetry["waf_blocked_urls"] and not telemetry["tls_impersonate_used"] and "observe_browser" not in exercised_tools:
        _add_action(
            priority="high",
            lane="waf_pivot",
            title="WAF block detected — pivot to tls_impersonate='chrome' or observe_browser",
            rationale=(
                f"Observed WAF block on {telemetry['waf_blocked_urls'][0]}. "
                "Do not classify WAF blocks as application negatives; retry with "
                "browser TLS fingerprint or shared Camoufox."
            ),
            tool="observe_http",
            ready_arguments={
                "run_id": run_id,
                "intent_id": "<intent_id>",
                "worker_id": "<worker_id>",
                "url": telemetry["waf_blocked_urls"][0],
                "tls_impersonate": "chrome",
                "include_lasr_headers": False,
            },
            knowledge_refs=[],
        )

    # 2. High-ROI missed verification lanes with pre-filled arguments
    if "cross_actor_read_replay" in missed_lanes and (param_eps or untested_authz_eps):
        sample_eps = (param_eps or untested_authz_eps)[:5]
        actors_arg: dict[str, Any] = {}
        for sid in healthy_sessions[:2]:
            actors_arg[sid] = {"session_id": sid}
        if not actors_arg:
            actors_arg = {"actor_a": {"session_id": "<session_a>"}, "actor_b": {"session_id": "<session_b>"}}
        _add_action(
            priority="high",
            lane="cross_actor_read_replay",
            title=f"Run cross-actor replay_matrix on {len(sample_eps)} parameterized/untested endpoint(s)",
            rationale=(
                "Parameterized object endpoints are present in the sitemap with "
                "0 replay_matrix runs so far."
            ),
            tool="replay_matrix",
            ready_arguments={
                "run_id": run_id,
                "intent_id": "<intent_id>",
                "worker_id": "<worker_id>",
                "actors": actors_arg,
                "requests": [
                    {
                        "method": str(ep.get("method") or "GET").upper(),
                        "url": _endpoint_url(str(ep.get("host") or ""), str(ep.get("path") or "/"), default_scheme),
                    }
                    for ep in sample_eps
                ],
                "include_stripped_auth": True,
            },
        )

    if "cross_actor_write_restore" in missed_lanes and (mutating_id_eps or mutating_eps):
        ep = (mutating_id_eps or mutating_eps)[0]
        ep_url = _endpoint_url(str(ep.get("host") or ""), str(ep.get("path") or "/"), default_scheme)
        owner_s = healthy_sessions[0] if healthy_sessions else "<owner_session>"
        peer_s = healthy_sessions[1] if len(healthy_sessions) >= 2 else "<peer_session>"
        _add_action(
            priority="high",
            lane="cross_actor_write_restore",
            title=f"Verify write-level authorization safely with verify_write_restore on {ep.get('path')}",
            rationale=(
                "Mutating object endpoints exist with 0 write-and-restore "
                "authorization verifications executed."
            ),
            tool="verify_write_restore",
            ready_arguments={
                "run_id": run_id,
                "intent_id": "<intent_id>",
                "worker_id": "<worker_id>",
                "read_url": ep_url,
                "write_url": ep_url,
                "field_path": "<json_field>",
                "owner_session_id": owner_s,
                "attacker_session_id": peer_s,
                "write_method": str(ep.get("method") or "PATCH").upper(),
                "body_template": {"<json_field>": "{{value}}"},
            },
        )

    if "auth_hygiene" in missed_lanes:
        auth_url = (
            _endpoint_url(str(auth_eps[0].get("host") or ""), str(auth_eps[0].get("path") or "/"), default_scheme)
            if auth_eps else (base_url or target)
        )
        _add_action(
            priority="high",
            lane="auth_hygiene",
            title="Audit OAuth/OIDC redirects, PKCE/state/nonce, and token hygiene via auth_audit",
            rationale=(
                "OAuth/OIDC/JWT/auth routes detected on this run with 0 auth_audit calls. "
                "Use follow_redirects=true so BFF entry URLs resolve to the real /authorize URL."
            ),
            tool="auth_audit",
            ready_arguments={
                "run_id": run_id,
                "intent_id": "<intent_id>",
                "worker_id": "<worker_id>",
                "oauth_url": auth_url,
                "follow_redirects": True,
            },
        )

    if "graphql_hygiene" in missed_lanes:
        gql_url = (
            _endpoint_url(str(graphql_eps[0].get("host") or ""), str(graphql_eps[0].get("path") or "/graphql"), default_scheme)
            if graphql_eps else (f"{base_url.rstrip('/')}/graphql" if base_url else "/graphql")
        )
        _add_action(
            priority="high",
            lane="graphql_hygiene",
            title="Audit GraphQL introspection, field suggestions, batching, and GET queries",
            rationale="GraphQL endpoint or JS operations detected with 0 audit_graphql calls.",
            tool="audit_graphql",
            ready_arguments={
                "run_id": run_id,
                "intent_id": "<intent_id>",
                "worker_id": "<worker_id>",
                "url": gql_url,
                **({"session_id": healthy_sessions[0]} if healthy_sessions else {}),
            },
        )

    if "csrf_compliance" in missed_lanes and mutating_eps:
        ep = mutating_eps[0]
        ep_url = _endpoint_url(str(ep.get("host") or ""), str(ep.get("path") or "/"), default_scheme)
        _add_action(
            priority="high",
            lane="csrf_compliance",
            title=f"Verify CSRF controls with state read-back on {ep.get('method')} {ep.get('path')}",
            rationale=(
                "Mutating endpoints observed without CSRF compliance testing. "
                "Supply readback_url so status-200 non-persisting responses are not false positives."
            ),
            tool="audit_compliance",
            ready_arguments={
                "run_id": run_id,
                "intent_id": "<intent_id>",
                "worker_id": "<worker_id>",
                "mode": "csrf",
                "url": ep_url,
                "method": str(ep.get("method") or "POST").upper(),
                "readback_url": ep_url,
                **({"session_id": healthy_sessions[0]} if healthy_sessions else {}),
            },
        )

    if "cspt_compliance" in missed_lanes and telemetry["js_cspt_paths"]:
        _add_action(
            priority="high",
            lane="cspt_compliance",
            title="Audit dynamic client fetch path template with CSPT path-param mode",
            rationale="analyze_js flagged a dynamic fetch path template; test path normalization via audit_compliance(mode='cspt').",
            tool="audit_compliance",
            ready_arguments={
                "run_id": run_id,
                "intent_id": "<intent_id>",
                "worker_id": "<worker_id>",
                "mode": "cspt",
                "url": telemetry["js_cspt_paths"][0],
                "injection_mode": "path",
            },
        )

    if "cache_isolation" in missed_lanes:
        cache_url = (
            telemetry["cache_urls"][0] if telemetry["cache_urls"] else (base_url or target)
        )
        _add_action(
            priority="high",
            lane="cache_isolation",
            title="Audit shared cache headers, Vary keying, and unkeyed forwarding headers",
            rationale="Shared cache / CDN telemetry detected with 0 audit_cache calls.",
            tool="audit_cache",
            ready_arguments={
                "run_id": run_id,
                "intent_id": "<intent_id>",
                "worker_id": "<worker_id>",
                "url": cache_url,
            },
        )

    if "workflow_invariants" in missed_lanes and workflow_eps:
        wf_ep = workflow_eps[0]
        wf_url = _endpoint_url(str(wf_ep.get("host") or ""), str(wf_ep.get("path") or "/"), default_scheme)
        _add_action(
            priority="high",
            lane="workflow_invariants",
            title=f"Verify state-machine transitions & concurrency idempotency on {wf_ep.get('path')}",
            rationale="Checkout/payment/quota/coupon workflow endpoint observed with 0 verify_workflow or race_check runs.",
            tool="race_check",
            ready_arguments={
                "run_id": run_id,
                "intent_id": "<intent_id>",
                "worker_id": "<worker_id>",
                "url": wf_url,
                "method": str(wf_ep.get("method") or "POST").upper(),
                "count": 5,
                **({"session_id": healthy_sessions[0]} if healthy_sessions else {}),
            },
        )

    if "upload_isolation" in missed_lanes and upload_eps:
        up_url = _endpoint_url(str(upload_eps[0].get("host") or ""), str(upload_eps[0].get("path") or "/"), default_scheme)
        _add_action(
            priority="medium",
            lane="upload_isolation",
            title="Audit upload origin isolation and Content-Disposition / nosniff posture",
            rationale="Upload endpoint detected in sitemap without upload_isolation check.",
            tool="audit_web_hygiene",
            ready_arguments={
                "run_id": run_id,
                "intent_id": "<intent_id>",
                "worker_id": "<worker_id>",
                "mode": "upload_isolation",
                "url": up_url,
            },
        )

    if "redirect_host_hygiene" in missed_lanes and reset_eps:
        r_url = _endpoint_url(str(reset_eps[0].get("host") or ""), str(reset_eps[0].get("path") or "/"), default_scheme)
        _add_action(
            priority="medium",
            lane="redirect_host_hygiene",
            title="Audit redirect allowlist and forwarding-header host pinning",
            rationale="Reset/invite/redirect route observed without redirect_host hygiene check.",
            tool="audit_web_hygiene",
            ready_arguments={
                "run_id": run_id,
                "intent_id": "<intent_id>",
                "worker_id": "<worker_id>",
                "mode": "redirect_host",
                "url": r_url,
            },
        )

    if "second_order_markers" in missed_lanes and second_order_eps:
        _add_action(
            priority="medium",
            lane="second_order_markers",
            title="Issue benign propagation marker to trace second-order stored inputs",
            rationale="Stored user-field routes detected with 0 track_marker checks.",
            tool="track_marker",
            ready_arguments={
                "action": "issue",
                "run_id": run_id,
                "label": "profile-stored-field",
            },
        )

    if "egress_ssrf_boundary" in missed_lanes and url_fetch_eps:
        _add_action(
            priority="high",
            lane="egress_ssrf_boundary",
            title="Mint scoped OOB marker to verify server-side URL fetch egress isolation",
            rationale="Webhook/URL-fetch endpoint detected in sitemap without OOB or egress verification.",
            tool="oob_issue",
            ready_arguments={
                "run_id": run_id,
                "label": f"egress-{url_fetch_eps[0].get('path', 'fetch')}",
            },
        )

    if "websocket_audit" in missed_lanes:
        ws_target = (
            _endpoint_url(str(ws_eps[0].get("host") or ""), str(ws_eps[0].get("path") or "/ws"), default_scheme)
            if ws_eps else base_url
        )
        ws_url = ws_target.replace("https://", "wss://", 1).replace("http://", "ws://", 1)
        _add_action(
            priority="medium",
            lane="websocket_audit",
            title="Inspect WebSocket handshake origin validation and message auth",
            rationale="WebSocket surface detected with 0 observe_websocket calls.",
            tool="observe_websocket",
            ready_arguments={
                "run_id": run_id,
                "intent_id": "<intent_id>",
                "worker_id": "<worker_id>",
                "url": ws_url,
            },
        )

    # 3. Recon depth floor actions (only when not yet run on HTTP runs)
    if "js_audit" in missed_lanes and base_url:
        _add_action(
            priority="medium",
            lane="js_audit",
            title="Run multi-chunk JS & sourcemap analysis (discover_chunks=true)",
            rationale=(
                "No analyze_js run recorded yet; bundle discovery exposes hidden "
                "API routes, Next.js Server Actions, GraphQL ops, and client sinks."
            ),
            tool="analyze_js",
            ready_arguments={
                "run_id": run_id,
                "intent_id": "<intent_id>",
                "worker_id": "<worker_id>",
                "url": base_url,
                "discover_chunks": True,
            },
        )

    if "web_hygiene" in missed_lanes and base_url:
        _add_action(
            priority="medium",
            lane="web_hygiene",
            title="Run baseline HTTP security-header hygiene audit",
            rationale="No audit_web_hygiene(mode='headers') run recorded yet.",
            tool="audit_web_hygiene",
            ready_arguments={
                "run_id": run_id,
                "intent_id": "<intent_id>",
                "worker_id": "<worker_id>",
                "mode": "headers",
                "url": base_url,
            },
        )

    if "component_cve" in missed_lanes:
        _add_action(
            priority="medium",
            lane="component_cve",
            title="Fingerprint components and match known offline advisories via match_components",
            rationale="Run match_components over EventStore observations and JS chunks to uncover versioned CVE exposure.",
            tool="match_components",
            ready_arguments={"run_id": run_id, "allow_osv": False},
        )

    if "ble_gatt_audit" in missed_lanes:
        ble_dev = next((s[4:] for s in scope if str(s).lower().startswith("ble:")), "<MAC>")
        _add_action(
            priority="high",
            lane="ble_gatt_audit",
            title=f"Enumerate BLE GATT services and characteristics on {ble_dev}",
            rationale="BLE device is in frozen run scope with 0 observe_ble observations.",
            tool="observe_ble",
            ready_arguments={
                "run_id": run_id,
                "intent_id": "<intent_id>",
                "worker_id": "<worker_id>",
                "action": "discover_gatt",
                "device_address": ble_dev,
            },
        )

    if telemetry["binary_artifacts"] and "search_evidence" not in exercised_tools:
        _add_action(
            priority="medium",
            lane="binary_artifact_audit",
            title="Search ingested binary/firmware artifacts for key, URL, and UUID byte offsets",
            rationale="Binary artifacts are stored in EventStore; use binary-aware search_evidence to locate exact 0x offsets.",
            tool="search_evidence",
            ready_arguments={
                "run_id": run_id,
                "query": "http",
                "binary": True,
                "encoding": "auto",
            },
        )

    # 4. Component CVE matches surfaced directly as high-priority verification actions
    for vuln in component_vulns[:2]:
        cve_id = str(vuln.get("cve_id") or vuln.get("id") or "")
        comp_name = str(vuln.get("component") or "component")
        if not cve_id:
            continue
        _add_action(
            priority="high",
            lane="component_cve",
            title=f"Research & verify reachability of {cve_id} on {comp_name}",
            rationale=f"match_components matched {cve_id} on {comp_name} ({vuln.get('detected_version') or 'version'}).",
            tool="research_knowledge",
            ready_arguments={"query": f"{cve_id} {comp_name}", "allow_online": False},
        )

    # 5. Surface top correlated multi-signal chains not already covered by direct actions
    seen_tools = {a["tool"] for a in actions}
    for corr in correlations[:4]:
        sugg = list(corr.get("suggested_tools") or ())
        primary_tool = sugg[0] if sugg else "observe_http"
        if primary_tool in seen_tools and len(actions) >= 5:
            continue
        _add_action(
            priority=str(corr.get("priority") or "medium"),
            lane=f"correlation:{corr.get('rule_id')}",
            title=f"Correlated chain: {corr.get('title')}",
            rationale=str(corr.get("rationale") or corr.get("recommendation") or ""),
            tool=primary_tool,
            ready_arguments={"run_id": run_id},
        )

    # Sort actions by priority and assign 1-based ranks
    actions.sort(key=lambda a: (_PRIORITY_RANK.get(a["priority"], 9), a["lane"], a["title"]))
    cap_actions = max(1, min(int(max_actions), 25))
    top_actions = actions[:cap_actions]
    for idx, act in enumerate(top_actions, 1):
        act["rank"] = idx

    # Build knowledge-enriched intent blueprints for add_intents_batch(from_plan_next=True)
    recommended_intents: list[dict[str, Any]] = []
    for act in top_actions[:8]:
        k_refs = act.get("knowledge_refs") or []
        ref_note = f" Consult bundled playbooks: {', '.join(k_refs)}." if k_refs else ""
        recommended_intents.append({
            "intent_slug": re.sub(r"[^a-z0-9]+", "-", act["lane"].lower()).strip("-")[:28] or "plan",
            "priority": act["priority"],
            "lane": act["lane"],
            "title": act["title"],
            "objective": f"{act['title']}. {act['rationale']} Primary tool: {act['tool']}.{ref_note}",
            "suggested_tools": [act["tool"]],
            "knowledge_refs": list(k_refs),
        })

    depth_floor_complete = (
        all(t in exercised_tools for t in ("analyze_js", "audit_web_hygiene"))
        if has_http_scope
        else bool(telemetry["binary_artifacts"] or "observe_ble" in exercised_tools)
    )

    plan: dict[str, Any] = {
        "schema_version": "0.1.0",
        "run_id": run_id,
        "target": target,
        "detected_stack": stack,
        "surface_profile": {
            "in_scope_endpoints": len(endpoints),
            "untested_authz_endpoints": len(untested_authz_eps),
            "parameterized_endpoints": len(param_eps),
            "mutating_endpoints": len(mutating_eps),
            "auth_oauth_endpoints": len(auth_eps),
            "graphql_endpoints": len(graphql_eps) + (1 if telemetry["js_graphql_ops"] and not graphql_eps else 0),
            "workflow_endpoints": len(workflow_eps),
            "healthy_sessions": healthy_sessions,
            "expired_sessions": [s.get("session_id") for s in expired_sessions],
            "components_detected": len(components),
            "component_advisories": len(component_vulns),
            "binary_artifacts": len(telemetry["binary_artifacts"]),
            "ble_devices": telemetry["ble_devices"],
            "correlations_triggered": len(correlations),
        },
        "utilization_scorecard": {
            "utilization_pct": util_pct,
            "applicable_lanes": applicable_lanes,
            "exercised_lanes": exercised_lanes,
            "missed_lanes": missed_lanes,
            "exercised_tools": sorted(exercised_tools),
            "depth_floor_complete": depth_floor_complete,
            "expired_session_warning": bool(expired_sessions),
            "waf_pivot_needed": bool(
                telemetry["waf_blocked_urls"]
                and not telemetry["tls_impersonate_used"]
                and "observe_browser" not in exercised_tools
            ),
        },
        "next_actions": top_actions,
        "matched_playbooks": matched_packs,
        "matched_skills": matched_skills,
        "matched_lessons": matched_lessons,
        "prior_target_memory": prior_target_memory,
        "ranked_expansions": list(corr_data.get("ranked_expansions") or ())[:5],
        "recommended_intents": recommended_intents,
        "scope_gaps": scope_gaps,
        "payload_arsenal": {
            "used": bool(telemetry["arsenal_tools"]),
            "tools_used": sorted(telemetry["arsenal_tools"]),
            "note": ("Never hand-craft payloads blind: call payload_lookup and "
                     "compose_payload before probing a class; active classes "
                     "(sqli/nosqli/cmdi/xxe/ssti/deserialization/smuggling/ssrf) "
                     "use exploit_payloads then exploit_verify. Offline and "
                     "present in every toolset."),
            "read_calls": [
                {"tool": "payload_lookup", "arguments": {
                    "bug_class": "<class>", "context": "<observed reflection/sink context>",
                    "tech": "<stack>", "waf": "<vendor>"}},
                {"tool": "compose_payload", "arguments": {
                    "bug_class": "<class>", "snippet": "<observed snippet>",
                    "char_left": "...", "char_right": "...", "encoding": "none",
                    "waf": "<vendor>"}},
            ],
        },
        "workflow_hint": (
            "Read top matched_playbooks via research_knowledge(item_id=...) for "
            "complete checklists (and research_knowledge(skill=...) for the "
            "matched skill playbooks), craft payloads via payload_lookup / "
            "compose_payload / exploit_payloads before probing, execute "
            "high-priority next_actions with their ready_arguments, or call "
            "add_intents_batch(run_id=..., from_plan_next=True) to seed "
            "enriched intents."
        ),
        "_untrusted": True,
    }
    return redact_value(plan)


def compact_tactical_summary(
    store: Any,
    run_id: str,
    *,
    status_data: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Fast (<2ms), non-recursive tactical digest embedded in HarnessAdapter.status()."""
    from .harness import HarnessAdapter

    adapter = HarnessAdapter(store)
    st = status_data if status_data is not None else adapter.status(
        run_id, include_tactical_summary=False
    )
    target = str(st.get("target") or "")
    scope = list(st.get("scope") or ())
    session_health = list(st.get("session_health") or ())
    healthy_sessions = [
        str(s["session_id"]) for s in session_health
        if isinstance(s, Mapping) and s.get("session_id") and not s.get("expired")
    ]
    expired_sessions = [
        str(s["session_id"]) for s in session_health
        if isinstance(s, Mapping) and s.get("session_id") and s.get("expired")
    ]
    try:
        smap = adapter.sitemap(run_id=run_id, limit=150)
        endpoints = list(smap.get("endpoints") or ())
    except Exception:
        endpoints = []

    exercised_tools, telemetry = _extract_exercised_tools(store, run_id)
    stack = _detect_stack(
        target=target,
        scope=scope,
        endpoints=endpoints,
        components=[],
        telemetry=telemetry,
    )
    is_ble = any(str(s).lower().startswith("ble:") for s in scope)
    has_http = any(not str(s).lower().startswith("ble:") for s in scope)

    has_param = any(
        _OBJECT_ID_PATH_RE.search(str(ep.get("path") or ""))
        for ep in endpoints if isinstance(ep, Mapping)
    )
    has_mut = any(
        str(ep.get("method") or "").upper() in _MUTATING_METHODS
        for ep in endpoints if isinstance(ep, Mapping)
    )
    has_auth = any(
        _AUTH_PATH_RE.search(str(ep.get("path") or ""))
        for ep in endpoints if isinstance(ep, Mapping)
    ) or "oauth_oidc" in stack or "jwt" in stack or "keycloak" in stack
    has_gql = any(
        _GRAPHQL_PATH_RE.search(str(ep.get("path") or ""))
        for ep in endpoints if isinstance(ep, Mapping)
    ) or bool(telemetry["js_graphql_ops"]) or "graphql" in stack
    has_wf = any(
        _WORKFLOW_PATH_RE.search(str(ep.get("path") or ""))
        for ep in endpoints if isinstance(ep, Mapping)
    )

    lanes: list[tuple[str, str, bool]] = []
    if has_http:
        lanes.append(("js_audit", "analyze_js", "analyze_js" in exercised_tools))
        lanes.append(("web_hygiene", "audit_web_hygiene", "audit_web_hygiene" in exercised_tools))
        lanes.append(("component_cve", "match_components", "match_components" in exercised_tools))
    if has_param or (endpoints and healthy_sessions):
        lanes.append(("cross_actor_read_replay", "replay_matrix", "replay_matrix" in exercised_tools))
    if has_mut and len(healthy_sessions) >= 2:
        lanes.append(("cross_actor_write_restore", "verify_write_restore", "verify_write_restore" in exercised_tools))
    if has_mut:
        lanes.append(("csrf_compliance", "audit_compliance", bool(telemetry["csrf_checked"])))
    if has_auth:
        lanes.append(("auth_hygiene", "auth_audit", "auth_audit" in exercised_tools))
    if has_gql:
        lanes.append(("graphql_hygiene", "audit_graphql", "audit_graphql" in exercised_tools))
    if telemetry["cache_urls"]:
        lanes.append(("cache_isolation", "audit_cache", "audit_cache" in exercised_tools))
    if has_wf:
        lanes.append(("concurrency_idempotency", "race_check", "race_check" in exercised_tools))
    if is_ble:
        lanes.append(("ble_gatt_audit", "observe_ble", "observe_ble" in exercised_tools))
    has_payload_surface = any(
        isinstance(ep, Mapping) and (
            _OBJECT_ID_PATH_RE.search(str(ep.get("path") or ""))
            or "?" in str(ep.get("url") or "")
            or "?" in str(ep.get("path") or "")
        )
        for ep in endpoints
    )
    if has_http and has_payload_surface:
        lanes.append(("payload_crafting", "payload_lookup",
                      any(t in exercised_tools for t in (
                          "payload_lookup", "compose_payload",
                          "exploit_payloads", "exploit_verify",
                          "research_knowledge"))))

    applicable = [lane for lane, _tool, _done in lanes]
    exercised = [lane for lane, _tool, done in lanes if done]
    missed = [lane for lane, _tool, done in lanes if not done]
    missed_tools: list[str] = []
    for _lane, tool, done in lanes:
        if not done and tool not in missed_tools:
            missed_tools.append(tool)

    util_pct = round((len(exercised) / len(applicable)) * 100.0, 1) if applicable else 100.0
    depth_floor = (
        ("analyze_js" in exercised_tools and "audit_web_hygiene" in exercised_tools)
        if has_http else bool(telemetry["binary_artifacts"] or "observe_ble" in exercised_tools)
    )
    out: dict[str, Any] = {
        "detected_stack": stack[:8],
        "utilization_pct": util_pct,
        "depth_floor_complete": depth_floor,
        "missed_lanes": missed[:6],
        "missed_high_value_tools": missed_tools[:5],
        "scope_gaps": _scope_subdomain_gaps(store, run_id, scope),
        "arsenal_used": sorted(telemetry.get("arsenal_tools") or []),
        "suggested_next": (
            f"Call plan_next(run_id={run_id!r}) for pre-filled ready_arguments "
            "and matched playbooks from the bundled knowledge library."
        ),
    }
    if expired_sessions:
        out["expired_sessions"] = expired_sessions
    return out
