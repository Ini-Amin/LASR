"""Native campaign/swarm orchestrator, target ROI scorer, and scope importer.

Stdlib-only, deterministic, offline-safe orchestration built directly on top of
:class:`lasr.store.EventStore`, :class:`lasr.harness.HarnessAdapter`, and
:func:`lasr.host_groups.build_launch_groups`:

1. Target ROI scoring & ranking (``score_target_roi``, ``rank_targets_by_roi``)
   with explicit WAF friction flagging (never hiding targets) and static/CDN
   demotion.
2. Offline scope importers (``import_burp_scope``, ``import_hackerone_scope``)
   that convert Burp Suite and HackerOne JSON definitions into clean LASR
   ``in_scope`` and ``out_of_scope`` lists without widening wildcards.
3. Six built-in swarm worker templates (``WORKER_TEMPLATES``) aligned with
   ``HarnessAdapter`` task packets and ``coverage.TEST_CLASSES``.
4. Event-sourced ``CampaignManager`` storing ``campaign.created`` and
   ``campaign.lead_promoted`` events in the same ``EventStore``, plus CLI
   helpers (``add_campaign_parser``, ``cmd_campaign``).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import re
import sys
from pathlib import Path
from typing import Any, Mapping, Sequence
from urllib.parse import urlsplit

from .coverage import TEST_CLASSES
from .harness import (
    EVIDENCE_KINDS,
    SCHEMA_VERSION,
    HarnessAdapter,
    HarnessConflict,
    HarnessError,
    HarnessScopeError,
    _parse_scope_entry,
    scope_entry_allowed,
)
from .host_groups import build_launch_groups
from .leases import LeaseConflict
from .output import terminal_safe
from .secret_hygiene import redact_value
from .store import EventStore, IdempotencyConflict

_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
_MUTATING_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})
_STANDARD_WEB_PORTS = frozenset({80, 443})
_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_REGEX_META_CHARS = set(r"\^$.*+?()[]{}|")

_AUTH_HOST_LABELS = frozenset({
    "auth", "sso", "oauth", "oidc", "saml", "login", "signin",
    "accounts", "account", "identity", "idp", "keycloak", "okta",
})
_AUTH_PATH_TOKENS = (
    "/oauth", "/oidc", "/saml", "/sso", "/auth", "/login",
    "/signin", "/token", "/session", "/authorize", "/callback",
    "/.well-known/openid",
)
_API_HOST_LABELS = frozenset({
    "api", "graphql", "gql", "rest", "gateway", "rpc",
})
_API_PATH_TOKENS = (
    "/graphql", "/graphiql", "/gql", "/api", "/rest/", "/swagger",
    "/openapi", "/v1/", "/v2/", "/v3/",
)
_PAYMENT_KEYWORDS = frozenset({
    "pay", "payment", "payments", "billing", "checkout", "wallet",
    "invoice", "payout", "refund", "subscription", "stripe", "ledger",
    "transfer",
})
_ADMIN_TENANT_KEYWORDS = frozenset({
    "admin", "admins", "tenant", "tenants", "multi_tenant", "multitenant",
    "org", "orgs", "organization", "workspace", "workspaces", "console",
    "internal", "backoffice", "portal", "rbac",
})
_MOBILE_HOST_LABELS = frozenset({
    "mobile", "m", "app-api", "mobile-api", "android", "ios",
})
_MOBILE_PATH_TOKENS = (
    "/api/mobile", "/mobile/api", "/mobile/", "/v1/", "/v2/mobile",
)
_STAGING_LABELS = frozenset({
    "beta", "staging", "stg", "stage", "dev", "preprod", "sandbox",
    "uat", "canary", "preview",
})
_STATIC_HOST_LABELS = frozenset({
    "cdn", "static", "assets", "media", "fonts", "marketing",
    "promo", "blog", "docs", "status", "landing", "press",
})
_SPA_FRAMEWORKS = frozenset({
    "next", "nextjs", "next.js", "rsc", "react", "vue", "angular",
    "svelte", "nuxt", "remix", "spa",
})
_WHITEBOX_KEYWORDS = frozenset({
    "source", "whitebox", "repo", "middleware", "patch", "regression",
    "binary", "ipc", "reverse",
})

_LEAD_TEMPLATE_RULES: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("authz_idor", (
        "idor", "bola", "bfla", "authz", "authorization", "access control",
        "access_control", "tenant", "cross-tenant", "ownership", "privilege",
        "rbac", "admin", "object id", "user id", "horizontal", "vertical",
        "/api/", "/v1/", "/v2/", "graphql",
    )),
    ("identity_sso", (
        "oauth", "oidc", "saml", "jwt", "sso", "login", "session", "token",
        "cookie", "mfa", "redirect_uri", "callback", "pkce", "refresh",
    )),
    ("business_logic", (
        "payment", "billing", "checkout", "wallet", "refund", "coupon",
        "promo", "race", "concurrency", "idempotency", "quota", "balance",
        "price", "workflow", "state machine", "transfer", "order",
    )),
    ("mobile_apk", (
        "mobile", "apk", "deeplink", "deep-link", "deep link", "webview",
        "bridge", "android", "ios", "/api/mobile",
    )),
    ("whitebox_re", (
        "source", "middleware", "patch", "regression", "binary", "ipc",
        "handler", "guard", "code", "repo",
    )),
    ("recon_surface", (
        "recon", "subdomain", "js chunk", "spa", "xhr", "sitemap",
        "discover", "route", "endpoint",
    )),
)


class CampaignError(ValueError):
    """Validation error for campaign orchestration (CLI exit 2)."""


class CampaignConflict(IdempotencyConflict):
    """State or idempotency conflict in campaign orchestration (CLI exit 3)."""


# ---------------------------------------------------------------------------
# 1. Built-In Swarm Worker Templates
# ---------------------------------------------------------------------------

WORKER_TEMPLATES: dict[str, dict[str, Any]] = {
    "recon_surface": {
        "objective_template": (
            "Map surface routes, JS/SPA/XHR endpoints, parameters, and "
            "service entrypoints for {target} within {scope}."
        ),
        "default_constraints": [
            "Stay strictly within frozen intent scope and non-destructive read-only enumeration.",
            "Record structured coverage_delta entries for every observed endpoint and surface signal.",
        ],
        "default_budget": {"tool_calls": 30, "minutes": 15.0, "tokens": 60000},
        "evidence_required": ["response", "log"],
        "lease_seconds": 600,
        "test_classes": ["recon", "info_disclosure", "misconfig"],
    },
    "authz_idor": {
        "objective_template": (
            "Verify horizontal/vertical authorization, tenant isolation, and "
            "object ownership boundaries on {target} within {scope}."
        ),
        "default_constraints": [
            "Compare distinct identities or tenants using synthetic or researcher-owned fixtures only.",
            "Record both the cross-boundary observation and a distinct negative_control observation before confirming.",
        ],
        "default_budget": {"tool_calls": 35, "minutes": 20.0, "tokens": 80000},
        "evidence_required": ["response", "negative_control"],
        "lease_seconds": 900,
        "test_classes": ["access_control", "auth"],
    },
    "business_logic": {
        "objective_template": (
            "Verify workflow state-machine transitions, billing/quota invariants, "
            "idempotency, and concurrency boundaries on {target} within {scope}."
        ),
        "default_constraints": [
            "Use bounded synthetic quantities and clean up any researcher-created fixtures.",
            "Document pre/post state observations and a distinct negative_control observation.",
        ],
        "default_budget": {"tool_calls": 30, "minutes": 20.0, "tokens": 80000},
        "evidence_required": ["response", "negative_control"],
        "lease_seconds": 900,
        "test_classes": ["business_logic", "access_control"],
    },
    "identity_sso": {
        "objective_template": (
            "Verify OAuth/OIDC/SAML/JWT validation, redirect/state binding, and "
            "session lifecycle boundaries on {target} within {scope}."
        ),
        "default_constraints": [
            "Never persist raw session secrets; rely on observe_http auth_fingerprints and redacted evidence.",
            "Provide a distinct negative_control demonstrating expected validation failure.",
        ],
        "default_budget": {"tool_calls": 30, "minutes": 20.0, "tokens": 75000},
        "evidence_required": ["response", "negative_control"],
        "lease_seconds": 900,
        "test_classes": ["auth", "access_control", "misconfig"],
    },
    "mobile_apk": {
        "objective_template": (
            "Audit mobile client manifest, deep-link/WebView bridge boundaries, "
            "and mobile API parity on {target} within {scope}."
        ),
        "default_constraints": [
            "Cross-check mobile API endpoints for server-side authorization parity against web APIs.",
            "Record structured evidence and negative_control comparisons for any mismatch.",
        ],
        "default_budget": {"tool_calls": 30, "minutes": 20.0, "tokens": 75000},
        "evidence_required": ["response", "negative_control", "log"],
        "lease_seconds": 900,
        "test_classes": ["recon", "access_control", "auth", "info_disclosure"],
    },
    "whitebox_re": {
        "objective_template": (
            "Audit source middleware outliers, route guards, patch-diff regressions, "
            "and binary/IPC boundaries for {target} within {scope}."
        ),
        "default_constraints": [
            "Trace untrusted inputs to sensitive sinks and compare middleware enforcement across sibling handlers.",
            "Pair static observations with reproduction and negative_control evidence when live endpoints exist.",
        ],
        "default_budget": {"tool_calls": 40, "minutes": 25.0, "tokens": 100000},
        "evidence_required": ["file_hash", "reproduction", "negative_control"],
        "lease_seconds": 1200,
        "test_classes": ["access_control", "injection", "auth", "business_logic"],
    },
}


def _validate_builtin_templates() -> None:
    """Verify at import time that all built-in templates satisfy Harness rules."""
    for name, tpl in WORKER_TEMPLATES.items():
        if not tpl.get("objective_template"):
            raise RuntimeError(f"template {name} missing objective_template")
        for kind in tpl["evidence_required"]:
            if kind not in EVIDENCE_KINDS:
                raise RuntimeError(f"template {name} invalid evidence kind: {kind}")
        for cls in tpl["test_classes"]:
            if cls not in TEST_CLASSES:
                raise RuntimeError(f"template {name} invalid test class: {cls}")


_validate_builtin_templates()


# ---------------------------------------------------------------------------
# 2. Target ROI Scorer & Ranker
# ---------------------------------------------------------------------------

def _normalize_target_host(raw: str) -> str:
    """Normalize a host, host:port, or URL into a clean host[:port] token."""
    text = str(raw or "").strip().lower()
    if not text:
        raise CampaignError("target host must be a non-empty string")
    if "://" in text:
        parsed = urlsplit(text)
        host = (parsed.hostname or "").lower().rstrip(".")
        if not host:
            raise CampaignError(f"target has no valid hostname: {raw!r}")
        try:
            port = parsed.port
        except ValueError as exc:
            raise CampaignError(f"invalid port in target: {raw!r}") from exc
        if port:
            return f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
        return host
    without_path = text.split("/", 1)[0].rstrip(".")
    if not without_path:
        raise CampaignError(f"target has no valid hostname: {raw!r}")
    return without_path


def _split_host_and_port(host: str) -> tuple[str, int | None]:
    clean = host.strip().lower()
    if clean.startswith("[") and "]" in clean:
        name, _, tail = clean[1:].partition("]")
        if tail.startswith(":") and tail[1:].isdigit():
            return name, int(tail[1:])
        return name, None
    if clean.count(":") == 1:
        name, _, tail = clean.rpartition(":")
        if tail.isdigit():
            return name, int(tail)
    return clean, None


def _host_tokens(hostname: str) -> set[str]:
    clean = hostname.lstrip("*.")
    tokens: set[str] = set()
    for part in clean.split("."):
        if part:
            tokens.add(part)
            for sub in re.split(r"[-_]+", part):
                if sub:
                    tokens.add(sub)
    return tokens


def _extract_endpoint_texts(signals: Mapping[str, Any]) -> tuple[list[str], int]:
    """Collect normalized endpoint/path strings and mutating endpoint count."""
    paths: list[str] = []
    mutating_from_items = 0
    for key in ("endpoints", "paths", "routes", "urls"):
        raw = signals.get(key)
        if not isinstance(raw, (list, tuple, set)):
            continue
        for item in raw:
            if isinstance(item, Mapping):
                method = str(item.get("method") or "GET").upper()
                path = str(item.get("path") or item.get("url") or "").strip()
                if method in _MUTATING_METHODS:
                    mutating_from_items += 1
                if path:
                    paths.append(path.lower())
            else:
                text = str(item or "").strip()
                if not text:
                    continue
                parts = text.split(None, 1)
                if len(parts) == 2 and parts[0].upper() in _MUTATING_METHODS:
                    mutating_from_items += 1
                    paths.append(parts[1].lower())
                else:
                    paths.append(text.lower())
    return paths, mutating_from_items


def _int_signal(value: Any) -> int:
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, (int, float)):
        return max(0, int(value))
    if isinstance(value, (list, tuple, set, dict)):
        return len(value)
    return 0


def _bool_or_nonempty(signals: Mapping[str, Any], *keys: str) -> bool:
    for key in keys:
        val = signals.get(key)
        if isinstance(val, bool):
            if val:
                return True
        elif isinstance(val, (int, float)):
            if val > 0:
                return True
        elif isinstance(val, (list, tuple, set, dict, str)):
            if bool(val):
                return True
    return False


def _detect_waf_penalty(signals: Mapping[str, Any]) -> tuple[int, str]:
    """Evaluate WAF blocking friction without ever hiding the target."""
    waf_val = signals.get("waf")
    waf_strength = str(signals.get("waf_strength") or "").strip().lower()
    waf_friction_raw = signals.get("waf_friction")
    waf_blocked = bool(signals.get("waf_blocked"))
    block_rate = 0.0
    for key in ("waf_block_rate", "status_403_429_rate", "block_rate"):
        raw_rate = signals.get(key)
        if isinstance(raw_rate, (int, float)) and not isinstance(raw_rate, bool):
            block_rate = max(block_rate, float(raw_rate))
    consecutive_blocks = _int_signal(signals.get("consecutive_blocks"))

    if isinstance(waf_val, Mapping):
        if waf_val.get("blocked"):
            waf_blocked = True
        waf_strength = str(waf_val.get("strength") or waf_strength).lower()
        raw_r = waf_val.get("block_rate")
        if isinstance(raw_r, (int, float)) and not isinstance(raw_r, bool):
            block_rate = max(block_rate, float(raw_r))
    elif isinstance(waf_val, str) and waf_val.strip().lower() in {
        "strong", "high", "strict", "aggressive", "blocked",
    }:
        waf_strength = waf_val.strip().lower()

    if isinstance(waf_friction_raw, str):
        lowered = waf_friction_raw.strip().lower()
        if lowered in {"strong", "high", "strict", "aggressive", "true"}:
            waf_strength = lowered
    elif isinstance(waf_friction_raw, (int, float)) and not isinstance(waf_friction_raw, bool):
        if waf_friction_raw >= 0.5 or waf_friction_raw >= 10:
            waf_strength = "strong"
        elif waf_friction_raw > 0:
            waf_strength = waf_strength or "moderate"
    elif waf_friction_raw is True:
        waf_blocked = True

    if (
        waf_blocked
        or waf_strength in {"strong", "high", "strict", "aggressive", "blocked"}
        or block_rate >= 0.5
        or consecutive_blocks >= 3
    ):
        return 18, "waf_friction: strong WAF blocking penalty (-18)"
    if waf_strength == "moderate" or 0.25 <= block_rate < 0.5:
        return 10, "waf_friction: moderate WAF blocking penalty (-10)"
    return 0, ""


def score_target_roi(
    host: str,
    signals: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Compute a deterministic 0-100 bug-bounty ROI priority score for a target."""
    normalized_host = _normalize_target_host(host)
    hostname, host_port = _split_host_and_port(normalized_host)
    sig = dict(signals or {})

    host_tokens = _host_tokens(hostname)
    endpoint_texts, mutating_from_items = _extract_endpoint_texts(sig)

    kw_tokens: set[str] = set()
    for key in ("keywords", "tags", "technologies", "tech"):
        val = sig.get(key)
        if isinstance(val, (list, tuple, set)):
            for item in val:
                kw_tokens.update(re.split(r"[^a-z0-9_]+", str(item).lower()))
        elif isinstance(val, str):
            kw_tokens.update(re.split(r"[^a-z0-9_]+", val.lower()))
    kw_tokens.discard("")

    framework = str(sig.get("framework") or "").strip().lower()
    if framework:
        kw_tokens.add(framework)
    env_label = str(sig.get("env") or sig.get("environment") or "").strip().lower()
    if env_label:
        kw_tokens.add(env_label)

    joined_paths = " ".join(endpoint_texts)
    all_tokens = host_tokens | kw_tokens

    score = 10
    reasons: list[str] = []
    rec_templates: list[str] = []

    def add_template(tpl: str) -> None:
        if tpl in WORKER_TEMPLATES and tpl not in rec_templates:
            rec_templates.append(tpl)

    # 1. Authenticated / SSO / OAuth endpoints
    has_auth = (
        _bool_or_nonempty(
            sig, "has_auth", "authenticated", "auth", "has_sso", "sso",
            "has_oauth", "oauth", "oidc", "saml", "auth_endpoints",
        )
        or bool(host_tokens & _AUTH_HOST_LABELS)
        or bool(kw_tokens & {"auth", "sso", "oauth", "oidc", "saml", "jwt"})
        or any(tok in joined_paths for tok in _AUTH_PATH_TOKENS)
    )
    if has_auth:
        score += 15
        reasons.append("authenticated/SSO/OAuth surface (+15)")
        add_template("identity_sso")
        add_template("authz_idor")

    # 2. GraphQL / REST API endpoints
    has_api = (
        _bool_or_nonempty(
            sig, "has_graphql", "graphql", "graphql_endpoints",
            "has_rest_api", "rest_api", "has_api", "api", "api_endpoints",
            "openapi", "swagger",
        )
        or bool(host_tokens & _API_HOST_LABELS)
        or bool(kw_tokens & {"graphql", "rest", "api", "openapi", "swagger"})
        or any(tok in joined_paths for tok in _API_PATH_TOKENS)
    )
    if has_api:
        score += 14
        reasons.append("GraphQL/REST API surface (+14)")
        add_template("recon_surface")
        add_template("authz_idor")

    # 3. Payment / billing / checkout / wallet keywords
    has_payment = (
        _bool_or_nonempty(
            sig, "has_payment", "payment", "payments", "billing",
            "checkout", "wallet", "has_billing",
        )
        or bool(all_tokens & _PAYMENT_KEYWORDS)
        or any(f"/{kw}" in joined_paths for kw in _PAYMENT_KEYWORDS)
    )
    if has_payment:
        score += 16
        reasons.append("payment/billing/checkout/wallet surface (+16)")
        add_template("business_logic")
        add_template("authz_idor")

    # 4. Admin / tenant / multi-tenant keywords
    has_admin_tenant = (
        _bool_or_nonempty(
            sig, "has_admin", "admin", "tenant", "multi_tenant",
            "multitenant", "internal",
        )
        or bool(all_tokens & _ADMIN_TENANT_KEYWORDS)
        or any(f"/{kw}" in joined_paths for kw in _ADMIN_TENANT_KEYWORDS)
    )
    if has_admin_tenant:
        score += 14
        reasons.append("admin/tenant isolation keywords (+14)")
        add_template("authz_idor")
        add_template("identity_sso")

    # 5. Mutating endpoint count
    mutating_count = max(
        mutating_from_items,
        _int_signal(sig.get("mutating_endpoints")),
        _int_signal(sig.get("mutating_count")),
        _int_signal(sig.get("mutating_endpoint_count")),
        _int_signal(sig.get("write_endpoints")),
        _int_signal(sig.get("post_count")),
    )
    if mutating_count >= 10:
        score += 15
        reasons.append(f"high mutating endpoint count ({mutating_count}) (+15)")
        add_template("business_logic")
        add_template("authz_idor")
    elif mutating_count >= 4:
        score += 10
        reasons.append(f"moderate mutating endpoint count ({mutating_count}) (+10)")
        add_template("business_logic")
        add_template("authz_idor")
    elif mutating_count >= 1:
        score += 6
        reasons.append(f"mutating endpoints present ({mutating_count}) (+6)")
        add_template("authz_idor")

    # 6. SPA / Next.js / RSC / JS chunk richness
    js_chunks = max(
        _int_signal(sig.get("js_chunks")),
        _int_signal(sig.get("js_chunk_count")),
        _int_signal(sig.get("js_files")),
    )
    has_nextjs_rsc = (
        _bool_or_nonempty(sig, "nextjs", "next_js", "rsc")
        or framework in {"next", "nextjs", "next.js", "rsc"}
        or bool(kw_tokens & {"nextjs", "rsc"})
        or any(tok in joined_paths for tok in ("/_next/", "/_rsc", "__next"))
    )
    has_spa = (
        has_nextjs_rsc
        or _bool_or_nonempty(sig, "spa", "is_spa")
        or bool(kw_tokens & _SPA_FRAMEWORKS)
        or js_chunks > 0
        or ".chunk.js" in joined_paths
    )
    if has_nextjs_rsc or js_chunks >= 10:
        score += 10
        reasons.append("Next.js/RSC/rich JS chunk surface (+10)")
        add_template("recon_surface")
    elif has_spa:
        score += 7
        reasons.append("SPA/JS bundle richness (+7)")
        add_template("recon_surface")

    # 7. Mobile API prefix (/api/mobile, /v1/)
    has_mobile_api = (
        _bool_or_nonempty(
            sig, "mobile_api", "has_mobile_api", "mobile", "apk",
            "mobile_endpoints",
        )
        or bool(host_tokens & _MOBILE_HOST_LABELS)
        or bool(kw_tokens & {"mobile", "apk", "android", "ios"})
        or any(tok in joined_paths for tok in _MOBILE_PATH_TOKENS)
    )
    if has_mobile_api:
        score += 10
        reasons.append("mobile API prefix/surface (+10)")
        add_template("mobile_apk")
        add_template("authz_idor")

    # 8. Custom non-standard web port
    custom_ports: list[int] = []
    if host_port is not None and host_port not in _STANDARD_WEB_PORTS:
        custom_ports.append(host_port)
    raw_port = sig.get("port")
    if isinstance(raw_port, int) and not isinstance(raw_port, bool):
        if 1 <= raw_port <= 65535 and raw_port not in _STANDARD_WEB_PORTS:
            if raw_port not in custom_ports:
                custom_ports.append(raw_port)
    raw_ports = sig.get("ports")
    if isinstance(raw_ports, (list, tuple, set)):
        for p in raw_ports:
            if isinstance(p, int) and not isinstance(p, bool):
                if 1 <= p <= 65535 and p not in _STANDARD_WEB_PORTS:
                    if p not in custom_ports:
                        custom_ports.append(p)
    has_custom_port = bool(custom_ports) or bool(sig.get("custom_port"))
    if has_custom_port:
        score += 8
        label = (
            ",".join(str(p) for p in sorted(custom_ports))
            if custom_ports
            else "non-standard"
        )
        reasons.append(f"custom non-standard port ({label}) (+8)")
        add_template("recon_surface")

    # 9. Beta / staging / dev indicators
    has_staging = (
        _bool_or_nonempty(
            sig, "beta", "is_beta", "staging", "is_staging", "dev",
            "is_dev", "preprod", "sandbox", "uat", "canary",
        )
        or bool(all_tokens & _STAGING_LABELS)
        or any(f"/{lbl}/" in joined_paths for lbl in _STAGING_LABELS)
    )
    if has_staging:
        score += 10
        reasons.append("beta/staging/dev indicator (+10)")
        add_template("recon_surface")

    # Optional whitebox/source signal for template recommendation
    has_whitebox = (
        _bool_or_nonempty(
            sig, "whitebox", "source_available", "code_repo", "repo",
        )
        or bool(kw_tokens & _WHITEBOX_KEYWORDS)
    )
    if has_whitebox:
        score += 5
        reasons.append("source/whitebox context available (+5)")
        add_template("whitebox_re")

    # 10. Friction adjustments
    has_dynamic_surface = (
        has_auth or has_api or has_payment or has_admin_tenant
        or mutating_count > 0 or has_spa or has_mobile_api
        or has_custom_port or has_staging or has_whitebox
    )
    explicit_static = (
        bool(sig.get("static_only"))
        or bool(sig.get("is_static"))
        or bool(sig.get("cdn_only"))
        or bool(sig.get("marketing"))
        or str(sig.get("content_type") or "").strip().lower() in {
            "static", "cdn", "marketing",
        }
    )
    heuristic_static = (
        not has_dynamic_surface
        and bool(host_tokens & _STATIC_HOST_LABELS)
    )
    if explicit_static or heuristic_static:
        score -= 15
        reasons.append("static-only/marketing/CDN demotion (-15)")

    waf_penalty, waf_reason = _detect_waf_penalty(sig)
    if waf_penalty > 0:
        score -= waf_penalty
        reasons.append(waf_reason)

    final_score = max(0, min(100, int(round(score))))
    if final_score >= 75:
        tier = "P0"
    elif final_score >= 50:
        tier = "P1"
    elif final_score >= 25:
        tier = "P2"
    else:
        tier = "P3"

    if not rec_templates:
        rec_templates.append("recon_surface")
    elif "recon_surface" not in rec_templates and len(rec_templates) < 4:
        rec_templates.insert(0, "recon_surface")

    return redact_value({
        "host": normalized_host,
        "score": final_score,
        "tier": tier,
        "reasons": reasons,
        "recommended_templates": rec_templates,
        "waf_friction": waf_penalty > 0,
    })


def rank_targets_by_roi(
    targets: Sequence[Mapping[str, Any] | str],
) -> list[dict[str, Any]]:
    """Score and deterministically rank targets by descending ROI score."""
    if not isinstance(targets, Sequence) or isinstance(targets, (str, bytes)):
        raise CampaignError("targets must be a sequence of hosts or target dicts")
    merged_signals: dict[str, dict[str, Any]] = {}
    for entry in targets:
        if isinstance(entry, str):
            norm = _normalize_target_host(entry)
            merged_signals.setdefault(norm, {})
        elif isinstance(entry, Mapping):
            raw_host = entry.get("host") or entry.get("target") or ""
            norm = _normalize_target_host(str(raw_host))
            explicit_sig = entry.get("signals")
            sig_dict: dict[str, Any] = {}
            if isinstance(explicit_sig, Mapping):
                sig_dict.update(explicit_sig)
            for k, v in entry.items():
                if k not in {"host", "target", "signals", "scope"}:
                    sig_dict.setdefault(k, v)
            scope_items = entry.get("scope")
            if isinstance(scope_items, (list, tuple)) and "paths" not in sig_dict:
                derived_paths: list[str] = []
                for item in scope_items:
                    parsed = _parse_scope_entry(str(item))
                    if parsed["kind"] == "host" and parsed["path"] != "/":
                        derived_paths.append(parsed["path"])
                if derived_paths:
                    sig_dict["paths"] = derived_paths
            current = merged_signals.setdefault(norm, {})
            current.update(sig_dict)
        else:
            raise CampaignError(f"unsupported target entry: {type(entry).__name__}")

    scored = [
        score_target_roi(host, sigs)
        for host, sigs in merged_signals.items()
    ]
    scored.sort(key=lambda item: (-int(item["score"]), str(item["host"])))
    return scored


# ---------------------------------------------------------------------------
# 3. Offline Scope Importers (Burp Suite & HackerOne)
# ---------------------------------------------------------------------------

def _is_valid_concrete_host(host: str) -> bool:
    clean = host.strip().lower().rstrip(".")
    if not clean:
        return False
    base, _port = _split_host_and_port(clean)
    if base.startswith("*."):
        tail = base[2:]
        labels = tail.split(".")
        return len(labels) >= 2 and all(_LABEL_RE.match(lbl) for lbl in labels)
    labels = base.split(".")
    return all(_LABEL_RE.match(lbl) for lbl in labels)


def _expand_bounded_alternation(pattern: str) -> list[str]:
    """Expand a single non-wildcard regex alternation `(a|b)` if safe."""
    match = re.search(r"\((?:\?:)?([^()]+)\)", pattern)
    if not match or "*" in match.group(1) or "?" in match.group(1):
        return [pattern]
    alternatives = [alt for alt in match.group(1).split("|") if alt]
    if not alternatives or len(alternatives) > 16:
        return []
    prefix = pattern[:match.start()]
    suffix = pattern[match.end():]
    expanded: list[str] = []
    for alt in alternatives:
        expanded.extend(_expand_bounded_alternation(prefix + alt + suffix))
    return expanded


def _unescape_safe_regex_literal(pattern: str) -> str | None:
    """Convert escaped literals in a regex; fail closed if regex metachars remain."""
    sentinel = "\x00DOT\x00"
    if sentinel in pattern:
        return None
    has_regex_syntax = any(ch in _REGEX_META_CHARS - {"."} for ch in pattern)
    if not has_regex_syntax and "." in pattern:
        # Plain literal host/path passed without regex escaping or anchors.
        return pattern
    # Preserve escaped dots (and slashes/hyphens) before checking for wildcards
    # so unescaped '.' cannot slip through as a literal dot.
    decoded = (
        pattern.replace(r"\.", sentinel)
        .replace(r"\-", "-")
        .replace(r"\/", "/")
    )
    if any(ch in _REGEX_META_CHARS for ch in decoded):
        return None
    return decoded.replace(sentinel, ".")


def _burp_host_regex_to_hosts(raw_host: str) -> list[str]:
    """Convert a Burp host regex to LASR host/wildcard entries without widening."""
    text = str(raw_host or "").strip()
    if not text:
        return []
    anchored = text.startswith("^") or text.endswith("$")
    if text.startswith("^"):
        text = text[1:]
    if text.endswith("$"):
        text = text[:-1]
    text = text.strip().lower()

    # Exact prefix match for (.*\.)?domain or (?:.*\.)?domain
    opt_sub_match = re.match(r"^\((?:\?:)?\.\*\\\.\)\?(.+)$", text)
    if opt_sub_match:
        tail = _unescape_safe_regex_literal(opt_sub_match.group(1))
        if not tail:
            return []
        exact = tail.rstrip(".")
        wild = f"*.{exact}"
        if _is_valid_concrete_host(exact) and _is_valid_concrete_host(wild):
            return [exact, wild]
        return []

    # Subdomain-only wildcard: .*\.domain or .+\.domain
    sub_match = re.match(r"^(?:\.\*|\.\+)\\\.(.+)$", text)
    if sub_match:
        tail = _unescape_safe_regex_literal(sub_match.group(1))
        if not tail:
            return []
        wild = f"*.{tail.rstrip('.')}"
        return [wild] if _is_valid_concrete_host(wild) else []

    # Literal *.domain (sometimes pasted directly into Burp host field)
    if text.startswith("*."):
        tail = _unescape_safe_regex_literal(text[2:])
        if not tail:
            return []
        wild = f"*.{tail.rstrip('.')}"
        return [wild] if _is_valid_concrete_host(wild) else []

    # Bounded host alternation e.g. (api|pay)\.example\.com
    candidates = _expand_bounded_alternation(text)
    results: list[str] = []
    for cand in candidates:
        if anchored and not any(ch in _REGEX_META_CHARS - {"."} for ch in cand):
            # In anchored mode ^api.example.com$, unescaped '.' is regex any-char.
            sentinel = "\x00DOT\x00"
            decoded = cand.replace(r"\.", sentinel).replace(r"\-", "-")
            if any(ch in _REGEX_META_CHARS for ch in decoded):
                continue
            literal = decoded.replace(sentinel, ".").rstrip(".")
        else:
            decoded_lit = _unescape_safe_regex_literal(cand)
            if not decoded_lit:
                continue
            literal = decoded_lit.rstrip(".")
        if _is_valid_concrete_host(literal):
            results.append(literal)
    return results


def _burp_port_regex_to_ports(raw_port: str) -> list[int] | None:
    """Return explicit ports or None when unrestricted / standard."""
    text = str(raw_port or "").strip()
    if not text or text in {".*", "^.*$", "*"}:
        return None
    if text.startswith("^"):
        text = text[1:]
    if text.endswith("$"):
        text = text[:-1]
    parts = [text]
    if text.startswith("(") and text.endswith(")"):
        inner = text[1:-1]
        if inner.startswith("?:"):
            inner = inner[2:]
        parts = inner.split("|")
    ports: list[int] = []
    for part in parts:
        if not part.isdigit():
            return []
        port = int(part)
        if not 1 <= port <= 65535:
            return []
        ports.append(port)
    return ports


def _burp_file_regex_to_paths(raw_file: str) -> list[str]:
    """Convert Burp file regex to path prefix(es); [] means unrepresentable."""
    text = str(raw_file or "").strip()
    if not text or text in {".*", "^.*$", "^/.*$", "^/$", "/"}:
        return ["/"]
    if text.startswith("^"):
        text = text[1:]
    if text.endswith("$"):
        text = text[:-1]
    # Strip trailing wildcard suffixes like (/.*)? or /.* or .*
    text = re.sub(r"\((?:\?:)?/\.\*\)\?$", "", text)
    text = re.sub(r"/\.\*$", "", text)
    if text.endswith(".*"):
        text = text[:-2]
    candidates = _expand_bounded_alternation(text)
    paths: list[str] = []
    for cand in candidates:
        literal = _unescape_safe_regex_literal(cand)
        if not literal:
            continue
        clean = "/" + literal.lstrip("/")
        if len(clean) > 1:
            clean = clean.rstrip("/")
        if clean not in paths:
            paths.append(clean)
    return paths


def _format_scope_entry(
    host: str,
    *,
    scheme: str = "",
    port: int | None = None,
    path: str = "/",
) -> str:
    clean_scheme = scheme.strip().lower()
    if clean_scheme not in {"http", "https"}:
        clean_scheme = ""
    base_host = host.strip().lower().rstrip(".")
    port_suffix = ""
    if port is not None:
        default_port = 443 if clean_scheme == "https" else 80 if clean_scheme == "http" else None
        if clean_scheme and port == default_port:
            port_suffix = ""
        elif not clean_scheme and port in _STANDARD_WEB_PORTS:
            port_suffix = ""
        else:
            port_suffix = f":{port}"
    clean_path = "" if path in {"", "/"} else "/" + path.strip("/")
    if clean_scheme:
        return f"{clean_scheme}://{base_host}{port_suffix}{clean_path}"
    return f"{base_host}{port_suffix}{clean_path}"


def _parse_burp_rule(entry: Mapping[str, Any]) -> list[str]:
    if entry.get("enabled") is False:
        return []
    prefix = entry.get("prefix")
    if isinstance(prefix, str) and prefix.strip():
        return _normalize_declared_scope_item(prefix.strip())
    raw_host = entry.get("host")
    if not isinstance(raw_host, str) or not raw_host.strip():
        return []
    hosts = _burp_host_regex_to_hosts(raw_host)
    if not hosts:
        return []
    protocol = str(entry.get("protocol") or "any").strip().lower()
    if protocol not in {"http", "https", "any", ""}:
        return []
    scheme = protocol if protocol in {"http", "https"} else ""
    ports = _burp_port_regex_to_ports(str(entry.get("port") or ""))
    if ports == []:
        return []
    paths = _burp_file_regex_to_paths(str(entry.get("file") or ""))
    if not paths:
        return []
    out: list[str] = []
    for h in hosts:
        for p in paths:
            if ports is None:
                out.append(_format_scope_entry(h, scheme=scheme, path=p))
            else:
                for port in ports:
                    out.append(_format_scope_entry(h, scheme=scheme, port=port, path=p))
    return out


def _normalize_declared_scope_item(raw: str) -> list[str]:
    """Normalize a declared H1/URL scope string without widening wildcards."""
    text = str(raw or "").strip()
    if not text:
        return []
    if text.lower().startswith("repo:"):
        repo = text[5:].strip().lower()
        return [f"repo:{repo}"] if repo and "/" in repo else []

    lowered = text.lower()
    if lowered.startswith(("https://github.com/", "http://github.com/")):
        parsed = urlsplit(lowered)
        parts = [p for p in parsed.path.split("/") if p]
        if len(parts) >= 2:
            return [f"repo:{parts[0]}/{parts[1].removesuffix('.git')}"]

    if "://" in text:
        parsed = urlsplit(text)
        scheme = parsed.scheme.lower()
        if scheme not in {"http", "https"}:
            return []
        netloc = parsed.netloc.lower()
        host_raw = netloc.split("@")[-1]
        if not host_raw:
            return []
        port: int | None = None
        if ":" in host_raw and not host_raw.endswith("]"):
            host_only, port_str = host_raw.rsplit(":", 1)
            if not port_str.isdigit() or not (1 <= int(port_str) <= 65535):
                return []
            port = int(port_str)
        else:
            host_only = host_raw
        if not _is_valid_concrete_host(host_only):
            return []
        path = parsed.path or "/"
        if path.endswith("/*"):
            path = path[:-2] or "/"
        elif "*" in path:
            return []
        return [_format_scope_entry(host_only, scheme=scheme, port=port, path=path)]

    # Bare host, wildcard, or host/path
    if "/" in text:
        host_part, _, path_part = text.partition("/")
        path = "/" + path_part
        if path.endswith("/*"):
            path = path[:-2] or "/"
        elif "*" in path:
            return []
    else:
        host_part, path = text, "/"

    clean_host = host_part.strip().lower().rstrip(".")
    if not _is_valid_concrete_host(clean_host):
        return []
    base, port = _split_host_and_port(clean_host)
    return [_format_scope_entry(base, port=port, path=path)]


def _prune_excluded_from_in_scope(
    in_scope: list[str],
    out_of_scope: list[str],
) -> tuple[list[str], list[str]]:
    clean_out = sorted({entry for entry in out_of_scope if entry})
    clean_in: list[str] = []
    for entry in sorted({item for item in in_scope if item}):
        # Drop an in_scope entry when an explicit out_of_scope entry covers
        # the whole entry (i.e. entry narrows or equals the excluded entry).
        if clean_out and scope_entry_allowed(entry, clean_out):
            continue
        clean_in.append(entry)
    return clean_in, clean_out


def import_burp_scope(data: dict[str, Any]) -> dict[str, list[str]]:
    """Parse a Burp Suite JSON scope config into ``in_scope`` and ``out_of_scope``."""
    if not isinstance(data, Mapping):
        raise CampaignError("Burp scope data must be a JSON object")
    scope_obj: Any = data
    if "target" in data and isinstance(data["target"], Mapping):
        scope_obj = data["target"].get("scope", {})
    elif "scope" in data and isinstance(data["scope"], Mapping):
        scope_obj = data["scope"]
    if not isinstance(scope_obj, Mapping):
        raise CampaignError("Burp target.scope must be a JSON object")
    if "include" not in scope_obj and "exclude" not in scope_obj:
        raise CampaignError("Burp scope object must contain 'include' or 'exclude'")

    include_raw = scope_obj.get("include") or []
    exclude_raw = scope_obj.get("exclude") or []
    if not isinstance(include_raw, list) or not isinstance(exclude_raw, list):
        raise CampaignError("Burp scope 'include' and 'exclude' must be lists")

    in_scope: list[str] = []
    out_of_scope: list[str] = []
    for entry in include_raw:
        if isinstance(entry, Mapping):
            in_scope.extend(_parse_burp_rule(entry))
    for entry in exclude_raw:
        if isinstance(entry, Mapping):
            out_of_scope.extend(_parse_burp_rule(entry))

    clean_in, clean_out = _prune_excluded_from_in_scope(in_scope, out_of_scope)
    return {"in_scope": clean_in, "out_of_scope": clean_out}


def _extract_h1_items(data: dict[str, Any] | list[dict[str, Any]]) -> list[Mapping[str, Any]]:
    if isinstance(data, list):
        if any(not isinstance(item, Mapping) for item in data):
            raise CampaignError("HackerOne scope list entries must be JSON objects")
        return list(data)
    if not isinstance(data, Mapping):
        raise CampaignError("HackerOne scope data must be a JSON object or list")

    # JSON:API program envelope: data.relationships.structured_scopes.data
    rel = data.get("relationships")
    if not isinstance(rel, Mapping) and isinstance(data.get("data"), Mapping):
        rel = data["data"].get("relationships")
    if isinstance(rel, Mapping):
        ss = rel.get("structured_scopes")
        if isinstance(ss, Mapping) and isinstance(ss.get("data"), list):
            return [item for item in ss["data"] if isinstance(item, Mapping)]
        if isinstance(ss, list):
            return [item for item in ss if isinstance(item, Mapping)]

    for key in ("structured_scopes", "data", "results", "scopes"):
        raw = data.get(key)
        if isinstance(raw, list):
            return [item for item in raw if isinstance(item, Mapping)]
        if isinstance(raw, Mapping) and isinstance(raw.get("data"), list):
            return [item for item in raw["data"] if isinstance(item, Mapping)]

    if "asset_identifier" in data or "attributes" in data:
        return [data]
    raise CampaignError("unrecognized HackerOne scope JSON structure")


def import_hackerone_scope(
    data: dict[str, Any] | list[dict[str, Any]],
) -> dict[str, list[str]]:
    """Parse HackerOne structured_scopes JSON into ``in_scope`` and ``out_of_scope``."""
    items = _extract_h1_items(data)
    in_scope: list[str] = []
    out_of_scope: list[str] = []

    for item in items:
        raw_attrs = item.get("attributes")
        attrs: Mapping[str, Any] = (
            raw_attrs if isinstance(raw_attrs, Mapping) else item
        )
        identifier = str(
            attrs.get("asset_identifier")
            or attrs.get("identifier")
            or attrs.get("asset")
            or ""
        ).strip()
        if not identifier:
            continue
        asset_type = str(attrs.get("asset_type") or "URL").strip().upper()
        if asset_type not in {"URL", "WILDCARD", "API", "DOMAIN", "SOURCE_CODE", "OTHER", ""}:
            continue
        if asset_type == "SOURCE_CODE" and "/" in identifier and not identifier.startswith(("http://", "https://", "repo:")):
            normalized = [f"repo:{identifier.lower()}"]
        else:
            normalized = _normalize_declared_scope_item(identifier)
        if not normalized:
            continue

        eligible_sub = attrs.get("eligible_for_submission")
        eligible_bounty = attrs.get("eligible_for_bounty")
        explicit_in_scope = attrs.get("in_scope")
        is_excluded = (
            eligible_sub is False
            or explicit_in_scope is False
            or (eligible_sub is None and eligible_bounty is False)
        )
        if is_excluded:
            out_of_scope.extend(normalized)
        else:
            in_scope.extend(normalized)

    clean_in, clean_out = _prune_excluded_from_in_scope(in_scope, out_of_scope)
    return {"in_scope": clean_in, "out_of_scope": clean_out}


# ---------------------------------------------------------------------------
# 4. Native Campaign / Swarm Orchestrator
# ---------------------------------------------------------------------------

def _require_campaign_id(value: Any) -> str:
    if not isinstance(value, str) or not _ID_RE.match(value):
        raise CampaignError(f"campaign_id must match {_ID_RE.pattern}")
    return value


def _slugify(value: str, fallback: str = "host") -> str:
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "-", str(value or "")).strip("._-")
    if not cleaned or not cleaned[0].isalnum():
        cleaned = f"{fallback}-{cleaned}" if cleaned else fallback
    return cleaned[:48]


def _resolve_intent_budget(
    template_budget: Mapping[str, Any],
    override: Mapping[str, Any] | None,
) -> dict[str, Any]:
    merged = {
        "tool_calls": template_budget["tool_calls"],
        "minutes": template_budget["minutes"],
        "tokens": template_budget.get("tokens"),
    }
    if override is not None:
        if not isinstance(override, Mapping):
            raise CampaignError("budget_per_intent must be an object")
        for key in ("tool_calls", "minutes", "tokens"):
            if key in override:
                merged[key] = override[key]
    tc = merged["tool_calls"]
    mins = merged["minutes"]
    toks = merged["tokens"]
    if not isinstance(tc, int) or isinstance(tc, bool) or tc < 1:
        raise CampaignError("budget_per_intent.tool_calls must be a positive int")
    if not isinstance(mins, (int, float)) or isinstance(mins, bool) or not math.isfinite(mins) or mins <= 0:
        raise CampaignError("budget_per_intent.minutes must be positive")
    if toks is not None and (not isinstance(toks, int) or isinstance(toks, bool) or toks < 1):
        raise CampaignError("budget_per_intent.tokens must be null or a positive int")
    return {"tool_calls": int(tc), "minutes": float(mins), "tokens": toks}


def _extract_hosts_in_text(text: str, campaign_hosts: Sequence[str]) -> list[str]:
    lowered = str(text or "").lower()
    matched: list[str] = []
    # Prefer concrete host matches ordered longest-first with boundary checks.
    ordered_hosts = sorted(set(campaign_hosts), key=lambda h: (-len(h), h))
    for host in ordered_hosts:
        if host.startswith("*."):
            tail = host[2:]
            pattern = re.compile(
                r"(?<![a-z0-9.-])(?:[a-z0-9-]+\.)+"
                + re.escape(tail)
                + r"(?![a-z0-9-])"
            )
            if pattern.search(lowered) and host not in matched:
                matched.append(host)
            continue
        base, _port = _split_host_and_port(host)
        for cand in (host, base):
            if not cand:
                continue
            pattern = re.compile(
                r"(?<![a-z0-9.-])" + re.escape(cand) + r"(?![a-z0-9-])"
            )
            if pattern.search(lowered):
                if host not in matched:
                    matched.append(host)
                break
    return matched


def _infer_target_template(text: str, source_template: str) -> str:
    lowered = str(text or "").lower()
    for tpl, keywords in _LEAD_TEMPLATE_RULES:
        if any(kw in lowered for kw in keywords):
            return tpl
    return "authz_idor" if source_template != "authz_idor" else "business_logic"


def _is_actionable_summary(
    text: str,
    *,
    source_host: str,
    source_template: str,
    campaign_hosts: Sequence[str],
) -> bool:
    if not text.strip():
        return False
    hosts_found = _extract_hosts_in_text(text, campaign_hosts)
    if any(h != source_host for h in hosts_found):
        return True
    inferred = _infer_target_template(text, source_template)
    lowered = text.lower()
    has_lead_cue = any(
        any(kw in lowered for kw in keywords)
        for _tpl, keywords in _LEAD_TEMPLATE_RULES
    )
    return has_lead_cue and inferred != source_template


class CampaignManager:
    """Event-sourced campaign/swarm orchestrator backed by EventStore."""

    def __init__(
        self,
        store: EventStore,
        *,
        adapter: HarnessAdapter | None = None,
        lease_manager: Any = None,
    ):
        self.store = store
        self.adapter = adapter or HarnessAdapter(store, lease_manager=lease_manager)

    def _campaign_events(self, campaign_id: str | None = None) -> list[Any]:
        events = self.store.events_by_type(
            ("campaign.created", "campaign.lead_promoted")
        )
        if campaign_id is None:
            return events
        return [
            ev for ev in events
            if str((ev.payload or {}).get("campaign_id") or "") == campaign_id
        ]

    def _get_campaign_record(self, campaign_id: str) -> dict[str, Any]:
        for ev in self.store.events_by_type("campaign.created"):
            payload = ev.payload or {}
            if payload.get("campaign_id") == campaign_id:
                return dict(payload)
        raise CampaignError(f"unknown campaign_id: {campaign_id}")

    def create_campaign(
        self,
        campaign_id: str,
        targets: Sequence[str | Mapping[str, Any]],
        templates: Sequence[str] | None = None,
        budget_per_intent: Mapping[str, Any] | None = None,
        group_size: int = 4,
        scope_by_host: Mapping[str, Sequence[str]] | None = None,
        *,
        one_run_per_host: bool = False,
        run_budget: Mapping[str, Any] | None = None,
        lease_seconds: int | None = None,
    ) -> dict[str, Any]:
        """Rank targets, group hosts, freeze Harness runs, and seed worker intents."""
        cid = _require_campaign_id(campaign_id)
        if not isinstance(targets, Sequence) or isinstance(targets, (str, bytes)) or not targets:
            raise CampaignError("targets must be a non-empty sequence")
        if isinstance(group_size, bool) or not isinstance(group_size, int) or not 1 <= group_size <= 10:
            raise CampaignError("group_size must be an integer between 1 and 10")
        if lease_seconds is not None and (
            isinstance(lease_seconds, bool)
            or not isinstance(lease_seconds, int)
            or not 30 <= lease_seconds <= 86400
        ):
            raise CampaignError("lease_seconds must be between 30 and 86400")

        explicit_templates: list[str] | None = None
        if templates is not None:
            if not isinstance(templates, Sequence) or isinstance(templates, (str, bytes)) or not templates:
                raise CampaignError("templates must be a non-empty sequence of template names")
            seen_tpl: list[str] = []
            for tpl_name in templates:
                key = str(tpl_name or "").strip()
                if key not in WORKER_TEMPLATES:
                    raise CampaignError(f"unknown worker template: {tpl_name!r}")
                if key not in seen_tpl:
                    seen_tpl.append(key)
            explicit_templates = seen_tpl

        norm_scope_map: dict[str, list[str]] = {}
        if scope_by_host is not None:
            if not isinstance(scope_by_host, Mapping):
                raise CampaignError("scope_by_host must be a mapping")
            for raw_h, raw_entries in scope_by_host.items():
                norm_h = _normalize_target_host(str(raw_h))
                entries = [str(x).strip() for x in raw_entries if str(x).strip()]
                if entries:
                    norm_scope_map[norm_h] = sorted(set(entries))

        # Collect per-target raw scope and enrich target inputs for ranking.
        raw_scope_for_host: dict[str, list[str]] = {}
        enriched_targets: list[dict[str, Any]] = []
        for item in targets:
            if isinstance(item, str):
                norm_h = _normalize_target_host(item)
                host_scope = norm_scope_map.get(norm_h) or [norm_h]
                raw_scope_for_host[norm_h] = sorted(set(host_scope))
                enriched_targets.append({"host": norm_h, "scope": host_scope})
            elif isinstance(item, Mapping):
                raw_h = item.get("host") or item.get("target") or ""
                norm_h = _normalize_target_host(str(raw_h))
                item_scope = item.get("scope")
                if norm_h in norm_scope_map:
                    host_scope = list(norm_scope_map[norm_h])
                elif isinstance(item_scope, (list, tuple)) and item_scope:
                    host_scope = sorted({str(x).strip() for x in item_scope if str(x).strip()})
                else:
                    host_scope = [norm_h]
                raw_scope_for_host[norm_h] = host_scope
                copy_item = dict(item)
                copy_item["host"] = norm_h
                copy_item["scope"] = host_scope
                enriched_targets.append(copy_item)
            else:
                raise CampaignError(f"unsupported target entry: {type(item).__name__}")

        ranked_targets = rank_targets_by_roi(enriched_targets)
        roi_by_host = {item["host"]: item for item in ranked_targets}
        ordered_hosts = [item["host"] for item in ranked_targets]

        # Build launch groups (wildcards handled explicitly so none are dropped).
        if one_run_per_host:
            groups: list[list[str]] = [[h] for h in ordered_hosts]
        else:
            concrete_hosts = [h for h in ordered_hosts if not h.startswith("*.")]
            wildcard_hosts = [h for h in ordered_hosts if h.startswith("*.")]
            groups = build_launch_groups(concrete_hosts, group_size=group_size)
            for wh in wildcard_hosts:
                groups.append([wh])
            groups.sort(
                key=lambda grp: (
                    -max(int(roi_by_host[h]["score"]) for h in grp),
                    -sum(int(roi_by_host[h]["score"]) for h in grp) / max(1, len(grp)),
                    grp,
                )
            )

        planned_runs: list[dict[str, Any]] = []
        for g_idx, group_hosts in enumerate(groups, start=1):
            group_sorted_hosts = sorted(
                group_hosts,
                key=lambda h: (-int(roi_by_host[h]["score"]), h),
            )
            run_id = f"{cid}-g{g_idx}"
            run_scope_entries: list[str] = []
            for h in group_sorted_hosts:
                for s_entry in raw_scope_for_host[h]:
                    if s_entry not in run_scope_entries:
                        run_scope_entries.append(s_entry)
            run_scope = sorted(set(run_scope_entries))
            lead_host = group_sorted_hosts[0]
            lead_scope = raw_scope_for_host[lead_host]
            # Pick a run target guaranteed to be inside run_scope even if scheme-pinned.
            run_target = (
                lead_host
                if scope_entry_allowed(lead_host, run_scope)
                else lead_scope[0]
            )

            planned_intents: list[dict[str, Any]] = []
            intent_seq = 0
            for host in group_sorted_hosts:
                host_roi = roi_by_host[host]
                host_scope = sorted(set(raw_scope_for_host[host]))
                intent_target = (
                    host
                    if scope_entry_allowed(host, run_scope)
                    else host_scope[0]
                )
                tpl_list = (
                    list(explicit_templates)
                    if explicit_templates is not None
                    else list(host_roi["recommended_templates"])
                )
                host_slug = _slugify(host)
                for tpl_name in tpl_list:
                    intent_seq += 1
                    tpl = WORKER_TEMPLATES[tpl_name]
                    intent_id = f"{run_id}-i{intent_seq:02d}-{host_slug}-{tpl_name}"
                    if len(intent_id) > 120:
                        digest = hashlib.sha256(intent_id.encode("utf-8")).hexdigest()[:10]
                        intent_id = f"{run_id}-i{intent_seq:02d}-{tpl_name}-{digest}"
                    budget = _resolve_intent_budget(tpl["default_budget"], budget_per_intent)
                    effective_lease = (
                        lease_seconds if lease_seconds is not None else int(tpl["lease_seconds"])
                    )
                    scope_desc = ", ".join(host_scope)
                    objective = tpl["objective_template"].format(
                        target=host,
                        scope=scope_desc,
                    )
                    idem_seed = f"{cid}:{run_id}:{intent_id}"
                    idem_key = f"camp-intent-{hashlib.sha256(idem_seed.encode('utf-8')).hexdigest()[:24]}"
                    packet = {
                        "schema_version": SCHEMA_VERSION,
                        "run_id": run_id,
                        "intent_id": intent_id,
                        "idempotency_key": idem_key,
                        "target": intent_target,
                        "scope": host_scope,
                        "objective": objective,
                        "constraints": list(tpl["default_constraints"]),
                        "budget": budget,
                        "evidence_required": list(tpl["evidence_required"]),
                        "lease_seconds": effective_lease,
                    }
                    planned_intents.append({
                        "intent_id": intent_id,
                        "host": host,
                        "template": tpl_name,
                        "scope": host_scope,
                        "packet": packet,
                    })

            planned_runs.append({
                "run_id": run_id,
                "target": run_target,
                "scope": run_scope,
                "hosts": group_sorted_hosts,
                "intents": planned_intents,
            })

        canonical_targets = [
            {**t, "scope": raw_scope_for_host[t["host"]]}
            for t in ranked_targets
        ]
        norm_budget_meta = (
            dict(budget_per_intent) if budget_per_intent is not None else None
        )
        campaign_payload = redact_value({
            "schema_version": SCHEMA_VERSION,
            "campaign_id": cid,
            "group_size": group_size,
            "one_run_per_host": bool(one_run_per_host),
            "templates": explicit_templates,
            "budget_per_intent": norm_budget_meta,
            "run_budget": dict(run_budget) if run_budget else {},
            "targets": canonical_targets,
            "runs": [
                {
                    "run_id": r["run_id"],
                    "target": r["target"],
                    "scope": r["scope"],
                    "hosts": r["hosts"],
                    "intents": [
                        {
                            "intent_id": it["intent_id"],
                            "host": it["host"],
                            "template": it["template"],
                            "scope": it["scope"],
                        }
                        for it in r["intents"]
                    ],
                }
                for r in planned_runs
            ],
        })

        # Check existing campaign before mutating any Harness runs so a
        # conflicting replay fails cleanly with zero orphan runs.
        campaign_idem = f"campaign:created:{cid}"
        existing_events = self._campaign_events(cid)
        for ev in existing_events:
            if ev.event_type == "campaign.created":
                if ev.payload != campaign_payload:
                    raise CampaignConflict(
                        f"campaign {cid!r} already exists with a different configuration"
                    )
                return {
                    **campaign_payload,
                    "status": "created",
                    "idempotent_replay": True,
                }

        for r in planned_runs:
            self.adapter.create_run(
                run_id=r["run_id"],
                target=r["target"],
                scope=r["scope"],
                budget=dict(run_budget) if run_budget else None,
            )
            for it in r["intents"]:
                self.adapter.add_intent(it["packet"])

        self.store.append("campaign.created", campaign_payload, idempotency_key=campaign_idem)
        return {
            **campaign_payload,
            "status": "created",
            "idempotent_replay": False,
        }

    @staticmethod
    def _build_lead_payload(
        *,
        campaign_id: str,
        kind: str,
        source_run_id: str,
        source_intent_id: str,
        source_host: str,
        source_template: str,
        target_run_id: str | None,
        target_intent_id: str | None,
        target_host: str,
        target_template: str,
        signal: str,
    ) -> dict[str, Any]:
        lead_material = "|".join([
            kind,
            source_run_id,
            source_intent_id,
            target_host,
            target_template,
            signal,
        ])
        lead_id = f"lead-{hashlib.sha256(lead_material.encode('utf-8')).hexdigest()[:12]}"
        if target_intent_id:
            prefix = "Resolve blocker via" if kind == "blocker" else "Follow up in"
            actionable = (
                f"{prefix} slice {target_intent_id} ({target_run_id}) "
                f"on {target_host} [{target_template}]: {signal}"
            )
        else:
            actionable = (
                f"Seed/run {target_template} slice on {target_host}: {signal}"
            )
        return dict(redact_value({
            "schema_version": SCHEMA_VERSION,
            "lead_id": lead_id,
            "campaign_id": campaign_id,
            "kind": kind,
            "source_run_id": source_run_id,
            "source_intent_id": source_intent_id,
            "source_host": source_host,
            "source_template": source_template,
            "target_run_id": target_run_id,
            "target_intent_id": target_intent_id,
            "target_host": target_host,
            "target_template": target_template,
            "signal": signal,
            "actionable_next_step": actionable,
        }))

    def promote_lead(
        self,
        campaign_id: str,
        *,
        source_run_id: str,
        source_intent_id: str,
        target_host: str,
        target_template: str,
        signal: str,
        kind: str = "lead",
        target_run_id: str | None = None,
        target_intent_id: str | None = None,
        idempotency_key: str | None = None,
    ) -> dict[str, Any]:
        """Explicitly record a cross-run ``campaign.lead_promoted`` event."""
        cid = _require_campaign_id(campaign_id)
        record = self._get_campaign_record(cid)
        if target_template not in WORKER_TEMPLATES:
            raise CampaignError(f"unknown target_template: {target_template!r}")
        norm_target_host = _normalize_target_host(target_host)

        source_host = ""
        source_template = ""
        resolved_target_run = target_run_id
        resolved_target_intent = target_intent_id
        for r in record["runs"]:
            for it in r["intents"]:
                if r["run_id"] == source_run_id and it["intent_id"] == source_intent_id:
                    source_host = it["host"]
                    source_template = it["template"]
                if (
                    resolved_target_intent is None
                    and it["host"] == norm_target_host
                    and it["template"] == target_template
                    and it["intent_id"] != source_intent_id
                ):
                    resolved_target_run = r["run_id"]
                    resolved_target_intent = it["intent_id"]
            if resolved_target_run is None and norm_target_host in r["hosts"]:
                resolved_target_run = r["run_id"]

        clean_signal = str(signal or "").strip()
        if not clean_signal:
            raise CampaignError("signal must be non-empty")

        payload = self._build_lead_payload(
            campaign_id=cid,
            kind=kind,
            source_run_id=source_run_id,
            source_intent_id=source_intent_id,
            source_host=source_host,
            source_template=source_template,
            target_run_id=resolved_target_run,
            target_intent_id=resolved_target_intent,
            target_host=norm_target_host,
            target_template=target_template,
            signal=clean_signal,
        )
        lead_id = str(payload["lead_id"])
        derived_key = (
            f"campaign:lead:{cid}:{idempotency_key.strip()}"
            if isinstance(idempotency_key, str) and idempotency_key.strip()
            else f"campaign:lead:{cid}:{lead_id}"
        )
        self.store.append("campaign.lead_promoted", payload, idempotency_key=derived_key)
        return dict(payload)

    def _harvest_and_match_leads(
        self,
        record: dict[str, Any],
        run_statuses: Mapping[str, dict[str, Any]],
        *,
        persist: bool,
    ) -> list[dict[str, Any]]:
        cid = str(record["campaign_id"])
        campaign_hosts = [str(t["host"]) for t in record["targets"]]

        # Build lookup of all slices in the campaign.
        slice_by_intent: dict[tuple[str, str], dict[str, Any]] = {}
        slices_by_host_tpl: dict[tuple[str, str], list[dict[str, Any]]] = {}
        slices_by_host: dict[str, list[dict[str, Any]]] = {}
        run_by_host: dict[str, str] = {}

        for r in record["runs"]:
            rid = r["run_id"]
            st_map = {
                it["intent_id"]: it
                for it in run_statuses.get(rid, {}).get("intents", [])
            }
            for h in r["hosts"]:
                run_by_host.setdefault(h, rid)
            for it in r["intents"]:
                iid = it["intent_id"]
                live = st_map.get(iid, {})
                entry = {
                    "run_id": rid,
                    "intent_id": iid,
                    "host": it["host"],
                    "template": it["template"],
                    "status": live.get("status", "pending"),
                }
                slice_by_intent[(rid, iid)] = entry
                slices_by_host_tpl.setdefault((it["host"], it["template"]), []).append(entry)
                slices_by_host.setdefault(it["host"], []).append(entry)

        def pick_sibling(
            *,
            source_rid: str,
            source_iid: str,
            target_host: str,
            target_tpl: str,
        ) -> tuple[str | None, str | None]:
            candidates = [
                s for s in slices_by_host_tpl.get((target_host, target_tpl), [])
                if (s["run_id"], s["intent_id"]) != (source_rid, source_iid)
            ]
            if not candidates:
                candidates = [
                    s for s in slices_by_host.get(target_host, [])
                    if (s["run_id"], s["intent_id"]) != (source_rid, source_iid)
                ]
            if candidates:
                # Prefer pending/running/blocked over already-done slices.
                candidates.sort(
                    key=lambda s: (1 if s["status"] == "done" else 0, s["run_id"], s["intent_id"])
                )
                return candidates[0]["run_id"], candidates[0]["intent_id"]
            return run_by_host.get(target_host), None

        # Existing promoted leads already persisted in EventStore.
        persisted_by_id: dict[str, dict[str, Any]] = {}
        for ev in self._campaign_events(cid):
            if ev.event_type == "campaign.lead_promoted":
                payload = dict(ev.payload or {})
                lid = str(payload.get("lead_id") or "")
                if lid:
                    persisted_by_id[lid] = payload

        discovered: list[dict[str, Any]] = []
        seen_ids: set[str] = set()

        for r in record["runs"]:
            rid = r["run_id"]
            r_status = run_statuses.get(rid, {})
            for intent in r_status.get("intents", []):
                iid = intent["intent_id"]
                meta = slice_by_intent.get((rid, iid), {})
                src_host = str(meta.get("host") or intent.get("target") or "")
                src_tpl = str(meta.get("template") or "recon_surface")
                result = intent.get("result") or {}

                raw_items: list[tuple[str, str]] = []
                next_intent = result.get("next_intent")
                if isinstance(next_intent, str) and next_intent.strip():
                    raw_items.append(("next_intent", next_intent.strip()))
                for blocker in intent.get("blockers") or []:
                    if isinstance(blocker, str) and blocker.strip():
                        raw_items.append(("blocker", blocker.strip()))
                summary = result.get("summary")
                if isinstance(summary, str) and _is_actionable_summary(
                    summary,
                    source_host=src_host,
                    source_template=src_tpl,
                    campaign_hosts=campaign_hosts,
                ):
                    raw_items.append(("lead", summary.strip()))
                for cov in intent.get("coverage_delta") or []:
                    if not isinstance(cov, Mapping):
                        continue
                    note = str(cov.get("note") or "").strip()
                    if note and _is_actionable_summary(
                        note,
                        source_host=src_host,
                        source_template=src_tpl,
                        campaign_hosts=campaign_hosts,
                    ):
                        raw_items.append(("lead", note))

                for kind, text in raw_items:
                    hosts_in_text = _extract_hosts_in_text(text, campaign_hosts)
                    sibling_hosts = [h for h in hosts_in_text if h != src_host]
                    target_host = (
                        sibling_hosts[0]
                        if sibling_hosts
                        else (hosts_in_text[0] if hosts_in_text else src_host)
                    )
                    target_tpl = _infer_target_template(text, src_tpl)
                    t_rid, t_iid = pick_sibling(
                        source_rid=rid,
                        source_iid=iid,
                        target_host=target_host,
                        target_tpl=target_tpl,
                    )
                    # Avoid self-loop if no sibling slice and same host+template.
                    if (
                        t_iid is None
                        and target_host == src_host
                        and target_tpl == src_tpl
                        and kind != "blocker"
                    ):
                        continue

                    lead_payload = self._build_lead_payload(
                        campaign_id=cid,
                        kind=kind,
                        source_run_id=rid,
                        source_intent_id=iid,
                        source_host=src_host,
                        source_template=src_tpl,
                        target_run_id=t_rid,
                        target_intent_id=t_iid,
                        target_host=target_host,
                        target_template=target_tpl,
                        signal=text,
                    )
                    lead_id = str(lead_payload["lead_id"])
                    if lead_id in seen_ids:
                        continue
                    seen_ids.add(lead_id)
                    if persist and lead_id not in persisted_by_id and not getattr(self.store, "_key_rejected", False):
                        self.store.append(
                            "campaign.lead_promoted",
                            lead_payload,
                            idempotency_key=f"campaign:lead:{cid}:{lead_id}",
                        )
                        persisted_by_id[lead_id] = lead_payload
                    discovered.append(lead_payload)

        # Include any manually promoted leads not produced by auto-harvest.
        for lid, payload in sorted(persisted_by_id.items()):
            if lid not in seen_ids:
                seen_ids.add(lid)
                discovered.append(payload)

        discovered.sort(key=lambda item: (item["target_host"], item["target_template"], item["lead_id"]))
        return discovered

    def campaign_status(
        self,
        campaign_id: str,
        *,
        persist_leads: bool = True,
    ) -> dict[str, Any]:
        """Aggregate run statuses, findings, promoted leads, and starved hosts."""
        cid = _require_campaign_id(campaign_id)
        record = self._get_campaign_record(cid)
        campaign_hosts = [str(t["host"]) for t in record["targets"]]

        run_statuses: dict[str, dict[str, Any]] = {}
        run_views: list[dict[str, Any]] = []
        total_counts = {"pending": 0, "running": 0, "blocked": 0, "done": 0}
        all_findings: list[dict[str, Any]] = []
        confirmed_findings: list[dict[str, Any]] = []

        host_stats: dict[str, dict[str, Any]] = {
            t["host"]: {
                "host": t["host"],
                "score": t["score"],
                "tier": t["tier"],
                "intents_total": 0,
                "pending": 0,
                "running": 0,
                "blocked": 0,
                "done": 0,
                "measured_observations": 0,
                "self_reported_tool_calls": 0,
                "confirmed_findings": 0,
            }
            for t in record["targets"]
        }

        for r in record["runs"]:
            rid = r["run_id"]
            st = self.adapter.status(rid)
            run_statuses[rid] = st
            run_counts = {
                k: int(st.get("counts", {}).get(k, 0))
                for k in ("pending", "running", "blocked", "done")
            }
            for k, val in run_counts.items():
                total_counts[k] += val

            intent_meta = {it["intent_id"]: it for it in r["intents"]}
            for intent in st.get("intents", []):
                iid = intent["intent_id"]
                meta = intent_meta.get(iid, {})
                host = str(meta.get("host") or "")
                h_stat = host_stats.get(host)
                if h_stat is not None:
                    h_stat["intents_total"] += 1
                    st_name = str(intent.get("status") or "pending")
                    if st_name in h_stat:
                        h_stat[st_name] += 1
                    h_stat["self_reported_tool_calls"] += int(
                        (intent.get("usage_total") or {}).get("tool_calls", 0)
                    )
                    # Attribute HTTP observations by URL host when available, else intent host.
                    for ev in intent.get("evidence", []):
                        if ev.get("source") != "http_observation":
                            continue
                        obs_host = _observation_host(str(ev.get("url") or ""))
                        target_stat = host_stats.get(obs_host) or h_stat
                        target_stat["measured_observations"] += 1

            for finding in st.get("findings", []):
                tagged = {**finding, "run_id": rid}
                all_findings.append(tagged)
                if finding.get("status") == "confirmed":
                    confirmed_findings.append(tagged)
                    fid_intent = str(finding.get("intent_id") or "")
                    f_host = str((intent_meta.get(fid_intent) or {}).get("host") or "")
                    if f_host in host_stats:
                        host_stats[f_host]["confirmed_findings"] += 1

            run_views.append({
                "run_id": rid,
                "target": st["target"],
                "scope": st["scope"],
                "hosts": list(r["hosts"]),
                "counts": run_counts,
                "measured_usage": st["measured_usage"],
                "findings_count": len(st.get("findings", [])),
                "confirmed_findings_count": sum(
                    1 for f in st.get("findings", []) if f.get("status") == "confirmed"
                ),
                "intents": st.get("intents", []),
            })

        total_intents = sum(total_counts.values())
        completion_pct = (
            round((total_counts["done"] / total_intents) * 100.0, 2)
            if total_intents > 0
            else 0.0
        )

        zero_observation_hosts = sorted(
            h for h, hs in host_stats.items() if hs["measured_observations"] == 0
        )
        any_host_observed = any(
            hs["measured_observations"] > 0 for hs in host_stats.values()
        )
        if len(campaign_hosts) >= 2:
            starved_hosts = sorted(
                h for h, hs in host_stats.items()
                if hs["measured_observations"] == 0
                and (any_host_observed or hs["self_reported_tool_calls"] == 0)
            )
        else:
            starved_hosts = []

        promoted_leads = self._harvest_and_match_leads(
            record, run_statuses, persist=persist_leads,
        )

        return redact_value({
            "schema_version": SCHEMA_VERSION,
            "campaign_id": cid,
            "total_runs": len(run_views),
            "total_intents": total_intents,
            "counts": total_counts,
            "completion_pct": completion_pct,
            "runs": run_views,
            "findings": all_findings,
            "confirmed_findings": confirmed_findings,
            "confirmed_finding_count": len(confirmed_findings),
            "promoted_leads": promoted_leads,
            "starved_hosts": starved_hosts,
            "zero_observation_hosts": zero_observation_hosts,
            "host_metrics": host_stats,
            "targets": record["targets"],
            "templates": record.get("templates"),
        })

    def list_campaigns(self) -> list[dict[str, Any]]:
        """List all campaigns stored in the EventStore with aggregate status."""
        created_events = self.store.events_by_type("campaign.created")
        summaries: list[dict[str, Any]] = []
        seen_ids: set[str] = set()
        for ev in created_events:
            payload = ev.payload or {}
            cid = str(payload.get("campaign_id") or "")
            if not cid or cid in seen_ids:
                continue
            seen_ids.add(cid)
            st = self.campaign_status(cid, persist_leads=False)
            summaries.append({
                "campaign_id": cid,
                "created_at": ev.created_at,
                "target_count": len(st["targets"]),
                "total_runs": st["total_runs"],
                "total_intents": st["total_intents"],
                "counts": st["counts"],
                "completion_pct": st["completion_pct"],
                "confirmed_finding_count": st["confirmed_finding_count"],
                "promoted_leads_count": len(st["promoted_leads"]),
                "starved_hosts": st["starved_hosts"],
                "templates": st["templates"],
            })
        return summaries


def _observation_host(url: str) -> str:
    if not url:
        return ""
    try:
        parsed = urlsplit(url)
    except ValueError:
        return ""
    host = (parsed.hostname or "").lower().rstrip(".")
    if not host:
        return ""
    try:
        port = parsed.port
    except ValueError:
        port = None
    if port and port not in _STANDARD_WEB_PORTS:
        return f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
    return host


# ---------------------------------------------------------------------------
# 5. CLI Integration Helpers
# ---------------------------------------------------------------------------

def _read_json_input(path: str) -> Any:
    text = sys.stdin.read() if path == "-" else Path(path).read_text(encoding="utf-8")
    return json.loads(text)


def _split_csv_list(values: Sequence[str]) -> list[str]:
    items: list[str] = []
    for raw in values:
        for part in str(raw).split(","):
            clean = part.strip()
            if clean:
                items.append(clean)
    return items


def _auto_import_scope(raw: Any, fmt: str) -> dict[str, list[str]]:
    if fmt == "burp":
        if not isinstance(raw, dict):
            raise CampaignError("Burp scope file must be a JSON object")
        return import_burp_scope(raw)
    if fmt == "hackerone":
        if not isinstance(raw, (dict, list)):
            raise CampaignError("HackerOne scope file must be a JSON object or list")
        return import_hackerone_scope(raw)
    if isinstance(raw, list):
        return import_hackerone_scope(raw)
    if isinstance(raw, dict):
        if "in_scope" in raw and isinstance(raw["in_scope"], list):
            in_s = [str(x).strip() for x in raw["in_scope"] if str(x).strip()]
            out_s = [str(x).strip() for x in (raw.get("out_of_scope") or []) if str(x).strip()]
            return {"in_scope": sorted(set(in_s)), "out_of_scope": sorted(set(out_s))}
        if "target" in raw or "include" in raw or "exclude" in raw:
            return import_burp_scope(raw)
        if any(k in raw for k in ("relationships", "structured_scopes", "data", "results", "scopes", "asset_identifier", "attributes")):
            return import_hackerone_scope(raw)
    raise CampaignError(
        "could not auto-detect scope format; pass --format burp or --format hackerone"
    )


def add_campaign_parser(sub: argparse._SubParsersAction[Any]) -> None:
    """Register the ``lasr campaign`` subcommand parser."""
    camp = sub.add_parser(
        "campaign",
        help="orchestrate multi-host campaigns, target ROI scoring, and scope import",
    )
    csub = camp.add_subparsers(dest="campaign_command", required=True)

    create = csub.add_parser(
        "create",
        help="rank targets, group into Harness runs, and seed worker intents",
    )
    create.add_argument("--db", default="lasr.db", help="SQLite event database path")
    create.add_argument("--campaign-id", required=True, help="unique campaign identifier")
    create.add_argument(
        "--target", action="append", default=[],
        help="target host or URL (repeatable, comma lists ok)",
    )
    create.add_argument(
        "--targets-file", default=None,
        help="JSON file containing a list of host strings or enriched target dicts",
    )
    create.add_argument(
        "--scope-file", default=None,
        help="Burp, HackerOne, or LASR JSON scope file",
    )
    create.add_argument(
        "--scope-format", choices=["auto", "burp", "hackerone"], default="auto",
        help="scope file format when --scope-file is used (default: auto)",
    )
    create.add_argument(
        "--template", action="append", default=[],
        help="worker template name (repeatable, comma lists ok); defaults to ROI-recommended",
    )
    create.add_argument("--group-size", type=int, default=4, help="hosts per run group (default: 4)")
    create.add_argument("--one-run-per-host", action="store_true", help="create one run per host")
    create.add_argument("--budget-json", default=None, help="JSON budget override per intent")
    create.add_argument("--json", action="store_true", help="emit JSON")

    status = csub.add_parser("status", help="show aggregated campaign status")
    status.add_argument("--db", default="lasr.db", help="SQLite event database path")
    status.add_argument("--campaign-id", required=True, help="campaign identifier")
    status.add_argument(
        "--no-promote", action="store_true",
        help="compute leads without persisting campaign.lead_promoted events",
    )
    status.add_argument("--json", action="store_true", help="emit JSON")

    lst = csub.add_parser("list", help="list all campaigns in EventStore")
    lst.add_argument("--db", default="lasr.db", help="SQLite event database path")
    lst.add_argument("--json", action="store_true", help="emit JSON")

    roi = csub.add_parser("roi", help="score and rank targets by bug-bounty ROI")
    roi.add_argument(
        "--target", action="append", default=[],
        help="target host or URL (repeatable, comma lists ok)",
    )
    roi.add_argument(
        "--targets-file", default=None,
        help="JSON file containing a list of host strings or enriched target dicts",
    )
    roi.add_argument(
        "--signals-json", default=None,
        help="JSON object of signals applied to --target entries",
    )
    roi.add_argument("--json", action="store_true", help="emit JSON")

    imp = csub.add_parser(
        "import-scope",
        help="convert Burp Suite or HackerOne JSON scope into LASR allowlists",
    )
    imp.add_argument("--file", required=True, help="scope JSON file path, or - for stdin")
    imp.add_argument(
        "--format", choices=["auto", "burp", "hackerone"], default="auto",
        help="input scope format (default: auto)",
    )
    imp.add_argument("--out", default=None, help="write JSON result to path (mode 0600)")
    imp.add_argument("--json", action="store_true", help="emit JSON")


def _load_cli_targets(
    target_args: Sequence[str],
    targets_file: str | None,
    signals_json: str | None = None,
) -> list[Any]:
    items: list[Any] = []
    extra_signals: dict[str, Any] | None = None
    if signals_json:
        parsed_sig = json.loads(signals_json)
        if not isinstance(parsed_sig, dict):
            raise CampaignError("--signals-json must be a JSON object")
        extra_signals = parsed_sig

    if targets_file:
        loaded = _read_json_input(targets_file)
        if not isinstance(loaded, list):
            raise CampaignError("--targets-file must contain a JSON array")
        items.extend(loaded)

    for raw in _split_csv_list(target_args):
        if extra_signals is not None:
            items.append({"host": raw, "signals": dict(extra_signals)})
        else:
            items.append(raw)
    return items


def _targets_from_scope(in_scope: Sequence[str]) -> tuple[list[dict[str, Any]], dict[str, list[str]]]:
    scope_by_host: dict[str, list[str]] = {}
    targets: list[dict[str, Any]] = []
    for entry in in_scope:
        parsed = _parse_scope_entry(entry)
        if parsed["kind"] != "host" or not parsed["host"]:
            continue
        host = parsed["host"]
        scope_by_host.setdefault(host, []).append(entry)
    for host, entries in scope_by_host.items():
        targets.append({"host": host, "scope": sorted(set(entries))})
    return targets, scope_by_host


def _cmd_campaign_roi(args: argparse.Namespace) -> None:
    items = _load_cli_targets(args.target, args.targets_file, args.signals_json)
    if not items:
        raise CampaignError("pass --target and/or --targets-file")
    ranked = rank_targets_by_roi(items)
    if args.json:
        print(json.dumps({"targets": ranked}, indent=2, sort_keys=True))
        return
    print(f"ROI Ranking ({len(ranked)} target(s)):")
    for item in ranked:
        waf_tag = " [waf_friction]" if item.get("waf_friction") else ""
        tpls = ", ".join(item["recommended_templates"])
        print(
            terminal_safe(
                f"  [{item['tier']} score={item['score']:>3}] "
                f"{item['host']}{waf_tag}  templates=[{tpls}]"
            )
        )


def _cmd_campaign_import_scope(args: argparse.Namespace) -> None:
    raw = _read_json_input(args.file)
    result = _auto_import_scope(raw, args.format)
    if args.out:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        try:
            out_path.chmod(0o600)
        except OSError:
            pass
    if args.json:
        print(json.dumps(result, indent=2, sort_keys=True))
        return
    print(f"in_scope ({len(result['in_scope'])}):")
    for entry in result["in_scope"]:
        print(terminal_safe(f"  + {entry}"))
    print(f"out_of_scope ({len(result['out_of_scope'])}):")
    for entry in result["out_of_scope"]:
        print(terminal_safe(f"  - {entry}"))


def _cmd_campaign_create(args: argparse.Namespace) -> None:
    targets = _load_cli_targets(args.target, args.targets_file)
    scope_by_host: dict[str, list[str]] | None = None
    if args.scope_file:
        imported = _auto_import_scope(_read_json_input(args.scope_file), args.scope_format)
        scoped_targets, scoped_map = _targets_from_scope(imported["in_scope"])
        scope_by_host = scoped_map
        if not targets:
            targets = scoped_targets
        else:
            in_scope = imported["in_scope"]
            out_of_scope = imported["out_of_scope"]
            for item in targets:
                raw_h = item.get("host") if isinstance(item, Mapping) else str(item)
                norm_h = _normalize_target_host(str(raw_h))
                if out_of_scope and scope_entry_allowed(norm_h, out_of_scope):
                    raise HarnessScopeError(
                        f"target {norm_h!r} is excluded by out_of_scope in {args.scope_file}"
                    )
                if in_scope and not scope_entry_allowed(norm_h, in_scope):
                    # Also allow if host matches a scheme-pinned entry in scope_by_host.
                    if norm_h not in scoped_map:
                        raise HarnessScopeError(
                            f"target {norm_h!r} is outside in_scope in {args.scope_file}"
                        )
    if not targets:
        raise CampaignError("pass --target, --targets-file, or --scope-file")

    templates = _split_csv_list(args.template) or None
    budget = json.loads(args.budget_json) if args.budget_json else None
    store = EventStore(args.db)
    try:
        result = CampaignManager(store).create_campaign(
            campaign_id=args.campaign_id,
            targets=targets,
            templates=templates,
            budget_per_intent=budget,
            group_size=args.group_size,
            scope_by_host=scope_by_host,
            one_run_per_host=bool(args.one_run_per_host),
        )
    finally:
        store.close()
    if args.json:
        print(json.dumps(result, indent=2, sort_keys=True))
        return
    total_intents = sum(len(r["intents"]) for r in result["runs"])
    print(
        terminal_safe(
            f"Campaign {result['campaign_id']}: {len(result['runs'])} run(s), "
            f"{total_intents} intent(s), {len(result['targets'])} target(s)"
        )
    )
    for r in result["runs"]:
        print(terminal_safe(f"  run {r['run_id']}: {', '.join(r['hosts'])}"))


def _cmd_campaign_status(args: argparse.Namespace) -> None:
    store = EventStore(args.db)
    try:
        result = CampaignManager(store).campaign_status(
            args.campaign_id,
            persist_leads=not bool(args.no_promote),
        )
    finally:
        store.close()
    if args.json:
        print(json.dumps(result, indent=2, sort_keys=True))
        return
    c = result["counts"]
    print(
        terminal_safe(
            f"Campaign {result['campaign_id']}: "
            f"runs={result['total_runs']} intents={result['total_intents']} "
            f"(pending={c['pending']}, running={c['running']}, "
            f"blocked={c['blocked']}, done={c['done']}) "
            f"completion={result['completion_pct']:.1f}% "
            f"confirmed_findings={result['confirmed_finding_count']}"
        )
    )
    if result["starved_hosts"]:
        print(terminal_safe("Starved hosts: " + ", ".join(result["starved_hosts"])))
    if result["promoted_leads"]:
        print(f"Promoted leads ({len(result['promoted_leads'])}):")
        for lead in result["promoted_leads"]:
            print(terminal_safe(f"  - [{lead['kind']}] {lead['actionable_next_step']}"))


def _cmd_campaign_list(args: argparse.Namespace) -> None:
    store = EventStore(args.db)
    try:
        items = CampaignManager(store).list_campaigns()
    finally:
        store.close()
    if args.json:
        print(json.dumps({"campaigns": items}, indent=2, sort_keys=True))
        return
    if not items:
        print("No campaigns found.")
        return
    for item in items:
        print(
            terminal_safe(
                f"{item['campaign_id']}  runs={item['total_runs']}  "
                f"intents={item['total_intents']}  "
                f"completion={item['completion_pct']:.1f}%  "
                f"confirmed={item['confirmed_finding_count']}"
            )
        )


def cmd_campaign(args: argparse.Namespace) -> None:
    """Execute ``lasr campaign <subcommand>``."""
    command = args.campaign_command
    try:
        if command == "roi":
            _cmd_campaign_roi(args)
        elif command == "import-scope":
            _cmd_campaign_import_scope(args)
        elif command == "create":
            _cmd_campaign_create(args)
        elif command == "status":
            _cmd_campaign_status(args)
        elif command == "list":
            _cmd_campaign_list(args)
        else:
            raise CampaignError(f"unknown campaign command: {command}")
    except LeaseConflict as exc:
        print(f"lasr campaign: {exc}", file=sys.stderr)
        raise SystemExit(4) from exc
    except HarnessScopeError as exc:
        print(f"lasr campaign: {exc}", file=sys.stderr)
        raise SystemExit(5) from exc
    except (CampaignConflict, IdempotencyConflict, HarnessConflict) as exc:
        print(f"lasr campaign: {exc}", file=sys.stderr)
        raise SystemExit(3) from exc
    except (CampaignError, HarnessError, ValueError, OSError, json.JSONDecodeError) as exc:
        print(f"lasr campaign: {exc}", file=sys.stderr)
        raise SystemExit(2) from exc
