"""Offline lead, finding, and surface correlation analyzer for LASR runs.

Pure Python standard-library correlation engine operating exclusively on
projected LASR run data (``HarnessAdapter.status`` / ``HarnessAdapter.coverage``)
without network access:
1. ``normalize_run_signals`` — flattens leads, confirmed/held findings,
   measured coverage, self-reported coverage, and intent summaries/blockers
   into deterministic, tagged signal records.
2. ``correlate_run_signals`` — evaluates the table-driven ``CORRELATION_RULES``
   matrix to surface multi-signal audit compositions, flags unexplored leads
   from blocked/held intents without a confirmed finding, and synthesizes
   structured ``recommended_intents`` task-packet suggestions.
3. ``correlate_store_run`` — loads a run's status and coverage from an
   ``EventStore`` via ``HarnessAdapter`` and correlates its signals.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import urllib.parse
from dataclasses import dataclass
from typing import Any, Mapping, Sequence

from .secret_hygiene import redact_value
from .store import EventStore


class LeadCorrelationError(ValueError):
    """Validation or projection error during offline lead correlation."""


@dataclass(frozen=True)
class TagRule:
    """Deterministic pattern rule assigning a semantic tag to a signal."""

    tag: str
    patterns: tuple[re.Pattern[str], ...]
    negative_patterns: tuple[re.Pattern[str], ...] = ()


@dataclass(frozen=True)
class CorrelationRule:
    """Table-driven two-sided multi-signal audit correlation specification."""

    rule_id: str
    title: str
    priority: str
    left_tags: tuple[str, ...]
    right_tags: tuple[str, ...]
    host_scope: str  # "same_or_unspecified" | "any_in_run"
    recommendation: str
    objective_template: str
    rationale: str
    suggested_tools: tuple[str, ...]


_PRIORITY_RANK: dict[str, int] = {
    "critical": 0,
    "high": 1,
    "medium": 2,
    "low": 3,
    "info": 4,
}
_MUTATING_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})
_URL_RE = re.compile(r"https?://[^\s'\"`<>()\[\]{}]+", re.IGNORECASE)
_PATH_IN_TEXT_RE = re.compile(
    r"(?:^|[\s'\"`(])(/[A-Za-z0-9._~%+-]+(?:/[A-Za-z0-9._~%+-]*)*)"
)
_SHA_HEX_RE = re.compile(r"^[0-9a-f]{64}$", re.IGNORECASE)
_SENSITIVE_API_PATH_RE = re.compile(
    r"(?:/(?:api|v[1-9]\d*|internal|graphql)/[^\s]*?"
    r"(?:admin|user|account|role|permission|billing|payment|invoice|refund|"
    r"transfer|payout|wallet|credit|quota|token|key|secret|export|webhook|"
    r"invite|org|tenant|member|settings|config|delete|password|mfa|audit)"
    r"|^/(?:admin|internal|billing|payments?|manage|console|staff|ops)(?:/|$))",
    re.IGNORECASE,
)
_TOKEN_PATH_RE = re.compile(
    r"/(?:oauth|oidc|openid|auth|sso|token|authorize|callback|session|jwt|"
    r"refresh|login)(?:/|$)",
    re.IGNORECASE,
)
_WORKFLOW_PATH_RE = re.compile(
    r"/(?:checkout|orders?|cart|payments?|pay|refunds?|transfers?|withdraw|"
    r"payouts?|redeem|coupons?|vouchers?|promos?|credits?|quota|balance|"
    r"wallet|billing|subscriptions?|upgrade|downgrade|approve|confirm|claim|"
    r"step[1-9]|workflow|state)(?:/|$)",
    re.IGNORECASE,
)
_MULTI_ACTOR_PATH_RE = re.compile(
    r"/(?:tenants?|orgs?|organizations?|workspaces?|teams?|accounts?|members?|"
    r"projects?)(?:/|$)",
    re.IGNORECASE,
)
_OBJECT_ID_PATH_RE = re.compile(
    r"/(?:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|"
    r"\{[^/}]+\}|:[a-zA-Z_][a-zA-Z0-9_]*|\d{1,12})(?:/|$)",
    re.IGNORECASE,
)
_UPLOAD_PATH_RE = re.compile(
    r"/(?:uploads?|files?|attachments?|avatars?|media|imports?|documents?|"
    r"assets?/upload)(?:/|$)",
    re.IGNORECASE,
)
_RESET_INVITE_PATH_RE = re.compile(
    r"/(?:reset[-_]?password|forgot[-_]?password|password[-_]?reset|"
    r"magic[-_]?link|invit(?:e|ations?)|verify[-_]?email|activate)(?:/|$)",
    re.IGNORECASE,
)


def _rx(pattern: str) -> re.Pattern[str]:
    return re.compile(pattern, re.IGNORECASE)


SIGNAL_TAG_RULES: tuple[TagRule, ...] = (
    TagRule(
        tag="cors_permissive",
        patterns=(
            _rx(r"access-control-allow-origin\s*:\s*\*"),
            _rx(r"access-control-allow-credentials\s*:\s*true"),
            _rx(
                r"\bcors\b.{0,60}\b(?:reflect\w*|wildcard|arbitrary|permissive|"
                r"null\s+origin|credentials|misconfig\w*|bypass|unrestricted)"
            ),
            _rx(
                r"\b(?:reflect\w*|wildcard|arbitrary|permissive|unrestricted)\b"
                r".{0,40}\bcors\b"
            ),
            _rx(r"\bacao\b.{0,40}(?:\*|reflect\w*|wildcard|arbitrary|null)"),
            _rx(r"\borigin\s+(?:header\s+)?(?:reflection|reflected)\b"),
        ),
        negative_patterns=(
            _rx(r"\bcors\b.{0,40}\b(?:strict|properly\s+restricted|blocked)\b"),
        ),
    ),
    TagRule(
        tag="shared_cache",
        patterns=(
            _rx(
                r"\b(?:x-cache|cf-cache-status|x-varnish|x-cache-status|"
                r"surrogate-control|x-fastly|akamai-cache)\b"
            ),
            _rx(r"\bcache-control\s*:\s*[^\n;]{0,60}\b(?:public|s-maxage)\b"),
            _rx(r"\bs-maxage\s*=\s*[1-9]\d*"),
            _rx(
                r"\b(?:shared\s+cache|cdn\s+cache|edge\s+cache|proxy\s+cache|"
                r"reverse\s+proxy\s+cache|cache\s+hit|cached\s+response|"
                r"publicly\s+cacheable)\b"
            ),
            _rx(r"\bage\s*:\s*[1-9]\d*\b"),
            _rx(
                r"\b(?:missing\s+vary|without\s+vary|"
                r"vary\s+header\s+(?:missing|absent|omitted))\b"
            ),
            _rx(r"\bcache_unkeyed_header_persisted\b|\bcache_header_reflected\b"),
        ),
        negative_patterns=(
            _rx(
                r"\b(?:no\s+shared\s+cache|shared\s+cache\s+not\s+detected|"
                r"shared_cache_detected\s*[:=]\s*false)\b"
            ),
        ),
    ),
    TagRule(
        tag="client_path_template",
        patterns=(
            _rx(r"\bcspt\b|\bclient[- ]side\s+path\s+traversal\b"),
            _rx(
                r"\b(?:dynamic|interpolat\w*|template|unencoded|user[- ]controlled)\b"
                r".{0,50}\b(?:fetch|axios|xhr|client)\b.{0,40}\b(?:path|url|route|endpoint)\b"
            ),
            _rx(
                r"\b(?:fetch|axios|xhr)\b.{0,50}(?:\bpath\s+template\b|"
                r"\btemplate\s+literal\b|\bdynamic\s+path\b|\binterpolat\w*|"
                r"\bconcatenat\w*|\btraversal\b|\.\./|\$\{)"
            ),
            _rx(r"\bclient\s+(?:fetch|request)\s+path\s+template\b"),
            _rx(
                r"\bpath\s+traversal\b.{0,40}\b(?:client|spa|frontend|router|fetch|axios)\b"
            ),
        ),
    ),
    TagRule(
        tag="sensitive_api",
        patterns=(
            _SENSITIVE_API_PATH_RE,
            _rx(
                r"\b(?:admin\s+api|admin\s+endpoint|privileged\s+endpoint|"
                r"sensitive\s+api|sensitive\s+endpoint|internal\s+api|"
                r"management\s+api|privileged\s+api)\b"
            ),
        ),
    ),
    TagRule(
        tag="csrf_hygiene",
        patterns=(
            _rx(
                r"\b(?:csrf|xsrf|anti-csrf)\b.{0,60}\b(?:missing|absent|weak|"
                r"bypass|no\s+token|without\s+token|unvalidated|not\s+validated|"
                r"not\s+checked|not\s+enforced|disabled|hygiene|predictable|"
                r"reusable|optional|skipped|lacks)\b"
            ),
            _rx(
                r"\b(?:missing|absent|weak|no|without|lacks)\b.{0,30}"
                r"\b(?:csrf|xsrf|anti-csrf)\b"
            ),
            _rx(r"\bsamesite\s*=\s*none\b"),
            _rx(
                r"\b(?:missing|absent|no|without|lacks|unset|omitted)\b.{0,30}\bsamesite\b"
            ),
            _rx(
                r"\bsamesite\b.{0,30}\b(?:missing|absent|unset|none|omitted|not\s+set)\b"
            ),
            _rx(
                r"\b(?:origin|referer)\s+(?:header\s+)?"
                r"(?:not\s+checked|unchecked|ignored|validation\s+missing|"
                r"check\s+missing)\b"
            ),
            _rx(r"\b(?:csrf_hygiene|cookie_csrf|missing_samesite)\b"),
        ),
    ),
    TagRule(
        tag="cookie_state_change",
        patterns=(
            _rx(
                r"\b(?:cookie[- ]authenticated|session[- ]cookie|cookie\s+auth|"
                r"via\s+cookie)\b.{0,60}\b(?:post|put|patch|delete|mutat\w*|"
                r"state[- ]chang\w*|update|transfer|create|remove)\b"
            ),
            _rx(
                r"\b(?:post|put|patch|delete|mutat\w*|state[- ]chang\w*)\b"
                r".{0,60}\b(?:cookie[- ]auth\w*|session\s+cookie|via\s+cookie)\b"
            ),
        ),
    ),
    TagRule(
        tag="postmessage_origin_weak",
        patterns=(
            _rx(
                r"\bpostmessage\b.{0,80}(?:\bwildcard\b|['\"]\*['\"]|"
                r"\bmissing\s+(?:event\.)?origin\b|\bno\s+(?:event\.)?origin\b|"
                r"\bweak\s+(?:event\.)?origin\b|\bunchecked\s+(?:event\.)?origin\b|"
                r"\bwithout\s+(?:event\.)?origin\b|\blacks\s+(?:event\.)?origin\b|"
                r"\borigin\s+(?:check\s+)?(?:missing|weak|bypass|unchecked|regex)\b|"
                r"\b(?:indexof|startswith|endswith|includes)\b)"
            ),
            _rx(
                r"\b(?:missing|weak|no|unchecked|permissive|lacks)\s+"
                r"(?:event\.)?origin\s+(?:check|validation|verification)\b"
                r".{0,60}\b(?:postmessage|message\s+event|onmessage|addeventlistener)\b"
            ),
            _rx(
                r"\bwindow\.addeventlistener\s*\(\s*['\"]message['\"]"
                r".{0,80}\b(?:lacks|missing|no|weak|without|unchecked)\b"
            ),
            _rx(
                r"\bonmessage\b.{0,60}(?:\bmissing\s+origin\b|\bweak\s+origin\b|"
                r"\bwildcard\b|['\"]\*['\"]|\bno\s+(?:origin\s+)?check\b)"
            ),
            _rx(r"\btargetorigin\b.{0,30}(?:['\"]\*['\"]|\*|\bwildcard\b)"),
        ),
        negative_patterns=(
            _rx(
                r"\b(?:strict\s+origin\s+check\s+enforced|"
                r"properly\s+validates\s+(?:exact\s+)?event\.origin)\b"
            ),
        ),
    ),
    TagRule(
        tag="dom_sink",
        patterns=(
            _rx(
                r"\b(?:innerhtml|outerhtml|document\.write|insertadjacenthtml|"
                r"dangerouslysetinnerhtml|eval\s*\(|new\s+function|location\.href|"
                r"location\.assign|location\.replace|srcdoc|v-html|ng-bind-html)\b"
            ),
            _rx(
                r"\b(?:dom\s+sink|unsafe\s+dom|dom[- ]xss\s+sink|html\s+sink|"
                r"script\s+sink|client[- ]side\s+sink|rendering\s+sink)\b"
            ),
        ),
    ),
    TagRule(
        tag="graphql_audit_signal",
        patterns=(
            _rx(
                r"\bgraphql\b.{0,60}\b(?:introspection|__schema|__typename|"
                r"suggestion\w*|did\s+you\s+mean|batch\w*|alias\w*|get\s+quer\w*|"
                r"schema\s+expos\w*|discovered\s+operations?)\b"
            ),
            _rx(
                r"\b(?:introspection|field\s+suggestions?|array\s+batching|"
                r"query\s+batching|alias\s+multiplication)\b.{0,50}\bgraphql\b"
            ),
            _rx(
                r"\bgraphql_(?:introspection|field_suggestions|"
                r"array_batching|aliases|get_queries)_enabled\b"
            ),
            _rx(r"\b__schema\b.{0,40}\b(?:enabled|exposed|accessible|returned)\b"),
        ),
    ),
    TagRule(
        tag="multi_actor_surface",
        patterns=(
            _rx(
                r"\b(?:multi[- ]tenant|multi[- ]actor|cross[- ]tenant|"
                r"tenant\s+isolation|tenant_id|org_id|organization_id|"
                r"workspace_id|rbac|role[- ]based|object\s+ownership|"
                r"authorization\s+boundar\w*|idor|bola|bfla|user_a.{0,20}user_b)\b"
            ),
            _MULTI_ACTOR_PATH_RE,
        ),
    ),
    TagRule(
        tag="oauth_redirect_hygiene",
        patterns=(
            _rx(
                r"\b(?:oauth|oidc|openid|sso|authorize)\b.{0,80}\b(?:redirect_uri|"
                r"callback|state|pkce|code_challenge|open\s+redirect|prefix|"
                r"wildcard|regex|loose|missing|weak|hygiene|validation)\b"
            ),
            _rx(
                r"\bredirect_uri\b.{0,60}\b(?:weak|loose|wildcard|prefix|bypass|"
                r"unvalidated|open|missing|partial|arbitrary|mismatch|allowlist|"
                r"hygiene|accepted)\b"
            ),
            _rx(
                r"\b(?:weak|loose|wildcard|prefix|unvalidated|open|missing|"
                r"partial|arbitrary|permissive)\b.{0,40}\bredirect_uri\b"
            ),
            _rx(
                r"\b(?:open\s+redirect|unvalidated\s+redirect|redirect\s+hygiene|"
                r"redirect\s+allowlist)\b"
            ),
            _rx(
                r"\b(?:missing|absent|no|optional)\s+"
                r"(?:pkce|state\s+param\w*|code_challenge)\b"
            ),
        ),
    ),
    TagRule(
        tag="token_surface",
        patterns=(
            _TOKEN_PATH_RE,
            _rx(
                r"\b(?:access_token|id_token|refresh_token|authorization\s+code|"
                r"oauth\s+token|jwt\s+token|bearer\s+token|session\s+token|"
                r"token\s+endpoint|token\s+exchange|token\s+issuance|"
                r"token\s+surface)\b"
            ),
        ),
    ),
    TagRule(
        tag="unkeyed_header_reflection",
        patterns=(
            _rx(
                r"\b(?:x-forwarded-host|x-forwarded-scheme|x-forwarded-proto|"
                r"x-forwarded-for|x-original-url|x-rewrite-url|x-host)\b"
                r".{0,70}\b(?:reflect\w*|unkeyed|persisted|accepted|honored|"
                r"injected|override)\b"
            ),
            _rx(
                r"\b(?:reflect\w*|unkeyed|persisted|injected)\b.{0,50}"
                r"\b(?:x-forwarded-host|x-forwarded-scheme|x-forwarded-proto|"
                r"x-forwarded-for|x-original-url|x-rewrite-url|x-host|"
                r"forwarding\s+headers?)\b"
            ),
            _rx(
                r"\b(?:reflect\w*|unkeyed)\s+(?:forwarding\s+)?headers?\b"
            ),
            _rx(r"\bcache_header_reflected\b|\bcache_unkeyed_header_persisted\b"),
            _rx(r"\bhost\s+header\s+(?:reflection|reflected|override)\b"),
        ),
    ),
    TagRule(
        tag="workflow_state_endpoint",
        patterns=(
            _WORKFLOW_PATH_RE,
            _rx(
                r"\b(?:multi[- ]step|workflow|state\s+transition|checkout|"
                r"payment|refund|transfer|withdraw|redeem|coupon|voucher|quota|"
                r"credit\s+limit|balance|billing|seat\s+limit|plan\s+limit|"
                r"financial\s+endpoint|ledger)\b"
            ),
        ),
    ),
    TagRule(
        tag="concurrency_idempotency_lead",
        patterns=(
            _rx(
                r"\b(?:race\s+condition|concurren\w*|parallel\s+requests?|"
                r"toctou|double[- ]spend|duplicate\s+submit|replay\s+window|"
                r"missing\s+idempotency|no\s+idempotency|idempotency|"
                r"lock[- ]free|non-atomic|optimistic\s+lock|single[- ]packet|"
                r"race_check)\b"
            ),
        ),
    ),
    TagRule(
        tag="ssrf_surface",
        patterns=(
            _rx(
                r"\b(?:ssrf|server[- ]side\s+request|outbound\s+fetch|"
                r"url\s+fetch|webhook\s+callback|remote\s+import|"
                r"fetch\s+arbitrary\s+url)\b"
            ),
        ),
    ),
    TagRule(
        tag="internal_metadata_surface",
        patterns=(
            _rx(
                r"\b(?:169\.254\.169\.254|metadata\.google\.internal|imds|"
                r"instance\s+metadata|cloud\s+metadata|internal\s+network|"
                r"loopback\s+service|link[- ]local)\b"
            ),
        ),
    ),
    TagRule(
        tag="auth_hygiene",
        patterns=(
            _rx(
                r"\b(?:alg\s*[:=]\s*none|jwt\s+(?:signature|algorithm|expiry|"
                r"audience|kid|jku)\s+(?:weak|missing|unverified|bypass|"
                r"confusion|unchecked)|session\s+fixation|"
                r"weak\s+token\s+validation|token\s+not\s+revoked)\b"
            ),
        ),
    ),
    TagRule(
        tag="parameterized_object_endpoint",
        patterns=(
            _OBJECT_ID_PATH_RE,
            _rx(
                r"\b(?:object\s+id|record\s+id|order_id|user_id|account_id|"
                r"invoice_id|document_id|project_id|item_id)\b"
            ),
        ),
    ),
    TagRule(
        tag="nextjs_server_action",
        patterns=(
            _rx(
                r"\b(?:next-action|createServerReference|server\s+actions?|"
                r"react\s+server\s+components?|next\.js\s+middleware|"
                r"x-middleware-subrequest|/_next/data/)\b"
            ),
        ),
    ),
    TagRule(
        tag="file_upload_surface",
        patterns=(
            _UPLOAD_PATH_RE,
            _rx(
                r"\b(?:file\s+upload|multipart/form-data|avatar\s+upload|"
                r"attachment\s+upload|document\s+upload|presigned\s+upload)\b"
            ),
        ),
    ),
    TagRule(
        tag="public_storage_surface",
        patterns=(
            _rx(
                r"\b(?:s3\.amazonaws\.com|storage\.googleapis\.com|"
                r"blob\.core\.windows\.net|public\s+bucket|static\s+uploads?|"
                r"user[- ]uploaded\s+(?:files?|assets?)|upload_isolation|"
                r"inline\s+content-disposition|image/svg\+xml)\b"
            ),
        ),
    ),
    TagRule(
        tag="second_order_input_surface",
        patterns=(
            _rx(
                r"\b(?:second[- ]order|stored\s+(?:profile|bio|comment|note|"
                r"display\s+name|webhook|support\s+ticket|user\s+input)|"
                r"user[- ]controlled\s+stored|persisted\s+user\s+field|"
                r"audit\s+log\s+viewer\s+renders?|admin\s+dashboard\s+renders?)\b"
            ),
        ),
    ),
    TagRule(
        tag="password_reset_or_invite",
        patterns=(
            _RESET_INVITE_PATH_RE,
            _rx(
                r"\b(?:password\s+reset|forgot\s+password|magic\s+link|"
                r"account\s+activation|email\s+verification\s+link|"
                r"invite\s+token)\b"
            ),
        ),
    ),
    TagRule(
        tag="prototype_merge_signal",
        patterns=(
            _rx(
                r"\b(?:unsafe_object_merge|prototype\s+pollution|"
                r"__proto__|constructor\.prototype|deep\s+merge\s+without\s+guard)\b"
            ),
        ),
    ),
    TagRule(
        tag="vulnerable_component_signal",
        patterns=(
            _rx(
                r"\b(?:cve-\d{4}-\d{4,7}|ghsa-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}|"
                r"known\s+(?:cve|vulnerability|advisory)|cisa\s+kev|"
                r"outdated\s+component|vulnerable\s+(?:version|dependency|library))\b"
            ),
        ),
    ),
    TagRule(
        tag="binary_secret_artifact",
        patterns=(
            _rx(
                r"\b(?:elf\s+binary|firmware\s+(?:image|artifact|dump)|"
                r"squashfs|u-boot|lzma|hardcoded\s+(?:key|secret|signing)|"
                r"ota\s+(?:signing|firmware|key))\b"
            ),
        ),
    ),
    TagRule(
        tag="ble_writable_characteristic",
        patterns=(
            _rx(
                r"\b(?:ble\s+gatt|gatt\s+(?:characteristic|write)|"
                r"write-without-response|ble://|bluetooth\s+low\s+energy)\b"
            ),
        ),
    ),
)


CORRELATION_RULES: tuple[CorrelationRule, ...] = (
    CorrelationRule(
        rule_id="cors_plus_shared_cache",
        title="CORS Permissiveness + Shared Cache Layer",
        priority="high",
        left_tags=("cors_permissive",),
        right_tags=("shared_cache",),
        host_scope="same_or_unspecified",
        recommendation=(
            "Verify Vary: Origin enforcement and shared-cache isolation so "
            "origin-specific CORS responses cannot be cached and served to "
            "other origins."
        ),
        objective_template=(
            "Verify Vary: Origin header handling and shared-cache response "
            "isolation across distinct Origin requests{scope_suffix}."
        ),
        rationale=(
            "Permissive or reflected CORS headers combined with a shared cache "
            "layer require strict Vary: Origin and cache-control isolation."
        ),
        suggested_tools=("observe_http", "diff_evidence"),
    ),
    CorrelationRule(
        rule_id="client_path_plus_sensitive_api",
        title="Dynamic Client Path Template + Sensitive API Surface",
        priority="high",
        left_tags=("client_path_template",),
        right_tags=("sensitive_api",),
        host_scope="any_in_run",
        recommendation=(
            "Verify strict client-side path segment encoding, server-side path "
            "normalization, and authorization boundaries on sensitive API routes."
        ),
        objective_template=(
            "Verify URL path normalization, segment encoding, and server-side "
            "authorization boundaries between dynamic client fetch templates "
            "and sensitive API endpoints{scope_suffix}."
        ),
        rationale=(
            "Unencoded client fetch path templates paired with sensitive or "
            "mutating API routes can redirect client requests to unintended "
            "endpoints if path normalization or authorization is weak."
        ),
        suggested_tools=("observe_http", "observe_browser", "replay_matrix"),
    ),
    CorrelationRule(
        rule_id="csrf_hygiene_plus_cookie_state_change",
        title="CSRF/SameSite Hygiene + Cookie-Authenticated State Change",
        priority="high",
        left_tags=("csrf_hygiene",),
        right_tags=("cookie_state_change",),
        host_scope="same_or_unspecified",
        recommendation=(
            "Verify anti-CSRF token binding, SameSite cookie attributes, and "
            "strict Origin/Referer validation on cookie-authenticated "
            "state-changing endpoints."
        ),
        objective_template=(
            "Verify CSRF token binding, SameSite cookie configuration, and "
            "Origin validation on state-changing endpoints{scope_suffix}."
        ),
        rationale=(
            "Weak CSRF or SameSite hygiene alongside cookie-authenticated "
            "mutating HTTP methods requires verifying cross-origin request "
            "forgery defenses."
        ),
        suggested_tools=("observe_http", "auth_audit", "diff_evidence"),
    ),
    CorrelationRule(
        rule_id="postmessage_plus_dom_sink",
        title="Weak postMessage Origin Validation + Unsafe DOM Sink",
        priority="high",
        left_tags=("postmessage_origin_weak",),
        right_tags=("dom_sink",),
        host_scope="any_in_run",
        recommendation=(
            "Verify strict event.origin allowlist validation in postMessage "
            "handlers and safe encoding before message data reaches DOM sinks."
        ),
        objective_template=(
            "Verify cross-window postMessage origin validation and sanitization "
            "before values reach DOM rendering sinks{scope_suffix}."
        ),
        rationale=(
            "A message listener with weak or missing origin checks paired with "
            "client-side DOM sinks warrants end-to-end origin boundary review."
        ),
        suggested_tools=("observe_browser", "surface_diff"),
    ),
    CorrelationRule(
        rule_id="graphql_surface_plus_auth_boundary",
        title="GraphQL Schema/Batching Surface + Multi-Actor Auth Boundary",
        priority="high",
        left_tags=("graphql_audit_signal",),
        right_tags=("multi_actor_surface",),
        host_scope="any_in_run",
        recommendation=(
            "Run replay_matrix authorization boundary verification across "
            "discovered GraphQL queries and mutations for each actor and tenant."
        ),
        objective_template=(
            "Run replay_matrix authorization checks across discovered GraphQL "
            "operations for distinct actor/tenant identities{scope_suffix}."
        ),
        rationale=(
            "GraphQL introspection, field suggestions, or batching combined "
            "with a multi-actor or multi-tenant surface highlights field-level "
            "and object-level authorization checks to verify."
        ),
        suggested_tools=("replay_matrix", "observe_http", "diff_evidence"),
    ),
    CorrelationRule(
        rule_id="oauth_redirect_plus_token_surface",
        title="OAuth/Redirect Hygiene + Token/Session Surface",
        priority="high",
        left_tags=("oauth_redirect_hygiene",),
        right_tags=("token_surface",),
        host_scope="any_in_run",
        recommendation=(
            "Verify exact-match redirect_uri allowlisting, PKCE (S256) "
            "enforcement, and state binding across OAuth and token endpoints."
        ),
        objective_template=(
            "Verify strict redirect_uri exact-match allowlisting, PKCE, and "
            "state validation on OAuth and token endpoints{scope_suffix}."
        ),
        rationale=(
            "Redirect validation gaps paired with OAuth/OIDC token or session "
            "issuance surfaces require strict redirect_uri and PKCE verification."
        ),
        suggested_tools=("auth_audit", "observe_http", "observe_browser"),
    ),
    CorrelationRule(
        rule_id="unkeyed_header_plus_shared_cache",
        title="Reflected Forwarding Header + Shared Cache Layer",
        priority="high",
        left_tags=("unkeyed_header_reflection",),
        right_tags=("shared_cache",),
        host_scope="same_or_unspecified",
        recommendation=(
            "Verify cache-key isolation and confirm reflected forwarding "
            "headers are stripped or explicitly keyed by the shared cache."
        ),
        objective_template=(
            "Verify cache-key isolation for reflected forwarding headers on "
            "shared-cache responses{scope_suffix}."
        ),
        rationale=(
            "Reflected forwarding headers observed alongside shared cache "
            "telemetry require verifying that unkeyed headers cannot persist "
            "across clean requests."
        ),
        suggested_tools=("observe_http", "diff_evidence"),
    ),
    CorrelationRule(
        rule_id="workflow_state_plus_concurrency",
        title="Multi-Step/Quota Workflow + Concurrency/Idempotency Signal",
        priority="high",
        left_tags=("workflow_state_endpoint",),
        right_tags=("concurrency_idempotency_lead",),
        host_scope="same_or_unspecified",
        recommendation=(
            "Run verify_workflow and race_check to verify atomic state "
            "transitions, idempotency keys, and balance/quota invariants."
        ),
        objective_template=(
            "Verify multi-step state transition ordering and concurrency "
            "idempotency invariants with verify_workflow and "
            "race_check{scope_suffix}."
        ),
        rationale=(
            "Multi-step, financial, or quota-bearing endpoints paired with "
            "concurrency or idempotency leads need synchronized state-machine "
            "and race verification."
        ),
        suggested_tools=("verify_workflow", "race_check", "diff_evidence"),
    ),
    CorrelationRule(
        rule_id="ssrf_surface_plus_internal_metadata",
        title="Server-Side URL Fetch Surface + Internal/Metadata Boundary",
        priority="high",
        left_tags=("ssrf_surface",),
        right_tags=("internal_metadata_surface",),
        host_scope="any_in_run",
        recommendation=(
            "Verify outbound egress allowlists, DNS pinning, and metadata/"
            "internal-network blocking on server-side URL fetch features."
        ),
        objective_template=(
            "Verify egress allowlist enforcement and internal/metadata "
            "network isolation on server-side fetch endpoints{scope_suffix}."
        ),
        rationale=(
            "Server-side fetch surfaces paired with internal or cloud metadata "
            "signals warrant egress-boundary and DNS-pinning verification."
        ),
        suggested_tools=("observe_http", "oob_issue", "oob_poll"),
    ),
    CorrelationRule(
        rule_id="auth_hygiene_plus_privileged_surface",
        title="Token/Session Validation Hygiene + Sensitive API Surface",
        priority="medium",
        left_tags=("auth_hygiene",),
        right_tags=("sensitive_api",),
        host_scope="any_in_run",
        recommendation=(
            "Run auth_audit and replay_matrix to verify token signature, "
            "expiry, audience checks, and privilege boundaries on sensitive APIs."
        ),
        objective_template=(
            "Verify cryptographic token validation and privilege boundaries "
            "on sensitive API endpoints{scope_suffix}."
        ),
        rationale=(
            "Token or session verification weaknesses paired with privileged "
            "API routes require end-to-end authentication and authorization checks."
        ),
        suggested_tools=("auth_audit", "replay_matrix"),
    ),
    CorrelationRule(
        rule_id="object_id_plus_multi_actor",
        title="Parameterized Object Endpoints + Multi-Actor Authorization Boundary",
        priority="high",
        left_tags=("parameterized_object_endpoint",),
        right_tags=("multi_actor_surface",),
        host_scope="same_or_unspecified",
        recommendation=(
            "Run replay_matrix for read boundaries and verify_write_restore "
            "for mutating object endpoints across distinct actor sessions."
        ),
        objective_template=(
            "Verify object-level read and write authorization boundaries across "
            "distinct actor identities on parameterized endpoints{scope_suffix}."
        ),
        rationale=(
            "Parameterized resource endpoints observed in a multi-actor or "
            "multi-tenant run are primary candidates for broken object-level "
            "authorization (OWASP API1) verification."
        ),
        suggested_tools=("replay_matrix", "verify_write_restore", "diff_evidence"),
    ),
    CorrelationRule(
        rule_id="nextjs_server_action_plus_auth_boundary",
        title="Next.js Server Actions / Middleware + Sensitive API Surface",
        priority="high",
        left_tags=("nextjs_server_action",),
        right_tags=("sensitive_api", "multi_actor_surface"),
        host_scope="any_in_run",
        recommendation=(
            "Verify per-action authorization checks, middleware header handling, "
            "and object ownership on discovered Next.js Server Actions."
        ),
        objective_template=(
            "Verify authorization enforcement and tenant isolation on Next.js "
            "Server Actions and protected routes{scope_suffix}."
        ),
        rationale=(
            "Server Actions and App Router endpoints can bypass shared route "
            "middleware if authorization checks are not enforced inside each action."
        ),
        suggested_tools=("analyze_js", "replay_matrix", "observe_http"),
    ),
    CorrelationRule(
        rule_id="file_upload_plus_public_storage",
        title="File Upload Surface + Static/Public Storage Serving",
        priority="high",
        left_tags=("file_upload_surface",),
        right_tags=("public_storage_surface", "dom_sink"),
        host_scope="any_in_run",
        recommendation=(
            "Run audit_web_hygiene(mode='upload_isolation') to verify separate "
            "sandboxed origin, Content-Disposition: attachment, and nosniff headers."
        ),
        objective_template=(
            "Verify upload origin isolation, content-type enforcement, and "
            "attachment headers on user-uploaded file serving{scope_suffix}."
        ),
        rationale=(
            "User-uploaded files served inline on the primary application origin "
            "can weaken same-origin isolation if MIME/sandbox controls are missing."
        ),
        suggested_tools=("audit_web_hygiene", "observe_http", "observe_browser"),
    ),
    CorrelationRule(
        rule_id="second_order_input_plus_admin_surface",
        title="Stored User Input + Privileged/Export Rendering Surface",
        priority="medium",
        left_tags=("second_order_input_surface",),
        right_tags=("sensitive_api", "dom_sink"),
        host_scope="any_in_run",
        recommendation=(
            "Issue a benign tracking marker with track_marker and trace where "
            "stored fields propagate across privileged, cross-actor, or export views."
        ),
        objective_template=(
            "Trace second-order data propagation and output encoding between "
            "stored user inputs and privileged views{scope_suffix}."
        ),
        rationale=(
            "User-controlled stored values rendered in administrative dashboards, "
            "exports, or secondary workflows require verifying context-appropriate "
            "encoding and tenant isolation."
        ),
        suggested_tools=("track_marker", "observe_http", "observe_browser"),
    ),
    CorrelationRule(
        rule_id="password_reset_plus_host_header",
        title="Password Reset / Invite Flow + Forwarding/Host Header Reflection",
        priority="high",
        left_tags=("password_reset_or_invite",),
        right_tags=("unkeyed_header_reflection",),
        host_scope="same_or_unspecified",
        recommendation=(
            "Run audit_web_hygiene(mode='redirect_host') and poll_mailbox to "
            "verify reset/invite link generation uses a fixed canonical host."
        ),
        objective_template=(
            "Verify canonical host pinning on password-reset and invitation "
            "links against forwarding headers{scope_suffix}."
        ),
        rationale=(
            "Link-generation flows that honor untrusted Host or X-Forwarded-Host "
            "headers can misdirect recovery or activation tokens."
        ),
        suggested_tools=("audit_web_hygiene", "poll_mailbox", "observe_http"),
    ),
    CorrelationRule(
        rule_id="prototype_merge_plus_dom_sink",
        title="Unsafe Object Merge Pattern + Unsafe DOM Sink",
        priority="high",
        left_tags=("prototype_merge_signal",),
        right_tags=("dom_sink",),
        host_scope="any_in_run",
        recommendation=(
            "Inspect application-level merge helpers (filtering vendor shims) "
            "and verify key allowlists (__proto__/constructor/prototype guards) "
            "reachable from URL/message inputs to DOM sinks."
        ),
        objective_template=(
            "Verify prototype-key filtering in client-side object merge routines "
            "and downstream DOM rendering sinks{scope_suffix}."
        ),
        rationale=(
            "Unfiltered recursive merges combined with client-side DOM sinks "
            "can alter configuration properties consumed by rendering gadgets."
        ),
        suggested_tools=("analyze_js", "observe_browser"),
    ),
    CorrelationRule(
        rule_id="vulnerable_component_plus_live_surface",
        title="Known Vulnerable Component Fingerprint + Live Endpoint Surface",
        priority="high",
        left_tags=("vulnerable_component_signal",),
        right_tags=("sensitive_api", "token_surface", "workflow_state_endpoint"),
        host_scope="any_in_run",
        recommendation=(
            "Verify whether the fingerprinted vulnerable component version is "
            "reachable on live routes using match_components, research_knowledge, "
            "and targeted non-destructive version/behavior checks."
        ),
        objective_template=(
            "Verify reachability and patch status of matched vulnerable "
            "components on live endpoints{scope_suffix}."
        ),
        rationale=(
            "Fingerprinted library/framework versions with published advisories "
            "require confirming reachability and backport/patch status."
        ),
        suggested_tools=("match_components", "research_knowledge", "observe_http"),
    ),
    CorrelationRule(
        rule_id="binary_secret_plus_ota_api",
        title="Firmware/Binary Artifact Secrets + API/Token Surface",
        priority="high",
        left_tags=("binary_secret_artifact",),
        right_tags=("token_surface", "sensitive_api"),
        host_scope="any_in_run",
        recommendation=(
            "Search ingested firmware artifacts for key/endpoint offsets with "
            "search_evidence(binary=True) and verify API authentication/signing "
            "boundaries via run_probe_recipe."
        ),
        objective_template=(
            "Verify firmware-embedded API signing/auth assumptions against "
            "in-scope backend endpoints{scope_suffix}."
        ),
        rationale=(
            "Secrets or signing routines extracted from firmware images paired "
            "with cloud/OTA APIs warrant validating server-side trust boundaries."
        ),
        suggested_tools=("search_evidence", "run_probe_recipe", "observe_http"),
    ),
    CorrelationRule(
        rule_id="ble_writable_char_plus_firmware",
        title="Writable BLE GATT Surface + Firmware Artifact Analysis",
        priority="high",
        left_tags=("ble_writable_characteristic",),
        right_tags=("binary_secret_artifact",),
        host_scope="any_in_run",
        recommendation=(
            "Cross-reference GATT characteristic UUIDs in ingested firmware "
            "with search_evidence(binary=True) and verify BLE bonding/write "
            "authorization via observe_ble."
        ),
        objective_template=(
            "Verify BLE GATT write authentication and command parsing against "
            "firmware handlers{scope_suffix}."
        ),
        rationale=(
            "Writable BLE characteristics paired with firmware image visibility "
            "allow deterministic verification of device-side access controls."
        ),
        suggested_tools=("observe_ble", "search_evidence", "ingest_artifacts"),
    ),
    CorrelationRule(
        rule_id="oauth_token_plus_csrf_hygiene",
        title="OAuth/Session Token Surface + CSRF/SameSite Hygiene",
        priority="high",
        left_tags=("token_surface",),
        right_tags=("csrf_hygiene",),
        host_scope="same_or_unspecified",
        recommendation=(
            "Verify OAuth callback state binding, PKCE, and SameSite/CSRF "
            "controls on login/session-exchange endpoints using auth_audit and "
            "audit_compliance."
        ),
        objective_template=(
            "Verify login/callback CSRF protections, state binding, and "
            "SameSite attributes on session-issuing endpoints{scope_suffix}."
        ),
        rationale=(
            "Weak CSRF or SameSite posture on OAuth callbacks or login routes "
            "can permit login CSRF or cross-site session binding issues."
        ),
        suggested_tools=("auth_audit", "audit_compliance", "observe_browser"),
    ),
)


def _normalize_host(raw: Any) -> str:
    text = str(raw or "").strip().lower()
    if not text:
        return ""
    if "://" in text:
        parsed = urllib.parse.urlsplit(text)
        text = (parsed.netloc or parsed.hostname or "").lower()
    if "/" in text:
        text = text.split("/", 1)[0]
    if text.endswith(":80"):
        text = text[:-3]
    elif text.endswith(":443"):
        text = text[:-4]
    return text


def _normalize_path(raw: Any) -> str:
    text = str(raw or "").strip()
    if not text:
        return ""
    if "://" in text:
        parsed = urllib.parse.urlsplit(text)
        text = parsed.path or "/"
    else:
        text = text.split("?", 1)[0].split("#", 1)[0].strip()
    if not text:
        return ""
    if not text.startswith("/"):
        text = "/" + text
    return text


def _normalize_evidence_ref(raw: Any) -> str | None:
    text = str(raw or "").strip()
    if not text:
        return None
    lowered = text.lower()
    if lowered.startswith("sha256:"):
        return lowered
    if _SHA_HEX_RE.match(lowered):
        return f"sha256:{lowered}"
    return text


def _extract_host_and_path(
    record: Mapping[str, Any],
    *texts: str,
) -> tuple[str, str]:
    host = _normalize_host(record.get("host"))
    path = _normalize_path(record.get("path"))

    for field_name in ("url", "endpoint", "target"):
        raw_val = str(record.get(field_name) or "").strip()
        if not raw_val:
            continue
        if "://" in raw_val:
            parsed = urllib.parse.urlsplit(raw_val)
            if not host:
                host = _normalize_host(parsed.netloc or parsed.hostname)
            if not path and parsed.path:
                path = _normalize_path(parsed.path)
        elif raw_val.startswith("/"):
            if not path:
                path = _normalize_path(raw_val)
        elif " " in raw_val:
            parts = raw_val.split()
            tail = parts[-1]
            if "://" in tail:
                parsed = urllib.parse.urlsplit(tail)
                if not host:
                    host = _normalize_host(parsed.netloc or parsed.hostname)
                if not path and parsed.path:
                    path = _normalize_path(parsed.path)
            elif "/" in tail:
                h_part, _, p_part = tail.partition("/")
                if not host and "." in h_part:
                    host = _normalize_host(h_part)
                if not path:
                    path = _normalize_path("/" + p_part)

    blob = " ".join(t for t in texts if t)
    if (not host or not path) and blob:
        url_match = _URL_RE.search(blob)
        if url_match is not None:
            raw_url = url_match.group(0).rstrip(".,;:")
            parsed = urllib.parse.urlsplit(raw_url)
            if not host:
                host = _normalize_host(parsed.netloc or parsed.hostname)
            if not path and parsed.path:
                path = _normalize_path(parsed.path)
    if not path and blob:
        path_match = _PATH_IN_TEXT_RE.search(blob)
        if path_match is not None:
            candidate = path_match.group(1).rstrip(".,;:")
            if candidate and candidate != "/" and not candidate.startswith("//"):
                path = _normalize_path(candidate)

    return host, path


def _signal_id(
    source: str,
    intent_id: str | None,
    title: str,
    summary: str,
    evidence_ref: str | None,
    host: str,
    path: str,
) -> str:
    canonical = json.dumps(
        {
            "source": source,
            "intent_id": intent_id,
            "title": title,
            "summary": summary,
            "evidence_ref": evidence_ref,
            "host": host,
            "path": path,
        },
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )
    digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:12]
    return f"sig-{digest}"


def _derive_tags(
    text_blob: str,
    *,
    path: str = "",
    method: str = "",
    extra_tags: Sequence[str] = (),
    auth_fingerprints: Mapping[str, Any] | None = None,
    identity_label: str = "",
    multi_actor_detected: bool = False,
) -> list[str]:
    tags: set[str] = {str(t).strip().lower() for t in extra_tags if str(t).strip()}
    combined = f"{text_blob} {path}".strip()

    for rule in SIGNAL_TAG_RULES:
        if rule.negative_patterns and any(
            neg.search(combined) for neg in rule.negative_patterns
        ):
            continue
        if any(pat.search(combined) for pat in rule.patterns):
            tags.add(rule.tag)

    upper_method = method.strip().upper()
    fp_keys = {
        str(k).strip().lower()
        for k in (auth_fingerprints or {}).keys()
        if str(k).strip()
    }
    has_cookie_fp = any("cookie" in k or "session" in k for k in fp_keys)
    has_token_only_fp = bool(fp_keys) and not has_cookie_fp and all(
        any(tok in k for tok in ("authorization", "bearer", "api-key", "apikey", "token"))
        for k in fp_keys
    )

    if upper_method in _MUTATING_METHODS:
        tags.add("mutating_endpoint")
        if has_cookie_fp or (not has_token_only_fp and (identity_label or path)):
            tags.add("cookie_state_change")
        if path and re.match(r"^/(?:api|v[1-9]\d*|admin|internal)/", path, re.I):
            tags.add("sensitive_api")

    if path and _SENSITIVE_API_PATH_RE.search(path):
        tags.add("sensitive_api")
    if path and _TOKEN_PATH_RE.search(path):
        tags.add("token_surface")
    if path and _WORKFLOW_PATH_RE.search(path):
        tags.add("workflow_state_endpoint")
    if path and _MULTI_ACTOR_PATH_RE.search(path):
        tags.add("multi_actor_surface")
    if path and _OBJECT_ID_PATH_RE.search(path):
        tags.add("parameterized_object_endpoint")
    if path and _UPLOAD_PATH_RE.search(path):
        tags.add("file_upload_surface")
    if path and _RESET_INVITE_PATH_RE.search(path):
        tags.add("password_reset_or_invite")

    if (identity_label or fp_keys) and multi_actor_detected:
        tags.add("multi_actor_surface")

    return sorted(tags)


def _iter_mappings(value: Any) -> list[Mapping[str, Any]]:
    if not isinstance(value, Sequence) or isinstance(value, (str, bytes, bytearray)):
        return []
    return [item for item in value if isinstance(item, Mapping)]


def _collect_distinct_actors(
    measured_rows: Sequence[Mapping[str, Any]],
    self_rows: Sequence[Mapping[str, Any]],
) -> set[str]:
    actors: set[str] = set()
    for row in measured_rows:
        label = str(row.get("identity_label") or "").strip().lower()
        if label and label not in {"anonymous", "anon", "unauthenticated", "none"}:
            actors.add(f"id:{label}")
        fps = row.get("auth_fingerprints")
        if isinstance(fps, Mapping):
            for key, val in fps.items():
                val_s = str(val or "").strip()
                if val_s:
                    actors.add(f"fp:{str(key).lower()}={val_s}")
    for row in self_rows:
        label = str(row.get("identity_label") or row.get("actor") or "").strip().lower()
        if label and label not in {"anonymous", "anon", "unauthenticated", "none"}:
            actors.add(f"id:{label}")
    return actors


def _collect_run_leads(run_data: Mapping[str, Any]) -> list[dict[str, Any]]:
    collected: list[dict[str, Any]] = []
    seen_keys: set[str] = set()

    intent_state_by_id: dict[str, tuple[str | None, str | None]] = {}
    for intent in _iter_mappings(run_data.get("intents")):
        iid = str(intent.get("intent_id") or "").strip()
        if iid:
            intent_state_by_id[iid] = (
                str(intent.get("status") or "").strip().lower() or None,
                str(intent.get("outcome") or "").strip().lower() or None,
            )

    def _add_lead(raw: Mapping[str, Any], default_intent_id: str | None = None) -> None:
        iid_raw = raw.get("intent_id") or default_intent_id
        iid = str(iid_raw).strip() if iid_raw is not None and str(iid_raw).strip() else None
        title = str(raw.get("title") or "").strip()
        summary = str(raw.get("summary") or "").strip()
        if not title and not summary:
            return
        ev_ref = _normalize_evidence_ref(raw.get("evidence_ref"))
        dedupe_key = json.dumps(
            {
                "intent_id": iid,
                "title": title,
                "summary": summary,
                "evidence_ref": ev_ref,
            },
            sort_keys=True,
            separators=(",", ":"),
        )
        if dedupe_key in seen_keys:
            return
        seen_keys.add(dedupe_key)

        default_status, default_outcome = intent_state_by_id.get(iid or "", (None, None))
        entry = dict(raw)
        entry["intent_id"] = iid
        entry["title"] = title
        entry["summary"] = summary
        entry["evidence_ref"] = ev_ref
        if not entry.get("intent_status") and default_status:
            entry["intent_status"] = default_status
        if not entry.get("intent_outcome") and default_outcome:
            entry["intent_outcome"] = default_outcome
        collected.append(entry)

    for lead in _iter_mappings(run_data.get("leads")):
        _add_lead(lead)
    for intent in _iter_mappings(run_data.get("intents")):
        intent_iid = str(intent.get("intent_id") or "").strip() or None
        for lead in _iter_mappings(intent.get("leads")):
            _add_lead(lead, default_intent_id=intent_iid)

    return collected


def _collect_coverage_rows(
    run_data: Mapping[str, Any],
    coverage_data: Mapping[str, Any] | None,
) -> tuple[list[Mapping[str, Any]], list[Mapping[str, Any]]]:
    measured_rows: list[Mapping[str, Any]] = []
    seen_measured: set[str] = set()
    for container in (run_data, coverage_data or {}):
        for row in _iter_mappings(container.get("measured_coverage")):
            mkey = json.dumps(
                {
                    "intent_id": row.get("intent_id"),
                    "method": str(row.get("method") or "GET").upper(),
                    "host": _normalize_host(row.get("host")),
                    "path": _normalize_path(row.get("path")),
                    "http_status": row.get("http_status"),
                    "identity_label": row.get("identity_label"),
                },
                sort_keys=True,
                default=str,
            )
            if mkey not in seen_measured:
                seen_measured.add(mkey)
                measured_rows.append(row)

    self_rows: list[Mapping[str, Any]] = []
    seen_self: set[str] = set()

    def _add_self_row(row: Mapping[str, Any], default_iid: str | None = None) -> None:
        skey = json.dumps(
            {
                "method": str(row.get("method") or "GET").upper(),
                "host": _normalize_host(row.get("host")),
                "path": _normalize_path(row.get("path")),
                "test_class": row.get("test_class"),
                "status": row.get("status"),
                "note": row.get("note"),
            },
            sort_keys=True,
            default=str,
        )
        if skey in seen_self:
            return
        seen_self.add(skey)
        if default_iid and not row.get("intent_id"):
            enriched = dict(row)
            enriched["intent_id"] = default_iid
            self_rows.append(enriched)
        else:
            self_rows.append(row)

    for container in (run_data, coverage_data or {}):
        raw_self = (
            container.get("self_reported_coverage")
            if container.get("self_reported_coverage") is not None
            else container.get("coverage_delta")
        )
        for row in _iter_mappings(raw_self):
            _add_self_row(row)
    for intent in _iter_mappings(run_data.get("intents")):
        iid = str(intent.get("intent_id") or "").strip() or None
        for row in _iter_mappings(intent.get("coverage_delta")):
            _add_self_row(row, default_iid=iid)

    return measured_rows, self_rows


def _emit_intent_and_blocker_signals(
    run_data: Mapping[str, Any],
    emit: Any,
) -> None:
    seen_blockers: set[tuple[str | None, str]] = set()

    def _emit_blockers(iid: str | None, raw_blockers: Any) -> None:
        if not isinstance(raw_blockers, Sequence) or isinstance(
            raw_blockers, (str, bytes)
        ):
            return
        for raw_b in raw_blockers:
            b_text = str(raw_b or "").strip()
            if not b_text or (iid, b_text) in seen_blockers:
                continue
            seen_blockers.add((iid, b_text))
            host, path = _extract_host_and_path({}, b_text)
            emit(
                source="intent_blocker",
                title=f"Intent {iid or 'unknown'} blocker",
                summary=b_text,
                tags=_derive_tags(b_text, path=path),
                evidence_ref=None,
                intent_id=iid,
                host=host,
                path=path,
            )

    for intent in _iter_mappings(run_data.get("intents")):
        iid = str(intent.get("intent_id") or "").strip() or None
        result_obj = intent.get("result")
        if isinstance(result_obj, Mapping):
            res_summary = str(result_obj.get("summary") or "").strip()
            if res_summary:
                ev_refs = result_obj.get("evidence_refs")
                first_ev = (
                    _normalize_evidence_ref(ev_refs[0])
                    if isinstance(ev_refs, Sequence)
                    and not isinstance(ev_refs, (str, bytes))
                    and ev_refs
                    else None
                )
                host, path = _extract_host_and_path(result_obj, res_summary)
                emit(
                    source="intent_summary",
                    title=f"Intent {iid or 'unknown'} summary",
                    summary=res_summary,
                    tags=_derive_tags(res_summary, path=path),
                    evidence_ref=first_ev,
                    intent_id=iid,
                    host=host,
                    path=path,
                )
        _emit_blockers(iid, intent.get("blockers"))

    blockers_summary = run_data.get("blockers_summary")
    if isinstance(blockers_summary, Mapping):
        for item in _iter_mappings(blockers_summary.get("by_intent")):
            iid = str(item.get("intent_id") or "").strip() or None
            item_summary = str(item.get("summary") or "").strip()
            if item_summary:
                host, path = _extract_host_and_path(item, item_summary)
                emit(
                    source="intent_summary",
                    title=f"Intent {iid or 'unknown'} summary",
                    summary=item_summary,
                    tags=_derive_tags(item_summary, path=path),
                    evidence_ref=None,
                    intent_id=iid,
                    host=host,
                    path=path,
                )
            _emit_blockers(iid, item.get("blockers"))


def normalize_run_signals(
    run_data: Mapping[str, Any],
    *,
    coverage_data: Mapping[str, Any] | None = None,
) -> list[dict[str, Any]]:
    """Normalize all LASR run leads, findings, coverage, and blockers into signals."""
    if not isinstance(run_data, Mapping):
        raise LeadCorrelationError("run_data must be a mapping")
    if coverage_data is not None and not isinstance(coverage_data, Mapping):
        raise LeadCorrelationError("coverage_data must be a mapping")

    signals: list[dict[str, Any]] = []
    seen_ids: set[str] = set()

    def _emit(
        *,
        source: str,
        title: str,
        summary: str,
        tags: list[str],
        evidence_ref: str | None = None,
        intent_id: str | None = None,
        host: str = "",
        path: str = "",
    ) -> None:
        sid = _signal_id(source, intent_id, title, summary, evidence_ref, host, path)
        if sid in seen_ids:
            return
        seen_ids.add(sid)
        signals.append({
            "signal_id": sid,
            "source": source,
            "tags": sorted(set(tags)),
            "title": title,
            "summary": summary,
            "evidence_ref": evidence_ref,
            "intent_id": intent_id,
            "host": host,
            "path": path,
        })

    measured_rows, self_rows = _collect_coverage_rows(run_data, coverage_data)
    multi_actor_detected = len(_collect_distinct_actors(measured_rows, self_rows)) >= 2

    # 1. Leads
    for lead in _collect_run_leads(run_data):
        title = str(lead.get("title") or "").strip()
        summary = str(lead.get("summary") or "").strip()
        category = str(lead.get("category") or "").strip()
        next_step = str(lead.get("next_step") or "").strip()
        host, path = _extract_host_and_path(lead, title, summary, next_step)
        raw_tags = [
            str(t) for t in (lead.get("tags") or ())
            if isinstance(t, str) and t.strip()
        ]
        blob = " ".join(part for part in (title, summary, category, next_step) if part)
        _emit(
            source="lead",
            title=title or summary[:120],
            summary=summary or title,
            tags=_derive_tags(blob, path=path, extra_tags=raw_tags),
            evidence_ref=lead.get("evidence_ref"),
            intent_id=lead.get("intent_id"),
            host=host,
            path=path,
        )

    # 2. Findings (confirmed + held)
    for finding in _iter_mappings(run_data.get("findings")):
        status = str(finding.get("status") or "held").strip().lower()
        source = "finding_confirmed" if status == "confirmed" else "finding_held"
        title = str(finding.get("title") or "").strip()
        desc = str(finding.get("description") or finding.get("summary") or "").strip()
        held_reason = str(finding.get("held_reason") or "").strip()
        summary_parts = [p for p in (desc, held_reason) if p]
        summary = " | ".join(summary_parts) if summary_parts else title
        if not title and not summary:
            continue
        ev_ref = _normalize_evidence_ref(
            finding.get("evidence_ref") or finding.get("evidence_sha256")
        )
        iid_raw = finding.get("intent_id")
        iid = str(iid_raw).strip() if iid_raw is not None and str(iid_raw).strip() else None
        host, path = _extract_host_and_path(finding, title, summary)
        raw_tags = [
            str(t) for t in (finding.get("tags") or ())
            if isinstance(t, str) and t.strip()
        ]
        _emit(
            source=source,
            title=title or summary[:120],
            summary=summary,
            tags=_derive_tags(f"{title} {summary}", path=path, extra_tags=raw_tags),
            evidence_ref=ev_ref,
            intent_id=iid,
            host=host,
            path=path,
        )

    # 3. Measured coverage
    for row in measured_rows:
        method = str(row.get("method") or "GET").strip().upper()
        host, path = _extract_host_and_path(row)
        http_status = row.get("http_status")
        identity = str(row.get("identity_label") or "").strip()
        fps = row.get("auth_fingerprints")
        fp_map = fps if isinstance(fps, Mapping) else None
        iid_raw = row.get("intent_id")
        iid = str(iid_raw).strip() if iid_raw is not None and str(iid_raw).strip() else None
        title = f"{method} {host}{path}".strip()
        parts = [title]
        if http_status is not None:
            parts.append(f"status={http_status}")
        if identity:
            parts.append(f"identity={identity}")
        if fp_map:
            parts.append("auth_headers=" + ",".join(sorted(str(k) for k in fp_map)))
        summary = " ".join(parts)
        _emit(
            source="measured_coverage",
            title=title,
            summary=summary,
            tags=_derive_tags(
                summary,
                path=path,
                method=method,
                auth_fingerprints=fp_map,
                identity_label=identity,
                multi_actor_detected=multi_actor_detected,
            ),
            evidence_ref=_normalize_evidence_ref(row.get("evidence_ref")),
            intent_id=iid,
            host=host,
            path=path,
        )

    # 4. Self-reported coverage
    for row in self_rows:
        method = str(row.get("method") or "GET").strip().upper()
        host, path = _extract_host_and_path(row, str(row.get("note") or ""))
        test_class = str(row.get("test_class") or "").strip()
        cov_status = str(row.get("status") or "").strip()
        note = str(row.get("note") or "").strip()
        identity = str(row.get("identity_label") or row.get("actor") or "").strip()
        iid_raw = row.get("intent_id")
        iid = str(iid_raw).strip() if iid_raw is not None and str(iid_raw).strip() else None
        label_suffix = (
            f" [{test_class}:{cov_status}]" if (test_class or cov_status) else ""
        )
        title = f"{method} {host}{path}{label_suffix}".strip()
        _emit(
            source="self_reported_coverage",
            title=title,
            summary=note or title,
            tags=_derive_tags(
                f"{title} {note}",
                path=path,
                method=method,
                identity_label=identity,
                multi_actor_detected=multi_actor_detected,
            ),
            evidence_ref=_normalize_evidence_ref(row.get("evidence_ref")),
            intent_id=iid,
            host=host,
            path=path,
        )

    # 5. Intent summaries and blockers
    _emit_intent_and_blocker_signals(run_data, _emit)

    return signals


def _hosts_compatible(host_a: str, host_b: str, host_scope: str) -> bool:
    if host_scope == "any_in_run":
        return True
    if not host_a or not host_b:
        return True
    return host_a == host_b


def _evaluate_rule(
    rule: CorrelationRule,
    signals: Sequence[dict[str, Any]],
) -> list[dict[str, Any]]:
    left_set = set(rule.left_tags)
    right_set = set(rule.right_tags)

    left_candidates = [s for s in signals if left_set.intersection(s["tags"])]
    right_candidates = [s for s in signals if right_set.intersection(s["tags"])]
    if not left_candidates or not right_candidates:
        return []

    pairs: list[tuple[dict[str, Any], dict[str, Any]]] = []
    for left_sig in left_candidates:
        for right_sig in right_candidates:
            if left_sig["signal_id"] == right_sig["signal_id"]:
                continue
            if _hosts_compatible(left_sig["host"], right_sig["host"], rule.host_scope):
                pairs.append((left_sig, right_sig))
    if not pairs:
        return []

    grouped_pairs: list[tuple[str, list[tuple[dict[str, Any], dict[str, Any]]]]] = []
    if rule.host_scope == "any_in_run":
        hosts = sorted({
            h for pair in pairs for h in (pair[0]["host"], pair[1]["host"]) if h
        })
        common_host = hosts[0] if len(hosts) == 1 else ""
        grouped_pairs.append((common_host, pairs))
    else:
        non_empty_hosts = sorted({
            (left_sig["host"] or right_sig["host"])
            for left_sig, right_sig in pairs
            if (left_sig["host"] or right_sig["host"])
        })
        if len(non_empty_hosts) == 0:
            grouped_pairs.append(("", pairs))
        elif len(non_empty_hosts) == 1:
            grouped_pairs.append((non_empty_hosts[0], pairs))
        else:
            for host in non_empty_hosts:
                host_pairs = [
                    pair for pair in pairs
                    if (pair[0]["host"] or pair[1]["host"]) == host
                ]
                if host_pairs:
                    grouped_pairs.append((host, host_pairs))

    matches: list[dict[str, Any]] = []
    for group_host, group_pairs in grouped_pairs:
        by_id: dict[str, dict[str, Any]] = {}
        left_hits: set[str] = set()
        right_hits: set[str] = set()
        for left_sig, right_sig in group_pairs:
            by_id[left_sig["signal_id"]] = left_sig
            by_id[right_sig["signal_id"]] = right_sig
            left_hits.update(left_set.intersection(left_sig["tags"]))
            right_hits.update(right_set.intersection(right_sig["tags"]))

        matched_signals = sorted(
            by_id.values(), key=lambda item: (item["source"], item["signal_id"])
        )
        matched_paths = sorted({
            str(s["path"]) for s in matched_signals if str(s.get("path") or "")
        })
        strong_sources = sum(
            1 for s in matched_signals
            if s["source"] in {
                "lead", "finding_confirmed", "finding_held", "measured_coverage",
            }
        )
        confidence = "high" if (strong_sources >= 2 and bool(group_host)) else "medium"
        matches.append({
            "rule_id": rule.rule_id,
            "title": rule.title,
            "priority": rule.priority,
            "confidence": confidence,
            "host": group_host,
            "paths": matched_paths,
            "matched_tags": {
                "left": sorted(left_hits),
                "right": sorted(right_hits),
            },
            "linked_signals": [s["signal_id"] for s in matched_signals],
            "signals": [
                {
                    "signal_id": s["signal_id"],
                    "source": s["source"],
                    "title": s["title"],
                    "intent_id": s["intent_id"],
                    "host": s["host"],
                    "path": s["path"],
                    "tags": s["tags"],
                    "evidence_ref": s["evidence_ref"],
                }
                for s in matched_signals
            ],
            "recommendation": rule.recommendation,
            "rationale": rule.rationale,
            "suggested_tools": list(rule.suggested_tools),
        })

    return matches


def _find_unexplored_leads(
    run_data: Mapping[str, Any],
    signals: Sequence[dict[str, Any]],
) -> list[dict[str, Any]]:
    confirmed_intents: set[str] = set()
    held_finding_intents: set[str] = set()
    for finding in _iter_mappings(run_data.get("findings")):
        finding_iid = str(finding.get("intent_id") or "").strip()
        if not finding_iid:
            continue
        status = str(finding.get("status") or "").strip().lower()
        if status == "confirmed":
            confirmed_intents.add(finding_iid)
        else:
            held_finding_intents.add(finding_iid)

    lead_signal_index: dict[tuple[str | None, str, str, str | None], dict[str, Any]] = {}
    for sig_item in signals:
        if sig_item["source"] != "lead":
            continue
        key = (
            sig_item["intent_id"],
            sig_item["title"],
            sig_item["summary"],
            sig_item["evidence_ref"],
        )
        lead_signal_index[key] = sig_item

    unexplored: list[dict[str, Any]] = []
    for lead in _collect_run_leads(run_data):
        raw_iid = lead.get("intent_id")
        lead_iid: str | None = (
            str(raw_iid).strip()
            if raw_iid is not None and str(raw_iid).strip()
            else None
        )
        if lead_iid and lead_iid in confirmed_intents:
            continue
        intent_status = str(lead.get("intent_status") or "").strip().lower() or None
        intent_outcome = str(lead.get("intent_outcome") or "").strip().lower() or None
        is_blocked_or_held = (
            intent_status in {"blocked", "held"}
            or intent_outcome in {"blocked", "held"}
            or (bool(lead_iid) and lead_iid in held_finding_intents)
        )
        if not is_blocked_or_held:
            continue

        title = str(lead.get("title") or "").strip()
        summary = str(lead.get("summary") or "").strip()
        ev_ref = lead.get("evidence_ref")
        matched_sig = lead_signal_index.get(
            (lead_iid, title or summary[:120], summary or title, ev_ref)
        )
        if matched_sig is None:
            host, path = _extract_host_and_path(lead, title, summary)
            tags = _derive_tags(f"{title} {summary}", path=path)
            sid = _signal_id(
                "lead",
                lead_iid,
                title or summary[:120],
                summary or title,
                ev_ref,
                host,
                path,
            )
        else:
            sid = matched_sig["signal_id"]
            tags = matched_sig["tags"]
            host = matched_sig["host"]
            path = matched_sig["path"]

        sev_hint = str(lead.get("severity_hint") or "").strip().lower()
        if sev_hint in {"critical", "high"}:
            priority = "high"
        elif sev_hint == "medium" or tags:
            priority = "medium"
        else:
            priority = "low"

        unexplored.append({
            "signal_id": sid,
            "intent_id": lead_iid,
            "intent_status": intent_status,
            "intent_outcome": intent_outcome,
            "title": title,
            "summary": summary,
            "category": str(lead.get("category") or "").strip() or None,
            "severity_hint": sev_hint or None,
            "priority": priority,
            "tags": tags,
            "evidence_ref": ev_ref,
            "next_step": str(lead.get("next_step") or "").strip() or None,
            "host": host,
            "path": path,
            "reason": "lead from blocked/held intent without a confirmed finding",
        })

    unexplored.sort(
        key=lambda item: (
            _PRIORITY_RANK.get(item["priority"], 9),
            str(item.get("intent_id") or ""),
            item["signal_id"],
        )
    )
    return unexplored


def _build_recommended_intents(
    correlations: Sequence[Mapping[str, Any]],
    unexplored_leads: Sequence[Mapping[str, Any]],
) -> list[dict[str, Any]]:
    rule_by_id = {rule.rule_id: rule for rule in CORRELATION_RULES}
    intents: list[dict[str, Any]] = []
    covered_signals: set[str] = set()

    for corr in correlations:
        rule_id = str(corr["rule_id"])
        rule = rule_by_id[rule_id]
        host = str(corr.get("host") or "")
        paths = [str(p) for p in (corr.get("paths") or ())]
        if host and paths:
            scope_suffix = f" on {host} ({', '.join(paths[:3])})"
        elif host:
            scope_suffix = f" on {host}"
        elif paths:
            scope_suffix = f" on {', '.join(paths[:3])}"
        else:
            scope_suffix = ""

        linked = [str(s) for s in (corr.get("linked_signals") or ())]
        covered_signals.update(linked)
        title = f"Verify {rule.title}" + (f" ({host})" if host else "")
        intents.append({
            "title": title,
            "objective": rule.objective_template.format(scope_suffix=scope_suffix),
            "priority": str(corr["priority"]),
            "rule_id": rule_id,
            "linked_signals": linked,
            "suggested_tools": list(corr.get("suggested_tools") or rule.suggested_tools),
            "rationale": str(corr["rationale"]),
        })

    for lead in unexplored_leads:
        sid = str(lead["signal_id"])
        if sid in covered_signals:
            continue
        lead_title = str(lead.get("title") or "unexplored lead")
        next_step = str(lead.get("next_step") or "").strip()
        host = str(lead.get("host") or "")
        path = str(lead.get("path") or "")
        loc = f"{host}{path}" if (host or path) else "target surface"
        objective = (
            next_step
            if next_step
            else f"Resolve blocked/held lead '{lead_title}' on {loc} and collect independent verification evidence."
        )
        intents.append({
            "title": f"Follow up unexplored lead: {lead_title}",
            "objective": objective,
            "priority": str(lead["priority"]),
            "rule_id": "unexplored_lead",
            "linked_signals": [sid],
            "suggested_tools": ["observe_http", "diff_evidence"],
            "rationale": (
                f"Lead '{lead_title}' from intent {lead.get('intent_id') or 'unknown'} "
                "remains blocked/held without a confirmed finding."
            ),
        })

    intents.sort(
        key=lambda item: (
            _PRIORITY_RANK.get(item["priority"], 9),
            item["rule_id"],
            item["title"],
        )
    )
    return intents


def correlate_run_signals(
    run_data: Mapping[str, Any],
    *,
    coverage_data: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Correlate normalized signals from a LASR run projection offline."""
    if not isinstance(run_data, Mapping):
        raise LeadCorrelationError("run_data must be a mapping")
    if coverage_data is not None and not isinstance(coverage_data, Mapping):
        raise LeadCorrelationError("coverage_data must be a mapping")

    run_id = str(run_data.get("run_id") or "").strip()
    target = str(run_data.get("target") or "").strip()

    signals = normalize_run_signals(run_data, coverage_data=coverage_data)
    correlations: list[dict[str, Any]] = []
    for rule in CORRELATION_RULES:
        correlations.extend(_evaluate_rule(rule, signals))
    correlations.sort(
        key=lambda item: (
            _PRIORITY_RANK.get(item["priority"], 9),
            item["rule_id"],
            item["host"],
        )
    )

    unexplored_leads = _find_unexplored_leads(run_data, signals)
    recommended_intents = _build_recommended_intents(correlations, unexplored_leads)

    signals_by_source: dict[str, int] = {}
    for sig in signals:
        src = str(sig["source"])
        signals_by_source[src] = signals_by_source.get(src, 0) + 1

    correlations_by_priority: dict[str, int] = {}
    for corr in correlations:
        prio = str(corr["priority"])
        correlations_by_priority[prio] = correlations_by_priority.get(prio, 0) + 1

    report: dict[str, Any] = {
        "run_id": run_id,
        "target": target,
        "signal_count": len(signals),
        "correlation_count": len(correlations),
        "correlations": correlations,
        "unexplored_leads": unexplored_leads,
        "ranked_expansions": [],
        "recommended_intents": recommended_intents,
        "summary": {
            "signals_by_source": dict(sorted(signals_by_source.items())),
            "correlations_by_priority": dict(sorted(correlations_by_priority.items())),
            "rules_triggered": [c["rule_id"] for c in correlations],
            "unexplored_leads_count": len(unexplored_leads),
            "recommended_intents_count": len(recommended_intents),
        },
    }
    redacted: dict[str, Any] = redact_value(report)
    return redacted


def correlate_store_run(store: Any, run_id: str) -> dict[str, Any]:
    """Load run status, coverage, sitemap, components, and EventStore artifacts to correlate signals."""
    if not isinstance(run_id, str) or not run_id.strip():
        raise LeadCorrelationError("run_id must be a non-empty string")
    from .harness import HarnessAdapter, HarnessError

    adapter = HarnessAdapter(store)
    try:
        status_data = adapter.status(run_id, include_tactical_summary=False)
        coverage_data = adapter.coverage(run_id)
    except HarnessError as exc:
        raise LeadCorrelationError(str(exc)) from exc

    # Enrich run_data copy with EventStore-derived telemetry (sitemap endpoints,
    # JS analysis findings, component CVE matches, ingested binary artifacts, BLE observations)
    enriched_status: dict[str, Any] = dict(status_data)
    extra_leads: list[dict[str, Any]] = list(status_data.get("leads") or ())
    extra_cov: list[dict[str, Any]] = list(status_data.get("measured_coverage") or ())
    seen_cov_keys = {
        (
            str(r.get("method") or "GET").upper(),
            _normalize_host(r.get("host")),
            _normalize_path(r.get("path")),
        )
        for r in extra_cov if isinstance(r, Mapping)
    }

    try:
        smap = adapter.sitemap(run_id=run_id, limit=250)
        for ep in smap.get("endpoints") or ():
            if not isinstance(ep, Mapping):
                continue
            m = str(ep.get("method") or "GET").upper()
            h = _normalize_host(ep.get("host"))
            p = _normalize_path(ep.get("path"))
            if (m, h, p) not in seen_cov_keys:
                seen_cov_keys.add((m, h, p))
                extra_cov.append({
                    "method": m,
                    "host": h,
                    "path": p,
                    "http_status": (ep.get("statuses") or [None])[0],
                })
    except Exception:
        pass

    try:
        for ev in store.events_by_type("harness.evidence_recorded"):
            pl = ev.payload or {}
            if pl.get("run_id") != run_id:
                continue
            src = str(pl.get("source") or "")
            tool = str(pl.get("tool") or "")
            is_js = tool in {"harness_js_analysis", "harness_js_audit"} or src in {"harness_js_analysis", "harness_js_audit"}
            is_bin = src == "binary_artifact" or tool == "harness_artifact_ingest"
            is_ble = src == "ble_observation" or tool == "harness_ble_observation"
            if not (is_js or is_bin or is_ble):
                continue
            raw_ref = str(pl.get("evidence_ref") or pl.get("sha256") or "")
            sha = raw_ref.split(":", 1)[1] if ":" in raw_ref else raw_ref
            ev_ref = f"sha256:{sha}" if sha else ""
            raw = store.get_evidence(sha) if sha and hasattr(store, "get_evidence") else None
            doc: dict[str, Any] = {}
            if raw:
                try:
                    parsed_blob = json.loads(raw.decode("utf-8", "replace"))
                    if isinstance(parsed_blob, dict):
                        doc = (
                            parsed_blob["result"]
                            if isinstance(parsed_blob.get("result"), dict)
                            else parsed_blob
                        )
                except (ValueError, TypeError):
                    doc = {}
            if is_js:
                for jf in (doc.get("findings") or ())[:25]:
                    if not isinstance(jf, Mapping) or jf.get("vendor_library"):
                        continue
                    extra_leads.append({
                        "intent_id": pl.get("intent_id"),
                        "intent_status": "done",
                        "intent_outcome": "rejected",
                        "title": f"JS signal: {jf.get('check') or 'finding'}",
                        "summary": str(jf.get("detail") or jf.get("snippet") or "")[:300],
                        "host": _normalize_host(doc.get("url") or status_data.get("target")),
                        "evidence_ref": ev_ref,
                    })
                inventory = doc.get("inventory")
                inv = inventory if isinstance(inventory, Mapping) else {}
                if inv.get("next_actions"):
                    extra_leads.append({
                        "intent_id": pl.get("intent_id"),
                        "intent_status": "done",
                        "intent_outcome": "rejected",
                        "title": "Next.js Server Actions discovered in JS bundle",
                        "summary": f"createServerReference next-action count={len(inv['next_actions'])}",
                        "host": _normalize_host(doc.get("url") or status_data.get("target")),
                        "evidence_ref": ev_ref,
                    })
                if inv.get("graphql_ops"):
                    extra_leads.append({
                        "intent_id": pl.get("intent_id"),
                        "intent_status": "done",
                        "intent_outcome": "rejected",
                        "title": "GraphQL discovered operations in JS bundle",
                        "summary": "GraphQL discovered operations: " + ", ".join(str(x) for x in inv["graphql_ops"][:8]),
                        "host": _normalize_host(doc.get("url") or status_data.get("target")),
                        "evidence_ref": ev_ref,
                    })
            elif is_bin:
                magic = str(pl.get("magic_type") or doc.get("magic_type") or "binary")
                fname = str(pl.get("filename") or doc.get("filename") or "artifact")
                extra_leads.append({
                    "intent_id": pl.get("intent_id"),
                    "intent_status": "done",
                    "intent_outcome": "rejected",
                    "title": f"Ingested firmware artifact ({magic}): {fname}",
                    "summary": f"ELF binary / firmware artifact {magic} {fname} sha256={sha[:16]}",
                    "evidence_ref": ev_ref,
                })
            elif is_ble:
                action = str(pl.get("action") or doc.get("action") or "")
                dev = str(pl.get("device_address") or doc.get("device_address") or "")
                char_u = str(pl.get("char_uuid") or doc.get("char_uuid") or "")
                svc_u = str(pl.get("service_uuid") or doc.get("service_uuid") or "")
                extra_leads.append({
                    "intent_id": pl.get("intent_id"),
                    "intent_status": "done",
                    "intent_outcome": "rejected",
                    "title": f"BLE GATT {action} on ble://{dev}",
                    "summary": f"BLE GATT characteristic {char_u} service {svc_u}",
                    "host": f"ble:{dev.lower()}" if dev else "",
                    "evidence_ref": ev_ref,
                })
    except Exception:
        pass

    try:
        comp_rep = adapter.match_components(run_id=run_id, allow_online=False)
        for vuln in (comp_rep.get("vulnerabilities") or ())[:15]:
            if not isinstance(vuln, Mapping):
                continue
            extra_leads.append({
                "intent_status": "done",
                "intent_outcome": "rejected",
                "title": f"Known advisory {vuln.get('cve_id') or vuln.get('id')} on {vuln.get('component')}",
                "summary": f"Vulnerable component {vuln.get('component')} {vuln.get('detected_version')}: {vuln.get('summary') or ''}"[:300],
                "host": _normalize_host(status_data.get("target")),
            })
    except Exception:
        pass

    enriched_status["leads"] = extra_leads
    enriched_status["measured_coverage"] = extra_cov

    report = correlate_run_signals(enriched_status, coverage_data=coverage_data)
    try:
        from .frontier import rank_expansions
        report["ranked_expansions"] = rank_expansions(
            store, run_id=run_id, limit=10)["ranked"]
    except Exception:
        report["ranked_expansions"] = []
    return report


def add_lead_correlator_parser(sub: argparse._SubParsersAction[Any]) -> None:
    """Register ``lasr correlate-leads`` CLI command."""
    p = sub.add_parser(
        "correlate-leads",
        help="correlate leads, findings, and surface coverage for a harness run offline",
    )
    p.add_argument("--db", default="lasr.db", help="SQLite event database path")
    p.add_argument("--run-id", required=True, help="harness run id in --db")
    p.add_argument("--json", action="store_true", help="emit structured JSON")


def cmd_correlate_leads(args: argparse.Namespace) -> None:
    """CLI handler for ``lasr correlate-leads``."""
    store = EventStore(args.db)
    try:
        report = correlate_store_run(store, args.run_id)
    finally:
        store.close()
    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
        return
    print(
        f"correlate-leads {report['run_id']} ({report['target']}): "
        f"signals={report['signal_count']} "
        f"correlations={report['correlation_count']} "
        f"unexplored_leads={len(report['unexplored_leads'])} "
        f"recommended_intents={len(report['recommended_intents'])}"
    )
    for item in report["correlations"]:
        host_suffix = f" [{item['host']}]" if item["host"] else ""
        print(
            f"  [{item['priority']}] {item['rule_id']}{host_suffix}: "
            f"{item['recommendation']}"
        )
    for lead in report["unexplored_leads"]:
        print(
            f"  [unexplored:{lead['priority']}] {lead['intent_id']}: "
            f"{lead['title']}"
        )
