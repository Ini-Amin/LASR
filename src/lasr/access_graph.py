"""Deterministic Access-Mode & Resource Ownership Graph runtime for LASR.

Projects verified identities, session freshness (401 / login-redirect stale
detection), tenants/roles, researcher-owned fixtures, cleanup handles, and
WP-1 authorization preconditions strictly from recorded EventStore events and
non-secret IdentityJar metadata.

No network calls are performed and no secrets (cookies, tokens, passwords, or
secret header values) are ever emitted.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import dataclass, field
from typing import Any, Literal, Mapping
from urllib.parse import parse_qsl, urlencode, urljoin, urlsplit, urlunsplit

from .identities import (
    Identity,
    IdentityJar,
    UNAUTHENTICATED_IDENTITY_ALIASES,
)
from .secret_hygiene import redact_secrets, redact_value, replace_secret_in_text
from .store import EventStore, select_run_id

AccessMode = Literal["RICH", "PARTIAL", "UNAUTH"]
ACCESS_MODES: tuple[AccessMode, ...] = ("RICH", "PARTIAL", "UNAUTH")

_HTTP_METHODS = frozenset({
    "GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS",
})
_REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})
_LOGIN_PATH_RE = re.compile(
    r"(?:^|/)(?:login|signin|sign[-_]in|log[-_]in|auth/login|"
    r"accounts?/login|sso(?:/login)?|session/new|oauth/authorize)(?:/|$)",
    re.I,
)
_LOGIN_REDIRECT_QUERY_RE = re.compile(
    r"(?:^|&)(?:next|return_?to|redirect(?:_uri|_url)?|continue)=/",
    re.I,
)
_AUTH_ENDPOINT_RE = re.compile(
    r"(?:^|/)(?:login|logout|signin|signout|signup|register|auth|"
    r"token|session|oauth|sso|refresh)(?:/|$)",
    re.I,
)
_SELF_PROFILE_PATH_RE = re.compile(
    r"(?:^|/)(?:me|whoami|profile|account|session|userinfo|"
    r"auth/(?:me|session|user|status)|users?/me|current[-_]?user)(?:/|$)",
    re.I,
)
_SENSITIVE_QUERY_KEYS = frozenset({
    "token", "access_token", "refresh_token", "id_token", "secret",
    "password", "passwd", "auth", "api_key", "apikey", "session",
    "session_id", "sid", "cookie", "jwt", "code", "credential", "key",
})
_SECRET_KEY_HINT_RE = re.compile(
    r"(token|secret|password|passwd|auth|api_?key|cookie|session|sid|"
    r"jwt|csrf|credential|private_?key)",
    re.I,
)
_INLINE_BEARER_RE = re.compile(
    r"(?i)\b(bearer)\s+[A-Za-z0-9._~+/=-]{6,}",
)
_INLINE_HEADER_SECRET_RE = re.compile(
    r"(?i)\b(cookie|set-cookie|authorization|proxy-authorization|"
    r"x-api-key|x-auth-token|x-access-token)\s*([:=])\s*[^\r\n]{4,}",
)
_INLINE_KV_SECRET_RE = re.compile(
    r"(?i)\b(password|passwd|secret|api_?key|access_token|refresh_token|"
    r"id_token|session_id)\s*=\s*[^\s&;,\r\n]{4,}",
)
_ANTI_CSRF_HEADER_RE = re.compile(
    r"(?:csrf|xsrf|anti-forgery|requestverificationtoken)",
    re.I,
)
_WP1_AUTHZ_INTENT_RE = re.compile(
    r"\b(?:idor|bola|horizontal\s+(?:privilege|access|auth(?:orization)?|"
    r"escalation|bypass|idor|bola|probe|check|test)|"
    r"cross[- ]?(?:user|account|tenant|org(?:anization)?|workspace|"
    r"customer|member|actor)|"
    r"multi[- ]?tenant|tenant\s+(?:isolation|boundary|mismatch|context)|"
    r"org\s+isolation|workspace\s+isolation|"
    r"object[- ]?level\s+authorization|"
    r"(?:resource|record|object)\s+ownership|"
    r"ownership\s+(?:check|bypass|matrix|isolation)|"
    r"(?:other|another|victim|second)\s+(?:user|account|tenant|org)'?s?|"
    r"auth_diff|identity_diff)\b",
    re.I,
)


def _sanitize_url(url: str) -> str:
    raw = str(url or "").strip()
    if not raw:
        return ""
    try:
        parts = urlsplit(raw)
    except ValueError:
        return raw
    if not parts.query:
        return raw
    cleaned_params: list[tuple[str, str]] = []
    changed = False
    for key, val in parse_qsl(parts.query, keep_blank_values=True):
        if key.lower() in _SENSITIVE_QUERY_KEYS:
            cleaned_params.append((key, "[REDACTED]"))
            changed = True
        else:
            cleaned_params.append((key, val))
    if not changed:
        return raw
    return urlunsplit((
        parts.scheme,
        parts.netloc,
        parts.path,
        urlencode(cleaned_params),
        parts.fragment,
    ))


def _collect_identity_secrets(identities: Any) -> tuple[str, ...]:
    values: set[str] = set()
    if identities is None:
        return ()
    if hasattr(identities, "secret_values"):
        try:
            for item in identities.secret_values():
                text = str(item or "")
                if len(text) >= 4:
                    values.add(text)
        except Exception:
            pass
    if isinstance(identities, Mapping):
        raw_map = identities.get("identities", identities)
        if isinstance(raw_map, Mapping):
            for spec in raw_map.values():
                if not isinstance(spec, Mapping):
                    continue
                for container_key in ("headers", "cookies"):
                    container = spec.get(container_key)
                    if isinstance(container, Mapping):
                        for val in container.values():
                            text = str(val or "")
                            if len(text) >= 4:
                                values.add(text)
                for key, val in spec.items():
                    if _SECRET_KEY_HINT_RE.search(str(key)) and isinstance(val, str):
                        if len(val) >= 4:
                            values.add(val)
    return tuple(sorted(values, key=len, reverse=True))


def _scrub_string(text: str, extra_secrets: tuple[str, ...]) -> str:
    if not text:
        return text
    cleaned = redact_secrets(text)
    for secret in extra_secrets:
        cleaned, _ = replace_secret_in_text(cleaned, secret)
    cleaned = _INLINE_BEARER_RE.sub(r"\1 [REDACTED]", cleaned)
    cleaned = _INLINE_HEADER_SECRET_RE.sub(r"\1\2 [REDACTED]", cleaned)
    cleaned = _INLINE_KV_SECRET_RE.sub(r"\1=[REDACTED]", cleaned)
    return cleaned


def _scrub_value(value: Any, extra_secrets: tuple[str, ...] = ()) -> Any:
    redacted = redact_value(value)

    def _walk(item: Any) -> Any:
        if isinstance(item, str):
            return _scrub_string(item, extra_secrets)
        if isinstance(item, dict):
            return {
                (_scrub_string(k, extra_secrets) if isinstance(k, str) else k): _walk(v)
                for k, v in item.items()
            }
        if isinstance(item, list):
            return [_walk(v) for v in item]
        if isinstance(item, tuple):
            return tuple(_walk(v) for v in item)
        return item

    return _walk(redacted)


def _header_get_ci(headers: Any, name: str) -> str:
    if not isinstance(headers, Mapping):
        return ""
    target = name.lower()
    for key, value in headers.items():
        if str(key).lower() == target:
            return str(value or "")
    return ""


def _url_path_lower(url: str) -> str:
    raw = str(url or "").strip()
    if not raw:
        return ""
    try:
        return (urlsplit(raw).path or "/").lower()
    except ValueError:
        return ""


def _url_query_lower(url: str) -> str:
    raw = str(url or "").strip()
    if not raw:
        return ""
    try:
        return (urlsplit(raw).query or "").lower()
    except ValueError:
        return ""


def _is_login_redirect(
    request_url: str,
    final_url: str,
    status: int | None,
    headers: Mapping[str, Any] | None = None,
) -> bool:
    if isinstance(status, int) and status in _REDIRECT_STATUSES:
        location = _header_get_ci(headers, "location")
        if location:
            loc_path = _url_path_lower(location)
            loc_query = _url_query_lower(location)
            if _LOGIN_PATH_RE.search(loc_path) or _LOGIN_REDIRECT_QUERY_RE.search(loc_query):
                return True
    req_path = _url_path_lower(request_url)
    fin_path = _url_path_lower(final_url)
    fin_query = _url_query_lower(final_url)
    if fin_path and _LOGIN_PATH_RE.search(fin_path):
        if req_path and fin_path != req_path and not _LOGIN_PATH_RE.search(req_path):
            return True
        if not req_path and _LOGIN_REDIRECT_QUERY_RE.search(fin_query):
            return True
    return False


def _normalize_endpoint_parts(value: str, default_method: str = "") -> tuple[str, str, str]:
    text = str(value or "").strip()
    method = default_method.upper()
    head, sep, tail = text.partition(" ")
    if sep and head.upper() in _HTTP_METHODS:
        method = head.upper()
        text = tail.strip()
    if not text:
        return method, "", ""
    try:
        parsed = urlsplit(text)
    except ValueError:
        return method, "", ""
    if parsed.scheme and parsed.netloc:
        return method, parsed.netloc.lower(), parsed.path or "/"
    if text.startswith("/"):
        return method, "", parsed.path or "/"
    if "/" in text:
        host, _, path = text.partition("/")
        return method, host.lower(), "/" + path.split("?", 1)[0]
    return method, "", ""


def _endpoint_matches(
    req_method: str,
    req_url: str,
    target_endpoint: str,
    *,
    expected_method: str = "",
) -> bool:
    t_method, t_host, t_path = _normalize_endpoint_parts(target_endpoint, expected_method)
    r_method, r_host, r_path = _normalize_endpoint_parts(req_url, req_method)
    if not t_path or not r_path:
        return False
    if t_method and r_method and t_method != r_method:
        return False
    if t_host and r_host and t_host != r_host:
        return False
    return t_path.rstrip("/") == r_path.rstrip("/")


def _extract_non_secret_json_meta(body: Any) -> dict[str, str]:
    if not isinstance(body, str) or not body.strip().startswith("{"):
        return {}
    try:
        parsed = json.loads(body)
    except (ValueError, TypeError):
        return {}
    if not isinstance(parsed, dict):
        return {}
    out: dict[str, str] = {}

    def scan(mapping: Mapping[str, Any], depth: int = 0) -> None:
        if depth > 2:
            return
        for key, value in mapping.items():
            lowered = str(key).lower()
            if _SECRET_KEY_HINT_RE.search(lowered):
                continue
            if isinstance(value, Mapping):
                if lowered in {"user", "actor", "account", "profile", "tenant", "org", "organization", "workspace", "session"}:
                    scan(value, depth + 1)
                continue
            if value in (None, "", [], {}):
                continue
            if lowered in {"tenant", "tenant_id", "org", "org_id", "organization_id", "workspace_id"} and "tenant" not in out:
                out["tenant"] = str(value)[:120]
            elif lowered in {"role", "user_role", "privilege"} and "role" not in out:
                out["role"] = str(value)[:120]
            elif lowered == "roles" and isinstance(value, list) and value and "role" not in out:
                out["role"] = ",".join(str(v) for v in value[:4])[:120]
            elif lowered in {"actor_id", "user_id", "sub", "subject"} and "actor_id" not in out:
                out["actor_id"] = str(value)[:120]
            elif lowered == "id" and depth > 0 and "actor_id" not in out:
                out["actor_id"] = str(value)[:120]

    scan(parsed)
    return out


def _extract_created_resource_meta(
    request_url: str,
    final_url: str,
    headers: Mapping[str, Any] | None,
    body: Any,
) -> dict[str, str]:
    location = _header_get_ci(headers, "location")
    resource_url = urljoin(request_url, location) if location else (final_url or request_url)
    resource_id = ""
    resource_type = ""
    if isinstance(body, str) and body.strip().startswith("{"):
        try:
            parsed = json.loads(body)
        except (ValueError, TypeError):
            parsed = None
        if isinstance(parsed, dict):
            for key in ("resource_id", "id", "uuid", "item_id", "object_id", "slug"):
                if key in parsed and parsed[key] not in (None, ""):
                    resource_id = str(parsed[key])[:120]
                    break
            if isinstance(parsed.get("type"), str):
                resource_type = parsed["type"][:80]
            elif isinstance(parsed.get("resource_type"), str):
                resource_type = parsed["resource_type"][:80]
    path = _url_path_lower(resource_url)
    segments = [seg for seg in path.split("/") if seg]
    if location and segments:
        if not resource_id:
            resource_id = segments[-1][:120]
        if not resource_type and len(segments) >= 2:
            resource_type = segments[-2][:80]
    elif not resource_type and segments:
        resource_type = segments[-1][:80]
    delete_endpoint = ""
    if location:
        delete_endpoint = f"DELETE {_sanitize_url(resource_url)}"
    elif resource_id and request_url:
        base = request_url.rstrip("/")
        if base.endswith(f"/{resource_id}"):
            delete_endpoint = f"DELETE {_sanitize_url(base)}"
        else:
            delete_endpoint = f"DELETE {_sanitize_url(base)}/{resource_id}"
    return {
        "resource_id": resource_id,
        "resource_type": resource_type,
        "url": _sanitize_url(resource_url),
        "delete_endpoint": delete_endpoint,
    }


@dataclass
class IdentityAccessState:
    """Observed authentication and authorization posture for one identity."""

    name: str
    configured: bool = False
    verified: bool = False
    stale: bool = False
    stale_reason: str = ""
    actor_id: str = ""
    tenant: str = ""
    role: str = ""
    header_names: list[str] = field(default_factory=list)
    cookie_names: list[str] = field(default_factory=list)
    csrf_headers: list[str] = field(default_factory=list)
    last_status: int | None = None
    last_endpoint: str = ""
    evidence_sha256: str = ""
    call_count: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "configured": self.configured,
            "verified": self.verified,
            "stale": self.stale,
            "stale_reason": self.stale_reason,
            "actor_id": self.actor_id,
            "tenant": self.tenant,
            "role": self.role,
            "header_names": list(self.header_names),
            "cookie_names": list(self.cookie_names),
            "csrf_headers": list(self.csrf_headers),
            "last_status": self.last_status,
            "last_endpoint": self.last_endpoint,
            "evidence_sha256": self.evidence_sha256,
            "call_count": self.call_count,
        }


@dataclass
class OwnedResource:
    """One resource tracked in the ownership and cleanup matrix."""

    resource_id: str = ""
    resource_type: str = ""
    owner: str = ""
    tenant: str = ""
    url: str = ""
    method: str = ""
    mutating_endpoints: list[str] = field(default_factory=list)
    delete_endpoint: str = ""
    cleanup_method: str = "DELETE"
    researcher_created: bool = False
    cleaned: bool = False
    cleanup_status: str = ""
    evidence_sha256: str = ""
    key: str = ""

    def __post_init__(self) -> None:
        if not self.key:
            self.key = self.canonical_key()

    def canonical_key(self) -> str:
        if self.resource_id:
            prefix = f"{self.owner}:" if self.owner else ""
            rtype = f"{self.resource_type}:" if self.resource_type else ""
            return f"{prefix}{rtype}{self.resource_id}"
        if self.url:
            return f"{self.owner}:{self.url}" if self.owner else self.url
        return f"{self.owner}:{self.resource_type or 'resource'}"

    def to_dict(self) -> dict[str, Any]:
        status = self.cleanup_status
        if self.cleaned:
            status = status or "deleted"
        elif self.researcher_created and not status:
            status = "manual_needed" if self.delete_endpoint else "no_delete_endpoint"
        return {
            "key": self.key,
            "resource_id": self.resource_id,
            "resource_type": self.resource_type,
            "owner": self.owner,
            "tenant": self.tenant,
            "url": self.url,
            "method": self.method,
            "mutating_endpoints": list(self.mutating_endpoints),
            "delete_endpoint": self.delete_endpoint,
            "cleanup_method": self.cleanup_method,
            "researcher_created": self.researcher_created,
            "cleaned": self.cleaned,
            "cleanup_status": status,
            "evidence_sha256": self.evidence_sha256,
        }


@dataclass
class AccessGraphSnapshot:
    """Deterministic Access-Mode & Resource Ownership Graph projection."""

    run_id: str = ""
    access_mode: AccessMode = "UNAUTH"
    authz_ready: bool = False
    verified_identities: list[str] = field(default_factory=list)
    stale_identities: list[str] = field(default_factory=list)
    configured_identities: list[str] = field(default_factory=list)
    identities: dict[str, IdentityAccessState] = field(default_factory=dict)
    tenants: list[str] = field(default_factory=list)
    roles: list[str] = field(default_factory=list)
    owned_resources: list[OwnedResource] = field(default_factory=list)
    uncleaned_fixtures: list[dict[str, Any]] = field(default_factory=list)
    missing_preconditions: list[str] = field(default_factory=list)
    edges: list[dict[str, Any]] = field(default_factory=list)
    counts: dict[str, int] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return redact_value({
            "run_id": self.run_id,
            "access_mode": self.access_mode,
            "authz_ready": self.authz_ready,
            "verified_identities": list(self.verified_identities),
            "stale_identities": list(self.stale_identities),
            "configured_identities": list(self.configured_identities),
            "identities": {
                name: state.to_dict()
                for name, state in sorted(self.identities.items())
            },
            "tenants": list(self.tenants),
            "roles": list(self.roles),
            "owned_resources": [res.to_dict() for res in self.owned_resources],
            "uncleaned_fixtures": [dict(item) for item in self.uncleaned_fixtures],
            "missing_preconditions": list(self.missing_preconditions),
            "edges": [dict(edge) for edge in self.edges],
            "counts": dict(self.counts),
        })


def _merge_unique(target: list[str], items: Any) -> None:
    if isinstance(items, str):
        values = [items]
    elif isinstance(items, (list, tuple, set)):
        values = [str(item) for item in items]
    else:
        return
    for raw in values:
        text = str(raw or "").strip()
        if text and text not in target:
            target.append(text)


def _seed_configured_identities(
    identities: Any,
    states: dict[str, IdentityAccessState],
) -> Any:
    if identities is None:
        return None
    jar_has = getattr(identities, "has", None)
    if isinstance(identities, IdentityJar) or (
        hasattr(identities, "names") and hasattr(identities, "get")
    ):
        for name in identities.names():
            clean = str(name or "").strip()
            if not clean:
                continue
            state = states.setdefault(clean, IdentityAccessState(name=clean))
            state.configured = True
            ident = identities.get(clean)
            if isinstance(ident, Identity):
                _merge_unique(state.header_names, sorted(ident.headers))
                _merge_unique(state.cookie_names, sorted(ident.cookies))
            if hasattr(identities, "cookie_names"):
                _merge_unique(state.cookie_names, identities.cookie_names(clean))
            state.header_names.sort()
            state.cookie_names.sort()
        return jar_has

    if isinstance(identities, Mapping):
        raw_map = identities.get("identities", identities)
        if isinstance(raw_map, Mapping):
            for name, spec in raw_map.items():
                clean = str(name or "").strip()
                if not clean:
                    continue
                state = states.setdefault(clean, IdentityAccessState(name=clean))
                state.configured = True
                if isinstance(spec, Mapping):
                    headers = spec.get("headers")
                    if isinstance(headers, Mapping):
                        _merge_unique(state.header_names, sorted(str(k) for k in headers))
                    cookies = spec.get("cookies")
                    if isinstance(cookies, Mapping):
                        _merge_unique(state.cookie_names, sorted(str(k) for k in cookies))
                    if spec.get("tenant"):
                        state.tenant = str(spec["tenant"])
                    if spec.get("role"):
                        state.role = str(spec["role"])
            return lambda n: str(n or "") in states
    elif isinstance(identities, (list, tuple, set)):
        for item in identities:
            clean = str(item or "").strip()
            if clean and clean.lower() not in UNAUTHENTICATED_IDENTITY_ALIASES:
                state = states.setdefault(clean, IdentityAccessState(name=clean))
                state.configured = True
        return lambda n: str(n or "") in states
    return jar_has


def project_access_graph(
    store: Any = None,
    run_id: str | None = None,
    *,
    identities: Any = None,
    events: list[Any] | None = None,
) -> AccessGraphSnapshot:
    """Project an ``AccessGraphSnapshot`` from recorded EventStore events."""
    if events is None:
        if store is None:
            raise ValueError("build_access_graph requires a store or events")
        events = store.list_events(limit=1_000_000)
    selected_run = select_run_id(events, run_id)
    run_events = [
        event for event in events
        if not selected_run
        or str((getattr(event, "payload", None) or {}).get("run_id") or "") == selected_run
    ]

    extra_secrets = _collect_identity_secrets(identities)
    states: dict[str, IdentityAccessState] = {}
    had_success: dict[str, bool] = {}
    jar_has = _seed_configured_identities(identities, states)

    resources: dict[str, OwnedResource] = {}
    seen_identity_req_evidence: dict[str, tuple[str, int | None]] = {}
    seen_http_evidence: set[str] = set()
    pending_by_call_id: dict[str, dict[str, Any]] = {}
    pending_by_key: dict[tuple[str, str, str], list[dict[str, Any]]] = {}

    def normalize_actor(raw_name: Any) -> str:
        text = str(raw_name or "").strip()
        if not text:
            return ""
        if jar_has is not None:
            try:
                if jar_has(text):
                    return text
            except Exception:
                pass
        if text.lower() in UNAUTHENTICATED_IDENTITY_ALIASES:
            return ""
        return text

    def ensure_state(name: str) -> IdentityAccessState:
        state = states.get(name)
        if state is None:
            state = IdentityAccessState(name=name)
            states[name] = state
        return state

    def find_matching_resource(
        *,
        resource_id: str = "",
        owner: str = "",
        url: str = "",
        delete_endpoint: str = "",
    ) -> OwnedResource | None:
        clean_url = _sanitize_url(url)
        for res in resources.values():
            if resource_id and res.resource_id == resource_id:
                if not owner or not res.owner or res.owner == owner:
                    return res
            if clean_url and res.url and _endpoint_matches("", clean_url, res.url):
                return res
            if delete_endpoint and res.delete_endpoint and _endpoint_matches(
                "", delete_endpoint, res.delete_endpoint
            ):
                return res
        return None

    def upsert_resource(
        *,
        resource_id: str = "",
        resource_type: str = "",
        owner: str = "",
        tenant: str = "",
        url: str = "",
        method: str = "",
        mutating_endpoints: Any = None,
        delete_endpoint: str = "",
        cleanup_method: str = "DELETE",
        researcher_created: bool | None = None,
        cleaned: bool | None = None,
        cleanup_status: str = "",
        evidence_sha256: str = "",
    ) -> OwnedResource:
        clean_url = _sanitize_url(url)
        clean_delete = _sanitize_url(delete_endpoint)
        if not tenant and owner and owner in states:
            tenant = states[owner].tenant
        existing = find_matching_resource(
            resource_id=resource_id,
            owner=owner,
            url=clean_url,
            delete_endpoint=clean_delete,
        )
        if existing is None:
            res = OwnedResource(
                resource_id=resource_id,
                resource_type=resource_type,
                owner=owner,
                tenant=tenant,
                url=clean_url,
                method=method.upper() if method else "",
                delete_endpoint=clean_delete,
                cleanup_method=cleanup_method.upper() if cleanup_method else "DELETE",
                researcher_created=bool(researcher_created),
                cleaned=bool(cleaned),
                cleanup_status=cleanup_status,
                evidence_sha256=evidence_sha256,
            )
            _merge_unique(res.mutating_endpoints, mutating_endpoints)
            resources[res.key] = res
            return res
        if resource_id and not existing.resource_id:
            existing.resource_id = resource_id
        if resource_type and not existing.resource_type:
            existing.resource_type = resource_type
        if owner and not existing.owner:
            existing.owner = owner
        if tenant and not existing.tenant:
            existing.tenant = tenant
        if clean_url and not existing.url:
            existing.url = clean_url
        if method and not existing.method:
            existing.method = method.upper()
        if clean_delete and not existing.delete_endpoint:
            existing.delete_endpoint = clean_delete
        if cleanup_method:
            existing.cleanup_method = cleanup_method.upper()
        if researcher_created:
            existing.researcher_created = True
        if cleaned is True:
            existing.cleaned = True
        if cleanup_status:
            existing.cleanup_status = cleanup_status
        if evidence_sha256 and not existing.evidence_sha256:
            existing.evidence_sha256 = evidence_sha256
        _merge_unique(existing.mutating_endpoints, mutating_endpoints)
        return existing

    def mark_cleaned_matching(method: str, url: str) -> None:
        req_method = method.upper()
        req_path = _url_path_lower(url)
        for res in resources.values():
            if res.cleaned:
                continue
            matched = False
            if res.delete_endpoint:
                expected_method = res.cleanup_method or "DELETE"
                if _endpoint_matches(
                    req_method, url, res.delete_endpoint,
                    expected_method=expected_method,
                ):
                    matched = True
            if not matched and req_method == "DELETE" and res.url:
                if _endpoint_matches(req_method, url, res.url, expected_method="DELETE"):
                    matched = True
            if not matched and req_method == "DELETE" and res.resource_id and req_path:
                token = f"/{res.resource_id.lower()}"
                if req_path.endswith(token) or f"{token}/" in req_path:
                    matched = True
            if matched:
                res.cleaned = True
                res.cleanup_status = "deleted"

    def record_http_observation(
        *,
        identity_name: str,
        method: str,
        request_url: str,
        final_url: str,
        status: Any,
        headers: Any = None,
        body: Any = None,
        evidence_sha256: str = "",
        error: str = "",
        from_identity_request: bool = False,
        from_diff_replay: bool = False,
    ) -> None:
        if error:
            return
        actor = normalize_actor(identity_name)
        status_int = status if isinstance(status, int) else None
        effective_url = final_url or request_url
        req_method = str(method or "GET").upper()
        if evidence_sha256:
            seen_http_evidence.add(evidence_sha256)

        # Cleanup checks apply even when a fixture deletion runs via an un-named or named actor.
        if status_int is not None and 200 <= status_int < 300:
            if req_method in {"DELETE", "POST", "PUT", "PATCH"} and effective_url:
                mark_cleaned_matching(req_method, effective_url)
                if request_url and request_url != effective_url:
                    mark_cleaned_matching(req_method, request_url)

        if not actor:
            return
        state = ensure_state(actor)

        if from_identity_request:
            if evidence_sha256:
                seen_identity_req_evidence[actor] = (evidence_sha256, status_int)
        else:
            prior = seen_identity_req_evidence.get(actor)
            if prior is not None and evidence_sha256 and prior == (evidence_sha256, status_int):
                seen_identity_req_evidence.pop(actor, None)
            elif from_diff_replay and evidence_sha256 and state.evidence_sha256 == evidence_sha256 and state.last_status == status_int:
                return
            else:
                state.call_count += 1

        if isinstance(headers, Mapping):
            for hdr_name in headers:
                hdr = str(hdr_name or "").strip()
                if _ANTI_CSRF_HEADER_RE.search(hdr):
                    _merge_unique(state.csrf_headers, [hdr])

        if status_int is None:
            return

        state.last_status = status_int
        if effective_url:
            state.last_endpoint = f"{req_method} {_sanitize_url(effective_url)}"
        if evidence_sha256:
            state.evidence_sha256 = evidence_sha256

        redirected_to_login = _is_login_redirect(
            request_url, final_url, status_int,
            headers if isinstance(headers, Mapping) else None,
        )
        if status_int == 401 or redirected_to_login:
            if had_success.get(actor):
                state.stale = True
                state.verified = False
                state.stale_reason = (
                    "http_401" if status_int == 401 else "login_redirect"
                )
            return

        if 200 <= status_int < 300:
            had_success[actor] = True
            state.verified = True
            state.stale = False
            state.stale_reason = ""
            if _SELF_PROFILE_PATH_RE.search(_url_path_lower(effective_url or request_url)):
                meta = _extract_non_secret_json_meta(body)
                if meta.get("tenant") and not state.tenant:
                    state.tenant = meta["tenant"]
                if meta.get("role") and not state.role:
                    state.role = meta["role"]
                if meta.get("actor_id") and not state.actor_id:
                    state.actor_id = meta["actor_id"]
            if (
                req_method == "POST"
                and status_int == 201
                and not _AUTH_ENDPOINT_RE.search(_url_path_lower(request_url or effective_url))
            ):
                created = _extract_created_resource_meta(
                    request_url or effective_url,
                    effective_url,
                    headers if isinstance(headers, Mapping) else None,
                    body,
                )
                if created.get("resource_id") or created.get("url"):
                    upsert_resource(
                        resource_id=created["resource_id"],
                        resource_type=created["resource_type"],
                        owner=actor,
                        tenant=state.tenant,
                        url=created["url"],
                        method="GET",
                        delete_endpoint=created["delete_endpoint"],
                        researcher_created=True,
                        evidence_sha256=evidence_sha256,
                    )

    for event in run_events:
        etype = str(getattr(event, "event_type", ""))
        payload = getattr(event, "payload", None) or {}
        if not isinstance(payload, Mapping):
            continue

        if etype == "hunt.access_verified":
            actor = normalize_actor(
                payload.get("identity")
                or payload.get("actor")
                or payload.get("name")
                or payload.get("user")
            )
            if not actor:
                continue
            state = ensure_state(actor)
            verified_flag = payload.get("verified", True)
            status_val = payload.get("status")
            status_int = status_val if isinstance(status_val, int) else None
            stale_flag = bool(payload.get("stale"))
            if verified_flag and status_int != 401 and not stale_flag:
                had_success[actor] = True
                state.verified = True
                state.stale = False
                state.stale_reason = ""
                state.last_status = status_int if status_int is not None else (state.last_status or 200)
            else:
                if had_success.get(actor):
                    state.stale = True
                    state.stale_reason = str(
                        payload.get("reason")
                        or ("http_401" if status_int == 401 else "access_unverified")
                    )
                state.verified = False
                if status_int is not None:
                    state.last_status = status_int
            tenant = str(
                payload.get("tenant")
                or payload.get("tenant_id")
                or payload.get("org")
                or payload.get("org_id")
                or payload.get("workspace_id")
                or ""
            ).strip()
            if tenant:
                state.tenant = tenant
            role = str(
                payload.get("role")
                or payload.get("privilege")
                or payload.get("caller_privilege")
                or ""
            ).strip()
            if role:
                state.role = role
            actor_id = str(
                payload.get("actor_id")
                or payload.get("user_id")
                or payload.get("subject")
                or payload.get("sub")
                or ""
            ).strip()
            if actor_id:
                state.actor_id = actor_id
            endpoint = str(payload.get("endpoint") or payload.get("url") or "").strip()
            if endpoint:
                method_hint = str(payload.get("method") or "").upper()
                clean_ep = _sanitize_url(endpoint)
                state.last_endpoint = f"{method_hint} {clean_ep}".strip() if method_hint and not clean_ep.upper().startswith(tuple(_HTTP_METHODS)) else clean_ep
            ev_sha = str(payload.get("evidence_sha256") or "").strip()
            if ev_sha:
                state.evidence_sha256 = ev_sha
                seen_http_evidence.add(ev_sha)
            _merge_unique(state.csrf_headers, payload.get("csrf_header") or payload.get("csrf_headers"))
            _merge_unique(state.csrf_headers, payload.get("anti_csrf"))

        elif etype == "hunt.resource_owned":
            owner = normalize_actor(
                payload.get("owner")
                or payload.get("identity")
                or payload.get("actor")
                or payload.get("owner_identity")
                or payload.get("created_by")
            )
            resource_id = str(
                payload.get("resource_id")
                or payload.get("id")
                or payload.get("object_id")
                or ""
            ).strip()
            resource_type = str(
                payload.get("resource_type")
                or payload.get("type")
                or payload.get("kind")
                or ""
            ).strip()
            tenant = str(
                payload.get("tenant")
                or payload.get("tenant_id")
                or payload.get("org")
                or payload.get("org_id")
                or ""
            ).strip()
            url = str(
                payload.get("url")
                or payload.get("endpoint")
                or payload.get("read_endpoint")
                or payload.get("path")
                or ""
            ).strip()
            delete_ep = str(
                payload.get("delete_endpoint")
                or payload.get("cleanup_endpoint")
                or payload.get("cleanup_handle")
                or payload.get("cleanup_url")
                or ""
            ).strip()
            cleanup_method = str(payload.get("cleanup_method") or "DELETE").strip().upper()
            explicit_created = payload.get("researcher_created")
            if explicit_created is False or payload.get("preexisting") is True:
                is_created = False
            elif any(
                bool(payload.get(k))
                for k in (
                    "researcher_created",
                    "fixture",
                    "is_fixture",
                    "created_by_researcher",
                    "needs_cleanup",
                    "created",
                )
            ):
                is_created = True
            elif delete_ep:
                is_created = True
            else:
                is_created = False
            cleanup_status = str(payload.get("cleanup_status") or "").strip().lower()
            is_cleaned = bool(
                payload.get("cleaned")
                or payload.get("deleted")
                or cleanup_status in {"deleted", "cleaned", "removed", "verified_deleted"}
            )
            upsert_resource(
                resource_id=resource_id,
                resource_type=resource_type,
                owner=owner,
                tenant=tenant,
                url=url,
                method=str(payload.get("method") or "").strip(),
                mutating_endpoints=payload.get("mutating_endpoints"),
                delete_endpoint=delete_ep,
                cleanup_method=cleanup_method,
                researcher_created=is_created,
                cleaned=is_cleaned,
                cleanup_status=("deleted" if is_cleaned and not cleanup_status else cleanup_status),
                evidence_sha256=str(payload.get("evidence_sha256") or "").strip(),
            )

        elif etype in {"hunt.resource_cleaned", "hunt.resource_deleted", "hunt.fixture_cleaned"}:
            res_id = str(payload.get("resource_id") or payload.get("id") or "").strip()
            owner = normalize_actor(payload.get("owner") or payload.get("identity") or "")
            url = str(payload.get("url") or payload.get("endpoint") or "").strip()
            delete_ep = str(payload.get("delete_endpoint") or payload.get("cleanup_handle") or "").strip()
            matched = find_matching_resource(
                resource_id=res_id,
                owner=owner,
                url=url,
                delete_endpoint=delete_ep,
            )
            if matched is not None:
                matched.cleaned = True
                matched.cleanup_status = str(payload.get("cleanup_status") or "deleted")

        elif etype == "identity.request":
            actor = normalize_actor(payload.get("identity"))
            if not actor:
                continue
            ensure_state(actor).call_count += 1
            record_http_observation(
                identity_name=actor,
                method="GET",
                request_url="",
                final_url=str(payload.get("url") or ""),
                status=payload.get("status"),
                evidence_sha256=str(payload.get("evidence_sha256") or ""),
                from_identity_request=True,
            )

        elif etype == "hunt.tool_call":
            tool = str(payload.get("tool") or "")
            args = payload.get("arguments")
            call_key = (tool, str(payload.get("intent_id") or ""), str(payload.get("role") or ""))
            call_id_str = str(payload.get("call_id") or "")
            call_obj: dict[str, Any] = {
                "tool": tool,
                "arguments": dict(args) if isinstance(args, Mapping) else {},
                "call_id": call_id_str,
                "key": call_key,
            }
            if call_id_str:
                pending_by_call_id[call_id_str] = call_obj
            pending_by_key.setdefault(call_key, []).append(call_obj)

        elif etype == "hunt.tool_result":
            tool = str(payload.get("tool") or "")
            call_id = str(payload.get("call_id") or "")
            key = (tool, str(payload.get("intent_id") or ""), str(payload.get("role") or ""))
            matched_call: dict[str, Any] | None = (
                pending_by_call_id.pop(call_id, None) if call_id else None
            )
            if matched_call is not None:
                queue = pending_by_key.get(matched_call["key"]) or []
                if matched_call in queue:
                    queue.remove(matched_call)
                resolved_call: dict[str, Any] = matched_call
            else:
                queue = pending_by_key.get(key) or []
                resolved_call = queue.pop(0) if queue else {}
            raw_args = resolved_call.get("arguments")
            arguments: Mapping[str, Any] = raw_args if isinstance(raw_args, Mapping) else {}
            result = payload.get("result")
            if not isinstance(result, Mapping):
                continue
            if tool in {"http_request", "http_burst", "browser"}:
                if tool == "browser" and str(arguments.get("action") or "") == "set_identity":
                    actor = normalize_actor(arguments.get("identity") or result.get("identity"))
                    if actor:
                        ensure_state(actor)
                    continue
                actor = str(arguments.get("identity") or result.get("identity") or "")
                record_http_observation(
                    identity_name=actor,
                    method=str(arguments.get("method") or "GET"),
                    request_url=str(arguments.get("url") or ""),
                    final_url=str(result.get("url") or arguments.get("url") or ""),
                    status=result.get("status"),
                    headers=result.get("headers"),
                    body=result.get("body"),
                    evidence_sha256=str(result.get("evidence_sha256") or ""),
                    error=str(result.get("error") or ""),
                )
            elif tool in {"auth_diff", "identity_diff"}:
                req_method = str(result.get("method") or arguments.get("method") or "GET")
                req_url = str(result.get("url") or arguments.get("url") or "")
                for item in result.get("responses") or []:
                    if not isinstance(item, Mapping):
                        continue
                    actor = str(item.get("identity") or "")
                    for step in item.get("setup") or []:
                        if isinstance(step, Mapping):
                            record_http_observation(
                                identity_name=actor,
                                method="POST",
                                request_url=req_url,
                                final_url=req_url,
                                status=step.get("status"),
                                evidence_sha256=str(step.get("evidence_sha256") or ""),
                                error=str(step.get("error") or ""),
                                from_diff_replay=True,
                            )
                    record_http_observation(
                        identity_name=actor,
                        method=req_method,
                        request_url=req_url,
                        final_url=req_url,
                        status=item.get("status"),
                        evidence_sha256=str(item.get("evidence_sha256") or ""),
                        error=str(item.get("error") or ""),
                        from_diff_replay=True,
                    )

        elif etype == "identity.diff":
            req_method = str(payload.get("method") or "GET")
            req_url = str(payload.get("url") or "")
            for item in payload.get("responses") or []:
                if not isinstance(item, Mapping):
                    continue
                actor = str(item.get("identity") or "")
                for step in item.get("setup") or []:
                    if isinstance(step, Mapping):
                        record_http_observation(
                            identity_name=actor,
                            method="POST",
                            request_url=req_url,
                            final_url=req_url,
                            status=step.get("status"),
                            evidence_sha256=str(step.get("evidence_sha256") or ""),
                            error=str(step.get("error") or ""),
                            from_diff_replay=True,
                        )
                record_http_observation(
                    identity_name=actor,
                    method=req_method,
                    request_url=req_url,
                    final_url=req_url,
                    status=item.get("status"),
                    evidence_sha256=str(item.get("evidence_sha256") or ""),
                    error=str(item.get("error") or ""),
                    from_diff_replay=True,
                )

        elif etype == "hunt.fact":
            conditions = payload.get("conditions")
            cond_map: Mapping[str, Any] = conditions if isinstance(conditions, Mapping) else {}
            actor = normalize_actor(
                payload.get("identity")
                or payload.get("actor")
                or cond_map.get("identity")
                or cond_map.get("actor")
            )
            tenant = str(
                payload.get("tenant")
                or payload.get("tenant_id")
                or payload.get("org")
                or payload.get("org_id")
                or cond_map.get("tenant")
                or cond_map.get("tenant_id")
                or cond_map.get("org")
                or cond_map.get("org_id")
                or ""
            ).strip()
            role = str(
                payload.get("role")
                or cond_map.get("role")
                or cond_map.get("privilege")
                or ""
            ).strip()
            actor_id = str(
                payload.get("actor_id")
                or payload.get("user_id")
                or cond_map.get("actor_id")
                or cond_map.get("user_id")
                or ""
            ).strip()
            csrf_hint = cond_map.get("csrf_header") or cond_map.get("anti_csrf") or payload.get("csrf_header")
            ev_sha = str(payload.get("evidence_sha256") or "").strip()
            verdict = str(payload.get("verdict") or "").strip().lower()
            status_val = payload.get("status")
            status_int = status_val if isinstance(status_val, int) else None
            endpoint = str(payload.get("endpoint") or cond_map.get("endpoint") or "").strip()

            if actor:
                state = ensure_state(actor)
                if tenant:
                    state.tenant = tenant
                if role:
                    state.role = role
                if actor_id:
                    state.actor_id = actor_id
                if csrf_hint:
                    _merge_unique(state.csrf_headers, csrf_hint)
                already_observed = bool(ev_sha and ev_sha in seen_http_evidence)
                if not already_observed:
                    if status_int == 401 or verdict in {"stale", "expired", "login_redirect", "unauthenticated"}:
                        if had_success.get(actor):
                            state.stale = True
                            state.verified = False
                            state.stale_reason = verdict or "http_401"
                        if status_int is not None:
                            state.last_status = status_int
                    elif (
                        status_int is not None
                        and 200 <= status_int < 300
                        and str(payload.get("confidence") or "observed").lower() == "observed"
                        and verdict not in {"blocked", "denied"}
                        and not _is_login_redirect("", endpoint, status_int, None)
                    ):
                        had_success[actor] = True
                        state.verified = True
                        state.stale = False
                        state.stale_reason = ""
                        state.last_status = status_int
                        if endpoint:
                            state.last_endpoint = _sanitize_url(endpoint)
                        if ev_sha:
                            state.evidence_sha256 = ev_sha

            res_id = str(payload.get("resource_id") or cond_map.get("resource_id") or "").strip()
            del_ep = str(
                payload.get("delete_endpoint")
                or cond_map.get("delete_endpoint")
                or cond_map.get("cleanup_handle")
                or ""
            ).strip()
            if res_id or (del_ep and actor):
                res_type = str(payload.get("resource_type") or cond_map.get("resource_type") or "").strip()
                res_cleaned = verdict in {"deleted", "cleaned"} or str(cond_map.get("cleanup_status") or "").lower() in {"deleted", "cleaned"}
                upsert_resource(
                    resource_id=res_id,
                    resource_type=res_type,
                    owner=actor,
                    tenant=tenant,
                    url=endpoint,
                    delete_endpoint=del_ep,
                    researcher_created=bool(payload.get("researcher_created") or cond_map.get("researcher_created") or del_ep),
                    cleaned=res_cleaned,
                    cleanup_status="deleted" if res_cleaned else "",
                    evidence_sha256=ev_sha,
                )

    verified_identities = sorted(
        name for name, st in states.items() if st.verified and not st.stale
    )
    stale_identities = sorted(
        name for name, st in states.items() if st.stale
    )
    configured_identities = sorted(
        name for name, st in states.items() if st.configured
    )
    owned_list = sorted(resources.values(), key=lambda r: r.key)
    tenants = sorted({
        t for t in (
            *(st.tenant for st in states.values()),
            *(res.tenant for res in owned_list),
        ) if t
    })
    roles = sorted({st.role for st in states.values() if st.role})

    distinct_live_tenants = sorted({
        st.tenant for name, st in states.items()
        if st.verified and not st.stale and st.tenant
    })
    distinct_live_roles = sorted({
        st.role for name, st in states.items()
        if st.verified and not st.stale and st.role
    })
    has_rich_isolation_context = (
        len(owned_list) >= 1
        or len(distinct_live_tenants) >= 2
        or len(distinct_live_roles) >= 2
    )

    if len(verified_identities) == 0:
        access_mode: AccessMode = "UNAUTH"
    elif len(verified_identities) >= 2 and has_rich_isolation_context:
        access_mode = "RICH"
    else:
        access_mode = "PARTIAL"

    authz_ready = access_mode == "RICH"

    missing_preconditions: list[str] = []
    if stale_identities:
        missing_preconditions.append(
            "re-verify stale identity session(s): " + ", ".join(stale_identities)
        )
    unverified_configured = [
        name for name in configured_identities
        if name not in verified_identities and name not in stale_identities
    ]
    if len(verified_identities) == 0:
        if unverified_configured:
            missing_preconditions.append(
                "verify configured identities with a read-only authenticated check: "
                + ", ".join(unverified_configured)
            )
        else:
            missing_preconditions.append(
                "verify at least 2 distinct authenticated identities (currently 0 live)"
            )
    elif len(verified_identities) == 1:
        if unverified_configured:
            missing_preconditions.append(
                "verify a second identity (unverified configured: "
                + ", ".join(unverified_configured) + ")"
            )
        else:
            missing_preconditions.append(
                "verify a second distinct authenticated identity (currently 1 live)"
            )
    if not has_rich_isolation_context:
        missing_preconditions.append(
            "record at least 1 owned test resource (hunt.resource_owned) or distinct tenant/role metadata"
        )

    uncleaned_fixtures: list[dict[str, Any]] = []
    for res in owned_list:
        if res.researcher_created and not res.cleaned:
            item = res.to_dict()
            uncleaned_fixtures.append({
                "key": item["key"],
                "resource_id": item["resource_id"],
                "resource_type": item["resource_type"],
                "owner": item["owner"],
                "tenant": item["tenant"],
                "url": item["url"],
                "delete_endpoint": item["delete_endpoint"],
                "cleanup_method": item["cleanup_method"],
                "cleanup_status": item["cleanup_status"],
            })

    edges: list[dict[str, Any]] = []
    for name, st in sorted(states.items()):
        if st.tenant:
            edges.append({
                "source": f"identity:{name}",
                "relation": "member_of",
                "target": f"tenant:{st.tenant}",
            })
        if st.role:
            edges.append({
                "source": f"identity:{name}",
                "relation": "has_role",
                "target": f"role:{st.role}",
            })
    for res in owned_list:
        if res.owner:
            edges.append({
                "source": f"identity:{res.owner}",
                "relation": "owns",
                "target": f"resource:{res.key}",
            })
        if res.tenant:
            edges.append({
                "source": f"resource:{res.key}",
                "relation": "belongs_to_tenant",
                "target": f"tenant:{res.tenant}",
            })
        if res.delete_endpoint:
            edges.append({
                "source": f"resource:{res.key}",
                "relation": "cleanup_handle",
                "target": f"endpoint:{res.delete_endpoint}",
            })

    counts = {
        "identities": len(states),
        "configured": len(configured_identities),
        "verified": len(verified_identities),
        "stale": len(stale_identities),
        "tenants": len(tenants),
        "roles": len(roles),
        "owned_resources": len(owned_list),
        "uncleaned_fixtures": len(uncleaned_fixtures),
    }

    snapshot = AccessGraphSnapshot(
        run_id=selected_run,
        access_mode=access_mode,
        authz_ready=authz_ready,
        verified_identities=verified_identities,
        stale_identities=stale_identities,
        configured_identities=configured_identities,
        identities=states,
        tenants=tenants,
        roles=roles,
        owned_resources=owned_list,
        uncleaned_fixtures=uncleaned_fixtures,
        missing_preconditions=missing_preconditions,
        edges=edges,
        counts=counts,
    )
    return _scrub_snapshot(snapshot, extra_secrets)


def _scrub_snapshot(
    snapshot: AccessGraphSnapshot,
    extra_secrets: tuple[str, ...],
) -> AccessGraphSnapshot:
    snapshot.run_id = _scrub_string(snapshot.run_id, extra_secrets)
    for st in snapshot.identities.values():
        st.actor_id = _scrub_string(st.actor_id, extra_secrets)
        st.tenant = _scrub_string(st.tenant, extra_secrets)
        st.role = _scrub_string(st.role, extra_secrets)
        st.last_endpoint = _scrub_string(st.last_endpoint, extra_secrets)
        st.stale_reason = _scrub_string(st.stale_reason, extra_secrets)
    for res in snapshot.owned_resources:
        res.resource_id = _scrub_string(res.resource_id, extra_secrets)
        res.resource_type = _scrub_string(res.resource_type, extra_secrets)
        res.tenant = _scrub_string(res.tenant, extra_secrets)
        res.url = _scrub_string(res.url, extra_secrets)
        res.delete_endpoint = _scrub_string(res.delete_endpoint, extra_secrets)
        res.mutating_endpoints = [
            _scrub_string(ep, extra_secrets) for ep in res.mutating_endpoints
        ]
    snapshot.uncleaned_fixtures = _scrub_value(snapshot.uncleaned_fixtures, extra_secrets)
    snapshot.missing_preconditions = _scrub_value(snapshot.missing_preconditions, extra_secrets)
    snapshot.edges = _scrub_value(snapshot.edges, extra_secrets)
    snapshot.tenants = _scrub_value(snapshot.tenants, extra_secrets)
    snapshot.roles = _scrub_value(snapshot.roles, extra_secrets)
    return snapshot


def build_access_graph(
    store: Any,
    run_id: str | None = None,
    *,
    identities: Any = None,
    events: list[Any] | None = None,
) -> dict[str, Any]:
    """Reconstruct the secret-redacted Access-Mode & Resource Ownership Graph."""
    extra_secrets = _collect_identity_secrets(identities)
    snapshot = project_access_graph(
        store,
        run_id,
        identities=identities,
        events=events,
    )
    return _scrub_value(snapshot.to_dict(), extra_secrets)


def check_authz_intent_precondition(
    snapshot: Mapping[str, Any],
    intent_title: str,
    instruction: str,
) -> dict[str, Any]:
    """Deterministic WP-1 rule evaluator for horizontal / multi-tenant intents."""
    blob = f"{intent_title or ''} {instruction or ''}".strip()
    targets_authz = bool(_WP1_AUTHZ_INTENT_RE.search(blob))
    access_mode = str(snapshot.get("access_mode") or "UNAUTH").upper()
    authz_ready = bool(snapshot.get("authz_ready", access_mode == "RICH"))
    stale = [str(item) for item in (snapshot.get("stale_identities") or []) if item]
    verified = [str(item) for item in (snapshot.get("verified_identities") or []) if item]
    missing = [str(item) for item in (snapshot.get("missing_preconditions") or []) if item]

    if not targets_authz:
        return redact_value({
            "ready": True,
            "rule_id": "WP-1",
            "requires_rich": False,
            "access_mode": access_mode,
            "advisory": "",
            "recommended_first_step": "",
            "missing_preconditions": missing,
        })

    if access_mode == "RICH" and authz_ready:
        return redact_value({
            "ready": True,
            "rule_id": "WP-1",
            "requires_rich": True,
            "access_mode": access_mode,
            "advisory": "",
            "recommended_first_step": "",
            "missing_preconditions": [],
        })

    if stale:
        recommended = (
            f"Re-verify stale identity session(s) ({', '.join(stale)}) with a "
            "read-only self-profile request before comparing cross-user access."
        )
    elif access_mode == "UNAUTH":
        recommended = (
            "Verify >= 2 distinct identities (live 2xx self-profile receipt) and "
            "record >= 1 researcher-owned test resource (hunt.resource_owned) "
            "to reach access_mode=RICH before probing horizontal IDOR/BOLA."
        )
    elif len(verified) >= 2:
        recommended = (
            "Create/record at least 1 researcher-owned test resource "
            "(hunt.resource_owned) or distinct tenant/role metadata to reach "
            "access_mode=RICH before horizontal IDOR/BOLA testing."
        )
    else:
        recommended = (
            "Verify a second distinct identity and record an owned test resource "
            "to reach access_mode=RICH before running horizontal IDOR/BOLA checks."
        )

    advisory = (
        f"WP-1 advisory: intent targets horizontal/multi-tenant authorization "
        f"while access_mode={access_mode} (verified={len(verified)}, "
        f"stale={len(stale)}). {recommended}"
    )
    return redact_value({
        "ready": False,
        "rule_id": "WP-1",
        "requires_rich": True,
        "access_mode": access_mode,
        "advisory": advisory,
        "recommended_first_step": recommended,
        "missing_preconditions": missing,
    })


def format_access_graph_summary(
    snapshot: Mapping[str, Any],
    *,
    max_chars: int = 800,
) -> str:
    """Render a compact, bounded Access Graph summary for planner snapshots."""
    cap = max(0, int(max_chars))
    if cap == 0:
        return ""
    clean = redact_value(dict(snapshot))
    mode = str(clean.get("access_mode") or "UNAUTH")
    authz_ready = bool(clean.get("authz_ready"))
    verified = [str(x) for x in (clean.get("verified_identities") or [])]
    stale = [str(x) for x in (clean.get("stale_identities") or [])]
    tenants = [str(x) for x in (clean.get("tenants") or [])]
    roles = [str(x) for x in (clean.get("roles") or [])]
    owned = list(clean.get("owned_resources") or [])
    uncleaned = list(clean.get("uncleaned_fixtures") or [])
    missing = [str(x) for x in (clean.get("missing_preconditions") or [])]

    lines = [
        f"access_mode={mode} authz_ready={str(authz_ready).lower()} "
        f"verified=[{','.join(verified[:6]) or 'none'}] "
        f"stale=[{','.join(stale[:6]) or 'none'}]",
    ]
    detail_parts: list[str] = []
    if tenants:
        detail_parts.append(f"tenants=[{','.join(tenants[:5])}]")
    if roles:
        detail_parts.append(f"roles=[{','.join(roles[:5])}]")
    detail_parts.append(f"owned_resources={len(owned)}")
    detail_parts.append(f"uncleaned_fixtures={len(uncleaned)}")
    lines.append(" ".join(detail_parts))
    if owned:
        samples = [
            str(r.get("resource_id") or r.get("url") or r.get("key") or "")[:40]
            for r in owned[:3]
            if isinstance(r, Mapping)
        ]
        if samples:
            lines.append("resources: " + ", ".join(samples))
    if missing:
        lines.append("missing: " + "; ".join(missing[:2]))

    text = "\n".join(lines)
    while len(text) > cap and len(lines) > 1:
        lines.pop()
        text = "\n".join(lines)
    if len(text) > cap:
        if cap <= 3:
            return text[:cap]
        return text[: cap - 3] + "..."
    return text


def add_access_graph_parser(sub: argparse._SubParsersAction[Any]) -> None:
    """Register the ``lasr access-graph`` subcommand parser."""
    ag = sub.add_parser(
        "access-graph",
        help="project access_mode, verified/stale identities, and owned fixtures for a run",
    )
    ag.add_argument("--db", default="lasr.db", help="SQLite event database path")
    ag.add_argument("--run-id", default=None, help="run id (default: latest hunt run)")
    ag.add_argument("--identities", default=None,
                    help="optional operator identities JSON path (metadata only)")
    ag.add_argument("--max-chars", type=int, default=800,
                    help="maximum characters for compact text summary")
    ag.add_argument("--json", action="store_true",
                    help="emit the full access graph snapshot as JSON")


def cmd_access_graph(args: argparse.Namespace) -> None:
    """Execute ``lasr access-graph`` against an EventStore."""
    identities: IdentityJar | None = None
    identities_path = getattr(args, "identities", None)
    if identities_path:
        try:
            identities = IdentityJar.load(identities_path)
        except (OSError, ValueError) as exc:
            print(f"lasr access-graph: {exc}", file=sys.stderr)
            raise SystemExit(2) from exc
    store = EventStore(args.db)
    try:
        snapshot = build_access_graph(
            store,
            getattr(args, "run_id", None),
            identities=identities,
        )
    except (OSError, ValueError) as exc:
        print(f"lasr access-graph: {exc}", file=sys.stderr)
        raise SystemExit(2) from exc
    finally:
        store.close()
        if identities is not None:
            identities.close()

    if getattr(args, "json", False):
        print(json.dumps(snapshot, indent=2, sort_keys=True))
        return

    run_label = snapshot.get("run_id") or "(none)"
    max_chars = int(getattr(args, "max_chars", 800) or 800)
    print(f"Access Graph: run={run_label}")
    print(format_access_graph_summary(snapshot, max_chars=max_chars))
    uncleaned = snapshot.get("uncleaned_fixtures") or []
    if uncleaned:
        print(f"Uncleaned fixtures ({len(uncleaned)}):")
        for item in uncleaned[:10]:
            rid = item.get("resource_id") or item.get("url") or item.get("key")
            print(f"  - {rid} owner={item.get('owner') or '-'} "
                  f"status={item.get('cleanup_status')} "
                  f"delete={item.get('delete_endpoint') or '-'}")
