from __future__ import annotations

import ipaddress
import json
import math
from dataclasses import dataclass
from datetime import date, datetime, time, timezone
from pathlib import Path
from urllib.parse import unquote, urlsplit


class ScopeViolation(PermissionError):
    pass


def _parse_datetime(value: str) -> datetime:
    if not isinstance(value, str) or not value:
        raise ValueError("authorization validity timestamps are required")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        try:
            parsed_date = date.fromisoformat(value)
            parsed = datetime.combine(parsed_date, time.min, tzinfo=timezone.utc)
        except ValueError as exc:
            raise ValueError(f"invalid authorization timestamp: {value}") from exc
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _decode_scoped_path(value: str) -> str:
    """Decode path escapes repeatedly before checking traversal and scope boundaries."""
    if not isinstance(value, str) or not value.startswith("/"):
        raise ValueError("scoped paths must be absolute")
    decoded = value
    for _ in range(5):
        expanded = unquote(decoded)
        if expanded == decoded:
            break
        decoded = expanded
    else:
        raise ValueError("path contains too many layers of percent encoding")
    if not decoded.startswith("/") or decoded.startswith("//") or "\\" in decoded:
        raise ValueError("path contains an invalid separator")
    if any(ord(char) < 32 or ord(char) == 127 for char in decoded):
        raise ValueError("path contains control characters")
    if "//" in decoded:
        raise ValueError("path contains ambiguous repeated separators")
    if any(segment in {".", ".."} for segment in decoded.split("/")):
        raise ValueError("dot segments are not permitted in scoped paths")
    return decoded


def _normalise_path_prefix(value: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError("path prefixes must be non-empty strings")
    if "?" in value or "#" in value:
        raise ValueError("path prefixes cannot contain a query or fragment")
    decoded = _decode_scoped_path(value)
    return decoded.rstrip("/") or "/"


def _normalise_loopback_origin(value: str) -> str:
    parsed = urlsplit(value)
    if parsed.scheme not in {"http", "https"} or parsed.username or parsed.password:
        raise ValueError("lab origins must be plain http(s) origins without userinfo")
    if parsed.path not in {"", "/"} or parsed.query or parsed.fragment:
        raise ValueError("lab origins must not contain paths, queries or fragments")
    if not parsed.hostname:
        raise ValueError("lab origin must include a host")
    try:
        address = ipaddress.ip_address(parsed.hostname)
    except ValueError as exc:
        raise ValueError("lab origin must use a literal loopback IP; DNS names are not allowed") from exc
    if not address.is_loopback:
        raise ValueError("only loopback IP addresses are allowed for local lab origins")
    try:
        port = parsed.port
        if port is None:
            port = 443 if parsed.scheme == "https" else 80
    except ValueError as exc:
        raise ValueError("invalid lab origin port") from exc
    if not 1 <= port <= 65535:
        raise ValueError("lab origin port must be between 1 and 65535")
    host = f"[{address.compressed}]" if address.version == 6 else address.compressed
    return f"{parsed.scheme}://{host}:{port}"


@dataclass(frozen=True)
class AuthorizationContext:
    engagement_id: str
    authorization_reference: str
    authorized_by: str
    authorization_statement: str
    environment: str
    valid_from: datetime
    valid_until: datetime
    allowed_repo_roots: tuple[Path, ...]
    allowed_lab_origins: tuple[str, ...]
    allowed_path_prefixes: tuple[str, ...]
    allowed_methods: tuple[str, ...]
    max_requests: int
    requests_per_second: float
    max_response_bytes: int

    @classmethod
    def load(cls, path: str | Path) -> "AuthorizationContext":
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        raw_schema = data.get("schema_version")
        if type(raw_schema) is not int or raw_schema != 1:
            raise ValueError("unsupported authorization scope schema")
        required = ("engagement_id", "authorization_reference", "authorized_by", "authorization_statement")
        if any(not str(data.get(key, "")).strip() for key in required):
            raise ValueError("authorization identity and statement fields are required")
        environment = str(data.get("environment", ""))
        if environment != "lab":
            raise ValueError("this prototype capability accepts only environment='lab'")
        raw_prefixes = data.get("allowed_path_prefixes")
        if not isinstance(raw_prefixes, list) or not raw_prefixes:
            raise ValueError("explicit allowed_path_prefixes are required as a non-empty list")
        valid_from = _parse_datetime(data.get("valid_from", ""))
        valid_until = _parse_datetime(data.get("valid_until", ""))
        if valid_until < valid_from:
            raise ValueError("authorization valid_until must not precede valid_from")
        raw_roots = data.get("allowed_repo_roots", [])
        raw_origins = data.get("allowed_lab_origins", [])
        raw_methods = data.get("allowed_methods", ["GET", "HEAD"])
        if not isinstance(raw_roots, list) or any(not isinstance(x, str) for x in raw_roots):
            raise ValueError("allowed_repo_roots must be a list of paths")
        if not isinstance(raw_origins, list) or any(not isinstance(x, str) for x in raw_origins):
            raise ValueError("allowed_lab_origins must be a list of origins")
        if not isinstance(raw_methods, list) or any(not isinstance(x, str) for x in raw_methods):
            raise ValueError("allowed_methods must be a list of method names")
        roots = []
        for raw in raw_roots:
            root = Path(raw).expanduser().resolve(strict=True)
            if not root.is_dir():
                raise ValueError(f"authorized repository root is not a directory: {raw}")
            roots.append(root)
        origins = tuple(sorted({_normalise_loopback_origin(x) for x in raw_origins}))
        prefixes = tuple(sorted({_normalise_path_prefix(x) for x in raw_prefixes}))
        methods = tuple(sorted({x.upper() for x in raw_methods}))
        if not set(methods).issubset({"GET", "HEAD"}):
            raise ValueError("local lab capability only permits GET and HEAD")
        raw_max_req = data.get("max_requests", 100)
        raw_rps = data.get("requests_per_second", 1.0)
        raw_max_resp = data.get("max_response_bytes", 256_000)
        if isinstance(raw_max_req, bool) or isinstance(raw_rps, bool) or isinstance(raw_max_resp, bool):
            raise ValueError("request limits must not be booleans")
        max_requests = int(raw_max_req)
        requests_per_second = float(raw_rps)
        max_response_bytes = int(raw_max_resp)
        if max_requests < 1 or not math.isfinite(requests_per_second) or requests_per_second <= 0 or max_response_bytes < 1:
            raise ValueError("request limits must be positive and finite")
        return cls(
            engagement_id=str(data["engagement_id"]),
            authorization_reference=str(data["authorization_reference"]),
            authorized_by=str(data["authorized_by"]),
            authorization_statement=str(data["authorization_statement"]),
            environment=environment,
            valid_from=valid_from,
            valid_until=valid_until,
            allowed_repo_roots=tuple(roots),
            allowed_lab_origins=origins,
            allowed_path_prefixes=prefixes,
            allowed_methods=methods,
            max_requests=max_requests,
            requests_per_second=requests_per_second,
            max_response_bytes=max_response_bytes,
        )


@dataclass(frozen=True)
class LabTarget:
    url: str
    scheme: str
    host: str
    port: int
    request_target: str


class ScopeEnforcer:
    """Deterministic authorization checks; the LLM cannot modify this policy."""

    def __init__(self, context: AuthorizationContext):
        self.context = context

    def assert_active(self, now: datetime | None = None) -> None:
        current = now or datetime.now(timezone.utc)
        if current.tzinfo is None:
            current = current.replace(tzinfo=timezone.utc)
        current = current.astimezone(timezone.utc)
        if current < self.context.valid_from or current > self.context.valid_until:
            raise ScopeViolation("authorization is outside its validity window")

    def authorize_repository(self, repository: str | Path, now: datetime | None = None) -> Path:
        self.assert_active(now)
        root = Path(repository).expanduser().resolve(strict=True)
        if not root.is_dir():
            raise ScopeViolation("source target must be a directory")
        if not any(root == allowed or root.is_relative_to(allowed) for allowed in self.context.allowed_repo_roots):
            raise ScopeViolation("repository is outside the explicitly authorized roots")
        return root

    def authorize_url(self, url: str, method: str = "GET", now: datetime | None = None) -> LabTarget:
        self.assert_active(now)
        method = method.upper()
        if method not in self.context.allowed_methods or method not in {"GET", "HEAD"}:
            raise ScopeViolation(f"HTTP method {method} is not permitted")
        if any(ord(char) < 32 or ord(char) == 127 or char == "\\" for char in url):
            raise ScopeViolation("URL contains control characters or backslashes")
        parsed = urlsplit(url)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            raise ScopeViolation("only absolute http(s) URLs are accepted")
        if parsed.username or parsed.password or parsed.fragment:
            raise ScopeViolation("userinfo and URL fragments are not accepted")
        try:
            address = ipaddress.ip_address(parsed.hostname)
            port = parsed.port
            if port is None:
                port = 443 if parsed.scheme == "https" else 80
        except ValueError as exc:
            raise ScopeViolation("target must use a literal loopback IP and valid port") from exc
        if not 1 <= port <= 65535:
            raise ScopeViolation("target port must be between 1 and 65535")
        if not address.is_loopback:
            raise ScopeViolation("only loopback destinations are permitted")
        host = address.compressed
        host_text = f"[{host}]" if address.version == 6 else address.compressed
        origin = f"{parsed.scheme}://{host_text}:{port}"
        if origin not in self.context.allowed_lab_origins:
            raise ScopeViolation("origin is not listed in the authorization scope")
        try:
            canonical_path = _decode_scoped_path(parsed.path or "/")
        except ValueError as exc:
            raise ScopeViolation(str(exc)) from exc
        allowed_path = any(
            prefix == "/" or canonical_path == prefix or canonical_path.startswith(prefix + "/")
            for prefix in self.context.allowed_path_prefixes
        )
        if not allowed_path:
            raise ScopeViolation("request path is outside the authorized path prefixes")
        request_target = parsed.path or "/"
        if parsed.query:
            request_target += "?" + parsed.query
        return LabTarget(url, parsed.scheme, host, port, request_target)
