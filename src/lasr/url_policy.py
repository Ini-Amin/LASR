"""Strict URL matching shared by every network-capable tool and the proxy.

Ambiguous URLs are rejected rather than guessed: userinfo, backslashes,
non-canonical IP literals, raw Unicode hosts, control characters, and
invalid ports. Path normalisations are exposed so callers can check every
form (raw, percent-decoded once/twice, dot-segment resolved).
"""
from __future__ import annotations

import ipaddress
import posixpath
import re
from dataclasses import dataclass
from urllib.parse import unquote, urlsplit


class AmbiguousURLError(ValueError):
    pass


@dataclass(frozen=True)
class StrictURL:
    url: str
    scheme: str
    host: str
    port: int | None
    path: str
    query: str
    normalized_paths: tuple[str, ...]


_IPV4ISH = re.compile(r"^(?:[0-9]+|0x[0-9a-fA-F]+)(?:\.(?:[0-9]+|0x[0-9a-fA-F]+))*$")


def _canonical_ip(host: str) -> str | None:
    """Return canonical IP string if host looks like an IP literal, else None."""
    if ":" in host:
        if "%" in host:
            raise AmbiguousURLError("IPv6 zone identifier is not accepted")
        try:
            parsed_v6 = ipaddress.IPv6Address(host)
        except ValueError as exc:
            raise AmbiguousURLError(f"invalid IPv6 literal: {host}") from exc
        canonical = str(parsed_v6)
        if host.lower() != canonical:
            raise AmbiguousURLError(f"non-canonical IPv6 literal: {host}")
        return canonical
    if _IPV4ISH.match(host):
        try:
            parsed_v4 = ipaddress.IPv4Address(host)
        except ValueError as exc:
            raise AmbiguousURLError(f"non-canonical IPv4 literal: {host}") from exc
        canonical = str(parsed_v4)
        if host != canonical:
            raise AmbiguousURLError(f"non-canonical IPv4 literal: {host}")
        return canonical
    return None


def _normalized_paths(path: str) -> tuple[str, ...]:
    raw = path or "/"
    once = unquote(raw)
    twice = unquote(once)
    forms = {raw, once, twice}
    for value in (raw, once, twice):
        forms.add(posixpath.normpath(value if value.startswith("/") else "/" + value))
        forms.add(re.sub(r"/{2,}", "/", value))
    return tuple(sorted(forms))


def parse_strict_url(url: str) -> StrictURL:
    if not isinstance(url, str) or not url.strip():
        raise AmbiguousURLError("URL is empty")
    if url != url.strip() or any(ord(c) < 32 or ord(c) == 127 for c in url):
        raise AmbiguousURLError("URL contains whitespace or control characters")
    if any(c.isspace() for c in url):
        raise AmbiguousURLError("URL contains raw whitespace")
    if "\\" in url:
        raise AmbiguousURLError("URL contains a backslash")
    try:
        parsed = urlsplit(url)
    except ValueError as exc:
        raise AmbiguousURLError(f"URL cannot be parsed: {exc}") from exc
    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https"}:
        raise AmbiguousURLError("only absolute http(s) URLs are accepted")
    if not parsed.netloc:
        raise AmbiguousURLError("URL has no authority")
    if "@" in parsed.netloc:
        raise AmbiguousURLError("URL userinfo is not accepted")
    if any(ord(c) > 127 for c in parsed.netloc):
        raise AmbiguousURLError("raw Unicode host is not accepted; use punycode")
    if "%" in parsed.netloc:
        raise AmbiguousURLError("percent-encoded host is not accepted")
    try:
        port = parsed.port
    except ValueError as exc:
        raise AmbiguousURLError(f"invalid port: {exc}") from exc
    host = parsed.hostname or ""
    if not host:
        raise AmbiguousURLError("URL has no host")
    if host.endswith("."):
        raise AmbiguousURLError("trailing dot in host is ambiguous")
    host = host.lower()
    if ":" in host:
        canonical = _canonical_ip(host)
        assert canonical is not None
        host = canonical
    else:
        _canonical_ip(host)
        if any(not label for label in host.split(".")):
            raise AmbiguousURLError("empty host label")
        if len(host) > 253:
            raise AmbiguousURLError("host is too long")
    if parsed.path and not parsed.path.startswith("/"):
        raise AmbiguousURLError("path must start with /")
    return StrictURL(
        url=url, scheme=scheme, host=host, port=port,
        path=parsed.path or "/", query=parsed.query,
        normalized_paths=_normalized_paths(parsed.path or "/"),
    )


def strict_url_allowed(scope: object, url: str) -> tuple[bool, str, StrictURL | None]:
    """Check a URL against a HuntScope-like object with strict parsing."""
    try:
        parsed = parse_strict_url(url)
    except AmbiguousURLError as exc:
        return False, f"ambiguous_url: {exc}", None
    allows = getattr(scope, "allows", None)
    if not callable(allows) or not allows(parsed.host):
        return False, "out_of_scope", parsed
    return True, "", parsed
