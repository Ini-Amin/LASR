"""Optional TLS fingerprint impersonation through curl_cffi.

The core runtime stays stdlib-only. When ``curl_cffi`` is installed (the
``fingerprint`` extra) ``http_request`` can opt into a browser TLS/HTTP2
fingerprint profile via ``tls_impersonate``. The profile controls the TLS
ClientHello and default browser headers; the operator identification header
is always added by the caller. ``curl_cffi`` is imported lazily so importing
LASR never requires it.

Advisory WAF candidate ordering is LASR's own deterministic ranked-hypothesis
order. Candidate order is a hint, not proof that a profile passes a challenge.
"""
from __future__ import annotations

import importlib.util
import os
import re
from typing import Any, Callable, Mapping, cast
from urllib.parse import urljoin, urlsplit

DEFAULT_PROFILES = (
    "chrome", "chrome_android", "firefox", "safari", "safari_ios", "edge",
)
_PROFILE_RE = re.compile(r"^[a-z0-9_]{2,40}$")
_DEFAULT_CANDIDATES = ("chrome", "firefox", "safari")
_WAF_CANDIDATES: dict[str, tuple[str, ...]] = {
    "akamai": ("safari", "safari_ios", "firefox", "chrome"),
    "cloudflare": ("chrome", "firefox", "safari"),
    "aws": ("chrome", "firefox", "safari"),
    "imperva": ("chrome", "firefox", "safari"),
    "datadome": ("chrome", "safari", "firefox"),
    "f5_bigip": ("chrome", "firefox"),
    "azure_front_door": ("chrome", "firefox", "safari"),
}
MAX_REDIRECTS = 5
REDIRECT_STATUSES = {301, 302, 303, 307, 308}
SENSITIVE_REDIRECT_HEADERS = frozenset({
    "authorization", "proxy-authorization", "cookie", "set-cookie",
    "x-api-key", "api-key", "x-auth-token", "x-access-token",
    "x-session-token", "x-csrf-token", "x-xsrf-token",
})
_REDIRECT_SENSITIVE_MARKERS = (
    "token", "secret", "password", "passwd", "credential", "api-key",
    "apikey", "session", "cookie", "auth",
)


def is_sensitive_redirect_header(name: str) -> bool:
    lowered = str(name or "").lower()
    if lowered in SENSITIVE_REDIRECT_HEADERS:
        return True
    return any(marker in lowered for marker in _REDIRECT_SENSITIVE_MARKERS)


class TransportError(RuntimeError):
    """Network failure in the optional curl_cffi transport."""

class NetworkBlockedTransportError(TransportError):
    """The network guard refused a destination hop before connecting."""

    def __init__(self, reason: str, *, host: str = "", url: str = ""):
        self.reason = reason
        self.host = host
        self.url = url
        super().__init__(f"network guard blocked destination: {reason}")


def is_available() -> bool:
    """True when curl_cffi can be imported in this environment."""
    try:
        return importlib.util.find_spec("curl_cffi") is not None
    except (ImportError, ValueError):
        return False


def supported_profiles() -> tuple[str, ...]:
    """Static aliases plus fingerprints exposed by the installed curl_cffi."""
    profiles = list(DEFAULT_PROFILES)
    if is_available():
        try:
            from typing import get_args
            from curl_cffi.requests.impersonate import BrowserTypeLiteral
            for item in get_args(BrowserTypeLiteral):
                if isinstance(item, str) and item not in profiles:
                    profiles.append(item)
        except Exception:  # pragma: no cover - version-specific import shape
            pass
    return tuple(profiles)


def normalize_impersonate(value: Any) -> str | None:
    """Validate and normalise one impersonation profile name."""
    if value is None:
        return None
    if not isinstance(value, str):
        raise ValueError("tls_impersonate must be a string profile name")
    profile = value.strip().lower()
    if not profile:
        return None
    if not _PROFILE_RE.match(profile):
        raise ValueError("tls_impersonate must use letters, digits and '_'")
    if profile not in supported_profiles():
        raise ValueError(
            f"unknown tls_impersonate profile {profile!r}; "
            f"supported: {', '.join(supported_profiles()[:12])}")
    return profile


def impersonate_for_user_agent(user_agent: Any) -> str | None:
    """Map a browser User-Agent string to a curl_cffi impersonation profile.

    Used to keep non-browser replay on the same TLS/browser identity as
    the originating browser session (IP + UA + TLS consistency).
    Returns None when the UA family is unknown or the profile is not
    supported by the installed curl_cffi build.
    """
    text = str(user_agent or "")
    candidate: str | None = None
    if "Firefox/" in text:
        candidate = "firefox"
    elif "CriOS/" in text or "Chrome/" in text:
        candidate = "chrome"
    elif "Safari/" in text and "Version/" in text:
        candidate = "safari"
    if candidate is None:
        return None
    try:
        return normalize_impersonate(candidate)
    except ValueError:
        return None


def browser_engine_tls(user_agent: Any) -> tuple[str | None, bool]:
    """TLS profile for requests replayed from a Camoufox browser session.

    Camoufox's TLS stack is Firefox/NSS regardless of any User-Agent
    override, so session replay must use the firefox impersonation
    profile to stay consistent with the browser that minted it. The
    second return value flags a UA/engine mismatch (e.g. a Chrome UA
    string served by the Firefox engine) so callers can surface it.
    """
    ua_family = impersonate_for_user_agent(user_agent)
    mismatch = ua_family is not None and ua_family != "firefox"
    try:
        tls = normalize_impersonate("firefox")
    except ValueError:
        tls = None
    return tls, mismatch


def impersonate_candidates(vendor: Any) -> list[str]:
    """Ordered advisory profiles for a WAF vendor; never proof of passing."""
    name = str(vendor or "").strip().lower()
    return list(_WAF_CANDIDATES.get(name, _DEFAULT_CANDIDATES))


def _merge_header_items(items: Any) -> dict[str, str]:
    merged: dict[str, str] = {}
    seen: dict[str, str] = {}
    for key, value in items:
        name = str(key)
        lowered = name.lower()
        if lowered in seen:
            merged[seen[lowered]] = f"{merged[seen[lowered]]}, {value}"
        else:
            seen[lowered] = name
            merged[name] = str(value)
    return merged


def _read_bounded(response: Any, max_bytes: int) -> tuple[bytes, bool]:
    parts: list[bytes] = []
    total = 0
    for chunk in response.iter_content():
        if not chunk:
            continue
        parts.append(chunk)
        total += len(chunk)
        if total > max_bytes:
            break
    raw = b"".join(parts)
    return raw[:max_bytes], len(raw) > max_bytes


def _pinned_curl_options(host: str, port: int, addresses: list[str],
                         curl_option: Any) -> dict[Any, Any]:
    # libcurl aborts the whole connect (curl (7) after 0 ms) when the
    # RESOLVE list contains an IPv6 literal, even alongside valid IPv4
    # entries - every AAAA-publishing host (e.g. all Cloudflare-fronted
    # Hivelocity hosts) then failed tls_impersonate connects outright.
    # Pin IPv4 addresses when present; fall back to bare IPv6 entries
    # only for IPv6-only hosts.
    ipv4 = [a for a in addresses if ":" not in a]
    chosen = ipv4 or list(addresses)
    entries = [f"{host}:{port}:{address}" for address in chosen]
    if not entries:
        return {}
    return {curl_option: entries}

class _HeaderListAdapter:
    def __init__(self, items: list[tuple[str, str]]) -> None:
        self._items = list(items)

    def multi_items(self) -> list[tuple[str, str]]:
        return list(self._items)

    def items(self) -> list[tuple[str, str]]:
        return list(self._items)


class _ChunkedResponseAdapter:
    """Minimal response surface used by send_curl_cffi's caller loop."""

    def __init__(self, status_code: int,
                 items: list[tuple[str, str]], body: bytes) -> None:
        self.status_code = status_code
        self.headers = _HeaderListAdapter(items)
        self._body = body

    def iter_content(self, chunk_size: int = 8192) -> Any:
        yield self._body

    def close(self) -> None:
        return None


def _curl_chunked_request(
    *, method: str, url: str, headers: Mapping[str, str],
    payload: bytes, profile: str, proxy_url: str | None,
    verify: str | None, resolve_entries: list[str], timeout: float,
) -> _ChunkedResponseAdapter:
    """One low-level libcurl request with chunked transfer framing.

    curl_cffi's Session rejects iterator bodies, so chunked upload is
    done through the Curl handle directly: POSTFIELDSIZE_LARGE=-1 plus
    a READFUNCTION makes libcurl stream the body chunked. Redirects
    are NOT followed here (the caller loop handles them hop by hop).
    """
    from curl_cffi import Curl, CurlInfo, CurlOpt

    curl = Curl()
    remaining = [payload]

    def _read_cb(*_args: Any) -> bytes:
        if not remaining:
            return b""
        return remaining.pop(0)

    resp_parts: list[bytes] = []
    header_lines: list[bytes] = []

    def _write_cb(data: Any, *_args: Any) -> int:
        chunk = bytes(data)
        resp_parts.append(chunk)
        return len(chunk)

    def _header_cb(data: Any, *_args: Any) -> int:
        header_lines.append(bytes(data))
        return len(data)

    try:
        curl.impersonate(profile)
        curl.setopt(CurlOpt.URL, url.encode("utf-8"))
        curl.setopt(CurlOpt.CUSTOMREQUEST, method.encode("utf-8"))
        header_list = [
            f"{k}: {v}".encode("latin-1", "replace")
            for k, v in headers.items()
            if str(k).lower() not in {"content-length", "transfer-encoding"}
        ]
        header_list.append(b"Transfer-Encoding: chunked")
        curl.setopt(CurlOpt.HTTPHEADER, header_list)
        curl.setopt(CurlOpt.POST, 1)
        curl.setopt(CurlOpt.POSTFIELDSIZE_LARGE, -1)
        curl.setopt(CurlOpt.READFUNCTION, _read_cb)
        curl.setopt(CurlOpt.WRITEFUNCTION, _write_cb)
        curl.setopt(CurlOpt.HEADERFUNCTION, _header_cb)
        curl.setopt(CurlOpt.TIMEOUT_MS, max(1, int(timeout * 1000)))
        if resolve_entries:
            curl.setopt(CurlOpt.RESOLVE,
                        [e.encode("utf-8") for e in resolve_entries])
        if proxy_url:
            curl.setopt(CurlOpt.PROXY, proxy_url.encode("utf-8"))
        if verify:
            curl.setopt(CurlOpt.CAINFO, verify.encode("utf-8"))
        curl.perform()
        raw_status: Any = curl.getinfo(CurlInfo.RESPONSE_CODE)
        status = int(raw_status)
    finally:
        curl.close()
    # Last header block wins (1xx interim responses may precede it).
    block_start = 0
    for idx, line in enumerate(header_lines):
        if line.startswith(b"HTTP/"):
            block_start = idx
    items: list[tuple[str, str]] = []
    for line in header_lines[block_start + 1:]:
        text = line.decode("latin-1").strip()
        if not text or ":" not in text:
            continue
        key, _, value = text.partition(":")
        items.append((key.strip(), value.strip()))
    return _ChunkedResponseAdapter(status, items, b"".join(resp_parts))


def send_curl_cffi(*, method: str, url: str, headers: dict[str, str],
                   body: bytes | None, timeout: float, max_bytes: int,
                   follow_redirects: bool, profile: str,
                   proxy_url: str | None = None,
                   cookie_jar: Any = None,
                   host_allowed: Callable[[str], bool],
                   url_allowed: Callable[[str, str], bool] | None = None,
                   network_guard: Any = None,
                   scope: Any = None,
                   chunked: bool = False) -> dict[str, Any]:
    """Perform one request (following manual in-scope redirects only).

    Returns status, raw headers (duplicates joined), final URL, bounded body,
    truncated flag and ``blocked_redirect`` metadata when a redirect target
    was outside scope and therefore not followed. When a ``network_guard`` is
    supplied, every hop is resolved and validated by the guard and curl is
    pinned to the validated addresses via ``CurlOpt.RESOLVE`` so a second DNS
    lookup cannot rebind the destination.
    """
    try:
        import curl_cffi
        from curl_cffi import requests as curl_requests
    except Exception as exc:  # pragma: no cover - optional dependency
        raise TransportError(
            "curl_cffi is not installed; install the 'fingerprint' extra") from exc
    session: Any = curl_requests.Session()
    session.trust_env = False
    ca_bundle = (
        os.environ.get("CURL_CA_BUNDLE") or os.environ.get("SSL_CERT_FILE") or ""
    ).strip()
    if cookie_jar is not None:
        session.cookies.jar = cookie_jar
    current_method = method.upper()
    current_url = url
    payload = body
    current_headers = dict(headers)
    if chunked:
        # Force chunked transfer framing: no Content-Length, body as a
        # one-shot iterator so libcurl streams it chunked.
        current_headers = {
            k: v for k, v in current_headers.items()
            if str(k).lower() != "content-length"
        }
    redirected = 0
    blocked_redirect: dict[str, str] | None = None
    curl_option = getattr(curl_cffi, "CurlOpt", None)
    resolve_option = getattr(curl_option, "RESOLVE", None)
    try:
        while True:
            if network_guard is not None:
                parts = urlsplit(current_url)
                hop_host = (parts.hostname or "").lower().rstrip(".")
                try:
                    hop_port = parts.port or (
                        443 if parts.scheme == "https" else 80)
                except ValueError:
                    hop_port = 0
                allowed, reason, addresses = network_guard.resolve_checked(
                    hop_host, hop_port, scope=scope)
                if not allowed:
                    raise NetworkBlockedTransportError(
                        reason, host=hop_host, url=current_url)
                hop_resolve_entries: list[str] = []
                if resolve_option is not None and addresses:
                    _pin = _pinned_curl_options(
                        hop_host, hop_port, addresses, resolve_option)
                    hop_resolve_entries = list(_pin.get(resolve_option) or [])
                    options = dict(getattr(session, "curl_options", {}) or {})
                    options.update(_pin)
                    session.curl_options = options
            kwargs: dict[str, Any] = {
                "headers": current_headers,
                "timeout": timeout,
                "impersonate": profile,
                "allow_redirects": False,
                "stream": True,
            }
            if payload is not None and not chunked:
                kwargs["data"] = payload
            if proxy_url:
                kwargs["proxy"] = proxy_url
            if ca_bundle:
                kwargs["verify"] = ca_bundle
            try:
                if chunked and payload is not None:
                    response = _curl_chunked_request(
                        method=current_method, url=current_url,
                        headers=current_headers, payload=payload,
                        profile=profile, proxy_url=proxy_url or None,
                        verify=ca_bundle or None,
                        resolve_entries=hop_resolve_entries,
                        timeout=timeout)
                else:
                    response = session.request(
                        cast(Any, current_method), current_url, **kwargs)
            except Exception as exc:
                raise TransportError(str(exc)) from exc
            try:
                status = int(response.status_code)
                items = (response.headers.multi_items()
                         if hasattr(response.headers, "multi_items")
                         else response.headers.items())
                response_headers = _merge_header_items(items)
                location = ""
                for item in items:
                    if str(item[0]).lower() == "location":
                        location = str(item[1])
                        break
                if (follow_redirects and status in REDIRECT_STATUSES
                        and location and redirected < MAX_REDIRECTS):
                    next_url = urljoin(current_url, location)
                    next_parts = urlsplit(next_url)
                    next_scheme = (next_parts.scheme or "").lower()
                    next_host = (next_parts.hostname or "").lower()
                    next_method = current_method
                    if status == 303 or (
                            status in {301, 302} and current_method == "POST"):
                        if current_method != "HEAD":
                            next_method = "GET"
                    allowed_redirect = (
                        next_scheme in {"http", "https"}
                        and bool(next_host)
                        and (url_allowed(next_url, next_method)
                             if url_allowed is not None
                             else host_allowed(next_host))
                    )
                    if not allowed_redirect:
                        blocked_redirect = {"url": next_url, "host": next_host}
                        raw, truncated = _read_bounded(response, max_bytes)
                        return {
                            "status": status, "headers": response_headers,
                            "final_url": current_url, "body": raw,
                            "truncated": truncated,
                            "blocked_redirect": blocked_redirect,
                        }
                    # Browser-like method/body transitions on redirects.
                    if next_method != current_method:
                        current_method = next_method
                        payload = None
                    # Drop credentials whenever the redirect changes origin
                    # (host, port, or scheme), not only the hostname.
                    original_parts = urlsplit(url)
                    next_parts = urlsplit(next_url)
                    origin_changed = (
                        next_host != (original_parts.hostname or "").lower()
                        or next_parts.port != original_parts.port
                        or next_scheme != original_parts.scheme.lower()
                    )
                    if origin_changed:
                        current_headers = {
                            key: value for key, value in current_headers.items()
                            if not is_sensitive_redirect_header(key)}
                    current_url = next_url
                    redirected += 1
                    continue
                raw, truncated = _read_bounded(response, max_bytes)
                return {
                    "status": status, "headers": response_headers,
                    "final_url": current_url, "body": raw,
                    "truncated": truncated,
                    "blocked_redirect": blocked_redirect,
                }
            finally:
                try:
                    response.close()
                except Exception:
                    pass
    finally:
        try:
            session.close()
        except Exception:
            pass
