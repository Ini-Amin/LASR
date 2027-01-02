"""DNS resolution and private-network guard for outbound requests.

The guard fails closed when a hostname cannot be resolved or resolves to any
non-globally-routable address. Explicitly scoped loopback IP literals and
explicitly scoped ``localhost`` remain usable for local lab targets. Resolved
addresses are returned so callers can pin the TCP connection to the validated
IPs instead of resolving the hostname a second time.
"""
from __future__ import annotations

import http.client
import ipaddress
import socket
import ssl
import time
import urllib.request
from collections.abc import Callable, Iterable
from typing import Any

Resolver = Callable[[str, int | None], Iterable[str]]
_DEFAULT_SOCKET_TIMEOUT: Any = getattr(socket, "_GLOBAL_DEFAULT_TIMEOUT", None)

def _default_resolver(host: str, port: int | None) -> list[str]:
    infos = socket.getaddrinfo(host, port or 0, type=socket.SOCK_STREAM)
    addresses: list[str] = []
    for _family, _socktype, _proto, _canonname, sockaddr in infos:
        address = str(sockaddr[0]).split("%", 1)[0]
        if address and address not in addresses:
            addresses.append(address)
    return addresses

class NetworkBlockedError(OSError):
    """Raised when a pinned connection is blocked by the network guard."""

    def __init__(self, reason: str):
        self.reason = reason
        super().__init__(f"network guard blocked destination: {reason}")

def connect_pinned_addresses(addresses: list[str], port: int | None, *,
                             timeout: float | None = None,
                             source_address: tuple[str, int] | None = None) -> socket.socket:
    """Connect only to already validated numeric addresses, preferring IPv4.

    Trying IPv4 before IPv6 avoids multi-second stalls on hosts that publish
    AAAA records when the local network lacks a routable IPv6 path, while
    keeping a shared monotonic deadline across all candidate addresses.
    """
    ipv4 = [a for a in addresses if ":" not in a]
    ipv6 = [a for a in addresses if ":" in a]
    ordered = ipv4 + ipv6
    deadline: float | None = None
    if (isinstance(timeout, (int, float))
            and not isinstance(timeout, bool)
            and timeout > 0):
        deadline = time.monotonic() + float(timeout)
    last_error: OSError | None = None
    total = len(ordered)
    for idx, address in enumerate(ordered):
        attempt_timeout: float | None = timeout
        if deadline is not None:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                last_error = TimeoutError("pinned connect deadline exceeded")
                break
            left = total - idx
            if left > 1:
                attempt_timeout = min(remaining, max(2.0, remaining / left))
            else:
                attempt_timeout = remaining
        try:
            return socket.create_connection((address, port or 0),
                                            attempt_timeout, source_address)
        except OSError as exc:
            last_error = exc
    if last_error is not None:
        raise last_error
    raise OSError("network guard produced no validated addresses")

class NetworkGuard:
    """Classify hosts/addresses and reject private-network destinations."""

    def __init__(self, *, resolver: Resolver | None = None,
                 allow_private: bool = False):
        self.resolver: Resolver = resolver or _default_resolver
        self.allow_private = bool(allow_private)

    @staticmethod
    def _normalize_host(host: str | None) -> str:
        value = str(host or "").strip().lower().rstrip(".")
        if value.startswith("[") and value.endswith("]"):
            value = value[1:-1]
        return value

    @staticmethod
    def _parse_ip(raw: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
        text = str(raw or "").strip().split("%", 1)[0]
        if not text:
            return None
        try:
            address = ipaddress.ip_address(text)
        except ValueError:
            return None
        if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
            return address.ipv4_mapped
        return address

    @staticmethod
    def _address_allowed(address: ipaddress.IPv4Address
                         | ipaddress.IPv6Address) -> bool:
        return bool(
            address.is_global
            and not address.is_private
            and not address.is_loopback
            and not address.is_link_local
            and not address.is_reserved
            and not address.is_multicast
            and not address.is_unspecified)

    def resolve(self, host: str, port: int | None = None) -> list[str]:
        result = self.resolver(self._normalize_host(host), port)
        if isinstance(result, str):
            raw = [result]
        else:
            raw = list(result)
        addresses: list[str] = []
        for item in raw:
            text = str(item).strip()
            if text and text not in addresses:
                addresses.append(text)
        return addresses

    def resolve_checked(self, host: str | None, port: int | None = None, *,
                        scope: Any = None) -> tuple[bool, str, list[str]]:
        """Validate a destination and return the exact addresses to connect to."""
        normalized = self._normalize_host(host)
        if not normalized:
            return False, "dns_resolution_failed", []
        literal = self._parse_ip(normalized)
        if self.allow_private:
            if literal is not None:
                return True, "", [normalized]
            try:
                return True, "", self.resolve(normalized, port)
            except Exception:
                return True, "", []
        if literal is not None:
            if self._address_allowed(literal):
                return True, "", [normalized]
            allows = getattr(scope, "allows", None)
            if callable(allows) and allows(normalized):
                return True, "", [normalized]
            return False, "private_address_blocked", []
        try:
            addresses = self.resolve(normalized, port)
        except Exception:
            return False, "dns_resolution_failed", []
        if not addresses:
            return False, "dns_resolution_failed", []
        allows = getattr(scope, "allows", None)
        scoped_localhost = (normalized == "localhost"
                            and callable(allows) and allows(normalized))
        for raw in addresses:
            address = self._parse_ip(raw)
            if address is None:
                return False, "dns_resolution_failed", []
            if scoped_localhost:
                if not address.is_loopback:
                    return False, "private_address_blocked", []
                continue
            if not self._address_allowed(address):
                return False, "private_address_blocked", []
        return True, "", addresses

    def check(self, host: str | None, port: int | None = None, *,
              scope: Any = None) -> tuple[bool, str]:
        allowed, reason, _addresses = self.resolve_checked(host, port, scope=scope)
        return allowed, reason

    def connect_pinned(self, host: str | None, port: int | None = None, *,
                       scope: Any = None, timeout: float | None = None,
                       source_address: tuple[str, int] | None = None) -> socket.socket:
        """Resolve, validate, and connect to the validated addresses in one step."""
        allowed, reason, addresses = self.resolve_checked(host, port, scope=scope)
        if not allowed:
            raise NetworkBlockedError(reason)
        if not addresses:
            return socket.create_connection((str(host), port or 0), timeout,
                                            source_address)
        return connect_pinned_addresses(addresses, port, timeout=timeout,
                                        source_address=source_address)

def pinned_connection_class(base: type[Any], guard: NetworkGuard, scope: Any, *,
                           addresses: list[str] | None = None) -> type[Any]:
    """Build an http.client connection class whose socket creation is pinned.

    Python 3.15 stores ``socket.create_connection`` as an instance attribute in
    ``HTTPConnection.__init__`` (and older versions use a named method), so set
    the instance hook after ``super().__init__`` rather than relying on a
    subclass method override.
    """
    class _PinnedConnection(base):  # type: ignore[misc, valid-type]
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            super().__init__(*args, **kwargs)

            def _create(address: tuple[str, int],
                        timeout: Any = _DEFAULT_SOCKET_TIMEOUT,
                        source_address: tuple[str, int] | None = None,
                        *, all_errors: bool = False) -> socket.socket:
                del all_errors
                if addresses is not None:
                    return connect_pinned_addresses(
                        addresses, address[1], timeout=timeout,
                        source_address=source_address)
                return guard.connect_pinned(
                    address[0], address[1], scope=scope, timeout=timeout,
                    source_address=source_address)

            self._create_connection = _create

    return _PinnedConnection

class GuardedHTTPHandler(urllib.request.HTTPHandler):
    """urllib handler whose HTTP connections use guard-pinned addresses."""

    def __init__(self, guard: NetworkGuard, scope: Any):
        super().__init__()
        self.guard = guard
        self.scope = scope

    def http_open(self, req: urllib.request.Request) -> Any:
        connection_cls: Any = pinned_connection_class(
            http.client.HTTPConnection, self.guard, self.scope)
        return self.do_open(connection_cls, req)

class GuardedHTTPSHandler(urllib.request.HTTPSHandler):
    """urllib handler whose HTTPS connections use guard-pinned addresses."""

    def __init__(self, guard: NetworkGuard, scope: Any,
                 context: ssl.SSLContext | None = None):
        super().__init__(context=context) if context is not None else super().__init__()
        self.guard = guard
        self.scope = scope

    def https_open(self, req: urllib.request.Request) -> Any:
        connection_cls: Any = pinned_connection_class(
            http.client.HTTPSConnection, self.guard, self.scope)
        return self.do_open(connection_cls, req,
                            context=getattr(self, "_context", None))
