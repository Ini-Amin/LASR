"""Minimal SOCKS5 client and urllib handlers for proxy-pool egress.

Supports ``socks5://`` and ``socks5h://`` proxy URLs (``socks5h`` sends the
destination hostname to the proxy so DNS resolves on the proxy side, which
is required for Tor) and the ``tor://`` shorthand for the default Tor SOCKS
endpoint ``socks5h://127.0.0.1:9050``. Optional RFC 1929 username/password
authentication is read from the proxy URL userinfo.

The module is stdlib-only and does no I/O until ``socks5_connect`` or a
urllib handler is called. It mirrors ``network_guard.pinned_connection_class``:
the HTTP(S) connection classes created here wire ``_create_connection`` to the
SOCKS handshake so urllib can keep using the original target URL and Host
header.
"""
from __future__ import annotations

import http.client
import ipaddress
import socket
import struct
import urllib.request
from dataclasses import dataclass
from typing import Any
from urllib.parse import unquote, urlsplit

SOCKS_SCHEMES = frozenset({"socks5", "socks5h", "tor"})
DEFAULT_TOR_PROXY_URL = "socks5h://127.0.0.1:9050"
DEFAULT_SOCKS_PORT = 1080
SOCKS_REPLY_MESSAGES = {
    1: "general SOCKS server failure",
    2: "connection not allowed by ruleset",
    3: "network unreachable",
    4: "host unreachable",
    5: "connection refused",
    6: "TTL expired",
    7: "command not supported",
    8: "address type not supported",
}
_DEFAULT_TIMEOUT: Any = getattr(socket, "_GLOBAL_DEFAULT_TIMEOUT", None)


class Socks5Error(OSError):
    """SOCKS5 handshake failure (raised as OSError for urllib)."""


@dataclass(frozen=True)
class Socks5Proxy:
    host: str
    port: int
    username: str = ""
    password: str = ""
    remote_dns: bool = True


def is_socks_proxy_url(url: Any) -> bool:
    try:
        return urlsplit(str(url or "").strip()).scheme.lower() in SOCKS_SCHEMES
    except ValueError:
        return False


def normalize_socks_url(url: Any) -> str:
    """Return a canonical ``socks5h://`` / ``socks5://`` URL.

    ``tor://`` and bare ``tor`` map to the default Tor SOCKS endpoint.
    Non-SOCKS URLs are returned unchanged.
    """
    text = str(url or "").strip()
    if not text:
        return ""
    if text.lower() == "tor":
        return DEFAULT_TOR_PROXY_URL
    if "://" not in text:
        return text
    try:
        parsed = urlsplit(text)
    except ValueError:
        return text
    scheme = parsed.scheme.lower()
    if scheme not in SOCKS_SCHEMES:
        return text
    if scheme == "tor":
        host = parsed.hostname or "127.0.0.1"
        port = parsed.port or 9050
        target_scheme = "socks5h"
    else:
        host = parsed.hostname or "127.0.0.1"
        port = parsed.port or DEFAULT_SOCKS_PORT
        target_scheme = scheme
    host_part = f"[{host}]" if ":" in host else host
    userinfo = ""
    if parsed.username:
        userinfo = unquote(parsed.username)
        if parsed.password is not None:
            userinfo += ":" + unquote(parsed.password)
        userinfo += "@"
    return f"{target_scheme}://{userinfo}{host_part}:{port}"


def parse_socks_url(url: str) -> Socks5Proxy:
    """Parse a socks5/socks5h/tor URL into connection parameters."""
    text = normalize_socks_url(url)
    if not text:
        raise ValueError("empty SOCKS proxy URL")
    parsed = urlsplit(text)
    if parsed.scheme.lower() not in {"socks5", "socks5h"}:
        raise ValueError(f"unsupported SOCKS scheme: {parsed.scheme}")
    host = parsed.hostname or ""
    if not host:
        raise ValueError("SOCKS proxy URL has no host")
    port = parsed.port or DEFAULT_SOCKS_PORT
    if not 1 <= int(port) <= 65535:
        raise ValueError("SOCKS proxy port out of range")
    return Socks5Proxy(
        host=host, port=int(port),
        username=unquote(parsed.username or ""),
        password=unquote(parsed.password or ""),
        remote_dns=parsed.scheme.lower() == "socks5h")


def _recv_exact(sock: socket.socket, count: int) -> bytes:
    data = bytearray()
    while len(data) < count:
        chunk = sock.recv(count - len(data))
        if not chunk:
            raise Socks5Error("SOCKS proxy closed the connection")
        data.extend(chunk)
    return bytes(data)


def socks5_connect(proxy: Socks5Proxy, dest_host: str, dest_port: int, *,
                    timeout: Any = None) -> socket.socket:
    """Open a TCP connection to ``dest_host:dest_port`` via a SOCKS5 proxy."""
    dest_host = str(dest_host or "").strip()
    if not dest_host:
        raise Socks5Error("destination host is required")
    dest_port = int(dest_port)
    if not 1 <= dest_port <= 65535:
        raise Socks5Error("destination port out of range")
    sock = socket.create_connection((proxy.host, proxy.port),
                                     timeout=timeout)
    try:
        methods = [0x00]
        if proxy.username or proxy.password:
            methods.append(0x02)
        sock.sendall(b"\x05" + bytes([len(methods)]) + bytes(methods))
        version, method = _recv_exact(sock, 2)
        if version != 0x05:
            raise Socks5Error("SOCKS proxy spoke an unsupported version")
        if method == 0x02:
            user = proxy.username.encode("utf-8")
            password = proxy.password.encode("utf-8")
            if len(user) > 255 or len(password) > 255:
                raise Socks5Error("SOCKS username/password too long")
            sock.sendall(b"\x01" + bytes([len(user)]) + user
                          + bytes([len(password)]) + password)
            _auth_version, auth_status = _recv_exact(sock, 2)
            if auth_status != 0x00:
                raise Socks5Error("SOCKS proxy rejected the credentials")
        elif method != 0x00:
            raise Socks5Error(
                f"SOCKS proxy accepted no supported auth method ({method})")
        try:
            address = ipaddress.ip_address(dest_host)
        except ValueError:
            address = None
        if address is None:
            try:
                encoded = dest_host.encode("idna")
            except UnicodeError:
                encoded = dest_host.encode("utf-8")
            if len(encoded) > 255:
                raise Socks5Error("destination hostname is too long")
            target = bytes([0x03, len(encoded)]) + encoded
        elif address.version == 4:
            target = b"\x01" + address.packed
        else:
            target = b"\x04" + address.packed
        sock.sendall(b"\x05\x01\x00" + target
                      + struct.pack("!H", dest_port))
        version, reply, _reserved, atyp = _recv_exact(sock, 4)
        if version != 0x05:
            raise Socks5Error("SOCKS proxy spoke an unsupported version")
        if reply != 0x00:
            raise Socks5Error(
                "SOCKS5 connect failed: "
                + SOCKS_REPLY_MESSAGES.get(reply, f"reply code {reply}"))
        # Consume the bound address + port before returning the tunnel.
        if atyp == 0x01:
            _recv_exact(sock, 4 + 2)
        elif atyp == 0x04:
            _recv_exact(sock, 16 + 2)
        elif atyp == 0x03:
            length = _recv_exact(sock, 1)[0]
            _recv_exact(sock, length + 2)
        else:
            raise Socks5Error(f"SOCKS proxy sent unknown address type {atyp}")
        return sock
    except Exception:
        try:
            sock.close()
        except OSError:
            pass
        raise


def _socks_connection_class(base: type[Any], proxy: Socks5Proxy) -> type[Any]:
    class _SocksConnection(base):  # type: ignore[misc, valid-type]
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            super().__init__(*args, **kwargs)

            def _create(address: tuple[str, int],
                        timeout: Any = _DEFAULT_TIMEOUT,
                        source_address: tuple[str, int] | None = None,
                        *, all_errors: bool = False) -> socket.socket:
                del source_address, all_errors
                return socks5_connect(proxy, str(address[0]), int(address[1]),
                                       timeout=timeout)

            self._create_connection = _create

    return _SocksConnection


class Socks5HTTPHandler(urllib.request.HTTPHandler):
    """urllib handler routing plain HTTP through a SOCKS5 proxy."""

    def __init__(self, proxy_url: str):
        super().__init__()
        self.proxy = parse_socks_url(proxy_url)

    def http_open(self, req: urllib.request.Request) -> Any:
        connection_class: Any = _socks_connection_class(
            http.client.HTTPConnection, self.proxy)
        return self.do_open(connection_class, req)


class Socks5HTTPSHandler(urllib.request.HTTPSHandler):
    """urllib handler routing HTTPS through a SOCKS5 proxy."""

    def __init__(self, proxy_url: str, context: Any = None):
        super().__init__(context=context)
        self.proxy = parse_socks_url(proxy_url)

    def https_open(self, req: urllib.request.Request) -> Any:
        connection_class: Any = _socks_connection_class(
            http.client.HTTPSConnection, self.proxy)
        return self.do_open(connection_class, req,
                            context=getattr(self, "_context", None))
