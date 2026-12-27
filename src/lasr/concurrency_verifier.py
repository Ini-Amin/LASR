"""Synchronized barrier HTTP concurrency and idempotency verification engine.

Provides deterministic multi-connection request synchronization (last-byte
barrier flush over raw TCP/TLS sockets) to verify whether an in-scope HTTP
endpoint enforces atomicity, locking, and idempotency under simultaneous
requests. Strictly enforces LASR scope, NetworkGuard DNS pinning, bounded
concurrency, bounded response reads, and secret redaction.
"""
from __future__ import annotations

import argparse
import hashlib
import http.client
import json
import socket
import ssl
import threading
import time
from dataclasses import dataclass
from typing import Any, Callable, Mapping, Sequence
from urllib.parse import urlsplit

from .harness_observation import (
    ALLOWED_METHODS,
    _ExplicitScope,
    _redact_body_obj,
    _redact_url,
    explicit_scope_hosts,
    redact_headers,
    url_within_scope,
    validate_headers,
)
from .network_guard import NetworkGuard
from .secret_hygiene import redact_value
from .url_policy import AmbiguousURLError, parse_strict_url

MAX_CONCURRENCY = 20
DEFAULT_CONCURRENCY = 5
MAX_RESPONSE_BYTES = 262_144
MAX_TIMEOUT_SECONDS = 30.0
DEFAULT_TIMEOUT_SECONDS = 10.0
_SYNC_BARRIER_WAIT_PAD = 0.5


class ConcurrencyError(ValueError):
    """Validation or transport error in concurrency verification."""


@dataclass(frozen=True)
class BarrierRequestSpec:
    """Single HTTP request participating in a synchronized barrier burst."""

    method: str
    url: str
    headers: dict[str, str]
    body: bytes
    label: str = ""


def _build_raw_http11(
    *, method: str, path_and_query: str, host_header: str,
    headers: Mapping[str, str], body: bytes,
) -> bytes:
    """Serialize one minimal HTTP/1.1 request wire frame."""
    lines = [f"{method} {path_and_query} HTTP/1.1"]
    lower_keys = {k.lower() for k in headers}
    if "host" not in lower_keys:
        lines.append(f"Host: {host_header}")
    if "connection" not in lower_keys:
        lines.append("Connection: close")
    if body and "content-length" not in lower_keys:
        lines.append(f"Content-Length: {len(body)}")
    for name, value in headers.items():
        if name.lower() in {"host", "connection", "content-length", "transfer-encoding"}:
            continue
        lines.append(f"{name}: {value}")
    head = ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1")
    return head + body


def _parse_http_response(raw: bytes, max_bytes: int) -> dict[str, Any]:
    """Parse raw HTTP/1.1 response bytes safely with bounded body capture."""
    sep = raw.find(b"\r\n\r\n")
    if sep == -1:
        return {
            "status": 0,
            "headers": {},
            "body_text": raw[:max_bytes].decode("utf-8", errors="replace"),
            "body_sha256": hashlib.sha256(raw[:max_bytes]).hexdigest(),
            "body_bytes": min(len(raw), max_bytes),
            "parse_error": "missing_header_terminator",
        }
    head_bytes = raw[:sep]
    body_raw = raw[sep + 4:]
    head_lines = head_bytes.decode("latin-1", errors="replace").split("\r\n")
    status = 0
    if head_lines:
        parts = head_lines[0].split(" ", 2)
        if len(parts) >= 2 and parts[1].isdigit():
            status = int(parts[1])
    resp_headers: dict[str, str] = {}
    for line in head_lines[1:]:
        if ":" in line:
            k, _, v = line.partition(":")
            resp_headers[k.strip()] = v.strip()
    is_chunked = "chunked" in resp_headers.get("Transfer-Encoding", "").lower() or (
        "chunked" in resp_headers.get("transfer-encoding", "").lower()
    )
    if is_chunked:
        body_raw = _decode_chunked(body_raw, max_bytes)
    truncated = len(body_raw) > max_bytes
    clipped = body_raw[:max_bytes]
    return {
        "status": status,
        "headers": redact_headers(resp_headers),
        "body_text": clipped.decode("utf-8", errors="replace"),
        "body_sha256": hashlib.sha256(clipped).hexdigest(),
        "body_bytes": len(clipped),
        "truncated": truncated,
    }


def _decode_chunked(raw: bytes, max_bytes: int) -> bytes:
    """Decode HTTP/1.1 chunked transfer-encoding with strict size cap."""
    out = bytearray()
    pos = 0
    length = len(raw)
    while pos < length and len(out) <= max_bytes:
        nl = raw.find(b"\r\n", pos)
        if nl == -1:
            break
        size_token = raw[pos:nl].split(b";", 1)[0].strip()
        try:
            chunk_len = int(size_token, 16)
        except ValueError:
            break
        pos = nl + 2
        if chunk_len <= 0:
            break
        take = min(chunk_len, max(0, max_bytes + 1 - len(out)))
        out.extend(raw[pos:pos + take])
        pos += chunk_len + 2
    return bytes(out)


def _read_socket_bounded(sock: socket.socket, max_bytes: int,
                         deadline: float) -> bytes:
    """Read raw response bytes from a socket until EOF, deadline, or cap."""
    buf = bytearray()
    hard_cap = max_bytes + 32_768
    while len(buf) < hard_cap:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        sock.settimeout(min(remaining, 2.0))
        try:
            chunk = sock.recv(4096)
        except (TimeoutError, socket.timeout, ssl.SSLWantReadError):
            if time.monotonic() >= deadline:
                break
            continue
        except OSError:
            break
        if not chunk:
            break
        buf.extend(chunk)
    return bytes(buf)


def _open_pinned_socket(
    host: str, port: int, *, use_tls: bool, addresses: Sequence[str],
    timeout: float,
) -> socket.socket:
    """Connect directly to a NetworkGuard-verified IP and wrap TLS if needed."""
    last_err: Exception | None = None
    for addr in addresses:
        family = socket.AF_INET6 if ":" in addr else socket.AF_INET
        sock = socket.socket(family, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        try:
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except OSError:
            pass
        try:
            sock.connect((addr, port))
            if use_tls:
                ctx = ssl.create_default_context()
                return ctx.wrap_socket(sock, server_hostname=host)
            return sock
        except OSError as exc:
            last_err = exc
            try:
                sock.close()
            except OSError:
                pass
    raise ConcurrencyError(
        f"connection failed to {host}:{port}: {last_err or 'no addresses'}"
    )


def _json_shape(body_text: str) -> list[str]:
    try:
        parsed = json.loads(body_text)
    except Exception:
        return []
    if isinstance(parsed, dict):
        return sorted(str(k) for k in parsed.keys())
    return [type(parsed).__name__]


def run_last_byte_sync(
    *,
    url: str,
    method: str = "POST",
    headers: Mapping[str, Any] | None = None,
    body: str | None = None,
    json_body: Any = None,
    count: int = DEFAULT_CONCURRENCY,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
    max_bytes: int = 65_536,
    scope: Any = None,
    run_scope: Sequence[str] | None = None,
    intent_scope: Sequence[str] | None = None,
    parse_scope_entry: Any = None,
    normalize_scope_path: Any = None,
    network_guard: NetworkGuard | None = None,
    request_variants: Sequence[Mapping[str, Any]] | None = None,
    read_before: Callable[[], dict[str, Any]] | None = None,
    read_after: Callable[[], dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Execute ``count`` synchronized HTTP requests using a last-byte barrier.

    Each worker thread opens a TCP/TLS connection, sends every byte of its
    HTTP/1.1 request except the final byte, waits on ``threading.Barrier``,
    and flushes the final byte simultaneously. Returns timing spread,
    status/body distribution, optional before/after state comparison, and an
    anomalies summary indicating whether multiple mutating calls succeeded.
    """
    method_u = str(method or "POST").upper()
    if method_u not in ALLOWED_METHODS:
        raise ConcurrencyError(
            "method must be one of " + ", ".join(sorted(ALLOWED_METHODS))
        )
    if not (2 <= count <= MAX_CONCURRENCY):
        raise ConcurrencyError(
            f"count must be between 2 and {MAX_CONCURRENCY}"
        )
    if not (0.2 <= timeout <= MAX_TIMEOUT_SECONDS):
        raise ConcurrencyError(
            f"timeout must be between 0.2 and {MAX_TIMEOUT_SECONDS:g}"
        )
    if not (256 <= max_bytes <= MAX_RESPONSE_BYTES):
        raise ConcurrencyError(
            f"max_bytes must be between 256 and {MAX_RESPONSE_BYTES}"
        )

    try:
        parsed = parse_strict_url(url)
    except AmbiguousURLError as exc:
        raise ConcurrencyError(f"invalid URL: {exc}") from exc

    effective_scope: Any = scope
    if run_scope is not None:
        p_entry = parse_scope_entry
        n_path = normalize_scope_path
        if p_entry is None or n_path is None:
            from .harness import _normalize_scope_path, _parse_scope_entry
            p_entry = p_entry or _parse_scope_entry
            n_path = n_path or _normalize_scope_path
        r_scope = list(run_scope)
        i_scope = list(intent_scope) if intent_scope is not None else r_scope
        if not url_within_scope(parsed, r_scope, p_entry, n_path):
            raise ConcurrencyError(
                f"target URL is outside frozen run scope: {_redact_url(url)}"
            )
        if not url_within_scope(parsed, i_scope, p_entry, n_path):
            raise ConcurrencyError(
                f"target URL is outside intent scope: {_redact_url(url)}"
            )
        hosts = explicit_scope_hosts(r_scope, p_entry) & explicit_scope_hosts(
            i_scope, p_entry
        )
        effective_scope = _ExplicitScope(hosts)
    elif scope is not None and not scope.allows(parsed.host):
        raise ConcurrencyError(
            f"target host {parsed.host!r} is outside authorized scope"
        )

    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    guard = network_guard or NetworkGuard()
    allowed, reason, addresses = guard.resolve_checked(
        parsed.host, port, scope=effective_scope
    )
    if not allowed or not addresses:
        raise ConcurrencyError(f"network guard blocked destination: {reason}")

    base_headers = validate_headers(dict(headers) if headers else None)
    base_body = b""
    if json_body is not None:
        base_body = json.dumps(json_body, separators=(",", ":")).encode("utf-8")
        if not any(k.lower() == "content-type" for k in base_headers):
            base_headers["Content-Type"] = "application/json"
    elif body is not None:
        base_body = str(body).encode("utf-8")

    specs: list[BarrierRequestSpec] = []
    if request_variants:
        for idx in range(count):
            var = request_variants[idx % len(request_variants)]
            v_headers = {**base_headers, **validate_headers(var.get("headers"))}
            if var.get("json_body") is not None:
                v_body = json.dumps(
                    var["json_body"], separators=(",", ":")
                ).encode("utf-8")
                if not any(k.lower() == "content-type" for k in v_headers):
                    v_headers["Content-Type"] = "application/json"
            elif var.get("body") is not None:
                v_body = str(var["body"]).encode("utf-8")
            else:
                v_body = base_body
            specs.append(BarrierRequestSpec(
                method=str(var.get("method") or method_u).upper(),
                url=url,
                headers=v_headers,
                body=v_body,
                label=str(var.get("label") or f"slot-{idx}"),
            ))
    else:
        for idx in range(count):
            specs.append(BarrierRequestSpec(
                method=method_u, url=url, headers=dict(base_headers),
                body=base_body, label=f"slot-{idx}",
            ))

    split = urlsplit(url)
    path_and_query = split.path or "/"
    if split.query:
        path_and_query = f"{path_and_query}?{split.query}"
    default_port = 443 if parsed.scheme == "https" else 80
    host_header = (
        f"{parsed.host}:{port}" if port != default_port else parsed.host
    )
    use_tls = parsed.scheme == "https"

    before_state = redact_value(read_before()) if read_before is not None else None

    barrier = threading.Barrier(count, timeout=min(timeout, 15.0))
    results: list[dict[str, Any]] = [{} for _ in range(count)]
    started_wall = time.monotonic()
    deadline = started_wall + timeout

    def _worker(idx: int, spec: BarrierRequestSpec) -> None:
        wire = _build_raw_http11(
            method=spec.method,
            path_and_query=path_and_query,
            host_header=host_header,
            headers=spec.headers,
            body=spec.body,
        )
        prefix, final_byte = wire[:-1], wire[-1:]
        sock: socket.socket | None = None
        try:
            rem = max(0.1, deadline - time.monotonic())
            sock = _open_pinned_socket(
                parsed.host, port, use_tls=use_tls,
                addresses=addresses, timeout=rem,
            )
            sock.sendall(prefix)
            try:
                barrier.wait()
            except threading.BrokenBarrierError:
                pass
            t_release = time.monotonic()
            sock.sendall(final_byte)
            raw = _read_socket_bounded(sock, max_bytes, deadline)
            t_done = time.monotonic()
            parsed_resp = _parse_http_response(raw, max_bytes)
            results[idx] = {
                "slot": idx,
                "label": spec.label,
                "status": parsed_resp["status"],
                "body_sha256": parsed_resp["body_sha256"],
                "body_bytes": parsed_resp["body_bytes"],
                "json_keys": _json_shape(parsed_resp["body_text"]),
                "body_preview": str(
                    redact_value(parsed_resp["body_text"][:240])
                ),
                "release_offset_ms": round((t_release - started_wall) * 1000, 3),
                "latency_ms": round((t_done - t_release) * 1000, 3),
                "headers": parsed_resp["headers"],
            }
        except Exception as exc:
            try:
                barrier.abort()
            except Exception:
                pass
            results[idx] = {
                "slot": idx,
                "label": spec.label,
                "status": 0,
                "error": f"{type(exc).__name__}: {exc}"[:200],
            }
        finally:
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass

    threads = [
        threading.Thread(target=_worker, args=(idx, spec), daemon=True)
        for idx, spec in enumerate(specs)
    ]
    for th in threads:
        th.start()
    for th in threads:
        th.join(timeout=timeout + _SYNC_BARRIER_WAIT_PAD)

    after_state = redact_value(read_after()) if read_after is not None else None

    status_counts: dict[str, int] = {}
    unique_bodies: set[str] = set()
    release_offsets: list[float] = []
    success_2xx = 0
    for item in results:
        code = int(item.get("status") or 0)
        status_counts[str(code)] = status_counts.get(str(code), 0) + 1
        if 200 <= code < 300:
            success_2xx += 1
        if item.get("body_sha256"):
            unique_bodies.add(str(item["body_sha256"]))
        if isinstance(item.get("release_offset_ms"), (int, float)):
            release_offsets.append(float(item["release_offset_ms"]))

    spread_ms = (
        round(max(release_offsets) - min(release_offsets), 3)
        if len(release_offsets) >= 2 else 0.0
    )
    anomalies: list[str] = []
    if method_u not in {"GET", "HEAD", "OPTIONS"} and success_2xx > 1:
        anomalies.append(
            f"multiple_concurrent_2xx ({success_2xx}/{count} succeeded on "
            f"mutating {method_u})"
        )
    if len(status_counts) > 1 and success_2xx >= 1:
        anomalies.append(
            f"mixed_status_outcomes ({status_counts})"
        )
    if len(unique_bodies) > 1:
        anomalies.append(
            f"divergent_response_bodies ({len(unique_bodies)} distinct hashes)"
        )
    state_changed = (
        before_state is not None
        and after_state is not None
        and before_state != after_state
    )

    body_preview = (
        redact_value(_redact_body_obj(json_body)) if json_body is not None else None
    )
    return {
        "mode": "last_byte_sync",
        "method": method_u,
        "url": _redact_url(url),
        "count": count,
        "barrier_spread_ms": spread_ms,
        "status_counts": status_counts,
        "success_2xx": success_2xx,
        "distinct_bodies": len(unique_bodies),
        "anomalies": anomalies,
        "potential_concurrency_issue": bool(
            method_u not in {"GET", "HEAD", "OPTIONS"} and success_2xx > 1
        ),
        "state_before": before_state,
        "state_after": after_state,
        "state_changed": state_changed,
        "request_headers": redact_headers(base_headers),
        "request_body_preview": body_preview,
        "responses": results,
        "_untrusted": True,
    }


def add_concurrency_parser(sub: argparse._SubParsersAction[Any]) -> None:
    """Register ``lasr race-check`` CLI helper for synchronized barrier tests."""
    p = sub.add_parser(
        "race-check",
        help="run a synchronized last-byte barrier HTTP concurrency & idempotency check",
    )
    p.add_argument("--url", required=True, help="authorized target HTTP(S) URL")
    p.add_argument(
        "--method", default="POST",
        choices=sorted(ALLOWED_METHODS),
    )
    p.add_argument("--count", type=int, default=DEFAULT_CONCURRENCY,
                   help="concurrent connections (2..20, default 5)")
    p.add_argument("--headers-json", default=None,
                   help="JSON object of request headers")
    p.add_argument("--body", default=None, help="UTF-8 request body")
    p.add_argument("--json-body", default=None, help="JSON request body string")
    p.add_argument("--h2", action="store_true",
                   help="use HTTP/2 single-packet multiplexed burst instead of HTTP/1.1")
    p.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT_SECONDS)
    p.add_argument("--allow-private", action="store_true",
                   help="allow loopback/private destinations for local lab verification")
    p.add_argument("--json", action="store_true", help="emit structured JSON")


def cmd_concurrency(args: argparse.Namespace) -> None:
    from .tools import HuntScope
    headers = json.loads(args.headers_json) if args.headers_json else None
    json_body = json.loads(args.json_body) if args.json_body else None
    scope = HuntScope.build(args.url)
    guard = NetworkGuard(allow_private=bool(args.allow_private))
    if getattr(args, "h2", False):
        from .protocol_transport import run_h2_single_packet_sync
        report = run_h2_single_packet_sync(
            url=args.url,
            method=args.method,
            headers=headers,
            body=args.body,
            json_body=json_body,
            count=args.count,
            timeout=args.timeout,
            scope=scope,
            network_guard=guard,
        )
    else:
        report = run_last_byte_sync(
            url=args.url,
            method=args.method,
            headers=headers,
            body=args.body,
            json_body=json_body,
            count=args.count,
            timeout=args.timeout,
            scope=scope,
            network_guard=guard,
        )
    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
        return
    metric = (
        f"write={report.get('single_packet_write_ms')}ms"
        if report.get("mode") == "h2_single_packet"
        else f"spread={report.get('barrier_spread_ms')}ms"
    )
    print(
        f"race-check [{report['mode']}] {report['method']} {report['url']} "
        f"(n={report['count']}, {metric})"
    )
    print(f"  statuses: {report['status_counts']}  distinct_bodies={report['distinct_bodies']}")
    if report["anomalies"]:
        print("  anomalies:")
        for item in report["anomalies"]:
            print(f"    - {item}")
    else:
        print("  anomalies: none")


# Touch http.client to document stdlib HTTP/1.1 framing alignment.
_HTTP_CLIENT_REF = http.client.HTTP_PORT
