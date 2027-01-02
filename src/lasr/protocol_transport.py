"""Pure-stdlib HTTP/2 single-packet concurrency & RFC 6455 WebSocket transport.

Provides two protocol engines without third-party dependencies:
1. ``run_h2_single_packet_sync`` — RFC 7540/7541 multiplexed HTTP/2 burst
   that opens one TCP/TLS(ALPN h2) connection, pre-stages N streams, and
   flushes all final ``END_STREAM`` frames in a single ``sendall`` call.
2. ``observe_websocket`` — RFC 6455 WebSocket client supporting ``ws://`` and
   ``wss://`` handshakes, custom ``Origin``/auth headers, masked client
   frames, bounded message exchange, ping/pong handling, and redaction.

Both strictly enforce LASR frozen scope, NetworkGuard DNS pinning, bounded
byte caps, timeouts, and secret redaction.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import secrets
import socket
import ssl
import struct
import time
from typing import Any, Mapping, Sequence
from urllib.parse import urlsplit

from .harness_observation import (
    ALLOWED_METHODS,
    _ExplicitScope,
    _compute_auth_fingerprints,
    _redact_body_obj,
    _redact_url,
    explicit_scope_hosts,
    redact_headers,
    url_within_scope,
    validate_headers,
)
from .kill_switch import assert_not_killed
from .network_guard import NetworkGuard
from .secret_hygiene import redact_value
from .url_policy import AmbiguousURLError, parse_strict_url

_H2_PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
_H2_DATA = 0x0
_H2_HEADERS = 0x1
_H2_RST_STREAM = 0x3
_H2_SETTINGS = 0x4
_H2_PING = 0x6
_H2_GOAWAY = 0x7
_H2_WINDOW_UPDATE = 0x8

_FLAG_END_STREAM = 0x1
_FLAG_END_HEADERS = 0x4
_FLAG_ACK = 0x1

# RFC 7541 static table indices for :status
_HPACK_STATIC_STATUS = {
    8: 200, 9: 204, 10: 206, 11: 304, 12: 400, 13: 404, 14: 500,
}

_WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
MAX_H2_STREAMS = 20
MAX_WS_MESSAGES = 20
MAX_WS_FRAME_BYTES = 131_072


class ProtocolTransportError(ValueError):
    """Validation, framing, or transport error for HTTP/2 or WebSocket."""


def _h2_frame(frame_type: int, flags: int, stream_id: int, payload: bytes = b"") -> bytes:
    length = len(payload)
    header = bytes([(length >> 16) & 0xFF, (length >> 8) & 0xFF, length & 0xFF])
    header += struct.pack("!BBI", frame_type, flags, stream_id & 0x7FFFFFFF)
    return header + payload


def _hpack_encode_int(value: int, prefix_bits: int, first_byte_mask: int = 0) -> bytes:
    max_prefix = (1 << prefix_bits) - 1
    if value < max_prefix:
        return bytes([first_byte_mask | value])
    out = bytearray([first_byte_mask | max_prefix])
    value -= max_prefix
    while value >= 128:
        out.append((value & 0x7F) | 0x80)
        value >>= 7
    out.append(value)
    return bytes(out)


def _hpack_encode_str(text: str) -> bytes:
    raw = text.encode("utf-8")
    return _hpack_encode_int(len(raw), 7, 0x00) + raw


def _hpack_encode_headers(pairs: Sequence[tuple[str, str]]) -> bytes:
    """Encode headers using RFC 7541 literal-without-indexing (0x00)."""
    out = bytearray()
    for name, value in pairs:
        out.append(0x00)
        out.extend(_hpack_encode_str(name.lower()))
        out.extend(_hpack_encode_str(value))
    return bytes(out)


def _hpack_decode_int(buf: bytes, pos: int, prefix_bits: int) -> tuple[int, int]:
    max_prefix = (1 << prefix_bits) - 1
    val = buf[pos] & max_prefix
    pos += 1
    if val < max_prefix:
        return val, pos
    shift = 0
    while pos < len(buf):
        b = buf[pos]
        pos += 1
        val += (b & 0x7F) << shift
        if not (b & 0x80):
            break
        shift += 7
    return val, pos


def _hpack_extract_status(block: bytes) -> int:
    """Extract numeric :status from an HPACK header block (static or literal)."""
    pos = 0
    length = len(block)
    while pos < length:
        first = block[pos]
        if first & 0x80:
            idx, pos = _hpack_decode_int(block, pos, 7)
            if idx in _HPACK_STATIC_STATUS:
                return _HPACK_STATIC_STATUS[idx]
            continue
        if first & 0x40:
            idx, pos = _hpack_decode_int(block, pos, 6)
        elif (first & 0xE0) == 0x20:
            _sz, pos = _hpack_decode_int(block, pos, 5)
            continue
        else:
            idx, pos = _hpack_decode_int(block, pos, 4)
        name_text = ""
        if idx == 0:
            if pos >= length:
                break
            huff = bool(block[pos] & 0x80)
            nlen, pos = _hpack_decode_int(block, pos, 7)
            raw_n = block[pos:pos + nlen]
            pos += nlen
            if not huff:
                name_text = raw_n.decode("latin-1", errors="replace").lower()
        elif idx in _HPACK_STATIC_STATUS:
            name_text = ":status"
        if pos >= length:
            break
        v_huff = bool(block[pos] & 0x80)
        vlen, pos = _hpack_decode_int(block, pos, 7)
        raw_v = block[pos:pos + vlen]
        pos += vlen
        if name_text == ":status" and not v_huff:
            s_val = raw_v.decode("ascii", errors="ignore").strip()
            if s_val.isdigit():
                return int(s_val)
    return 0


def _recv_exact(sock: socket.socket, n: int, deadline: float) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        rem = deadline - time.monotonic()
        if rem <= 0:
            raise TimeoutError("socket read timed out")
        sock.settimeout(min(rem, 1.5))
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise EOFError("unexpected EOF")
        buf.extend(chunk)
    return bytes(buf)


def _open_h2_socket(
    host: str, port: int, *, use_tls: bool, addresses: Sequence[str],
    timeout: float,
) -> tuple[socket.socket, str]:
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
                ctx.set_alpn_protocols(["h2", "http/1.1"])
                wrapped = ctx.wrap_socket(sock, server_hostname=host)
                proto = wrapped.selected_alpn_protocol() or "http/1.1"
                return wrapped, proto
            return sock, "h2c"
        except OSError as exc:
            last_err = exc
            try:
                sock.close()
            except OSError:
                pass
    raise ProtocolTransportError(
        f"connection failed to {host}:{port}: {last_err or 'no addresses'}"
    )


def run_h2_single_packet_sync(
    *,
    url: str,
    method: str = "POST",
    headers: Mapping[str, Any] | None = None,
    body: str | None = None,
    json_body: Any = None,
    count: int = 5,
    timeout: float = 10.0,
    max_bytes: int = 65_536,
    scope: Any = None,
    run_scope: Sequence[str] | None = None,
    intent_scope: Sequence[str] | None = None,
    parse_scope_entry: Any = None,
    normalize_scope_path: Any = None,
    network_guard: NetworkGuard | None = None,
) -> dict[str, Any]:
    """Execute ``count`` HTTP/2 streams flushing all END_STREAM frames in one packet."""
    assert_not_killed("h2_single_packet")
    method_u = str(method or "POST").upper()
    if method_u not in ALLOWED_METHODS:
        raise ProtocolTransportError(f"unsupported method: {method_u}")
    if not (2 <= count <= MAX_H2_STREAMS):
        raise ProtocolTransportError(f"count must be between 2 and {MAX_H2_STREAMS}")

    try:
        parsed = parse_strict_url(url)
    except AmbiguousURLError as exc:
        raise ProtocolTransportError(f"invalid URL: {exc}") from exc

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
            raise ProtocolTransportError(f"URL outside frozen run scope: {_redact_url(url)}")
        if not url_within_scope(parsed, i_scope, p_entry, n_path):
            raise ProtocolTransportError(f"URL outside intent scope: {_redact_url(url)}")
        hosts = explicit_scope_hosts(r_scope, p_entry) & explicit_scope_hosts(i_scope, p_entry)
        effective_scope = _ExplicitScope(hosts)
    elif scope is not None and not scope.allows(parsed.host):
        raise ProtocolTransportError(f"target host {parsed.host!r} outside authorized scope")

    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    guard = network_guard or NetworkGuard()
    allowed, reason, addresses = guard.resolve_checked(parsed.host, port, scope=effective_scope)
    if not allowed or not addresses:
        raise ProtocolTransportError(f"network guard blocked destination: {reason}")

    base_headers = validate_headers(dict(headers) if headers else None)
    body_bytes = b""
    if json_body is not None:
        body_bytes = json.dumps(json_body, separators=(",", ":")).encode("utf-8")
        if not any(k.lower() == "content-type" for k in base_headers):
            base_headers["Content-Type"] = "application/json"
    elif body is not None:
        body_bytes = str(body).encode("utf-8")

    split = urlsplit(url)
    path_q = split.path or "/"
    if split.query:
        path_q = f"{path_q}?{split.query}"
    default_port = 443 if parsed.scheme == "https" else 80
    authority = f"{parsed.host}:{port}" if port != default_port else parsed.host

    header_pairs: list[tuple[str, str]] = [
        (":method", method_u),
        (":path", path_q),
        (":scheme", parsed.scheme),
        (":authority", authority),
    ]
    if body_bytes:
        header_pairs.append(("content-length", str(len(body_bytes))))
    for k, v in base_headers.items():
        if k.lower() not in {"host", "connection", "content-length", "transfer-encoding"}:
            header_pairs.append((k.lower(), v))
    hpack_block = _hpack_encode_headers(header_pairs)

    started = time.monotonic()
    deadline = started + timeout
    sock, negotiated = _open_h2_socket(
        parsed.host, port, use_tls=(parsed.scheme == "https"),
        addresses=addresses, timeout=timeout,
    )
    try:
        if parsed.scheme == "https" and negotiated != "h2":
            return {
                "mode": "h2_single_packet",
                "negotiated_protocol": negotiated,
                "h2_supported": False,
                "method": method_u,
                "url": _redact_url(url),
                "count": count,
                "fallback_recommended": "http11_last_byte_sync",
                "anomalies": [f"alpn_negotiated_{negotiated}_not_h2"],
                "potential_concurrency_issue": False,
                "_untrusted": True,
            }

        stream_ids = [1 + 2 * i for i in range(count)]
        # 1. Connection preface + client SETTINGS
        preface_buf = bytearray(_H2_PREFACE)
        preface_buf.extend(_h2_frame(_H2_SETTINGS, 0, 0, b""))

        # 2. Stage every stream except the final END_STREAM DATA frame
        prefix_data = body_bytes[:-1] if len(body_bytes) > 1 else b""
        final_byte = body_bytes[-1:] if body_bytes else b""
        for sid in stream_ids:
            preface_buf.extend(_h2_frame(_H2_HEADERS, _FLAG_END_HEADERS, sid, hpack_block))
            if prefix_data:
                preface_buf.extend(_h2_frame(_H2_DATA, 0, sid, prefix_data))
        sock.sendall(bytes(preface_buf))

        # Brief settle to ensure staged frames are in server receive buffer
        time.sleep(0.015)

        # 3. Single-packet burst: flush all END_STREAM frames in ONE sendall()
        final_burst = bytearray()
        for sid in stream_ids:
            final_burst.extend(_h2_frame(_H2_DATA, _FLAG_END_STREAM, sid, final_byte))
        t_burst = time.monotonic()
        sock.sendall(bytes(final_burst))
        burst_write_ms = round((time.monotonic() - t_burst) * 1000, 3)

        # 4. Demultiplex server response frames until all streams complete
        statuses: dict[int, int] = {sid: 0 for sid in stream_ids}
        bodies: dict[int, bytearray] = {sid: bytearray() for sid in stream_ids}
        done_streams: set[int] = set()

        while len(done_streams) < len(stream_ids) and time.monotonic() < deadline:
            try:
                hdr = _recv_exact(sock, 9, deadline)
            except (TimeoutError, EOFError, OSError):
                break
            flen = (hdr[0] << 16) | (hdr[1] << 8) | hdr[2]
            ftype = hdr[3]
            fflags = hdr[4]
            sid = struct.unpack("!I", hdr[5:9])[0] & 0x7FFFFFFF
            if flen > max_bytes + 65_536:
                break
            payload = _recv_exact(sock, flen, deadline) if flen else b""

            if ftype == _H2_SETTINGS and not (fflags & _FLAG_ACK):
                try:
                    sock.sendall(_h2_frame(_H2_SETTINGS, _FLAG_ACK, 0, b""))
                except OSError:
                    pass
            elif ftype == _H2_PING and not (fflags & _FLAG_ACK):
                try:
                    sock.sendall(_h2_frame(_H2_PING, _FLAG_ACK, 0, payload[:8]))
                except OSError:
                    pass
            elif ftype == _H2_HEADERS and sid in statuses:
                statuses[sid] = _hpack_extract_status(payload)
                if fflags & _FLAG_END_STREAM:
                    done_streams.add(sid)
            elif ftype == _H2_DATA and sid in bodies:
                take = max(0, max_bytes - len(bodies[sid]))
                if take:
                    bodies[sid].extend(payload[:take])
                if fflags & _FLAG_END_STREAM:
                    done_streams.add(sid)
            elif ftype == _H2_RST_STREAM and sid in statuses:
                done_streams.add(sid)
            elif ftype == _H2_GOAWAY:
                break

        responses: list[dict[str, Any]] = []
        status_counts: dict[str, int] = {}
        unique_bodies: set[str] = set()
        success_2xx = 0
        for idx, sid in enumerate(stream_ids):
            code = statuses[sid]
            raw_b = bytes(bodies[sid])
            sha = hashlib.sha256(raw_b).hexdigest()
            status_counts[str(code)] = status_counts.get(str(code), 0) + 1
            if 200 <= code < 300:
                success_2xx += 1
            unique_bodies.add(sha)
            responses.append({
                "slot": idx,
                "stream_id": sid,
                "status": code,
                "body_sha256": sha,
                "body_bytes": len(raw_b),
                "body_preview": str(redact_value(raw_b[:240].decode("utf-8", errors="replace"))),
                "completed": sid in done_streams,
            })

        anomalies: list[str] = []
        if method_u not in {"GET", "HEAD", "OPTIONS"} and success_2xx > 1:
            anomalies.append(
                f"multiple_concurrent_2xx ({success_2xx}/{count} succeeded in H2 single-packet burst)"
            )
        if len(status_counts) > 1 and success_2xx >= 1:
            anomalies.append(f"mixed_status_outcomes ({status_counts})")

        return {
            "mode": "h2_single_packet",
            "negotiated_protocol": negotiated,
            "h2_supported": True,
            "method": method_u,
            "url": _redact_url(url),
            "count": count,
            "single_packet_write_ms": burst_write_ms,
            "single_packet_bytes": len(final_burst),
            "status_counts": status_counts,
            "success_2xx": success_2xx,
            "distinct_bodies": len(unique_bodies),
            "anomalies": anomalies,
            "potential_concurrency_issue": bool(
                method_u not in {"GET", "HEAD", "OPTIONS"} and success_2xx > 1
            ),
            "request_headers": redact_headers(base_headers),
            "request_body_preview": (
                redact_value(_redact_body_obj(json_body)) if json_body is not None else None
            ),
            "responses": responses,
            "_untrusted": True,
        }
    finally:
        try:
            sock.close()
        except OSError:
            pass


# ---------------------------------------------------------------------------
# RFC 6455 WebSocket Observer
# ---------------------------------------------------------------------------

def _ws_encode_frame(opcode: int, payload: bytes, *, masked: bool = True) -> bytes:
    header = bytearray([0x80 | (opcode & 0x0F)])
    length = len(payload)
    mask_bit = 0x80 if masked else 0x00
    if length < 126:
        header.append(mask_bit | length)
    elif length < 65536:
        header.append(mask_bit | 126)
        header.extend(struct.pack("!H", length))
    else:
        header.append(mask_bit | 127)
        header.extend(struct.pack("!Q", length))
    if masked:
        mask_key = os.urandom(4)
        header.extend(mask_key)
        masked_payload = bytes(b ^ mask_key[i % 4] for i, b in enumerate(payload))
        return bytes(header) + masked_payload
    return bytes(header) + payload


def _ws_read_frame(sock: socket.socket, deadline: float) -> tuple[int, bytes]:
    b1, b2 = _recv_exact(sock, 2, deadline)
    opcode = b1 & 0x0F
    is_masked = bool(b2 & 0x80)
    length = b2 & 0x7F
    if length == 126:
        length = struct.unpack("!H", _recv_exact(sock, 2, deadline))[0]
    elif length == 127:
        length = struct.unpack("!Q", _recv_exact(sock, 8, deadline))[0]
    if length > MAX_WS_FRAME_BYTES:
        raise ProtocolTransportError(f"WebSocket frame exceeds {MAX_WS_FRAME_BYTES} bytes")
    mask_key = _recv_exact(sock, 4, deadline) if is_masked else b""
    payload = _recv_exact(sock, length, deadline) if length else b""
    if is_masked:
        payload = bytes(b ^ mask_key[i % 4] for i, b in enumerate(payload))
    return opcode, payload


def observe_websocket(
    *,
    url: str,
    headers: Mapping[str, Any] | None = None,
    origin: str | None = None,
    subprotocols: Sequence[str] = (),
    send_messages: Sequence[Any] = (),
    max_receive: int = 10,
    timeout: float = 10.0,
    scope: Any = None,
    run_scope: Sequence[str] | None = None,
    intent_scope: Sequence[str] | None = None,
    parse_scope_entry: Any = None,
    normalize_scope_path: Any = None,
    network_guard: NetworkGuard | None = None,
    identity_label: str | None = None,
    fingerprint_salt: str = "",
) -> dict[str, Any]:
    """Perform a scope-checked RFC 6455 WebSocket handshake and frame exchange."""
    assert_not_killed("observe_websocket")
    split = urlsplit(str(url or "").strip())
    if split.scheme not in {"ws", "wss"} or not split.hostname:
        raise ProtocolTransportError("WebSocket URL must use ws:// or wss:// scheme")
    if len(send_messages) > MAX_WS_MESSAGES:
        raise ProtocolTransportError(f"send_messages exceeds cap of {MAX_WS_MESSAGES}")
    max_recv = max(0, min(int(max_receive), MAX_WS_MESSAGES))

    http_equiv = ("https://" if split.scheme == "wss" else "http://") + split.netloc + (split.path or "/")
    if split.query:
        http_equiv += f"?{split.query}"
    try:
        parsed = parse_strict_url(http_equiv)
    except AmbiguousURLError as exc:
        raise ProtocolTransportError(f"invalid WebSocket URL: {exc}") from exc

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
            raise ProtocolTransportError(f"WebSocket URL outside frozen run scope: {_redact_url(http_equiv)}")
        if not url_within_scope(parsed, i_scope, p_entry, n_path):
            raise ProtocolTransportError(f"WebSocket URL outside intent scope: {_redact_url(http_equiv)}")
        hosts = explicit_scope_hosts(r_scope, p_entry) & explicit_scope_hosts(i_scope, p_entry)
        effective_scope = _ExplicitScope(hosts)
    elif scope is not None and not scope.allows(parsed.host):
        raise ProtocolTransportError(f"WebSocket host {parsed.host!r} outside authorized scope")

    port = parsed.port or (443 if split.scheme == "wss" else 80)
    guard = network_guard or NetworkGuard()
    allowed, reason, addresses = guard.resolve_checked(parsed.host, port, scope=effective_scope)
    if not allowed or not addresses:
        raise ProtocolTransportError(f"network guard blocked WebSocket destination: {reason}")

    clean_headers = validate_headers(dict(headers) if headers else None)
    if origin:
        clean_headers["Origin"] = str(origin)
    auth_fps = _compute_auth_fingerprints(clean_headers, salt=fingerprint_salt or parsed.host)

    ws_key = base64.b64encode(secrets.token_bytes(16)).decode("ascii")
    expected_accept = base64.b64encode(
        hashlib.sha1((ws_key + _WS_GUID).encode("ascii")).digest()
    ).decode("ascii")

    path_q = split.path or "/"
    if split.query:
        path_q = f"{path_q}?{split.query}"
    default_port = 443 if split.scheme == "wss" else 80
    host_hdr = f"{parsed.host}:{port}" if port != default_port else parsed.host

    req_lines = [
        f"GET {path_q} HTTP/1.1",
        f"Host: {host_hdr}",
        "Upgrade: websocket",
        "Connection: Upgrade",
        f"Sec-WebSocket-Key: {ws_key}",
        "Sec-WebSocket-Version: 13",
    ]
    if subprotocols:
        req_lines.append("Sec-WebSocket-Protocol: " + ", ".join(str(p) for p in subprotocols))
    for k, v in clean_headers.items():
        if k.lower() not in {"host", "upgrade", "connection", "sec-websocket-key", "sec-websocket-version"}:
            req_lines.append(f"{k}: {v}")
    handshake = ("\r\n".join(req_lines) + "\r\n\r\n").encode("latin-1")

    started = time.monotonic()
    deadline = started + timeout
    sock: socket.socket | None = None
    last_err: Exception | None = None
    for addr in addresses:
        family = socket.AF_INET6 if ":" in addr else socket.AF_INET
        cand = socket.socket(family, socket.SOCK_STREAM)
        cand.settimeout(timeout)
        try:
            cand.connect((addr, port))
            if split.scheme == "wss":
                ctx = ssl.create_default_context()
                sock = ctx.wrap_socket(cand, server_hostname=parsed.host)
            else:
                sock = cand
            break
        except OSError as exc:
            last_err = exc
            try:
                cand.close()
            except OSError:
                pass
    if sock is None:
        raise ProtocolTransportError(f"WebSocket connect failed: {last_err}")

    try:
        sock.sendall(handshake)
        raw_head = bytearray()
        while b"\r\n\r\n" not in raw_head and len(raw_head) < 16_384:
            raw_head.extend(_recv_exact(sock, 1, deadline))
        sep = raw_head.find(b"\r\n\r\n")
        head_lines = raw_head[:sep].decode("latin-1", errors="replace").split("\r\n")
        status_code = 0
        if head_lines:
            parts = head_lines[0].split(" ", 2)
            if len(parts) >= 2 and parts[1].isdigit():
                status_code = int(parts[1])
        resp_hdrs: dict[str, str] = {}
        for line in head_lines[1:]:
            if ":" in line:
                k, _, v = line.partition(":")
                resp_hdrs[k.strip()] = v.strip()

        accept_hdr = next(
            (v for k, v in resp_hdrs.items() if k.lower() == "sec-websocket-accept"),
            "",
        )
        upgraded = status_code == 101 and accept_hdr == expected_accept
        sent_log: list[str] = []
        received_log: list[dict[str, Any]] = []

        if upgraded:
            for msg in send_messages:
                text = (
                    msg if isinstance(msg, str)
                    else json.dumps(msg, separators=(",", ":"))
                )
                sock.sendall(_ws_encode_frame(0x1, text.encode("utf-8"), masked=True))
                sent_log.append(str(redact_value(text[:512])))

            while len(received_log) < max_recv and time.monotonic() < deadline:
                try:
                    op, payload = _ws_read_frame(sock, min(deadline, time.monotonic() + 1.5))
                except (TimeoutError, EOFError, OSError):
                    break
                if op == 0x9:  # PING -> reply PONG
                    try:
                        sock.sendall(_ws_encode_frame(0xA, payload, masked=True))
                    except OSError:
                        pass
                    continue
                if op == 0x8:  # CLOSE
                    received_log.append({"opcode": "close", "bytes": len(payload)})
                    break
                if op in (0x1, 0x2):
                    text_val = (
                        payload.decode("utf-8", errors="replace") if op == 0x1
                        else base64.b64encode(payload).decode("ascii")
                    )
                    received_log.append({
                        "opcode": "text" if op == 0x1 else "binary",
                        "bytes": len(payload),
                        "sha256": hashlib.sha256(payload).hexdigest(),
                        "preview": str(redact_value(text_val[:1024])),
                    })

            try:
                sock.sendall(_ws_encode_frame(0x8, b"", masked=True))
            except OSError:
                pass

        return {
            "url": _redact_url(http_equiv).replace("http://", "ws://", 1).replace("https://", "wss://", 1),
            "handshake_status": status_code,
            "upgraded": upgraded,
            "accept_valid": accept_hdr == expected_accept,
            "origin_sent": origin,
            "identity_label": identity_label,
            "auth_fingerprints": auth_fps,
            "request_headers": redact_headers(clean_headers),
            "response_headers": redact_headers(resp_hdrs),
            "sent_count": len(sent_log),
            "sent_previews": sent_log,
            "received_count": len(received_log),
            "received_messages": received_log,
            "elapsed_ms": round((time.monotonic() - started) * 1000),
            "_untrusted": True,
        }
    finally:
        try:
            sock.close()
        except OSError:
            pass


def add_ws_observe_parser(sub: argparse._SubParsersAction[Any]) -> None:
    """Register ``lasr ws-observe`` CLI command."""
    p = sub.add_parser(
        "ws-observe",
        help="perform a scope-checked RFC 6455 WebSocket handshake and frame observation",
    )
    p.add_argument("--url", required=True, help="authorized ws:// or wss:// URL")
    p.add_argument("--origin", default=None, help="Origin header to send on upgrade")
    p.add_argument("--headers-json", default=None, help="JSON object of upgrade headers")
    p.add_argument("--send", action="append", default=[], help="text/JSON message to send (repeatable)")
    p.add_argument("--max-receive", type=int, default=5)
    p.add_argument("--timeout", type=float, default=5.0)
    p.add_argument("--allow-private", action="store_true")
    p.add_argument("--json", action="store_true")


def cmd_ws_observe(args: argparse.Namespace) -> None:
    from .tools import HuntScope
    headers = json.loads(args.headers_json) if args.headers_json else None
    http_equiv = args.url.replace("wss://", "https://", 1).replace("ws://", "http://", 1)
    report = observe_websocket(
        url=args.url,
        headers=headers,
        origin=args.origin,
        send_messages=args.send,
        max_receive=args.max_receive,
        timeout=args.timeout,
        scope=HuntScope.build(http_equiv),
        network_guard=NetworkGuard(allow_private=bool(args.allow_private)),
    )
    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
        return
    print(
        f"ws-observe {report['url']} status={report['handshake_status']} "
        f"upgraded={report['upgraded']} recv={report['received_count']}"
    )
