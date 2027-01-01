"""GraphQL subscription and file-upload mutation XSS lanes.

Extension of ``xss_graphql`` (stored mutations) covering the two
GraphQL surfaces it does not: live subscription events pushed over a
WebSocket, and ``Upload`` scalar mutations sent as GraphQL multipart
requests (operations / map / file parts, the Apollo upload spec)
carrying an SVG canary.

Subscription lane: subscribe as the viewer, plant a marker through
the paired content mutation as the planter, require the marker back
in a subscription event (proves the event channel carries planter
content to viewers), then plant payloads, require the nonce in an
event, and confirm execution on a render page through the injected
confirmer with a benign negative control, same gate as every lane.
Without a render page / confirmer the finding is ``reflected``
(event carried the payload raw), never ``confirmed``.

Upload lane: mutations with an ``Upload`` / ``File`` scalar argument
(or operator-assisted specs) receive SVG canary files; the uploaded
URL is recovered from the response, fetched as viewer, and confirmed
the same way, with a benign SVG negative control.

Coordinator wiring (not done here)::

    from .xss_graphql_ext import (GraphQLExtConfig, GraphQLExtLane)
    lane = GraphQLExtLane(
        GraphQLExtConfig(endpoint=endpoint_url,
                         render_urls=tuple(routes),
                         assisted_subscriptions=cfg.get(
                             "graphql_subscriptions", ()),
                         assisted_uploads=cfg.get(
                             "graphql_upload_mutations", ())),
        post_json=lambda url, payload, identity:
            fetcher.request_json("POST", url, payload,
                                 identity=identity),
        post_multipart=lambda url, body, ctype, identity:
            fetcher.post_multipart(url, body, ctype,
                                   identity=identity),
        fetch_page=lambda url, identity:
            fetcher.fetch(url, identity=identity),
        confirm=confirm_as_viewer,
        headers_provider=identity_headers,   # viewer WS handshake
        register_plant=scanner.plants.append)
    findings.extend(lane.run(schema_payload=introspection_json))
    stats.update(lane.stats)

The WebSocket client is stdlib-only (RFC 6455 client frames,
graphql-transport-ws and legacy graphql-ws dialects) so the lane
adds no dependency. Scope, budget, rate, and identification for
HTTP stay with the injected fetcher; the WS handshake carries the
identification header and viewer identity headers, and the endpoint
host must match the HTTP endpoint host unless explicitly overridden.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import secrets
import socket
import ssl
import struct
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable
from urllib.parse import urlsplit, urlunsplit

from .network_guard import NetworkGuard, connect_pinned_addresses
from .url_policy import AmbiguousURLError, parse_strict_url
from .xss_graphql import (
    GraphQLFieldPath,
    assisted_field_path,
    build_assisted_mutation,
    build_mutation,
    classify_mutations,
    cleanup_mutation_for,
    default_payloads,
    extract_plant_id,
    graphql_errors,
    parse_introspection,
    selection_for,
    split_words,
)
from .xss_upload import (
    benign_svg,
    extract_uploaded_urls,
    svg_payloads,
    validate_upload_filename,
)

IDENTIFY_HEADER = ("X-Bug-Bounty", "Ini-Amin")
UPLOAD_SCALARS = {"Upload", "File", "UploadedFile"}
_SENSITIVE_WORDS = frozenset({
    "admin", "payment", "pay", "checkout", "order", "wallet",
    "transfer", "password", "token", "auth", "login", "session",
    "secret", "credential", "credentials", "billing", "card",
    "invoice", "refund", "kyc", "otp",
})
_WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _new_nonce() -> str:
    return "lasr" + secrets.token_hex(6)


def ws_url_for(endpoint: str, override: str = "") -> str:
    """WebSocket URL for an HTTP GraphQL endpoint (same host/path)."""
    if override:
        parts = urlsplit(override)
        if parts.scheme not in ("ws", "wss") or not parts.hostname:
            raise ValueError(f"invalid websocket endpoint: {override}")
        return override
    parts = urlsplit(endpoint)
    scheme = {"http": "ws", "https": "wss"}.get(parts.scheme)
    if scheme is None or not parts.hostname:
        raise ValueError(f"invalid graphql endpoint: {endpoint}")
    return urlunsplit((scheme, parts.netloc, parts.path or "/graphql",
                       parts.query, ""))


# ---------------------------------------------------------------------------
# Minimal RFC 6455 client (stdlib only)
# ---------------------------------------------------------------------------

class WebSocketError(RuntimeError):
    pass


MAX_WS_FRAME_BYTES = 8 * 1024 * 1024
MAX_WS_MESSAGE_BYTES = 16 * 1024 * 1024


class WebSocketClient:
    """Blocking text-frame WebSocket client, enough for GraphQL WS."""

    def __init__(self, url: str, *, headers: dict[str, str] | None = None,
                 subprotocols: tuple[str, ...] = (
                     "graphql-transport-ws", "graphql-ws"),
                 timeout: float = 10.0,
                 scope: Any = None, network_guard: Any = None):
        self.url = url
        self.timeout = timeout
        self.subprotocol = ""
        self._buffer = b""
        self._fragments: list[bytes] = []
        parts = urlsplit(url)
        if parts.scheme not in {"ws", "wss"} or not parts.hostname:
            raise WebSocketError("only absolute ws(s) URLs are accepted")
        http_url = urlunsplit((
            "http" if parts.scheme == "ws" else "https",
            parts.netloc, parts.path or "/", parts.query, ""))
        try:
            strict = parse_strict_url(http_url)
        except AmbiguousURLError as exc:
            raise WebSocketError(f"ambiguous websocket URL: {exc}") from exc
        host = strict.host
        port = strict.port or (443 if parts.scheme == "wss" else 80)
        if scope is not None:
            if not scope.allows(host):
                raise WebSocketError(f"out_of_scope: {host}")
            guard = (network_guard if network_guard is not None
                     else NetworkGuard())
            allowed, reason, addresses = guard.resolve_checked(
                host, port, scope=scope)
            if not allowed:
                raise WebSocketError(f"{reason}: {host}")
        else:
            addresses = [host]
        raw = connect_pinned_addresses(addresses, port, timeout=timeout)
        if parts.scheme == "wss":
            raw = ssl.create_default_context().wrap_socket(
                raw, server_hostname=host)
        self._sock = raw
        self._sock.settimeout(timeout)
        self._handshake(parts, host, port, headers or {}, subprotocols)

    def _handshake(self, parts: Any, host: str, port: int,
                   headers: dict[str, str],
                   subprotocols: tuple[str, ...]) -> None:
        key = base64.b64encode(os.urandom(16)).decode("ascii")
        path = parts.path or "/"
        if parts.query:
            path += "?" + parts.query
        lines = [
            f"GET {path} HTTP/1.1",
            f"Host: {host}:{port}",
            "Upgrade: websocket",
            "Connection: Upgrade",
            f"Sec-WebSocket-Key: {key}",
            "Sec-WebSocket-Version: 13",
        ]
        if subprotocols:
            lines.append("Sec-WebSocket-Protocol: "
                         + ", ".join(subprotocols))
        lines.append(f"{IDENTIFY_HEADER[0]}: {IDENTIFY_HEADER[1]}")
        for name, value in headers.items():
            if name.lower() not in ("host", "upgrade", "connection",
                                    "sec-websocket-key",
                                    "sec-websocket-version",
                                    "sec-websocket-protocol"):
                lines.append(f"{name}: {value}")
        self._sock.sendall(("\r\n".join(lines) + "\r\n\r\n").encode())
        response = b""
        while b"\r\n\r\n" not in response:
            chunk = self._sock.recv(4096)
            if not chunk:
                raise WebSocketError("websocket handshake closed")
            response += chunk
            if len(response) > 65536:
                raise WebSocketError("websocket handshake too large")
        head, _, rest = response.partition(b"\r\n\r\n")
        self._buffer = rest
        status_line = head.split(b"\r\n", 1)[0].decode("latin-1")
        if " 101" not in status_line:
            raise WebSocketError(
                f"websocket upgrade refused: {status_line}")
        expected = base64.b64encode(hashlib.sha1(
            (key + _WS_GUID).encode()).digest()).decode("ascii")
        header_map: dict[str, str] = {}
        for line in head.split(b"\r\n")[1:]:
            if b":" in line:
                raw_name, raw_value = line.split(b":", 1)
                header_map[raw_name.strip().lower().decode("latin-1")] = \
                    raw_value.strip().decode("latin-1")
        accept = header_map.get("sec-websocket-accept", "")
        if accept and accept != expected:
            raise WebSocketError("websocket accept key mismatch")
        self.subprotocol = header_map.get("sec-websocket-protocol", "")

    def _send_frame(self, opcode: int, payload: bytes) -> None:
        mask = os.urandom(4)
        masked = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
        length = len(payload)
        if length < 126:
            header = struct.pack("!BB", 0x80 | opcode, 0x80 | length)
        elif length < 65536:
            header = struct.pack("!BBH", 0x80 | opcode, 0x80 | 126,
                                 length)
        else:
            header = struct.pack("!BBQ", 0x80 | opcode, 0x80 | 127,
                                 length)
        self._sock.sendall(header + mask + masked)

    def send_text(self, text: str) -> None:
        self._send_frame(0x1, text.encode("utf-8"))

    def _recv_exact(self, count: int) -> bytes:
        while len(self._buffer) < count:
            chunk = self._sock.recv(65536)
            if not chunk:
                raise WebSocketError("websocket closed by peer")
            self._buffer += chunk
        out, self._buffer = self._buffer[:count], self._buffer[count:]
        return out

    def recv_text(self, timeout: float | None = None) -> str | None:
        """Next complete text message, or None on timeout/close."""
        deadline = time.monotonic() + (
            self.timeout if timeout is None else timeout)
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return None
            self._sock.settimeout(remaining)
            try:
                first, second = self._recv_exact(2)
            except (socket.timeout, TimeoutError):
                return None
            fin = bool(first & 0x80)
            opcode = first & 0x0F
            masked = bool(second & 0x80)
            length = second & 0x7F
            if length == 126:
                length = struct.unpack("!H", self._recv_exact(2))[0]
            elif length == 127:
                length = struct.unpack("!Q", self._recv_exact(8))[0]
            if length > MAX_WS_FRAME_BYTES:
                raise WebSocketError("websocket frame exceeds size limit")
            mask = self._recv_exact(4) if masked else b""
            payload = self._recv_exact(length) if length else b""
            if masked:
                payload = bytes(b ^ mask[i % 4]
                                for i, b in enumerate(payload))
            if opcode == 0x9:  # ping -> pong
                self._send_frame(0xA, payload)
                continue
            if opcode == 0x8:  # close
                return None
            if opcode in (0x1, 0x2, 0x0):
                self._fragments.append(payload)
                if fin:
                    message = b"".join(self._fragments)
                    self._fragments = []
                    return message.decode("utf-8", "replace")
                continue
            # pong and unknown control frames: keep waiting

    def close(self) -> None:
        try:
            self._send_frame(0x8, b"")
        except OSError:
            pass
        try:
            self._sock.close()
        except OSError:
            pass


class GraphQLSubscriptionClient:
    """graphql-transport-ws with legacy graphql-ws fallback dialect.

    The dialect is chosen from the negotiated subprotocol; when the
    server selects none, graphql-transport-ws is assumed (the
    current standard).
    """

    def __init__(self, url: str, *, headers: dict[str, str] | None = None,
                 timeout: float = 10.0,
                 ws_factory: Callable[..., Any] | None = None,
                 scope: Any = None, network_guard: Any = None):
        if ws_factory is not None:
            self.ws = ws_factory(url, headers=headers or {}, timeout=timeout)
        else:
            self.ws = WebSocketClient(
                url, headers=headers or {}, timeout=timeout,
                scope=scope, network_guard=network_guard)
        negotiated = getattr(self.ws, "subprotocol", "") or ""
        self.legacy = negotiated == "graphql-ws"
        self._next_id = 0

    def _send(self, message: dict[str, Any]) -> None:
        self.ws.send_text(json.dumps(message))

    def connect(self, timeout: float = 10.0) -> bool:
        try:
            self._send({"type": "connection_init", "payload": {}})
        except (OSError, WebSocketError, TimeoutError):
            return False
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            try:
                raw = self.ws.recv_text(
                    timeout=max(0.1, deadline - time.monotonic()))
            except (OSError, WebSocketError, TimeoutError):
                return False
            if raw is None:
                return False
            try:
                message = json.loads(raw)
            except ValueError:
                continue
            if not isinstance(message, dict):
                continue
            if message.get("type") == "connection_ack":
                return True
            if message.get("type") in ("connection_error", "error"):
                return False
        return False

    def subscribe(self, document: str,
                  variables: dict[str, Any] | None = None) -> str:
        self._next_id += 1
        sub_id = str(self._next_id)
        if self.legacy:
            self._send({"id": sub_id, "type": "start",
                        "payload": {"query": document,
                                    "variables": variables or {}}})
        else:
            self._send({"id": sub_id, "type": "subscribe",
                        "payload": {"query": document,
                                    "variables": variables or {}}})
        return sub_id

    def next_event(self, timeout: float) -> dict[str, Any] | None:
        """Next subscription payload (data dict), or None."""
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            raw = self.ws.recv_text(
                timeout=max(0.1, deadline - time.monotonic()))
            if raw is None:
                return None
            try:
                message = json.loads(raw)
            except ValueError:
                continue
            mtype = message.get("type")
            if mtype in ("ping", "ka"):
                if mtype == "ping" and not self.legacy:
                    self._send({"type": "pong"})
                continue
            if mtype in ("next", "data"):
                payload = message.get("payload") or {}
                return payload if isinstance(payload, dict) else {}
            if mtype in ("error", "complete"):
                return {"__error__": message.get("payload")}
        return None

    def close(self) -> None:
        try:
            self.ws.close()
        except Exception:
            pass


# ---------------------------------------------------------------------------
# Schema helpers (pure)
# ---------------------------------------------------------------------------

def subscription_fields(
        introspection: Any) -> list[dict[str, Any]]:
    """Subscription root fields from a raw introspection payload."""
    data = introspection.get("data") if isinstance(
        introspection, dict) else None
    schema_node = data.get("__schema") if isinstance(data, dict) else None
    if not isinstance(schema_node, dict):
        return []
    sub_name = (schema_node.get("subscriptionType") or {}).get("name")
    if not sub_name:
        return []
    types = {t.get("name"): t for t in schema_node.get("types") or []
             if isinstance(t, dict)}
    root = types.get(sub_name) or {}
    out = []
    for raw in root.get("fields") or []:
        if not isinstance(raw, dict) or not raw.get("name"):
            continue
        name = str(raw["name"])
        if set(split_words(name)) & _SENSITIVE_WORDS:
            continue
        out.append({"name": name, "raw": raw,
                    "return_type": _named_type(raw.get("type"))})
    return out


def _named_type(node: Any) -> str:
    # Bound the walk: an adversarial schema can nest ofType arbitrarily deep.
    for _ in range(32):
        if not isinstance(node, dict):
            return ""
        if node.get("name"):
            return str(node["name"])
        node = node.get("ofType")
    return ""


def subscription_selection(schema: Any, return_type: str) -> str:
    """Selection set carrying string leaves of the event type."""
    gql_type = schema.type_named(return_type) if schema else None
    if gql_type is None or not gql_type.fields:
        return " { id }"
    leaves = [f.name for f in gql_type.fields
              if f.type_ref.named_type() in ("String", "ID")
              and not any(a.required for a in f.args)]
    # Content leaves first, id always when present.
    preferred = [n for n in leaves if n not in ("id", "_id")]
    chosen = (["id"] if "id" in leaves else []) + preferred[:6]
    if not chosen:
        return " { __typename }"
    return " { " + " ".join(chosen) + " }"


def build_subscription_document(name: str, selection: str,
                                variables: dict[str, Any] | None = None,
                                arg_types: dict[str, str] | None = None
                                ) -> str:
    variables = variables or {}
    arg_types = arg_types or {}
    declarations = [f"${k}: {arg_types.get(k, 'String')}"
                    for k in variables]
    assignments = [f"{k}: ${k}" for k in variables]
    decl = f"({', '.join(declarations)})" if declarations else ""
    call = f"({', '.join(assignments)})" if assignments else ""
    return (f"subscription LasrSub{decl} "
            f"{{ {name}{call}{selection} }}")


def upload_mutations(schema: Any) -> list[dict[str, Any]]:
    """Mutations taking an Upload/File scalar argument (direct or
    nested one input level), sensitive names excluded."""
    out: list[dict[str, Any]] = []
    if schema is None:
        return out
    for mutation in schema.mutation_fields():
        if set(split_words(mutation.name)) & _SENSITIVE_WORDS:
            continue
        for arg in mutation.args:
            named = arg.type_ref.named_type()
            if named in UPLOAD_SCALARS:
                out.append({"mutation": mutation.name,
                            "file_path": (arg.name,),
                            "arg_types": {a.name: str(a.type_ref)
                                          for a in mutation.args}})
                break
            gql_type = schema.type_named(named)
            if gql_type is not None and gql_type.kind == "INPUT_OBJECT":
                hit = next((f for f in gql_type.input_fields
                            if f.type_ref.named_type()
                            in UPLOAD_SCALARS), None)
                if hit is not None:
                    out.append({"mutation": mutation.name,
                                "file_path": (arg.name, hit.name),
                                "arg_types": {a.name: str(a.type_ref)
                                              for a in mutation.args}})
                    break
    return out


def build_graphql_upload_body(mutation: str, file_path: tuple[str, ...],
                              filename: str, content: bytes,
                              content_type: str = "image/svg+xml",
                              extra_variables: dict[str, Any] | None = None,
                              arg_types: dict[str, str] | None = None,
                              selection: str = " { id }"
                              ) -> tuple[bytes, str]:
    """GraphQL multipart request body (operations / map / file).

    Returns (body, content_type_header). The file variable is null
    in operations and bound through the map part, per spec.
    """
    validate_upload_filename(filename)
    variables: dict[str, Any] = dict(extra_variables or {})
    node: dict[str, Any] = variables
    for part in file_path[:-1]:
        node = node.setdefault(part, {})
    node[file_path[-1]] = None
    arg_types = dict(arg_types or {})
    top = file_path[0]
    arg_types.setdefault(top, "Upload!" if len(file_path) == 1
                         else "UploadInput!")
    declarations = [f"${k}: {arg_types.get(k, 'String')}"
                    for k in variables]
    assignments = [f"{k}: ${k}" for k in variables]
    document = (f"mutation LasrUpload({', '.join(declarations)}) "
                f"{{ {mutation}({', '.join(assignments)})"
                f"{selection} }}")
    operations = {"query": document, "variables": variables,
                  "operationName": "LasrUpload"}
    file_map = {"0": ["variables." + ".".join(file_path)]}
    boundary = "lasr" + secrets.token_hex(12)
    chunks: list[bytes] = []

    def add_part(name: str, value: bytes, filename_: str = "",
                 ctype: str = "") -> None:
        disposition = f'form-data; name="{name}"'
        if filename_:
            disposition += f'; filename="{filename_}"'
        head = (f"--{boundary}\r\nContent-Disposition: {disposition}\r\n")
        if ctype:
            head += f"Content-Type: {ctype}\r\n"
        chunks.append(head.encode() + b"\r\n" + value + b"\r\n")

    add_part("operations", json.dumps(operations).encode(),
             ctype="application/json")
    add_part("map", json.dumps(file_map).encode(),
             ctype="application/json")
    add_part("0", content, filename_=filename, ctype=content_type)
    chunks.append(f"--{boundary}--\r\n".encode())
    return b"".join(chunks), f"multipart/form-data; boundary={boundary}"


# ---------------------------------------------------------------------------
# Lane runner (dependencies injected by the coordinator)
# ---------------------------------------------------------------------------

@dataclass
class GraphQLExtConfig:
    endpoint: str
    ws_endpoint: str = ""  # default: ws(s) twin of endpoint
    render_urls: tuple[str, ...] = ()
    # Assisted specs when introspection is disabled:
    # subscriptions: [{"subscription": "commentAdded",
    #                  "selection": " { id body }",
    #                  "plant": {"mutation": "createComment",
    #                            "field": "input.body",
    #                            "input_type": "CreateCommentInput"}}]
    # uploads: [{"mutation": "uploadAvatar", "field": "file",
    #            "arg_type": "Upload!"}]
    assisted_subscriptions: tuple[dict[str, Any], ...] = ()
    assisted_uploads: tuple[dict[str, Any], ...] = ()
    extra_variables: dict[str, Any] = field(default_factory=dict)
    max_subscriptions: int = 4
    max_upload_mutations: int = 4
    max_payloads_per_point: int = 4
    max_plants: int = 20
    event_timeout: float = 8.0
    scope: Any = None
    network_guard: Any = None
    planter: str | None = "A"
    viewer: str | None = "B"

    def __post_init__(self) -> None:
        self.max_subscriptions = max(0, int(self.max_subscriptions))
        self.max_upload_mutations = max(
            0, int(self.max_upload_mutations))
        self.max_payloads_per_point = max(
            1, int(self.max_payloads_per_point))
        self.max_plants = max(0, int(self.max_plants))
        self.event_timeout = max(0.5, float(self.event_timeout))


class GraphQLExtLane:
    """Subscription-event and upload-mutation XSS lane.

    Injected dependencies (see module docstring for wiring):
    ``post_json(url, payload, identity)`` and
    ``post_multipart(url, body, content_type, identity)`` return
    duck-typed responses (status, body, final_url, headers, parsed);
    ``fetch_page(url, identity)`` likewise; ``confirm(url, nonce)``
    returns a verdict dict with ``executed``; ``headers_provider``
    supplies viewer headers for the WS handshake; ``ws_factory``
    overrides the WebSocket client (tests); ``register_plant``
    receives every plant dict; ``can_plant()`` enforces a shared cap.
    """

    def __init__(self, config: GraphQLExtConfig, *, post_json: Callable,
                 post_multipart: Callable | None = None,
                 fetch_page: Callable | None = None,
                 confirm: Callable | None = None,
                 headers_provider: Callable | None = None,
                 ws_factory: Callable | None = None,
                 register_plant: Callable | None = None,
                 can_plant: Callable[[], bool] | None = None,
                 payloads_fn: Callable | None = None,
                 nonce_factory: Callable[[], str] = _new_nonce):
        self.config = config
        self.post_json = post_json
        self.post_multipart = post_multipart
        self.fetch_page = fetch_page
        self.confirm = confirm
        self.headers_provider = headers_provider
        self.ws_factory = ws_factory
        self.register_plant = register_plant
        self.can_plant = can_plant
        self.payloads_fn = payloads_fn or default_payloads
        self.nonce_factory = nonce_factory
        self.plants: list[dict[str, Any]] = []
        self.stats: dict[str, Any] = {
            "graphql_subscriptions_tried": 0,
            "graphql_subscription_events": 0,
            "graphql_subscription_confirmed": 0,
            "graphql_upload_mutations_tried": 0,
            "graphql_upload_accepted": 0,
            "graphql_upload_confirmed": 0,
            "graphql_ext_plants": 0,
            "graphql_ext_browser_confirms": 0,
            "graphql_ext_fetch_errors": 0,
            "graphql_ext_budget_exhausted": False,
        }
        self._plant_count = 0

    # -- plumbing ------------------------------------------------------

    def _label(self, identity: str | None) -> str:
        return identity if identity else "anonymous"

    def _register(self, plant: dict[str, Any]) -> dict[str, Any]:
        self.plants.append(plant)
        self._plant_count += 1
        self.stats["graphql_ext_plants"] += 1
        if self.register_plant is not None:
            self.register_plant(plant)
        return plant

    def _may_plant(self) -> bool:
        if self._plant_count >= self.config.max_plants:
            return False
        return self.can_plant is None or bool(self.can_plant())

    def _call(self, fn: Callable, *args: Any) -> Any | None:
        try:
            return fn(*args)
        except Exception as exc:
            if type(exc).__name__ == "BudgetExhausted":
                self.stats["graphql_ext_budget_exhausted"] = True
            self.stats["graphql_ext_fetch_errors"] += 1
            return None

    @staticmethod
    def _parsed(response: Any) -> Any:
        parsed = getattr(response, "parsed", None)
        if parsed is not None:
            return parsed
        body = getattr(response, "body", "") or ""
        try:
            return json.loads(body)
        except (ValueError, TypeError):
            return None

    def _graphql(self, document: str, variables: dict[str, Any],
                 identity: str | None) -> tuple[Any, Any]:
        response = self._call(
            self.post_json, self.config.endpoint,
            {"query": document, "variables": variables}, identity)
        return response, self._parsed(response)

    def _confirm(self, url: str, nonce: str) -> dict[str, Any]:
        assert self.confirm is not None
        self.stats["graphql_ext_browser_confirms"] += 1
        verdict = self._call(self.confirm, url, nonce)
        return verdict if isinstance(verdict, dict) else {}

    # -- planting through the paired content mutation ------------------

    def _plant_value(self, schema: Any, plant_spec: dict[str, Any],
                     value: str, kind: str) -> dict[str, Any] | None:
        """Plant one value; returns the plant dict or None."""
        if not self._may_plant():
            return None
        field_path = plant_spec.get("field_path_obj")
        mutation_field = plant_spec.get("mutation_field")
        if field_path is not None and mutation_field is not None \
                and schema is not None:
            document, variables = build_mutation(
                schema, mutation_field, field_path, value,
                self.config.extra_variables)
        elif field_path is not None:
            document, variables = build_assisted_mutation(
                field_path, value, self.config.extra_variables)
        else:
            return None
        plant = self._register({
            "kind": kind, "token": value, "nonce": value,
            "endpoint": self.config.endpoint,
            "field": field_path.parameter, "graphql": True,
            "planter_identity": self._label(self.config.planter),
            "cleanup_status": "pending", "timestamp": _now(),
        })
        response, parsed = self._graphql(
            document, variables, self.config.planter)
        plant["status_code"] = getattr(response, "status", None)
        plant["plant_id"] = extract_plant_id(
            parsed, field_path.mutation)
        plant["errors"] = graphql_errors(parsed)
        return plant

    def _cleanup(self, schema: Any, plant_spec: dict[str, Any],
                 plants: list[dict[str, Any]]) -> str:
        """Delete own plants when a cleanup mutation is known."""
        ids = [p.get("plant_id") for p in plants
               if p.get("plant_id") is not None]
        if not ids:
            return "no_delete_path"
        cleanup_name = plant_spec.get("cleanup_mutation")
        cleanup_field = None
        if schema is not None:
            mutation_name = plant_spec["field_path_obj"].mutation
            cleanup_field = cleanup_mutation_for(schema, mutation_name)
            if cleanup_field is not None:
                cleanup_name = cleanup_field.name
        if not cleanup_name:
            return "no_delete_path"
        cleaned = 0
        for plant in plants:
            plant_id = plant.get("plant_id")
            if plant_id is None:
                continue
            if cleanup_field is not None and cleanup_field.args:
                arg = cleanup_field.args[0]
                document = (f"mutation LasrCleanup(${arg.name}: "
                            f"{arg.type_ref}) {{ {cleanup_name}"
                            f"({arg.name}: ${arg.name}) }}")
                variables = {arg.name: plant_id}
            else:
                document = ("mutation LasrCleanup($id: ID!) "
                            f"{{ {cleanup_name}(id: $id) }}")
                variables = {"id": plant_id}
            response, parsed = self._graphql(
                document, variables, self.config.planter)
            if response is not None and not graphql_errors(parsed):
                plant["cleanup_status"] = "cleaned"
                cleaned += 1
            else:
                plant["cleanup_status"] = "not_cleaned"
        return "cleaned" if cleaned == len(ids) else "not_cleaned"

    def _plant_spec_from_schema(self, schema: Any) -> dict[str, Any] | None:
        for classified in classify_mutations(schema):
            if classified.kind != "content" or not classified.field_paths:
                continue
            mutation_field = next(
                (m for m in schema.mutation_fields()
                 if m.name == classified.mutation), None)
            if mutation_field is None:
                continue
            return {"field_path_obj": classified.field_paths[0],
                    "mutation_field": mutation_field}
        return None

    # -- subscription lane ----------------------------------------------

    def _wait_event_with(self, client: GraphQLSubscriptionClient,
                         needle: str) -> dict[str, Any] | None:
        deadline = time.monotonic() + self.config.event_timeout
        while time.monotonic() < deadline:
            event = client.next_event(
                timeout=max(0.1, deadline - time.monotonic()))
            if event is None:
                return None
            if "__error__" in event:
                return None
            self.stats["graphql_subscription_events"] += 1
            if needle in json.dumps(event, default=str):
                return event
        return None

    def run_subscription(self, name: str, selection: str,
                         plant_spec: dict[str, Any],
                         schema: Any = None) -> dict[str, Any] | None:
        """One subscription field: marker, payload, negative control."""
        self.stats["graphql_subscriptions_tried"] += 1
        headers: dict[str, str] = {}
        if self.headers_provider is not None:
            headers = self.headers_provider(self.config.viewer) or {}
        try:
            client = GraphQLSubscriptionClient(
                ws_url_for(self.config.endpoint,
                           self.config.ws_endpoint),
                headers=headers, timeout=self.config.event_timeout,
                ws_factory=self.ws_factory, scope=self.config.scope,
                network_guard=self.config.network_guard)
        except Exception:
            self.stats["graphql_ext_fetch_errors"] += 1
            return None
        plants: list[dict[str, Any]] = []
        try:
            if not client.connect(timeout=self.config.event_timeout):
                self.stats["graphql_ext_fetch_errors"] += 1
                return None
            client.subscribe(
                build_subscription_document(name, selection))
            marker = self.nonce_factory() + "marker"
            plant = self._plant_value(schema, plant_spec, marker,
                                      "graphql-subscription-marker")
            if plant is None:
                return None
            plants.append(plant)
            if self._wait_event_with(client, marker) is None:
                return None  # event channel does not carry our content
            render_url = (self.config.render_urls[0]
                          if self.config.render_urls else "")
            for entry in self.payloads_fn(self.nonce_factory())[
                    :self.config.max_payloads_per_point]:
                nonce = self.nonce_factory()
                payload = entry["payload"].replace(
                    _nonce_in(entry["payload"]), nonce) \
                    if _nonce_in(entry["payload"]) else entry["payload"]
                # Rebuild with the real nonce when the ladder allows.
                rebuilt = [e for e in self.payloads_fn(nonce)
                           if e["name"] == entry["name"]]
                if rebuilt:
                    payload = rebuilt[0]["payload"]
                plant = self._plant_value(
                    schema, plant_spec, payload,
                    "graphql-subscription-payload")
                if plant is None:
                    return None
                plant["nonce"] = nonce
                plants.append(plant)
                event = self._wait_event_with(client, nonce)
                if event is None:
                    continue
                finding = self._subscription_finding(
                    name, plant_spec, entry["name"], payload, nonce,
                    render_url, event)
                if self.confirm is not None and render_url:
                    verdict = self._confirm(render_url, nonce)
                    finding["signals"].update(verdict.get("signals") or {})
                    finding["screenshot"] = verdict.get("screenshot")
                    if verdict.get("executed"):
                        benign_nonce = self.nonce_factory()
                        benign = self._plant_value(
                            schema, plant_spec,
                            f"lasr benign {benign_nonce}",
                            "graphql-subscription-negative")
                        if benign is not None:
                            plants.append(benign)
                            self._wait_event_with(client, benign_nonce)
                        control = self._confirm(render_url,
                                                benign_nonce)
                        finding["negative_control"] = {
                            "executed": bool(control.get("executed")),
                            "nonce": benign_nonce}
                        finding["status"] = (
                            "suspect" if control.get("executed")
                            else "confirmed")
                        if finding["status"] == "confirmed":
                            self.stats[
                                "graphql_subscription_confirmed"] += 1
                        finding["cleanup_status"] = self._cleanup(
                            schema, plant_spec, plants)
                        return finding
                finding["cleanup_status"] = self._cleanup(
                    schema, plant_spec, plants)
                return finding
            return None
        except (OSError, WebSocketError, TimeoutError, ValueError):
            self.stats["graphql_ext_fetch_errors"] += 1
            return None
        finally:
            client.close()

    def _subscription_finding(self, name: str,
                              plant_spec: dict[str, Any],
                              payload_name: str, payload: str,
                              nonce: str, render_url: str,
                              event: dict[str, Any]) -> dict[str, Any]:
        field_path: GraphQLFieldPath = plant_spec["field_path_obj"]
        return {
            "type": "stored-graphql-subscription",
            "status": "reflected",
            "url": self.config.endpoint,
            "method": "WS",
            "source": "graphql-subscription",
            "render_url": render_url or None,
            "render_via": "subscription-event",
            "parameter": field_path.parameter,
            "location": "stored-graphql-subscription",
            "contexts": ["subscription-event"],
            "chars": {},
            "occurrences": 1,
            "payload": payload,
            "payload_name": payload_name,
            "nonce": nonce,
            "signals": {"event_received": True},
            "screenshot": None,
            "negative_control": None,
            "planter_identity": self._label(self.config.planter),
            "viewer_identity": self._label(self.config.viewer),
            "marker": nonce,
            "cleanup_status": "pending",
            "timestamp": _now(),
            "graphql": {
                "endpoint": self.config.endpoint,
                "ws_endpoint": ws_url_for(
                    self.config.endpoint, self.config.ws_endpoint),
                "subscription": name,
                "mutation": field_path.mutation,
                "field_path": list(field_path.arg_path),
                "event": event,
            },
        }

    # -- upload mutation lane -------------------------------------------

    def run_upload_mutation(self, spec: dict[str, Any],
                            schema: Any = None) -> dict[str, Any] | None:
        if self.post_multipart is None:
            return None
        self.stats["graphql_upload_mutations_tried"] += 1
        mutation = str(spec["mutation"])
        file_path = tuple(spec["file_path"])
        selection = spec.get("selection") or " { id }"
        if schema is not None:
            mutation_field = next(
                (m for m in schema.mutation_fields()
                 if m.name == mutation), None)
            if mutation_field is not None:
                selection = selection_for(schema, mutation_field.type_ref)
        plants: list[dict[str, Any]] = []
        for variant in svg_payloads(self.nonce_factory())[
                :self.config.max_payloads_per_point]:
            if not self._may_plant():
                return None
            nonce = self.nonce_factory()
            rebuilt = [v for v in svg_payloads(nonce)
                       if v["name"] == variant["name"]][0]
            filename = f"lasr-{nonce}.svg"
            body, ctype = build_graphql_upload_body(
                mutation, file_path, filename,
                rebuilt["body"].encode(), arg_types=spec.get("arg_types"),
                selection=selection)
            plant = self._register({
                "kind": "graphql-upload-payload", "token": nonce,
                "nonce": nonce, "endpoint": self.config.endpoint,
                "field": ".".join((mutation, *file_path)),
                "filename": filename, "graphql": True,
                "planter_identity": self._label(self.config.planter),
                "cleanup_status": "pending", "timestamp": _now(),
            })
            plants.append(plant)
            response = self._call(self.post_multipart,
                                  self.config.endpoint, body, ctype,
                                  self.config.planter)
            if response is None:
                continue
            plant["status_code"] = getattr(response, "status", None)
            parsed = self._parsed(response)
            if graphql_errors(parsed):
                plant["errors"] = graphql_errors(parsed)
                continue
            urls = extract_uploaded_urls(
                response, filename=filename, nonce=nonce)
            if not urls:
                continue
            self.stats["graphql_upload_accepted"] += 1
            uploaded_url = urls[0]
            plant["uploaded_url"] = uploaded_url
            plant["plant_id"] = extract_plant_id(parsed, mutation)
            finding = {
                "type": "graphql-upload",
                "status": "reflected",
                "url": self.config.endpoint,
                "method": "POST",
                "source": "graphql-upload-mutation",
                "render_url": uploaded_url,
                "render_via": "uploaded-file",
                "parameter": ".".join((mutation, *file_path)),
                "location": "graphql-upload",
                "contexts": ["svg-document"],
                "chars": {},
                "occurrences": 1,
                "payload": rebuilt["body"],
                "payload_name": rebuilt["name"],
                "nonce": nonce,
                "signals": {"upload_accepted": True},
                "screenshot": None,
                "negative_control": None,
                "planter_identity": self._label(self.config.planter),
                "viewer_identity": self._label(self.config.viewer),
                "marker": nonce,
                "cleanup_status": "no_delete_path",
                "timestamp": _now(),
                "graphql": {"endpoint": self.config.endpoint,
                            "mutation": mutation,
                            "field_path": list(file_path),
                            "uploaded_url": uploaded_url,
                            "filename": filename},
            }
            finding_signals: dict[str, Any] = finding["signals"]  # type: ignore[assignment]
            if self.fetch_page is not None:
                fetched = self._call(self.fetch_page, uploaded_url,
                                     self.config.viewer)
                if fetched is not None:
                    finding_signals["served_content_type"] = getattr(
                        fetched, "content_type", "")
                    finding_signals["nonce_served"] = nonce in (
                        getattr(fetched, "body", "") or "")
            if self.confirm is not None:
                verdict = self._confirm(uploaded_url, nonce)
                finding_signals.update(verdict.get("signals") or {})
                finding["screenshot"] = verdict.get("screenshot")
                if verdict.get("executed"):
                    control = self._upload_negative_control(
                        spec, selection)
                    finding["negative_control"] = control
                    finding["status"] = (
                        "suspect" if control.get("executed")
                        else "confirmed")
                    if finding["status"] == "confirmed":
                        self.stats["graphql_upload_confirmed"] += 1
            return finding
        return None

    def _upload_negative_control(self, spec: dict[str, Any],
                                 selection: str) -> dict[str, Any]:
        nonce = self.nonce_factory()
        if self.post_multipart is None or not self._may_plant():
            return {"executed": False, "nonce": nonce,
                    "note": "control not planted (cap)"}
        filename = f"lasr-{nonce}.svg"
        body, ctype = build_graphql_upload_body(
            str(spec["mutation"]), tuple(spec["file_path"]), filename,
            benign_svg(nonce).encode(),
            arg_types=spec.get("arg_types"), selection=selection)
        self._register({
            "kind": "graphql-upload-negative", "token": nonce,
            "nonce": nonce, "endpoint": self.config.endpoint,
            "field": ".".join((str(spec["mutation"]),
                               *spec["file_path"])),
            "filename": filename, "graphql": True,
            "planter_identity": self._label(self.config.planter),
            "cleanup_status": "pending", "timestamp": _now(),
        })
        response = self._call(self.post_multipart,
                              self.config.endpoint, body, ctype,
                              self.config.planter)
        urls = extract_uploaded_urls(
            response, filename=filename, nonce=nonce) if response else []
        if not urls or self.confirm is None:
            return {"executed": False, "nonce": nonce,
                    "note": "control upload unlocated"}
        verdict = self._confirm(urls[0], nonce)
        return {"executed": bool(verdict.get("executed")),
                "nonce": nonce, "url": urls[0]}

    # -- entry point ------------------------------------------------------

    def run(self, schema_payload: Any = None) -> list[dict[str, Any]]:
        """Run both lanes. ``schema_payload`` is a raw introspection
        response; without it only assisted specs run."""
        findings: list[dict[str, Any]] = []
        schema = None
        if schema_payload is not None:
            parsed_schema = parse_introspection(schema_payload)
            if parsed_schema.enabled:
                schema = parsed_schema
        # Subscriptions from schema, paired with the best content
        # mutation; assisted specs carry their own plant mutation.
        sub_specs: list[tuple[str, str, dict[str, Any]]] = []
        if schema is not None:
            plant_spec = self._plant_spec_from_schema(schema)
            if plant_spec is not None:
                for sub in subscription_fields(schema_payload):
                    sub_specs.append((
                        sub["name"],
                        subscription_selection(
                            schema, sub["return_type"]),
                        plant_spec))
        for assisted in self.config.assisted_subscriptions:
            plant = assisted.get("plant") or {}
            field_path = assisted_field_path(plant)
            if field_path is None or not assisted.get("subscription"):
                continue
            sub_specs.append((
                str(assisted["subscription"]),
                str(assisted.get("selection") or " { id }"),
                {"field_path_obj": field_path,
                 "cleanup_mutation": plant.get("cleanup_mutation")}))
        for name, selection, plant_spec in sub_specs[
                :self.config.max_subscriptions]:
            finding = self.run_subscription(
                name, selection, plant_spec, schema)
            if finding is not None:
                findings.append(finding)
        # Upload mutations from schema plus assisted specs.
        upload_specs: list[dict[str, Any]] = []
        if schema is not None:
            upload_specs.extend(upload_mutations(schema))
        for assisted in self.config.assisted_uploads:
            if not assisted.get("mutation"):
                continue
            if set(split_words(str(assisted["mutation"]))) \
                    & _SENSITIVE_WORDS:
                continue
            field = assisted.get("field") or "file"
            file_path = tuple(field) if isinstance(
                field, (list, tuple)) else tuple(str(field).split("."))
            upload_specs.append({
                "mutation": str(assisted["mutation"]),
                "file_path": file_path,
                "arg_types": {file_path[0]: str(
                    assisted.get("arg_type") or "Upload!")},
                "selection": assisted.get("selection"),
            })
        seen_mutations: set[str] = set()
        for spec in upload_specs:
            if spec["mutation"] in seen_mutations:
                continue
            seen_mutations.add(spec["mutation"])
            if len(seen_mutations) > self.config.max_upload_mutations:
                break
            finding = self.run_upload_mutation(spec, schema)
            if finding is not None:
                findings.append(finding)
        return findings


def _nonce_in(payload: str) -> str:
    import re
    match = re.search(r"lasr[0-9a-f]{12}", payload or "")
    return match.group(0) if match else ""
