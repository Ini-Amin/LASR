"""Lab E2E for GraphQL subscription + upload mutation lanes.

Stdlib lab: one HTTP server speaking GraphQL over POST (introspection,
createComment, deleteComment, multipart uploadAvatar), GraphQL
subscriptions over a real WebSocket upgrade on the same port, a
/live page that renders subscription events with innerHTML, and
uploaded SVGs served inline. The fake confirmer simulates browser
execution the same way test_xss_upload does: nonce inside an
executable construct on the render surface.
"""
from __future__ import annotations

import base64
import hashlib
import json
import re
import struct
import threading
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace
from urllib.parse import urlsplit

import pytest

from lasr.xss_graphql_ext import (
    GraphQLExtConfig,
    GraphQLExtLane,
    build_graphql_upload_body,
    subscription_fields,
    upload_mutations,
    ws_url_for,
)
from lasr.xss_graphql import parse_introspection

WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"


def _tref(kind, name=None, of=None):
    return {"kind": kind, "name": name, "ofType": of}


def _named(name):
    return _tref("OBJECT", name)


def _nonnull(inner):
    return _tref("NON_NULL", None, inner)


def _field(name, type_ref, args=()):
    return {"name": name, "type": type_ref,
            "args": [{"name": a, "type": t, "defaultValue": None}
                     for a, t in args]}


SCHEMA_PAYLOAD = {"data": {"__schema": {
    "queryType": {"name": "Query"},
    "mutationType": {"name": "Mutation"},
    "subscriptionType": {"name": "Subscription"},
    "types": [
        {"name": "Query", "kind": "OBJECT", "inputFields": [],
         "enumValues": [], "fields": [
             _field("comments", _named("Comment"))]},
        {"name": "Mutation", "kind": "OBJECT", "inputFields": [],
         "enumValues": [], "fields": [
             _field("createComment", _named("Comment"),
                    [("input", _nonnull(_named("CreateCommentInput")))]),
             _field("deleteComment", _tref("SCALAR", "Boolean"),
                    [("id", _nonnull(_tref("SCALAR", "ID")))]),
             _field("uploadAvatar", _named("UploadResult"),
                    [("file", _nonnull(_tref("SCALAR", "Upload")))]),
             _field("adminReset", _tref("SCALAR", "Boolean"),
                    [("file", _tref("SCALAR", "Upload"))]),
         ]},
        {"name": "Subscription", "kind": "OBJECT", "inputFields": [],
         "enumValues": [], "fields": [
             _field("commentAdded", _named("Comment")),
             _field("adminAlerts", _named("Comment")),
         ]},
        {"name": "Comment", "kind": "OBJECT", "inputFields": [],
         "enumValues": [], "fields": [
             _field("id", _tref("SCALAR", "ID")),
             _field("body", _tref("SCALAR", "String")),
         ]},
        {"name": "UploadResult", "kind": "OBJECT", "inputFields": [],
         "enumValues": [], "fields": [
             _field("id", _tref("SCALAR", "ID")),
             _field("url", _tref("SCALAR", "String")),
         ]},
        {"name": "CreateCommentInput", "kind": "INPUT_OBJECT",
         "fields": [], "enumValues": [], "inputFields": [
             {"name": "body",
              "type": _nonnull(_tref("SCALAR", "String")),
              "defaultValue": None}]},
        {"name": "Upload", "kind": "SCALAR", "fields": [],
         "inputFields": [], "enumValues": []},
        {"name": "String", "kind": "SCALAR", "fields": [],
         "inputFields": [], "enumValues": []},
        {"name": "ID", "kind": "SCALAR", "fields": [],
         "inputFields": [], "enumValues": []},
        {"name": "Boolean", "kind": "SCALAR", "fields": [],
         "inputFields": [], "enumValues": []},
    ]}}}


class Lab:
    def __init__(self):
        self.comments: list[dict] = []
        self.uploads: dict[str, bytes] = {}
        self.subscribers: list = []
        self.lock = threading.Lock()
        self.next_id = 0
        outer = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *args):
                pass

            def _send(self, body, ctype="application/json", status=200):
                if isinstance(body, (dict, list)):
                    body = json.dumps(body).encode()
                elif isinstance(body, str):
                    body = body.encode()
                self.send_response(status)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self):  # noqa: N802
                if self.headers.get("Upgrade", "").lower() == "websocket":
                    outer.serve_ws(self)
                    return
                path = urlsplit(self.path).path
                if path == "/live":
                    self._send(LIVE_PAGE, "text/html")
                elif path.startswith("/uploads/"):
                    name = path.rsplit("/", 1)[-1]
                    content = outer.uploads.get(name)
                    if content is None:
                        self._send({"error": "not found"}, status=404)
                    else:
                        self._send(content, "image/svg+xml")
                else:
                    self._send({"error": "not found"}, status=404)

            def do_POST(self):  # noqa: N802
                length = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(length)
                ctype = self.headers.get("Content-Type") or ""
                if "multipart/form-data" in ctype:
                    self._send(outer.handle_upload(body))
                    return
                payload = json.loads(body or b"{}")
                query = payload.get("query") or ""
                variables = payload.get("variables") or {}
                if "__schema" in query:
                    self._send(SCHEMA_PAYLOAD)
                elif "createComment" in query:
                    comment = outer.add_comment(
                        (variables.get("input") or {}).get("body", ""))
                    self._send({"data": {"createComment": comment}})
                elif "deleteComment" in query:
                    outer.delete_comment(variables.get("id"))
                    self._send({"data": {"deleteComment": True}})
                else:
                    self._send({"errors": [{"message": "unknown"}]})

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.server.server_address[1]
        self.base = f"http://127.0.0.1:{self.port}"
        self.thread = threading.Thread(
            target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()

    # -- domain ------------------------------------------------------
    def add_comment(self, body):
        with self.lock:
            self.next_id += 1
            comment = {"id": str(self.next_id), "body": body}
            self.comments.append(comment)
            subscribers = list(self.subscribers)
        event = {"id": "1", "type": "next",
                 "payload": {"data": {"commentAdded": comment}}}
        for send in subscribers:
            try:
                send(json.dumps(event))
            except OSError:
                pass
        return comment

    def delete_comment(self, comment_id):
        with self.lock:
            self.comments = [c for c in self.comments
                             if c["id"] != str(comment_id)]

    def handle_upload(self, body: bytes):
        match = re.search(rb'filename="([^"]+)"', body)
        filename = match.group(1).decode() if match else "upload.svg"
        start = body.find(b"<svg")
        end = body.rfind(b"</svg>") + len(b"</svg>")
        content = body[start:end] if start >= 0 else b""
        self.uploads[filename] = content
        return {"data": {"uploadAvatar": {
            "id": "u1", "url": f"/uploads/{filename}"}}}

    # -- websocket -----------------------------------------------------
    def serve_ws(self, handler):
        key = handler.headers.get("Sec-WebSocket-Key", "")
        accept = base64.b64encode(hashlib.sha1(
            (key + WS_GUID).encode()).digest()).decode()
        handler.send_response(101)
        handler.send_header("Upgrade", "websocket")
        handler.send_header("Connection", "Upgrade")
        handler.send_header("Sec-WebSocket-Accept", accept)
        handler.send_header("Sec-WebSocket-Protocol",
                            "graphql-transport-ws")
        handler.end_headers()
        conn = handler.connection
        send_lock = threading.Lock()

        def send_text(text):
            payload = text.encode()
            if len(payload) < 126:
                header = struct.pack("!BB", 0x81, len(payload))
            elif len(payload) < 65536:
                header = struct.pack("!BBH", 0x81, 126, len(payload))
            else:
                header = struct.pack("!BBQ", 0x81, 127, len(payload))
            with send_lock:
                conn.sendall(header + payload)

        def recv_exact(count):
            data = b""
            while len(data) < count:
                chunk = conn.recv(count - len(data))
                if not chunk:
                    raise ConnectionError("closed")
                data += chunk
            return data

        try:
            while True:
                first, second = recv_exact(2)
                opcode = first & 0x0F
                length = second & 0x7F
                if length == 126:
                    length = struct.unpack("!H", recv_exact(2))[0]
                elif length == 127:
                    length = struct.unpack("!Q", recv_exact(8))[0]
                mask = recv_exact(4) if second & 0x80 else b""
                payload = recv_exact(length) if length else b""
                if mask:
                    payload = bytes(b ^ mask[i % 4]
                                    for i, b in enumerate(payload))
                if opcode == 0x8:
                    break
                if opcode != 0x1:
                    continue
                message = json.loads(payload.decode())
                if message.get("type") == "connection_init":
                    send_text(json.dumps({"type": "connection_ack"}))
                elif message.get("type") == "subscribe":
                    with self.lock:
                        self.subscribers.append(send_text)
        except (ConnectionError, OSError, ValueError):
            pass
        finally:
            with self.lock:
                if send_text in self.subscribers:
                    self.subscribers.remove(send_text)


LIVE_PAGE = """<!doctype html><html><body><div id="feed"></div>
<script>
const ws = new WebSocket(`ws://${location.host}/graphql`,
  "graphql-transport-ws");
ws.onopen = () => ws.send(JSON.stringify({type: "connection_init"}));
ws.onmessage = (ev) => {
  const msg = JSON.parse(ev.data);
  if (msg.type === "connection_ack") {
    ws.send(JSON.stringify({id: "1", type: "subscribe",
      payload: {query: "subscription { commentAdded { id body } }"}}));
  } else if (msg.type === "next") {
    document.getElementById("feed").innerHTML =
      msg.payload.data.commentAdded.body;
  }
};
</script></body></html>"""


def _response(status, body, final_url, ctype="application/json"):
    return SimpleNamespace(status=status, body=body,
                           final_url=final_url, content_type=ctype,
                           headers={})


def make_lane(lab: Lab, confirm=True) -> GraphQLExtLane:
    def post_json(url, payload, identity):
        request = urllib.request.Request(
            url, data=json.dumps(payload).encode(), method="POST",
            headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(request, timeout=5) as resp:
            return _response(resp.status, resp.read().decode(), url)

    def post_multipart(url, body, ctype, identity):
        request = urllib.request.Request(
            url, data=body, method="POST",
            headers={"Content-Type": ctype})
        with urllib.request.urlopen(request, timeout=5) as resp:
            return _response(resp.status, resp.read().decode(), url)

    def fetch_page(url, identity):
        with urllib.request.urlopen(url, timeout=5) as resp:
            return _response(resp.status, resp.read().decode(), url,
                             resp.headers.get_content_type())

    def fake_confirm(url, nonce):
        if url.endswith("/live"):
            latest = lab.comments[-1]["body"] if lab.comments else ""
            executed = nonce in latest and bool(
                re.search(r"<(img|svg|iframe|details|input|math|video)",
                          latest))
            return {"executed": executed,
                    "signals": {"dialog": executed}}
        with urllib.request.urlopen(url, timeout=5) as resp:
            body = resp.read().decode()
        executed = nonce in body and (
            "<script" in body or "onload=" in body)
        return {"executed": executed, "signals": {"dialog": executed}}

    return GraphQLExtLane(
        GraphQLExtConfig(
            endpoint=f"{lab.base}/graphql",
            render_urls=(f"{lab.base}/live",),
            event_timeout=5.0),
        post_json=post_json, post_multipart=post_multipart,
        fetch_page=fetch_page,
        confirm=fake_confirm if confirm else None)


@pytest.fixture()
def lab():
    instance = Lab()
    yield instance
    instance.close()


# -- unit ----------------------------------------------------------------

def test_ws_url_for():
    assert ws_url_for("https://example.com/graphql") == \
        "wss://example.com/graphql"
    assert ws_url_for("http://127.0.0.1:4000/api/graphql") == \
        "ws://127.0.0.1:4000/api/graphql"
    assert ws_url_for("https://example.com/graphql",
                      "wss://example.com/subscriptions") == \
        "wss://example.com/subscriptions"
    with pytest.raises(ValueError):
        ws_url_for("ftp://example.com/graphql")


def test_subscription_fields_skip_sensitive():
    fields = subscription_fields(SCHEMA_PAYLOAD)
    assert [f["name"] for f in fields] == ["commentAdded"]
    assert fields[0]["return_type"] == "Comment"


def test_upload_mutations_discovery_skips_sensitive():
    schema = parse_introspection(SCHEMA_PAYLOAD)
    specs = upload_mutations(schema)
    assert [s["mutation"] for s in specs] == ["uploadAvatar"]
    assert specs[0]["file_path"] == ("file",)


def test_build_graphql_upload_body_spec_shape():
    body, ctype = build_graphql_upload_body(
        "uploadAvatar", ("file",), "lasr-abc.svg",
        b"<svg onload=1></svg>", arg_types={"file": "Upload!"})
    assert ctype.startswith("multipart/form-data; boundary=")
    text = body.decode()
    assert 'name="operations"' in text
    assert 'name="map"' in text
    assert '"0": ["variables.file"]' in text
    assert '"file": null' in text
    assert 'filename="lasr-abc.svg"' in text
    with pytest.raises(ValueError):
        build_graphql_upload_body(
            "uploadAvatar", ("file",), "evil.php", b"x")


# -- lab E2E ---------------------------------------------------------------

def test_lab_subscription_and_upload_confirmed(lab):
    lane = make_lane(lab)
    findings = lane.run(schema_payload=SCHEMA_PAYLOAD)
    by_type = {f["type"]: f for f in findings}
    assert set(by_type) == {"stored-graphql-subscription",
                            "graphql-upload"}

    sub = by_type["stored-graphql-subscription"]
    assert sub["status"] == "confirmed"
    assert sub["graphql"]["subscription"] == "commentAdded"
    assert sub["parameter"] == "createComment.input.body"
    assert sub["negative_control"]["executed"] is False
    assert sub["signals"]["event_received"] is True
    assert sub["cleanup_status"] == "cleaned"
    assert lab.comments == []  # own plants deleted

    upload = by_type["graphql-upload"]
    assert upload["status"] == "confirmed"
    assert upload["parameter"] == "uploadAvatar.file"
    assert upload["render_url"].startswith(f"{lab.base}/uploads/")
    assert upload["negative_control"]["executed"] is False
    assert upload["signals"]["nonce_served"] is True
    assert lane.stats["graphql_subscription_confirmed"] == 1
    assert lane.stats["graphql_upload_confirmed"] == 1


def test_lab_without_confirmer_stays_reflected(lab):
    lane = make_lane(lab, confirm=False)
    findings = lane.run(schema_payload=SCHEMA_PAYLOAD)
    assert findings
    assert all(f["status"] == "reflected" for f in findings)


def test_lab_assisted_mode_without_introspection(lab):
    lane = make_lane(lab)
    lane.config.assisted_subscriptions = ({
        "subscription": "commentAdded",
        "selection": " { id body }",
        "plant": {"mutation": "createComment", "field": "input.body",
                  "input_type": "CreateCommentInput!",
                  "cleanup_mutation": "deleteComment"},
    },)
    lane.config.assisted_uploads = ({
        "mutation": "uploadAvatar", "field": "file",
        "arg_type": "Upload!",
    },)
    findings = lane.run(schema_payload=None)
    assert {f["type"] for f in findings} == {
        "stored-graphql-subscription", "graphql-upload"}
    assert all(f["status"] == "confirmed" for f in findings)
