import http.client
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from lasr.egress_proxy import EgressAllowlist, EgressProxy
from lasr.network_guard import NetworkGuard
from lasr.store import EventStore


class _Target(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        body = b"OK:" + self.path.encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def _target():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Target)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def test_allowlist_exact_wildcard_and_deny_all():
    allow = EgressAllowlist(["example.test", "*.corp.test", "*"])
    assert allow.allows("example.test")
    assert allow.allows("api.corp.test")
    assert not allow.allows("evil.test")
    assert EgressAllowlist().allows("anything.test") is False


def test_proxy_forwards_allowed_and_denies_other_hosts(tmp_path):
    target = _target()
    store = EventStore(tmp_path / "egress.db")
    guard = NetworkGuard(allow_private=True)
    proxy = EgressProxy(store=store, run_id="e1",
                        allowlist=EgressAllowlist(["127.0.0.1"]),
                        guard=guard).start()
    try:
        host, port = proxy._server.server_address[:2]
        conn = http.client.HTTPConnection(host, port, timeout=5)
        conn.request("GET", f"http://127.0.0.1:{target.server_address[1]}/ok")
        resp = conn.getresponse()
        assert resp.status == 200 and resp.read() == b"OK:/ok"
        conn.close()
        conn = http.client.HTTPConnection(host, port, timeout=5)
        conn.request("GET", "http://169.254.169.254/latest/meta-data/")
        denied = conn.getresponse()
        assert denied.status == 403
        assert json.loads(denied.read())["error"] == "egress_host_not_allowed"
        conn.close()
    finally:
        proxy.close()
        store.close()
        target.shutdown()
    events = [e.event_type for e in EventStore(tmp_path / "egress.db").list_events(limit=20)]
    assert events.count("egress.decision") >= 2


def test_proxy_connect_requires_allowlist_and_pinned_connect(tmp_path):
    store = EventStore(tmp_path / "egress.db")
    proxy = EgressProxy(store=store, run_id="e2",
                        allowlist=EgressAllowlist(["example.test"]),
                        guard=NetworkGuard(allow_private=True)).start()
    try:
        host, port = proxy._server.server_address[:2]
        conn = http.client.HTTPConnection(host, port, timeout=5)
        conn.request("CONNECT", "169.254.169.254:443")
        resp = conn.getresponse()
        assert resp.status == 403
        conn.close()
        allowed, reason = proxy.authorize("example.test", 443)
        assert (allowed, reason) == (True, "allowed")
    finally:
        proxy.close()
        store.close()


def test_proxy_rejects_non_loopback_bind(tmp_path):
    store = EventStore(tmp_path / "egress.db")
    proxy = EgressProxy(store=store, run_id="e3",
                        allowlist=EgressAllowlist(["example.test"]))
    import pytest
    try:
        with pytest.raises(ValueError, match="loopback"):
            proxy.start(host="0.0.0.0")
    finally:
        store.close()
