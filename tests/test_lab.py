import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from lasr.authorization import AuthorizationContext, ScopeEnforcer, ScopeViolation
from lasr.lab import LocalLabClient
from lasr.store import EventStore


class Handler(BaseHTTPRequestHandler):
    hits = 0

    def do_GET(self):
        type(self).hits += 1
        if self.path == "/api/redirect":
            self.send_response(302)
            self.send_header("Location", "http://1.1.1.1/")
            self.end_headers()
            return
        body = b"local lab response evidence"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_HEAD(self):
        type(self).hits += 1
        self.send_response(200)
        self.send_header("Content-Length", "27")
        self.end_headers()

    def log_message(self, *args):
        return


def _client(tmp_path, port, max_requests=10):
    scope = {
        "schema_version": 1,
        "engagement_id": "local-lab",
        "authorization_reference": "OWNER-APPROVAL",
        "authorized_by": "owner",
        "authorization_statement": "Local read-only lab.",
        "environment": "lab",
        "valid_from": "2026-01-01T00:00:00Z",
        "valid_until": "2027-01-01T00:00:00Z",
        "allowed_repo_roots": [],
        "allowed_lab_origins": [f"http://127.0.0.1:{port}"],
        "allowed_path_prefixes": ["/api"],
        "allowed_methods": ["GET", "HEAD"],
        "max_requests": max_requests,
        "requests_per_second": 10000,
        "max_response_bytes": 1024,
    }
    path = tmp_path / "scope.json"
    path.write_text(json.dumps(scope), encoding="utf-8")
    policy = ScopeEnforcer(AuthorizationContext.load(path))
    store = EventStore(tmp_path / "lab.db")
    client = LocalLabClient(policy, store, tmp_path / "run")
    return client, store


def test_local_lab_gateway_records_raw_evidence_and_does_not_follow_redirects(tmp_path):
    Handler.hits = 0
    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    client, store = _client(tmp_path, server.server_port)
    try:
        response = client.request(f"http://127.0.0.1:{server.server_port}/api/health?token=raw-observation")
        assert response.status == 200
        assert response.body == b"local lab response evidence"
        assert store.get_evidence(response.evidence_sha256) == response.body
        before = Handler.hits
        redirect = client.request(f"http://127.0.0.1:{server.server_port}/api/redirect")
        assert redirect.status == 302
        assert Handler.hits == before + 1
        events = [event.payload for event in store.list_events()]
        assert any("token=raw-observation" in str(event) for event in events)
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)
        store.close()


def test_local_lab_gateway_kill_switch_and_request_budget(tmp_path):
    Handler.hits = 0
    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    client, store = _client(tmp_path, server.server_port, max_requests=1)
    url = f"http://127.0.0.1:{server.server_port}/api/health"
    try:
        assert client.request(url).status == 200
        with pytest.raises(ScopeViolation, match="budget exhausted"):
            client.request(url)
        client.kill_switch.trip()
        with pytest.raises(ScopeViolation, match="kill switch"):
            client.request(url)
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)
        store.close()


def test_local_lab_gateway_blocks_out_of_scope_before_network(tmp_path):
    Handler.hits = 0
    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    client, store = _client(tmp_path, server.server_port)
    try:
        with pytest.raises(ScopeViolation, match="origin"):
            client.request("http://127.0.0.1:1/api/not-allowed")
        with pytest.raises(ScopeViolation, match="path"):
            client.request(f"http://127.0.0.1:{server.server_port}/admin")
        assert Handler.hits == 0
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)
        store.close()
