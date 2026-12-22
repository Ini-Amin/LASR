"""Additional coverage for the loopback proxy and the execution gate."""
from __future__ import annotations

import importlib.util
import io
import json
import socket
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from lasr import gate as gate_mod
from lasr import proxy as proxy_mod
from lasr.gate import (ApprovalGate, ExecutionGate, GateDecision, HostRegistry,
                       ScopeView, ShellPolicy, _is_loopback_host,
                       _normalize_host, _python_heredoc_has_network_indicator,
                       _strip_heredoc_bodies, scope_is_production)
from lasr.identities import Identity, IdentityJar
from lasr.knowledge import SourceEntry, SourceIndex
from lasr.proxy import ForcedProxyHandler, RecordingProxy, _ProxyError, redact_headers
from lasr.runtime_security import NeverList
from lasr.store import EventStore
from lasr.tools import HuntScope

_TESTS_DIR = Path(__file__).resolve().parent


def _load_test_module(filename: str):
    name = f"pbg_{Path(filename).stem}"
    spec = importlib.util.spec_from_file_location(name, _TESTS_DIR / filename)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


_EXISTING_PROXY = _load_test_module("test_proxy.py")
_EXISTING_GATE = _load_test_module("test_gate.py")


@pytest.fixture(autouse=True)
def _clear_proxy_environment(monkeypatch):
    for name in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY",
                 "http_proxy", "https_proxy", "all_proxy",
                 "NO_PROXY", "no_proxy"):
        monkeypatch.delenv(name, raising=False)


def _events(store: EventStore, event_type: str) -> list[dict]:
    rows = store._db.execute(
        "SELECT payload_json FROM events WHERE event_type = ? ORDER BY seq",
        (event_type,)).fetchall()
    return [json.loads(row[0]) for row in rows]


def _subdir(tmp_path: Path, name: str) -> Path:
    path = tmp_path / name
    path.mkdir(parents=True, exist_ok=True)
    return path


# ---------------------------------------------------------------------------
# Re-run existing hermetic proxy/gate checks so this file covers them alone.
# ---------------------------------------------------------------------------
def test_existing_proxy_flows(tmp_path, monkeypatch):
    for label, function, needs_monkeypatch in (
        ("p1", _EXISTING_PROXY.test_proxy_records_redacted_exchange_and_injects_header, True),
        ("p2", _EXISTING_PROXY.test_proxy_denies_out_of_scope_and_never_list_hosts, False),
        ("p3", _EXISTING_PROXY.test_proxy_connect_tunnel_records_metadata, False),
        ("p4", _EXISTING_PROXY.test_proxy_body_truncation_request_limit_and_loopback_only, False),
        ("p5", _EXISTING_PROXY.test_tool_executor_routes_http_and_shell_through_proxy, False),
    ):
        lab = _EXISTING_PROXY._Lab()
        try:
            if needs_monkeypatch:
                function(_subdir(tmp_path, label), lab, monkeypatch)
            else:
                function(_subdir(tmp_path, label), lab)
        finally:
            lab.close()
    _EXISTING_PROXY.test_redact_headers_handles_mapping_and_pairs()


def test_existing_gate_flows(tmp_path, monkeypatch):
    cases = (
        ("g1", _EXISTING_GATE.test_gate_records_explainable_decision_for_every_tool),
        ("g2", _EXISTING_GATE.test_gate_denies_ambiguous_url_with_zero_outbound),
        ("g3", _EXISTING_GATE.test_kill_switch_freezes_all_tools),
        ("g4", _EXISTING_GATE.test_approval_modes_timeout_always_blocks_and_no_production_allow),
        ("g5", _EXISTING_GATE.test_shell_policy_rewrites_curl_header_and_scope),
        ("g6", _EXISTING_GATE.test_shell_and_codemode_inner_calls_use_same_gate),
    )
    for label, function in cases:
        lab = _EXISTING_GATE._Lab()
        try:
            function(_subdir(tmp_path, label), lab)
        finally:
            lab.close()
    lab = _EXISTING_GATE._Lab()
    try:
        _EXISTING_GATE.test_discovered_host_not_auto_approved_until_operator_approves(
            _subdir(tmp_path, "g7"), lab, monkeypatch)
    finally:
        lab.close()
    lab = _EXISTING_GATE._Lab()
    try:
        _EXISTING_GATE.test_operator_secret_blocked_in_shell_and_args(
            _subdir(tmp_path, "g8"), monkeypatch, lab)
    finally:
        lab.close()
    _EXISTING_GATE.test_scope_cli_lists_and_approves_discovered_host(
        _subdir(tmp_path, "g9"))
    _EXISTING_GATE.test_shell_policy_allows_redirections_heredoc_and_cd()
    _EXISTING_GATE.test_shell_policy_unit_rewrite_keeps_other_headers()
    _EXISTING_GATE.test_shell_policy_rejects_redirect_schemeless_attached_flags_and_python_heredoc_network()


# ---------------------------------------------------------------------------
# Proxy helpers and branch tests.
# ---------------------------------------------------------------------------
class _FakeWFile(io.BytesIO):
    def __init__(self, fail: bool = False):
        super().__init__()
        self.fail = fail

    def write(self, data):
        if self.fail:
            raise BrokenPipeError("client closed")
        return super().write(data)

    def flush(self):
        return None


class _FakeProxyHandler:
    def __init__(self, command="GET", path="/", headers=None, body=b"",
                 fail_write=False, connection=None):
        self.command = command
        self.path = path
        self.headers = headers or {}
        self.rfile = io.BytesIO(body)
        self.wfile = _FakeWFile(fail_write)
        self.connection = connection
        self.close_connection = False
        self.status = None
        self.reason = None
        self.response_headers = []
        self.headers_ended = False

    def send_response_only(self, code, message=None):
        self.status = code
        self.reason = message

    def send_header(self, key, value):
        self.response_headers.append((str(key), str(value)))

    def end_headers(self):
        self.headers_ended = True


class _FakeResponse:
    def __init__(self, body=b"ok", status=200, reason="OK", headers=None):
        self.body = body
        self.status = status
        self.reason = reason
        self.headers = list(headers or [("Content-Type", "text/plain")])

    def read(self, amount=-1):
        if amount is None or amount < 0:
            return self.body
        return self.body[:amount]

    def getheaders(self):
        return list(self.headers)


class _FakeConnection:
    instances: list["_FakeConnection"] = []

    def __init__(self, host, port, timeout=None, **kwargs):
        self.host = host
        self.port = port
        self.timeout = timeout
        self.kwargs = kwargs
        self.response = _FakeResponse()
        self.requests = []
        self.closed = False
        _FakeConnection.instances.append(self)

    def request(self, method, target, body=None, headers=None):
        self.requests.append((method, target, body, headers))

    def getresponse(self):
        return self.response

    def close(self):
        self.closed = True


class _BlockingGuard:
    def resolve_checked(self, host, port, *, scope=None):
        return False, "private_address_blocked", []


def _raw_proxy_exchange(proxy: RecordingProxy, payload: bytes) -> bytes:
    sock = socket.create_connection(("127.0.0.1", proxy.port), timeout=5)
    try:
        sock.sendall(payload)
        chunks = []
        while True:
            chunk = sock.recv(4096)
            if not chunk:
                break
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        sock.close()


def _closed_port() -> int:
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


def test_proxy_validation_context_helpers_and_body_parsing(tmp_path):
    store = EventStore(tmp_path / "lasr.db")
    scope = HuntScope.build("http://127.0.0.1:9999")
    identify = ("X-Bug-Bounty", "Ini-Amin")
    try:
        with pytest.raises(ValueError):
            RecordingProxy(store=store, run_id="r", scope=scope,
                           identify=identify, port=70000)
        with pytest.raises(ValueError):
            RecordingProxy(store=store, run_id="r", scope=scope,
                           identify=identify, max_body_bytes=0)

        proxy_mod._ProxyHandler.log_message(object())

        proxy = RecordingProxy(store=store, run_id="r", scope=scope,
                               identify=identify, port=0, max_body_bytes=4)
        with proxy as running:
            assert running is proxy
            assert proxy.start() is proxy
            assert proxy.url == f"http://127.0.0.1:{proxy.port}"

            host_registry = HostRegistry(store, "r")
            host_registry.approve("approved.example", "operator")
            proxy.host_registry = host_registry
            assert proxy._allowed("http://approved.example/")[0] is True

            proxy.network_guard = None
            assert proxy._resolve_guard("example.test", 80) == ("", [])

            broken = _FakeProxyHandler(fail_write=True)
            proxy._send_json(broken, 403, {"error": "denied"})
            assert broken.status == 403
            assert broken.close_connection is True

            valid_chunked = _FakeProxyHandler(
                headers={"Transfer-Encoding": "chunked"},
                body=b"3;ext=1\r\nabc\r\n0\r\nX-Trailer: yes\r\n\r\n")
            assert proxy._read_request_body(valid_chunked) == b"abc"

            no_length = _FakeProxyHandler()
            assert proxy._read_request_body(no_length) == b""

            with pytest.raises(_ProxyError) as exc:
                proxy._read_chunked(_FakeProxyHandler(body=b""))
            assert exc.value.status == 400

            with pytest.raises(_ProxyError) as exc:
                proxy._read_chunked(_FakeProxyHandler(body=b"zz\r\n"))
            assert exc.value.error == "bad_chunked_body"

            with pytest.raises(_ProxyError) as exc:
                proxy._read_chunked(_FakeProxyHandler(body=b"5\r\nabc\r\n0\r\n\r\n"))
            assert exc.value.status == 413

            with pytest.raises(_ProxyError) as exc:
                proxy._read_chunked(_FakeProxyHandler(body=b"3\r\nab"))
            assert exc.value.status == 400

            with pytest.raises(_ProxyError) as exc:
                proxy._read_request_body(_FakeProxyHandler(
                    headers={"Content-Length": "abc"}))
            assert exc.value.error == "bad_content_length"

            with pytest.raises(_ProxyError) as exc:
                proxy._read_request_body(_FakeProxyHandler(
                    headers={"Content-Length": "-1"}))
            assert exc.value.status == 400

            with pytest.raises(_ProxyError) as exc:
                proxy._read_request_body(_FakeProxyHandler(
                    headers={"Content-Length": "4"}, body=b"ab"))
            assert exc.value.error == "truncated_body"

            valid_length = _FakeProxyHandler(
                headers={"Content-Length": "2"}, body=b"ab")
            assert proxy._read_request_body(valid_length) == b"ab"
        proxy.close()
    finally:
        store.close()


def test_proxy_http_raw_relative_host_head_and_upstream_error(tmp_path):
    lab = _EXISTING_PROXY._Lab()
    store = EventStore(tmp_path / "lasr.db")
    scope = HuntScope.build(lab.base)
    identify = ("X-Bug-Bounty", "Ini-Amin")
    proxy = RecordingProxy(store=store, run_id="r", scope=scope,
                           identify=identify).start()
    try:
        missing_host = _raw_proxy_exchange(
            proxy, b"GET /missing HTTP/1.1\r\nConnection: close\r\n\r\n")
        assert b"400" in missing_host and b"missing_host" in missing_host

        relative = _raw_proxy_exchange(
            proxy, ("GET /relative HTTP/1.1\r\n"
                    f"Host: 127.0.0.1:{lab.port}\r\n"
                    "Connection: close\r\n\r\n").encode())
        assert b"200" in relative and b"hello proxy" in relative
        assert lab.requests[-1]["path"] == "/relative"

        post_without_length = _raw_proxy_exchange(
            proxy, ("POST /post0 HTTP/1.1\r\n"
                    f"Host: 127.0.0.1:{lab.port}\r\n"
                    "Connection: close\r\n\r\n").encode())
        assert b"200" in post_without_length
        assert lab.requests[-1]["method"] == "POST"

        head = _raw_proxy_exchange(
            proxy, ("HEAD /head HTTP/1.1\r\n"
                    f"Host: 127.0.0.1:{lab.port}\r\n"
                    "Connection: close\r\n\r\n").encode())
        assert b"200" in head
        assert b"hello proxy" not in head

        upstream_error = _raw_proxy_exchange(
            proxy, (f"GET http://127.0.0.1:{_closed_port()}/ HTTP/1.1\r\n"
                    "Host: 127.0.0.1\r\nConnection: close\r\n\r\n").encode())
        assert b"502" in upstream_error
        assert proxy.stats()["errors"] >= 1
    finally:
        proxy.close()
        store.close()
        lab.close()


def test_proxy_handle_http_guard_https_head_and_broken_pipe(tmp_path, monkeypatch):
    store = EventStore(tmp_path / "lasr.db")
    identify = ("X-Bug-Bounty", "Ini-Amin")
    try:
        blocked_proxy = RecordingProxy(
            store=store, run_id="r", scope=HuntScope.build("http://blocked.test"),
            identify=identify, network_guard=_BlockingGuard())
        blocked_handler = _FakeProxyHandler(path="http://blocked.test/")
        blocked_proxy._handle_http(blocked_handler)
        assert blocked_handler.status == 403
        assert _events(store, "proxy.denied")[-1]["error"] == "private_address_blocked"

        _FakeConnection.instances.clear()
        responses = [_FakeResponse(body=b"ok", headers=[
            ("Content-Type", "text/plain"), ("Content-Length", "2")]),
            _FakeResponse(body=b"abc", headers=[("Content-Type", "text/plain")]),
            _FakeResponse(body=b"abc", headers=[
                ("Content-Type", "text/plain"), ("Content-Length", "3")])]

        class _ConnectionFactory(_FakeConnection):
            def __init__(self, host, port, timeout=None, **kwargs):
                super().__init__(host, port, timeout=timeout, **kwargs)
                if responses:
                    self.response = responses.pop(0)

        monkeypatch.setattr(proxy_mod.http.client, "HTTPConnection", _ConnectionFactory)
        monkeypatch.setattr(proxy_mod.http.client, "HTTPSConnection", _ConnectionFactory)

        scope = HuntScope.build("https://example.test")
        proxy = RecordingProxy(store=store, run_id="r", scope=scope,
                               identify=identify)
        proxy.network_guard = None

        https_handler = _FakeProxyHandler(path="https://example.test/a?q=1")
        proxy._handle_http(https_handler)
        assert https_handler.status == 200
        assert https_handler.wfile.getvalue() == b"ok"
        assert "context" in _FakeConnection.instances[-1].kwargs

        head_handler = _FakeProxyHandler(command="HEAD", path="https://example.test/h")
        proxy._handle_http(head_handler)
        assert head_handler.status == 200
        headers = {key.lower(): value for key, value in head_handler.response_headers}
        assert headers["content-length"] == "3"
        assert head_handler.wfile.getvalue() == b""

        pipe_handler = _FakeProxyHandler(path="http://example.test/pipe", fail_write=True)
        proxy._handle_http(pipe_handler)
        assert pipe_handler.status == 200
        assert pipe_handler.close_connection is True

        class _PortFlaky:
            host = "example.test"
            scheme = "https"
            path = "/"
            query = ""

            def __init__(self):
                self.calls = 0

            @property
            def port(self):
                self.calls += 1
                if self.calls == 1:
                    raise ValueError("bad port")
                return 443

        flaky = _PortFlaky()
        proxy._allowed = lambda url: (True, "", flaky)
        flaky_handler = _FakeProxyHandler(path="https://example.test/")
        proxy._handle_http(flaky_handler)
        assert flaky_handler.status == 200
    finally:
        store.close()


def test_proxy_connect_direct_errors_and_governance(tmp_path, monkeypatch):
    store = EventStore(tmp_path / "lasr.db")
    scope = HuntScope.build("http://127.0.0.1:9999")
    identify = ("X-Bug-Bounty", "Ini-Amin")
    proxy = RecordingProxy(store=store, run_id="r", scope=scope,
                           identify=identify)
    proxy.network_guard = None
    try:
        bad = _FakeProxyHandler(command="CONNECT", path="[::1")
        proxy._handle_connect(bad)
        assert bad.status == 400 and b"bad_connect_target" in bad.wfile.getvalue()

        no_host = _FakeProxyHandler(command="CONNECT", path="/")
        proxy._handle_connect(no_host)
        assert no_host.status == 400

        out = _FakeProxyHandler(command="CONNECT", path="evil.example:443")
        proxy._handle_connect(out)
        assert out.status == 403 and b"out_of_scope" in out.wfile.getvalue()

        proxy.network_guard = _BlockingGuard()
        guarded = _FakeProxyHandler(command="CONNECT", path="127.0.0.1:443")
        proxy._handle_connect(guarded)
        assert guarded.status == 403
        assert _events(store, "proxy.denied")[-1]["error"] == "private_address_blocked"

        proxy.network_guard = None
        proxy.never_list = NeverList(hosts=("127.0.0.1",))
        blocked = _FakeProxyHandler(command="CONNECT", path="127.0.0.1:443")
        proxy._handle_connect(blocked)
        assert blocked.status == 403
        assert b"never_list_violation" in blocked.wfile.getvalue()

        proxy.never_list = None
        def _refuse(address, timeout=None):
            raise OSError("connection refused")
        monkeypatch.setattr(proxy_mod.socket, "create_connection", _refuse)
        failed = _FakeProxyHandler(command="CONNECT", path="127.0.0.1:443")
        proxy._handle_connect(failed)
        assert failed.status == 502
        assert proxy.stats()["errors"] >= 1
    finally:
        store.close()


class _TunnelSocket:
    def __init__(self, recv_values=None, *, recv_error=False,
                 send_error=False, close_error=False):
        self.recv_values = list(recv_values or [])
        self.recv_error = recv_error
        self.send_error = send_error
        self.close_error = close_error
        self.closed = False

    def settimeout(self, value):
        self.timeout = value

    def recv(self, size):
        if self.recv_error:
            raise OSError("recv failed")
        if self.recv_values:
            return self.recv_values.pop(0)
        return b""

    def sendall(self, data):
        if self.send_error:
            raise OSError("send failed")

    def close(self):
        self.closed = True
        if self.close_error:
            raise OSError("close failed")


def test_proxy_connect_tunnel_edge_cases(tmp_path, monkeypatch):
    store = EventStore(tmp_path / "lasr.db")
    scope = HuntScope.build("http://tunnel.test")
    identify = ("X-Bug-Bounty", "Ini-Amin")
    proxy = RecordingProxy(store=store, run_id="r", scope=scope,
                           identify=identify, max_tunnel_bytes=3, timeout=0.05)
    proxy.network_guard = None
    try:
        def run_tunnel(select_result, upstream, client):
            monkeypatch.setattr(proxy_mod.socket, "create_connection",
                                lambda address, timeout=None: upstream)
            if isinstance(select_result, BaseException):
                def _select(*args, **kwargs):
                    raise select_result
            else:
                def _select(*args, **kwargs):
                    return select_result
            monkeypatch.setattr(proxy_mod.select, "select", _select)
            handler = _FakeProxyHandler(command="CONNECT",
                                        path="tunnel.test:443",
                                        connection=client)
            proxy._handle_connect(handler)
            return handler

        close_bad = _TunnelSocket(close_error=True)
        handler = run_tunnel(OSError("select failed"), close_bad,
                             _TunnelSocket())
        assert handler.wfile.getvalue().startswith(b"HTTP/1.1 200")
        assert _events(store, "proxy.tunnel_closed")[-1]["truncated"] is False

        timeout_handler = run_tunnel(([], [], []), _TunnelSocket(),
                                     _TunnelSocket())
        assert timeout_handler.close_connection is True

        recv_client = _TunnelSocket(recv_error=True)
        run_tunnel(([recv_client], [], []),
                   _TunnelSocket(), recv_client)

        send_client = _TunnelSocket(recv_values=[b"send"])
        run_tunnel(([send_client], [], []),
                   _TunnelSocket(send_error=True), send_client)

        oversized = _TunnelSocket(recv_values=[b"abcd"])
        run_tunnel(([oversized], [], []), _TunnelSocket(), oversized)
        closed = _events(store, "proxy.tunnel_closed")[-1]
        assert closed["truncated"] is True
        assert closed["bytes_client_to_upstream"] == 4
    finally:
        store.close()


# ---------------------------------------------------------------------------
# Gate helper and approval branches.
# ---------------------------------------------------------------------------
def test_gate_normalizers_scope_view_and_approval_edges(tmp_path):
    store = EventStore(tmp_path / "lasr.db")
    try:
        assert _is_loopback_host("localhost") is True
        assert _is_loopback_host("127.0.0.1") is True
        assert _is_loopback_host("example.test") is False
        assert _normalize_host("[::1]:443") == "::1"
        assert _normalize_host("Example.Test:443") == "example.test"
        assert scope_is_production(("127.0.0.1",)) is False

        registry = HostRegistry(store, "r")
        with pytest.raises(ValueError):
            registry.approve("", "reason")
        registry.approve("approved.example", "operator")
        view = ScopeView(SimpleNamespace(allowed_hosts=("127.0.0.1",),
                                         allows=lambda host: host == "127.0.0.1"),
                         registry)
        assert view.allowed_hosts == ("127.0.0.1",)
        assert view.allows("127.0.0.1") is True
        assert view.allows("approved.example") is True
        empty_view = ScopeView(SimpleNamespace(allowed_hosts=()), registry)
        assert empty_view.allowed_hosts == ()

        decision = GateDecision("t", "low", "allow",
                                taint_labels=[{"taint_id": "abc"}])
        assert decision.to_dict()["taint_labels"] == [{"taint_id": "abc"}]

        with pytest.raises(ValueError):
            ApprovalGate(mode="bogus", timeout=1, approver=None,
                         store=store, run_id="r")
        with pytest.raises(ValueError):
            ApprovalGate(mode="ask", timeout=-1, approver=None,
                         store=store, run_id="r")
        allow_gate = ApprovalGate(mode="allow", timeout=1, approver=None,
                                  store=store, run_id="r")
        assert allow_gate.request("t", {}, "medium", {}) == (
            True, "approval_mode_allow", "allow")

        slow_gate = ApprovalGate(
            mode="ask", timeout=0.01,
            approver=lambda request: time.sleep(0.05) or True,
            store=store, run_id="r")
        assert slow_gate.request("t", {}, "medium", {}) == (
            False, "approval_timeout_always_blocks", "deny")

        with pytest.raises(ValueError):
            ExecutionGate(store=store, run_id="r",
                          scope=HuntScope.build("http://127.0.0.1:9999"),
                          identify=("X-Bug-Bounty", "Ini-Amin"),
                          workspace=tmp_path / "ws", approval_mode="bogus")
    finally:
        store.close()


def test_gate_trip_kill_switch_edges(tmp_path, monkeypatch):
    path = tmp_path / "STOP"
    store = EventStore(tmp_path / "lasr.db")
    try:
        gate = ExecutionGate(store=store, run_id="r",
                             scope=HuntScope.build("http://127.0.0.1:9999"),
                             identify=("X-Bug-Bounty", "Ini-Amin"),
                             workspace=tmp_path / "ws")
        assert gate.trip_kill_switch() is None

        gate.kill_switch_path = path

        def _bad_chmod(self, mode):
            raise OSError("chmod unavailable")
        monkeypatch.setattr(Path, "chmod", _bad_chmod)
        assert gate.trip_kill_switch() == path
        assert path.exists()
    finally:
        store.close()


# ---------------------------------------------------------------------------
# ShellPolicy rewrite branches.
# ---------------------------------------------------------------------------
def test_shell_policy_heredocs_parse_errors_and_redirections():
    scope = HuntScope.build("http://127.0.0.1:9999")
    identify = ("X-Bug-Bounty", "Ini-Amin")
    policy = ShellPolicy()
    assert _python_heredoc_has_network_indicator(
        "python3 - <<-EOF\n\tsocket.gethostname()\n\tEOF") is True
    assert _strip_heredoc_bodies(
        "python3 - <<-EOF\n\tbody\n\tEOF\n") == "python3 - <<-EOF\n"

    assert policy.validate(" ", scope, identify).error == "empty_command"
    bad_quote = policy.validate('echo "unterminated', scope, identify)
    assert bad_quote.ok is False
    assert bad_quote.reason.startswith("shell_parse_error")
    find_exec = policy.validate("find . -exec cat {}", scope, identify)
    assert find_exec.ok is False
    assert find_exec.reason == "shell_find_exec_not_verifiable"

    pipeline = policy.validate(
        "curl -s http://127.0.0.1:9999/a | head", scope, identify)
    assert pipeline.ok
    assert "|" in pipeline.command


def test_shell_policy_rewrite_curl_wget_variants():
    scope = HuntScope.build("http://127.0.0.1:9999")
    identify = ("X-Bug-Bounty", "Ini-Amin")
    policy = ShellPolicy()
    base = "http://127.0.0.1:9999/a"

    allowed_commands = (
        f"curl --url={base}",
        f"curl --url {base}",
        f"curl '--header=X-Test: 1' {base}",
        f"curl '--header=X-Bug-Bounty: spoof' {base}",
        f"curl --header 'X-Test: 1' {base}",
        f"curl --header 'X-Bug-Bounty: spoof' {base}",
        "curl --header",
        f"curl --max-time=5 {base}",
        f"curl --output out.txt {base}",
        f"curl --silent {base}",
        f"curl -H'X-Test: 1' {base}",
        f"curl -H'X-Bug-Bounty: spoof' {base}",
        "curl -H",
        f"curl -s -o out.txt {base}",
        "curl -",
        f"wget '--header=X-Test: 1' {base}",
        f"wget '--header=X-Bug-Bounty: spoof' {base}",
        f"wget --header 'X-Test: 1' {base}",
        f"wget --header 'X-Bug-Bounty: spoof' {base}",
        "wget --header",
        f"wget --output-document=out.txt {base}",
        f"wget --output-document out.txt {base}",
        f"wget --tries 3 {base}",
        f"wget --quiet {base}",
        f"wget -O out.txt {base}",
    )
    for command in allowed_commands:
        result = policy.validate(command, scope, identify)
        assert result.ok, (command, result)

    rejected = (
        ("curl --proxy=http://127.0.0.1:9 " + base,
         "curl_flag_not_verifiable: --proxy"),
        ("curl --url", "curl_missing_url_value"),
        ("curl ftp://127.0.0.1:9999/a", "shell_non_http_url"),
        ("curl http://user@127.0.0.1:9999/a", "ambiguous_url"),
        ("wget -eheader=x " + base, "wget_execute_not_verifiable"),
    )
    for command, reason in rejected:
        result = policy.validate(command, scope, identify)
        assert result.ok is False, (command, result)
        assert reason in result.reason, (command, result)


# ---------------------------------------------------------------------------
# Gate check branches: taint, pause, browser, fetch_source, identity, policy.
# ---------------------------------------------------------------------------
def test_gate_taint_pause_browser_and_risk(tmp_path):
    store = EventStore(tmp_path / "lasr.db")
    try:
        class _Taint:
            def active(self, *, intent_id=None):
                return [{"taint_id": "t1"}]

        class _Pacer:
            def paused(self, host):
                if host in {"127.0.0.1", "source.test"}:
                    return {"retry_after_seconds": 12,
                            "consecutive_blocks": 3}
                return None

        scope = HuntScope.build("http://127.0.0.1:9999")
        gate = ExecutionGate(store=store, run_id="r", scope=scope,
                             identify=("X-Bug-Bounty", "Ini-Amin"),
                             workspace=tmp_path / "ws", taint=_Taint())
        tainted = gate.check("add_note", {"text": "hello"})
        assert tainted.allowed
        assert "taint_active" in {s["signal"] for s in tainted.signals}
        assert tainted.to_dict()["taint_labels"] == [{"taint_id": "t1"}]
        assert gate._risk("browser", {"action": "click"}) == "medium"
        assert gate._risk("browser", {"action": "goto"}) == "low"

        paused_gate = ExecutionGate(
            store=store, run_id="r", scope=scope,
            identify=("X-Bug-Bounty", "Ini-Amin"),
            workspace=tmp_path / "ws", pacer=_Pacer())
        paused_http = paused_gate.check(
            "http_request", {"method": "GET", "url": "http://127.0.0.1:9999/"})
        assert paused_http.disposition == "deny"
        assert paused_http.error == "host_paused"

        paused_browser = paused_gate.check(
            "browser", {"action": "goto", "url": "http://127.0.0.1:9999/"})
        assert paused_browser.error == "host_paused"

        out = paused_gate.check(
            "browser", {"action": "goto", "url": "http://evil.example.test/"})
        assert out.error == "out_of_scope"
        ambiguous = paused_gate.check(
            "browser", {"action": "goto", "url": "http://user@127.0.0.1:9999/"})
        assert ambiguous.error == "ambiguous_url"

        paused_gate.host_registry.approve("approved.example", "operator")
        approved = paused_gate.check(
            "browser", {"action": "new_tab", "url": "http://approved.example/"})
        assert approved.allowed
        click = paused_gate.check(
            "browser", {"action": "click", "url": "http://evil.example.test/"})
        assert click.allowed
    finally:
        store.close()


def test_gate_fetch_source_branches(tmp_path, monkeypatch):
    store = EventStore(tmp_path / "lasr.db")
    scope = HuntScope.build("http://source.test")
    identify = ("X-Bug-Bounty", "Ini-Amin")
    try:
        def make_gate(**kwargs):
            kwargs.setdefault("approval_mode", "risk")
            return ExecutionGate(
                store=store, run_id="r", scope=scope, identify=identify,
                workspace=tmp_path / "ws", **kwargs)

        assert make_gate().check(
            "fetch_source", {"name": "x"}).error == "no_source_index"

        class _EmptyIndex:
            entries = {}

        assert make_gate(source_index=_EmptyIndex()).check(
            "fetch_source", {"name": "x"}).error == "no_source_index"

        good = SimpleNamespace(name="good",
                               source_url="http://source.test/doc",
                               sha256="a" * 64)
        class _Index:
            entries = {"good": good}

            def __init__(self, selected=None, explicit=None):
                self.selected = selected
                self.explicit = explicit

            def get(self, name):
                return self.explicit

            def select(self, query):
                return self.selected

        gate = make_gate(source_index=_Index())
        assert gate.check(
            "fetch_source", {"name": "missing"}).error == "unknown_source"
        assert gate.check(
            "fetch_source", {}).error == "missing_source_query"
        assert gate.check(
            "fetch_source", {"query": "missing"}).error == "no_matching_source"
        good_gate = make_gate(source_index=_Index(explicit=good, selected=good))
        explicit = good_gate.check("fetch_source", {"name": "good"})
        assert explicit.allowed
        assert explicit.effective_arguments["_selected_by"] == "explicit"
        routed = good_gate.check("fetch_source", {"query": "anything"})
        assert routed.allowed
        assert routed.effective_arguments["_selected_by"] == "router"

        bad_url = SimpleNamespace(name="bad", source_url="http://user@source.test/",
                                  sha256="b" * 64)
        bad_gate = make_gate(source_index=_Index(explicit=bad_url))
        assert bad_gate.check(
            "fetch_source", {"name": "bad"}).error == "invalid_source_url"

        ftp_url = SimpleNamespace(name="ftp", source_url="ftp://source.test/",
                                  sha256="c" * 64)
        ftp_gate = make_gate(source_index=_Index(explicit=ftp_url))
        monkeypatch.setattr(gate_mod, "parse_strict_url",
                            lambda url: SimpleNamespace(scheme="ftp",
                                                        host="source.test"))
        assert ftp_gate.check(
            "fetch_source", {"name": "ftp"}).error == "invalid_source_url"

        class _Pacer:
            def paused(self, host):
                return {"retry_after_seconds": 5, "consecutive_blocks": 2}

        monkeypatch.setattr(gate_mod, "parse_strict_url", _real_parse)
        paused_gate = make_gate(source_index=_Index(explicit=good),
                                pacer=_Pacer())
        paused = paused_gate.check("fetch_source", {"name": "good"})
        assert paused.error == "host_paused"
    finally:
        store.close()


_real_parse = gate_mod.parse_strict_url


def test_gate_identity_tls_never_list_and_policy(tmp_path):
    store = EventStore(tmp_path / "lasr.db")
    scope = HuntScope.build("http://127.0.0.1:9999")
    identify = ("X-Bug-Bounty", "Ini-Amin")
    jar = IdentityJar({
        "alice": Identity("alice", headers={"Authorization": "Bearer a"}),
        "bob": Identity("bob", headers={"Authorization": "Bearer b"}),
    })
    try:
        def make_gate(gate_scope=scope, **kwargs):
            return ExecutionGate(
                store=store, run_id="r", scope=gate_scope, identify=identify,
                workspace=tmp_path / "ws", **kwargs)

        gate = make_gate()
        unknown = gate.check("http_request", {
            "method": "GET", "url": "http://127.0.0.1:9999/",
            "identity": "ghost"})
        assert unknown.error == "unknown_identity"

        configured = make_gate(identities=jar).check("http_request", {
            "method": "GET", "url": "http://127.0.0.1:9999/",
            "identity": "alice"})
        assert configured.allowed
        alias = make_gate(identities=jar).check("http_request", {
            "method": "GET", "url": "http://127.0.0.1:9999/",
            "identity": "anonymous"})
        assert alias.allowed and alias.effective_arguments["identity"] == ""

        assert make_gate().check("identity_diff", {
            "url": "http://127.0.0.1:9999/"}).error == "no_identities"
        id_gate = make_gate(identities=jar)
        assert id_gate.check("identity_diff", {
            "url": "http://127.0.0.1:9999/"}).effective_arguments["identities"] == [
                "alice", "bob"]
        assert id_gate.check("identity_diff", {
            "url": "http://127.0.0.1:9999/",
            "identities": "alice,bob"}).allowed
        assert id_gate.check("identity_diff", {
            "url": "http://127.0.0.1:9999/",
            "identities": ["alice"]}).allowed
        assert id_gate.check("identity_diff", {
            "url": "http://127.0.0.1:9999/",
            "identities": "alice,ghost"}).error == "unknown_identity"

        bad_tls = make_gate().check("http_request", {
            "method": "GET", "url": "http://127.0.0.1:9999/",
            "tls_impersonate": "not valid!"})
        assert bad_tls.error == "unsupported_tls_impersonate"
        good_tls = make_gate().check("http_request", {
            "method": "GET", "url": "http://127.0.0.1:9999/",
            "tls_impersonate": "chrome"})
        assert good_tls.allowed
        assert good_tls.effective_arguments["tls_impersonate"] == "chrome"

        blocked = make_gate(never_list=NeverList(
            paths=("**/secret.txt",), commands=(), hosts=("blocked.example",)))
        assert blocked.check("read_file", {
            "path": "secret.txt"}).error == "never_list_violation"
        host_blocked = make_gate(
            gate_scope=HuntScope.build("http://blocked.example"),
            never_list=NeverList(paths=(), commands=(), hosts=("blocked.example",)))
        assert host_blocked.check("http_request", {
            "method": "GET", "url": "http://blocked.example/"}).error == (
                "never_list_violation")

        class _Policy:
            def __init__(self, allowed):
                self.allowed = allowed
                self.recorded = []

            def check(self, tool, args):
                if self.allowed:
                    return True, "", []
                return False, "policy says no", ["policy says no"]

            def record(self, tool, args):
                self.recorded.append((tool, args))

        denying = _Policy(False)
        denied = make_gate(policy=denying).check("add_note", {"text": "x"})
        assert denied.error == "policy_denied"
        allowing = _Policy(True)
        allowed = make_gate(policy=allowing).check("add_note", {"text": "x"})
        assert allowed.allowed and allowing.recorded
    finally:
        store.close()


def test_gate_scope_and_policy_tracking_on_real_objects(tmp_path):
    store = EventStore(tmp_path / "lasr.db")
    try:
        index = SourceIndex.from_entries([SourceEntry(
            name="demo", bug_class="xss", use="payload notes",
            when_used="testing page inputs",
            source_url="http://127.0.0.1:9999/demo", sha256="d" * 64)])
        gate = ExecutionGate(
            store=store, run_id="r",
            scope=HuntScope.build("http://127.0.0.1:9999"),
            identify=("X-Bug-Bounty", "Ini-Amin"),
            workspace=tmp_path / "ws", source_index=index)
        decision = gate.check("fetch_source", {"name": "demo"})
        assert decision.allowed
        gate.record(decision, {"role": "worker", "intent_id": "i1"})
        assert _events(store, "gate.decision")[-1]["tool"] == "fetch_source"
    finally:
        store.close()


def test_proxy_forced_handler_and_redact_pair_roundtrip():
    handler = ForcedProxyHandler("http://127.0.0.1:9")
    assert handler.proxy_url == "http://127.0.0.1:9"
    assert redact_headers([("X-API-Key", "secret")]) == {"X-API-Key": "[REDACTED]"}
