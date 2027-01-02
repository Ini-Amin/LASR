from __future__ import annotations

import ssl
import urllib.parse

import pytest

from fixtures.blind_sql_app import BlindSQLFixture
from lasr.exploit_verifier import (
    ExploitVerifyError,
    _h2_open_socket,
    _has_meaningful_boolean_expansion,
    verify_sqli,
)
from lasr.store import EventStore
from lasr.tools import HuntScope, ToolExecutor
from lasr.tools_base import TOOL_SCHEMAS

BOOL_PAIR = [
    {"id": "blind.boolean.true", "technique": "boolean", "pair": "blind.boolean",
     "payload": "' OR '1'='1' -- -"},
    {"id": "blind.boolean.false", "technique": "boolean", "pair": "blind.boolean",
     "payload": "' AND '1'='2' -- -"},
]


def _schema(name: str) -> dict:
    return next(item["function"] for item in TOOL_SCHEMAS if item["function"]["name"] == name)


def test_read_pack_declares_search_without_item_id(tmp_path):
    params = _schema("read_pack")["parameters"]
    assert params["required"] == []
    assert "search_domain_entries" in params["properties"]["item_id"]["description"]
    assert "Required for search_domain_entries" in params["properties"]["query"]["description"]
    store = EventStore(tmp_path / "pack.db")
    try:
        result = ToolExecutor(
            store, "contract", tmp_path / "worker", HuntScope(("localhost",)),
            codemode_enabled=False,
        ).execute("read_pack", {"operation": "search_domain_entries", "query": "GraphQL"})
    finally:
        store.close()
    assert result["results"][0]["id"].startswith("knowledge.")


@pytest.mark.parametrize("package, expected", [
    ("not-a-sequence", "sequence"),
    ([], "non-empty"),
    ([{"id": "", "technique": "error", "payload": "'"}], ".id"),
    ([{"id": "bad", "technique": "error", "payload": None}], ".payload"),
    ([{"id": "foo", "technique": "incorrect", "payload": "'"}], "technique"),
    ([{"id": "foo", "technique": [], "payload": "'"}], "technique"),
])
def test_bad_packages_fail_before_transport(package, expected):
    def no_transport(**_):
        raise AssertionError("invalid input reached transport")

    with pytest.MonkeyPatch.context() as mp:
        mp.setattr("lasr.exploit_verifier.perform_observation", no_transport)
        with pytest.raises(ExploitVerifyError, match=expected):
            verify_sqli(url="http://localhost/login", parameter="q",
                        run_scope=["http://localhost"], payload_package=package)


def test_bad_boolean_pair_and_dictionary_input_fail_early(monkeypatch):
    def forbidden(**_):
        raise AssertionError("invalid input reached transport")
    monkeypatch.setattr("lasr.exploit_verifier.perform_observation", forbidden)
    common = {"url": "http://localhost/login", "parameter": "q",
              "run_scope": ["http://localhost"]}
    with pytest.raises(ExploitVerifyError, match="sequence of mappings"):
        verify_sqli(**common, payload_package={
            "id": "x", "technique": "error", "payload": "'",
        })
    with pytest.raises(ExploitVerifyError, match="true.*false|false.*true"):
        verify_sqli(**common, payload_package=[{
            "id": "pair", "technique": "boolean", "pair": "pair", "payload": "'",
        }])
    with pytest.raises(ExploitVerifyError, match="duplicate"):
        verify_sqli(**common, payload_package=[
            {"id": "same", "technique": "error", "payload": "'"},
            {"id": "same", "technique": "error", "payload": "'"},
        ])
    with pytest.raises(ExploitVerifyError, match="max_payloads"):
        verify_sqli(**common, max_payloads=False, payload_package=[
            {"id": "valid", "technique": "error", "payload": "'"},
        ])
    with pytest.raises(ExploitVerifyError, match="16"):
        verify_sqli(**common, payload_package=[
            {"id": f"entry-{i}", "technique": "error", "payload": "'"}
            for i in range(17)
        ])


def test_valid_package_preserves_payload_and_normalizes_id():
    observations = []
    def response(**kwargs):
        observations.append(kwargs)
        return {"status": 200, "headers": {}, "response_headers": {},
                "body": "SQLSTATE[42000]", "elapsed_ms": 1, "body_byte_length": 16}

    with pytest.MonkeyPatch.context() as mp:
        mp.setattr("lasr.exploit_verifier.perform_observation", response)
        outcome = verify_sqli(
            url="http://localhost/login", parameter="q",
            run_scope=["http://localhost"], payload_package=[
                {"id": "  normalized ", "technique": "error", "payload": "' just data  "},
            ],
        )
    assert outcome["probes"][0]["probe"] == "normalized"
    assert outcome["probes"][0]["payload"] == "' just data  "
    assert observations[0]["url"].endswith("q=1")
    sent = urllib.parse.parse_qs(urllib.parse.urlsplit(observations[1]["url"]).query)
    assert sent["q"] == ["' just data  "]


def test_blind_form_requires_differential_not_an_error_string():
    with BlindSQLFixture(hide_errors=True) as lab:
        outcome = verify_sqli(
            url=f"{lab.origin}/blind-form", parameter="password",
            run_scope=[lab.origin], intent_scope=[lab.origin],
            inject_in="form", dbms="sqlite", baseline_value="no-match",
            payload_package=BOOL_PAIR,
        )
    assert outcome["confirmed"] is True
    assert outcome["signals"] == ["boolean_diff"]
    assert "query_error" not in outcome["signals"]
    assert [record["row_count"] for record in lab.trace[-3:]] == [0, 3, 0]
    assert lab.trace[-3:][0]["channel"] == lab.trace[-1:][0]["channel"] == "form"


@pytest.mark.parametrize("placement, parameter", [
    ("header", "X-Lab-Password"),
    ("cookie", "password"),
])
def test_blind_header_and_cookie_use_the_declared_transport(placement, parameter):
    with BlindSQLFixture(hide_errors=True) as lab:
        outcome = verify_sqli(
            url=f"{lab.origin}/blind-{placement}", parameter=parameter,
            run_scope=[lab.origin], intent_scope=[lab.origin],
            inject_in=placement, dbms="sqlite", baseline_value="no-match",
            payload_package=BOOL_PAIR,
            headers={
                "Cookie": "theme=lab; password=old; source=unit",
                "X-Lab-Unrelated": "preserve-me",
            },
        )
    assert outcome["confirmed"] is True
    assert outcome["signals"] == ["boolean_diff"]
    records = lab.trace[-3:]
    assert [record["row_count"] for record in records] == [0, 3, 0]
    assert all(record["channel"] == placement for record in records)
    assert all(record["query_was_executed"] and not record["error_type"]
               for record in records)
    assert [record["payload"] for record in records] == [
        "no-match", BOOL_PAIR[0]["payload"], BOOL_PAIR[1]["payload"],
    ]
    assert all(record["cookie_source"] == "unit" for record in records)
    assert all(record["cookie_theme"] == "lab" for record in records)
    assert all(record["unrelated_header"] == "preserve-me" for record in records)


@pytest.mark.parametrize("placement, parameter", [
    ("header", "X-Test"),
    ("cookie", "password"),
])
def test_header_and_cookie_reject_control_characters_before_transport(
        placement, parameter, monkeypatch):
    def forbidden(**_):
        raise AssertionError("CRLF input reached transport")

    monkeypatch.setattr("lasr.exploit_verifier.perform_observation", forbidden)
    with pytest.raises(ExploitVerifyError, match="control|invalid"):
        verify_sqli(url="http://localhost/login", parameter=parameter,
                    run_scope=["http://localhost"], inject_in=placement,
                    payload_package=[{
                        "id": "bad", "technique": "error",
                        "payload": "bad\r\nX-Harmful: yes",
                    }])


@pytest.mark.parametrize("placement, parameter", [
    ("query", "password"),
    ("form", "password"),
    ("header", "X-Lab-Password"),
    ("cookie", "password"),
])
def test_parameterized_controls_bind_all_input_channels(placement, parameter):
    with BlindSQLFixture(hide_errors=True) as lab:
        outcome = verify_sqli(
            url=f"{lab.origin}/bound-{placement}", parameter=parameter,
            run_scope=[lab.origin], intent_scope=[lab.origin],
            inject_in=placement, dbms="sqlite", baseline_value="no-match",
            payload_package=BOOL_PAIR,
            headers={
                "Cookie": "theme=lab; password=old; source=unit",
                "X-Lab-Unrelated": "preserve-me",
            },
        )
    assert outcome["confirmed"] is False
    assert outcome["finding_count"] == 0
    records = lab.trace[-3:]
    assert [record["row_count"] for record in records] == [0, 0, 0]
    assert all(record["channel"] == placement for record in records)
    assert all(record["parameterized"] for record in records)
    assert all(record["query_was_executed"] and not record["error_type"]
               for record in records)
    assert [record["payload"] for record in records] == [
        "no-match", BOOL_PAIR[0]["payload"], BOOL_PAIR[1]["payload"],
    ]
    assert all(record["cookie_source"] == "unit" for record in records)
    assert all(record["unrelated_header"] == "preserve-me" for record in records)


def test_duplicate_boolean_side_is_rejected_before_transport(monkeypatch):
    monkeypatch.setattr(
        "lasr.exploit_verifier.perform_observation",
        lambda **_: (_ for _ in ()).throw(AssertionError("transport reached")),
    )
    with pytest.raises(ExploitVerifyError, match="exactly one true and one false"):
        verify_sqli(
            url="http://localhost/login", parameter="q",
            run_scope=["http://localhost"],
            payload_package=[
                {"id": "a.true", "technique": "boolean", "pair": "pair", "payload": "1"},
                {"id": "b.true", "technique": "boolean", "pair": "pair", "payload": "2"},
                {"id": "c.false", "technique": "boolean", "pair": "pair", "payload": "3"},
            ],
        )


@pytest.mark.parametrize("option, value, expected", [
    ("timeout", 0, "timeout"),
    ("timeout", float("nan"), "timeout"),
    ("timeout", float("inf"), "timeout"),
    ("timeout", 10 ** 400, "timeout"),
    ("max_bytes", 255, "max_bytes"),
    ("max_bytes", 262145, "max_bytes"),
    ("columns", 1000000000, "columns"),
    ("delay", float("nan"), "delay"),
])
def test_bad_sqli_resource_budgets_fail_before_transport(
        option, value, expected, monkeypatch):
    monkeypatch.setattr(
        "lasr.exploit_verifier.perform_observation",
        lambda **_: (_ for _ in ()).throw(AssertionError("transport reached")),
    )
    kwargs = {
        "url": "http://localhost/login", "parameter": "q",
        "run_scope": ["http://localhost"], option: value,
        "payload_package": [{"id": "valid", "technique": "error", "payload": "'"}],
    }
    with pytest.raises(ExploitVerifyError, match=expected):
        verify_sqli(**kwargs)


def test_deep_broad_and_large_payloads_fail_before_transport(monkeypatch):
    monkeypatch.setattr(
        "lasr.exploit_verifier.perform_observation",
        lambda **_: (_ for _ in ()).throw(AssertionError("transport reached")),
    )
    deep = "leaf"
    for _ in range(40):
        deep = [deep]
    for payload, expected in [
        (deep, "deeply nested"),
        (list(range(600)), "512 values"),
        ("x" * 9000, "8192 bytes"),
    ]:
        with pytest.raises(ExploitVerifyError, match=expected):
            verify_sqli(
                url="http://localhost/login", parameter="q",
                run_scope=["http://localhost"],
                payload_package=[{
                    "id": "bounded", "technique": "error", "payload": payload,
                }],
            )


def test_boolean_expansion_rejects_volatile_rows_and_false_drift():
    def obs(body):
        return {
            "status": 200, "response_headers": {"Content-Type": "application/json"},
            "body": body, "elapsed_ms": 1, "body_byte_length": len(body),
        }

    baseline = obs('{"users": []}')
    volatile = obs(
        '{"users": [{"request_id": "abc", "id": '
        '"550e8400-e29b-41d4-a716-446655440000"}]}')
    false = obs('{"users": []}')
    assert not _has_meaningful_boolean_expansion(baseline, volatile, false)
    assert not _has_meaningful_boolean_expansion(
        baseline, obs('{"users": ["foo"]}'), obs('{"users": ["other"]}'))
    assert not _has_meaningful_boolean_expansion(
        baseline, obs('{"users": ["foo"]}'), obs('{"users": false}'))


class _SocketStub:
    def __init__(self):
        self.timeout = None
        self.connected = None
        self.closed = False

    def settimeout(self, value):
        self.timeout = value

    def connect(self, address):
        self.connected = address

    def close(self):
        self.closed = True


class _TLSContextStub:
    def __init__(self, error=None):
        self.error = error
        self.check_hostname = True
        self.verify_mode = ssl.CERT_REQUIRED
        self.alpn = None
        self.server_hostname = None

    def set_alpn_protocols(self, protocols):
        self.alpn = protocols

    def wrap_socket(self, sock, *, server_hostname):
        self.server_hostname = server_hostname
        if self.error is not None:
            raise self.error
        return sock


@pytest.mark.parametrize("host, address", [
    ("public.example", "192.0.2.10"),
    ("localhost", "127.0.0.1"),
])
def test_h2_certificate_failure_never_retries_insecurely(host, address, monkeypatch):
    sockets = []
    contexts = []

    def socket_factory(*_):
        sock = _SocketStub()
        sockets.append(sock)
        return sock

    def verified_context():
        context = _TLSContextStub(ssl.SSLCertVerificationError("untrusted test cert"))
        contexts.append(context)
        return context

    def forbidden_insecure_context():
        raise AssertionError("insecure TLS context attempted")

    monkeypatch.setattr("socket.socket", socket_factory)
    monkeypatch.setattr("ssl.create_default_context", verified_context)
    monkeypatch.setattr("ssl._create_unverified_context", forbidden_insecure_context)
    with pytest.raises(ExploitVerifyError, match="untrusted test cert"):
        _h2_open_socket(host, 443, [address], 1.0)
    assert len(sockets) == 1
    assert sockets[0].connected == (address, 443)
    assert sockets[0].closed
    assert len(contexts) == 1
    assert contexts[0].alpn == ["h2", "http/1.1"]
    assert contexts[0].check_hostname
    assert contexts[0].verify_mode == ssl.CERT_REQUIRED


def test_h2_loopback_ca_file_uses_verified_context(monkeypatch, tmp_path):
    ca_file = tmp_path / "lab-ca.pem"
    ca_file.write_text("test fixture; context creation is mocked")
    sock = _SocketStub()
    context = _TLSContextStub()
    cafiles = []

    def verified_context(*, cafile=None):
        cafiles.append(cafile)
        return context

    monkeypatch.setattr("socket.socket", lambda *_: sock)
    monkeypatch.setattr("ssl.create_default_context", verified_context)
    monkeypatch.setattr(
        "ssl._create_unverified_context",
        lambda: (_ for _ in ()).throw(AssertionError("insecure TLS context attempted")),
    )
    result = _h2_open_socket(
        "localhost", 443, ["127.0.0.1"], 1.0, lab_tls_ca_file=str(ca_file))
    assert result is sock
    assert cafiles == [str(ca_file.resolve())]
    assert context.server_hostname == "localhost"
    assert context.check_hostname
    assert context.verify_mode == ssl.CERT_REQUIRED
    assert not sock.closed


def test_h2_loopback_ca_file_is_rejected_for_public_host(monkeypatch, tmp_path):
    ca_file = tmp_path / "lab-ca.pem"
    ca_file.write_text("unused")
    monkeypatch.setattr(
        "socket.socket",
        lambda *_: (_ for _ in ()).throw(AssertionError("socket attempted")),
    )
    with pytest.raises(ExploitVerifyError, match="restricted to HTTPS targets on loopback"):
        _h2_open_socket(
            "public.example", 443, ["192.0.2.10"], 1.0,
            lab_tls_ca_file=str(ca_file))
