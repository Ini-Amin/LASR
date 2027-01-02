"""Focused regressions for finding evidence, OOB bounds, and network kills."""
from __future__ import annotations

import http.client
import json
import socket

import pytest

from lasr.credential_broker import MailboxConfig
from lasr.finding_policy import validate_finding_controls
from lasr.imap_client import ReadOnlyImapClient
from lasr.kill_switch import KillSwitchActive, clear_kill_switch, engage_kill_switch
from lasr.network_guard import NetworkGuard
from lasr.oob_server import OOBServer, read_oob_log
import lasr.oob_server as oob_server
from lasr.protocol_transport import observe_websocket, run_h2_single_packet_sync
from lasr.research_scraper import (
    list_scraped_cards, research_topic, scrape_writeup_url,
)
from lasr.store import EventStore


_MAX_EVENTS = getattr(oob_server, "_MAX_EVENTS", 1024)
_MAX_RESPONSE_BYTES = getattr(oob_server, "_MAX_RESPONSE_BYTES", 4096)


def _finding(**overrides):
    finding = {
        "title": "Reflected XSS in search",
        "category": "xss",
        "caller_privilege": "user",
        "upstream_verified": True,
        "stubbed_components": [],
        "evidence_sha256": "e" * 64,
        "negative_control_sha256": "b" * 64,
    }
    finding.update(overrides)
    return finding


def _marker_reasons(finding, store=None):
    return [r for r in validate_finding_controls(finding, store)
            if "benign-marker" in r]


@pytest.mark.parametrize("flag", ["dom_executed", "marker_executed"])
def test_model_execution_flag_cannot_replace_store_proof(tmp_path, flag):
    store = EventStore(tmp_path / f"{flag}.db")
    try:
        baseline = store.put_evidence(
            b"benign baseline", tool="http_request", tool_call_id="baseline")
        forged = _finding(**{
            flag: True,
            "negative_control_sha256": baseline,
        })
        assert _marker_reasons(forged, store)
    finally:
        store.close()


def test_model_evidence_fields_cannot_turn_unrelated_sql_output_into_xss(tmp_path):
    store = EventStore(tmp_path / "sql-errors.db")
    try:
        sql_errors = store.put_evidence(
            b"bash: sqlite3 operational error near unexpected token",
            tool="shell", tool_call_id="shell-1")
        baseline = store.put_evidence(
            b"benign baseline", tool="http_request", tool_call_id="baseline")
        forged = _finding(
            evidence_sha256=sql_errors,
            negative_control_sha256=baseline,
            evidence="lasr0123abcd reflected and executed in DOM",
            verification_method="lasr0123abcd marker_executed dialog",
            evidence_quote="lasr0123abcd dialog executed",
        )
        assert _marker_reasons(forged, store)
    finally:
        store.close()


def test_store_backed_marker_execution_and_baseline_remain_valid(tmp_path):
    store = EventStore(tmp_path / "proven.db")
    try:
        proof = store.put_evidence(
            b"lasr0123abcd reflected; dialog executed with lasr0123abcd",
            "text/plain", tool="browser", tool_call_id="xss-1")
        baseline = store.put_evidence(
            b"no marker and no dialog in the benign control",
            "text/plain", tool="http_request", tool_call_id="baseline")
        proven = _finding(
            evidence_sha256=proof,
            negative_control_sha256=baseline,
            evidence="observational summary, not execution proof",
            verification_method="observational summary, not execution proof",
        )
        assert validate_finding_controls(proven, store) == []
    finally:
        store.close()


def test_execution_and_baseline_require_an_available_store(tmp_path):
    store = EventStore(tmp_path / "detached.db")
    try:
        proof = store.put_evidence(
            b"lasr0123abcd dialog executed", tool="browser")
        finding = _finding(
            evidence_sha256=proof,
            negative_control_sha256="f" * 64,
            dom_executed=True,
        )
        detached = validate_finding_controls(finding, store=None)
        assert any("benign-marker" in reason for reason in detached)
        with_store = validate_finding_controls(finding, store=store)
        assert any("negative control" in reason and "does not exist" in reason
                   for reason in with_store)
    finally:
        store.close()


def _request_sink(sink: OOBServer, path: str):
    conn = http.client.HTTPConnection(sink.host, sink.port, timeout=2)
    try:
        conn.request("GET", path, headers={"X-Test": "local"})
        response = conn.getresponse()
        body = response.read()
        assert len(body) <= _MAX_RESPONSE_BYTES
        return response.status
    finally:
        conn.close()


def _raw_post_with_length(sink: OOBServer, declared: str):
    with socket.create_connection((sink.host, sink.port), timeout=2) as sock:
        sock.settimeout(2)
        request = (
            f"POST / HTTP/1.1\r\nHost: {sink.host}:{sink.port}\r\n"
            f"Content-Length: {declared}\r\nConnection: close\r\n\r\n"
        ).encode("ascii")
        sock.sendall(request)
        # Also lets the vulnerable implementation terminate an unbounded read.
        sock.shutdown(socket.SHUT_WR)
        response = b""
        while True:
            chunk = sock.recv(4096)
            if not chunk:
                break
            response += chunk
    head, _, body = response.partition(b"\r\n\r\n")
    return head.split(b" ", 2)[1], head, body


@pytest.mark.parametrize(
    ("declared", "expected_status"),
    [("-1", b"400"), ("invalid", b"400"), ("65537", b"413")],
)
def test_oob_rejects_invalid_and_excess_content_length(declared, expected_status):
    with OOBServer(token="length-test") as sink:
        status, head, body = _raw_post_with_length(sink, declared)
        assert status == expected_status
        assert len(body) <= _MAX_RESPONSE_BYTES
        assert int(next(line.split(b":", 1)[1] for line in head.split(b"\r\n")
                        if line.lower().startswith(b"content-length:"))) == len(body)
        assert sink.events() == []


def test_oob_only_expected_token_satisfies_wait_and_metadata_is_redacted(tmp_path):
    token = "expected-token-123"
    log_path = tmp_path / "oob.jsonl"
    with OOBServer(token=token, log_path=log_path) as sink:
        assert _request_sink(sink, "/") == 200
        assert _request_sink(sink, "/random?token=unrelated") == 200
        assert sink.wait_for_hit(timeout=0.05) is None

        assert _request_sink(sink, f"/?token={token}&probe=1") == 200
        hit = sink.wait_for_hit(timeout=1)
        assert hit is not None
        assert token not in json.dumps(hit)
        assert token not in json.dumps(sink.events())
        assert token not in log_path.read_text(encoding="utf-8")


def test_oob_log_read_is_bounded_to_latest_events(tmp_path):
    path = tmp_path / "history.jsonl"
    path.write_text(
        "".join(json.dumps({"index": index}) + "\n"
                for index in range(_MAX_EVENTS + 5)),
        encoding="utf-8",
    )
    events = read_oob_log(path)
    assert len(events) == _MAX_EVENTS
    assert events[0] == {"index": 5}
    assert events[-1] == {"index": _MAX_EVENTS + 4}


def test_oob_noise_neither_hides_match_nor_grows_history_without_bound():
    token = "route-token-123"
    with OOBServer(token=token) as sink:
        assert _request_sink(sink, "/") == 200
        assert _request_sink(sink, sink.url.rsplit(str(sink.port), 1)[1]) == 200
        hit = sink.wait_for_hit(timeout=1)
        assert hit is not None
        assert token not in json.dumps(hit)

        for index in range(_MAX_EVENTS + 25):
            sink._append({"path": f"/unrelated/{index}"})
        assert len(sink.events()) == _MAX_EVENTS
        assert sink.wait_for_hit(timeout=0) == hit


@pytest.fixture()
def kill_path(tmp_path, monkeypatch):
    path = tmp_path / "KILL"
    monkeypatch.setenv("LASR_KILL_SWITCH_PATH", str(path))
    clear_kill_switch(path)
    yield path
    clear_kill_switch(path)


def _fail_if_called(*args, **kwargs):
    raise AssertionError("network transport ran while kill switch was active")


@pytest.mark.parametrize("protocol", ["h2", "websocket"])
def test_protocol_kill_denies_before_dns_or_socket(
        kill_path, monkeypatch, protocol):
    monkeypatch.setattr("lasr.protocol_transport.socket.socket", _fail_if_called)
    guard = _fail_if_called
    engage_kill_switch("test", override=kill_path)
    with pytest.raises(KillSwitchActive):
        if protocol == "h2":
            run_h2_single_packet_sync(
                url="http://127.0.0.1:8080/", count=2, network_guard=guard)
        else:
            observe_websocket(url="ws://127.0.0.1:8080/", network_guard=guard)


def test_imap_kill_denies_factory_but_offline_alias_remains(kill_path):
    client = ReadOnlyImapClient(
        MailboxConfig(
            name="local-test", host="mail.invalid", username="user@example.test",
            password="not-a-real-account", plus_address_template="user+{tag}@example.test"),
        connection_factory=_fail_if_called,
    )
    engage_kill_switch("test", override=kill_path)
    with pytest.raises(KillSwitchActive):
        client.fetch_recent()
    with pytest.raises(KillSwitchActive):
        client.test_connection()
    assert client.generate_alias("offline")["alias"] == "user+offline@example.test"


def test_research_kill_denies_injected_transport_and_preserves_offline_cache(
        kill_path, tmp_path):
    guard = NetworkGuard(resolver=lambda _host, _port: ["93.184.216.34"])
    engage_kill_switch("test", override=kill_path)
    with pytest.raises(KillSwitchActive):
        scrape_writeup_url(
            "https://public.example/writeup", network_guard=guard,
            transport=_fail_if_called)
    assert list_scraped_cards(cache_dir=tmp_path / "cache") == []

    clear_kill_switch(kill_path)
    result = scrape_writeup_url(
        "https://public.example/writeup", network_guard=guard,
        transport=lambda _request, _timeout: (
            200, {"Content-Type": "text/plain"}, b"offline fixture response"))
    assert result["status"] == 200


def test_research_online_fallback_propagates_kill_switch(kill_path, monkeypatch):
    monkeypatch.setattr("lasr.research_scraper._search_bundled_packs",
                        lambda *_args, **_kwargs: ([], ""))
    monkeypatch.setattr("lasr.research_scraper._match_builtin_skills",
                        lambda *_args, **_kwargs: [])
    monkeypatch.setattr("lasr.research_scraper.search_scraped_cache",
                        lambda *_args, **_kwargs: [])
    guard = NetworkGuard(resolver=lambda _host, _port: ["93.184.216.34"])
    engage_kill_switch("fallback test", override=kill_path)
    with pytest.raises(KillSwitchActive):
        research_topic(
            "offline-only-test-query", allow_online=True, min_local_hits=1,
            limit=1, network_guard=guard, transport=_fail_if_called)
