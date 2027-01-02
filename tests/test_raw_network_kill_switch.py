from __future__ import annotations

import pytest

from lasr import exploit_verifier as ev
from lasr.kill_switch import KillSwitchActive


def test_raw_h2_socket_is_stopped_before_tls_or_tcp(monkeypatch):
    def stop(_context):
        raise KillSwitchActive("test stop")

    def forbidden(*_args, **_kwargs):
        raise AssertionError("socket allocation after kill switch")
    monkeypatch.setattr("lasr.kill_switch.assert_not_killed", stop)
    monkeypatch.setattr("socket.socket", forbidden)
    with pytest.raises(KillSwitchActive):
        ev._h2_open_socket("example.invalid", 443, ["192.0.2.1"], 0.5)


@pytest.mark.parametrize("mode", ["smuggling", "h2_desync"])
def test_raw_protocol_verifiers_stop_before_dns_or_connections(mode, monkeypatch):
    def stop(_context):
        raise KillSwitchActive("test stop")

    def forbidden(*_args, **_kwargs):
        raise AssertionError("network access after kill switch")
    monkeypatch.setattr("lasr.kill_switch.assert_not_killed", stop)
    monkeypatch.setattr("socket.socket", forbidden)
    monkeypatch.setattr("socket.getaddrinfo", forbidden)
    url = "https://example.invalid/"
    with pytest.raises(KillSwitchActive):
        getattr(ev, "verify_" + mode)(url=url, run_scope=[url])
