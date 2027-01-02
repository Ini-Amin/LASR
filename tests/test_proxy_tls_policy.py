from __future__ import annotations

import ssl
from pathlib import Path

import pytest

from lasr.proxy import RecordingProxy
from lasr.store import EventStore
from lasr.tools import HuntScope


def make_proxy(tmp_path: Path, **kwargs):
    store = EventStore(tmp_path / "policy.db")
    proxy = RecordingProxy(
        store=store,
        run_id="policy",
        scope=HuntScope.build("https://example.invalid"),
        identify=("X-Lab-Owner", "security-tests"),
        mitm=True,
        mitm_ca_dir=tmp_path / "trust-indices",
        **kwargs,
    )
    return store, proxy


def test_verifying_upstream_is_default(tmp_path):
    store, proxy = make_proxy(tmp_path)
    try:
        assert proxy.mitm_verify_upstream is True
        context = proxy._upstream_tls_context("example.com")
        assert context.check_hostname is True
        assert context.verify_mode is ssl.CERT_REQUIRED
    finally:
        store.close()


def test_non_loopback_insecure_attempt_fails_before_connection(tmp_path):
    store, proxy = make_proxy(tmp_path, mitm_verify_upstream=False)
    try:
        with pytest.raises(ssl.SSLCertVerificationError, match="outside loopback"):
            proxy._upstream_tls_context("localhost.evil.invalid")
        with pytest.raises(ssl.SSLCertVerificationError, match="outside loopback"):
            proxy._upstream_tls_context("example.com")
    finally:
        store.close()


@pytest.mark.parametrize("host", ["127.0.0.1", "localhost", "::1"])
def test_explicit_insecure_mode_is_loopback_only(host, tmp_path):
    store, proxy = make_proxy(tmp_path, mitm_verify_upstream=False)
    try:
        # Only this explicitly selected local case may opt out of verification.
        context = proxy._upstream_tls_context(host)
        assert context.verify_mode is ssl.CERT_NONE
        assert context.check_hostname is False
    finally:
        store.close()


def test_bad_upstream_ca_file_never_falls_back_to_insecure(tmp_path):
    store, proxy = make_proxy(tmp_path, mitm_upstream_ca_file=tmp_path / "missing-ca.pem")
    try:
        with pytest.MonkeyPatch.context() as mp:
            def forbidden_insecure():
                raise AssertionError("insecure fallback was attempted")
            mp.setattr(ssl, "_create_unverified_context", forbidden_insecure)
            with pytest.raises(ssl.SSLError, match="upstream CA bundle") as failure:
                proxy._upstream_tls_context("localhost")
        assert "upstream CA bundle" in str(failure.value)
        assert str(tmp_path) not in str(failure.value)
    finally:
        store.close()


def test_unknown_verify_env_is_not_an_implicit_insecure_enable(tmp_path, monkeypatch):
    monkeypatch.setenv("LASR_PROXY_MITM_VERIFY_UPSTREAM", "ambiguous")
    with pytest.raises(ValueError, match="must be a boolean"):
        make_proxy(tmp_path)


def test_proxy_start_aborts_on_kill_switch(tmp_path):
    from lasr.kill_switch import KillSwitchActive

    store, proxy = make_proxy(tmp_path)
    try:
        with pytest.MonkeyPatch.context() as mp:
            def force_stop(_context):
                raise KillSwitchActive("synthetic stop")
            mp.setattr("lasr.kill_switch.assert_not_killed", force_stop)
            with pytest.raises(KillSwitchActive):
                proxy.start()
        assert proxy._server is None
    finally:
        store.close()

