import base64
import hashlib
import hmac
import json
import os
import subprocess
import sys

import pytest

from lasr.bundles import (BundleError, load_bundle, sign_bundle, verify_bundle,
                          write_bundle)
from lasr.cli import main
from lasr.engine import HuntConfig, HuntEngine
from lasr.store import EventStore
from lasr.policy import PolicyGate
from lasr.roe import RoE

POLICY = {"http": {"allow_methods": ["GET"]}, "tools": {"allow": ["http_request"]}}
ROE = {
    "schema_version": 1, "engagement_id": "eng-1",
    "authorized_by": "owner", "allowed_hosts": ["example.test"],
    "allowed_methods": ["GET"], "allowed_path_prefixes": ["/"],
    "allowed_tools": ["http_request"], "denied_tools": [],
    "approval_required_tools": [],
    "valid_from": "2026-01-01T00:00:00Z",
    "valid_until": "2027-01-01T00:00:00Z",
}


def _hmac_bundle():
    return sign_bundle({"policy": POLICY, "roe": ROE},
                       hmac_key="shared-secret-value")


def test_hmac_sign_verify_roundtrip_and_tamper_detection():
    bundle = _hmac_bundle()
    assert bundle["schema_version"] == 1
    assert bundle["signature"]["algorithm"] == "hmac-sha256"
    verified = verify_bundle(bundle, hmac_key="shared-secret-value")
    assert verified["valid"] is True
    assert verified["payload"]["roe"]["engagement_id"] == "eng-1"
    assert PolicyGate(verified["payload"]["policy"]).allow_methods == {"GET"}
    assert RoE(verified["payload"]["roe"]).engagement_id == "eng-1"
    tampered = json.loads(json.dumps(bundle))
    tampered["payload"]["roe"]["allowed_hosts"] = ["evil.test"]
    result = verify_bundle(tampered, hmac_key="shared-secret-value")
    assert result["valid"] is False
    assert result["payload"] is None


def test_verify_fails_closed_without_key_or_wrong_key():
    bundle = _hmac_bundle()
    for kwargs in ({}, {"hmac_key": "wrong-secret"}):
        result = verify_bundle(bundle, **kwargs)
        assert result["valid"] is False
        assert result["payload"] is None
    assert verify_bundle(bundle, hmac_key="shared-secret-value")["valid"]


def test_ed25519_sign_verify_roundtrip_and_pinned_pubkey():
    cryptography = pytest.importorskip("cryptography")
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives import serialization
    private = Ed25519PrivateKey.generate()
    pem = private.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption())
    public_raw = private.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    bundle = sign_bundle({"policy": POLICY, "roe": ROE},
                         ed25519_private_key=pem)
    assert bundle["signature"]["algorithm"] == "ed25519"
    assert base64.b64decode(bundle["signature"]["public_key"]) == public_raw
    assert verify_bundle(bundle, ed25519_public_key=public_raw)["valid"] is True
    bad = Ed25519PrivateKey.generate().public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    mismatch = verify_bundle(bundle, ed25519_public_key=bad)
    assert mismatch["valid"] is False
    assert "public_key_mismatch" in mismatch["reasons"]


def test_ed25519_without_cryptography_raises_clear_error(monkeypatch):
    import builtins
    import lasr.bundles as bundles
    real_import = builtins.__import__
    def no_crypto(name, *args, **kwargs):
        if name.startswith("cryptography"):
            raise ImportError("no crypto")
        return real_import(name, *args, **kwargs)
    monkeypatch.setattr(bundles, "_HAS_CRYPTOGRAPHY", False)
    with pytest.raises(BundleError, match="cryptography"):
        sign_bundle({"policy": POLICY}, ed25519_private_key=b"x" * 32)


def test_bundle_verification_rejects_bad_schema_payload_hash_and_payload(tmp_path):
    bundle = _hmac_bundle()
    bad_hash = json.loads(json.dumps(bundle))
    bad_hash["payload_sha256"] = "0" * 64
    assert not verify_bundle(bad_hash, hmac_key="shared-secret-value")["valid"]
    bad_schema = json.loads(json.dumps(bundle))
    bad_schema["schema_version"] = 99
    assert not verify_bundle(bad_schema, hmac_key="shared-secret-value")["valid"]
    with pytest.raises(BundleError):
        sign_bundle({}, hmac_key="shared-secret-value")
    empty = json.loads(json.dumps(bundle))
    empty["payload"] = {}
    assert not verify_bundle(empty, hmac_key="shared-secret-value")["valid"]
    invalid_roe = sign_bundle({"roe": {"schema_version": 1}},
                              hmac_key="shared-secret-value")
    assert not verify_bundle(invalid_roe, hmac_key="shared-secret-value")["valid"]


def test_write_bundle_is_atomic_mode_600_and_refuses_overwrite(tmp_path):
    bundle = _hmac_bundle()
    path = tmp_path / "bundle.json"
    write_bundle(bundle, path)
    assert json.loads(path.read_text(encoding="utf-8")) == bundle
    assert (path.stat().st_mode & 0o777) == 0o600
    with pytest.raises(FileExistsError):
        write_bundle(bundle, path)
    write_bundle(bundle, path, force=True)
    assert load_bundle(path) == bundle


def test_bundle_cli_sign_verify_and_exit_codes(tmp_path, monkeypatch, capsys):
    policy = tmp_path / "policy.json"
    roe = tmp_path / "roe.json"
    policy.write_text(json.dumps(POLICY), encoding="utf-8")
    roe.write_text(json.dumps(ROE), encoding="utf-8")
    bundle_path = tmp_path / "signed.json"
    monkeypatch.setenv("LASR_BUNDLE_HMAC_KEY", "shared-secret-value")
    monkeypatch.setattr(sys, "argv", [
        "lasr", "bundle", "sign", "--policy", str(policy), "--roe", str(roe),
        "--out", str(bundle_path)])
    with pytest.raises(SystemExit) as exc:
        main()
    assert exc.value.code == 0
    assert json.loads(bundle_path.read_text(encoding="utf-8"))["payload"]["policy"] == POLICY
    capsys.readouterr()
    monkeypatch.setattr(sys, "argv", [
        "lasr", "bundle", "verify", str(bundle_path), "--json"])
    with pytest.raises(SystemExit) as exc:
        main()
    assert exc.value.code == 0
    assert json.loads(capsys.readouterr().out)["valid"] is True
    monkeypatch.setenv("LASR_BUNDLE_HMAC_KEY", "wrong")
    monkeypatch.setattr(sys, "argv", ["lasr", "bundle", "verify", str(bundle_path)])
    with pytest.raises(SystemExit) as exc:
        main()
    assert exc.value.code == 1


def test_policy_only_bundle_keeps_explicit_roe(tmp_path, monkeypatch):
    bundle = sign_bundle({"policy": POLICY}, hmac_key="shared-secret-value")
    path = tmp_path / "policy-only.json"
    write_bundle(bundle, path, force=True)
    roe_path = tmp_path / "roe.json"
    roe_path.write_text(json.dumps(ROE), encoding="utf-8")
    monkeypatch.setenv("LASR_BUNDLE_HMAC_KEY", "shared-secret-value")
    monkeypatch.delenv("LASR_BUNDLE_ED25519_PUBKEY", raising=False)
    config = HuntConfig(goal="g", target="http://example.test",
                        policy_bundle_path=path, roe_path=roe_path)
    engine = HuntEngine(object(), EventStore(tmp_path / "e.db"), config)
    assert engine.policy.allow_methods == {"GET"}
    assert engine.roe.engagement_id == "eng-1"


def test_hunt_rejects_tampered_policy_bundle(tmp_path, monkeypatch):
    bundle = _hmac_bundle()
    bundle["payload"]["roe"]["allowed_hosts"] = ["evil.test"]
    path = tmp_path / "tampered.json"
    write_bundle(bundle, path, force=True)
    monkeypatch.setenv("LASR_BUNDLE_HMAC_KEY", "shared-secret-value")
    monkeypatch.delenv("LASR_BUNDLE_ED25519_PUBKEY", raising=False)
    config = HuntConfig(goal="g", target="http://example.test",
                        policy_bundle_path=path)
    with pytest.raises(ValueError, match="policy_bundle"):
        from lasr.engine import HuntEngine
        HuntEngine(object(), EventStore(tmp_path / "e.db"), config)
