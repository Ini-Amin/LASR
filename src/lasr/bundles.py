"""Canonical, signed policy/RoE bundles with Ed25519 and HMAC-SHA256.

Bundles let an operator distribute a policy and/or RoE contract together and
detect post-approval modification. Signing uses Ed25519 when the optional
``cryptography`` package is available; HMAC-SHA256 works on stdlib alone.
Verification is fail-closed and always requires a pinned key.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import uuid
from datetime import datetime, timezone
from os import PathLike
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from .policy import PolicyGate
    from .roe import RoE

SCHEMA_VERSION = 1
BUNDLE_KIND = "lasr.policy-bundle"
try:
    from cryptography.hazmat.primitives import serialization as _serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import (
        Ed25519PrivateKey as _Ed25519PrivateKey,
        Ed25519PublicKey as _Ed25519PublicKey)
    _HAS_CRYPTOGRAPHY = True
except ImportError:  # pragma: no cover - optional dependency
    _HAS_CRYPTOGRAPHY = False


class BundleError(ValueError):
    """The bundle is malformed or the requested key/algorithm is unavailable."""


def canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False)


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _read_key_bytes(value: Any) -> bytes:
    if isinstance(value, bytes):
        return value
    text = str(value or "").strip()
    if not text:
        return b""
    if text.startswith("-----BEGIN ") or "\n" in text:
        return text.encode("utf-8")
    if os.path.isfile(text):
        from pathlib import Path
        return Path(text).read_bytes()
    try:
        return base64.b64decode(text, validate=True)
    except (ValueError, TypeError):
        return text.encode("utf-8")


def _ed25519_private(raw: bytes) -> Any:
    if not _HAS_CRYPTOGRAPHY:
        raise BundleError(
            "Ed25519 bundle signing requires the optional 'cryptography' package; "
            "use hmac_key for the stdlib fallback")
    if raw.startswith(b"-----BEGIN "):
        try:
            key = _serialization.load_pem_private_key(raw, password=None)
        except (TypeError, ValueError) as exc:
            raise BundleError(f"invalid Ed25519 private key PEM: {exc}") from exc
    else:
        if len(raw) != 32:
            raise BundleError("raw Ed25519 private key must be 32 bytes")
        try:
            key = _Ed25519PrivateKey.from_private_bytes(raw)
        except ValueError as exc:
            raise BundleError(f"invalid Ed25519 private key: {exc}") from exc
    if not isinstance(key, _Ed25519PrivateKey):
        raise BundleError("private key must be Ed25519")
    return key


def _ed25519_public(raw: bytes) -> Any:
    if not _HAS_CRYPTOGRAPHY:
        raise BundleError(
            "Ed25519 bundle verification requires the optional 'cryptography' package")
    if raw.startswith(b"-----BEGIN "):
        try:
            key = _serialization.load_pem_public_key(raw)
        except (TypeError, ValueError) as exc:
            raise BundleError(f"invalid Ed25519 public key PEM: {exc}") from exc
    else:
        if len(raw) != 32:
            raise BundleError("raw Ed25519 public key must be 32 bytes")
        try:
            key = _Ed25519PublicKey.from_public_bytes(raw)
        except ValueError as exc:
            raise BundleError(f"invalid Ed25519 public key: {exc}") from exc
    if not isinstance(key, _Ed25519PublicKey):
        raise BundleError("public key must be Ed25519")
    return key


def _public_raw(key: Any) -> bytes:
    return key.public_bytes(_serialization.Encoding.Raw,
                            _serialization.PublicFormat.Raw)


def _unsigned_body(payload: dict[str, Any], meta: dict[str, Any],
                   created_at: str) -> dict[str, Any]:
    payload_hash = _sha256_hex(canonical_json(payload).encode("utf-8"))
    return {
        "schema_version": SCHEMA_VERSION,
        "kind": BUNDLE_KIND,
        "created_at": created_at,
        "meta": meta,
        "payload": payload,
        "payload_sha256": payload_hash,
    }


def sign_bundle(payload: dict[str, Any], *, ed25519_private_key: Any = None,
                hmac_key: str | bytes | None = None,
                meta: dict[str, Any] | None = None) -> dict[str, Any]:
    """Sign a canonical policy/RoE payload and return the bundle document."""
    if not isinstance(payload, dict) or not payload:
        raise BundleError("bundle payload must be a non-empty JSON object")
    if (ed25519_private_key is None) == (hmac_key is None):
        raise BundleError("provide exactly one of ed25519_private_key or hmac_key")
    clean_meta = dict(meta or {})
    if not isinstance(clean_meta, dict):
        raise BundleError("meta must be a JSON object")
    created_at = datetime.now(timezone.utc).isoformat()
    body = _unsigned_body(payload, clean_meta, created_at)
    body_bytes = canonical_json(body).encode("utf-8")
    if ed25519_private_key is not None:
        private = _ed25519_private(_read_key_bytes(ed25519_private_key))
        public_bytes = _public_raw(private.public_key())
        signature = base64.b64encode(private.sign(body_bytes)).decode("ascii")
        sig = {
            "algorithm": "ed25519",
            "key_id": _sha256_hex(public_bytes)[:16],
            "public_key": base64.b64encode(public_bytes).decode("ascii"),
            "value": signature,
        }
    else:
        assert hmac_key is not None
        secret = hmac_key.encode("utf-8") if isinstance(hmac_key, str) else bytes(hmac_key)
        if not secret:
            raise BundleError("hmac_key must be non-empty")
        signature = hmac.new(secret, body_bytes, hashlib.sha256).hexdigest()
        sig = {
            "algorithm": "hmac-sha256",
            "key_id": _sha256_hex(secret)[:16],
            "value": signature,
        }
    return {**body, "signature": sig}


def _reasons(bundle: Any) -> list[str]:
    if not isinstance(bundle, dict):
        return ["bundle must be a JSON object"]
    reasons: list[str] = []
    if bundle.get("schema_version") != SCHEMA_VERSION:
        reasons.append("unsupported_schema_version")
    if bundle.get("kind") != BUNDLE_KIND:
        reasons.append("unexpected_bundle_kind")
    payload = bundle.get("payload")
    if not isinstance(payload, dict) or not payload:
        reasons.append("missing_payload")
    sig = bundle.get("signature")
    if not isinstance(sig, dict):
        reasons.append("missing_signature")
        return reasons
    if sig.get("algorithm") not in {"ed25519", "hmac-sha256"}:
        reasons.append("unsupported_algorithm")
    return reasons


def verify_bundle(bundle: Any, *, ed25519_public_key: Any = None,
                  hmac_key: str | bytes | None = None) -> dict[str, Any]:
    """Verify bundle integrity and signature against a pinned key.

    Returns ``{"valid", "algorithm", "key_id", "reasons", "payload"}``. On
    failure ``payload`` is None so callers cannot use unverified content.
    """
    reasons = _reasons(bundle)
    sig = bundle.get("signature") if isinstance(bundle, dict) else None
    sig = sig if isinstance(sig, dict) else {}
    algorithm = str(sig.get("algorithm") or "")
    key_id = str(sig.get("key_id") or "")
    if reasons:
        return {"valid": False, "algorithm": algorithm, "key_id": key_id,
                "reasons": reasons, "payload": None}
    payload = bundle["payload"]
    body = {key: value for key, value in bundle.items() if key != "signature"}
    expected_hash = _sha256_hex(canonical_json(payload).encode("utf-8"))
    if bundle.get("payload_sha256") != expected_hash:
        reasons.append("payload_sha256_mismatch")
    body_bytes = canonical_json(body).encode("utf-8")
    if algorithm == "ed25519":
        if ed25519_public_key is None:
            reasons.append("missing_verification_key")
        else:
            try:
                pinned = _public_raw(_ed25519_public(_read_key_bytes(ed25519_public_key)))
                embedded = sig.get("public_key")
                embedded_raw = base64.b64decode(embedded, validate=True) \
                    if isinstance(embedded, str) else b""
                if embedded_raw != pinned:
                    reasons.append("public_key_mismatch")
                else:
                    public = _ed25519_public(pinned)
                    public.verify(base64.b64decode(sig.get("value") or "",
                                                   validate=True), body_bytes)
            except BundleError as exc:
                reasons.append(str(exc))
            except Exception as exc:
                reasons.append(f"signature_invalid: {type(exc).__name__}")
    elif algorithm == "hmac-sha256":
        if hmac_key is None:
            reasons.append("missing_verification_key")
        else:
            secret = hmac_key.encode("utf-8") if isinstance(hmac_key, str) else bytes(hmac_key)
            if not secret:
                reasons.append("missing_verification_key")
            else:
                expected = hmac.new(secret, body_bytes, hashlib.sha256).hexdigest()
                if not hmac.compare_digest(str(sig.get("value") or ""), expected):
                    reasons.append("signature_invalid")
    if not reasons:
        try:
            verify_bundle_payload(payload)
        except Exception as exc:
            reasons.append(f"invalid_payload: {exc}")
    return {
        "valid": not reasons,
        "algorithm": algorithm,
        "key_id": key_id,
        "reasons": reasons,
        "payload": payload if not reasons else None,
    }


def load_bundle(path: str | PathLike) -> dict[str, Any]:
    from pathlib import Path
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise BundleError(f"cannot read bundle: {exc}") from exc
    if not isinstance(data, dict):
        raise BundleError("bundle must be a JSON object")
    return data


def write_bundle(bundle: dict[str, Any], path: str | PathLike,
                 *, force: bool = False) -> None:
    """Write a bundle atomically with mode 600."""
    from pathlib import Path
    destination = Path(path)
    if destination.exists() and not force:
        raise FileExistsError(f"bundle already exists: {destination}")
    destination.parent.mkdir(parents=True, exist_ok=True)
    temporary = destination.with_name(
        destination.name + "." + uuid.uuid4().hex + ".tmp")
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(canonical_json(bundle))
            handle.write("\n")
        if force:
            os.replace(temporary, destination)
        else:
            os.link(temporary, destination)
            temporary.unlink()
    except BaseException:
        try:
            temporary.unlink()
        except OSError:
            pass
        raise


def verify_bundle_payload(payload: dict[str, Any]) -> tuple[PolicyGate | None, RoE | None]:
    """Validate embedded policy and RoE contracts; fail closed on bad payloads."""
    from .policy import PolicyGate
    from .roe import RoE
    policy_raw = payload.get("policy")
    roe_raw = payload.get("roe")
    if policy_raw is None and roe_raw is None:
        raise BundleError("bundle contains neither policy nor RoE")
    policy = PolicyGate(policy_raw) if policy_raw is not None else None
    roe = RoE(roe_raw) if roe_raw is not None else None
    return policy, roe


def resolve_policy_and_roe(
    *, policy_bundle_path: str | PathLike[str] | None = None,
    policy_path: str | PathLike[str] | None = None,
    roe_path: str | PathLike[str] | None = None,
) -> tuple[PolicyGate | None, RoE | None]:
    """Load policy and RoE, verifying any signed bundle fail-closed first.

    Shared by both single-agent (HuntEngine) and multi-agent (TeamEngine)
    runtimes so signed bundles are never silently ignored in team mode.
    """
    from pathlib import Path
    from .policy import PolicyGate
    from .roe import RoE
    if policy_bundle_path is not None:
        bundle = load_bundle(policy_bundle_path)
        pubkey = os.environ.get("LASR_BUNDLE_ED25519_PUBKEY") or None
        hmac_key = os.environ.get("LASR_BUNDLE_HMAC_KEY") or None
        verified = verify_bundle(
            bundle, ed25519_public_key=pubkey, hmac_key=hmac_key)
        if not verified["valid"]:
            raise ValueError(
                "invalid policy_bundle: "
                + ", ".join(verified["reasons"]))
        bundle_policy, bundle_roe = verify_bundle_payload(verified["payload"])
        policy = bundle_policy or (
            PolicyGate.load(Path(policy_path)) if policy_path else None)
        roe = bundle_roe or (RoE.load(Path(roe_path)) if roe_path else None)
        return policy, roe
    policy = PolicyGate.load(Path(policy_path)) if policy_path else None
    roe = RoE.load(Path(roe_path)) if roe_path else None
    return policy, roe
