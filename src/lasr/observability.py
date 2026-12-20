from __future__ import annotations

import hashlib
import hmac
import importlib.metadata as importlib_metadata
import json
import os
import platform
import subprocess
import threading
import time
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

from . import __version__
from .redaction import contains_sensitive_field_name


def _canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


class JsonlLogger:
    """Append-only operational telemetry; fields are preserved verbatim until finalization."""

    def __init__(self, path: str | Path, run_id: str):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.run_id = run_id
        self._lock = threading.Lock()

    def emit(self, event: str, **fields: Any) -> None:
        record = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "run_id": self.run_id,
            "event": event,
            "fields": fields,
        }
        line = _canonical(record) + "\n"
        with self._lock:
            fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
            with os.fdopen(fd, "a", encoding="utf-8") as handle:
                handle.write(line)

    @contextmanager
    def span(self, name: str, **fields: Any) -> Iterator[dict[str, str]]:
        trace_id, span_id = uuid.uuid4().hex, uuid.uuid4().hex[:16]
        started = time.perf_counter()
        self.emit("span.started", name=name, trace_id=trace_id, span_id=span_id, **fields)
        context = {"trace_id": trace_id, "span_id": span_id}
        try:
            yield context
        except Exception as exc:
            self.emit("span.failed", name=name, trace_id=trace_id, span_id=span_id,
                      duration_ms=round((time.perf_counter() - started) * 1000, 3),
                      error_type=type(exc).__name__)
            raise
        else:
            self.emit("span.completed", name=name, trace_id=trace_id, span_id=span_id,
                      duration_ms=round((time.perf_counter() - started) * 1000, 3))


def prompt_sha256(text: str) -> str:
    return hashlib.sha256(str(text).encode("utf-8")).hexdigest()

def _installed_revision() -> str:
    """Identify an installed distribution (wheel/sdist) without a git checkout."""
    try:
        dist = importlib_metadata.distribution("lasr-prototype")
        raw = dist.read_text("direct_url.json")
    except Exception:
        raw = None
    if raw:
        try:
            direct = json.loads(raw)
        except ValueError:
            direct = None
        vcs = direct.get("vcs_info") if isinstance(direct, dict) else None
        commit = vcs.get("commit_id") if isinstance(vcs, dict) else None
        if isinstance(commit, str) and commit.strip():
            dirty = bool(vcs.get("dirty")) if isinstance(vcs, dict) else False
            return commit.strip() + ("-dirty" if dirty else "")
    return f"version:{__version__}"


def detect_repository_revision() -> str:
    """Return the source checkout revision, marking uncommitted changes dirty.

    Falls back to PEP 610 VCS metadata for installed wheels, or an explicit
    package version string when no VCS metadata is available.
    """
    root = Path(__file__).resolve().parents[2]
    try:
        proc = subprocess.run(
            ["git", "-C", str(root), "rev-parse", "HEAD"],
            capture_output=True, text=True, timeout=5, check=False)
        revision = (proc.stdout or "").strip()
        if proc.returncode == 0 and len(revision) == 40:
            status = subprocess.run(
                ["git", "-C", str(root), "status", "--porcelain"],
                capture_output=True, text=True, timeout=5, check=False)
            dirty = (status.returncode == 0
                     and bool((status.stdout or "").strip()))
            return revision + ("-dirty" if dirty else "")
    except (OSError, subprocess.SubprocessError):
        pass
    return _installed_revision()

class RunManifest:
    """Reproducibility manifest; accepts safe metadata and never redacts operational state."""

    @staticmethod
    def config_sha256(safe_config: dict[str, Any]) -> str:
        return hashlib.sha256(_canonical(safe_config).encode()).hexdigest()

    @staticmethod
    def _resolve_key(hmac_key: str | bytes | None) -> bytes | None:
        if hmac_key is None:
            raw = os.environ.get("LASR_MANIFEST_KEY", "")
            return raw.encode("utf-8") if raw else None
        if isinstance(hmac_key, bytes):
            return hmac_key or None
        text = str(hmac_key)
        return text.encode("utf-8") if text else None

    @staticmethod
    def _normalize_prompt_hashes(prompt_hashes: Any) -> dict[str, str]:
        if prompt_hashes is None:
            return {}
        if not isinstance(prompt_hashes, dict):
            raise ValueError("prompt_hashes must be an object")
        normalized: dict[str, str] = {}
        for name, digest in prompt_hashes.items():
            if not isinstance(name, str) or not name.strip():
                raise ValueError("prompt hash names must be non-empty strings")
            if not isinstance(digest, str) or len(digest) != 64:
                raise ValueError(f"prompt hash for {name!r} must be a SHA-256 hex digest")
            normalized[name] = digest
        return normalized

    @staticmethod
    def _signature_valid(record: dict[str, Any], key: bytes | None) -> bool:
        signature = record.get("signature")
        if key is None or not isinstance(signature, dict):
            return False
        if signature.get("algorithm") != "hmac-sha256":
            return False
        value = signature.get("value")
        if not isinstance(value, str) or not value:
            return False
        body = {k: v for k, v in record.items() if k != "signature"}
        expected = hmac.new(key, _canonical(body).encode("utf-8"),
                            hashlib.sha256).hexdigest()
        return hmac.compare_digest(value, expected)

    @staticmethod
    def create(path: str | Path, *, run_id: str, safe_config: dict[str, Any],
               repository_revision: str | None = None, tokenizer_name: str | None = None,
               prompt_hashes: dict[str, str] | None = None,
               hmac_key: str | bytes | None = None) -> dict[str, Any]:
        if not run_id:
            raise ValueError("run_id is required")
        if not isinstance(safe_config, dict):
            raise ValueError("safe_config must be an object")
        if contains_sensitive_field_name(safe_config):
            raise ValueError("safe_config must not contain credential fields")
        config_hash = RunManifest.config_sha256(safe_config)
        hashes = RunManifest._normalize_prompt_hashes(prompt_hashes)
        payload = {
            "schema_version": 1,
            "run_id": run_id,
            "created_at": datetime.now(timezone.utc).isoformat(),
            "lasr_version": __version__,
            "python_version": platform.python_version(),
            "platform": platform.platform(),
            "repository_revision": repository_revision,
            "tokenizer": tokenizer_name,
            "prompt_hashes": hashes,
            "safe_config": safe_config,
            "config_sha256": config_hash,
        }
        manifest_hash = hashlib.sha256(_canonical(payload).encode()).hexdigest()
        record = payload | {"manifest_sha256": manifest_hash}
        key = RunManifest._resolve_key(hmac_key)
        if key is not None:
            signature = hmac.new(key, _canonical(record).encode("utf-8"),
                                 hashlib.sha256).hexdigest()
            record["signature"] = {"algorithm": "hmac-sha256", "value": signature}
        destination = Path(path)
        destination.parent.mkdir(parents=True, exist_ok=True)
        temporary = destination.with_name(destination.name + "." + uuid.uuid4().hex + ".tmp")
        fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(json.dumps(record, indent=2, sort_keys=True))
            handle.write("\n")
        try:
            os.link(temporary, destination)
        except FileExistsError:
            temporary.unlink(missing_ok=True)
            raise
        temporary.unlink(missing_ok=True)
        return record

    @staticmethod
    def _hash_valid(record: Any) -> bool:
        if not isinstance(record, dict):
            return False
        manifest_hash = record.get("manifest_sha256")
        if not manifest_hash:
            return False
        body = {key: value for key, value in record.items()
                if key not in {"manifest_sha256", "signature"}}
        safe_config = record.get("safe_config")
        if not isinstance(safe_config, dict):
            return False
        expected = hashlib.sha256(_canonical(body).encode()).hexdigest()
        return (manifest_hash == expected
                and record.get("config_sha256") == RunManifest.config_sha256(safe_config))

    @staticmethod
    def _verify_record(record: Any, hmac_key: str | bytes | None = None) -> bool:
        if not RunManifest._hash_valid(record):
            return False
        key = RunManifest._resolve_key(hmac_key)
        if "signature" in record:
            return RunManifest._signature_valid(record, key)
        return key is None

    @staticmethod
    def verify(path: str | Path, *, hmac_key: str | bytes | None = None) -> bool:
        try:
            record = json.loads(Path(path).read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return False
        return RunManifest._verify_record(record, hmac_key)

    @staticmethod
    def check(path: str | Path, *, run_id: str,
              safe_config: dict[str, Any],
              repository_revision: str | None = None,
              prompt_hashes: dict[str, str] | None = None,
              hmac_key: str | bytes | None = None) -> list[str]:
        """Return stable warning codes without trusting or rewriting the file."""
        destination = Path(path)
        if not destination.exists():
            return ["manifest_missing"]
        try:
            record = json.loads(destination.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return ["manifest_unreadable"]
        if not isinstance(record, dict):
            return ["manifest_unreadable"]
        warnings: list[str] = []
        if not RunManifest._hash_valid(record):
            warnings.append("manifest_integrity_mismatch")
        key = RunManifest._resolve_key(hmac_key)
        if "signature" in record:
            if not RunManifest._signature_valid(record, key):
                warnings.append("manifest_signature_invalid")
        elif key is not None:
            warnings.append("manifest_signature_missing")
        if record.get("run_id") != run_id:
            warnings.append("manifest_run_id_mismatch")
        old_config = record.get("safe_config")
        old_config = old_config if isinstance(old_config, dict) else {}

        def scope_set(value: Any) -> list[str]:
            if not isinstance(value, (list, tuple, set)):
                return []
            return sorted({str(item) for item in value})

        if old_config.get("target") != safe_config.get("target"):
            warnings.append("manifest_target_mismatch")
        if scope_set(old_config.get("scope")) != scope_set(safe_config.get("scope")):
            warnings.append("manifest_scope_mismatch")
        if record.get("config_sha256") != RunManifest.config_sha256(safe_config):
            warnings.append("manifest_config_sha256_mismatch")
        if prompt_hashes is not None:
            expected_prompts = RunManifest._normalize_prompt_hashes(prompt_hashes)
            if record.get("prompt_hashes") != expected_prompts:
                warnings.append("manifest_prompt_hash_mismatch")
        if repository_revision is not None \
                and record.get("repository_revision") != repository_revision:
            warnings.append("manifest_revision_mismatch")
        return warnings
