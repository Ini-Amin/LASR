from __future__ import annotations

import hashlib
import json
import os
import platform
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


class RunManifest:
    """Reproducibility manifest; accepts safe metadata and never redacts operational state."""

    @staticmethod
    def config_sha256(safe_config: dict[str, Any]) -> str:
        return hashlib.sha256(_canonical(safe_config).encode()).hexdigest()

    @staticmethod
    def create(path: str | Path, *, run_id: str, safe_config: dict[str, Any],
               repository_revision: str | None = None, tokenizer_name: str | None = None) -> dict[str, Any]:
        if not run_id:
            raise ValueError("run_id is required")
        if not isinstance(safe_config, dict):
            raise ValueError("safe_config must be an object")
        if contains_sensitive_field_name(safe_config):
            raise ValueError("safe_config must not contain credential fields")
        config_hash = RunManifest.config_sha256(safe_config)
        payload = {
            "schema_version": 1,
            "run_id": run_id,
            "created_at": datetime.now(timezone.utc).isoformat(),
            "lasr_version": __version__,
            "python_version": platform.python_version(),
            "platform": platform.platform(),
            "repository_revision": repository_revision,
            "tokenizer": tokenizer_name,
            "safe_config": safe_config,
            "config_sha256": config_hash,
        }
        manifest_hash = hashlib.sha256(_canonical(payload).encode()).hexdigest()
        record = payload | {"manifest_sha256": manifest_hash}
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
    def _verify_record(record: Any) -> bool:
        if not isinstance(record, dict):
            return False
        manifest_hash = record.get("manifest_sha256")
        if not manifest_hash:
            return False
        body = {key: value for key, value in record.items()
                if key != "manifest_sha256"}
        safe_config = record.get("safe_config")
        if not isinstance(safe_config, dict):
            return False
        expected = hashlib.sha256(_canonical(body).encode()).hexdigest()
        return (manifest_hash == expected
                and record.get("config_sha256") == RunManifest.config_sha256(safe_config))

    @staticmethod
    def verify(path: str | Path) -> bool:
        try:
            record = json.loads(Path(path).read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return False
        return RunManifest._verify_record(record)

    @staticmethod
    def check(path: str | Path, *, run_id: str,
              safe_config: dict[str, Any]) -> list[str]:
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
        if not RunManifest._verify_record(record):
            warnings.append("manifest_integrity_mismatch")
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
        return warnings
