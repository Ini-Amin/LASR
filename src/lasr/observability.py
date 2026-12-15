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

_SENSITIVE = ("secret", "password", "token", "api_key", "authorization", "cookie", "credential")


def _redact(value: Any) -> Any:
    if isinstance(value, dict):
        return {str(key): ("[REDACTED]" if any(part in str(key).lower() for part in _SENSITIVE) else _redact(item))
                for key, item in value.items()}
    if isinstance(value, list):
        return [_redact(item) for item in value]
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    return str(value)


def _canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


class JsonlLogger:
    """Local structured JSONL logger with key-based secret redaction."""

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
            "fields": _redact(fields),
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
    """Reproducibility manifest that accepts only explicit, redacted configuration metadata."""

    @staticmethod
    def create(path: str | Path, *, run_id: str, safe_config: dict[str, Any],
               repository_revision: str | None = None, tokenizer_name: str | None = None) -> dict[str, Any]:
        if not run_id:
            raise ValueError("run_id is required")
        safe = _redact(safe_config)
        config_hash = hashlib.sha256(_canonical(safe).encode()).hexdigest()
        payload = {
            "schema_version": 1,
            "run_id": run_id,
            "created_at": datetime.now(timezone.utc).isoformat(),
            "lasr_version": __version__,
            "python_version": platform.python_version(),
            "platform": platform.platform(),
            "repository_revision": repository_revision,
            "tokenizer": tokenizer_name,
            "safe_config": safe,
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
    def verify(path: str | Path) -> bool:
        record = json.loads(Path(path).read_text(encoding="utf-8"))
        manifest_hash = record.pop("manifest_sha256", None)
        if not manifest_hash:
            return False
        expected = hashlib.sha256(_canonical(record).encode()).hexdigest()
        config_hash = hashlib.sha256(_canonical(record.get("safe_config", {})).encode()).hexdigest()
        return manifest_hash == expected and record.get("config_sha256") == config_hash
