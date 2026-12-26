"""Operator secret hygiene shared by tools, gate, spill files, and bundles."""
from __future__ import annotations

import os
import re
import threading
from typing import Any, Mapping

_SECRET_ENV = re.compile(
    r"(?:^|_)(?:API_?KEY|KEY|KEY_ID|TOKEN|SECRET|PASSWORD|PASSWD|PASS|"
    r"CREDENTIALS?|PWD|DSN|AUTH|SESSION|COOKIE)S?$|"
    r"^(?:PGPASSWORD|DATABASE_URL|DB_URL|REDIS_URL|MONGO_URL|"
    r"POSTGRES_URL|MYSQL_URL|AMQP_URL|BROKER_URL|CONNECTION_STRING)$",
    re.I)
_RUNTIME_LOCK = threading.RLock()
# Maps secret value -> {logical_name: refcount} so concurrent runs can register
# and unregister broker/vault secrets without leaking values across runs.
_RUNTIME_SECRETS: dict[str, dict[str, int]] = {}
# Values that must be redacted from outputs/events but are not treated as
# operator env secrets in the argument gate (e.g. operator identity headers).
_REDACTION_SECRETS: dict[str, int] = {}


def register_redaction_secrets(secrets: Mapping[str, str]) -> None:
    with _RUNTIME_LOCK:
        for raw in secrets.values():
            value = str(raw or "")
            if len(value) >= 4:
                _REDACTION_SECRETS[value] = _REDACTION_SECRETS.get(value, 0) + 1


def unregister_redaction_secrets(secrets: Mapping[str, str]) -> None:
    with _RUNTIME_LOCK:
        for raw in secrets.values():
            value = str(raw or "")
            count = _REDACTION_SECRETS.get(value, 0)
            if count <= 1:
                _REDACTION_SECRETS.pop(value, None)
            elif count > 1:
                _REDACTION_SECRETS[value] = count - 1


def register_runtime_secrets(secrets: Mapping[str, str]) -> dict[str, str]:
    """Register secret values for global masking/redaction during an active run."""
    registered: dict[str, str] = {}
    with _RUNTIME_LOCK:
        for name, raw in secrets.items():
            value = str(raw or "")
            if len(value) < 6:
                continue
            label = str(name or "vault_secret")
            bucket = _RUNTIME_SECRETS.setdefault(value, {})
            bucket[label] = bucket.get(label, 0) + 1
            registered[label] = value
    return registered


def unregister_runtime_secrets(secrets: Mapping[str, str]) -> None:
    """Release previously registered runtime secret values."""
    with _RUNTIME_LOCK:
        for name, raw in secrets.items():
            value = str(raw or "")
            if not value:
                continue
            label = str(name or "vault_secret")
            bucket = _RUNTIME_SECRETS.get(value)
            if not bucket:
                continue
            count = bucket.get(label, 0)
            if count <= 1:
                bucket.pop(label, None)
            else:
                bucket[label] = count - 1
            if not bucket:
                _RUNTIME_SECRETS.pop(value, None)


def secret_values(env: Mapping[str, str] | None = None) -> dict[str, str]:
    source = os.environ if env is None else env
    values: dict[str, str] = {}
    for key, value in source.items():
        if len(value) >= 8 and (key == "LASR_LLM_API_KEY" or _SECRET_ENV.search(key)):
            values[key] = value
    with _RUNTIME_LOCK:
        for index, (value, labels) in enumerate(_RUNTIME_SECRETS.items()):
            if not labels:
                continue
            name = sorted(labels)[0]
            key = name if name not in values else f"{name}#{index}"
            values[key] = value
    return values


def sanitized_shell_env(base: dict[str, str] | None = None) -> dict[str, str]:
    """Shell subprocess env with secret-bearing variables stripped."""
    env = dict(os.environ if base is None else base)
    return {k: v for k, v in env.items()
            if k != "LASR_LLM_API_KEY" and not _SECRET_ENV.search(k)}


def contains_operator_secret(text: str, env: Mapping[str, str] | None = None) -> str | None:
    """Name of a secret env var whose value appears verbatim in text."""
    if not text:
        return None
    for key, value in secret_values(env).items():
        if value in text:
            return key
    return None


def redact_secrets(text: str, env: Mapping[str, str] | None = None) -> str:
    """Replace any operator secret value in text with [REDACTED]."""
    if not text:
        return text
    for value in redaction_values(env):
        if value in text:
            text = text.replace(value, "[REDACTED]")
    return text


def redaction_values(env: Mapping[str, str] | None = None) -> list[str]:
    """All values redacted from outputs/evidence, longest first."""
    values = list(secret_values(env).values())
    with _RUNTIME_LOCK:
        values.extend(_REDACTION_SECRETS)
    return sorted(set(values), key=len, reverse=True)


def redact_value(value: Any, env: Mapping[str, str] | None = None) -> Any:
    if isinstance(value, str):
        return redact_secrets(value, env)
    if isinstance(value, dict):
        return {
            redact_secrets(k, env) if isinstance(k, str) else k:
                redact_value(v, env)
            for k, v in value.items()}
    if isinstance(value, list):
        return [redact_value(v, env) for v in value]
    if isinstance(value, tuple):
        return tuple(redact_value(v, env) for v in value)
    return value
