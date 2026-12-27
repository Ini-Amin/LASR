"""Operator secret hygiene shared by tools, gate, spill files, and bundles."""
from __future__ import annotations

import functools
import os
import re
import threading
import warnings
from typing import Any, Mapping

# Shortest secret value that is redacted at all, and the length below which
# matching requires token boundaries so common words inside longer identifiers
# are not masked.
MIN_SECRET_LENGTH = 4
BOUNDARY_SECRET_LENGTH = 8
_NON_SECRET_LITERALS = frozenset({
    "true", "false", "null", "none", "undefined",
})
_WARNED_SHORT_SECRETS: set[tuple[str, int]] = set()
_SECRET_ENV = re.compile(
    r"(?:^|_)(?:API_?KEY|KEY|KEY_ID|TOKEN|SECRET|PASSWORD|PASSWD|"
    r"CREDENTIALS?|DSN|AUTH|SESSION|COOKIE)S?$|"
    # Generic words only count with a leading underscore, so ubiquitous
    # variables such as PWD (working directory) or PASS are not secrets.
    r"_(?:PASS|PWD)$|"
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


def _is_secret_value(value: str) -> bool:
    return (len(value) >= MIN_SECRET_LENGTH and bool(value.strip())
            and value.lower() not in _NON_SECRET_LITERALS)


def _warn_short_secret(name: str, length: int) -> None:
    key = (name, length)
    with _RUNTIME_LOCK:
        if key in _WARNED_SHORT_SECRETS:
            return
        _WARNED_SHORT_SECRETS.add(key)
    warnings.warn(
        f"secret_hygiene: {name} is {length} character(s) long; values "
        f"shorter than {MIN_SECRET_LENGTH} characters are not redacted",
        RuntimeWarning, stacklevel=3)


@functools.lru_cache(maxsize=256)
def _short_secret_pattern(value: str) -> re.Pattern[str]:
    return re.compile(
        r"(?<![A-Za-z0-9_])" + re.escape(value) + r"(?![A-Za-z0-9_])")


def secret_in_text(text: str, value: str) -> bool:
    """Whether a secret value occurs in text (token-bounded when short)."""
    if not text or not value:
        return False
    if len(value) < BOUNDARY_SECRET_LENGTH:
        return _short_secret_pattern(value).search(text) is not None
    return value in text


def replace_secret_in_text(text: str, value: str) -> tuple[str, int]:
    """Replace a secret in text; short values only match whole tokens."""
    if not text or not value:
        return text, 0
    if len(value) < BOUNDARY_SECRET_LENGTH:
        return _short_secret_pattern(value).subn("[REDACTED]", text)
    count = text.count(value)
    if count:
        text = text.replace(value, "[REDACTED]")
    return text, count


def register_redaction_secrets(secrets: Mapping[str, str]) -> None:
    with _RUNTIME_LOCK:
        for raw in secrets.values():
            value = str(raw or "")
            if _is_secret_value(value):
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
            if not _is_secret_value(value):
                if value and len(value) < MIN_SECRET_LENGTH:
                    _warn_short_secret(str(name or "vault_secret"), len(value))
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
        if key != "LASR_LLM_API_KEY" and not _SECRET_ENV.search(key):
            continue
        if _is_secret_value(value):
            values[key] = value
        elif value and len(value) < MIN_SECRET_LENGTH:
            _warn_short_secret(key, len(value))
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
        if secret_in_text(text, value):
            return key
    return None


def _redact_text_with_values(text: str, values: tuple[str, ...]) -> str:
    if not text or not values:
        return text
    for value in values:
        text, _count = replace_secret_in_text(text, value)
    return text


def redact_secrets(text: str, env: Mapping[str, str] | None = None) -> str:
    """Replace any operator secret value in text with [REDACTED]."""
    if not text:
        return text
    return _redact_text_with_values(text, tuple(redaction_values(env)))


def redaction_values(env: Mapping[str, str] | None = None) -> list[str]:
    """All values redacted from outputs/evidence, longest first."""
    values = list(secret_values(env).values())
    with _RUNTIME_LOCK:
        values.extend(_REDACTION_SECRETS)
    return sorted(set(values), key=len, reverse=True)


def _redact_value_with_values(value: Any, values: tuple[str, ...]) -> Any:
    if isinstance(value, str):
        return _redact_text_with_values(value, values)
    if isinstance(value, dict):
        return {
            _redact_text_with_values(k, values) if isinstance(k, str) else k:
                _redact_value_with_values(v, values)
            for k, v in value.items()}
    if isinstance(value, list):
        return [_redact_value_with_values(v, values) for v in value]
    if isinstance(value, tuple):
        return tuple(_redact_value_with_values(v, values) for v in value)
    return value


def redact_value(value: Any, env: Mapping[str, str] | None = None) -> Any:
    values = tuple(redaction_values(env))
    if not values:
        return value
    return _redact_value_with_values(value, values)
