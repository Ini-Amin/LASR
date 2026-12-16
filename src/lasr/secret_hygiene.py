"""Operator secret hygiene shared by tools, gate, spill files, and bundles."""
from __future__ import annotations

import os
import re
from typing import Any, Mapping

_SECRET_ENV = re.compile(r"(_KEY|_TOKEN|_SECRET|_PASSWORD|_PASSWD|_CREDENTIAL)S?$", re.I)


def secret_values(env: Mapping[str, str] | None = None) -> dict[str, str]:
    source = os.environ if env is None else env
    values: dict[str, str] = {}
    for key, value in source.items():
        if len(value) >= 8 and (key == "LASR_LLM_API_KEY" or _SECRET_ENV.search(key)):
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
    for value in sorted(secret_values(env).values(), key=len, reverse=True):
        if value in text:
            text = text.replace(value, "[REDACTED]")
    return text


def redact_value(value: Any, env: Mapping[str, str] | None = None) -> Any:
    if isinstance(value, str):
        return redact_secrets(value, env)
    if isinstance(value, dict):
        return {k: redact_value(v, env) for k, v in value.items()}
    if isinstance(value, list):
        return [redact_value(v, env) for v in value]
    if isinstance(value, tuple):
        return tuple(redact_value(v, env) for v in value)
    return value
