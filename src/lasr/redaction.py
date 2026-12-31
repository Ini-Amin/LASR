from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from .secret_hygiene import replace_secret_in_text, secret_values


SENSITIVE_FIELD_NAMES = frozenset({
    "password", "passwd", "secret", "clientsecret", "apikey", "accesstoken",
    "refreshtoken", "idtoken", "token", "authorization", "cookie", "setcookie",
    "credential", "credentials", "privatekey", "secretaccesskey", "signingkey",
})

_TEXT_PATTERNS = (
    # Quoted field names in serialized JSON-like text.
    (re.compile(r"""(?i)(["'](?:password|passwd|passphrase|secret|secret[_-]?key|aws[_-]?secret[_-]?key|client[_-]?secret|api[_-]?key|access[_-]?token|refresh[_-]?token|token|authorization|cookie|set[_-]?cookie)["']\s*:\s*)("(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*')"""),
     r'\1"[REDACTED]"'),
    # URI user information is never needed in a shareable report.
    (re.compile(r"(?i)(?<![a-z0-9+.-])([a-z][a-z0-9+.-]{0,31}://)[^/@\s]{0,256}@"),
     r"\1[REDACTED]@"),
    # Other authentication header schemes may contain several parameters.
    (re.compile(r"(?im)\b((?:proxy-)?authorization[ \t]*:)(?![ \t]*(?:Bearer|Basic)[ \t])([ \t]*)[^\r\n]+"),
     r"\1\2[REDACTED]"),
    # Explicit Authorization header with Bearer/Basic (even short test values).
    (re.compile(r"(?i)\b((?:proxy-)?authorization[ \t]*[:=][ \t]*(?:Bearer|Basic)[ \t]+)[A-Za-z0-9._~+/=-]+"),
     r"\1[REDACTED]"),
    # Standalone credential assignments (= always; : skips prose verbs/HTTP methods/URL paths).
    (re.compile(r"""(?i)\b((?:session(?:[_-]?(?:id|token))?|sid|token|aws[_-]?secret[_-]?access[_-]?key|signing[_-]?key)\s*=\s*)(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|[^\s,;&]+)"""),
     r"\1[REDACTED]"),
    (re.compile(r"""(?i)\b((?:session(?:[_-]?(?:id|token))?|sid|token|aws[_-]?secret[_-]?access[_-]?key|signing[_-]?key)[ \t]*:[ \t]*)(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|(?!(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|none|null|true|false|missing|expired|invalid|required|active|capture|captured|unknown|valid|not|is|was|with|via|for|from|to|and|or|in|on|of|the|a|an)\b)(?!/[A-Za-z0-9_./-]*(?:[\s,;]|$))[^\s,;&]{6,})"""),
     r"\1[REDACTED]"),
    # Entire cookie header values, not just the first semicolon-delimited field.
    (re.compile(r"(?im)\b((?:set-cookie|cookie)[ \t]*:[ \t]*)[^\r\n]*"),
     r"\1[REDACTED]"),
    # Private key blocks, including a truncated block at end of text.
    (re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|\Z)"),
     "[REDACTED]"),
    # Standalone Bearer/Basic tokens (skip prose nouns like "Bearer JWT tokens").
    (re.compile(r"(?i)\b(Bearer[ \t]+)(?!(?:jwt|jwts|token|tokens|auth|authentication|authorization|header|headers|scheme|credentials?|access|refresh|flow|based|mode)\b)[A-Za-z0-9._~+/-]{8,}"), r"\1[REDACTED]"),
    (re.compile(r"(?i)\b(Basic[ \t]+)(?!(?:auth|authentication|authorization|header|headers|scheme|credentials?|access|flow|mode)\b)[A-Za-z0-9+/=]{8,}"), r"\1[REDACTED]"),
    (
        re.compile(
            r"""(?i)\b(api[_-]?key|access[_-]?token|refresh[_-]?token|client[_-]?secret|password|passwd|passphrase|aws[_-]?secret[_-]?key|secret[_-]?key|secret|authorization|cookie)\s*([=:])\s*(?!(?:Bearer|Basic)\s)(?:"[^"]*"|'[^']*'|[^\s,;&]+)"""
        ),
        r"\1\2[REDACTED]",
    ),
    (
        re.compile(r"(?i)([?&](?:api[_-]?key|access[_-]?token|refresh[_-]?token|token|password|passwd|passphrase|aws[_-]?secret[_-]?key|secret[_-]?key|secret|auth|authorization)=)[^&#\s]*"),
        r"\1[REDACTED]",
    ),
    # High-entropy single-use tokens embedded in URL path segments.
    (
        re.compile(r"(?i)(/(?:reset[-_]?password|password[-_]?reset|verify[-_]?email|confirm[-_]?email|activate|activation|magic[-_]?link|invite|sso[-_]?callback|auth[-_]?callback)/)[A-Za-z0-9._~-]{16,}"),
        r"\1[REDACTED]",
    ),
    (re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"), "[REDACTED]"),
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"), "[REDACTED]"),
    (re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), "[REDACTED]"),
    (re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b"), "[REDACTED]"),
    (re.compile(r"\bsk_(?:live|test|prod)_[A-Za-z0-9_-]{8,}"), "[REDACTED]"),
    (re.compile(r"\bAIza[0-9A-Za-z_-]{10,}"), "[REDACTED]"),
    (re.compile(r"\bxox[bapre]-[A-Za-z0-9-]{8,}"), "[REDACTED]"),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"), "[REDACTED]"),
)


def _normalise_key(key: Any) -> str:
    return re.sub(r"[^a-z0-9]", "", str(key).lower())


def is_sensitive_field_name(key: Any) -> bool:
    normalised = _normalise_key(key)
    raw = str(key).lower()
    tokens = re.findall(r"[a-z0-9]+", raw)
    unambiguous = {"password", "passwd", "passphrase", "secret", "apikey",
                   "credential", "credentials", "privatekey", "signingkey"}
    if (any(token in unambiguous for token in tokens)
            or "password=" in raw or "secret=" in raw
            or "token=" in raw or "apikey=" in raw):
        return True
    return normalised in SENSITIVE_FIELD_NAMES or normalised.endswith((
        "password", "passwd", "secret", "apikey", "accesstoken", "refreshtoken",
        "token", "authorization", "cookie", "credential", "privatekey",
        "secretaccesskey", "signingkey",
    ))


def contains_sensitive_field_name(value: Any) -> bool:
    if isinstance(value, dict):
        return any(is_sensitive_field_name(key) or contains_sensitive_field_name(item)
                   for key, item in value.items())
    if isinstance(value, (list, tuple)):
        return any(contains_sensitive_field_name(item) for item in value)
    return False


def _canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _redact_text(value: str,
                 secrets: tuple[str, ...] | None = None) -> tuple[str, int]:
    result = value
    count = 0
    for pattern, replacement in _TEXT_PATTERNS:
        result, substitutions = pattern.subn(replacement, result)
        count += substitutions
    if secrets is None:
        secrets = tuple(sorted(set(secret_values().values()), key=len,
                               reverse=True))
    for secret in secrets:
        result, added = replace_secret_in_text(result, secret)
        count += added
    return result, count


def _redact_final_value(value: Any,
                        secrets: tuple[str, ...] | None = None) -> tuple[Any, int]:
    if isinstance(value, dict):
        result: dict[str, Any] = {}
        count = 0
        for key, item in value.items():
            key_text, key_added = _redact_text(str(key), secrets)
            count += key_added
            if is_sensitive_field_name(key):
                result[key_text] = "[REDACTED]"
                count += 1
            else:
                result[key_text], added = _redact_final_value(item, secrets)
                count += added
        return result, count
    if isinstance(value, (list, tuple)):
        redacted_items: list[Any] = []
        count = 0
        for item in value:
            redacted, added = _redact_final_value(item, secrets)
            redacted_items.append(redacted)
            count += added
        return redacted_items, count
    if isinstance(value, str):
        return _redact_text(value, secrets)
    if value is None or isinstance(value, (bool, int, float)):
        return value, 0
    raise TypeError(f"finalization supports JSON-compatible values, not {type(value).__name__}")


@dataclass(frozen=True)
class FinalizedArtifact:
    artifact_type: str
    content: Any
    source_sha256: str
    output_sha256: str
    redactions_applied: int
    finalized_at: str

    def verify_output(self) -> bool:
        actual = hashlib.sha256(_canonical(self.content).encode("utf-8")).hexdigest()
        return actual == self.output_sha256


def _finalize(artifact_type: str, source: Any) -> FinalizedArtifact:
    source_hash = hashlib.sha256(_canonical(source).encode("utf-8")).hexdigest()
    secrets = tuple(sorted(set(secret_values().values()), key=len, reverse=True))
    content, count = _redact_final_value(source, secrets)
    output_hash = hashlib.sha256(_canonical(content).encode("utf-8")).hexdigest()
    return FinalizedArtifact(
        artifact_type=artifact_type,
        content=content,
        source_sha256=source_hash,
        output_sha256=output_hash,
        redactions_applied=count,
        finalized_at=datetime.now(timezone.utc).isoformat(),
    )


def redact_text_for_model(value: str) -> str:
    """Redact credential-like text/fields before exposing it to the model."""
    if not value:
        return value
    return _redact_text(value)[0]

def finalize_report_draft(report: Any) -> FinalizedArtifact:
    """Redact a copy of report content at the report-drafting boundary only."""
    return _finalize("report_draft", report)


def finalize_completed_task(result: Any) -> FinalizedArtifact:
    """Redact a copy of a completed task result at its finalization boundary only."""
    return _finalize("completed_task", result)
