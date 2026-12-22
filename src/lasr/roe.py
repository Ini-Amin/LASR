"""Fail-closed Rules of Engagement (RoE) contract and evaluator.

An RoE file is an explicit, machine-readable engagement contract: hosts,
HTTP methods, path prefixes, allowed/denied tools, approval-required tools,
and a validity window. Missing or malformed fields fail closed.
"""
from __future__ import annotations

import json
import posixpath
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import unquote

from .url_policy import AmbiguousURLError, parse_strict_url

ROE_SCHEMA_VERSION = 1
_REQUIRED_FIELDS = (
    "allowed_hosts",
    "allowed_methods",
    "allowed_path_prefixes",
    "allowed_tools",
    "valid_until",
)


class RoEError(ValueError):
    """The RoE contract is missing a required field or is malformed."""


@dataclass(frozen=True)
class RoEDecision:
    allowed: bool
    requires_approval: bool = False
    reason: str = "allowed"

    def to_dict(self) -> dict[str, Any]:
        return {
            "allowed": self.allowed,
            "requires_approval": self.requires_approval,
            "reason": self.reason,
        }


def _parse_timestamp(value: Any, field: str) -> datetime:
    if not isinstance(value, str) or not value.strip():
        raise RoEError(f"{field} must be an ISO-8601 timestamp")
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError as exc:
        raise RoEError(f"{field} must be an ISO-8601 timestamp") from exc
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _string_list(data: dict[str, Any], field: str, *, required: bool) -> list[str]:
    if field not in data:
        if required:
            raise RoEError(f"missing required RoE field: {field}")
        return []
    raw = data[field]
    if not isinstance(raw, list):
        raise RoEError(f"{field} must be a list of strings")
    values = [str(item).strip() for item in raw]
    if any(not value for value in values):
        raise RoEError(f"{field} contains an empty value")
    if required and not values:
        raise RoEError(f"{field} must not be empty")
    return list(dict.fromkeys(values))


def _normalize_path(raw_path: str) -> str:
    decoded = unquote(raw_path or "/").replace("\\", "/")
    if not decoded.startswith("/"):
        decoded = "/" + decoded
    while "//" in decoded:
        decoded = decoded.replace("//", "/")
    normalized = posixpath.normpath(decoded)
    if not normalized.startswith("/"):
        normalized = "/" + normalized
    return normalized


def _path_variants(raw_path: str) -> tuple[str, ...]:
    cur = (raw_path or "/").replace("\\", "/")
    forms = [cur]
    for _ in range(4):
        nxt = unquote(cur).replace("\\", "/")
        if nxt == cur:
            break
        forms.append(nxt)
        cur = nxt
    variants: set[str] = set()
    for form in forms:
        candidate = form if form.startswith("/") else "/" + form
        while "//" in candidate:
            candidate = candidate.replace("//", "/")
        normalized = posixpath.normpath(candidate)
        if not normalized.startswith("/"):
            normalized = "/" + normalized
        variants.add(normalized)
    return tuple(sorted(variants))


def _host_matches(host: str, pattern: str) -> bool:
    host = host.lower().rstrip(".")
    pattern = pattern.lower().rstrip(".")
    if pattern.startswith("*."):
        suffix = pattern[1:]
        return host.endswith(suffix) and len(host) > len(suffix)
    return host == pattern


class RoE:
    """Immutable engagement contract evaluated before every tool call."""

    def __init__(self, data: dict[str, Any]):
        if not isinstance(data, dict):
            raise RoEError("RoE contract must be a JSON object")
        raw_schema = data.get("schema_version")
        if type(raw_schema) is not int or raw_schema != ROE_SCHEMA_VERSION:
            raise RoEError(
                f"unsupported RoE schema_version: {raw_schema!r}")
        for field in _REQUIRED_FIELDS:
            if field not in data:
                raise RoEError(f"missing required RoE field: {field}")
        self.schema_version = ROE_SCHEMA_VERSION
        self.engagement_id = str(data.get("engagement_id") or "engagement")
        self.authorized_by = str(data.get("authorized_by") or "")
        self.allowed_hosts = _string_list(data, "allowed_hosts", required=True)
        for host in self.allowed_hosts:
            if host == "*" or not host:
                raise RoEError(
                    "allowed_hosts wildcard '*' is too broad; use '*.example.test'")
            if host.startswith("*.") and len(host) <= 2:
                raise RoEError("allowed_hosts wildcard must include a domain")
        self.allowed_methods = {
            item.upper() for item in _string_list(
                data, "allowed_methods", required=True)}
        self.allowed_path_prefixes = [
            _normalize_path(item)
            for item in _string_list(
                data, "allowed_path_prefixes", required=True)]
        self.allowed_tools = set(
            _string_list(data, "allowed_tools", required=True))
        self.denied_tools = set(
            _string_list(data, "denied_tools", required=False))
        self.approval_required_tools = set(
            _string_list(data, "approval_required_tools", required=False))
        overlap = sorted(self.allowed_tools & self.denied_tools)
        if overlap:
            raise RoEError(
                "tool overlap between allowed_tools and denied_tools: "
                + ", ".join(overlap))
        self.valid_from = _parse_timestamp(
            data.get("valid_from", "1970-01-01T00:00:00Z"), "valid_from")
        self.valid_until = _parse_timestamp(data["valid_until"], "valid_until")
        if self.valid_until <= self.valid_from:
            raise RoEError(
                "valid_until must be later than valid_from")

    @classmethod
    def load(cls, path: str | Path) -> "RoE":
        try:
            raw = json.loads(Path(path).read_text(encoding="utf-8"))
        except OSError as exc:
            raise RoEError(f"cannot read RoE file: {exc}") from exc
        except json.JSONDecodeError as exc:
            raise RoEError(f"invalid RoE JSON: {exc}") from exc
        return cls(raw)

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "engagement_id": self.engagement_id,
            "authorized_by": self.authorized_by,
            "allowed_hosts": list(self.allowed_hosts),
            "allowed_methods": sorted(self.allowed_methods),
            "allowed_path_prefixes": list(self.allowed_path_prefixes),
            "allowed_tools": sorted(self.allowed_tools),
            "denied_tools": sorted(self.denied_tools),
            "approval_required_tools": sorted(self.approval_required_tools),
            "valid_from": self.valid_from.isoformat(),
            "valid_until": self.valid_until.isoformat(),
        }

    def _single_path_allowed(self, normalized: str) -> bool:
        for prefix in self.allowed_path_prefixes:
            base = prefix.rstrip("/") or "/"
            if base == "/":
                return True
            if normalized == base or normalized.startswith(base + "/"):
                return True
        return False

    def _path_allowed(self, path: str) -> bool:
        return all(self._single_path_allowed(variant)
                   for variant in _path_variants(path))

    def evaluate(self, tool: str, args: dict[str, Any] | None = None,
                 *, now: datetime | None = None) -> RoEDecision:
        args = dict(args or {})
        current = now or datetime.now(timezone.utc)
        if current.tzinfo is None:
            current = current.replace(tzinfo=timezone.utc)
        current = current.astimezone(timezone.utc)
        if current < self.valid_from:
            return RoEDecision(False, False,
                               f"engagement not yet valid until {self.valid_from.isoformat()}")
        if current > self.valid_until:
            return RoEDecision(False, False,
                               f"engagement expired at {self.valid_until.isoformat()}")
        if tool in self.denied_tools:
            return RoEDecision(False, False, f"tool {tool!r} is denied by RoE")
        if tool not in self.allowed_tools:
            return RoEDecision(
                False, False, f"tool {tool!r} is not in RoE allowed_tools")

        url = str(args.get("url") or "")
        if url:
            try:
                parsed = parse_strict_url(url)
            except AmbiguousURLError as exc:
                return RoEDecision(False, False, f"ambiguous URL: {exc}")
            host = parsed.host.lower().rstrip(".")
            if not host:
                return RoEDecision(False, False, f"URL host is missing: {url}")
            if not any(_host_matches(host, pattern)
                       for pattern in self.allowed_hosts):
                return RoEDecision(
                    False, False,
                    f"host {host!r} is not allowed by RoE allowed_hosts")
            method = str(args.get("method") or "GET").upper()
            if method not in self.allowed_methods:
                return RoEDecision(
                    False, False,
                    f"method {method!r} is not allowed by RoE allowed_methods")
            path = parsed.path or "/"
            if not self._path_allowed(path):
                return RoEDecision(
                    False, False,
                    f"path {path!r} is outside RoE allowed_path_prefixes")

        if tool in self.approval_required_tools:
            return RoEDecision(
                True, True,
                f"tool {tool!r} requires operator approval per RoE")
        return RoEDecision(True, False, "allowed by RoE")
