"""Operator-defined identities and per-identity cookie jars for HTTP tools.

Identities come from an operator JSON file (mode 600), never from model
output. Each identity carries request headers (for example Authorization)
and optional initial cookies. Session cookies returned by the target are
kept in a per-identity jar persisted to a mode-600 JSON file so later
requests reuse the session. Secret header and cookie values are redacted
before results or events are recorded.
"""
from __future__ import annotations

import http.cookiejar
import json
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

SECRET_HEADERS = frozenset({
    "authorization", "proxy-authorization", "cookie", "set-cookie",
    "x-api-key", "x-auth-token", "x-access-token",
})
REDACTED = "[REDACTED]"
UNAUTHENTICATED_IDENTITY_ALIASES = frozenset({
    "anonymous", "anon", "unauthenticated", "unauth", "none", "default",
})


def normalize_identity_name(name: Any, identities: Any = None) -> str:
    """Resolve an operator identity name or an unauthenticated alias.

    Configured identities keep their exact name. Names like "anonymous"
    map to "" (no extra credentials) when the operator did not configure
    an identity with that name; other unknown names stay unchanged so the
    gate can still deny them.
    """
    text = str(name or "").strip()
    if not text:
        return ""
    if identities is not None and identities.has(text):
        return text
    if text.lower() in UNAUTHENTICATED_IDENTITY_ALIASES:
        return ""
    return text


@dataclass
class Identity:
    name: str
    headers: dict[str, str] = field(default_factory=dict)
    cookies: dict[str, str] = field(default_factory=dict)


class IdentityJar:
    """Loaded operator identities plus persisted per-identity cookie jars."""

    def __init__(self, identities: dict[str, Identity],
                 jar_path: str | Path | None = None):
        self._identities = dict(identities)
        self.jar_path = Path(jar_path) if jar_path else None
        self._jars = {name: http.cookiejar.CookieJar()
                      for name in self._identities}
        self._load_jars()

    @classmethod
    def load(cls, path: str | Path,
             jar_path: str | Path | None = None) -> "IdentityJar":
        path = Path(path)
        data = json.loads(path.read_text(encoding="utf-8"))
        raw: Any = data.get("identities", data) if isinstance(data, dict) else data
        if isinstance(raw, dict):
            items = [{"name": name, **(spec or {})}
                     for name, spec in raw.items()]
        elif isinstance(raw, list):
            items = raw
        else:
            raise ValueError("identities config must be a mapping or list")
        identities: dict[str, Identity] = {}
        for item in items:
            if not isinstance(item, dict):
                raise ValueError("every identity entry must be an object")
            name = str(item.get("name") or "").strip()
            if not name:
                raise ValueError("every identity needs a name")
            headers = {str(k): str(v)
                       for k, v in (item.get("headers") or {}).items()}
            cookies = {str(k): str(v)
                       for k, v in (item.get("cookies") or {}).items()}
            identities[name] = Identity(name=name, headers=headers,
                                        cookies=cookies)
        if jar_path is None and isinstance(data, dict) and data.get("jar_path"):
            jar_path = path.parent / str(data["jar_path"])
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
        return cls(identities, jar_path=jar_path)

    def names(self) -> list[str]:
        return sorted(self._identities)

    def get(self, name: str) -> Identity | None:
        return self._identities.get(str(name or ""))

    def has(self, name: str) -> bool:
        return str(name or "") in self._identities

    def jar_for(self, name: str) -> http.cookiejar.CookieJar:
        return self._jars[str(name)]

    def seed_cookies(self, name: str, url: str) -> None:
        """Add configured initial cookies to the jar for this request host."""
        identity = self.get(name)
        if identity is None or not identity.cookies:
            return
        host = urlsplit(url).hostname or ""
        if not host:
            return
        jar = self._jars[name]
        existing = {(cookie.domain, cookie.path, cookie.name)
                    for cookie in jar}
        for cookie_name, value in identity.cookies.items():
            if (host, "/", cookie_name) in existing:
                continue
            jar.set_cookie(http.cookiejar.Cookie(
                version=0, name=cookie_name, value=value, port=None,
                port_specified=False, domain=host, domain_specified=True,
                domain_initial_dot=False, path="/", path_specified=True,
                secure=False, expires=None, discard=True, comment=None,
                comment_url=None, rest={}, rfc2109=False))

    def secret_values(self) -> list[str]:
        values: set[str] = set()
        for identity in self._identities.values():
            for key, value in identity.headers.items():
                if key.lower() in SECRET_HEADERS and value:
                    values.add(value)
            for value in identity.cookies.values():
                if value:
                    values.add(value)
        return sorted(values, key=len, reverse=True)

    def redact_text(self, text: str) -> str:
        if not text:
            return text
        for value in self.secret_values():
            if value in text:
                text = text.replace(value, REDACTED)
        return text

    def redact_headers(self, headers: dict[str, Any] | None) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for key, value in (headers or {}).items():
            if str(key).lower() in SECRET_HEADERS:
                out[str(key)] = REDACTED
            else:
                out[str(key)] = self.redact_text(str(value))
        return out

    def _load_jars(self) -> None:
        if not self.jar_path or not self.jar_path.exists():
            return
        try:
            data = json.loads(self.jar_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return
        if not isinstance(data, dict):
            return
        for name, cookies in data.items():
            jar = self._jars.get(name)
            if jar is None or not isinstance(cookies, list):
                continue
            for item in cookies:
                if not isinstance(item, dict):
                    continue
                try:
                    jar.set_cookie(http.cookiejar.Cookie(
                        version=int(item.get("version", 0)),
                        name=str(item["name"]),
                        value=str(item.get("value", "")),
                        port=item.get("port"),
                        port_specified=bool(item.get("port_specified", False)),
                        domain=str(item.get("domain", "")),
                        domain_specified=bool(item.get("domain_specified", False)),
                        domain_initial_dot=bool(item.get("domain_initial_dot", False)),
                        path=str(item.get("path", "/")),
                        path_specified=bool(item.get("path_specified", True)),
                        secure=bool(item.get("secure", False)),
                        expires=item.get("expires"),
                        discard=bool(item.get("discard", False)),
                        comment=item.get("comment"),
                        comment_url=item.get("comment_url"),
                        rest=dict(item.get("rest") or {}),
                        rfc2109=bool(item.get("rfc2109", False))))
                except (KeyError, TypeError, ValueError):
                    continue

    def save(self) -> None:
        if not self.jar_path:
            return
        payload: dict[str, list[dict[str, Any]]] = {}
        for name, jar in self._jars.items():
            payload[name] = [{
                "version": cookie.version,
                "name": cookie.name,
                "value": cookie.value,
                "port": cookie.port,
                "port_specified": cookie.port_specified,
                "domain": cookie.domain,
                "domain_specified": cookie.domain_specified,
                "domain_initial_dot": cookie.domain_initial_dot,
                "path": cookie.path,
                "path_specified": cookie.path_specified,
                "secure": cookie.secure,
                "expires": cookie.expires,
                "discard": cookie.discard,
                "comment": cookie.comment,
                "comment_url": cookie.comment_url,
                "rest": dict(cookie._rest),  # noqa: SLF001 - stdlib cookie storage
                "rfc2109": cookie.rfc2109,
            } for cookie in jar]
        self.jar_path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.jar_path.with_name(self.jar_path.name + ".tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                json.dump(payload, handle, sort_keys=True)
        except BaseException:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise
        os.replace(tmp, self.jar_path)
        try:
            os.chmod(self.jar_path, 0o600)
        except OSError:
            pass
