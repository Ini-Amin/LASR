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
import uuid
import weakref
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from .secret_hygiene import (register_redaction_secrets,
                             unregister_redaction_secrets)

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
    tls_profile: str = ""
    user_agent: str = ""
    accept_language: str = ""
    locale: str = ""
    timezone: str = ""
    viewport: str = ""
    proxy_region: str = ""


FINGERPRINT_FIELDS = (
    "tls_profile", "user_agent", "accept_language", "locale",
    "timezone", "viewport", "proxy_region",
)

# Coherent per-profile defaults. Explicit operator fields always win.
_PROFILE_DEFAULTS: dict[str, dict[str, str]] = {
    "chrome": {
        "user_agent": ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                       "AppleWebKit/537.36 (KHTML, like Gecko) "
                       "Chrome/131.0.0.0 Safari/537.36"),
        "accept_language": "en-US,en;q=0.9",
        "locale": "en-US",
        "timezone": "America/New_York",
        "viewport": "1366x768",
    },
    "chrome_android": {
        "user_agent": ("Mozilla/5.0 (Linux; Android 14; Pixel 8) "
                       "AppleWebKit/537.36 (KHTML, like Gecko) "
                       "Chrome/131.0.0.0 Mobile Safari/537.36"),
        "accept_language": "en-US,en;q=0.9",
        "locale": "en-US",
        "timezone": "UTC",
        "viewport": "412x915",
    },
    "firefox": {
        "user_agent": ("Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:133.0) "
                       "Gecko/20100101 Firefox/133.0"),
        "accept_language": "en-US,en;q=0.5",
        "locale": "en-US",
        "timezone": "America/New_York",
        "viewport": "1366x768",
    },
    "safari": {
        "user_agent": ("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
                       "AppleWebKit/605.1.15 (KHTML, like Gecko) "
                       "Version/18.1 Safari/605.1.15"),
        "accept_language": "en-US,en;q=0.9",
        "locale": "en-US",
        "timezone": "America/Los_Angeles",
        "viewport": "1440x900",
    },
    "safari_ios": {
        "user_agent": ("Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) "
                       "AppleWebKit/605.1.15 (KHTML, like Gecko) "
                       "Version/18.1 Mobile/15E148 Safari/604.1"),
        "accept_language": "en-US,en;q=0.9",
        "locale": "en-US",
        "timezone": "America/Los_Angeles",
        "viewport": "390x844",
    },
    "edge": {
        "user_agent": ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                       "AppleWebKit/537.36 (KHTML, like Gecko) "
                       "Chrome/131.0.0.0 Safari/537.36 Edg/131.0.0.0"),
        "accept_language": "en-US,en;q=0.9",
        "locale": "en-US",
        "timezone": "America/New_York",
        "viewport": "1366x768",
    },
}


def identity_fingerprint(identity: Any, tls_profile: str = "") -> dict[str, Any]:
    """Derive a coherent fingerprint view for one identity and TLS profile.

    Explicit operator fields win; missing fields fall back to the matching
    browser profile defaults when a known profile is present. ``applied`` is
    false when neither the identity nor the request asked for fingerprinting.
    """
    fields: dict[str, Any] = {}
    if isinstance(identity, Identity):
        fields = {key: getattr(identity, key, "") for key in FINGERPRINT_FIELDS}
    elif isinstance(identity, dict):
        nested = identity.get("fingerprint")
        if isinstance(nested, dict):
            fields.update({key: nested.get(key, "")
                           for key in FINGERPRINT_FIELDS})
        fields.update({key: identity.get(key, fields.get(key, ""))
                       for key in FINGERPRINT_FIELDS})
    requested_profile = str(tls_profile or "").strip().lower()
    profile = (requested_profile
               or str(fields.get("tls_profile") or "").strip().lower())
    defaults = _PROFILE_DEFAULTS.get(profile, {})
    explicit = bool(requested_profile) or any(
        str(fields.get(key) or "").strip() for key in FINGERPRINT_FIELDS)
    result: dict[str, Any] = {}
    for key in FINGERPRINT_FIELDS:
        if key == "tls_profile":
            result[key] = profile
        elif key == "proxy_region":
            result[key] = str(fields.get(key) or "").strip()
        else:
            value = str(fields.get(key) or "").strip()
            result[key] = value or str(defaults.get(key) or "")
    result["applied"] = explicit
    result["derived_from_profile"] = bool(profile and defaults)
    return result


class IdentityJar:
    """Loaded operator identities plus persisted per-identity cookie jars."""

    def __init__(self, identities: dict[str, Identity],
                 jar_path: str | Path | None = None):
        self._identities = dict(identities)
        self.jar_path = Path(jar_path) if jar_path else None
        self._jars = {name: http.cookiejar.CookieJar()
                      for name in self._identities}
        self._registered_redaction: dict[str, str] = {}
        self._redaction_finalizer: weakref.finalize | None = None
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
            fingerprint = dict(item.get("fingerprint") or {}) \
                if isinstance(item.get("fingerprint"), dict) else {}
            def fp(key: str, default: str = "") -> str:
                value = item.get(key, fingerprint.get(key, default))
                if isinstance(value, dict) and key == "viewport":
                    width = value.get("width")
                    height = value.get("height")
                    if width is not None and height is not None:
                        return f"{width}x{height}"
                    return default
                return str(value or default)
            identities[name] = Identity(
                name=name, headers=headers, cookies=cookies,
                tls_profile=fp("tls_profile"),
                user_agent=fp("user_agent"),
                accept_language=fp("accept_language"),
                locale=fp("locale"),
                timezone=fp("timezone"),
                viewport=fp("viewport"),
                proxy_region=fp("proxy_region"))
        if jar_path is None and isinstance(data, dict) and data.get("jar_path"):
            jar_path = path.parent / str(data["jar_path"])
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
        jar = cls(identities, jar_path=jar_path)
        # Register file-sourced identity secrets globally so echoed values are
        # masked in results, events, evidence and reports even without a broker.
        # Only high-confidence secrets (>= 8 chars or secret-named fields) are
        # registered globally so short preference cookies cannot corrupt
        # unrelated concurrent runs; per-jar redaction still masks all cookies.
        registered = {
            f"identity:{index}": value
            for index, value in enumerate(jar.global_secret_values())}
        jar._registered_redaction = registered
        register_redaction_secrets(registered)
        jar._redaction_finalizer = weakref.finalize(
            jar, unregister_redaction_secrets, registered)
        return jar

    def close(self) -> None:
        """Unregister identity secrets from global redaction state."""
        finalizer = getattr(self, "_redaction_finalizer", None)
        if finalizer is not None and finalizer.alive:
            finalizer()
        self._registered_redaction = {}

    def names(self) -> list[str]:
        return sorted(self._identities)

    def get(self, name: str) -> Identity | None:
        return self._identities.get(str(name or ""))

    def has(self, name: str) -> bool:
        return str(name or "") in self._identities

    def jar_for(self, name: str) -> http.cookiejar.CookieJar:
        key = str(name)
        if key not in self._jars:
            self._jars[key] = http.cookiejar.CookieJar()
        return self._jars[key]

    def import_cookies(self, name: str, cookie_items: Any,
                       url: str | None = None) -> list[str]:
        """Import browser cookies into an identity jar and persist it.

        Cookie items may be browser exports (dicts with ``name``/``value``
        plus optional domain/path/secure/expires) or a plain mapping.
        Returns imported cookie names in deterministic order.
        """
        key = str(name or "")
        if not key:
            return []
        jar = self.jar_for(key)
        default_host = ""
        if url:
            try:
                default_host = (urlsplit(url).hostname or "")
            except ValueError:
                default_host = ""
        entries: list[dict[str, Any]] = []
        if isinstance(cookie_items, dict):
            if "name" in cookie_items and "value" in cookie_items:
                entries.append(dict(cookie_items))
            else:
                entries.extend({"name": k, "value": v}
                               for k, v in cookie_items.items())
        elif isinstance(cookie_items, (list, tuple)):
            for item in cookie_items:
                if isinstance(item, dict):
                    entries.append(dict(item))
                elif isinstance(item, (list, tuple)) and len(item) >= 2:
                    entries.append({"name": item[0], "value": item[1]})
        imported: list[str] = []
        for item in entries:
            cookie_name = str(item.get("name") or "").strip()
            if not cookie_name:
                continue
            domain = str(item.get("domain") or default_host or "").strip()
            if not domain:
                continue
            path = str(item.get("path") or "/")
            secure = bool(item.get("secure", False))
            expires_raw = item.get("expires")
            expires: int | None = None
            if expires_raw not in (None, "", -1, "-1"):
                try:
                    value_num = int(float(expires_raw))
                    if value_num > 0:
                        expires = value_num
                except (TypeError, ValueError):
                    expires = None
            domain_initial_dot = domain.startswith(".")
            cookie_domain = domain.lstrip(".") if not domain_initial_dot else domain
            try:
                jar.set_cookie(http.cookiejar.Cookie(
                    version=0, name=cookie_name,
                    value=str(item.get("value") or ""),
                    port=None, port_specified=False,
                    domain=cookie_domain,
                    domain_specified=True,
                    domain_initial_dot=domain_initial_dot,
                    path=path, path_specified=True, secure=secure,
                    expires=expires, discard=expires is None,
                    comment=None, comment_url=None,
                    rest={"HttpOnly": "True"}
                    if item.get("httpOnly") or item.get("httponly") else {},
                    rfc2109=False))
            except (TypeError, ValueError):
                continue
            if cookie_name not in imported:
                imported.append(cookie_name)
        if imported:
            self.save()
        return sorted(imported)

    def cookie_names(self, name: str) -> list[str]:
        jar = self._jars.get(str(name))
        if jar is None:
            return []
        return sorted(cookie.name for cookie in jar)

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

    def global_secret_values(self) -> list[str]:
        """Secret values safe to register in process-wide redaction."""
        values: set[str] = set()
        markers = ("token", "secret", "password", "passwd", "auth",
                   "api_key", "apikey", "cookie", "session", "sid",
                   "jwt", "csrf", "credential", "key")
        for identity in self._identities.values():
            for key, value in identity.headers.items():
                lowered = key.lower()
                if value and (lowered in SECRET_HEADERS
                              or any(marker in lowered for marker in markers)):
                    values.add(value)
            for key, value in identity.cookies.items():
                lowered = key.lower()
                if value and (len(value) >= 8
                              or any(marker in lowered for marker in markers)):
                    values.add(value)
            try:
                for cookie in self.jar_for(identity.name):
                    cval = str(cookie.value or "")
                    cname = str(cookie.name or "").lower()
                    if cval and (len(cval) >= 8
                                 or any(marker in cname for marker in markers)):
                        values.add(cval)
            except Exception:
                pass
        return sorted(values, key=len, reverse=True)

    def secret_values(self) -> list[str]:
        values: set[str] = set()
        markers = ("token", "secret", "password", "passwd", "auth",
                   "api_key", "apikey", "cookie", "session", "credential", "key")
        for identity in self._identities.values():
            for key, value in identity.headers.items():
                lowered = key.lower()
                if value and (lowered in SECRET_HEADERS
                              or any(marker in lowered for marker in markers)):
                    values.add(value)
            for value in identity.cookies.values():
                if value:
                    values.add(value)
            try:
                for cookie in self.jar_for(identity.name):
                    if cookie.value:
                        values.add(str(cookie.value))
            except Exception:
                pass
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
                "rest": dict(getattr(cookie, "_rest", {})),
                "rfc2109": cookie.rfc2109,
            } for cookie in jar]
        self.jar_path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.jar_path.with_name(
            f"{self.jar_path.name}.{os.getpid()}.{uuid.uuid4().hex}.tmp")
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
