"""Traffic & session ingestion (HAR, Burp XML, cURL, Playwright storageState)
and automated cross-actor authorization replay matrix.

Pure Python standard library. All outbound requests flow through LASR's
``perform_observation`` pipeline (inheriting frozen scope checks, strict port
pinning, NetworkGuard DNS pinning, per-session cookie jars, cryptographic
auth fingerprints, bounded reads, and secret redaction).
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import http.cookiejar
import json
import os
import re
import shlex
import threading
import time
import urllib.parse
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

from .differential_oracle import compare_responses
from .harness_observation import (
    ALLOWED_METHODS,
    ObservationError,
    ObservationScopeError,
    SessionJarStore,
    perform_observation,
    redact_headers,
    validate_headers,
)
from .network_guard import NetworkGuard
from .secret_hygiene import redact_value

MAX_INGEST_ITEMS = 200
MAX_MATRIX_REQUESTS = 40
_UUID_RE = re.compile(
    r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"
)
_PREFIXED_ID_RE = re.compile(
    r"\b(?:usr|ord|inv|acct|org|proj|team|tx|pay|doc|sub|cust|item)_[A-Za-z0-9]{4,36}\b"
)
_PATH_INT_RE = re.compile(r"/([0-9]{1,12})(?=/|$|\?)")
_SKIP_HEADERS = frozenset({
    "host", "content-length", "connection", "transfer-encoding",
    "proxy-connection", "accept-encoding", "upgrade-insecure-requests",
    ":authority", ":method", ":path", ":scheme",
})


class TrafficReplayError(ValueError):
    """Validation or parsing error in traffic ingest or replay matrix."""


@dataclass(frozen=True)
class CapturedRequest:
    """Normalized HTTP request imported from HAR, Burp XML, or cURL."""

    method: str
    url: str
    headers: dict[str, str] = field(default_factory=dict)
    body: str | None = None
    source: str = "manual"
    baseline_status: int | None = None
    baseline_body: str | None = None
    label: str = ""

    def to_redacted_dict(self) -> dict[str, Any]:
        return {
            "label": self.label,
            "source": self.source,
            "method": self.method,
            "url": self.url,
            "headers": redact_headers(self.headers),
            "has_body": self.body is not None,
            "baseline_status": self.baseline_status,
        }


def _clean_headers(raw: Mapping[str, str]) -> dict[str, str]:
    out: dict[str, str] = {}
    seen: set[str] = set()
    for name, value in raw.items():
        key = str(name or "").strip()
        lower = key.lower()
        if not key or lower.startswith(":") or lower in _SKIP_HEADERS or lower in seen:
            continue
        seen.add(lower)
        out[key] = str(value)
    return validate_headers(out)


def import_har(source: str | Path | Mapping[str, Any]) -> list[CapturedRequest]:
    """Import HTTP requests from a HAR 1.2 JSON file or mapping."""
    if isinstance(source, Mapping):
        data = dict(source)
    else:
        raw_text = (
            source.read_text(encoding="utf-8")
            if isinstance(source, Path)
            else (
                Path(source).read_text(encoding="utf-8")
                if not str(source).lstrip().startswith("{")
                else str(source)
            )
        )
        try:
            data = json.loads(raw_text)
        except json.JSONDecodeError as exc:
            raise TrafficReplayError(f"invalid HAR JSON: {exc}") from exc
    log = data.get("log") if isinstance(data, Mapping) else None
    entries = log.get("entries") if isinstance(log, Mapping) else None
    if not isinstance(entries, list):
        raise TrafficReplayError("HAR payload missing log.entries list")

    requests: list[CapturedRequest] = []
    for idx, entry in enumerate(entries[:MAX_INGEST_ITEMS]):
        if not isinstance(entry, Mapping):
            continue
        req = entry.get("request")
        if not isinstance(req, Mapping):
            continue
        method = str(req.get("method") or "GET").upper()
        if method not in ALLOWED_METHODS:
            continue
        url = str(req.get("url") or "").strip()
        if not url.startswith(("http://", "https://")):
            continue
        raw_hdrs: dict[str, str] = {}
        for item in req.get("headers") or ():
            if isinstance(item, Mapping) and item.get("name"):
                raw_hdrs[str(item["name"])] = str(item.get("value") or "")
        post_data = req.get("postData")
        body: str | None = None
        if isinstance(post_data, Mapping) and post_data.get("text") is not None:
            body = str(post_data["text"])
        resp_raw = entry.get("response")
        resp: Mapping[str, Any] = resp_raw if isinstance(resp_raw, Mapping) else {}
        resp_status = resp.get("status")
        rc_raw = resp.get("content")
        resp_content: Mapping[str, Any] = rc_raw if isinstance(rc_raw, Mapping) else {}
        resp_body = resp_content.get("text")
        try:
            headers = _clean_headers(raw_hdrs)
        except Exception:
            headers = {}
        requests.append(CapturedRequest(
            method=method,
            url=url,
            headers=headers,
            body=body,
            source="har",
            baseline_status=int(resp_status) if isinstance(resp_status, int) else None,
            baseline_body=str(resp_body) if isinstance(resp_body, str) else None,
            label=f"har-{idx + 1}",
        ))
    return requests


def _parse_raw_http_request(raw: bytes, url: str) -> tuple[str, dict[str, str], str | None]:
    sep = raw.find(b"\r\n\r\n")
    delim = b"\r\n"
    if sep == -1:
        sep = raw.find(b"\n\n")
        delim = b"\n"
    head = raw if sep == -1 else raw[:sep]
    body_bytes = b"" if sep == -1 else raw[sep + len(delim) * 2:]
    lines = head.decode("latin-1", errors="replace").split(delim.decode("ascii"))
    method = "GET"
    if lines and lines[0].strip():
        parts = lines[0].strip().split(" ")
        if parts:
            method = parts[0].upper()
    hdrs: dict[str, str] = {}
    for line in lines[1:]:
        if ":" in line:
            k, _, v = line.partition(":")
            hdrs[k.strip()] = v.strip()
    body = body_bytes.decode("utf-8", errors="replace") if body_bytes else None
    return method, _clean_headers(hdrs), body


def import_burp_xml(source: str | Path) -> list[CapturedRequest]:
    """Safely import HTTP items from a Burp Suite XML export (rejects DTD/XXE)."""
    xml_text = (
        source.read_text(encoding="utf-8")
        if isinstance(source, Path)
        else (
            Path(source).read_text(encoding="utf-8")
            if not str(source).lstrip().startswith("<")
            else str(source)
        )
    )
    upper = xml_text[:4096].upper()
    if "<!DOCTYPE" in upper or "<!ENTITY" in upper:
        raise TrafficReplayError("Burp XML DTD/ENTITY declarations are forbidden")
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError as exc:
        raise TrafficReplayError(f"invalid Burp XML: {exc}") from exc

    requests: list[CapturedRequest] = []
    for idx, item in enumerate(root.findall(".//item")[:MAX_INGEST_ITEMS]):
        url = (item.findtext("url") or "").strip()
        if not url.startswith(("http://", "https://")):
            continue
        req_el = item.find("request")
        method = (item.findtext("method") or "GET").strip().upper()
        headers: dict[str, str] = {}
        body: str | None = None
        if req_el is not None and (req_el.text or "").strip():
            raw_text = req_el.text or ""
            is_b64 = (req_el.attrib.get("base64") or "").lower() == "true"
            raw_bytes = (
                base64.b64decode(raw_text) if is_b64
                else raw_text.encode("utf-8", errors="replace")
            )
            parsed_method, headers, body = _parse_raw_http_request(raw_bytes, url)
            if parsed_method in ALLOWED_METHODS:
                method = parsed_method
        if method not in ALLOWED_METHODS:
            continue
        status_text = (item.findtext("status") or "").strip()
        status_int = int(status_text) if status_text.isdigit() else None
        resp_body: str | None = None
        resp_el = item.find("response")
        if resp_el is not None and (resp_el.text or "").strip():
            r_raw = (
                base64.b64decode(resp_el.text or "")
                if (resp_el.attrib.get("base64") or "").lower() == "true"
                else (resp_el.text or "").encode("utf-8", errors="replace")
            )
            sep = r_raw.find(b"\r\n\r\n")
            if sep != -1:
                resp_body = r_raw[sep + 4:].decode("utf-8", errors="replace")
        requests.append(CapturedRequest(
            method=method,
            url=url,
            headers=headers,
            body=body,
            source="burp_xml",
            baseline_status=status_int,
            baseline_body=resp_body,
            label=f"burp-{idx + 1}",
        ))
    return requests


def import_curl(command: str) -> CapturedRequest:
    """Parse a standard cURL command (e.g. Copy as cURL) into CapturedRequest."""
    text = str(command or "").strip()
    if not text:
        raise TrafficReplayError("empty cURL command")
    text = text.replace("\\\r\n", " ").replace("\\\n", " ")
    try:
        tokens = shlex.split(text)
    except ValueError as exc:
        raise TrafficReplayError(f"invalid cURL shell syntax: {exc}") from exc
    if not tokens:
        raise TrafficReplayError("empty cURL tokens")
    if Path(tokens[0]).name.lower() in {"curl", "curl.exe"}:
        tokens = tokens[1:]

    method: str | None = None
    url = ""
    raw_headers: dict[str, str] = {}
    body_parts: list[str] = []
    cookies: list[str] = []
    i = 0
    while i < len(tokens):
        tok = tokens[i]
        if tok in {"-X", "--request"} and i + 1 < len(tokens):
            method = tokens[i + 1].upper()
            i += 2
            continue
        if tok in {"-H", "--header"} and i + 1 < len(tokens):
            hdr = tokens[i + 1]
            if ":" in hdr:
                k, _, v = hdr.partition(":")
                raw_headers[k.strip()] = v.strip()
            i += 2
            continue
        if tok in {"-b", "--cookie"} and i + 1 < len(tokens):
            cookies.append(tokens[i + 1])
            i += 2
            continue
        if tok in {"-A", "--user-agent"} and i + 1 < len(tokens):
            raw_headers["User-Agent"] = tokens[i + 1]
            i += 2
            continue
        if tok in {"-u", "--user"} and i + 1 < len(tokens):
            encoded = base64.b64encode(tokens[i + 1].encode("utf-8")).decode("ascii")
            raw_headers["Authorization"] = f"Basic {encoded}"
            i += 2
            continue
        if tok in {"-d", "--data", "--data-raw", "--data-binary", "--data-urlencode"} and i + 1 < len(tokens):
            body_parts.append(tokens[i + 1])
            i += 2
            continue
        if tok == "--json" and i + 1 < len(tokens):
            body_parts.append(tokens[i + 1])
            raw_headers.setdefault("Content-Type", "application/json")
            raw_headers.setdefault("Accept", "application/json")
            i += 2
            continue
        if tok == "--url" and i + 1 < len(tokens):
            url = tokens[i + 1]
            i += 2
            continue
        if tok in {"-I", "--head"}:
            method = "HEAD"
            i += 1
            continue
        if tok.startswith(("http://", "https://")) and not url:
            url = tok
        i += 1

    if not url:
        raise TrafficReplayError("could not find http(s) URL in cURL command")
    if cookies and not any(k.lower() == "cookie" for k in raw_headers):
        raw_headers["Cookie"] = "; ".join(cookies)
    body = "&".join(body_parts) if len(body_parts) > 1 else (body_parts[0] if body_parts else None)
    final_method = method or ("POST" if body is not None else "GET")
    if final_method not in ALLOWED_METHODS:
        raise TrafficReplayError(f"unsupported HTTP method in cURL: {final_method}")
    return CapturedRequest(
        method=final_method,
        url=url,
        headers=_clean_headers(raw_headers),
        body=body,
        source="curl",
        label="curl-1",
    )


def import_storage_state(
    source: str | Path | Mapping[str, Any],
    *,
    label: str = "imported_actor",
) -> dict[str, Any]:
    """Import Playwright ``storageState.json`` into a reusable session profile."""
    if isinstance(source, Mapping):
        data = dict(source)
    else:
        raw_text = (
            source.read_text(encoding="utf-8")
            if isinstance(source, Path)
            else (
                Path(source).read_text(encoding="utf-8")
                if not str(source).lstrip().startswith("{")
                else str(source)
            )
        )
        try:
            data = json.loads(raw_text)
        except json.JSONDecodeError as exc:
            raise TrafficReplayError(f"invalid storageState JSON: {exc}") from exc

    cookies_out: list[dict[str, Any]] = []
    for c in data.get("cookies") or ():
        if not isinstance(c, Mapping) or not c.get("name"):
            continue
        c_entry: dict[str, Any] = {
            "name": str(c["name"]),
            "value": str(c.get("value") or ""),
            "domain": str(c.get("domain") or ""),
            "path": str(c.get("path") or "/"),
            "secure": bool(c.get("secure", False)),
            "httpOnly": bool(c.get("httpOnly", False)),
        }
        raw_exp = c.get("expires")
        if isinstance(raw_exp, (int, float)) and not isinstance(raw_exp, bool) and raw_exp > 0:
            c_entry["expires"] = float(raw_exp)
        cookies_out.append(c_entry)

    derived_headers: dict[str, str] = {}
    for hdr_key in ("lasr_auth_headers", "captured_headers", "auth_headers", "headers"):
        raw_cap = data.get(hdr_key)
        if isinstance(raw_cap, Mapping):
            for hk, hv in raw_cap.items():
                if str(hk).strip() and hv is not None and str(hv).strip():
                    derived_headers[str(hk).strip()] = str(hv)
    origin_tokens: list[dict[str, str]] = []
    for origin_entry in data.get("origins") or ():
        if not isinstance(origin_entry, Mapping):
            continue
        origin = str(origin_entry.get("origin") or "")
        for item in origin_entry.get("localStorage") or ():
            if not isinstance(item, Mapping):
                continue
            k = str(item.get("name") or "")
            v = str(item.get("value") or "")
            lower_k = k.lower()
            if v and any(t in lower_k for t in ("token", "jwt", "auth", "access")):
                origin_tokens.append({"origin": origin, "key": k, "has_value": "true"})
                if (
                    "Authorization" not in derived_headers
                    and (v.count(".") == 2 or v.lower().startswith("bearer "))
                ):
                    derived_headers["Authorization"] = (
                        v if v.lower().startswith("bearer ") else f"Bearer {v}"
                    )

    return {
        "label": label,
        "cookies": cookies_out,
        "headers": derived_headers,
        "local_storage_token_keys": origin_tokens,
    }


def import_firefox_cookies(
    profile_or_cookie_db: str | Path,
    *,
    domains: Sequence[str] | None = None,
) -> dict[str, Any]:
    """Read cookies directly from a Firefox/Camoufox profile's ``cookies.sqlite``.

    Lets a session captured by a headed browser be imported into a LASR run
    without re-login or manual storageState export. Read-only: the database
    is opened with ``mode=ro``. ``domains`` filters by suffix
    (e.g. ``vinted.com`` matches ``www.vinted.com`` and ``.vinted.com``).
    """
    import sqlite3

    src = Path(profile_or_cookie_db).expanduser()
    if src.is_dir():
        cookie_db = src / "cookies.sqlite"
    else:
        cookie_db = src
    if not cookie_db.is_file():
        raise TrafficReplayError(
            f"Firefox cookie database not found: {cookie_db}")

    suffixes: list[str] = []
    for raw in domains or ():
        dom = str(raw or "").strip().lower().rstrip(".")
        if dom.startswith("."):
            dom = dom[1:]
        if dom:
            suffixes.append(dom)

    def _matches(host: str) -> bool:
        if not suffixes:
            return True
        h = str(host or "").strip().lower().lstrip(".").rstrip(".")
        return any(h == sfx or h.endswith("." + sfx) for sfx in suffixes)

    uri = f"file:{cookie_db}?mode=ro&immutable=1"
    conn = sqlite3.connect(uri, uri=True)
    cookies_out: list[dict[str, Any]] = []
    try:
        cur = conn.execute(
            "SELECT name, value, host, path, expiry, isSecure, isHttpOnly "
            "FROM moz_cookies")
        for name, value, host, path, expiry, is_secure, is_http_only in cur:
            if not name:
                continue
            if not _matches(host):
                continue
            entry: dict[str, Any] = {
                "name": str(name),
                "value": str(value or ""),
                "domain": str(host or ""),
                "path": str(path or "/"),
                "secure": bool(is_secure),
                "httpOnly": bool(is_http_only),
            }
            if isinstance(expiry, (int, float)) and not isinstance(expiry, bool) and expiry > 0:
                entry["expires"] = float(expiry)
            cookies_out.append(entry)
    except sqlite3.Error as exc:
        raise TrafficReplayError(
            f"could not read Firefox cookie database {cookie_db}: {exc}") from exc
    finally:
        conn.close()
    return {
        "source": str(cookie_db),
        "cookies": cookies_out,
        "count": len(cookies_out),
        "domains": sorted({c["domain"] for c in cookies_out}),
    }


class PersistentSessionStore:
    """Persist named actor session profiles (mode 0600) outside EventStore.

    Allows importing browser sessions once and rehydrating LASR's
    ``SessionJarStore`` across CLI runs or MCP server restarts without ever
    writing raw session credentials into EventStore logs or reports.
    """

    def __init__(self, path: str | Path):
        self.path = Path(path)

    def file_fingerprint(self) -> tuple[int, int, str] | None:
        """Return (mtime_ns, size, sha256) of the profile store file, or None."""
        if not self.path.is_file():
            return None
        try:
            st = self.path.stat()
            raw = self.path.read_bytes()
        except OSError:
            return None
        digest = hashlib.sha256(raw).hexdigest()
        return (int(st.st_mtime_ns), int(st.st_size), digest)

    def _load(self) -> dict[str, dict[str, Any]]:
        if not self.path.is_file():
            return {}
        try:
            parsed = json.loads(self.path.read_text(encoding="utf-8"))
            return parsed if isinstance(parsed, dict) else {}
        except Exception:
            return {}

    def _save(self, data: Mapping[str, Any]) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(self.path.suffix + ".tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2, sort_keys=True)
        os.replace(tmp, self.path)
        os.chmod(self.path, 0o600)

    def save_profile(
        self,
        name: str,
        *,
        headers: Mapping[str, str] | None = None,
        cookies: Sequence[Mapping[str, Any]] | None = None,
        refresh_spec: Mapping[str, Any] | None = None,
        transport: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        clean_name = str(name or "").strip()
        if not clean_name:
            raise TrafficReplayError("session profile name is required")
        data = self._load()
        entry: dict[str, Any] = {
            "headers": {str(k): str(v) for k, v in (headers or {}).items()},
            "cookies": [dict(c) for c in (cookies or ())],
        }
        if refresh_spec is not None:
            if not isinstance(refresh_spec, Mapping) or not refresh_spec.get("url"):
                raise TrafficReplayError("refresh_spec must be an object with 'url'")
            entry["refresh_spec"] = dict(refresh_spec)
        elif isinstance(data.get(clean_name), Mapping) and data[clean_name].get("refresh_spec"):
            entry["refresh_spec"] = dict(data[clean_name]["refresh_spec"])
        if transport is not None:
            if not isinstance(transport, Mapping):
                raise TrafficReplayError("transport must be an object")
            entry["transport"] = {
                str(k): str(v) for k, v in transport.items()
                if v not in (None, "")
            }
        elif isinstance(data.get(clean_name), Mapping) \
                and isinstance(data[clean_name].get("transport"), Mapping):
            entry["transport"] = dict(data[clean_name]["transport"])
        data[clean_name] = entry
        self._save(data)
        return self.describe_profile(clean_name)

    def get_refresh_spec(self, name: str) -> dict[str, Any] | None:
        prof = self.get_profile(name)
        if not prof:
            return None
        spec = prof.get("refresh_spec")
        return dict(spec) if isinstance(spec, Mapping) else None

    def update_headers(self, name: str, updates: Mapping[str, str]) -> dict[str, Any]:
        clean_name = str(name or "").strip()
        data = self._load()
        prof = dict(data.get(clean_name) or {})
        hdrs = dict(prof.get("headers") or {})
        for k, v in updates.items():
            hdrs[str(k)] = str(v)
        prof["headers"] = hdrs
        data[clean_name] = prof
        self._save(data)
        return self.describe_profile(clean_name)

    def get_profile(self, name: str) -> dict[str, Any] | None:
        return self._load().get(str(name))

    def describe_profile(self, name: str) -> dict[str, Any]:
        prof = self.get_profile(name)
        if prof is None:
            raise TrafficReplayError(f"unknown session profile: {name!r}")
        return {
            "name": name,
            "headers": redact_headers(prof.get("headers") or {}),
            "cookie_names": sorted({
                str(c.get("name")) for c in (prof.get("cookies") or ()) if c.get("name")
            }),
            "cookie_count": len(prof.get("cookies") or ()),
            "has_refresh_spec": bool(prof.get("refresh_spec")),
            "transport": {
                field: str((prof.get("transport") or {}).get(field) or "")
                for field in ("tls_impersonate", "user_agent")
                if (prof.get("transport") or {}).get(field)
            },
        }

    def list_profiles(self) -> list[dict[str, Any]]:
        data = self._load()
        return [self.describe_profile(k) for k in sorted(data)]

    def profile_health(self, name: str, *, now: float | None = None) -> dict[str, Any]:
        """Inspect non-secret lifecycle health (hosts, cookie/JWT expiry) for one session."""
        from datetime import datetime, timezone
        from .auth_verifier import AuthAuditError, inspect_jwt

        prof = self.get_profile(name)
        if prof is None:
            raise TrafficReplayError(f"unknown session profile: {name!r}")
        now_ts = float(now if now is not None else time.time())
        cookies = [c for c in (prof.get("cookies") or ()) if isinstance(c, Mapping)]
        headers = {str(k): str(v) for k, v in (prof.get("headers") or {}).items()}
        hosts = sorted({
            str(c.get("domain") or "").lstrip(".").lower()
            for c in cookies if str(c.get("domain") or "").strip()
        })

        nearest_exp: float | None = None
        nearest_cookie_name: str | None = None
        expired_cookies: list[str] = []
        for c in cookies:
            raw_exp = c.get("expires")
            if isinstance(raw_exp, (int, float)) and not isinstance(raw_exp, bool) and raw_exp > 0:
                exp_f = float(raw_exp)
                if exp_f <= now_ts:
                    expired_cookies.append(str(c.get("name") or ""))
                if nearest_exp is None or exp_f < nearest_exp:
                    nearest_exp = exp_f
                    nearest_cookie_name = str(c.get("name") or "")

        jwt_checks: list[dict[str, Any]] = []
        candidates: list[tuple[str, str]] = []
        for hk, hv in headers.items():
            tok = hv.strip()
            if tok.lower().startswith("bearer "):
                tok = tok[7:].strip()
            if tok.count(".") == 2 and len(tok) >= 20:
                candidates.append((f"header:{hk}", tok))
        for c in cookies:
            val = str(c.get("value") or "").strip()
            if val.count(".") == 2 and len(val) >= 20:
                candidates.append((f"cookie:{c.get('name')}", val))

        any_jwt_expired = False
        nearest_jwt_exp: float | None = None
        for src_label, tok in candidates[:6]:
            try:
                info = inspect_jwt(tok, now=now_ts)
            except (AuthAuditError, ValueError):
                continue
            exp_val = (info.get("claims") or {}).get("exp")
            exp_float = (
                float(exp_val)
                if isinstance(exp_val, (int, float)) and not isinstance(exp_val, bool)
                else None
            )
            is_exp = bool(info.get("expired")) or (
                exp_float is not None and exp_float < now_ts
            )
            if is_exp:
                any_jwt_expired = True
            if exp_float is not None and (nearest_jwt_exp is None or exp_float < nearest_jwt_exp):
                nearest_jwt_exp = exp_float
            jwt_checks.append({
                "source": src_label,
                "alg": info.get("alg"),
                "expired": is_exp,
                "exp": exp_float,
                "seconds_remaining": (
                    round(exp_float - now_ts, 1) if exp_float is not None else None
                ),
            })

        nearest_overall: float | None = None
        for cand in (nearest_exp, nearest_jwt_exp):
            if cand is not None and (nearest_overall is None or cand < nearest_overall):
                nearest_overall = cand
        nearest_iso = (
            datetime.fromtimestamp(nearest_overall, tz=timezone.utc)
            .isoformat().replace("+00:00", "Z")
            if nearest_overall is not None else None
        )
        expired_flag = bool(any_jwt_expired or expired_cookies)
        return {
            "session_id": name,
            "hosts": hosts,
            "cookie_count": len(cookies),
            "cookie_names": sorted({str(c.get("name")) for c in cookies if c.get("name")}),
            "header_names": sorted(headers.keys()),
            "has_refresh_spec": bool(prof.get("refresh_spec")),
            "nearest_expiry_epoch": nearest_overall,
            "nearest_expiry_iso": nearest_iso,
            "nearest_expiry_cookie": nearest_cookie_name,
            "seconds_remaining": (
                round(nearest_overall - now_ts, 1) if nearest_overall is not None else None
            ),
            "expired_cookies": sorted({x for x in expired_cookies if x}),
            "jwt_tokens": jwt_checks,
            "expired": expired_flag,
        }

    def all_profiles_health(self, *, now: float | None = None) -> list[dict[str, Any]]:
        data = self._load()
        return [self.profile_health(k, now=now) for k in sorted(data)]

    def hydrate_jar(
        self,
        session_store: SessionJarStore,
        run_id: str,
        session_id: str,
        profile_name: str,
    ) -> dict[str, str]:
        """Populate a SessionJarStore cookie jar from a saved profile."""
        prof = self.get_profile(profile_name)
        if prof is None:
            raise TrafficReplayError(f"unknown session profile: {profile_name!r}")
        # Clear the existing jar in place: callers already hold this jar
        # reference from SessionJarStore.get() and expect its cookies to be
        # attached on the next request. Replacing the dict entry (clear=True)
        # would hydrate a new jar while the caller keeps an empty one.
        jar = session_store.get(run_id, session_id)
        jar.clear()
        for c in prof.get("cookies") or ():
            name = str(c.get("name") or "")
            if not name:
                continue
            domain = str(c.get("domain") or "localhost")
            raw_exp = c.get("expires")
            exp_int = (
                int(raw_exp)
                if isinstance(raw_exp, (int, float)) and not isinstance(raw_exp, bool) and raw_exp > 0
                else None
            )
            cookie = http.cookiejar.Cookie(
                version=0,
                name=name,
                value=str(c.get("value") or ""),
                port=None,
                port_specified=False,
                domain=domain,
                domain_specified=bool(domain),
                domain_initial_dot=domain.startswith("."),
                path=str(c.get("path") or "/"),
                path_specified=True,
                secure=bool(c.get("secure", False)),
                expires=exp_int,
                discard=exp_int is None,
                comment=None,
                comment_url=None,
                rest={},
            )
            jar.set_cookie(cookie)
        return dict(prof.get("headers") or {})


SESSION_JAR_TTL_SECONDS = 24 * 3600.0


class PersistentJarStore:
    """Per-run cookie-jar snapshots for SessionJarStore across processes.

    Cookies the target sets (Set-Cookie) live in the in-memory
    ``SessionJarStore``; this mode-0600 side-car file at
    ``<base>.sessionjars.<run_id>.json`` keeps them per ``session_id`` so a
    later CLI/MCP process resuming the same run keeps its authenticated
    cookie context. Cookie values never enter EventStore events or reports.
    Snapshots older than ``ttl_seconds`` are ignored on load.
    """

    def __init__(self, base_path: str | Path,
                 *, ttl_seconds: float = SESSION_JAR_TTL_SECONDS):
        self.base_path = str(base_path)
        self.ttl_seconds = float(ttl_seconds)
        self._lock = threading.RLock()

    def _path(self, run_id: str) -> Path:
        rid = str(run_id or "")
        if (not rid or rid in {".", ".."} or "/" in rid or "\\" in rid
                or "\x00" in rid or len(rid) > 128):
            raise ValueError("unsafe run_id for persistent session jars")
        return Path(f"{self.base_path}.sessionjars.{rid}.json")

    def _load(self, run_id: str) -> dict[str, Any]:
        path = self._path(run_id)
        if not path.is_file():
            return {}
        try:
            parsed = json.loads(path.read_text(encoding="utf-8"))
        except Exception:
            return {}
        return parsed if isinstance(parsed, dict) else {}

    def _save(self, run_id: str, data: Mapping[str, Any]) -> None:
        path = self._path(run_id)
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(path.suffix + ".tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=1, sort_keys=True)
        os.replace(tmp, path)
        os.chmod(path, 0o600)

    def load(self, run_id: str, session_id: str, *,
             now: float | None = None) -> list[dict[str, Any]] | None:
        with self._lock:
            entry = self._load(run_id).get(str(session_id))
        if not isinstance(entry, Mapping):
            return None
        saved_at = entry.get("saved_at")
        if (isinstance(saved_at, (int, float)) and not isinstance(saved_at, bool)
                and self.ttl_seconds > 0):
            now_ts = float(now if now is not None else time.time())
            if now_ts - float(saved_at) > self.ttl_seconds:
                return None
        cookies = [dict(c) for c in (entry.get("cookies") or ())
                   if isinstance(c, Mapping)]
        return cookies

    def save(self, run_id: str, session_id: str,
             cookies: Sequence[Mapping[str, Any]], *,
             now: float | None = None) -> None:
        with self._lock:
            data = self._load(run_id)
            data[str(session_id)] = {
                "saved_at": float(now if now is not None else time.time()),
                "cookies": [dict(c) for c in list(cookies)[:256]],
            }
            self._save(run_id, data)

    def clear(self, run_id: str, session_id: str | None = None) -> None:
        with self._lock:
            if not self._path(run_id).is_file():
                return
            data = self._load(run_id)
            if session_id is None:
                data = {}
            else:
                data.pop(str(session_id), None)
            self._save(run_id, data)

    def list_sessions(self, run_id: str) -> list[str]:
        with self._lock:
            data = self._load(run_id)
        return sorted(str(k) for k in data)


def harvest_object_ids(requests: Sequence[CapturedRequest]) -> dict[str, Any]:
    """Extract candidate object/tenant identifiers from captured traffic."""
    uuids: set[str] = set()
    prefixed: set[str] = set()
    path_ints: set[str] = set()
    id_endpoints: list[dict[str, Any]] = []

    for req in requests:
        split = urllib.parse.urlsplit(req.url)
        found_for_req: set[str] = set()
        for src in (split.path, split.query, req.body or "", req.baseline_body or ""):
            for m in _UUID_RE.findall(src):
                uuids.add(m)
                found_for_req.add(m)
            for m in _PREFIXED_ID_RE.findall(src):
                prefixed.add(m)
                found_for_req.add(m)
        for m in _PATH_INT_RE.findall(split.path):
            path_ints.add(m)
            found_for_req.add(m)
        if found_for_req:
            id_endpoints.append({
                "label": req.label,
                "method": req.method,
                "url": req.url,
                "ids": sorted(found_for_req)[:15],
            })
    return {
        "uuids": sorted(uuids)[:50],
        "prefixed_ids": sorted(prefixed)[:50],
        "path_numeric_ids": sorted(path_ints)[:50],
        "parameterized_requests": id_endpoints[:50],
    }


def run_replay_matrix(
    *,
    requests: Sequence[CapturedRequest | Mapping[str, Any]],
    actors: Mapping[str, Mapping[str, Any]],
    baseline_actor: str | None = None,
    include_stripped_auth: bool = True,
    method_overrides: Sequence[str] = (),
    run_scope: Sequence[str] = (),
    intent_scope: Sequence[str] | None = None,
    parse_scope_entry: Any = None,
    normalize_scope_path: Any = None,
    network_guard: NetworkGuard | None = None,
    session_store: SessionJarStore | None = None,
    timeout: float = 10.0,
    max_bytes: int = 65_536,
    include_lasr_headers: bool = True,
    tls_impersonate: str | None = None,
    proxy_url: str | None = None,
    run_id: str = "replay-matrix",
    transport: Callable[[str, CapturedRequest, dict[str, str], str | None], dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Replay captured requests across actors and classify authorization diffs."""
    if not requests:
        raise TrafficReplayError("replay matrix requires at least one request")
    if len(requests) > MAX_MATRIX_REQUESTS:
        raise TrafficReplayError(
            f"replay matrix supports at most {MAX_MATRIX_REQUESTS} requests per call"
        )
    if not actors:
        raise TrafficReplayError("replay matrix requires at least one actor profile")

    parsed_reqs: list[CapturedRequest] = []
    for idx, item in enumerate(requests):
        if isinstance(item, CapturedRequest):
            parsed_reqs.append(item)
        else:
            raw_body = item.get("body")
            item_hdrs = _clean_headers(item.get("headers") or {})
            if isinstance(raw_body, (dict, list)):
                body_str: str | None = json.dumps(
                    raw_body, separators=(",", ":"), ensure_ascii=False
                )
                if not any(k.lower() == "content-type" for k in item_hdrs):
                    item_hdrs["Content-Type"] = "application/json"
            elif raw_body is not None:
                body_str = str(raw_body)
            else:
                body_str = None
            parsed_reqs.append(CapturedRequest(
                method=str(item.get("method") or "GET").upper(),
                url=str(item.get("url") or ""),
                headers=item_hdrs,
                body=body_str,
                source=str(item.get("source") or "spec"),
                label=str(item.get("label") or f"req-{idx + 1}"),
            ))

    actor_names = list(actors.keys())
    base_actor = baseline_actor or actor_names[0]
    if base_actor not in actors:
        raise TrafficReplayError(
            f"baseline_actor {base_actor!r} not in actors {actor_names}"
        )

    effective_actors: dict[str, dict[str, Any]] = {
        name: dict(cfg) for name, cfg in actors.items()
    }
    if include_stripped_auth and "stripped_anon" not in effective_actors:
        effective_actors["stripped_anon"] = {"headers": {}, "strip_auth": True}

    r_scope = list(run_scope)
    i_scope = list(intent_scope) if intent_scope is not None else list(r_scope)
    if transport is None and not r_scope:
        raise TrafficReplayError("run_scope is required for live HTTP replay")

    p_entry = parse_scope_entry
    n_path = normalize_scope_path
    if transport is None and (p_entry is None or n_path is None):
        from .harness import _normalize_scope_path, _parse_scope_entry
        p_entry = p_entry or _parse_scope_entry
        n_path = n_path or _normalize_scope_path

    def _exec(actor_name: str, req: CapturedRequest, method_override: str | None = None) -> dict[str, Any]:
        cfg = effective_actors[actor_name]
        req_headers = {
            k: v for k, v in req.headers.items()
            if k.lower() not in {"authorization", "cookie", "x-api-key", "x-auth-token"}
        }
        actor_hdrs = cfg.get("headers") or {}
        if isinstance(actor_hdrs, Mapping):
            for k, v in actor_hdrs.items():
                req_headers[str(k)] = str(v)
        effective_method = method_override or req.method
        if transport is not None:
            return transport(actor_name, req, req_headers, effective_method)
        sess_id = str(cfg.get("session_id") or "") or None
        jar = (
            session_store.get(run_id, sess_id)
            if (session_store is not None and sess_id) else None
        )
        return perform_observation(
            method=effective_method,
            url=req.url,
            headers=req_headers,
            body=req.body,
            run_scope=r_scope,
            intent_scope=i_scope,
            parse_scope_entry=p_entry,
            normalize_scope_path=n_path,
            network_guard=network_guard,
            timeout=timeout,
            max_bytes=max_bytes,
            include_lasr_headers=include_lasr_headers,
            tls_impersonate=tls_impersonate,
            proxy_url=proxy_url,
            cookie_jar=jar,
            session_id=sess_id,
            identity_label=actor_name,
            fingerprint_salt=run_id,
        )

    matrix_rows: list[dict[str, Any]] = []
    candidates: list[dict[str, Any]] = []
    scope_denied_rows: list[dict[str, Any]] = []
    harvested = harvest_object_ids(parsed_reqs)

    def _safe_exec(
        actor_name: str, req: CapturedRequest, method_override: str | None = None
    ) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
        try:
            return _exec(actor_name, req, method_override=method_override), None
        except ObservationScopeError as exc:
            err_rec = {
                "request_label": req.label,
                "method": method_override or req.method,
                "url": req.url,
                "actor": actor_name,
                "status": "scope_denied",
                "error": str(exc),
            }
            scope_denied_rows.append(err_rec)
            return None, err_rec
        except ObservationError as exc:
            return None, {
                "request_label": req.label,
                "method": method_override or req.method,
                "url": req.url,
                "actor": actor_name,
                "status": "observation_error",
                "error": str(exc),
            }

    for req in parsed_reqs:
        base_obs, base_err = _safe_exec(base_actor, req)
        if base_obs is None:
            matrix_rows.append({
                "label": req.label,
                "method": req.method,
                "url": req.url,
                "baseline_actor": base_actor,
                "baseline_status": 0,
                "scope_denied": bool(base_err and base_err.get("status") == "scope_denied"),
                "error": (base_err or {}).get("error"),
                "comparisons": [],
                "method_checks": [],
            })
            continue
        row_comparisons: list[dict[str, Any]] = []
        for actor_name in effective_actors:
            if actor_name == base_actor:
                continue
            cand_obs, cand_err = _safe_exec(actor_name, req)
            if cand_obs is None:
                row_comparisons.append({
                    "baseline_label": base_actor,
                    "candidate_label": actor_name,
                    "status_pair": [int(base_obs.get("status") or 0), 0],
                    "classification": (cand_err or {}).get("status", "observation_error"),
                    "scope_denied": bool(cand_err and cand_err.get("status") == "scope_denied"),
                    "error": (cand_err or {}).get("error"),
                    "signals": [(cand_err or {}).get("status", "observation_error")],
                })
                continue
            diff = compare_responses(
                base_obs, cand_obs,
                baseline_label=base_actor,
                candidate_label=actor_name,
            )
            diff.pop("_untrusted", None)
            row_comparisons.append(diff)
            if (
                diff["classification"] in {"identical_normalized", "subset_disclosure"}
                and not diff["baseline_soft_error"]
                and not diff["candidate_soft_error"]
                and 200 <= diff["status_pair"][0] < 300
                and 200 <= diff["status_pair"][1] < 300
                and "auth_fingerprints_identical_warning" not in diff["signals"]
            ):
                candidates.append({
                    "request_label": req.label,
                    "method": req.method,
                    "url": base_obs.get("request_url") or req.url,
                    "baseline_actor": base_actor,
                    "candidate_actor": actor_name,
                    "classification": diff["classification"],
                    "structural_similarity": diff["structural_similarity"],
                    "distinct_auth_fingerprints": diff["distinct_auth_fingerprints"],
                    "shared_sensitive_keys": diff["json_diff"]["shared_sensitive_keys"],
                    "signals": diff["signals"],
                })
        # Optional HTTP method tampering checks (e.g., GET -> PUT/DELETE)
        method_results: list[dict[str, Any]] = []
        for alt_m in method_overrides:
            m_up = str(alt_m).upper()
            if m_up == req.method or m_up not in ALLOWED_METHODS:
                continue
            for actor_name in effective_actors:
                if actor_name == base_actor:
                    continue
                m_obs, m_err = _safe_exec(actor_name, req, method_override=m_up)
                if m_obs is None:
                    method_results.append({
                        "actor": actor_name,
                        "method": m_up,
                        "status": 0,
                        "scope_denied": bool(m_err and m_err.get("status") == "scope_denied"),
                        "error": (m_err or {}).get("error"),
                    })
                    continue
                m_status = int(m_obs.get("status") or 0)
                method_results.append({
                    "actor": actor_name,
                    "method": m_up,
                    "status": m_status,
                })
                if 200 <= m_status < 300:
                    candidates.append({
                        "request_label": req.label,
                        "method": m_up,
                        "url": m_obs.get("request_url") or req.url,
                        "baseline_actor": base_actor,
                        "candidate_actor": actor_name,
                        "classification": "method_override_2xx",
                        "structural_similarity": None,
                        "distinct_auth_fingerprints": None,
                        "shared_sensitive_keys": [],
                        "signals": [f"unexpected_2xx_on_method_{m_up}"],
                    })

        matrix_rows.append({
            "label": req.label,
            "method": req.method,
            "url": base_obs.get("request_url") or req.url,
            "baseline_actor": base_actor,
            "baseline_status": int(base_obs.get("status") or 0),
            "comparisons": row_comparisons,
            "method_checks": method_results,
        })

    return {
        "requests_tested": len(parsed_reqs),
        "actors": list(effective_actors.keys()),
        "baseline_actor": base_actor,
        "harvested_ids": redact_value(harvested),
        "candidate_count": len(candidates),
        "candidates": candidates,
        "scope_denied_count": len(scope_denied_rows),
        "scope_denied": scope_denied_rows,
        "partial_results": bool(scope_denied_rows),
        "rows": matrix_rows,
        "_untrusted": True,
    }


def add_replay_matrix_parser(sub: argparse._SubParsersAction[Any]) -> None:
    """Register ``lasr replay-matrix`` CLI command."""
    p = sub.add_parser(
        "replay-matrix",
        help="ingest HAR/Burp XML/cURL traffic and run automated cross-actor authorization replay",
    )
    p.add_argument("--har", default=None, help="HAR 1.2 file path")
    p.add_argument("--burp-xml", default=None, help="Burp Suite XML export path")
    p.add_argument("--curl", default=None, help="single cURL command string")
    p.add_argument("--actors-json", required=True,
                   help="JSON file mapping actor names to {headers?, session_id?, storage_state?}")
    p.add_argument("--baseline-actor", default=None,
                   help="owner/baseline actor name (default: first key in actors-json)")
    p.add_argument("--scope", action="append", default=[],
                   help="authorized scope entry (repeatable)")
    p.add_argument("--no-stripped-anon", action="store_true",
                   help="do not auto-add stripped_anon actor")
    p.add_argument("--allow-private", action="store_true",
                   help="allow loopback/private destinations for local labs")
    p.add_argument("--json", action="store_true", help="emit structured JSON")


def cmd_replay_matrix(args: argparse.Namespace) -> None:
    reqs: list[CapturedRequest] = []
    if args.har:
        reqs.extend(import_har(Path(args.har)))
    if args.burp_xml:
        reqs.extend(import_burp_xml(Path(args.burp_xml)))
    if args.curl:
        reqs.append(import_curl(args.curl))
    if not reqs:
        raise TrafficReplayError(
            "replay-matrix requires at least one of --har, --burp-xml, or --curl"
        )
    actors_raw = json.loads(Path(args.actors_json).read_text(encoding="utf-8"))
    if not isinstance(actors_raw, Mapping):
        raise TrafficReplayError("--actors-json must be a JSON object")
    actors: dict[str, dict[str, Any]] = {}
    session_store = SessionJarStore()
    for name, cfg in actors_raw.items():
        entry = dict(cfg) if isinstance(cfg, Mapping) else {}
        if entry.get("storage_state"):
            imported = import_storage_state(Path(str(entry["storage_state"])), label=name)
            merged_hdrs = {**imported["headers"], **(entry.get("headers") or {})}
            entry["headers"] = merged_hdrs
            entry.setdefault("session_id", name)
            jar = session_store.get("replay-matrix", entry["session_id"], clear=True)
            for c in imported["cookies"]:
                jar.set_cookie(http.cookiejar.Cookie(
                    0, c["name"], c["value"], None, False,
                    c["domain"] or "localhost", bool(c["domain"]),
                    str(c["domain"]).startswith("."), c["path"], True,
                    c["secure"], None, True, None, None, {},
                ))
        actors[str(name)] = entry

    scope = list(args.scope or ())
    if not scope:
        hosts = sorted({
            f"{urllib.parse.urlsplit(r.url).scheme}://{urllib.parse.urlsplit(r.url).netloc}"
            for r in reqs
        })
        scope = hosts

    report = run_replay_matrix(
        requests=reqs,
        actors=actors,
        baseline_actor=args.baseline_actor,
        include_stripped_auth=not bool(args.no_stripped_anon),
        run_scope=scope,
        network_guard=NetworkGuard(allow_private=bool(args.allow_private)),
        session_store=session_store,
    )
    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
        return
    print(
        f"replay-matrix: tested={report['requests_tested']} "
        f"actors={report['actors']} candidates={report['candidate_count']}"
    )
    for c in report["candidates"]:
        print(
            f"  [{c['classification']}] {c['method']} {c['url']} "
            f"({c['baseline_actor']} vs {c['candidate_actor']}, "
            f"sim={c['structural_similarity']})"
        )
