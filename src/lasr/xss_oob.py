"""External blind-XSS OOB polling client.

The blind lane in ``xss_scan`` can plant payloads that call back to an
operator-controlled base URL (``--oob-url``), but a payload alone does
not confirm anything: LASR still has to read the callback log back and
correlate the per-plant nonce. The local ``--oob-listen`` listener
covers lab use; this module covers the external case, where the
callback host is somewhere else (a VPS, a tunnel, a self-hosted
interact-style server) and LASR can only poll it over HTTP.

Operator contract
-----------------
The operator supplies two URLs (they may share an origin):

- callback base (``--oob-url``): payloads request
  ``<base>/<nonce>?d=<domain>&l=<location>&t=<title>&r=<referrer>``.
  Nonce plus those four context fields only, never cookies or tokens.
- poll URL (``--oob-poll-url`` or ``LASR_OOB_POLL_URL``): a GET that
  returns the callback log as JSON. When unset it defaults to
  ``<oob-url>/__lasr/callbacks``.

Accepted poll bodies, all bounded and tolerant:

- a JSON list of records, or an object wrapping one under
  ``callbacks``, ``interactions``, ``results``, or ``items``
- NDJSON, one record object per line

Each record needs the nonce somewhere LASR can find it: a ``nonce``
or ``token`` field, or the nonce embedded in a ``path`` / ``url``
field. Context fields are read from ``domain``/``d``,
``location``/``l``, ``title``/``t``, ``referrer``/``r``,
``source_ip``/``ip``, ``user_agent``/``ua``, and
``timestamp``/``time``/``ts``. Unknown fields are dropped, values are
truncated, and only nonces the caller planted are ever matched, so a
shared or noisy log cannot confirm a plant it did not receive.

If the poll endpoint needs auth, set ``LASR_OOB_POLL_TOKEN``; it is
sent as a bearer header, redirects are not followed (so the token
cannot leak to another host), and the token never appears in results
or reports. There is no built-in public callback service and no
signup flow here: without an operator-supplied public base plus poll
endpoint, external blind confirmation stays pending by design.
"""
from __future__ import annotations

import json
import os
import re
import time
import urllib.error
import urllib.request
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import parse_qsl, urlsplit

DEFAULT_POLL_PATH = "/__lasr/callbacks"
MAX_BODY_BYTES = 1_000_000
MAX_RECORDS = 5_000
_NONCE_RE = re.compile(r"^[A-Za-z0-9_\-]{6,128}$")

# Transport seam for tests: (url, headers, timeout) ->
# (status, headers, body).
Transport = Callable[
    [str, Mapping[str, str], float],
    tuple[int, Mapping[str, str], bytes]]


class OobPollError(RuntimeError):
    """Poll endpoint unreachable or returned an unusable body."""


def default_poll_url(oob_url: str) -> str:
    base = str(oob_url or "").strip().rstrip("/")
    return base + DEFAULT_POLL_PATH if base else ""


def _validate_http_url(url: str, label: str) -> str:
    cleaned = str(url or "").strip()
    if not cleaned:
        return ""
    parts = urlsplit(cleaned)
    if parts.scheme not in ("http", "https") or not parts.netloc:
        raise ValueError(f"{label} must be an absolute http(s) URL")
    if parts.username or parts.password:
        raise ValueError(f"{label} must not embed credentials; "
                         "use LASR_OOB_POLL_TOKEN for poll auth")
    return cleaned


@dataclass
class OobPollConfig:
    """External OOB poll settings. Token comes from env only."""

    oob_url: str = ""
    poll_url: str = ""
    token: str = field(default="", repr=False)
    timeout: float = 10.0
    interval: float = 2.0

    def __post_init__(self) -> None:
        self.oob_url = _validate_http_url(self.oob_url, "oob_url")
        self.poll_url = _validate_http_url(self.poll_url, "oob_poll_url")
        if not self.poll_url and self.oob_url:
            self.poll_url = default_poll_url(self.oob_url)
        if self.timeout <= 0:
            raise ValueError("OOB poll timeout must be positive")
        self.interval = max(0.05, float(self.interval))

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None,
                 **overrides: Any) -> "OobPollConfig":
        source = os.environ if env is None else env
        values: dict[str, Any] = {
            "oob_url": source.get("LASR_OOB_URL", ""),
            "poll_url": source.get("LASR_OOB_POLL_URL", ""),
            "token": source.get("LASR_OOB_POLL_TOKEN", ""),
        }
        values.update({k: v for k, v in overrides.items()
                       if v not in (None, "")})
        return cls(**values)

    @property
    def configured(self) -> bool:
        return bool(self.poll_url)

    def public_dict(self) -> dict[str, Any]:
        """Report-safe view: URLs and timing, never the token."""
        return {"oob_url": self.oob_url, "poll_url": self.poll_url,
                "configured": self.configured,
                "interval": self.interval}


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args: Any, **kwargs: Any) -> None:
        return None


def _urllib_transport(url: str, headers: Mapping[str, str],
                      timeout: float) -> tuple[int, Mapping[str, str],
                                                bytes]:
    request = urllib.request.Request(
        url, headers=dict(headers), method="GET")
    opener = urllib.request.build_opener(_NoRedirect)
    try:
        with opener.open(request, timeout=timeout) as response:
            return (response.status, dict(response.headers.items()),
                    response.read(MAX_BODY_BYTES + 1))
    except urllib.error.HTTPError as exc:
        return (exc.code,
                dict(exc.headers.items()) if exc.headers else {},
                exc.read(MAX_BODY_BYTES + 1))


def _records_from_body(body: bytes) -> list[dict[str, Any]]:
    raw = body[:MAX_BODY_BYTES].decode("utf-8", "replace").strip()
    if not raw:
        return []
    parsed: Any = None
    try:
        parsed = json.loads(raw)
    except (json.JSONDecodeError, ValueError):
        parsed = None
    records: list[Any] = []
    if isinstance(parsed, list):
        records = parsed
    elif isinstance(parsed, Mapping):
        for key in ("callbacks", "interactions", "results", "items"):
            if isinstance(parsed.get(key), list):
                records = parsed[key]
                break
        else:
            records = [parsed]
    else:
        for line in raw.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                item = json.loads(line)
            except (json.JSONDecodeError, ValueError):
                continue
            if isinstance(item, Mapping):
                records.append(item)
    return [dict(r) for r in records[:MAX_RECORDS]
            if isinstance(r, Mapping)]


def _first(record: Mapping[str, Any], keys: tuple[str, ...],
           limit: int) -> str:
    for key in keys:
        value = record.get(key)
        if value not in (None, ""):
            return str(value)[:limit]
    return ""


def normalize_callback(record: Mapping[str, Any],
                       wanted: set[str]) -> dict[str, Any] | None:
    """Return a report-safe callback for a planted nonce, or None."""
    nonce = _first(record, ("nonce", "token"), 128)
    if nonce.endswith(".js"):
        nonce = nonce[:-3]
    haystacks = [nonce, _first(record, ("path",), 1000),
                 _first(record, ("url", "callback_url"), 1000)]
    matched = ""
    for candidate in wanted:
        if candidate and any(candidate in h for h in haystacks):
            matched = candidate
            break
    if not matched or not _NONCE_RE.match(matched):
        return None
    # Query params on the callback URL carry the context when the log
    # only stored the raw path/url.
    params: dict[str, str] = {}
    for hay in haystacks[1:]:
        if "?" in hay:
            params.update(dict(parse_qsl(urlsplit(hay).query)))
    return {
        "nonce": matched,
        "path": _first(record, ("path",), 500)
                or urlsplit(haystacks[2]).path[:500],
        "source_ip": _first(record, ("source_ip", "ip",
                                     "remote_addr"), 100),
        "user_agent": _first(record, ("user_agent", "ua"), 200),
        "domain": _first(record, ("domain", "d"), 200)
                  or params.get("d", "")[:200],
        "location": _first(record, ("location", "l"), 500)
                    or params.get("l", "")[:500],
        "title": _first(record, ("title", "t"), 200)
                 or params.get("t", "")[:200],
        "referrer": _first(record, ("referrer", "referer", "r"), 500)
                    or params.get("r", "")[:500],
        "timestamp": _first(record, ("timestamp", "time", "ts"), 64),
        "source": "oob-poll",
    }


def match_callbacks(body: bytes,
                    nonces: Iterable[str]) -> dict[str, dict[str, Any]]:
    """Correlate a poll body against planted nonces, first hit wins."""
    wanted = {str(n) for n in nonces if n}
    matched: dict[str, dict[str, Any]] = {}
    if not wanted:
        return matched
    for record in _records_from_body(body):
        callback = normalize_callback(record, wanted)
        if callback and callback["nonce"] not in matched:
            matched[callback["nonce"]] = callback
        if len(matched) >= len(wanted):
            break
    return matched


@dataclass
class OobPollResult:
    matched: dict[str, dict[str, Any]] = field(default_factory=dict)
    polls: int = 0
    error: str = ""
    poll_url: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {"matched_nonces": sorted(self.matched),
                "polls": self.polls, "error": self.error,
                "poll_url": self.poll_url}


class OobPollClient:
    """Polls the operator JSON callback log until nonces match."""

    def __init__(self, config: OobPollConfig | None = None, *,
                 transport: Transport | None = None):
        self.config = config or OobPollConfig.from_env()
        self._transport = transport or _urllib_transport

    def fetch_once(self, nonces: Iterable[str]
                   ) -> dict[str, dict[str, Any]]:
        if not self.config.configured:
            raise OobPollError(
                "external OOB polling is not configured: pass "
                "--oob-poll-url (or LASR_OOB_POLL_URL) pointing at a "
                "JSON callback log, or --oob-url to default to "
                "<oob-url>" + DEFAULT_POLL_PATH)
        headers = {"Accept": "application/json",
                   "User-Agent": "lasr-xss-oob-poll"}
        if self.config.token:
            headers["Authorization"] = f"Bearer {self.config.token}"
        try:
            status, _headers, body = self._transport(
                self.config.poll_url, headers, self.config.timeout)
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise OobPollError(
                f"OOB poll transport error: {exc}") from exc
        if status >= 400:
            raise OobPollError(
                f"OOB poll endpoint returned HTTP {status}")
        return match_callbacks(body, nonces)

    def poll(self, nonces: Iterable[str], *, wait_seconds: float,
             sleep: Callable[[float], None] = time.sleep,
             monotonic: Callable[[], float] = time.monotonic
             ) -> OobPollResult:
        """Poll until every nonce matches or the wait window ends.

        A failing endpoint never raises here: the last error is
        recorded and plants stay pending, same as a callback that
        simply has not arrived yet.
        """
        wanted = [str(n) for n in nonces if n]
        result = OobPollResult(poll_url=self.config.poll_url)
        if not wanted:
            return result
        deadline = monotonic() + max(0.0, float(wait_seconds))
        while True:
            result.polls += 1
            try:
                found = self.fetch_once(wanted)
                result.error = ""
                for nonce, callback in found.items():
                    result.matched.setdefault(nonce, callback)
            except OobPollError as exc:
                result.error = str(exc)
                if self.config.token:
                    result.error = result.error.replace(
                        self.config.token, "[REDACTED]")
            if len(result.matched) >= len(set(wanted)):
                break
            remaining = deadline - monotonic()
            if remaining <= 0:
                break
            sleep(min(self.config.interval, remaining))
        return result


__all__ = [
    "DEFAULT_POLL_PATH",
    "OobPollClient",
    "OobPollConfig",
    "OobPollError",
    "OobPollResult",
    "Transport",
    "default_poll_url",
    "match_callbacks",
    "normalize_callback",
]
