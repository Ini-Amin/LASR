"""reCAPTCHA detection, token vault, and enforcement verdicts (stdlib only).

reCAPTCHA has no WAF clearance cookie. The artifact is a short-lived token
bound to a sitekey, an action string, and the hostname that minted it. That
changes the fallback story: instead of caching a cookie for replay, LASR can
mint a token inside its own browser session and then measure whether the
target actually enforces it.

Two rules keep this module honest:

* a token is a credential. Callers receive metadata (host, sitekey, action,
  sha256, length), never the value, unless they ask the vault directly.
* an "accepted" verdict means nothing without a rejected control. A target
  that answers 200 to every request has not proven enforcement either way.

Nothing here performs network I/O or imports a browser.
"""
from __future__ import annotations

import hashlib
import json
import re
import threading
import time
from typing import Any, Iterable, Mapping
from urllib.parse import parse_qsl, urlencode, urlsplit

DEFAULT_TTL_SECONDS = 120.0
MAX_TOKEN_CHARS = 8192
SITEKEY_RE = re.compile(r"""data-sitekey\s*=\s*["']([A-Za-z0-9_-]{20,80})["']""", re.I)
RENDER_RE = re.compile(r"""render\s*=\s*["']?([A-Za-z0-9_-]{20,80})["']?""", re.I)
ACTION_RE = re.compile(r"""data-action\s*=\s*["']([A-Za-z0-9_/-]{1,64})["']""", re.I)
SECRET_KEY_RE = re.compile(r"6L[A-Za-z0-9_-]{38}")

DETECT_MARKERS: tuple[str, ...] = (
    "recaptcha/api.js",
    "recaptcha/enterprise.js",
    "grecaptcha.enterprise",
    "www.google.com/recaptcha",
    "g-recaptcha",
    "grecaptcha.execute",
    "grecaptcha.render",
)

# Vendor fingerprints for bot-protection challenges beyond reCAPTCHA. Only
# the hosted widget / challenge endpoints count as markers; a bare brand word
# in page text is not a detection.
VENDOR_MARKERS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("recaptcha", DETECT_MARKERS),
    ("turnstile", (
        "challenges.cloudflare.com/turnstile",
        "turnstile/v0/api.js",
        "cf-turnstile",
        "turnstile.render",
    )),
    ("hcaptcha", (
        "hcaptcha.com/1/api.js",
        "js.hcaptcha.com",
        "newassets.hcaptcha.com",
        "h-captcha",
        "data-hcaptcha-widget-id",
    )),
    ("datadome", (
        "captcha-delivery.com",
        "geo.captcha-delivery.com",
        "js.datadome.co",
        "dd_cookie_test",
    )),
    ("awswaf", (
        "awswaf.com",
        "amzn-captcha-verify-button",
        "awswafcaptcha",
        "aws-waf-token",
    )),
)

AUDIO_HOSTS = frozenset({"www.google.com", "www.recaptcha.net"})

DEFAULT_FAILURE_MARKERS: tuple[str, ...] = (
    "invalid-input-response",
    "invalid captcha",
    "incorrect-captcha-sol",
    "captcha failed",
    "captcha verification failed",
    "verification failed",
    "please verify you are human",
    "captcha is required",
    "captcha required",
    "timeout-or-duplicate",
    "bad-request",
)


class CaptchaError(ValueError):
    """Raised for malformed vault or probe input."""


def _host_of(url_or_host: str) -> str:
    text = str(url_or_host or "").strip()
    if not text:
        return ""
    if "://" in text:
        try:
            return (urlsplit(text).hostname or "").lower().rstrip(".")
        except ValueError:
            return ""
    return text.lower().rstrip(".")


def detect_from_html(html: str, url: str = "") -> dict[str, Any]:
    """Detect reCAPTCHA presence and shape from page markup.

    Returns a deterministic dict. ``found`` is False for pages that merely
    mention the word recaptcha in text; a marker must be present.
    """
    body = str(html or "")
    markers = sorted({marker for marker in DETECT_MARKERS if marker in body.lower()})
    sitekey = ""
    match = SITEKEY_RE.search(body)
    if match:
        sitekey = match.group(1)
    else:
        render = RENDER_RE.search(body)
        if render:
            sitekey = render.group(1)
    action_match = ACTION_RE.search(body)
    action = action_match.group(1) if action_match else ""

    lowered = body.lower()
    enterprise = ("grecaptcha.enterprise" in lowered
                  or "recaptcha/enterprise.js" in lowered
                  or "enterprise" in lowered and "recaptcha" in lowered)
    v3 = bool(RENDER_RE.search(body)) or "grecaptcha.execute" in lowered
    checkbox = ('class="g-recaptcha"' in body or "class='g-recaptcha'" in body
                or "g-recaptcha" in lowered) and not v3

    if enterprise:
        version = "enterprise"
    elif v3:
        version = "v3"
    elif checkbox:
        version = "v2"
    elif markers:
        version = "unknown"
    else:
        version = ""

    found = bool(markers)
    grid: dict[str, Any] = {}
    try:
        from .captcha_grid import parse_prompt as _parse_grid_prompt
        grid = _parse_grid_prompt(body)
        if not grid.get("asks_select"):
            grid = {}
    except Exception:
        grid = {}
    vendors: list[dict[str, Any]] = []
    if found:
        vendors.append({"vendor": "recaptcha", "markers": markers})
    for vendor_name, vendor_markers in VENDOR_MARKERS:
        if vendor_name == "recaptcha":
            continue
        hits = sorted({m for m in vendor_markers if m in lowered})
        if hits:
            vendors.append({"vendor": vendor_name, "markers": hits})
    primary_vendor = vendors[0]["vendor"] if vendors else ""
    primary_markers = vendors[0]["markers"] if vendors else []
    return {
        "found": bool(vendors),
        "vendor": primary_vendor,
        "vendors": vendors,
        "version": version if found else "",
        "sitekey": sitekey,
        "action": action,
        "enterprise": enterprise,
        "invisible": bool(sitekey) and (v3 or enterprise),
        "markers": primary_markers,
        "grid": grid,
        "url": str(url or ""),
        "host": _host_of(url) if url else "",
    }


def looks_like_sitekey(value: str) -> bool:
    text = str(value or "").strip()
    return bool(re.fullmatch(r"[A-Za-z0-9_-]{20,80}", text))


def looks_like_token(value: str) -> bool:
    text = str(value or "")
    return 20 <= len(text) <= MAX_TOKEN_CHARS and bool(
        re.fullmatch(r"[A-Za-z0-9_.:-]+", text))


def token_metadata(token: str, *, host: str = "", sitekey: str = "",
                   action: str = "", version: str = "",
                   ttl_seconds: float = DEFAULT_TTL_SECONDS,
                   acquired_at: float | None = None) -> dict[str, Any]:
    """Metadata for a token. The token value itself is not included."""
    raw = str(token or "")
    now = time.time() if acquired_at is None else float(acquired_at)
    return {
        "host": _host_of(host),
        "sitekey": str(sitekey or ""),
        "action": str(action or ""),
        "version": str(version or ""),
        "token_sha256": hashlib.sha256(raw.encode("utf-8")).hexdigest(),
        "token_length": len(raw),
        "acquired_at": round(now, 3),
        "expires_at": round(now + max(1.0, float(ttl_seconds)), 3),
        "ttl_seconds": round(max(1.0, float(ttl_seconds)), 3),
    }


class CaptchaVault:
    """Per-host token cache. Tokens stay in memory and never enter events."""

    def __init__(self, *, ttl_seconds: float = DEFAULT_TTL_SECONDS,
                 clock: Any = None, max_hosts: int = 32):
        self.ttl_seconds = max(1.0, float(ttl_seconds))
        self._clock = clock or time.time
        self.max_hosts = max(1, int(max_hosts))
        self._lock = threading.RLock()
        self._entries: dict[str, dict[str, Any]] = {}
        self._order: list[str] = []

    def store(self, host: str, token: str, *, sitekey: str = "",
              action: str = "", version: str = "",
              context: Mapping[str, Any] | None = None) -> dict[str, Any]:
        key = _host_of(host)
        raw = str(token or "")
        if not key:
            raise CaptchaError("captcha vault needs a host")
        if not looks_like_token(raw):
            raise CaptchaError("token does not look like a reCAPTCHA token")
        meta = token_metadata(raw, host=key, sitekey=sitekey, action=action,
                              version=version, ttl_seconds=self.ttl_seconds,
                              acquired_at=self._clock())
        if context:
            # Bind the token to the exact context that minted it (UA,
            # TLS family, proxy host, cookie names, via-stage): tokens
            # replayed from a different profile/IP are routinely
            # rejected by the verifying backend.
            meta["context"] = {
                str(k): v for k, v in dict(context).items()
                if v not in (None, "")
            }
        with self._lock:
            self._entries[key] = {"token": raw, **meta}
            if key in self._order:
                self._order.remove(key)
            self._order.append(key)
            while len(self._order) > self.max_hosts:
                dropped = self._order.pop(0)
                self._entries.pop(dropped, None)
        return self.metadata(key) or meta

    def metadata(self, host: str, *, now: float | None = None) -> dict[str, Any] | None:
        key = _host_of(host)
        current = self._clock() if now is None else float(now)
        with self._lock:
            entry = self._entries.get(key)
            if entry is None:
                return None
            if entry["expires_at"] <= current:
                return None
            return {k: v for k, v in entry.items() if k != "token"}

    def get(self, host: str, *, now: float | None = None,
            allow_expired: bool = False) -> str:
        """Return the raw token for injection. Empty string when absent.

        Expired entries stay in the map until eviction or ``sweep`` so the
        probe can test them on purpose (an expired token that still passes is
        a finding). ``get`` without ``allow_expired`` never returns one.
        """
        key = _host_of(host)
        current = self._clock() if now is None else float(now)
        with self._lock:
            entry = self._entries.get(key)
            if entry is None:
                return ""
            expired = entry["expires_at"] <= current
            if expired and not allow_expired:
                return ""
            return str(entry.get("token") or "")

    def sweep(self, *, now: float | None = None) -> int:
        """Drop expired entries. Returns how many were removed."""
        current = self._clock() if now is None else float(now)
        with self._lock:
            stale = [key for key, entry in self._entries.items()
                     if entry["expires_at"] <= current]
            for key in stale:
                self._entries.pop(key, None)
                if key in self._order:
                    self._order.remove(key)
        return len(stale)

    def invalidate(self, host: str) -> bool:
        key = _host_of(host)
        with self._lock:
            existed = self._entries.pop(key, None) is not None
            if key in self._order:
                self._order.remove(key)
        return existed

    def names(self) -> list[str]:
        with self._lock:
            return sorted(self._entries)


def classify_submission(status: Any, body: str, *,
                        success_markers: Iterable[str] = (),
                        failure_markers: Iterable[str] = DEFAULT_FAILURE_MARKERS,
                        ) -> dict[str, Any]:
    """Classify one submission as accepted, rejected, or unknown.

    ``accepted`` is None when the response carries no discriminating marker
    and the status alone cannot decide (2xx with no success marker could be a
    soft failure page). Callers must not treat None as acceptance.
    """
    text = str(body or "").lower()
    try:
        code = int(status) if status is not None else 0
    except (TypeError, ValueError):
        code = 0
    success = [str(m).lower() for m in success_markers if str(m).strip()]
    failure = [str(m).lower() for m in failure_markers if str(m).strip()]
    hit_failure = next((m for m in failure if m in text), "")
    hit_success = next((m for m in success if m in text), "")
    accepted: bool | None
    reason: str
    if code >= 500:
        accepted, reason = False, f"server_error_{code}"
    elif hit_failure:
        accepted, reason = False, f"failure_marker:{hit_failure}"
    elif hit_success:
        accepted, reason = True, f"success_marker:{hit_success}"
    elif 200 <= code < 400:
        accepted, reason = None, "no_marker_2xx"
    else:
        accepted, reason = False, f"status_{code}"
    return {"status": code, "accepted": accepted, "reason": reason,
            "success_marker": hit_success, "failure_marker": hit_failure}


VERDICT_LABELS: tuple[str, ...] = (
    "no_token_accepted",
    "garbage_token_accepted",
    "token_reuse_accepted",
    "action_mismatch_accepted",
    "expired_token_accepted",
    "enforced",
    "inconclusive",
)


def enforcement_verdicts(submissions: Iterable[dict[str, Any]]) -> dict[str, Any]:
    """Turn named submissions into enforcement verdicts.

    Each submission: ``{"name", "accepted": bool|None, "reason", ...}``.
    ``control`` marks the negative control (a submission that must fail when
    enforcement is real). A verdict is ``strong`` only when the control
    rejected; otherwise ``weak``.
    """
    items = [dict(item) for item in submissions if isinstance(item, dict)]
    by_name = {str(item.get("name") or ""): item for item in items}

    def accepted(name: str) -> bool | None:
        item = by_name.get(name)
        if item is None:
            return None
        value = item.get("accepted")
        return value if isinstance(value, bool) else None

    control = accepted("control")
    controls_ok = control is False
    checks = [
        ("no_token_accepted", accepted("no_token") is True),
        ("garbage_token_accepted", accepted("garbage_token") is True),
        ("token_reuse_accepted", accepted("token_reuse") is True),
        ("action_mismatch_accepted", accepted("action_mismatch") is True),
        ("expired_token_accepted", accepted("expired_token") is True),
    ]
    fired = [name for name, hit in checks if hit]
    real_token_ok = accepted("token") is True
    baseline_rejected = accepted("no_token") is False
    confidence = "strong" if controls_ok else ("weak" if items else "none")
    if fired:
        verdict = fired[0]
    elif baseline_rejected and real_token_ok:
        verdict = "enforced"
    else:
        verdict = "inconclusive"
    return {
        "verdict": verdict,
        "all_fired": fired,
        "confidence": confidence,
        "control_rejected": controls_ok,
        "baseline_rejected": baseline_rejected,
        "token_accepted": real_token_ok,
        "submissions": items,
        "note": ("accepted is None when the app returned no discriminating "
                 "marker; a verdict without a rejected control is weak"),
    }


def inject_token(body: str, field: str, token: str) -> tuple[str, str]:
    """Insert a token into a JSON or form body. Returns (body, mode).

    Raises CaptchaError when the body shape is neither JSON nor form data.
    """
    name = str(field or "").strip()
    if not name:
        raise CaptchaError("captcha_field name is required")
    value = str(token or "")
    if not value:
        raise CaptchaError("captcha token is empty")
    text = str(body or "")
    stripped = text.strip()
    if stripped.startswith("{"):
        try:
            parsed = json.loads(stripped)
        except json.JSONDecodeError as exc:
            raise CaptchaError(f"body looks like JSON but does not parse: {exc}") from exc
        if not isinstance(parsed, dict):
            raise CaptchaError("JSON body must be an object to inject a captcha field")
        parsed[name] = value
        return json.dumps(parsed, separators=(",", ":")), "json"
    if not stripped:
        return urlencode({name: value}), "form"
    pairs = parse_qsl(stripped, keep_blank_values=True)
    if not pairs or "=" not in stripped:
        raise CaptchaError("body is not form-encoded or JSON")
    kept = [(k, v) for k, v in pairs if k != name]
    kept.append((name, value))
    return urlencode(kept), "form"


def mask_token(token: str) -> str:
    """Short non-reversible label for logs: length plus 8 hex chars."""
    raw = str(token or "")
    if not raw:
        return ""
    digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:8]
    return f"len={len(raw)} sha256:{digest}"


# The audio challenge speaks its answer one digit at a time, but a speech model
# returns words: "four two nine", sometimes "for 2 9". Homophones are kept
# separate from the unambiguous names because "to" and "for" are real English
# words that a mishearing can produce for free. The challenge is requested with
# hl=en, so only English spellings are listed; a second language would trade
# false digits for coverage we never ask for.
_DIGIT_WORDS: dict[str, str] = {
    "zero": "0", "one": "1", "two": "2", "three": "3", "four": "4",
    "five": "5", "six": "6", "seven": "7", "eight": "8", "nine": "9",
}
_DIGIT_HOMOPHONES: dict[str, str] = {
    "oh": "0", "o": "0", "nought": "0", "naught": "0",
    "won": "1", "to": "2", "too": "2", "tree": "3", "free": "3",
    "for": "4", "fore": "4", "ate": "8", "nein": "9", "sicks": "6",
}
_TOKEN_RE = re.compile(r"[a-z0-9]+", re.I)


def normalize_digits(text: str, *, min_digits: int = 3) -> str:
    """Reduce a transcript to the digit string the challenge expects.

    Words and numerals are read in order, so ``"4 2 9"``, ``"four two nine"``
    and ``"for 2 9"`` all become ``"429"``. Homophones only join the result when
    the unambiguous reading is too short to be an answer — otherwise a stray
    "to" in a garbled transcript would inject a phantom digit.
    """
    raw = str(text or "")
    hits: list[tuple[int, str, bool]] = []
    for index, token in enumerate(_TOKEN_RE.findall(raw)):
        lowered = token.lower()
        if lowered.isdigit():
            hits.append((index, lowered, False))
        elif lowered in _DIGIT_WORDS:
            hits.append((index, _DIGIT_WORDS[lowered], False))
        elif lowered in _DIGIT_HOMOPHONES:
            hits.append((index, _DIGIT_HOMOPHONES[lowered], True))
    if not hits:
        return ""
    solid = sum(1 for _index, _value, ambiguous in hits if not ambiguous)
    chosen = [(index, value) for index, value, ambiguous in hits
              if not ambiguous or solid < max(1, int(min_digits))]
    chosen.sort(key=lambda pair: pair[0])
    return "".join(value for _index, value in chosen)
