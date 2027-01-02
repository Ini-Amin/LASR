"""Strictly read-only IMAP client for bug bounty verification and triager tracking.

Security and operational boundaries:
- Read-only ONLY: every mailbox selection uses ``readonly=True`` (IMAP EXAMINE).
- Zero email sending, replying, deleting, or flag mutation. Outbound email always
  requires explicit operator approval outside agent tools.
- Passwords are resolved only inside the connection helper and masked by
  ``secret_hygiene``; they never enter prompts, events, logs, or reports.
- Extracted email subjects, senders, snippets, and links are bounded, secret-redacted,
  and marked ``_untrusted=True`` so runtime framing defends against prompt injection.
"""
from __future__ import annotations

import email
import email.header
import email.policy
import email.utils
import hashlib
import html
import imaplib
import re
import ssl
import time
from dataclasses import dataclass
from datetime import timezone
from typing import Any, Callable, Mapping, Sequence

from .credential_broker import MailboxConfig
from .kill_switch import KillSwitchActive, assert_not_killed
from .secret_hygiene import redact_secrets
from .url_policy import AmbiguousURLError, parse_strict_url

MAX_EMAIL_BODY_CHARS = 16_000
MAX_SNIPPET_CHARS = 320
MAX_WAIT_SECONDS = 60.0
MAX_MESSAGES_CAP = 100
# One fetch is bounded so a huge body/attachment cannot exhaust memory.
MAX_FETCH_BYTES = 1_000_000

_URL_RE = re.compile(r"https?://[^\s<>'\"\)\]]+", re.I)
_HREF_RE = re.compile(r"""href\s*=\s*["'](https?://[^"']+)["']""", re.I)
_HTML_TAG_RE = re.compile(r"<[^>]+>")
_SUBJECT_PREFIX_RE = re.compile(
    r"^(?:\s*(?:re|fwd?|aw|sv)\s*:\s*|\s*\[external\]\s*)+", re.I,
)
_TAG_CLEAN_RE = re.compile(r"[^a-z0-9._-]+")

_OTP_CONTEXT_PATTERNS = (
    re.compile(
        r"(?:verification\s+code|security\s+code|one[- ]time\s+(?:code|pass(?:word|code))|"
        r"otp|passcode|pin\s+code|login\s+code|confirm(?:ation)?\s+code|"
        r"kode\s+(?:otp|verifikasi|keamanan)|verifikasi)"
        r"\s*(?:(?:is|adalah)\s*|[:#-]\s*)?"
        r"([0-9]{4,8}|[A-Z0-9]{6,8})\b",
        re.I,
    ),
    re.compile(
        r"\b([0-9]{6,8})\s+(?:is\s+your\s+(?:verification|security|login|otp|confirmation)\s+code|"
        r"adalah\s+kode\s+(?:otp|verifikasi))",
        re.I,
    ),
    re.compile(
        r"\bcode\s*[:=]\s*([0-9]{4,8})\b",
        re.I,
    ),
)

_VERIFY_LINK_HINTS = (
    "verify", "confirm", "activate", "activation", "validate",
    "magic", "token=", "otp=", "signin", "login", "auth",
    "reset", "password", "invite", "signup", "register",
)

_DEFAULT_TRIAGER_MARKERS = (
    "hackerone.com",
    "bugcrowd.com",
    "intigriti.com",
    "yeswehack.com",
    "synack.com",
    "immunefi.com",
    "huntr.com",
    "bugbounty",
    "security@",
    "psirt@",
    "vdp@",
    "triage",
)

_PLATFORM_DOMAINS: tuple[tuple[str, str], ...] = (
    ("hackerone", "hackerone"),
    ("bugcrowd", "bugcrowd"),
    ("intigriti", "intigriti"),
    ("yeswehack", "yeswehack"),
    ("synack", "synack"),
    ("immunefi", "immunefi"),
    ("huntr", "huntr"),
)

_SUBMISSION_ID_PATTERNS = (
    re.compile(r"\b(H1[-#]?\d{4,10})\b", re.I),
    re.compile(r"\b(BC[-#]?[A-Z0-9]{4,12})\b", re.I),
    re.compile(r"\b(INT[-#]?\d{3,10})\b", re.I),
    re.compile(r"\b(YWH[-#]?[A-Z0-9]{4,12})\b", re.I),
    re.compile(r"\b(?:report|submission|issue|ticket|case)\s*#?\s*([A-Z0-9-]{3,20})\b", re.I),
    re.compile(r"#(\d{4,10})\b"),
)

_BOUNTY_AMOUNT_RE = re.compile(
    r"(?:USD|US\$|\$|EUR|€|GBP|£)\s*([0-9][0-9,]*(?:\.[0-9]{1,2})?)",
    re.I,
)

# Ordered from most decisive terminal/award states to intermediate states.
_STATUS_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "bounty_awarded",
        re.compile(
            r"\b(?:awarded\s+(?:a\s+)?bounty|bounty\s+(?:of|awarded|paid)|"
            r"reward(?:ed)?\s+(?:of\s+)?(?:usd|\$|€|£)|paid\s+a\s+bounty)\b",
            re.I,
        ),
    ),
    (
        "duplicate",
        re.compile(
            r"\b(?:marked\s+as\s+duplicate|closed\s+as\s+duplicate|"
            r"duplicate\s+of\s+#|is\s+a\s+duplicate)\b",
            re.I,
        ),
    ),
    (
        "not_applicable",
        re.compile(
            r"\b(?:not\s+applicable|closed\s+as\s+n/a|out\s+of\s+scope|"
            r"marked\s+as\s+not\s+applicable)\b",
            re.I,
        ),
    ),
    (
        "informative",
        re.compile(
            r"\b(?:closed\s+as\s+informative|marked\s+as\s+informative|"
            r"informative\s+and\s+closed|won'?t\s+fix)\b",
            re.I,
        ),
    ),
    (
        "resolved",
        re.compile(
            r"\b(?:marked\s+as\s+resolved|status\s+changed\s+to\s+resolved|"
            r"has\s+been\s+resolved|remediation\s+verified|report\s+resolved)\b",
            re.I,
        ),
    ),
    (
        "needs_more_info",
        re.compile(
            r"\b(?:needs\s+more\s+info(?:rmation)?|please\s+provide|"
            r"could\s+you\s+(?:share|provide|clarify)|reproduction\s+steps|"
            r"unable\s+to\s+reproduce|awaiting\s+(?:your\s+)?response|"
            r"additional\s+information\s+required)\b",
            re.I,
        ),
    ),
    (
        "triaged",
        re.compile(
            r"\b(?:status\s+changed\s+to\s+triaged|has\s+been\s+triaged|"
            r"marked\s+as\s+triaged|successfully\s+reproduced|"
            r"validated\s+your\s+(?:report|submission)|accepted\s+for\s+remediation)\b",
            re.I,
        ),
    ),
    (
        "new",
        re.compile(
            r"\b(?:thank\s+you\s+for\s+your\s+(?:report|submission)|"
            r"we\s+have\s+received\s+your\s+(?:report|submission)|"
            r"submission\s+received)\b",
            re.I,
        ),
    ),
)


class ImapReadError(RuntimeError):
    """Read-only IMAP connection or query failure."""


@dataclass(frozen=True)
class ParsedEmail:
    uid: str
    message_id: str
    in_reply_to: str
    references: tuple[str, ...]
    sender: str
    recipients: tuple[str, ...]
    subject: str
    date_iso: str
    timestamp: float
    text_body: str
    html_body: str


def _decode_payload(payload: bytes, charset: str | None) -> str:
    """Decode bytes with a declared charset, tolerating unknown charsets."""
    try:
        return payload.decode(charset or "utf-8", errors="replace")
    except (LookupError, TypeError):
        return payload.decode("utf-8", errors="replace")


def _decode_header_value(raw: Any) -> str:
    if not raw:
        return ""
    try:
        parts = email.header.decode_header(str(raw))
        out: list[str] = []
        for chunk, charset in parts:
            if isinstance(chunk, bytes):
                out.append(_decode_payload(chunk, charset))
            else:
                out.append(str(chunk))
        return "".join(out).strip()
    except Exception:
        return str(raw).strip()


def _quote_mailbox(name: str) -> str:
    """Quote an IMAP mailbox name that contains spaces or specials."""
    value = str(name or "")
    if len(value) >= 2 and value.startswith('"') and value.endswith('"'):
        return value
    if not value or any(char in value for char in ' ()[]{}"\\'):
        escaped = value.replace("\\", "\\\\").replace('"', '\\"')
        return f'"{escaped}"'
    return value


def _uid_key(uid: str) -> tuple[int, str]:
    text = str(uid or "")
    return (int(text), "") if text.isdigit() else (-1, text)


def _parse_date(raw: str) -> tuple[str, float]:
    if not raw:
        return "", 0.0
    try:
        dt = email.utils.parsedate_to_datetime(raw)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        dt_utc = dt.astimezone(timezone.utc)
        return dt_utc.isoformat(), dt_utc.timestamp()
    except Exception:
        return raw[:64], 0.0


def _extract_addresses(values: Sequence[str]) -> tuple[str, ...]:
    non_empty = [str(v).strip() for v in values if str(v or "").strip()]
    if not non_empty:
        return ()
    out: list[str] = []
    for raw in non_empty:
        parsed = email.utils.getaddresses([raw])
        for _display, addr in parsed:
            clean = str(addr or "").strip().lower()
            if clean and clean not in out:
                out.append(clean)
    return tuple(out)


def parse_rfc822_message(raw_bytes: bytes, *, uid: str = "") -> ParsedEmail:
    """Parse raw RFC 822 email bytes into bounded text/HTML + threading headers."""
    msg = email.message_from_bytes(raw_bytes, policy=email.policy.compat32)
    subject = _decode_header_value(msg.get("Subject", ""))[:500]
    sender_addrs = _extract_addresses([str(msg.get("From", ""))])
    sender = sender_addrs[0] if sender_addrs else _decode_header_value(msg.get("From", ""))[:200]
    recipients = _extract_addresses([
        str(msg.get("To", "")),
        str(msg.get("Delivered-To", "")),
        str(msg.get("X-Original-To", "")),
        str(msg.get("Cc", "")),
    ])
    msg_id = str(msg.get("Message-ID") or "").strip().lower()
    in_reply_to = str(msg.get("In-Reply-To") or "").strip().lower()
    refs_raw = str(msg.get("References") or "").strip().lower()
    references = tuple(
        token.strip() for token in re.findall(r"<[^>]+>", refs_raw) if token.strip()
    )
    date_iso, ts = _parse_date(str(msg.get("Date") or ""))

    text_parts: list[str] = []
    html_parts: list[str] = []
    if msg.is_multipart():
        for part in msg.walk():
            disp = str(part.get("Content-Disposition") or "").lower()
            if "attachment" in disp:
                continue
            ctype = str(part.get_content_type() or "").lower()
            payload = part.get_payload(decode=True)
            if not isinstance(payload, bytes):
                continue
            decoded = _decode_payload(payload, part.get_content_charset())
            if ctype == "text/plain":
                text_parts.append(decoded)
            elif ctype == "text/html":
                html_parts.append(decoded)
    else:
        payload = msg.get_payload(decode=True)
        raw_text = (
            _decode_payload(payload, msg.get_content_charset())
            if isinstance(payload, bytes) else str(msg.get_payload() or "")
        )
        if str(msg.get_content_type() or "").lower() == "text/html":
            html_parts.append(raw_text)
        else:
            text_parts.append(raw_text)

    text_body = "\n".join(text_parts)[:MAX_EMAIL_BODY_CHARS]
    html_body = "\n".join(html_parts)[:MAX_EMAIL_BODY_CHARS]
    if not msg_id:
        digest = hashlib.sha256(
            f"{date_iso}|{sender}|{subject}|{text_body[:512]}".encode("utf-8", "replace")
        ).hexdigest()[:24]
        msg_id = f"<sha256:{digest}@lasr.local>"
    return ParsedEmail(
        uid=str(uid),
        message_id=msg_id,
        in_reply_to=in_reply_to,
        references=references,
        sender=sender,
        recipients=recipients,
        subject=subject,
        date_iso=date_iso,
        timestamp=ts,
        text_body=text_body,
        html_body=html_body,
    )


def _plain_body(parsed: ParsedEmail) -> str:
    if parsed.text_body.strip():
        return parsed.text_body
    if not parsed.html_body:
        return ""
    stripped = _HTML_TAG_RE.sub(" ", parsed.html_body)
    return re.sub(r"\s+", " ", html.unescape(stripped)).strip()


def extract_otp_codes(subject: str, body: str) -> list[str]:
    """Extract plausible OTP / account verification codes from email text."""
    combined = re.sub(r"[ \t]{2,}", " ", f"{subject}\n{body}")
    codes: list[str] = []
    for pattern in _OTP_CONTEXT_PATTERNS:
        for match in pattern.finditer(combined):
            candidate = match.group(1).strip()
            if not candidate:
                continue
            # Filter out calendar years like 2024..2039 when only 4 digits.
            if len(candidate) == 4 and candidate.isdigit() and 2020 <= int(candidate) <= 2039:
                continue
            if candidate not in codes:
                codes.append(candidate)
    return codes[:10]


def _classify_link(url: str) -> str:
    lowered = url.lower()
    if any(k in lowered for k in ("reset", "password", "recover")):
        return "password_reset"
    if any(k in lowered for k in ("verify", "confirm", "activate", "activation", "validate")):
        return "verification"
    if any(k in lowered for k in ("magic", "signin", "login", "auth", "otp")):
        return "login"
    if "invite" in lowered:
        return "invite"
    return "other"


def extract_verification_links(
    text_body: str,
    html_body: str,
    *,
    scope: Any = None,
) -> list[dict[str, Any]]:
    """Extract strictly-parsed http(s) links prioritized by verification cues."""
    candidates: list[str] = []
    for match in _HREF_RE.finditer(html_body or ""):
        candidates.append(html.unescape(match.group(1)))
    for match in _URL_RE.finditer(text_body or ""):
        candidates.append(html.unescape(match.group(0).rstrip(".,;!?")))
    for match in _URL_RE.finditer(html_body or ""):
        candidates.append(html.unescape(match.group(0).rstrip(".,;!?")))

    seen: set[str] = set()
    links: list[dict[str, Any]] = []
    for raw in candidates:
        cleaned = raw.strip()
        if not cleaned or cleaned in seen:
            continue
        try:
            strict = parse_strict_url(cleaned)
        except AmbiguousURLError:
            continue
        seen.add(strict.url)
        kind = _classify_link(strict.url)
        lowered = strict.url.lower()
        is_verify_hint = kind != "other" or any(h in lowered for h in _VERIFY_LINK_HINTS)
        in_scope = bool(scope.allows(strict.host)) if scope is not None else None
        links.append({
            "url": redact_secrets(strict.url)[:2000],
            "host": strict.host,
            "kind": kind,
            "likely_verification": is_verify_hint,
            **({"in_scope": in_scope} if in_scope is not None else {}),
        })
    links.sort(key=lambda item: (not item["likely_verification"], item["kind"] == "other"))
    return links[:25]


def normalize_subject(subject: str) -> str:
    cleaned = _SUBJECT_PREFIX_RE.sub("", str(subject or "").strip())
    return re.sub(r"\s+", " ", cleaned).strip().lower()


def detect_platform(sender: str, subject: str, body: str) -> str:
    haystack = f"{sender} {subject} {body[:400]}".lower()
    for token, platform in _PLATFORM_DOMAINS:
        if token in haystack:
            return platform
    return "program"


def extract_submission_id(subject: str, body: str) -> str:
    for text in (subject, body[:800]):
        for pattern in _SUBMISSION_ID_PATTERNS:
            match = pattern.search(text)
            if match:
                return match.group(1).strip().upper()
    return ""


def extract_triager_status(subject: str, body: str) -> dict[str, Any]:
    """Deterministically extract canonical submission status & bounty info."""
    combined = f"{subject}\n{body[:3000]}"
    status = "replied"
    for candidate_status, pattern in _STATUS_RULES:
        if pattern.search(combined):
            status = candidate_status
            break
    bounty_amount = ""
    if status == "bounty_awarded" or "bounty" in combined.lower() or "reward" in combined.lower():
        amount_match = _BOUNTY_AMOUNT_RE.search(combined)
        if amount_match:
            bounty_amount = amount_match.group(0).strip()
    return {
        "status": status,
        "action_required": status == "needs_more_info",
        "bounty_amount": bounty_amount,
    }


def _thread_key(parsed: ParsedEmail, platform: str, submission_id: str) -> str:
    if submission_id:
        return f"{platform}:{submission_id}"
    if parsed.references:
        return f"ref:{hashlib.sha256(parsed.references[0].encode()).hexdigest()[:16]}"
    if parsed.in_reply_to:
        return f"ref:{hashlib.sha256(parsed.in_reply_to.encode()).hexdigest()[:16]}"
    norm_subj = normalize_subject(parsed.subject)
    if norm_subj:
        return f"subj:{hashlib.sha256(norm_subj.encode()).hexdigest()[:16]}"
    return f"msg:{hashlib.sha256(parsed.message_id.encode()).hexdigest()[:16]}"


def _default_connection_factory(config: MailboxConfig, timeout: float) -> Any:
    context = ssl.create_default_context()
    if config.use_ssl:
        return imaplib.IMAP4_SSL(
            config.host, config.port, ssl_context=context, timeout=timeout,
        )
    conn = imaplib.IMAP4(config.host, config.port, timeout=timeout)
    if config.starttls:
        conn.starttls(ssl_context=context)
    return conn


_SPAM_FOLDER_CANDIDATES: tuple[str, ...] = (
    "[Gmail]/Spam",
    "Spam",
    "Junk",
    "[Gmail]/All Mail",
)


class ReadOnlyImapClient:
    """Strictly read-only IMAP client for verification emails and triager threads.

    Exposes NO outbound email/SMTP or mailbox mutation methods.
    """

    def __init__(
        self,
        config: MailboxConfig,
        *,
        env: Mapping[str, str] | None = None,
        timeout: float = 15.0,
        connection_factory: Callable[[MailboxConfig, float], Any] | None = None,
    ):
        self.config = config
        self._env = env
        self.timeout = max(2.0, min(float(timeout), 60.0))
        self._factory = connection_factory or _default_connection_factory

    def _connect(self, *, folder: str | None = None) -> Any:
        assert_not_killed("imap_connect")
        password = self.config.resolve_password(self._env)
        if not password:
            raise ImapReadError(
                f"IMAP mailbox {self.config.name!r} has no configured password")
        target_folder = str(folder or self.config.folder or "INBOX")
        conn = self._factory(self.config, self.timeout)
        try:
            conn.login(self.config.username, password)
            status, _data = conn.select(
                _quote_mailbox(target_folder), readonly=True)
            if status != "OK":
                raise ImapReadError(
                    f"could not select folder {target_folder!r} read-only")
            return conn
        except Exception:
            try:
                conn.logout()
            except Exception:
                pass
            raise

    @staticmethod
    def _close(conn: Any) -> None:
        try:
            conn.logout()
        except Exception:
            pass

    def test_connection(self) -> dict[str, Any]:
        """Verify read-only IMAP login and folder EXAMINE without leaking secrets."""
        try:
            conn = self._connect()
        except KillSwitchActive:
            raise
        except Exception as exc:
            return {
                "ok": False,
                "mailbox": self.config.name,
                "host": self.config.host,
                "folder": self.config.folder,
                "read_only": True,
                "error": redact_secrets(f"{type(exc).__name__}: {exc}"),
            }
        try:
            status, data = conn.search(None, "ALL")
            uids = data[0].split() if status == "OK" and data and data[0] else []
            return {
                "ok": True,
                "mailbox": self.config.name,
                "host": self.config.host,
                "folder": self.config.folder,
                "message_count": len(uids),
                "read_only": True,
                "auto_reply_allowed": False,
                "send_requires_operator_approval": True,
            }
        finally:
            self._close(conn)

    def generate_alias(self, tag: str = "") -> dict[str, Any]:
        """Generate a deterministic plus-address alias for test account signups."""
        clean_tag = _TAG_CLEAN_RE.sub("-", str(tag or "test").strip().lower()).strip("-")[:32]
        if not clean_tag:
            clean_tag = "test"
        template = self.config.plus_address_template.strip()
        if template and "{tag}" in template:
            address = template.replace("{tag}", clean_tag)
        elif "@" in self.config.username:
            local, _, domain = self.config.username.partition("@")
            base_local = local.split("+", 1)[0]
            address = f"{base_local}+lasr-{clean_tag}@{domain}"
        else:
            return {
                "error": "alias_template_unavailable",
                "message": (
                    "configure plus_address_template or an email username "
                    "on the IMAP mailbox to generate test aliases"
                ),
            }
        return {
            "mailbox": self.config.name,
            "alias": address,
            "tag": clean_tag,
            "read_only": True,
        }

    def _fetch_from_open_folder(
        self, conn: Any, *, cap: int,
    ) -> list[ParsedEmail]:
        status, data = conn.search(None, "ALL")
        if status != "OK" or not data or not data[0]:
            return []
        raw_ids = list(data[0].split())[-cap:]
        messages: list[ParsedEmail] = []
        for raw_id in reversed(raw_ids):
            uid = (
                raw_id.decode("ascii", "replace")
                if isinstance(raw_id, bytes) else str(raw_id)
            )
            f_status, fetched = conn.fetch(
                raw_id, f"(BODY.PEEK[]<0.{MAX_FETCH_BYTES}>)")
            if f_status != "OK" or not fetched:
                continue
            raw_bytes: bytes | None = None
            for item in fetched:
                if (
                    isinstance(item, tuple)
                    and len(item) >= 2
                    and isinstance(item[1], (bytes, bytearray))
                ):
                    raw_bytes = bytes(item[1])
                    break
            if raw_bytes:
                messages.append(parse_rfc822_message(raw_bytes, uid=uid))
        return messages

    def fetch_recent(
        self,
        *,
        max_messages: int = 25,
        folders: Sequence[str] | None = None,
        include_spam: bool = False,
    ) -> list[ParsedEmail]:
        """Fetch up to ``max_messages`` most recent messages in read-only mode.

        Optionally inspects additional folders (e.g. ``[Gmail]/Spam``) on the
        same read-only IMAP connection, silently skipping folders that do not
        exist on the server.
        """
        cap = max(1, min(int(max_messages), MAX_MESSAGES_CAP))
        primary = str(self.config.folder or "INBOX")
        ordered_folders: list[str] = []
        if folders:
            for name in folders:
                clean = str(name or "").strip()
                if clean and clean not in ordered_folders:
                    ordered_folders.append(clean)
        if not ordered_folders:
            ordered_folders.append(primary)
        if include_spam:
            for candidate in _SPAM_FOLDER_CANDIDATES:
                if candidate not in ordered_folders:
                    ordered_folders.append(candidate)

        conn = self._connect(folder=ordered_folders[0])
        try:
            messages = self._fetch_from_open_folder(conn, cap=cap)
            seen_ids = {m.message_id for m in messages if m.message_id}
            for extra in ordered_folders[1:]:
                try:
                    sel_status, _sel_data = conn.select(
                        _quote_mailbox(extra), readonly=True)
                except Exception:
                    continue
                if sel_status != "OK":
                    continue
                for msg in self._fetch_from_open_folder(conn, cap=cap):
                    if msg.message_id and msg.message_id in seen_ids:
                        continue
                    if msg.message_id:
                        seen_ids.add(msg.message_id)
                    messages.append(msg)
            messages.sort(key=lambda m: (m.timestamp, _uid_key(m.uid)), reverse=True)
            return messages[:cap]
        finally:
            self._close(conn)

    def find_verification(
        self,
        *,
        to_address: str = "",
        sender: str = "",
        subject_contains: str = "",
        since_seconds: float = 900.0,
        max_messages: int = 25,
        scope: Any = None,
        folders: Sequence[str] | None = None,
        include_spam: bool = False,
    ) -> dict[str, Any]:
        """Search recent emails read-only for test-account OTPs & verification links."""
        to_filter = str(to_address or "").strip().lower()
        sender_filter = str(sender or "").strip().lower()
        subj_filter = str(subject_contains or "").strip().lower()
        cutoff = time.time() - max(0.0, float(since_seconds)) if since_seconds > 0 else 0.0

        messages = self.fetch_recent(
            max_messages=max_messages,
            folders=folders,
            include_spam=include_spam,
        )
        matches: list[dict[str, Any]] = []
        seen_ids: set[str] = set()
        for msg in messages:
            if msg.message_id in seen_ids:
                continue
            seen_ids.add(msg.message_id)
            if cutoff and msg.timestamp and msg.timestamp < cutoff:
                continue
            if to_filter and not any(to_filter in rcpt for rcpt in msg.recipients):
                continue
            if sender_filter and sender_filter not in msg.sender.lower():
                continue
            if subj_filter and subj_filter not in msg.subject.lower():
                continue

            plain = _plain_body(msg)
            otps = extract_otp_codes(msg.subject, plain)
            links = extract_verification_links(msg.text_body, msg.html_body, scope=scope)
            if not otps and not links and not (to_filter or sender_filter or subj_filter):
                continue
            matches.append({
                "message_id": msg.message_id,
                "date": msg.date_iso,
                "sender": redact_secrets(msg.sender)[:200],
                "recipients": [redact_secrets(r)[:200] for r in msg.recipients[:10]],
                "subject": redact_secrets(msg.subject)[:300],
                "otp_codes": otps,
                "verification_links": links,
                "snippet": redact_secrets(plain)[:MAX_SNIPPET_CHARS],
            })
        return {
            "mailbox": self.config.name,
            "read_only": True,
            "auto_reply_allowed": False,
            "send_requires_operator_approval": True,
            "found": bool(matches and any(
                m["otp_codes"] or m["verification_links"] for m in matches
            )),
            "count": len(matches),
            "matches": matches,
            "_untrusted": True,
        }

    def wait_for_verification(
        self,
        *,
        to_address: str = "",
        sender: str = "",
        subject_contains: str = "",
        since_seconds: float = 900.0,
        timeout_seconds: float = 20.0,
        poll_interval: float = 2.0,
        max_messages: int = 25,
        scope: Any = None,
        folders: Sequence[str] | None = None,
        include_spam: bool = False,
    ) -> dict[str, Any]:
        """Bounded read-only poll until a matching OTP or verification link arrives."""
        bounded_timeout = max(0.0, min(float(timeout_seconds), MAX_WAIT_SECONDS))
        interval = max(0.2, min(float(poll_interval), 10.0))
        deadline = time.monotonic() + bounded_timeout
        last = self.find_verification(
            to_address=to_address,
            sender=sender,
            subject_contains=subject_contains,
            since_seconds=since_seconds,
            max_messages=max_messages,
            scope=scope,
            folders=folders,
            include_spam=include_spam,
        )
        while not last["found"] and time.monotonic() < deadline:
            remaining = deadline - time.monotonic()
            time.sleep(min(interval, max(0.05, remaining)))
            last = self.find_verification(
                to_address=to_address,
                sender=sender,
                subject_contains=subject_contains,
                since_seconds=since_seconds,
                max_messages=max_messages,
                scope=scope,
                folders=folders,
                include_spam=include_spam,
            )
        return last

    def _is_triager_message(
        self, parsed: ParsedEmail, extra_senders: Sequence[str] = (),
    ) -> bool:
        haystack = f"{parsed.sender} {parsed.subject}".lower()
        markers = tuple(self.config.triager_senders) + tuple(
            str(s).strip().lower() for s in extra_senders if str(s).strip()
        )
        if markers:
            return any(marker in haystack for marker in markers)
        return any(marker in haystack for marker in _DEFAULT_TRIAGER_MARKERS)

    def sync_triager_updates(
        self,
        *,
        store: Any = None,
        run_id: str = "",
        senders: Sequence[str] = (),
        max_messages: int = 50,
        seen_message_ids: set[str] | None = None,
    ) -> dict[str, Any]:
        """Monitor triager/program replies, dedup threads per submission, extract status.

        Strictly read-only: never sends or auto-replies.
        """
        known_ids: set[str] = set(seen_message_ids or ())
        if store is not None and hasattr(store, "events_by_type"):
            for event in store.events_by_type("imap.triager_message"):
                payload = event.payload or {}
                if run_id and payload.get("run_id") not in (None, "", run_id):
                    continue
                mid = str(payload.get("message_id") or "")
                if mid:
                    known_ids.add(mid)

        messages = self.fetch_recent(max_messages=max_messages)
        # Process oldest-to-newest so latest thread status reflects chronological order.
        ordered = sorted(messages, key=lambda m: (m.timestamp, _uid_key(m.uid)))
        dedup_in_batch: set[str] = set()
        threads: dict[str, dict[str, Any]] = {}
        new_records: list[dict[str, Any]] = []

        for msg in ordered:
            if msg.message_id in dedup_in_batch:
                continue
            dedup_in_batch.add(msg.message_id)
            if not self._is_triager_message(msg, senders):
                continue

            plain = _plain_body(msg)
            platform = detect_platform(msg.sender, msg.subject, plain)
            submission_id = extract_submission_id(msg.subject, plain)
            tkey = _thread_key(msg, platform, submission_id)
            extracted = extract_triager_status(msg.subject, plain)
            is_new = msg.message_id not in known_ids

            entry = threads.get(tkey)
            if entry is None:
                entry = {
                    "thread_key": tkey,
                    "platform": platform,
                    "submission_id": submission_id,
                    "normalized_subject": redact_secrets(normalize_subject(msg.subject))[:240],
                    "status": extracted["status"],
                    "action_required": extracted["action_required"],
                    "bounty_amount": extracted["bounty_amount"],
                    "message_count": 0,
                    "new_messages": 0,
                    "message_ids": [],
                    "latest_message_id": msg.message_id,
                    "latest_date": msg.date_iso,
                    "latest_sender": redact_secrets(msg.sender)[:200],
                    "latest_subject": redact_secrets(msg.subject)[:300],
                    "summary_snippet": redact_secrets(plain)[:MAX_SNIPPET_CHARS],
                }
                threads[tkey] = entry

            entry["message_count"] += 1
            entry["message_ids"].append(msg.message_id)
            if submission_id and not entry["submission_id"]:
                entry["submission_id"] = submission_id
            entry["latest_message_id"] = msg.message_id
            entry["latest_date"] = msg.date_iso
            entry["latest_sender"] = redact_secrets(msg.sender)[:200]
            entry["latest_subject"] = redact_secrets(msg.subject)[:300]
            entry["summary_snippet"] = redact_secrets(plain)[:MAX_SNIPPET_CHARS]
            # Preserve terminal bounty/resolution signals unless a newer explicit state arrives.
            if extracted["status"] != "replied" or entry["status"] == "replied":
                entry["status"] = extracted["status"]
            entry["action_required"] = entry["status"] == "needs_more_info"
            if extracted["bounty_amount"]:
                entry["bounty_amount"] = extracted["bounty_amount"]

            if is_new:
                entry["new_messages"] += 1
                known_ids.add(msg.message_id)
                record = {
                    "run_id": run_id,
                    "mailbox": self.config.name,
                    "thread_key": tkey,
                    "platform": platform,
                    "submission_id": submission_id,
                    "message_id": msg.message_id,
                    "date": msg.date_iso,
                    "sender": redact_secrets(msg.sender)[:200],
                    "subject": redact_secrets(msg.subject)[:300],
                    "status": extracted["status"],
                    "action_required": extracted["action_required"],
                    "bounty_amount": extracted["bounty_amount"],
                    "read_only": True,
                }
                new_records.append(record)
                if store is not None and hasattr(store, "append"):
                    store.append("imap.triager_message", record)

        thread_list = sorted(
            threads.values(),
            key=lambda item: (item["latest_date"], item["thread_key"]),
            reverse=True,
        )
        return {
            "mailbox": self.config.name,
            "read_only": True,
            "auto_reply_allowed": False,
            "send_requires_operator_approval": True,
            "thread_count": len(thread_list),
            "new_message_count": len(new_records),
            "threads": thread_list,
            "_untrusted": True,
        }
