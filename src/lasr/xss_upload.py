"""Multipart / SVG upload XSS lane for the deterministic XSS scanner.

Standalone module: it imports nothing from ``xss_scan`` at runtime
(only duck-typed ``PostForm`` / ``FetchResult`` shapes), so the
coordinator can import it from ``xss_scan`` without a cycle. Every
side effect is an injected callback, which keeps scope, budget, rate,
identification-header, and identity handling owned by the scanner.

What the lane does, per upload form (multipart enctype plus a file
field): identity A plants a small SVG/HTML file whose script is the
``xss_canary_js`` nonce, the uploaded URL is recovered from the upload
response (Location header, JSON values, HTML links), candidate render
pages (the uploaded file itself, extracted links, the form page, and
coordinator-supplied candidate pages such as a gallery) are fetched as
the viewer identity, and execution is confirmed through the injected
confirmer in the viewer context. A benign SVG upload is the negative
control. Every plant is registered before the POST and cleanup tries
only discoverable delete links/forms whose surrounding HTML names one
of our files; when no delete path exists that is reported, never
guessed. Filenames are restricted to svg/html/txt extensions (double
extension and uppercase variants included); server-code extensions
are refused anywhere in the name, and file size is capped.

Coordinator integration (xss_scan.py / cli.py, not done here):

1. Config: add ``upload: bool = False`` (opt-in, it plants files),
   ``max_upload_plants: int = 20``, ``max_upload_attempts: int = 12``
   to ``XssScanConfig`` and a ``--upload`` CLI flag. Stats keys to add:
   the ``upload_*`` keys in ``UploadXssLane.stats``.
2. Discovery: in ``_collect_post_form`` the multipart branch currently
   bumps ``post_forms_skipped_multipart`` and returns. Instead, when
   ``config.upload`` is on, build the ``PostForm`` the same way as the
   urlencoded path (fields plus field_types, sensitive-form skip) and
   store it in a separate ``self._upload_forms`` dict keyed by
   ``post_form.key``. Keep bumping the skipped counter when the lane
   is off so existing reports stay truthful. Rendered-form discovery
   already carries enctype and field types, so SPA upload forms flow
   through the same branch.
3. Fetcher: ``HttpFetcher`` has no raw-body path today (``post`` is
   urlencoded only). Add ``post_multipart(url, body, content_type,
   identity=None)`` that routes through ``_request`` with a raw body
   and explicit Content-Type, keeping scope checks on redirect hops,
   the identification header, pacing, and the request budget. A 303
   after upload must drop the body and GET the Location, which the
   existing redirect handling already does for POST.
4. Lane wiring, after the stored lane in ``run()``::

       lane = UploadXssLane(
           post_multipart=lambda url, body, ctype, identity:
               self.fetcher.post_multipart(url, body, ctype,
                                           identity=identity),
           fetch_page=lambda url, identity:
               self.fetcher.fetch(url, identity=identity),
           confirm=confirm_as_viewer,
           register_plant=self.plants.append,
           prepare_viewer=lambda url:
               self._browser_set_identity(self.viewer, url),
           url_allowed=lambda url: bool(
               urlsplit(url).hostname
               and self.scope.allows(urlsplit(url).hostname)),
           config=UploadLaneConfig(
               planter=self.planter, viewer=self.viewer,
               candidate_pages=tuple(self.config.seeds),
               max_plants=self.config.max_upload_plants,
               max_attempts_per_form=self.config.max_upload_attempts),
       )
       findings.extend(lane.run(list(self._upload_forms.values())))
       self.stats.update(lane.stats)  # upload_* keys only

   ``confirm_as_viewer(url, nonce, requires_click=False)`` should call
   ``self._confirm(url, nonce, reset_url=url)``; for the xlink
   javascript variant (``requires_click=True``) a real
   ``BrowserConfirmer`` wrapper may pass ``advance_clicks`` so the
   link gets clicked, otherwise that variant simply will not execute
   and is reported as reflected. The lane calls ``prepare_viewer``
   before every confirm, so identity B (or anonymous) is the viewer
   and identity A only ever plants and cleans up.
5. Reporting: findings already carry the scanner shape (type, url,
   page_url, render_url, parameter, location, contexts, status,
   payload, payload_name, nonce, signals, screenshot,
   negative_control, planter/viewer identity, cleanup_status), with
   ``type="upload"`` plus upload-specific keys (uploaded_url,
   filename, declared/served content type, attempts). Update the
   report Limits line, which currently says SVG upload is out of
   scope, and merge lane plants into the existing plants report via
   the registry callback (same dict objects, cleanup_status updated
   in place).
"""
from __future__ import annotations

import inspect
import json
import bisect
import re
import secrets
from dataclasses import dataclass
from datetime import datetime, timezone
from html import unescape
from html.parser import HTMLParser
from typing import Any, Callable, Iterable
from urllib.parse import unquote, urljoin, urlsplit

from .browser import xss_canary_js

MAX_UPLOAD_BYTES = 32_768
ALLOWED_EXTENSIONS = {"svg", "html", "txt"}
ALLOWED_FILE_CONTENT_TYPES = {
    "image/svg+xml", "text/html", "text/plain",
    "application/octet-stream",
}
# Refused anywhere in the filename, not just as the final extension:
# a name like probe.php.svg or probe.svg.php must never be planted.
SERVER_CODE_EXTENSIONS = {
    "php", "phtml", "phar", "jsp", "jspx", "asp", "aspx", "ashx",
    "asmx", "cgi", "pl", "py", "pyc", "rb", "sh", "bash", "exe",
    "dll", "so", "jar", "war", "shtml", "htaccess", "cfm", "erb",
    "ejs", "swf", "xhtml",
}
_SENSITIVE_ACTION_HINTS = (
    "login", "logout", "sign-in", "signin", "delete", "remove",
    "password", "reset", "checkout", "payment", "transfer",
)
_FILENAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]*"
                          r"(?:\.[A-Za-z0-9]+)+$")
_FIELD_NAME_RE = re.compile(r"^[A-Za-z0-9_.\-\[\]]+$")
_BOUNDARY_RE = re.compile(r"^[A-Za-z0-9'()+_,\-./:=? ]{1,70}$")
# Bare paths need at least two segments or a file extension, so
# closing tags in HTML text (</p>, </a>) are not read as URLs.
_BARE_URL_RE = re.compile(
    r"(?:https?://[^\s\"'<>]+"
    r"|/(?:[A-Za-z0-9._~%-]+/)+[A-Za-z0-9._~%-]*"
    r"(?:\?[A-Za-z0-9._~%=&+/-]*)?"
    r"|/[A-Za-z0-9._~%-]+\.[A-Za-z0-9]+"
    r"(?:\?[A-Za-z0-9._~%=&+/-]*)?)")
_DELETE_HINT_RE = re.compile(r"delete|remove", re.IGNORECASE)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _new_nonce() -> str:
    return "lasr" + secrets.token_hex(6)


# --------------------------------------------------------------------------
# Filenames and payloads
# --------------------------------------------------------------------------

def validate_upload_filename(filename: str) -> str:
    """Return ``filename`` if it is a safe svg/html/txt name.

    Only a plain basename with one or two extensions is allowed, the
    final extension must be svg, html, or txt (any case), and no
    extension segment may be a server-code type. Path separators,
    quotes, whitespace, and leading dots are refused.
    """
    name = str(filename or "")
    if not _FILENAME_RE.match(name):
        raise ValueError(f"unsafe upload filename: {name!r}")
    parts = name.split(".")
    extensions = [part.lower() for part in parts[1:]]
    if len(extensions) > 2:
        raise ValueError(f"too many extensions: {name!r}")
    if extensions[-1] not in ALLOWED_EXTENSIONS:
        raise ValueError(f"extension not allowed: {name!r}")
    if any(ext in SERVER_CODE_EXTENSIONS for ext in extensions):
        raise ValueError(f"server-code extension refused: {name!r}")
    if len(extensions) == 2 and extensions[0] not in ALLOWED_EXTENSIONS:
        raise ValueError(f"double extension not allowed: {name!r}")
    return name


def svg_payloads(nonce: str) -> list[dict[str, str]]:
    """SVG content variants embedding the canary nonce.

    Each executes only when the SVG is rendered as a document (direct
    navigation, object/iframe/embed), not as an ``<img>``. The xlink
    variant additionally needs a click.
    """
    js = xss_canary_js(nonce)
    head = ('<svg xmlns="http://www.w3.org/2000/svg" '
            'xmlns:xlink="http://www.w3.org/1999/xlink" '
            'width="120" height="40">')
    return [
        {"name": "svg-script", "technique": "script-element",
         "body": f"{head}<script>{js}</script>"
                 f"<text x=\"4\" y=\"20\">{nonce}</text></svg>"},
        {"name": "svg-onload", "technique": "onload-attribute",
         "body": f'<svg xmlns="http://www.w3.org/2000/svg" '
                 f'width="120" height="40" onload="{js}">'
                 f"<text x=\"4\" y=\"20\">{nonce}</text></svg>"},
        {"name": "svg-animate-onbegin", "technique": "animate-onbegin",
         "body": f"{head}<circle cx=\"20\" cy=\"20\" r=\"10\">"
                 f"<animate attributeName=\"r\" from=\"10\" to=\"12\" "
                 f"dur=\"1s\" onbegin=\"{js}\"/></circle>"
                 f"<text x=\"40\" y=\"20\">{nonce}</text></svg>"},
        {"name": "svg-foreignobject", "technique": "foreignObject-html",
         "body": f"{head}<foreignObject width=\"120\" height=\"40\">"
                 f"<body xmlns=\"http://www.w3.org/1999/xhtml\">"
                 f"<img src=\"x\" onerror=\"{js}\"/>"
                 f"</body></foreignObject></svg>"},
        {"name": "svg-a-xlink", "technique": "a-xlink-javascript",
         "body": f"{head}<a xlink:href=\"javascript:{js}\" "
                 f"href=\"javascript:{js}\">"
                 f"<text x=\"4\" y=\"20\">lasr {nonce}</text></a></svg>"},
    ]


def html_payload(nonce: str) -> dict[str, str]:
    """HTML file variant: script element with the canary nonce."""
    js = xss_canary_js(nonce)
    return {"name": "html-script", "technique": "script-element",
            "body": f"<!doctype html><html><head><title>{nonce}</title>"
                    f"</head><body><script>{js}</script>"
                    f"<p>{nonce}</p></body></html>"}


def benign_svg(marker: str) -> str:
    """Benign SVG negative control: marker text, no script or events."""
    if not re.match(r"^[A-Za-z0-9_-]{4,64}$", marker or ""):
        raise ValueError("benign marker must be a plain token")
    return ('<svg xmlns="http://www.w3.org/2000/svg" '
            'width="120" height="40">'
            '<rect width="120" height="40" fill="#cccccc"/>'
            f'<text x="4" y="20">{marker}</text></svg>')


@dataclass
class UploadVariant:
    name: str
    technique: str
    filename: str
    content_type: str
    body: bytes
    nonce: str
    kind: str  # svg | html
    requires_click: bool = False


def upload_attempts(
        nonce_factory: Callable[[], str] = _new_nonce,
        *, include_html: bool = True) -> list[UploadVariant]:
    """Ordered attempt ladder, fresh nonce and filename per attempt.

    Content variants first (canonical name and declared type), then
    filename and declared content-type differentials for servers that
    filter on one axis but serve inline on another. Every filename
    passes ``validate_upload_filename`` and every body is far under
    ``MAX_UPLOAD_BYTES``.
    """
    plan: list[tuple[str, str, str]] = [
        # (payload name, filename suffix, declared content type)
        ("svg-script", ".svg", "image/svg+xml"),
        ("svg-onload", ".svg", "image/svg+xml"),
        ("svg-animate-onbegin", ".svg", "image/svg+xml"),
        ("svg-foreignobject", ".svg", "image/svg+xml"),
        ("svg-a-xlink", ".svg", "image/svg+xml"),
    ]
    if include_html:
        plan.append(("html-script", ".html", "text/html"))
    plan.extend([
        ("svg-script", ".SVG", "image/svg+xml"),
        ("svg-script", ".svg.txt", "image/svg+xml"),
        ("svg-script", ".txt", "image/svg+xml"),
        ("svg-script", ".svg", "text/html"),
        ("svg-script", ".svg", "application/octet-stream"),
    ])
    if include_html:
        plan.append(("html-script", ".svg", "text/html"))

    variants: list[UploadVariant] = []
    for payload_name, suffix, content_type in plan:
        nonce = nonce_factory()
        if payload_name == "html-script":
            entry = html_payload(nonce)
            kind = "html"
        else:
            entry = next(e for e in svg_payloads(nonce)
                         if e["name"] == payload_name)
            kind = "svg"
        filename = validate_upload_filename(f"{nonce}{suffix}")
        body = entry["body"].encode("utf-8")
        if len(body) > MAX_UPLOAD_BYTES:  # defensive, never expected
            raise ValueError("upload payload exceeds size cap")
        name = payload_name
        canonical = (suffix, content_type) in (
            (".svg", "image/svg+xml"), (".html", "text/html"))
        if not canonical:
            name = (f"{payload_name}{suffix}"
                    f"-{content_type.split('/')[-1]}")
        variants.append(UploadVariant(
            name=name, technique=entry["technique"], filename=filename,
            content_type=content_type, body=body, nonce=nonce, kind=kind,
            requires_click=(payload_name == "svg-a-xlink")))
    return variants


# --------------------------------------------------------------------------
# Multipart body builder
# --------------------------------------------------------------------------

def build_multipart(
        fields: list[tuple[str, str]],
        file_field: str | None = None,
        filename: str | None = None,
        content_type: str | None = None,
        file_bytes: bytes = b"",
        *, boundary: str | None = None,
        max_file_bytes: int = MAX_UPLOAD_BYTES) -> tuple[bytes, str]:
    """Build a multipart/form-data body and its Content-Type header.

    ``fields`` are plain form fields in order; the optional file part
    comes last. Filename and declared content type are validated
    against the svg/html/txt allowlists and the size cap, so this
    builder cannot be used to plant a server-code file even if a
    caller passes one.
    """
    if boundary is None:
        boundary = "----lasr" + secrets.token_hex(12)
    if not _BOUNDARY_RE.match(boundary) or boundary.endswith(" "):
        raise ValueError("invalid multipart boundary")
    if file_field is not None:
        if not _FIELD_NAME_RE.match(file_field):
            raise ValueError(f"unsafe file field name: {file_field!r}")
        validate_upload_filename(filename or "")
        if content_type not in ALLOWED_FILE_CONTENT_TYPES:
            raise ValueError(
                f"file content type not allowed: {content_type!r}")
        if len(file_bytes) > max_file_bytes:
            raise ValueError(
                f"file part {len(file_bytes)} bytes exceeds cap "
                f"{max_file_bytes}")
        if boundary.encode() in file_bytes:
            raise ValueError("boundary occurs in file part")
    chunks: list[bytes] = []
    for name, value in fields:
        if not _FIELD_NAME_RE.match(str(name)):
            raise ValueError(f"unsafe field name: {name!r}")
        chunks.append(
            f"--{boundary}\r\n"
            f'Content-Disposition: form-data; name="{name}"\r\n\r\n'
            f"{value}\r\n".encode("utf-8"))
    if file_field is not None:
        chunks.append(
            f"--{boundary}\r\n"
            f'Content-Disposition: form-data; name="{file_field}"; '
            f'filename="{filename}"\r\n'
            f"Content-Type: {content_type}\r\n\r\n".encode("utf-8"))
        chunks.append(bytes(file_bytes))
        chunks.append(b"\r\n")
    chunks.append(f"--{boundary}--\r\n".encode("utf-8"))
    return b"".join(chunks), f"multipart/form-data; boundary={boundary}"


# --------------------------------------------------------------------------
# Upload form discovery
# --------------------------------------------------------------------------

@dataclass
class UploadForm:
    page_url: str
    action: str
    file_field: str
    fields: list[tuple[str, str, str]]  # PostForm triples, file included
    enctype: str = "multipart/form-data"
    source: str = "static"
    form: Any = None  # the originating PostForm-like object

    @property
    def key(self) -> tuple[str, str, str]:
        return (self.page_url, self.action, self.file_field)


def discover_upload_forms(forms: Iterable[Any]) -> list[UploadForm]:
    """Upload forms from PostForm-like objects.

    A form qualifies when its enctype is multipart and it has at
    least one file field; one UploadForm is returned per file field.
    Forms with a password field or a sensitive action (login, delete,
    payment, and friends) are skipped, mirroring the scanner's POST
    form policy.
    """
    found: dict[tuple[str, str, str], UploadForm] = {}
    for form in forms:
        enctype = str(getattr(form, "enctype", "") or "").lower()
        if "multipart" not in enctype:
            continue
        fields = [(str(name), str(value), str(ftype).lower())
                  for name, value, ftype in getattr(form, "fields", [])]
        if any(ftype == "password" for _n, _v, ftype in fields):
            continue
        action = str(getattr(form, "action", "") or "")
        action_path = urlsplit(action).path.lower()
        if any(hint in action_path for hint in _SENSITIVE_ACTION_HINTS):
            continue
        for name, _value, ftype in fields:
            if ftype != "file":
                continue
            upload_form = UploadForm(
                page_url=str(getattr(form, "page_url", "") or ""),
                action=action, file_field=name, fields=fields,
                enctype=enctype,
                source=str(getattr(form, "source", "static")),
                form=form)
            found.setdefault(upload_form.key, upload_form)
    return list(found.values())


def build_upload_fields(form: UploadForm) -> list[tuple[str, str]]:
    """Non-file fields for the multipart body.

    Hidden/CSRF values are preserved as discovered; empty text-like
    siblings get benign filler so required-field validation does not
    reject the upload before the file is stored. Other file fields
    and submit/button/reset/image controls are omitted.
    """
    out: list[tuple[str, str]] = []
    for name, value, ftype in form.fields:
        if ftype in ("file", "submit", "button", "reset", "image"):
            continue
        if value:
            out.append((name, value))
        elif ftype == "email" or "email" in name.lower():
            out.append((name, "lasr-test@example.com"))
        elif ftype in ("text", "search", "url", "tel", "textarea", ""):
            out.append((name, "lasrtest"))
        else:
            out.append((name, value))
    return out


# --------------------------------------------------------------------------
# Uploaded URL extraction and delete discovery
# --------------------------------------------------------------------------

class _LinkParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.refs: list[str] = []

    def handle_starttag(self, tag, attrs):
        attr = dict(attrs)
        for key in ("href", "src", "data", "action"):
            if attr.get(key):
                self.refs.append(attr[key])


def _json_strings(value: Any, out: list[str]) -> None:
    if isinstance(value, str):
        out.append(value)
    elif isinstance(value, dict):
        for item in value.values():
            _json_strings(item, out)
    elif isinstance(value, list):
        for item in value:
            _json_strings(item, out)


def _url_score(url: str, filename: str, nonce: str) -> int:
    path = unquote(urlsplit(url).path).lower()
    stem = filename.rsplit(".", 1)[0].lower()
    score = 0
    if nonce and nonce.lower() in url.lower():
        score += 50
    if stem and stem in path:
        score += 40
    if filename.lower() in path:
        score += 30
    if path.endswith((".svg", ".html", ".htm", ".txt")):
        score += 20
    if any(hint in path for hint in
           ("upload", "file", "media", "avatar", "attachment",
            "image", "photo", "gallery")):
        score += 10
    if _DELETE_HINT_RE.search(path):
        score -= 100
    return score


def extract_uploaded_urls(response: Any, *, filename: str = "",
                          nonce: str = "",
                          url_allowed: Callable[[str], bool] | None = None
                          ) -> list[str]:
    """Ranked candidate URLs from an upload response.

    Sources: Location header, JSON string values, HTML href/src/data
    attributes, and bare URLs or paths in the body. Only http(s) URLs
    passing ``url_allowed`` (default: same host as the response final
    URL) are returned, best match first. Delete/remove links are
    pushed to the bottom; the lane never treats them as the upload.
    """
    body = str(getattr(response, "body", "") or "")
    base = str(getattr(response, "final_url", "")
               or getattr(response, "url", "") or "")
    headers = getattr(response, "headers", None) or {}
    raw_refs: list[str] = []
    location = headers.get("location") or headers.get("Location")
    if location:
        raw_refs.append(str(location))
    try:
        parsed = json.loads(body)
    except (ValueError, TypeError):
        parsed = None
    if parsed is not None:
        _json_strings(parsed, raw_refs)
    parser = _LinkParser()
    try:
        parser.feed(body)
        raw_refs.extend(parser.refs)
    except Exception:
        pass
    raw_refs.extend(match.group(0) for match in _BARE_URL_RE.finditer(
        unescape(body).replace("\\/", "/")))

    base_host = urlsplit(base).hostname
    seen: dict[str, int] = {}
    for ref in raw_refs:
        ref = unescape(str(ref)).strip().strip("\"'")
        if not ref or ref.startswith(("#", "javascript:", "data:",
                                      "mailto:", "blob:")):
            continue
        # JSON values are often bare filenames or relative paths.
        if "://" not in ref and not ref.startswith("/"):
            if "/" not in ref and "." not in ref:
                continue
            ref = urljoin(base.rstrip("/") + "/", ref) \
                if ref.lower().endswith((".svg", ".html", ".txt")) \
                else urljoin(base, ref)
        else:
            ref = urljoin(base, ref)
        parts = urlsplit(ref)
        if parts.scheme not in ("http", "https") or not parts.hostname:
            continue
        if url_allowed is not None:
            if not url_allowed(ref):
                continue
        elif base_host and parts.hostname != base_host:
            continue
        clean = ref.split("#", 1)[0]
        seen[clean] = max(seen.get(clean, -10**9),
                          _url_score(clean, filename, nonce))
    return [url for url, _score in sorted(
        seen.items(), key=lambda item: -item[1])]


def _iter_form_spans(body: str):
    """Yield (start, end, attrs, inner) for <form ...>...</form> spans.
    Linear scan instead of the quadratic <form...>(.*?)</form> regex."""
    lowered = body.lower()
    length = len(body)
    closes = [m.start() for m in re.finditer(r"</form>", lowered)]
    if not closes:
        return
    pos = 0
    while pos < length:
        start = lowered.find("<form", pos)
        if start == -1:
            return
        after = start + 5
        if after < length and (lowered[after].isalnum() or lowered[after] == "_"):
            pos = after
            continue
        tag_end = lowered.find(">", after)
        if tag_end == -1:
            return
        close_index = bisect.bisect_right(closes, tag_end)
        if close_index >= len(closes):
            pos = tag_end + 1
            continue
        close = closes[close_index]
        end = close + len("</form>")
        yield start, end, body[after:tag_end], body[tag_end + 1:close]
        pos = end


def find_delete_actions(body: str, base_url: str,
                        tokens: list[str]) -> list[dict[str, Any]]:
    """Discoverable delete link/form whose HTML names one of our files.

    A candidate counts only when a plant token (nonce, filename, or
    uploaded basename) appears near it, so unrelated delete actions
    are never triggered. Returns dicts with method, url, and fields.
    """
    actions: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()

    def token_near(start: int, end: int) -> bool:
        window = body[max(0, start - 800):end + 300]
        return any(token and token in window for token in tokens)

    token_positions: list[int] = []
    for token in tokens:
        if not token:
            continue
        at = body.find(token)
        while at != -1:
            token_positions.append(at)
            at = body.find(token, at + 1)
    token_positions.sort()

    def rank(start: int, exact_text: str) -> tuple[int, int]:
        # A neighbouring item's delete link can sit inside the token
        # window on a gallery page. Prefer actions naming our file
        # in the URL or fields, then the nearest token occurrence.
        exact = any(token and token in exact_text for token in tokens)
        distance = 10**9
        if token_positions:
            position = bisect.bisect_left(token_positions, start)
            for candidate in (position - 1, position):
                if 0 <= candidate < len(token_positions):
                    distance = min(distance,
                                   abs(token_positions[candidate] - start))
        return (0 if exact else 1, distance)

    for match in re.finditer(
            r'href=["\']([^"\']*(?:delete|remove)[^"\']*)["\']',
            body, re.IGNORECASE):
        if not token_near(match.start(), match.end()):
            continue
        url = urljoin(base_url, unescape(match.group(1)))
        if ("GET", url) not in seen:
            seen.add(("GET", url))
            actions.append({"method": "GET", "url": url, "fields": [],
                            "_rank": rank(match.start(),
                                          unescape(match.group(1)))})
    for form_start, form_end, attrs, inner in _iter_form_spans(body):
        action_match = re.search(r'action=["\']([^"\']*)["\']', attrs,
                                 re.IGNORECASE)
        action = action_match.group(1) if action_match else ""
        if not _DELETE_HINT_RE.search(action + " " + inner[:200]):
            continue
        if not token_near(form_start, form_end):
            continue
        method_match = re.search(r'method=["\']([^"\']*)["\']', attrs,
                                 re.IGNORECASE)
        method = (method_match.group(1).upper()
                  if method_match else "GET")
        fields = []
        for input_match in re.finditer(
                r"<input\b([^>]*)>", inner, re.IGNORECASE):
            input_attrs = input_match.group(1)
            name_match = re.search(r'name=["\']([^"\']+)["\']',
                                   input_attrs, re.IGNORECASE)
            if not name_match:
                continue
            value_match = re.search(r'value=["\']([^"\']*)["\']',
                                    input_attrs, re.IGNORECASE)
            fields.append((name_match.group(1),
                           unescape(value_match.group(1))
                           if value_match else ""))
        url = urljoin(base_url, unescape(action) or base_url)
        if (method, url) not in seen:
            seen.add((method, url))
            actions.append({
                "method": method, "url": url, "fields": fields,
                "_rank": rank(form_start, action + " " + " ".join(
                    value for _name, value in fields))})
    actions.sort(key=lambda action: action.pop("_rank"))
    return actions


# --------------------------------------------------------------------------
# Lane runner
# --------------------------------------------------------------------------

@dataclass
class UploadLaneConfig:
    planter: str | None = "A"
    viewer: str | None = "B"
    candidate_pages: tuple[str, ...] = ()
    max_attempts_per_form: int = 12
    max_plants: int = 20
    max_render_candidates: int = 8
    include_html: bool = True
    cleanup: bool = True

    def __post_init__(self) -> None:
        self.max_attempts_per_form = max(
            0, int(self.max_attempts_per_form))
        self.max_plants = max(0, int(self.max_plants))
        self.max_render_candidates = max(
            1, int(self.max_render_candidates))


# Callback shapes (all injected; see module docstring for wiring):
#   post_multipart(url, body_bytes, content_type, identity) -> response
#   fetch_page(url, identity) -> response
#   confirm(url, nonce[, requires_click=bool]) -> verdict dict
#   register_plant(plant_dict) -> None (same dict, updated in place)
#   prepare_viewer(url) -> None (switch browser to viewer identity)
#   submit_form(url, fields, identity) -> response (delete forms;
#       optional, multipart fields-only fallback otherwise)
#   url_allowed(url) -> bool (scope check; default same-host as form)
# Responses are duck-typed FetchResult: status, body, final_url,
# content_type, headers (lowercase keys).
PostMultipart = Callable[[str, bytes, str, Any], Any]
FetchPage = Callable[[str, Any], Any]
Confirm = Callable[..., dict[str, Any]]


class UploadXssLane:
    """Plant SVG/HTML uploads as A, confirm execution as the viewer."""

    def __init__(self, *, post_multipart: PostMultipart,
                 fetch_page: FetchPage | None = None,
                 confirm: Confirm | None = None,
                 register_plant: Callable[[dict[str, Any]], None]
                 | None = None,
                 prepare_viewer: Callable[[str], None] | None = None,
                 submit_form: Callable[..., Any] | None = None,
                 url_allowed: Callable[[str], bool] | None = None,
                 nonce_factory: Callable[[], str] = _new_nonce,
                 config: UploadLaneConfig | None = None):
        self.post_multipart = post_multipart
        self.fetch_page = fetch_page
        self.confirm = confirm
        self.register_plant = register_plant
        self.prepare_viewer = prepare_viewer
        self.submit_form = submit_form
        self.url_allowed = url_allowed
        self.nonce_factory = nonce_factory
        self.config = config or UploadLaneConfig()
        self.plants: list[dict[str, Any]] = []
        self.stats: dict[str, Any] = {
            "upload_forms": 0, "upload_attempts": 0,
            "upload_accepted": 0, "upload_rejected": 0,
            "upload_unlocated": 0, "upload_rendered": 0,
            "upload_confirmed": 0, "upload_plants": 0,
            "upload_browser_confirms": 0,
            "upload_cleanup_cleaned": 0,
            "upload_cleanup_no_delete_path": 0,
            "upload_cleanup_not_cleaned": 0,
            "upload_fetch_errors": 0, "upload_budget_exhausted": False,
        }

    # -- helpers --------------------------------------------------------
    def _label(self, identity: str | None) -> str:
        return identity if identity else "anonymous"

    def _allowed(self, url: str, form: UploadForm) -> bool:
        if self.url_allowed is not None:
            return bool(self.url_allowed(url))
        host = urlsplit(url).hostname
        form_host = urlsplit(form.action).hostname
        return bool(host) and host == form_host

    def _register(self, plant: dict[str, Any]) -> dict[str, Any]:
        self.plants.append(plant)
        self.stats["upload_plants"] += 1
        if self.register_plant is not None:
            self.register_plant(plant)
        return plant

    def _call_confirm(self, url: str, nonce: str,
                      requires_click: bool = False) -> dict[str, Any]:
        assert self.confirm is not None
        self.stats["upload_browser_confirms"] += 1
        if self.prepare_viewer is not None:
            self.prepare_viewer(url)
        params: Any
        try:
            params = inspect.signature(self.confirm).parameters
        except (TypeError, ValueError):
            params = {}
        if "requires_click" in params or any(
                p.kind is inspect.Parameter.VAR_KEYWORD
                for p in params.values()):
            return self.confirm(url, nonce,
                                requires_click=requires_click) or {}
        return self.confirm(url, nonce) or {}

    def _fetch(self, url: str, identity: str | None) -> Any | None:
        if self.fetch_page is None:
            return None
        try:
            return self.fetch_page(url, identity)
        except Exception as exc:
            if type(exc).__name__ == "BudgetExhausted":
                self.stats["upload_budget_exhausted"] = True
            self.stats["upload_fetch_errors"] += 1
            return None

    # -- planting -------------------------------------------------------
    def _plant_file(self, form: UploadForm, *, filename: str,
                    content_type: str, body: bytes, token: str,
                    kind: str) -> tuple[dict[str, Any], Any | None]:
        plant = self._register({
            "kind": kind, "token": token, "nonce": token,
            "endpoint": form.action, "page_url": form.page_url,
            "field": form.file_field, "filename": filename,
            "content_type": content_type, "uploaded_url": None,
            "render_url": None, "status_code": None,
            "planter_identity": self._label(self.config.planter),
            "cleanup_status": "pending", "timestamp": _now(),
        })
        payload, header = build_multipart(
            build_upload_fields(form), form.file_field, filename,
            content_type, body)
        try:
            response = self.post_multipart(
                form.action, payload, header, self.config.planter)
        except Exception as exc:
            if type(exc).__name__ == "BudgetExhausted":
                self.stats["upload_budget_exhausted"] = True
            self.stats["upload_fetch_errors"] += 1
            plant["cleanup_status"] = "not_planted"
            plant["error"] = f"{type(exc).__name__}: {exc}"
            return plant, None
        plant["status_code"] = getattr(response, "status", None)
        return plant, response

    def _render_candidates(self, form: UploadForm,
                           extracted: list[str],
                           response: Any) -> list[str]:
        candidates: list[str] = []

        def add(url: str | None) -> None:
            if url and url not in candidates \
                    and self._allowed(url, form) \
                    and not _DELETE_HINT_RE.search(
                        urlsplit(url).path):
                candidates.append(url)

        for url in extracted:
            add(url)
        final_url = str(getattr(response, "final_url", "") or "")
        if final_url and final_url != form.action:
            add(final_url)
        for url in self.config.candidate_pages:
            add(url)
        add(form.page_url)
        return candidates[:self.config.max_render_candidates]

    @staticmethod
    def _uploaded_url(extracted: list[str],
                      filename: str) -> str | None:
        stem = filename.rsplit(".", 1)[0].lower()
        for url in extracted:
            path = unquote(urlsplit(url).path).lower()
            if stem in path or path.endswith(
                    (".svg", ".html", ".htm", ".txt")):
                return url
        return None

    # -- cleanup --------------------------------------------------------
    def _cleanup_plant(self, form: UploadForm,
                       plant: dict[str, Any],
                       hint_pages: list[str]) -> str:
        if plant["cleanup_status"] in ("cleaned", "not_planted",
                                       "not_present"):
            return plant["cleanup_status"]
        tokens = [str(plant.get("token") or ""),
                  str(plant.get("filename") or "")]
        uploaded_url = plant.get("uploaded_url")
        if uploaded_url:
            tokens.append(unquote(urlsplit(uploaded_url).path)
                          .rsplit("/", 1)[-1])
        pages: list[str] = []
        for url in [*hint_pages, plant.get("render_url"),
                    form.page_url, *self.config.candidate_pages]:
            if url and url not in pages and self._allowed(url, form):
                pages.append(url)
        attempted = False
        if self.config.cleanup:
            for page_url in pages[:5]:
                page = self._fetch(page_url, self.config.planter)
                if page is None:
                    continue
                body = str(getattr(page, "body", "") or "")
                base = str(getattr(page, "final_url", "") or page_url)
                for action in find_delete_actions(body, base, tokens):
                    if not self._allowed(action["url"], form):
                        continue
                    try:
                        if action["method"] == "POST":
                            if self.submit_form is not None:
                                self.submit_form(
                                    action["url"], action["fields"],
                                    self.config.planter)
                            else:
                                payload, header = build_multipart(
                                    action["fields"])
                                self.post_multipart(
                                    action["url"], payload, header,
                                    self.config.planter)
                        else:
                            self._fetch(action["url"],
                                        self.config.planter)
                        attempted = True
                    except Exception as exc:
                        if type(exc).__name__ == "BudgetExhausted":
                            self.stats["upload_budget_exhausted"] = True
                        self.stats["upload_fetch_errors"] += 1
                    break
                if attempted:
                    break
        # Verify: uploaded file gone, or token absent from render page.
        status = "no_delete_path" if not attempted else "not_cleaned"
        verify_url = uploaded_url or plant.get("render_url") \
            or form.page_url
        if verify_url and self.fetch_page is not None:
            check = self._fetch(verify_url, self.config.viewer)
            if check is not None:
                body = str(getattr(check, "body", "") or "")
                gone = getattr(check, "status", 0) in (404, 410) \
                    or str(plant.get("token") or "") not in body
                if gone:
                    status = "cleaned" if attempted else "not_present"
        plant["cleanup_status"] = status
        return status

    def _cleanup_all(self, form: UploadForm,
                     hint_pages: list[str]) -> str:
        statuses = []
        for plant in self.plants:
            if plant["endpoint"] != form.action \
                    or plant["field"] != form.file_field:
                continue
            if plant["cleanup_status"] in (
                    "pending", "no_delete_path", "not_cleaned"):
                statuses.append(
                    self._cleanup_plant(form, plant, hint_pages))
            else:
                statuses.append(plant["cleanup_status"])
        for status in statuses:
            key = {"cleaned": "upload_cleanup_cleaned",
                   "not_present": "upload_cleanup_cleaned",
                   "no_delete_path":
                       "upload_cleanup_no_delete_path"}.get(
                           status, "upload_cleanup_not_cleaned")
            if status != "not_planted":
                self.stats[key] += 1
        if not statuses or all(
                s in ("cleaned", "not_present", "not_planted")
                for s in statuses):
            return "cleaned" if statuses else "no_plants"
        for preferred in ("not_cleaned", "no_delete_path"):
            if preferred in statuses:
                return preferred
        return statuses[0]

    # -- main lane ------------------------------------------------------
    def run(self, forms: Iterable[Any]) -> list[dict[str, Any]]:
        findings: list[dict[str, Any]] = []
        upload_forms = discover_upload_forms(forms)
        self.stats["upload_forms"] = len(upload_forms)
        for form in upload_forms:
            if self.stats["upload_budget_exhausted"]:
                break
            finding = self.test_upload_form(form)
            if finding is not None:
                findings.append(finding)
        return findings

    def test_upload_form(self, form: UploadForm) -> dict[str, Any] | None:
        attempts: list[dict[str, Any]] = []
        best_reflected: dict[str, Any] | None = None
        hint_pages: list[str] = []
        variants = upload_attempts(
            self.nonce_factory,
            include_html=self.config.include_html)
        for variant in variants[:self.config.max_attempts_per_form]:
            if len(self.plants) >= self.config.max_plants \
                    or self.stats["upload_budget_exhausted"]:
                break
            self.stats["upload_attempts"] += 1
            plant, response = self._plant_file(
                form, filename=variant.filename,
                content_type=variant.content_type, body=variant.body,
                token=variant.nonce, kind="upload-payload")
            attempt: dict[str, Any] = {
                "name": variant.name, "filename": variant.filename,
                "content_type": variant.content_type,
                "nonce": variant.nonce,
                "status_code": plant["status_code"],
                "uploaded_url": None, "rendered": False,
                "executed": False, "error": plant.get("error"),
            }
            attempts.append(attempt)
            if response is None:
                continue
            status = int(getattr(response, "status", 0) or 0)
            if status >= 400:
                self.stats["upload_rejected"] += 1
                plant["cleanup_status"] = "not_present"
                continue
            self.stats["upload_accepted"] += 1
            extracted = extract_uploaded_urls(
                response, filename=variant.filename,
                nonce=variant.nonce,
                url_allowed=lambda url: self._allowed(url, form))
            uploaded_url = self._uploaded_url(extracted,
                                              variant.filename)
            plant["uploaded_url"] = uploaded_url
            attempt["uploaded_url"] = uploaded_url
            candidates = self._render_candidates(form, extracted,
                                                 response)
            for url in candidates:
                if url not in hint_pages:
                    hint_pages.append(url)

            # Fetch candidates as the viewer: locate the nonce, record
            # how the uploaded file is served, and pick confirm targets.
            nonce_pages: list[str] = []
            served_type = None
            served_disposition = None
            if self.fetch_page is not None:
                for url in candidates:
                    page = self._fetch(url, self.config.viewer)
                    if page is None:
                        continue
                    body = str(getattr(page, "body", "") or "")
                    if url == uploaded_url:
                        served_type = getattr(page, "content_type", None)
                        headers = getattr(page, "headers", None) or {}
                        served_disposition = headers.get(
                            "content-disposition")
                    if variant.nonce in body \
                            or variant.filename in body:
                        nonce_pages.append(url)
            rendered = bool(nonce_pages)
            attempt["rendered"] = rendered
            if rendered:
                self.stats["upload_rendered"] += 1
                plant["render_url"] = nonce_pages[0]
            elif uploaded_url is None:
                self.stats["upload_unlocated"] += 1

            confirm_targets: list[str] = []
            if uploaded_url:
                confirm_targets.append(uploaded_url)
            for url in nonce_pages:
                if url not in confirm_targets:
                    confirm_targets.append(url)
            if self.fetch_page is None:
                for url in candidates:
                    if url not in confirm_targets:
                        confirm_targets.append(url)

            verdict: dict[str, Any] = {}
            render_url = None
            if self.confirm is not None:
                for target in confirm_targets:
                    verdict = self._call_confirm(
                        target, variant.nonce,
                        requires_click=variant.requires_click)
                    if verdict.get("executed"):
                        render_url = target
                        break
                    if verdict.get("error"):
                        attempt["error"] = verdict["error"]
            executed = bool(verdict.get("executed"))
            attempt["executed"] = executed

            if rendered or uploaded_url:
                finding: dict[str, Any] = {
                    "type": "upload", "url": form.action,
                    "page_url": form.page_url,
                    "render_url": render_url
                    or (nonce_pages[0] if nonce_pages
                        else uploaded_url),
                    "parameter": form.file_field,
                    "location": "upload",
                    "contexts": [variant.kind], "chars": {},
                    "occurrences": 1,
                    "status": "reflected",
                    "payload": variant.body.decode("utf-8",
                                                   "replace"),
                    "payload_name": variant.name,
                    "technique": variant.technique,
                    "requires_click": variant.requires_click,
                    "nonce": variant.nonce,
                    "signals": verdict.get("signals") if executed
                    else None,
                    "screenshot": verdict.get("screenshot")
                    if executed else None,
                    "evidence_sha256": verdict.get("evidence_sha256")
                    if executed else None,
                    "negative_control": None,
                    "planter_identity": self._label(
                        self.config.planter),
                    "viewer_identity": self._label(self.config.viewer),
                    "marker": variant.nonce,
                    "uploaded_url": uploaded_url,
                    "filename": variant.filename,
                    "declared_content_type": variant.content_type,
                    "served_content_type": served_type,
                    "content_disposition": served_disposition,
                    "upload_status_code": status,
                    "attempts": attempts,
                    "timestamp": _now(),
                }
                if executed:
                    finding["status"] = "confirmed"
                    finding["negative_control"] = \
                        self._negative_control(form, finding,
                                               hint_pages)
                    control = finding["negative_control"] or {}
                    if control.get("executed"):
                        finding["status"] = "suspect"
                    else:
                        self.stats["upload_confirmed"] += 1
                    finding["cleanup_status"] = self._cleanup_all(
                        form, hint_pages)
                    return finding
                if best_reflected is None:
                    best_reflected = finding
                if self.confirm is None:
                    # Without a browser, more plants prove nothing.
                    break
            # Failed attempt: clean this plant up before planting the
            # next variant so render pages do not accumulate payloads.
            if self.config.cleanup \
                    and plant["cleanup_status"] == "pending":
                self._cleanup_plant(form, plant, hint_pages)
        cleanup_status = self._cleanup_all(form, hint_pages)
        if best_reflected is not None:
            best_reflected["attempts"] = attempts
            best_reflected["cleanup_status"] = cleanup_status
        return best_reflected

    def _negative_control(self, form: UploadForm,
                          finding: dict[str, Any],
                          hint_pages: list[str]) -> dict[str, Any]:
        """Benign SVG upload must not execute a fresh control nonce."""
        marker = "lasrbenign" + secrets.token_hex(4)
        control_nonce = self.nonce_factory()
        result: dict[str, Any] = {
            "executed": None, "nonce": control_nonce,
            "method": "benign-svg-upload", "marker": marker,
            "uploaded_url": None,
        }
        if self.confirm is None:
            return result
        benign_url = None
        if len(self.plants) < self.config.max_plants:
            plant, response = self._plant_file(
                form, filename=f"{marker}.svg",
                content_type="image/svg+xml",
                body=benign_svg(marker).encode("utf-8"),
                token=marker, kind="upload-benign")
            if response is not None and int(
                    getattr(response, "status", 0) or 0) < 400:
                extracted = extract_uploaded_urls(
                    response, filename=plant["filename"], nonce=marker,
                    url_allowed=lambda url: self._allowed(url, form))
                benign_url = self._uploaded_url(extracted,
                                                plant["filename"])
                plant["uploaded_url"] = benign_url
                result["uploaded_url"] = benign_url
                for url in extracted:
                    if url not in hint_pages:
                        hint_pages.append(url)
        target = benign_url or finding.get("render_url") \
            or finding.get("uploaded_url")
        if not target:
            result["method"] = "unavailable"
            return result
        if benign_url is None:
            result["method"] = "control-nonce-on-render-url"
        verdict = self._call_confirm(target, control_nonce)
        result["executed"] = bool(verdict.get("executed"))
        if verdict.get("error"):
            result["error"] = verdict["error"]
        return result


__all__ = [
    "ALLOWED_EXTENSIONS", "ALLOWED_FILE_CONTENT_TYPES",
    "MAX_UPLOAD_BYTES", "SERVER_CODE_EXTENSIONS", "UploadForm",
    "UploadLaneConfig", "UploadVariant", "UploadXssLane",
    "benign_svg", "build_multipart", "build_upload_fields",
    "discover_upload_forms", "extract_uploaded_urls",
    "find_delete_actions", "html_payload", "svg_payloads",
    "upload_attempts", "validate_upload_filename",
]
