"""Pure-stdlib static JavaScript & HTML code-hygiene analyzer for LASR.

Inspects raw JavaScript, TypeScript, JSX/TSX, or HTML (extracting inline
``<script>`` blocks with preserved 1-based source line numbers) without any
third-party dependencies. Remote URL analysis routes strictly through LASR's
``perform_observation`` pipeline, inheriting frozen scope, strict port pinning,
``NetworkGuard`` DNS pinning, bounded reads, and secret redaction.

Detects five client-side security hygiene patterns:
1. ``dynamic_fetch_path_template`` — variable interpolation into URL path
   segments inside ``fetch(...)``, ``axios.<method>(...)``, or ``.open(...)``.
2. ``postmessage_missing_origin_check`` — ``message`` event handlers without
   origin validation in the handler body.
3. ``postmessage_weak_origin_check`` — ``message`` event handlers using weak
   substring/prefix/suffix checks on ``origin`` (``.includes(``, ``.indexOf(``,
   ``.startsWith(``, ``.endsWith(``, ``.search(``).
4. ``unsafe_dom_sink`` — assignments/calls to ``innerHTML``, ``outerHTML``,
   ``insertAdjacentHTML``, ``document.write``, ``dangerouslySetInnerHTML``,
   ``eval(``, or ``new Function(``.
5. ``client_redirect_from_url`` — ``location.href =``, ``window.location =``,
   ``location.assign(``, or ``location.replace(`` referencing
   ``location.search``, ``location.hash``, or ``URLSearchParams``.
"""
from __future__ import annotations

import argparse
import base64
import bisect
import json
import re
import urllib.parse
from pathlib import Path
from typing import Any, Mapping, Sequence

from .harness_observation import perform_observation
from .network_guard import NetworkGuard
from .secret_hygiene import redact_value

MAX_SNIPPET_CHARS = 180
MAX_INVENTORY_ITEMS = 200
_MAX_CALL_SCAN_CHARS = 1024
_MAX_HANDLER_SCAN_CHARS = 4096
_FALLBACK_HANDLER_WINDOW = 800

_HTML_EXTS = (".html", ".htm", ".xhtml", ".shtml")
_JS_SCRIPT_TYPES = frozenset({
    "",
    "text/javascript",
    "application/javascript",
    "application/x-javascript",
    "text/ecmascript",
    "application/ecmascript",
    "module",
    "text/typescript",
    "application/typescript",
    "text/babel",
    "text/jsx",
    "text/tsx",
})
_STATIC_ASSET_EXTS = (
    ".js", ".mjs", ".cjs", ".css", ".png", ".jpg", ".jpeg", ".gif",
    ".svg", ".ico", ".woff", ".woff2", ".ttf", ".eot", ".map", ".webp",
)
_HTTP_METHOD_LITERALS = frozenset({
    "GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS",
})
_GRAPHQL_RESERVED_NAMES = frozenset({
    "if", "for", "while", "function", "return", "from", "as", "of", "in",
    "true", "false", "null", "undefined", "new", "typeof", "class", "const",
    "let", "var",
})
_CANONICAL_HEADERS: dict[str, str] = {
    "authorization": "Authorization",
    "proxy-authorization": "Proxy-Authorization",
    "x-csrf-token": "X-CSRF-Token",
    "x-xsrf-token": "X-XSRF-Token",
    "csrf-token": "CSRF-Token",
    "xsrf-token": "XSRF-Token",
    "next-action": "Next-Action",
    "next-router-state-tree": "Next-Router-State-Tree",
    "next-router-prefetch": "Next-Router-Prefetch",
    "x-requested-with": "X-Requested-With",
    "x-api-key": "X-API-Key",
    "api-key": "API-Key",
    "x-auth-token": "X-Auth-Token",
    "x-access-token": "X-Access-Token",
    "x-session-token": "X-Session-Token",
    "x-request-id": "X-Request-Id",
    "x-correlation-id": "X-Correlation-Id",
    "x-tenant-id": "X-Tenant-Id",
    "x-org-id": "X-Org-Id",
    "x-forwarded-for": "X-Forwarded-For",
    "x-forwarded-host": "X-Forwarded-Host",
    "x-original-url": "X-Original-URL",
    "idempotency-key": "Idempotency-Key",
}
_STANDARD_IGNORED_HEADERS = frozenset({
    "accept", "accept-charset", "accept-encoding", "accept-language",
    "cache-control", "connection", "content-length", "content-type",
    "date", "etag", "expires", "host", "if-match", "if-modified-since",
    "if-none-match", "origin", "pragma", "range", "referer", "user-agent",
})

# Single-pass JS string + comment tokenizer (linear-time, disjoint branches).
_JS_TOKEN_RE = re.compile(
    r'(?P<dstr>"(?:\\.|[^"\\\r\n])*")'
    r"|(?P<sstr>'(?:\\.|[^'\\\r\n])*')"
    r"|(?P<tstr>`(?:\\.|[^`\\])*`)"
    r"|(?P<comment>(?<!\\)//[^\r\n]*|/\*[\s\S]*?\*/)"
)
_TEMPLATE_EXPR_RE = re.compile(r"\$\{[^}]*\}")
_HTML_COMMENT_RE = re.compile(r"<!--[\s\S]*?-->")
_HTML_ATTR_RE = re.compile(
    r"""([A-Za-z_:][-A-Za-z0-9_:.]*)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+))"""
)
_HTML_START_RE = re.compile(
    r"^(?:<!doctype\s+html\b|<html\b|<head\b|<body\b|<!--)", re.I
)
_HTML_DOC_MARKER_RE = re.compile(r"<(?:!doctype\s+html|html|head|body)\b", re.I)
_HTML_CLOSE_MARKER_RE = re.compile(r"</(?:html|head|body|script)\s*>", re.I)
_SCRIPT_TAG_PRESENT_RE = re.compile(r"<script\b", re.I)

# Check 1: dynamic fetch / axios / XHR.open URL path templates
_FETCH_CALL_RE = re.compile(
    r"(?:(?<![A-Za-z0-9_$.])(?:(?:window|self|globalThis)\s*\.\s*)?fetch"
    r"|(?<![A-Za-z0-9_$.])axios\s*\.\s*(?:get|post|put|patch|delete|head|options|request)"
    r"|\.\s*open)\s*\("
)
_TEMPLATE_LITERAL_RE = re.compile(r"`((?:\\.|[^`\\])*)`")
_QUOTED_LITERAL_RE = re.compile(
    r"""^(?:"((?:\\.|[^"\\\r\n])*)"|'((?:\\.|[^'\\\r\n])*)'|`((?:\\.|[^`\\])*)`)$"""
)
_SCHEME_HOST_PREFIX_RE = re.compile(r"^https?://[^/]*", re.I)
_PATH_INTERP_RE = re.compile(r"/[^`]*\$\{[^}]+\}")

# Checks 2 & 3: postMessage listeners and origin checks
_POSTMESSAGE_LISTENER_RE = re.compile(
    r"""(?:\baddEventListener\s*\(\s*["'`]message["'`]\s*,"""
    r"""|(?:(?:window|self|globalThis)\s*\.\s*|(?<![A-Za-z0-9_$.]))onmessage\s*=(?!=))"""
)
_WEAK_ORIGIN_RE = re.compile(
    r"(?:\b[A-Za-z_$][A-Za-z0-9_$]{0,30}\s*\.\s*origin|\borigin)\s*\.\s*"
    r"(?:includes|indexOf|startsWith|endsWith|search)\s*\("
)
_STRICT_ORIGIN_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(
        r"(?:\b[A-Za-z_$][A-Za-z0-9_$]{0,30}\s*\.\s*origin|(?<![.\w$])origin)"
        r"\s*(?:===|!==|==|!=)"
    ),
    re.compile(
        r"(?:===|!==|==|!=)\s*"
        r"(?:\b[A-Za-z_$][A-Za-z0-9_$]{0,30}\s*\.\s*origin|(?<![.\w$])origin\b)"
    ),
    re.compile(
        r"\.\s*(?:includes|has|indexOf)\s*\(\s*"
        r"(?:[A-Za-z_$][A-Za-z0-9_$]{0,30}\s*\.\s*origin|origin)\s*\)"
    ),
    re.compile(
        r"\.\s*test\s*\(\s*"
        r"(?:[A-Za-z_$][A-Za-z0-9_$]{0,30}\s*\.\s*origin|origin)\s*\)"
    ),
    re.compile(
        r"\bswitch\s*\(\s*"
        r"(?:[A-Za-z_$][A-Za-z0-9_$]{0,30}\s*\.\s*origin|origin)\s*\)"
    ),
    re.compile(
        r"\bnew\s+URL\s*\(\s*"
        r"(?:[A-Za-z_$][A-Za-z0-9_$]{0,30}\s*\.\s*origin|origin)\s*\)"
    ),
)
_BARE_IDENT_RE = re.compile(r"^([A-Za-z_$][A-Za-z0-9_$]{0,60})\s*(?:[,);\n]|$)")

# Check 4: unsafe DOM / dynamic execution sinks
_UNSAFE_SINK_SPECS: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    (
        "innerHTML",
        "medium",
        re.compile(r"\.\s*innerHTML\s*(?:\+?=)(?!=)(?!\s*(?:\"\"|''|``)\s*(?:[;,\n})]|$))"),
    ),
    (
        "outerHTML",
        "medium",
        re.compile(r"\.\s*outerHTML\s*(?:\+?=)(?!=)(?!\s*(?:\"\"|''|``)\s*(?:[;,\n})]|$))"),
    ),
    (
        "insertAdjacentHTML",
        "medium",
        re.compile(r"\.\s*insertAdjacentHTML\s*\("),
    ),
    (
        "document.write",
        "high",
        re.compile(r"\bdocument\s*\.\s*write(?:ln)?\s*\("),
    ),
    (
        "dangerouslySetInnerHTML",
        "medium",
        re.compile(r"\bdangerouslySetInnerHTML\s*(?:=|:)"),
    ),
    (
        "eval",
        "high",
        re.compile(
            r"(?:\b(?:window|globalThis|self)\s*\.\s*eval|(?<![A-Za-z0-9_$.])\beval)\s*\("
        ),
    ),
    (
        "new Function",
        "high",
        re.compile(r"\bnew\s+(?:(?:window|globalThis|self)\s*\.\s*)?Function\s*\("),
    ),
)

# Check 5: client-side redirects referencing URL search/hash/URLSearchParams
_URL_SOURCE_RE = re.compile(
    r"(?:\blocation\s*\.\s*(?:search|hash)\b|\bURLSearchParams\b)"
)
_VAR_ASSIGN_RE = re.compile(
    r"(?<![.\w$])(?:(?:const|let|var)\s+)?([A-Za-z_$][A-Za-z0-9_$]{0,60})\s*=(?![=>])([^;\n]{1,320})"
)
_REDIRECT_ASSIGN_RE = re.compile(
    r"(?:(?:\b(?:window|self|document|top|parent|globalThis)\s*\.\s*)?location\s*\.\s*href"
    r"|\b(?:window|self|document|top|parent|globalThis)\s*\.\s*location"
    r"|(?<![A-Za-z0-9_$.])location)\s*=(?!=)"
)
_REDIRECT_CALL_RE = re.compile(
    r"(?:\b(?:window|self|document|top|parent|globalThis)\s*\.\s*)?"
    r"location\s*\.\s*(?:assign|replace)\s*\("
)

# Inventory extractors
_KNOWN_API_PATH_RE = re.compile(
    r"""["'`](/(?:api|v[0-9]+|graphql|gql|rest|auth|oauth|oauth2|oidc|admin|internal|"""
    r"""rpc|trpc|webhooks?|_next/data|accounts?|users?|sessions?|tokens?|billing|"""
    r"""payments?|orders?|orgs?|tenants?|workspaces?|projects?|uploads?|exports?|"""
    r"""imports?|search|profile|settings|cart|checkout|wishlist|address|customer|"""
    r"""on/demandware\.store|dw/(?:shop|data))(?:/[A-Za-z0-9_\-~%.:${}]*)*)"""
    r"""(?:\?[^"'`\s]*)?["'`]"""
)
_SFCC_ROUTE_RE = re.compile(
    r"""["'`](/s/[A-Za-z0-9_-]+/(?:dw/(?:shop|data)/[A-Za-z0-9_\-~%./${}]+|[A-Za-z0-9_-]+-[A-Za-z0-9_-]+(?:/[A-Za-z0-9_\-~%.:${}]*)?))(?:\?[^"'`\s]*)?["'`]"""
)
_URL_MAP_ASSIGN_RE = re.compile(
    r"""(?:[A-Za-z_$][A-Za-z0-9_$.]*\.)?(?:urls|endpoints|routes|apiUrls|apiEndpoints)\s*[:=]\s*\{""",
    re.I,
)
_URL_MAP_ENTRY_RE = re.compile(
    r"""["'`]?(?:[A-Za-z_][A-Za-z0-9_-]{0,60})["'`]?\s*:\s*["'`]((?:https?://[^"'`\s]+)?/[A-Za-z0-9_\-~%./:${}-]{2,200})(?:\?[^"'`\s]*)?["'`]"""
)
_HEADER_KEY_X_RE = re.compile(r"""["'](X-[A-Za-z0-9-]+)["']\s*:""", re.I)
_KNOWN_HEADER_KEY_RE = re.compile(
    r"""(?:["'](Authorization|Proxy-Authorization|Next-Action|Next-Router-State-Tree|"""
    r"""Next-Router-Prefetch|Idempotency-Key|API-Key|CSRF-Token|XSRF-Token)["']"""
    r"""|\b(Authorization)\b)\s*:""",
    re.I,
)
_HEADER_METHOD_RE = re.compile(
    r"""\.\s*(?:setRequestHeader|set|append)\s*\(\s*"""
    r"""["']([A-Za-z][A-Za-z0-9_-]{1,60})["']""",
    re.I,
)
_HEADER_BRACKET_RE = re.compile(
    r"""\[\s*["']([A-Za-z][A-Za-z0-9_-]{1,60})["']\s*\]\s*=(?!=)""",
    re.I,
)
_GRAPHQL_OP_RE = re.compile(
    r"""(?:^|[\s"'`(\[{,;])(?:query|mutation|subscription)(?:\s|\\[nrt]){1,6}"""
    r"""([A-Za-z_][A-Za-z0-9_]{1,80})(?:\s|\\[nrt]){0,6}(?:\(|\{)"""
)
_GRAPHQL_OP_NAME_RE = re.compile(
    r"""["']?operationName["']?\s*:\s*["']([A-Za-z_][A-Za-z0-9_]{1,80})["']"""
)
_DYNAMIC_IMPORT_RE = re.compile(
    r"""\bimport\s*\(\s*(?:/\*[^*]{0,120}\*/\s*)?["'`]([^"'`\s<>()\\]{1,260}\.(?:js|mjs|cjs)(?:\?[^"'`\s<>()\\]*)?)["'`]\s*\)"""
)
_SCRIPT_SRC_ASSIGN_RE = re.compile(
    r"""\.\s*src\s*=\s*["'`]([^"'`\s<>()\\]{1,260}\.(?:js|mjs|cjs)(?:\?[^"'`\s<>()\\]*)?)["'`]"""
)
_CHUNK_PATH_RE = re.compile(
    r"""["'`]((?:/_next/static/|/?static/|/?assets/|/?chunks?/)[^"'`\s<>()\\]{1,260}\.(?:js|mjs)(?:\?[^"'`\s<>()\\]*)?)["'`]"""
)


class JsAnalysisError(ValueError):
    """Validation or execution error in static JavaScript/HTML analysis."""


def _resolve_scope_helpers(
    parse_scope_entry: Any, normalize_scope_path: Any,
) -> tuple[Any, Any]:
    if parse_scope_entry is not None and normalize_scope_path is not None:
        return parse_scope_entry, normalize_scope_path
    from .harness import _normalize_scope_path, _parse_scope_entry
    return (
        parse_scope_entry or _parse_scope_entry,
        normalize_scope_path or _normalize_scope_path,
    )


def _default_scope(url: str, raw_scope: Sequence[str]) -> list[str]:
    if raw_scope:
        return list(raw_scope)
    parsed = urllib.parse.urlsplit(url)
    return [f"{parsed.scheme}://{parsed.netloc}"]


def _line_offsets(text: str) -> list[int]:
    offsets = [0]
    pos = text.find("\n")
    while pos != -1:
        offsets.append(pos + 1)
        pos = text.find("\n", pos + 1)
    return offsets


def _offset_to_line(offset: int, line_starts: list[int]) -> int:
    return bisect.bisect_right(line_starts, max(0, offset))


def _offset_to_line_col(offset: int, line_starts: list[int]) -> tuple[int, int]:
    pos = max(0, offset)
    idx = max(0, bisect.bisect_right(line_starts, pos) - 1)
    return idx + 1, (pos - line_starts[idx]) + 1


def _bound_snippet(text: str) -> str:
    collapsed = " ".join(str(text).split())
    redacted = str(redact_value(collapsed))
    if len(redacted) <= MAX_SNIPPET_CHARS:
        return redacted
    return redacted[: MAX_SNIPPET_CHARS - 3] + "..."


def _extract_line_snippet(source: str, offset: int, line_starts: list[int]) -> str:
    idx = bisect.bisect_right(line_starts, max(0, offset)) - 1
    start = line_starts[max(0, idx)]
    end = line_starts[idx + 1] if idx + 1 < len(line_starts) else len(source)
    raw_line = source[start:end].strip()
    if len(raw_line) > MAX_SNIPPET_CHARS:
        rel = max(0, offset - start)
        win_start = max(0, rel - 40)
        raw_line = raw_line[win_start : win_start + MAX_SNIPPET_CHARS + 32]
    return _bound_snippet(raw_line)


def _is_html_document(source: str, source_name: str) -> bool:
    if source_name.lower().split("?", 1)[0].endswith(_HTML_EXTS):
        return True
    stripped = source.lstrip("\ufeff \t\r\n")
    if not stripped:
        return False
    if _HTML_START_RE.match(stripped):
        return True
    if _HTML_DOC_MARKER_RE.search(stripped[:2048]) and _HTML_CLOSE_MARKER_RE.search(stripped):
        return True
    if stripped.startswith("<") and _SCRIPT_TAG_PRESENT_RE.search(stripped):
        return True
    return False


def _mask_html_comments(html: str) -> str:
    def _repl(match: re.Match[str]) -> str:
        return "".join("\n" if ch == "\n" else " " for ch in match.group(0))

    return _HTML_COMMENT_RE.sub(_repl, html)


def _parse_html_attrs(attr_text: str) -> dict[str, str]:
    attrs: dict[str, str] = {}
    for m in _HTML_ATTR_RE.finditer(attr_text):
        key = m.group(1).lower()
        val = m.group(2) if m.group(2) is not None else (
            m.group(3) if m.group(3) is not None else (m.group(4) or "")
        )
        attrs[key] = val.strip()
    return attrs


def _extract_html_scripts(html: str) -> tuple[list[tuple[str, int]], list[str]]:
    """Extract inline JS ``<script>`` blocks with exact offsets and ``src`` URLs."""
    masked = _mask_html_comments(html)
    lowered = masked.lower()
    length = len(masked)
    closes = [m.start() for m in re.finditer(r"</script", lowered)]
    segments: list[tuple[str, int]] = []
    script_sources: list[str] = []

    pos = 0
    while pos < length:
        start = lowered.find("<script", pos)
        if start == -1:
            break
        after = start + 7
        if after < length and (lowered[after].isalnum() or lowered[after] == "_"):
            pos = after
            continue
        tag_end = lowered.find(">", after)
        if tag_end == -1:
            break
        raw_attrs = masked[after:tag_end]
        attrs = _parse_html_attrs(raw_attrs)
        src_val = attrs.get("src", "")
        if src_val:
            script_sources.append(src_val)
        if raw_attrs.rstrip().endswith("/"):
            pos = tag_end + 1
            continue
        close_idx = bisect.bisect_right(closes, tag_end)
        if close_idx >= len(closes):
            pos = tag_end + 1
            continue
        close_pos = closes[close_idx]
        script_type = attrs.get("type", "").split(";", 1)[0].strip().lower()
        if not src_val and script_type in _JS_SCRIPT_TYPES:
            inner_start = tag_end + 1
            inner = html[inner_start:close_pos]
            if inner.strip():
                segments.append((inner, inner_start))
        close_gt = lowered.find(">", close_pos)
        pos = (close_gt + 1) if close_gt != -1 else (close_pos + 9)

    return segments, script_sources


def _preprocess_js(code: str) -> tuple[str, list[int], list[int]]:
    """Replace JS comments with spaces (preserving newlines) and map string spans."""
    parts: list[str] = []
    str_starts: list[int] = []
    str_ends: list[int] = []
    last = 0

    for m in _JS_TOKEN_RE.finditer(code):
        start, end = m.span()
        if start > last:
            parts.append(code[last:start])
        comment = m.group("comment")
        if comment is not None:
            parts.append("".join("\n" if ch == "\n" else " " for ch in comment))
        else:
            token = m.group(0)
            parts.append(token)
            if m.group("tstr") is not None and "${" in token:
                cursor = start
                for expr_m in _TEMPLATE_EXPR_RE.finditer(token):
                    expr_abs_start = start + expr_m.start()
                    expr_abs_end = start + expr_m.end()
                    if expr_abs_start > cursor:
                        str_starts.append(cursor)
                        str_ends.append(expr_abs_start)
                    cursor = expr_abs_end
                if end > cursor:
                    str_starts.append(cursor)
                    str_ends.append(end)
            else:
                str_starts.append(start)
                str_ends.append(end)
        last = end

    if last < len(code):
        parts.append(code[last:])
    return "".join(parts), str_starts, str_ends


def _in_string_span(pos: int, starts: list[int], ends: list[int]) -> bool:
    idx = bisect.bisect_right(starts, pos) - 1
    return idx >= 0 and pos < ends[idx]


def _extract_balanced(
    code: str, open_idx: int, open_ch: str, close_ch: str, *, max_len: int,
) -> tuple[str, int] | None:
    """Extract balanced delimiter content starting at ``open_idx``."""
    if open_idx >= len(code) or code[open_idx] != open_ch:
        return None
    depth = 0
    in_quote: str | None = None
    escaped = False
    limit = min(len(code), open_idx + max_len)
    i = open_idx
    while i < limit:
        ch = code[i]
        if in_quote is not None:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == in_quote:
                in_quote = None
        else:
            if ch in ('"', "'", "`"):
                in_quote = ch
            elif ch == open_ch:
                depth += 1
            elif ch == close_ch:
                depth -= 1
                if depth == 0:
                    return code[open_idx + 1 : i], i
        i += 1
    return None


def _split_top_level(expr: str, delimiter: str) -> list[str]:
    """Split ``expr`` on top-level single-character ``delimiter`` outside strings/groups."""
    items: list[str] = []
    buf: list[str] = []
    depth_paren = 0
    depth_brack = 0
    depth_brace = 0
    in_quote: str | None = None
    escaped = False

    for ch in expr:
        if in_quote is not None:
            buf.append(ch)
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == in_quote:
                in_quote = None
            continue
        if ch in ('"', "'", "`"):
            in_quote = ch
            buf.append(ch)
            continue
        if ch == "(":
            depth_paren += 1
        elif ch == ")" and depth_paren > 0:
            depth_paren -= 1
        elif ch == "[":
            depth_brack += 1
        elif ch == "]" and depth_brack > 0:
            depth_brack -= 1
        elif ch == "{":
            depth_brace += 1
        elif ch == "}" and depth_brace > 0:
            depth_brace -= 1
        elif (
            ch == delimiter
            and depth_paren == 0
            and depth_brack == 0
            and depth_brace == 0
        ):
            items.append("".join(buf).strip())
            buf = []
            continue
        buf.append(ch)

    tail = "".join(buf).strip()
    if tail or items:
        items.append(tail)
    return items


def _normalize_api_path(raw: str) -> str | None:
    text = raw.strip()
    if not text:
        return None
    if text.lower().startswith(("http://", "https://")):
        text = _SCHEME_HOST_PREFIX_RE.sub("", text)
    text = re.split(r"[?#]", text, maxsplit=1)[0].strip()
    if not text.startswith("/") or len(text) <= 1:
        return None
    lowered = text.lower()
    if any(lowered.endswith(ext) for ext in _STATIC_ASSET_EXTS):
        return None
    if len(text) > 200:
        return None
    if any(ch in text for ch in ("\n", "\r", "\t", " ", "<", ">")):
        return None
    return text.rstrip("/") or "/"


def _analyze_url_expr(url_expr: str) -> tuple[bool, str | None, str]:
    """Inspect a fetch/axios/open URL argument for path interpolation and API path."""
    expr = url_expr.strip()
    if not expr:
        return False, None, ""

    # Form A: template literal with variable interpolation in path segments
    for tmpl_m in _TEMPLATE_LITERAL_RE.finditer(expr):
        raw = tmpl_m.group(1)
        path_part = re.split(r"[?#]", raw, maxsplit=1)[0]
        rel = _SCHEME_HOST_PREFIX_RE.sub("", path_part)
        api_path = _normalize_api_path(rel)
        if _PATH_INTERP_RE.search(rel):
            return True, api_path, "template literal interpolates variables into URL path segments"
        if api_path and expr == tmpl_m.group(0):
            return False, api_path, ""

    # Form B: string concatenation with `+`
    operands = _split_top_level(expr, "+")
    if len(operands) >= 2:
        seen_path_slash = False
        seen_query_or_frag = False
        is_dynamic_path = False
        path_parts: list[str] = []
        started_path = False

        for op in operands:
            if not op:
                continue
            lit_m = _QUOTED_LITERAL_RE.match(op)
            if lit_m is not None:
                val = next(g for g in lit_m.groups() if g is not None)
                before_qf = re.split(r"[?#]", val, maxsplit=1)[0]
                rel = _SCHEME_HOST_PREFIX_RE.sub("", before_qf)
                if "/" in rel and not seen_query_or_frag:
                    seen_path_slash = True
                    started_path = True
                if started_path and not seen_query_or_frag:
                    path_parts.append(rel if val.lower().startswith(("http://", "https://")) else before_qf)
                if "?" in val or "#" in val:
                    seen_query_or_frag = True
            else:
                if seen_path_slash and not seen_query_or_frag:
                    is_dynamic_path = True
                if started_path and not seen_query_or_frag:
                    clean_expr = re.sub(r"\s+", "", op)[:40]
                    path_parts.append(f"${{{clean_expr}}}")

        api_path = _normalize_api_path("".join(path_parts)) if path_parts else None
        if is_dynamic_path:
            return True, api_path, "string concatenation interpolates variables into URL path segments"
        return False, api_path, ""

    # Static single string literal
    lit_m = _QUOTED_LITERAL_RE.match(expr)
    if lit_m is not None:
        val = next(g for g in lit_m.groups() if g is not None)
        return False, _normalize_api_path(val), ""

    return False, None, ""


def _check_dynamic_fetch(
    code: str,
    base_offset: int,
    str_starts: list[int],
    str_ends: list[int],
    source: str,
    line_starts: list[int],
    findings: list[dict[str, Any]],
    api_paths: set[str],
) -> None:
    for m in _FETCH_CALL_RE.finditer(code):
        if _in_string_span(m.start(), str_starts, str_ends):
            continue
        open_paren = m.end() - 1
        extracted = _extract_balanced(
            code, open_paren, "(", ")", max_len=_MAX_CALL_SCAN_CHARS
        )
        if extracted is None:
            continue
        arg_text, _ = extracted
        args = _split_top_level(arg_text, ",")
        if not args:
            continue

        call_text = m.group(0)
        is_open = ".open" in call_text.replace(" ", "")
        candidates: list[str] = []
        if is_open:
            if len(args) >= 2:
                candidates.append(args[1])
                first_lit = _QUOTED_LITERAL_RE.match(args[0])
                first_val = (
                    next(g for g in first_lit.groups() if g is not None).upper()
                    if first_lit is not None
                    else ""
                )
                if first_val not in _HTTP_METHOD_LITERALS:
                    candidates.append(args[0])
            else:
                candidates.append(args[0])
        else:
            candidates.append(args[0])

        for cand in candidates:
            is_dynamic, api_path, reason = _analyze_url_expr(cand)
            if api_path:
                api_paths.add(api_path)
            if is_dynamic:
                abs_offset = base_offset + m.start()
                line_no, col_no = _offset_to_line_col(abs_offset, line_starts)
                findings.append({
                    "check": "dynamic_fetch_path_template",
                    "severity": "medium",
                    "line": line_no,
                    "column": col_no,
                    "offset": abs_offset,
                    "snippet": _extract_line_snippet(source, abs_offset, line_starts),
                    "detail": (
                        f"Network call ({call_text.rstrip('(').strip()}) uses a "
                        f"{reason}; validate and encode path parameters to avoid "
                        f"path traversal or IDOR."
                    ),
                })
                break


def _extract_inline_function_body(code: str, pos: int) -> str:
    """Scan past function/arrow parameters and type annotations to extract its body."""
    scan = pos
    limit = min(len(code), pos + 320)
    paren_depth = 0
    angle_depth = 0
    in_quote: str | None = None
    escaped = False
    seen_arrow = False

    while scan < limit:
        ch = code[scan]
        if in_quote is not None:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == in_quote:
                in_quote = None
            scan += 1
            continue
        if ch in ('"', "'", "`"):
            in_quote = ch
            scan += 1
            continue
        if ch == "(":
            paren_depth += 1
        elif ch == ")":
            if paren_depth == 0:
                return code[pos:scan]
            paren_depth -= 1
        elif ch == "<":
            angle_depth += 1
        elif ch == ">" and code[scan - 1 : scan] == "=" and paren_depth == 0:
            seen_arrow = True
        elif ch == ">" and angle_depth > 0:
            angle_depth -= 1
        elif ch == "{" and paren_depth == 0:
            body_res = _extract_balanced(
                code, scan, "{", "}", max_len=_MAX_HANDLER_SCAN_CHARS
            )
            if body_res is not None:
                return body_res[0]
            return code[scan : scan + _FALLBACK_HANDLER_WINDOW]
        elif ch in (";", "\n") and paren_depth == 0 and seen_arrow:
            return code[pos:scan]
        scan += 1

    return code[pos : pos + _FALLBACK_HANDLER_WINDOW]


def _extract_handler_body(code: str, start_idx: int) -> str | None:
    """Extract the handler function body starting after ``message,`` or ``onmessage =``."""
    tail = code[start_idx : start_idx + _MAX_HANDLER_SCAN_CHARS]
    stripped = tail.lstrip()
    lead_ws = len(tail) - len(stripped)
    pos = start_idx + lead_ws

    if not stripped:
        return None
    if re.match(r"^(?:null|undefined)\b", stripped):
        return None

    # Named handler reference (e.g. addEventListener("message", handleMessage))
    ident_m = _BARE_IDENT_RE.match(stripped)
    if ident_m and ident_m.group(1) not in ("function", "async"):
        fn_name = re.escape(ident_m.group(1))
        fn_def_re = re.compile(
            rf"(?:\bfunction\s+{fn_name}\s*(?=\()|\b(?:const|let|var)\s+{fn_name}\s*=\s*(?=(?:async\s+)?(?:\(|[A-Za-z_$][\w$]*\s*=>|function\b)))"
        )
        fn_m = fn_def_re.search(code)
        if fn_m is not None:
            return _extract_inline_function_body(code, fn_m.end())
        # Unresolved external identifier: inspect surrounding window
        win_start = max(0, start_idx - 200)
        return code[win_start : start_idx + _FALLBACK_HANDLER_WINDOW]

    return _extract_inline_function_body(code, pos)


def _check_postmessage(
    code: str,
    base_offset: int,
    str_starts: list[int],
    str_ends: list[int],
    source: str,
    line_starts: list[int],
    findings: list[dict[str, Any]],
) -> None:
    for m in _POSTMESSAGE_LISTENER_RE.finditer(code):
        if _in_string_span(m.start(), str_starts, str_ends):
            continue
        handler_body = _extract_handler_body(code, m.end())
        if handler_body is None:
            continue
        abs_offset = base_offset + m.start()
        line, col = _offset_to_line_col(abs_offset, line_starts)
        snippet = _extract_line_snippet(source, abs_offset, line_starts)

        weak_m = _WEAK_ORIGIN_RE.search(handler_body)
        if weak_m is not None:
            findings.append({
                "check": "postmessage_weak_origin_check",
                "severity": "medium",
                "line": line,
                "column": col,
                "offset": abs_offset,
                "snippet": snippet,
                "detail": (
                    f"postMessage handler validates origin with a weak substring/prefix "
                    f"method ({weak_m.group(0).strip()}); use strict equality or an exact "
                    f"origin allowlist instead."
                ),
            })
            continue

        has_strict_origin = any(
            pat.search(handler_body) is not None for pat in _STRICT_ORIGIN_PATTERNS
        )
        if not has_strict_origin:
            findings.append({
                "check": "postmessage_missing_origin_check",
                "severity": "high",
                "line": line,
                "column": col,
                "offset": abs_offset,
                "snippet": snippet,
                "detail": (
                    "postMessage event handler does not validate event.origin; "
                    "untrusted cross-origin frames may deliver arbitrary messages."
                ),
            })


def _check_unsafe_dom_sinks(
    code: str,
    base_offset: int,
    str_starts: list[int],
    str_ends: list[int],
    source: str,
    line_starts: list[int],
    findings: list[dict[str, Any]],
) -> None:
    for sink_name, severity, pattern in _UNSAFE_SINK_SPECS:
        for m in pattern.finditer(code):
            if _in_string_span(m.start(), str_starts, str_ends):
                continue
            abs_offset = base_offset + m.start()
            line_no, col_no = _offset_to_line_col(abs_offset, line_starts)
            findings.append({
                "check": "unsafe_dom_sink",
                "severity": severity,
                "line": line_no,
                "column": col_no,
                "offset": abs_offset,
                "snippet": _extract_line_snippet(source, abs_offset, line_starts),
                "detail": (
                    f"Use of unsafe DOM/execution sink '{sink_name}'; ensure input "
                    f"is strictly sanitized or replaced with safe DOM APIs."
                ),
            })


_MINIFIED_GENERIC_NAMES = frozenset({
    "el", "fn", "cb", "id", "to", "op", "ok", "re", "js", "ui",
    "location", "href", "window", "document",
})


def _collect_url_derived_vars(
    code: str, str_starts: list[int], str_ends: list[int],
    *, allow_short_names: bool = False,
) -> set[str]:
    """Identify local variables derived from location.search/hash or URLSearchParams.

    When scanning a whole bundle (``allow_short_names=False``), 1-character and
    common minified identifiers (e.g. ``e``, ``t``, ``n``, ``r``) are excluded
    from file-wide taint to avoid cross-function false positives in minified JS.
    Short identifiers are instead resolved inside a local window immediately
    preceding each redirect sink.
    """
    assignments: list[tuple[str, str]] = []
    for m in _VAR_ASSIGN_RE.finditer(code):
        if _in_string_span(m.start(), str_starts, str_ends):
            continue
        var_name = m.group(1)
        rhs = m.group(2)
        if var_name in ("location", "href", "window", "document"):
            continue
        if not allow_short_names and (
            len(var_name) < 2 or var_name in _MINIFIED_GENERIC_NAMES
        ):
            continue
        assignments.append((var_name, rhs))

    tainted: set[str] = set()
    for var_name, rhs in assignments:
        if _URL_SOURCE_RE.search(rhs):
            tainted.add(var_name)

    if tainted:
        tainted_re = re.compile(
            r"(?<!\.)\b(?:" + "|".join(re.escape(v) for v in sorted(tainted)) + r")\b"
        )
        for var_name, rhs in assignments:
            if tainted_re.search(rhs):
                tainted.add(var_name)
    return tainted


def _expr_references_url_source(
    expr: str,
    tainted_re: re.Pattern[str] | None,
    *,
    local_prefix: str = "",
) -> bool:
    if _URL_SOURCE_RE.search(expr):
        return True
    if tainted_re is not None and tainted_re.search(expr):
        return True
    if local_prefix:
        local_vars = _collect_url_derived_vars(
            local_prefix, [], [], allow_short_names=True
        )
        if local_vars:
            local_re = re.compile(
                r"(?<!\.)\b(?:"
                + "|".join(re.escape(v) for v in sorted(local_vars))
                + r")\b"
            )
            if local_re.search(expr):
                return True
    return False


def _check_client_redirects(
    code: str,
    base_offset: int,
    str_starts: list[int],
    str_ends: list[int],
    source: str,
    line_starts: list[int],
    findings: list[dict[str, Any]],
) -> None:
    tainted_vars = _collect_url_derived_vars(
        code, str_starts, str_ends, allow_short_names=False
    )
    tainted_re = (
        re.compile(
            r"(?<!\.)\b(?:"
            + "|".join(re.escape(v) for v in sorted(tainted_vars))
            + r")\b"
        )
        if tainted_vars
        else None
    )

    # Assignment redirects: location.href = ..., window.location = ...
    for m in _REDIRECT_ASSIGN_RE.finditer(code):
        if _in_string_span(m.start(), str_starts, str_ends):
            continue
        rhs_start = m.end()
        while rhs_start < len(code) and code[rhs_start] in (" ", "\t", "\r", "\n"):
            rhs_start += 1
        rhs_end = len(code)
        for stop in (";", "\n"):
            idx = code.find(stop, rhs_start, rhs_start + 300)
            if idx != -1 and idx < rhs_end:
                rhs_end = idx
        rhs = code[rhs_start : min(rhs_end, rhs_start + 300)].strip()
        local_prefix = code[max(0, m.start() - 450) : m.start()]
        if _expr_references_url_source(rhs, tainted_re, local_prefix=local_prefix):
            abs_offset = base_offset + m.start()
            line_no, col_no = _offset_to_line_col(abs_offset, line_starts)
            findings.append({
                "check": "client_redirect_from_url",
                "severity": "medium",
                "line": line_no,
                "column": col_no,
                "offset": abs_offset,
                "snippet": _extract_line_snippet(source, abs_offset, line_starts),
                "detail": (
                    "Client-side navigation assigns a URL derived from location.search, "
                    "location.hash, or URLSearchParams; validate against an origin/path allowlist."
                ),
            })

    # Call redirects: location.assign(...), location.replace(...)
    for m in _REDIRECT_CALL_RE.finditer(code):
        if _in_string_span(m.start(), str_starts, str_ends):
            continue
        extracted = _extract_balanced(
            code, m.end() - 1, "(", ")", max_len=400
        )
        if extracted is None:
            continue
        arg_text, _ = extracted
        local_prefix = code[max(0, m.start() - 450) : m.start()]
        if _expr_references_url_source(arg_text, tainted_re, local_prefix=local_prefix):
            abs_offset = base_offset + m.start()
            line_no, col_no = _offset_to_line_col(abs_offset, line_starts)
            findings.append({
                "check": "client_redirect_from_url",
                "severity": "medium",
                "line": line_no,
                "column": col_no,
                "offset": abs_offset,
                "snippet": _extract_line_snippet(source, abs_offset, line_starts),
                "detail": (
                    "Client-side navigation call (location.assign/replace) uses a URL "
                    "derived from location.search, location.hash, or URLSearchParams; "
                    "validate against an origin/path allowlist."
                ),
            })


def _canonicalize_header_name(raw_name: str) -> str | None:
    name = raw_name.strip()
    if not name:
        return None
    lowered = name.lower()
    if lowered in _STANDARD_IGNORED_HEADERS:
        return None
    if lowered in _CANONICAL_HEADERS:
        return _CANONICAL_HEADERS[lowered]
    if lowered.startswith("x-") and len(name) >= 3:
        return name
    if lowered.startswith("next-") or lowered.endswith(("-token", "-key", "-auth")):
        return name
    return None


def _extract_inventory_from_js(
    code: str,
    str_starts: list[int],
    str_ends: list[int],
    api_paths: set[str],
    custom_headers: set[str],
    graphql_ops: set[str],
    script_sources: set[str],
) -> None:
    for m in _KNOWN_API_PATH_RE.finditer(code):
        norm = _normalize_api_path(m.group(1))
        if norm:
            api_paths.add(norm)

    for m in _SFCC_ROUTE_RE.finditer(code):
        norm = _normalize_api_path(m.group(1))
        if norm:
            api_paths.add(norm)

    for m in _URL_MAP_ASSIGN_RE.finditer(code):
        if _in_string_span(m.start(), str_starts, str_ends):
            continue
        extracted = _extract_balanced(
            code, m.end() - 1, "{", "}", max_len=8192
        )
        if extracted is None:
            continue
        block, _ = extracted
        for entry_m in _URL_MAP_ENTRY_RE.finditer(block):
            norm = _normalize_api_path(entry_m.group(1))
            if norm:
                api_paths.add(norm)

    for m in _HEADER_KEY_X_RE.finditer(code):
        hdr = _canonicalize_header_name(m.group(1))
        if hdr:
            custom_headers.add(hdr)

    for m in _KNOWN_HEADER_KEY_RE.finditer(code):
        if m.group(2) is not None and _in_string_span(m.start(), str_starts, str_ends):
            continue
        raw = m.group(1) or m.group(2) or ""
        hdr = _canonicalize_header_name(raw)
        if hdr:
            custom_headers.add(hdr)

    for pattern in (_HEADER_METHOD_RE, _HEADER_BRACKET_RE):
        for m in pattern.finditer(code):
            if _in_string_span(m.start(), str_starts, str_ends):
                continue
            hdr = _canonicalize_header_name(m.group(1))
            if hdr:
                custom_headers.add(hdr)

    for m in _GRAPHQL_OP_RE.finditer(code):
        op_name = m.group(1)
        if op_name.lower() not in _GRAPHQL_RESERVED_NAMES:
            graphql_ops.add(op_name)

    for m in _GRAPHQL_OP_NAME_RE.finditer(code):
        op_name = m.group(1)
        if op_name.lower() not in _GRAPHQL_RESERVED_NAMES:
            graphql_ops.add(op_name)

    for m in _DYNAMIC_IMPORT_RE.finditer(code):
        if not _in_string_span(m.start(), str_starts, str_ends):
            script_sources.add(m.group(1))

    for m in _SCRIPT_SRC_ASSIGN_RE.finditer(code):
        if not _in_string_span(m.start(), str_starts, str_ends):
            script_sources.add(m.group(1))

    for m in _CHUNK_PATH_RE.finditer(code):
        script_sources.add(m.group(1))


_SOURCE_MAP_RE = re.compile(
    r"(?://[#@]\s*sourceMappingURL=([^\s]+)|/\*[#@]\s*sourceMappingURL=([^\s*]+)\s*\*/)"
)
_NEXT_ACTION_ID_RE = re.compile(
    r"""(?:createServerReference|Next-Action['"]?\s*[:=])\s*\(?\s*["']([0-9a-f]{40,42})["']""",
    re.I,
)
_BRACKET_MERGE_RE = re.compile(
    r"\b([A-Za-z_$][A-Za-z0-9_$]{0,24})\s*\[\s*([A-Za-z_$][A-Za-z0-9_$]{0,20})\s*\]"
    r"\s*=\s*([A-Za-z_$][A-Za-z0-9_$]{0,24})\s*\[\s*\2\s*\]"
)
_PROTO_GUARD_RE = re.compile(
    r"(?:__proto__|prototype|constructor|Object\.prototype\.hasOwnProperty|hasOwn\s*\()"
)
_LOOP_CONTEXT_RE = re.compile(
    r"(?:\bfor\s*\([^)]*\bin\b|\bObject\.(?:keys|entries)\s*\()"
)


def _check_unsafe_object_merge(
    code: str,
    base_offset: int,
    str_starts: list[int],
    str_ends: list[int],
    raw_source: str,
    line_starts: list[int],
    findings: list[dict[str, Any]],
) -> None:
    """Flag dynamic bracket-copy loops lacking __proto__/constructor guards."""
    for match in _BRACKET_MERGE_RE.finditer(code):
        if _in_string_span(match.start(), str_starts, str_ends):
            continue
        lookback = code[max(0, match.start() - 320):match.end() + 120]
        if not _LOOP_CONTEXT_RE.search(lookback):
            continue
        if _PROTO_GUARD_RE.search(lookback):
            continue
        abs_offset = base_offset + match.start()
        line_no, col_no = _offset_to_line_col(abs_offset, line_starts)
        findings.append({
            "check": "unsafe_object_merge",
            "severity": "medium",
            "line": line_no,
            "column": col_no,
            "offset": abs_offset,
            "snippet": _extract_line_snippet(raw_source, abs_offset, line_starts),
            "detail": (
                f"Dynamic property copy ({match.group(1)}[{match.group(2)}] = "
                f"{match.group(3)}[{match.group(2)}]) inside loop lacks "
                "__proto__/constructor/prototype guard"
            ),
        })


def _extract_sourcemap_urls(source: str) -> list[str]:
    out: list[str] = []
    for match in _SOURCE_MAP_RE.finditer(source):
        target = (match.group(1) or match.group(2) or "").strip()
        if target and target not in out:
            out.append(target)
    return out


def analyze_js_source(
    source: str,
    *,
    source_name: str = "inline.js",
    max_findings: int = 100,
) -> dict[str, Any]:
    """Statically analyze raw JavaScript, TypeScript, or HTML source."""
    if not isinstance(source, str):
        raise JsAnalysisError("source must be a string")
    if isinstance(max_findings, bool) or not isinstance(max_findings, int) or max_findings < 0:
        raise JsAnalysisError("max_findings must be a non-negative integer")

    clean_name = str(redact_value(str(source_name or "inline.js")))
    line_starts = _line_offsets(source)
    script_sources: set[str] = set()
    api_paths: set[str] = set()
    custom_headers: set[str] = set()
    graphql_ops: set[str] = set()
    next_actions: set[str] = set()
    source_maps: list[str] = _extract_sourcemap_urls(source)

    if _is_html_document(source, clean_name):
        segments, html_script_srcs = _extract_html_scripts(source)
        script_sources.update(html_script_srcs)
    else:
        segments = [(source, 0)] if source.strip() else []

    raw_findings: list[dict[str, Any]] = []
    for seg_code, base_offset in segments:
        clean_code, str_starts, str_ends = _preprocess_js(seg_code)
        _check_dynamic_fetch(
            clean_code, base_offset, str_starts, str_ends,
            source, line_starts, raw_findings, api_paths,
        )
        _check_postmessage(
            clean_code, base_offset, str_starts, str_ends,
            source, line_starts, raw_findings,
        )
        _check_unsafe_dom_sinks(
            clean_code, base_offset, str_starts, str_ends,
            source, line_starts, raw_findings,
        )
        _check_client_redirects(
            clean_code, base_offset, str_starts, str_ends,
            source, line_starts, raw_findings,
        )
        _check_unsafe_object_merge(
            clean_code, base_offset, str_starts, str_ends,
            source, line_starts, raw_findings,
        )
        for na_match in _NEXT_ACTION_ID_RE.finditer(clean_code):
            next_actions.add(na_match.group(1).lower())
        _extract_inventory_from_js(
            clean_code, str_starts, str_ends,
            api_paths, custom_headers, graphql_ops, script_sources,
        )

    # Deduplicate, redact, sort deterministically, and cap at max_findings
    seen_keys: set[tuple[str, int, int, str, str]] = set()
    deduped: list[dict[str, Any]] = []
    for item in sorted(
        raw_findings,
        key=lambda f: (
            int(f["line"]),
            int(f.get("column", 1)),
            str(f["check"]),
            str(f["detail"]),
            str(f["snippet"]),
        ),
    ):
        if len(deduped) >= max_findings:
            break
        redacted_snippet = _bound_snippet(str(item["snippet"]))
        redacted_detail = str(redact_value(str(item["detail"])))
        col_val = int(item.get("column", 1))
        key = (str(item["check"]), int(item["line"]), col_val, redacted_snippet, redacted_detail)
        if key in seen_keys:
            continue
        seen_keys.add(key)
        entry_out: dict[str, Any] = {
            "check": str(item["check"]),
            "severity": str(item["severity"]),
            "line": int(item["line"]),
            "column": col_val,
            "snippet": redacted_snippet,
            "detail": redacted_detail,
        }
        if "offset" in item:
            entry_out["offset"] = int(item["offset"])
        deduped.append(entry_out)

    summary_by_check: dict[str, int] = {}
    for finding in deduped:
        chk = finding["check"]
        summary_by_check[chk] = summary_by_check.get(chk, 0) + 1

    def _clean_inventory(items: set[str]) -> list[str]:
        redacted = {
            str(redact_value(val))
            for val in items
            if str(val).strip()
        }
        return sorted(redacted)[:MAX_INVENTORY_ITEMS]

    byte_len = len(source.encode("utf-8"))
    line_cnt = len(source.splitlines())
    minified_suspected = bool(
        byte_len > 2048 and (line_cnt <= 5 or (byte_len / max(1, line_cnt)) > 500)
    )

    return {
        "source_name": clean_name,
        "byte_length": byte_len,
        "line_count": line_cnt,
        "minified_suspected": minified_suspected,
        "findings": deduped,
        "finding_count": len(deduped),
        "inventory": {
            "api_paths": _clean_inventory(api_paths),
            "custom_headers": _clean_inventory(custom_headers),
            "graphql_operations": _clean_inventory(graphql_ops),
            "script_sources": _clean_inventory(script_sources),
            "next_actions": _clean_inventory(next_actions),
            "source_maps": [str(redact_value(u)) for u in source_maps[:20]],
        },
        "summary_by_check": dict(sorted(summary_by_check.items())),
    }


def analyze_js_url(
    *,
    url: str,
    run_scope: Sequence[str],
    intent_scope: Sequence[str] | None = None,
    headers: Mapping[str, str] | None = None,
    parse_scope_entry: Any = None,
    normalize_scope_path: Any = None,
    network_guard: NetworkGuard | None = None,
    timeout: float = 10.0,
    max_bytes: int = 262_144,
    include_lasr_headers: bool = True,
    tls_impersonate: str | None = None,
) -> dict[str, Any]:
    """Fetch an in-scope JS/HTML URL via ``perform_observation`` and analyze it."""
    if not isinstance(url, str) or not url.strip():
        raise JsAnalysisError("url must be a non-empty string")
    p_entry, n_path = _resolve_scope_helpers(parse_scope_entry, normalize_scope_path)
    r_scope = list(run_scope)
    i_scope = list(intent_scope) if intent_scope is not None else r_scope
    base_hdrs = {str(k): str(v) for k, v in (headers or {}).items()}

    obs = perform_observation(
        method="GET",
        url=url,
        headers=base_hdrs,
        run_scope=r_scope,
        intent_scope=i_scope,
        parse_scope_entry=p_entry,
        normalize_scope_path=n_path,
        network_guard=network_guard,
        timeout=timeout,
        max_bytes=max_bytes,
        include_lasr_headers=include_lasr_headers,
        tls_impersonate=tls_impersonate,
    )

    body_text = obs.get("body")
    if isinstance(body_text, str):
        source = body_text
    elif obs.get("body_base64"):
        raw = base64.b64decode(str(obs["body_base64"]))
        source = raw.decode("utf-8", errors="replace")
    else:
        source = ""

    final_url = str(obs.get("final_url") or obs.get("request_url") or url)
    content_type = str(obs.get("content_type") or "")
    source_name = final_url
    if "html" in content_type.lower() and not source_name.lower().split("?", 1)[0].endswith(_HTML_EXTS):
        parsed_path = urllib.parse.urlsplit(final_url).path or "/"
        source_name = (parsed_path.rsplit("/", 1)[-1] or "index") + ".html"

    report = analyze_js_source(source, source_name=source_name)
    report.update({
        "url": final_url,
        "status": int(obs.get("status") or 0),
        "content_type": content_type,
        "body_sha256": str(obs.get("body_sha256") or ""),
        "_untrusted": True,
    })
    return report


def _inspect_sourcemap_body(
    map_text: str,
    *,
    map_url: str,
    max_sources_analyzed: int = 8,
) -> dict[str, Any]:
    try:
        parsed = json.loads(map_text)
    except json.JSONDecodeError:
        return {"url": map_url, "valid": False, "sources": [], "findings": []}
    if not isinstance(parsed, dict):
        return {"url": map_url, "valid": False, "sources": [], "findings": []}
    sources = [str(s) for s in (parsed.get("sources") or ()) if str(s).strip()][:200]
    contents = parsed.get("sourcesContent")
    sub_findings: list[dict[str, Any]] = []
    analyzed = 0
    if isinstance(contents, list):
        for idx, body in enumerate(contents):
            if analyzed >= max_sources_analyzed:
                break
            if not isinstance(body, str) or not body.strip():
                continue
            src_name = sources[idx] if idx < len(sources) else f"{map_url}#src{idx}"
            analyzed += 1
            sub = analyze_js_source(body, source_name=src_name, max_findings=25)
            for item in sub["findings"]:
                sub_findings.append({**item, "source_file": src_name})
    return {
        "url": map_url,
        "valid": True,
        "source_count": len(sources),
        "sources": [str(redact_value(s)) for s in sources[:50]],
        "sources_content_analyzed": analyzed,
        "findings": sub_findings,
    }


def analyze_js_chunks(
    *,
    url: str,
    run_scope: Sequence[str],
    intent_scope: Sequence[str] | None = None,
    headers: Mapping[str, str] | None = None,
    max_chunks: int = 8,
    inspect_sourcemaps: bool = True,
    parse_scope_entry: Any = None,
    normalize_scope_path: Any = None,
    network_guard: NetworkGuard | None = None,
    timeout: float = 10.0,
    max_bytes: int = 262_144,
    include_lasr_headers: bool = True,
    tls_impersonate: str | None = None,
) -> dict[str, Any]:
    """Fetch a seed HTML/JS URL, follow bounded in-scope JS chunks, and inspect .map files."""
    cap = max(1, min(int(max_chunks), 15))
    p_entry, n_path = _resolve_scope_helpers(parse_scope_entry, normalize_scope_path)
    r_scope = list(run_scope)
    i_scope = list(intent_scope) if intent_scope is not None else r_scope
    base_hdrs = {str(k): str(v) for k, v in (headers or {}).items()}

    seed_report = analyze_js_url(
        url=url,
        run_scope=r_scope,
        intent_scope=i_scope,
        headers=base_hdrs,
        parse_scope_entry=p_entry,
        normalize_scope_path=n_path,
        network_guard=network_guard,
        timeout=timeout,
        max_bytes=max_bytes,
        include_lasr_headers=include_lasr_headers,
        tls_impersonate=tls_impersonate,
    )
    seed_url = str(seed_report.get("url") or url)
    visited: set[str] = {seed_url}
    queue: list[str] = []
    for raw_src in seed_report["inventory"].get("script_sources") or ():
        resolved = urllib.parse.urljoin(seed_url, str(raw_src))
        if resolved.startswith(("http://", "https://")) and resolved not in visited:
            queue.append(resolved)

    chunk_reports: list[dict[str, Any]] = [seed_report]
    chunk_errors: list[dict[str, str]] = []
    while queue and len(chunk_reports) < cap:
        next_url = queue.pop(0)
        if next_url in visited:
            continue
        visited.add(next_url)
        try:
            rep = analyze_js_url(
                url=next_url,
                run_scope=r_scope,
                intent_scope=i_scope,
                headers=base_hdrs,
                parse_scope_entry=p_entry,
                normalize_scope_path=n_path,
                network_guard=network_guard,
                timeout=timeout,
                max_bytes=max_bytes,
                include_lasr_headers=include_lasr_headers,
                tls_impersonate=tls_impersonate,
            )
        except Exception as exc:
            chunk_errors.append({"url": str(redact_value(next_url)), "error": str(exc)[:160]})
            continue
        chunk_reports.append(rep)
        for raw_src in rep["inventory"].get("script_sources") or ():
            resolved = urllib.parse.urljoin(str(rep.get("url") or next_url), str(raw_src))
            if resolved.startswith(("http://", "https://")) and resolved not in visited:
                queue.append(resolved)

    merged_findings: list[dict[str, Any]] = []
    merged_inv: dict[str, set[str]] = {
        "api_paths": set(),
        "custom_headers": set(),
        "graphql_operations": set(),
        "script_sources": set(),
        "next_actions": set(),
        "source_maps": set(),
    }
    sourcemaps_found: list[dict[str, Any]] = []
    seen_maps: set[str] = set()

    for rep in chunk_reports:
        rep_url = str(rep.get("url") or rep.get("source_name") or "")
        for item in rep.get("findings") or ():
            merged_findings.append({**item, "source_url": rep_url})
        inv = rep.get("inventory") or {}
        for k in merged_inv:
            merged_inv[k].update(str(v) for v in (inv.get(k) or ()))

        if inspect_sourcemaps:
            for map_ref in inv.get("source_maps") or ():
                if str(map_ref).startswith("data:"):
                    if ";base64," in str(map_ref):
                        try:
                            b64_part = str(map_ref).split(";base64,", 1)[1]
                            decoded = base64.b64decode(b64_part).decode("utf-8", errors="replace")
                            sm = _inspect_sourcemap_body(decoded, map_url=f"{rep_url}#inline.map")
                            if sm["valid"]:
                                sourcemaps_found.append(sm)
                                merged_findings.append({
                                    "check": "exposed_source_map",
                                    "severity": "low",
                                    "line": 1,
                                    "snippet": "inline data: sourceMappingURL",
                                    "detail": (
                                        f"Inline source map exposes {sm['source_count']} original source path(s)"
                                    ),
                                    "source_url": rep_url,
                                })
                                merged_findings.extend(sm["findings"])
                        except Exception:
                            pass
                    continue
                map_url = urllib.parse.urljoin(rep_url, str(map_ref))
                if map_url in seen_maps or not map_url.startswith(("http://", "https://")):
                    continue
                seen_maps.add(map_url)
                try:
                    map_obs = perform_observation(
                        method="GET",
                        url=map_url,
                        headers=base_hdrs,
                        run_scope=r_scope,
                        intent_scope=i_scope,
                        parse_scope_entry=p_entry,
                        normalize_scope_path=n_path,
                        network_guard=network_guard,
                        timeout=timeout,
                        max_bytes=524_288,
                        include_lasr_headers=include_lasr_headers,
                        tls_impersonate=tls_impersonate,
                    )
                    if 200 <= int(map_obs.get("status") or 0) < 300 and map_obs.get("body"):
                        sm = _inspect_sourcemap_body(str(map_obs["body"]), map_url=map_url)
                        if sm["valid"]:
                            sourcemaps_found.append(sm)
                            merged_findings.append({
                                "check": "exposed_source_map",
                                "severity": "low",
                                "line": 1,
                                "snippet": str(redact_value(map_url))[:MAX_SNIPPET_CHARS],
                                "detail": (
                                    f"Accessible source map {map_url} exposes "
                                    f"{sm['source_count']} original source file(s)"
                                ),
                                "source_url": map_url,
                            })
                            merged_findings.extend(sm["findings"])
                except Exception:
                    continue

    summary_by_check: dict[str, int] = {}
    for finding in merged_findings:
        chk = str(finding.get("check") or "")
        summary_by_check[chk] = summary_by_check.get(chk, 0) + 1

    return {
        "url": seed_url,
        "status": seed_report.get("status", 0),
        "chunks_analyzed": len(chunk_reports),
        "chunk_urls": [str(r.get("url") or "") for r in chunk_reports],
        "chunk_errors": chunk_errors,
        "sourcemaps": sourcemaps_found,
        "sourcemap_count": len(sourcemaps_found),
        "findings": merged_findings[:250],
        "finding_count": len(merged_findings[:250]),
        "inventory": {
            k: sorted(v)[:MAX_INVENTORY_ITEMS] for k, v in merged_inv.items()
        },
        "summary_by_check": dict(sorted(summary_by_check.items())),
        "_untrusted": True,
    }


def _parse_cli_headers(raw_headers: Sequence[str] | None) -> dict[str, str]:
    parsed: dict[str, str] = {}
    for item in raw_headers or ():
        text = str(item)
        if ":" not in text:
            raise JsAnalysisError(
                f"invalid --header value (expected 'Name: Value'): {text!r}"
            )
        name, _, value = text.partition(":")
        clean_name = name.strip()
        if not clean_name:
            raise JsAnalysisError(f"invalid --header name in value: {text!r}")
        parsed[clean_name] = value.strip()
    return parsed


def add_js_audit_parser(sub: argparse._SubParsersAction[Any]) -> None:
    """Register ``lasr js-audit`` CLI command."""
    p = sub.add_parser(
        "js-audit",
        help="run static JavaScript/HTML code-hygiene checks on a local file or in-scope URL",
    )
    p.add_argument("--file", default=None, help="local JS/TS/HTML file path to analyze")
    p.add_argument("--url", default=None, help="authorized HTTP(S) JS/HTML URL to fetch and analyze")
    p.add_argument("--scope", action="append", default=[], help="scope entry for --url (repeatable)")
    p.add_argument(
        "--header", action="append", default=[],
        help="request header for --url in 'Name: Value' format (repeatable)",
    )
    p.add_argument("--allow-private", action="store_true", help="allow loopback targets for local labs")
    p.add_argument("--discover-chunks", action="store_true", help="follow in-scope JS chunks and inspect source maps")
    p.add_argument("--max-chunks", type=int, default=8, help="max JS chunks to fetch with --discover-chunks (1..15)")
    p.add_argument("--no-sourcemaps", action="store_true", help="skip fetching .map files during chunk discovery")
    p.add_argument("--timeout", type=float, default=10.0, help="HTTP request timeout seconds")
    p.add_argument("--json", action="store_true", help="emit structured JSON")


def cmd_js_audit(args: argparse.Namespace) -> None:
    """Execute the ``lasr js-audit`` CLI subcommand."""
    has_file = bool(getattr(args, "file", None))
    has_url = bool(getattr(args, "url", None))
    if has_file == has_url:
        raise JsAnalysisError("js-audit requires exactly one of --file or --url")

    if has_file:
        path = Path(str(args.file))
        try:
            source = path.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            raise JsAnalysisError(f"cannot read file {path}: {exc}") from exc
        report = analyze_js_source(source, source_name=str(path))
    else:
        url = str(args.url)
        headers = _parse_cli_headers(getattr(args, "header", None))
        if getattr(args, "discover_chunks", False):
            report = analyze_js_chunks(
                url=url,
                run_scope=_default_scope(url, getattr(args, "scope", None) or []),
                headers=headers or None,
                max_chunks=int(getattr(args, "max_chunks", 8)),
                inspect_sourcemaps=not bool(getattr(args, "no_sourcemaps", False)),
                network_guard=NetworkGuard(allow_private=bool(getattr(args, "allow_private", False))),
                timeout=float(getattr(args, "timeout", 10.0)),
            )
        else:
            report = analyze_js_url(
                url=url,
                run_scope=_default_scope(url, getattr(args, "scope", None) or []),
                headers=headers or None,
                network_guard=NetworkGuard(allow_private=bool(getattr(args, "allow_private", False))),
                timeout=float(getattr(args, "timeout", 10.0)),
            )

    if getattr(args, "json", False):
        print(json.dumps(report, indent=2, sort_keys=True))
        return

    target = report.get("url") or report["source_name"]
    print(f"js-audit {target}: {report['finding_count']} finding(s)")
    for item in report["findings"]:
        print(
            f"  [{item['severity']}] L{item['line']} {item['check']}: "
            f"{item['detail']}"
        )
    inv = report["inventory"]
    print(
        f"  inventory: api_paths={len(inv['api_paths'])} "
        f"custom_headers={len(inv['custom_headers'])} "
        f"graphql_ops={len(inv['graphql_operations'])} "
        f"script_sources={len(inv['script_sources'])}"
    )
