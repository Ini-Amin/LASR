"""Deterministic recon parsers and a canonical surface graph.

This module is stdlib-only and does no network I/O. HTTP responses and
explicit recon tools feed normalized inventory records into ``surface.inventory``
events; ``SurfaceGraph`` and ``project_surface`` replay those records into a
sorted, deduplicated map of hosts, endpoints, and parameters.
"""
from __future__ import annotations

import bisect
import hashlib
import json
import re
import xml.etree.ElementTree as ET
from typing import Any, Iterable
from urllib.parse import parse_qsl, urljoin, urlsplit

MAX_ENDPOINTS = 200
MAX_PARAMS = 60
MAX_LINKS = 160
MAX_SPA_BODY_CHARS = 400_000
MAX_NEXT_DATA_JSON_CHARS = 500_000
MAX_SPA_ROUTES = 80
MAX_SPA_CHUNKS = 80
MAX_SPA_MARKERS = 40
MAX_POSTMESSAGE_LISTENERS = 30
MAX_SURFACE_HINTS = 80
MAX_GRAPHQL_OPS = 60
MAX_ROLE_FLAGS = 40
MAX_CLIENT_TOKENS = 60
MAX_SNIPPET_CHARS = 120
_HTTP_METHODS = ("get", "post", "put", "patch", "delete", "head", "options")
_SKIP_EXTENSIONS = (".js", ".mjs", ".css", ".png", ".jpg", ".jpeg", ".gif",
                    ".svg", ".ico", ".woff", ".woff2", ".ttf", ".map")
_RECOGNIZED_DOCUMENTS = {"robots", "sitemap", "openapi", "graphql", "js",
                         "html"}

_ABS_URL_RE = re.compile(r"https?://[^\s\"'`<>()\\]+", re.I)
_JS_PATH_RE = re.compile(
    r"""["'`](/(?:[A-Za-z0-9_\-~%]|\.|\$|\{|\})+(?:/[A-Za-z0-9_\-~%.:${}]*)*"""
    r"""(?:\?[A-Za-z0-9_\-~%.:${}=&]*)?)["'`]""")
_JS_TEMPLATE_EXPR_RE = re.compile(r"\$\{[^}]{1,80}\}")
_HTML_LINK_RE = re.compile(
    r"""(?:href|src|action)\s*=\s*(?:"([^"]{1,400})"|'([^']{1,400})')""", re.I)
_HTML_INPUT_RE = re.compile(r"<input\b[^>]{0,600}>", re.I)
_HTML_ATTR_RE = re.compile(
    r"""([A-Za-z_:][-A-Za-z0-9_:.]*)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+))""")
_LOC_RE = re.compile(r"<loc>\s*([^<\s]+)\s*</loc>", re.I)

# Linear-time SPA / Next.js / Vite / Webpack / GraphQL / postMessage patterns.
_SPA_ASSET_PATH_RE = re.compile(
    r"""["'`]((?:/_next/static/|static/chunks/|/?assets/|/?chunks?/)[^"'`\s<>()\\]{1,260}\.(?:js|mjs))["'`]""")
_DYNAMIC_IMPORT_RE = re.compile(
    r"""\bimport\s*\(\s*(?:/\*[^*]{0,120}\*/\s*)?["'`]([^"'`\s<>()\\]{1,260}\.(?:js|mjs))["'`]\s*\)""")
_CHUNK_OR_MANIFEST_RE = re.compile(
    r"""["'`]([^"'`\s<>()\\]{1,260}(?:\.chunk\.(?:js|mjs)|_(?:build|ssg)Manifest\.js|(?:asset|vite)-?manifest\.json))["'`]""",
    re.I)
_SPA_NEXT_DATA_URL_RE = re.compile(
    r"""["'`]((?:https?://[^"'`\s<>()\\/]{1,120})?/_next/data/[^"'`\s<>()\\]{1,240})["'`]""")
_SPA_DYNAMIC_ROUTE_RE = re.compile(
    r"""["'`](/[^"'`\s<>()\\[]{0,200}\[(?:\.{3}|\[(?:\.{3}))?[A-Za-z_][A-Za-z0-9_]{0,60}\]{1,2}[^"'`\s<>()\\]{0,120})["'`]""")
_NEXT_BRACKET_CATCHALL_DOUBLE_RE = re.compile(r"\[\[\.\.\.([A-Za-z_][A-Za-z0-9_-]{0,60})\]\]")
_NEXT_BRACKET_CATCHALL_RE = re.compile(r"\[\.\.\.([A-Za-z_][A-Za-z0-9_-]{0,60})\]")
_NEXT_BRACKET_PARAM_RE = re.compile(r"\[([A-Za-z_][A-Za-z0-9_-]{0,60})\]")
_ROUTE_PLACEHOLDER_RE = re.compile(r"\{([A-Za-z_][A-Za-z0-9_-]{0,60})\}")
_BUILD_MANIFEST_KEY_RE = re.compile(r"""["'`](/[^"'`\s\\]{0,180})["'`]\s*:\s*\[""")
_SORTED_PAGES_RE = re.compile(r"""\bsortedPages\s*:\s*\[([^\]]{1,8000})\]""")
_QUOTED_ROUTE_ITEM_RE = re.compile(r"""["'](/[^"'\s\\]{0,180})["']""")
_SERVER_ACTION_REF_RE = re.compile(
    r"""\bcreateServerReference\s*\(\s*["']([0-9a-fA-F]{16,80})["']""")
_SERVER_ACTION_HEADER_RE = re.compile(
    r"""["']Next-Action["']\s*:\s*["']([0-9a-fA-F]{16,80})["']""",
    re.I)
_RSC_MARKER_RE = re.compile(
    r"""\b(?:Next-Action|Next-Router-State-Tree|Next-Router-Prefetch|__next_f|createServerReference)\b|text/x-component|/_next/data/""",
    re.I)
_RSC_MARKER_CANONICAL = {
    "next-action": "Next-Action",
    "text/x-component": "text/x-component",
    "/_next/data/": "/_next/data/",
    "__next_f": "__next_f",
    "createserverreference": "createServerReference",
    "next-router-state-tree": "Next-Router-State-Tree",
    "next-router-prefetch": "Next-Router-Prefetch",
}

_POSTMESSAGE_LISTENER_RE = re.compile(
    r"""(?:\baddEventListener\s*\(\s*["']message["']|(?:(?:window|self|globalThis)\s*\.\s*|(?<![A-Za-z0-9_$.]))onmessage\s*=)""")
_OBJ_ORIGIN_CMP_LEFT_RE = re.compile(
    r"""\b([A-Za-z_$][A-Za-z0-9_$]{0,20})\s*\.\s*origin\s*(?:===|!==|==|!=)""")
_OBJ_ORIGIN_CMP_RIGHT_RE = re.compile(
    r"""(?:===|!==|==|!=)\s*([A-Za-z_$][A-Za-z0-9_$]{0,20})\s*\.\s*origin\b""")
_OBJ_ORIGIN_ALLOWLIST_RE = re.compile(
    r"""\b(?:allowed|trusted|valid)[A-Za-z0-9_]{0,30}origins?[A-Za-z0-9_.]{0,20}\s*\.\s*(?:includes|has|indexOf)\s*\(\s*([A-Za-z_$][A-Za-z0-9_$]{0,20})\s*\.\s*origin\b""",
    re.I)
_OBJ_ORIGIN_REGEX_RE = re.compile(
    r"""\.test\s*\(\s*([A-Za-z_$][A-Za-z0-9_$]{0,20})\s*\.\s*origin\s*\)""")
_OBJ_ORIGIN_WEAK_RE = re.compile(
    r"""\b([A-Za-z_$][A-Za-z0-9_$]{0,20})\s*\.\s*origin\s*\.\s*(?:includes|startsWith|endsWith|match|search|indexOf)\s*\(""")
_DESTRUCTURED_ORIGIN_RE = re.compile(
    r"""(?:\{\s*[^}]{0,80}\borigin\b[^}]{0,80}\}\s*=|\(\s*\{\s*[^}]{0,80}\borigin\b[^}]{0,80}\}\s*\))""")
_BARE_ORIGIN_STRICT_RE = re.compile(
    r"""(?<![.\w$])origin\s*(?:===|!==|==|!=)|(?:===|!==|==|!=)\s*origin(?![.\w$])""")
_BARE_ORIGIN_WEAK_RE = re.compile(
    r"""(?<![.\w$])origin\s*\.\s*(?:includes|startsWith|endsWith|match|search|indexOf)\s*\(""")
_MESSAGE_SINK_RE = re.compile(
    r"""\b(?:innerHTML|outerHTML|insertAdjacentHTML|dangerouslySetInnerHTML|bypassSecurityTrustHtml)\b|document\.write\s*\(|\beval\s*\(|new\s+Function\s*\(|(?:location(?:\s*\.\s*href)?)\s*=""")

_GRAPHQL_OP_RE = re.compile(
    r"""(?:^|[\s"'`(\[{,;])(query|mutation|subscription)(?:\s|\\[nrt]){1,6}([A-Za-z_][A-Za-z0-9_]{1,80})(?:\s|\\[nrt]){0,6}(?:\(|\{)""")
_GRAPHQL_OP_NAME_RE = re.compile(
    r"""["']?operationName["']?\s*:\s*["']([A-Za-z_][A-Za-z0-9_]{1,80})["']""")
_GRAPHQL_RESERVED_NAMES = frozenset({
    "if", "for", "while", "function", "return", "from", "as", "of", "in",
    "true", "false", "null", "undefined", "new", "typeof", "class", "const",
    "let", "var",
})

_ROLE_CHECK_RE = re.compile(
    r"""\b((?:is|check|require|assert|verify)_?(?:Admin|SuperAdmin|SuperUser|Staff|Owner|Moderator|Manager|Operator|Internal|Employee|Support|Root|Privileged|Authenticated|Authorized)|(?:has|check|require|verify|grant)_?(?:Role|Roles|Permission|Permissions|Perm|Perms|Privilege|Privileges|Access|Scope|Scopes|Entitlement|Ability|Capability|Claim|Claims|Admin)|can_?(?:Edit|Delete|Remove|Manage|Admin|Approve|Publish|Create|Write|Update|Export|Import|Impersonate|Bypass|Override|Refund|Billing|Invite|ViewAdmin|AccessAdmin))\b""",
    re.I)
_ROLE_VALUE_RE = re.compile(
    r"""\b(?:userRole|accountRole|accountType|currentRole|role|privilege)\s*(?:===|!==|==|!=)\s*["']([A-Za-z0-9_:-]{1,40})["']""")
_FEATURE_FLAG_RE = re.compile(
    r"""\b(?:(?:featureFlags?|features|flags)\s*(?:\.\s*([A-Za-z_][A-Za-z0-9_]{1,50})|\[\s*["']([A-Za-z0-9_.:-]{1,60})["']\s*\])|(?:isFeatureEnabled|hasFeature|useFeatureFlag|getFeatureFlag|featureEnabled)\s*\(\s*["']([A-Za-z0-9_.:-]{1,60})["'])""")
_JS_BUILTIN_PROPS = frozenset({
    "length", "map", "filter", "forEach", "reduce", "some", "every",
    "includes", "indexOf", "push", "pop", "slice", "splice", "join", "keys",
    "values", "entries", "toString", "valueOf", "hasOwnProperty", "constructor",
    "prototype", "find", "flat", "flatMap", "sort", "concat",
})

# Client-config vs privileged-secret token patterns (strictly bounded).
_STRIPE_PUB_RE = re.compile(r"\b(pk_(?:live|test)_[0-9A-Za-z_-]{8,120})\b")
_STRIPE_SEC_RE = re.compile(r"\b((?:sk|rk)_(?:live|test|prod)_[0-9A-Za-z_-]{8,120})\b")
_AWS_KEY_RE = re.compile(r"\b((?:AKIA|ASIA)[0-9A-Z]{16})\b")
_GITHUB_TOKEN_RE = re.compile(
    r"\b(gh[pousr]_[A-Za-z0-9]{20,255}|github_pat_[A-Za-z0-9_]{20,255})\b")
_GOOGLE_API_KEY_RE = re.compile(r"\b(AIza[0-9A-Za-z_-]{10,64})\b")
_SLACK_TOKEN_RE = re.compile(r"\b(xox[baprs]-[0-9A-Za-z-]{8,120})\b")
_LLM_SECRET_RE = re.compile(
    r"\b(sk-(?:proj-|svcacct-|ant-api03-)?[0-9A-Za-z_-]{20,160})\b")
_MAPBOX_PUB_RE = re.compile(
    r"\b(pk\.eyJ[A-Za-z0-9_-]{12,120}\.[A-Za-z0-9_-]{10,80})\b")
_MAPBOX_SEC_RE = re.compile(
    r"\b(sk\.eyJ[A-Za-z0-9_-]{12,120}\.[A-Za-z0-9_-]{10,80})\b")
_SENTRY_DSN_RE = re.compile(
    r"(https?://([0-9a-fA-F]{16,64})@((?:[A-Za-z0-9-]{1,63}\.){0,5}sentry\.io(?::\d{1,5})?)/([0-9]{1,20}))")
_PEM_HEADER_RE = re.compile(
    r"-----BEGIN (?:[A-Z0-9]{1,16}(?: [A-Z0-9]{1,16}){0,4} )?PRIVATE KEY-----")
_DB_URI_CREDS_RE = re.compile(
    r"\b((?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|rediss?|amqp)://([A-Za-z0-9._-]{1,64}):([^@\s\"'`<>]{4,120})@([A-Za-z0-9.-]{1,120}(?::\d{1,5})?(?:/[A-Za-z0-9_.-]{0,64})?))")
_NON_SECRET_URL_USERINFO_PASSES = frozenset({
    "password", "pass", "secret", "changeme", "example", "placeholder", "xxx",
})


def _iter_tag_spans(body: str, tag_name: str, *, max_attr_len: int = 600,
                    skip_self_closing: bool = False):
    """Yield (attrs, inner) for <tag_name ...>...</tag_name> in linear time."""
    lowered = body.lower()
    length = len(body)
    open_needle = f"<{tag_name.lower()}"
    close_needle = f"</{tag_name.lower()}"
    closes = [m.start() for m in re.finditer(re.escape(close_needle), lowered)]
    if not closes:
        return
    open_len = len(open_needle)
    close_len = len(close_needle)
    pos = 0
    while pos < length:
        start = lowered.find(open_needle, pos)
        if start == -1:
            return
        after = start + open_len
        if after < length and (lowered[after].isalnum() or lowered[after] == "_"):
            pos = after
            continue
        tag_end = lowered.find(">", after)
        if tag_end == -1:
            return
        attrs = body[after:tag_end]
        if len(attrs) > max_attr_len:
            pos = tag_end + 1
            continue
        if skip_self_closing and attrs.rstrip().endswith("/"):
            pos = tag_end + 1
            continue
        close_index = bisect.bisect_right(closes, tag_end)
        if close_index >= len(closes):
            pos = tag_end + 1
            continue
        close = closes[close_index]
        yield attrs, body[tag_end + 1:close]
        close_gt = lowered.find(">", close)
        pos = (close_gt + 1) if close_gt != -1 else (close + close_len + 1)


def _iter_form_spans(body: str):
    """Yield (attrs, inner) for <form ...>...</form> spans without regex
    backtracking (a linear scan instead of <form...>(.*?)</form>)."""
    yield from _iter_tag_spans(body, "form", max_attr_len=600)


def _host_port_from_parsed(parsed: Any) -> str:
    hostname = (parsed.hostname or "").lower().rstrip(".")
    if not hostname:
        netloc = (parsed.netloc or "").lower().rstrip(".")
        return netloc.rsplit("@", 1)[-1] if "@" in netloc else netloc
    host = f"[{hostname}]" if ":" in hostname else hostname
    try:
        port = parsed.port
    except ValueError:
        port = None
    return f"{host}:{port}" if port is not None else host


def _norm_host_from_url(url: str) -> str:
    try:
        parsed = urlsplit(str(url or "").strip())
    except ValueError:
        return ""
    return _host_port_from_parsed(parsed)


def _norm_host(host: str) -> str:
    text = str(host or "").strip().lower().rstrip(".")
    if "@" in text:
        text = text.rsplit("@", 1)[-1]
    return text


def _norm_method(method: str) -> str:
    text = str(method or "GET").strip().upper()
    return text if text in {m.upper() for m in _HTTP_METHODS} else "GET"


def _norm_path(path: str) -> str:
    text = str(path or "").strip()
    if not text:
        return "/"
    if "://" in text:
        try:
            text = urlsplit(text).path or "/"
        except ValueError:
            text = "/"
    if not text.startswith("/"):
        text = "/" + text
    text = re.sub(r"/{2,}", "/", text)
    if len(text) > 1:
        text = text.rstrip("/") or "/"
    return text


def _parse_url_parts(url: str) -> tuple[str, str]:
    try:
        parsed = urlsplit(str(url or "").strip())
    except ValueError:
        return "", "/"
    return _host_port_from_parsed(parsed), _norm_path(parsed.path)


def _query_params_from_url(url: str) -> list[tuple[str, str]]:
    try:
        parsed = urlsplit(str(url or "").strip())
    except ValueError:
        return []
    params: list[tuple[str, str]] = []
    for name, _value in parse_qsl(parsed.query, keep_blank_values=True):
        if name:
            params.append((name[:120], "query"))
    return params


def _normalize_params(params: Any) -> list[tuple[str, str]]:
    found: list[tuple[str, str]] = []
    if params is None:
        return found
    if isinstance(params, dict):
        if "name" in params:
            name = str(params.get("name") or "").strip()
            location = str(params.get("location") or params.get("in") or "query")
            if name:
                found.append((name[:120], location.strip().lower() or "query"))
        else:
            for name, location in params.items():
                if str(name).strip():
                    found.append((str(name).strip()[:120],
                                  str(location or "query").lower()))
    elif isinstance(params, (list, tuple, set)):
        for item in params:
            if isinstance(item, dict):
                name = str(item.get("name") or "").strip()
                location = str(item.get("location") or item.get("in") or "query")
                if name:
                    found.append((name[:120],
                                  location.strip().lower() or "query"))
            elif isinstance(item, (list, tuple)) and item:
                name = str(item[0] or "").strip()
                location = str(item[1] if len(item) > 1 else "query")
                if name:
                    found.append((name[:120],
                                  location.strip().lower() or "query"))
            elif isinstance(item, str) and item.strip():
                found.append((item.strip()[:120], "query"))
    unique = sorted(set(found))[:MAX_PARAMS]
    return unique


def _endpoint(method: str, host: str, path: str, params: Any = (),
              source: str = "") -> dict[str, Any]:
    return {
        "method": _norm_method(method),
        "host": _norm_host(host),
        "path": _norm_path(path),
        "params": [{"name": name, "location": location}
                   for name, location in _normalize_params(params)],
        "source": str(source or ""),
    }


def _inventory(document: str, source: str, endpoints: Iterable[dict[str, Any]],
               hosts: Iterable[str] = (), *,
               recognized: bool | None = None) -> dict[str, Any]:
    by_key: dict[tuple[str, str, str], dict[str, Any]] = {}
    host_set: set[str] = {_norm_host(host) for host in hosts if _norm_host(host)}
    for item in endpoints:
        host = _norm_host(item.get("host") or "")
        path = _norm_path(item.get("path") or "/")
        method = _norm_method(item.get("method") or "GET")
        if not host:
            continue
        key = (host, method, path)
        existing = by_key.get(key)
        if existing is None:
            by_key[key] = _endpoint(
                method, host, path, item.get("params") or (),
                str(item.get("source") or source))
        else:
            merged = _normalize_params(
                [(p["name"], p["location"]) for p in existing["params"]]
                + _normalize_params(item.get("params") or ()))
            existing["params"] = [{"name": name, "location": location}
                                  for name, location in merged]
            sources = {part for part in
                       f"{existing.get('source', '')},{item.get('source', source)}"
                       .split(",") if part}
            existing["source"] = ",".join(sorted(sources))
        host_set.add(host)
        if len(by_key) >= MAX_ENDPOINTS:
            break
    ordered = sorted(by_key.values(),
                     key=lambda item: (item["host"], item["path"],
                                       item["method"]))
    if recognized is None:
        recognized = document in _RECOGNIZED_DOCUMENTS
    return {
        "document": document,
        "source": source,
        "recognized": bool(recognized),
        "hosts": sorted(host_set),
        "endpoints": ordered,
        "counts": {
            "hosts": len(host_set),
            "endpoints": len(ordered),
            "params": sum(len(item["params"]) for item in ordered),
        },
    }


def parse_robots(base_url: str, text: str) -> dict[str, Any]:
    base_host, _ = _parse_url_parts(base_url)
    endpoints: list[dict[str, Any]] = []
    hosts: set[str] = {base_host} if base_host else set()
    for raw_line in str(text or "").splitlines()[:2000]:
        line = raw_line.split("#", 1)[0].strip()
        if ":" not in line:
            continue
        field, value = line.split(":", 1)
        field = field.strip().lower()
        value = value.strip()
        if not value:
            continue
        if field in {"allow", "disallow"}:
            if "://" in value:
                host, path = _parse_url_parts(value)
                params = _query_params_from_url(value)
            else:
                host = base_host
                path = _norm_path(value.replace("*", "").replace("$", ""))
                params = []
            if host:
                endpoints.append(_endpoint("GET", host, path, params, "robots"))
                hosts.add(host)
        elif field == "sitemap":
            url = value if "://" in value else urljoin(base_url, value)
            host, path = _parse_url_parts(url)
            if host:
                endpoints.append(_endpoint(
                    "GET", host, path, _query_params_from_url(url), "robots"))
                hosts.add(host)
        if len(endpoints) >= MAX_ENDPOINTS:
            break
    return _inventory("robots", "robots", endpoints, hosts, recognized=True)


def parse_sitemap(base_url: str, text: str) -> dict[str, Any]:
    body = str(text or "")
    locations: list[str] = []
    try:
        root = ET.fromstring(body)
        for element in root.iter():
            tag = element.tag.rsplit("}", 1)[-1].lower()
            if tag == "loc" and element.text and element.text.strip():
                locations.append(element.text.strip())
    except ET.ParseError:
        locations = [match.group(1).strip()
                     for match in _LOC_RE.finditer(body)]
    endpoints: list[dict[str, Any]] = []
    hosts: set[str] = set()
    seen: set[str] = set()
    for location in locations[:MAX_ENDPOINTS]:
        url = location if "://" in location else urljoin(base_url, location)
        if url in seen:
            continue
        seen.add(url)
        host, path = _parse_url_parts(url)
        if not host:
            continue
        endpoints.append(_endpoint(
            "GET", host, path, _query_params_from_url(url), "sitemap"))
        hosts.add(host)
    return _inventory("sitemap", "sitemap", endpoints, hosts, recognized=True)


def _spec_endpoint_base(base_url: str, spec: dict[str, Any]) -> tuple[str, str]:
    base_host, _ = _parse_url_parts(base_url)
    prefix = ""
    if isinstance(spec.get("servers"), list) and spec["servers"]:
        server = spec["servers"][0]
        server_url = str((server or {}).get("url") or "")
        if server_url:
            if "://" in server_url:
                host, path = _parse_url_parts(server_url)
                return host or base_host, "" if path == "/" else path
            if server_url.startswith("/"):
                prefix = server_url
    base_path = str(spec.get("basePath") or "").strip()
    if base_path:
        prefix = base_path
    prefix = prefix.rstrip("/")
    if prefix and not prefix.startswith("/"):
        prefix = "/" + prefix
    return base_host, prefix


def parse_openapi(base_url: str, spec_or_text: Any) -> dict[str, Any]:
    spec = spec_or_text
    if isinstance(spec, str):
        try:
            spec = json.loads(spec)
        except ValueError:
            spec = None
    if not isinstance(spec, dict):
        return _inventory("openapi", "openapi", [], [], recognized=False)
    host, prefix = _spec_endpoint_base(base_url, spec)
    endpoints: list[dict[str, Any]] = []
    hosts: set[str] = {host} if host else set()
    paths = spec.get("paths")
    if not isinstance(paths, dict):
        return _inventory("openapi", "openapi", [], hosts, recognized=True)
    base_common: list[Any] = []
    for raw_path, path_item in sorted(paths.items()):
        if not isinstance(path_item, dict):
            continue
        common = path_item.get("parameters")
        common = common if isinstance(common, list) else []
        for method in _HTTP_METHODS:
            operation = path_item.get(method)
            if not isinstance(operation, dict):
                continue
            params: list[tuple[str, str]] = []
            operation_params = operation.get("parameters")
            for item in [*base_common, *common,
                         *(operation_params if isinstance(operation_params, list)
                           else [])]:
                if not isinstance(item, dict):
                    continue
                name = str(item.get("name") or "").strip()
                location = str(item.get("in") or "query").strip().lower()
                if name:
                    params.append((name[:120], location or "query"))
            request_body = operation.get("requestBody")
            if isinstance(request_body, dict):
                content = request_body.get("content")
                if isinstance(content, dict):
                    for media in sorted(content):
                        schema = (content.get(media) or {}).get("schema")
                        if isinstance(schema, dict) and isinstance(
                                schema.get("properties"), dict):
                            for name in sorted(schema["properties"]):
                                params.append((str(name)[:120], "body"))
            path = f"{prefix}/{str(raw_path).lstrip('/')}" if prefix \
                else "/" + str(raw_path).lstrip("/")
            endpoints.append(_endpoint(
                method.upper(), host, _norm_path(path), params, "openapi"))
            hosts.add(host)
            if len(endpoints) >= MAX_ENDPOINTS:
                break
        if len(endpoints) >= MAX_ENDPOINTS:
            break
    return _inventory("openapi", "openapi", endpoints, hosts, recognized=True)


def parse_graphql_introspection(base_url: str, data: Any) -> dict[str, Any]:
    payload = data
    if isinstance(payload, str):
        try:
            payload = json.loads(payload)
        except ValueError:
            payload = None
    schema: Any = payload
    if isinstance(schema, dict) and "data" in schema:
        schema = schema.get("data")
    if isinstance(schema, dict) and "__schema" in schema:
        schema = schema.get("__schema")
    host, base_path = _parse_url_parts(base_url)
    path = base_path if base_path and base_path != "/" else "/graphql"
    params: list[tuple[str, str]] = []
    if isinstance(schema, dict):
        query_name = str((schema.get("queryType") or {}).get("name") or "Query")
        mutation_name = str(
            (schema.get("mutationType") or {}).get("name") or "Mutation")
        types = schema.get("types")
        if isinstance(types, list):
            for item in types:
                if not isinstance(item, dict):
                    continue
                name = str(item.get("name") or "")
                if name not in {query_name, mutation_name}:
                    continue
                location = "mutation" if name == mutation_name else "query"
                fields = item.get("fields")
                if not isinstance(fields, list):
                    continue
                for field in fields:
                    if not isinstance(field, dict):
                        continue
                    field_name = str(field.get("name") or "").strip()
                    if field_name and not field_name.startswith("__"):
                        params.append((field_name[:120], location))
                    if len(params) >= MAX_PARAMS:
                        break
                if len(params) >= MAX_PARAMS:
                    break
    endpoints = []
    if host:
        endpoints.append(_endpoint("POST", host, path, params, "graphql"))
    if isinstance(payload, dict) and "data" not in payload \
            and "__schema" not in payload:
        # Simple operator-supplied field map: {"query": ["a"], "mutation": []}
        extra: list[tuple[str, str]] = []
        for location in ("query", "mutation"):
            values = payload.get(location)
            if isinstance(values, list):
                extra.extend((str(name)[:120], location)
                             for name in values if str(name).strip())
        if extra and host:
            endpoints = [_endpoint("POST", host, path, extra, "graphql")]
    return _inventory("graphql", "graphql", endpoints,
                      [host] if host else [], recognized=True)


def _as_text(body: Any, limit: int | None = None) -> str:
    if isinstance(body, bytes):
        raw = body[:limit] if limit is not None else body
        return raw.decode("utf-8", "replace")
    text = str(body or "")
    return text[:limit] if limit is not None else text


def _token_sha_prefix(raw: str) -> str:
    return hashlib.sha256(raw.encode("utf-8", "replace")).hexdigest()[:12]


def _make_token_record(
    *,
    token_type: str,
    classification: str,
    reportable: bool,
    prefix: str,
    raw_value: str,
    reason: str,
) -> dict[str, Any]:
    sha_prefix = _token_sha_prefix(raw_value)
    length = len(raw_value)
    return {
        "token_type": token_type,
        "classification": classification,
        "reportable": bool(reportable),
        "prefix": prefix,
        "length": length,
        "sha256_prefix": sha_prefix,
        "redacted_preview": f"{prefix}... (len={length}, sha256={sha_prefix})",
        "reason": reason,
    }


def _redact_secrets_in_text(text: str) -> str:
    """Replace recognized token strings in bounded text snippets."""
    out = text
    for pattern in (
        _PEM_HEADER_RE,
        _DB_URI_CREDS_RE,
        _SENTRY_DSN_RE,
        _STRIPE_SEC_RE,
        _STRIPE_PUB_RE,
        _AWS_KEY_RE,
        _GITHUB_TOKEN_RE,
        _SLACK_TOKEN_RE,
        _LLM_SECRET_RE,
        _MAPBOX_SEC_RE,
        _MAPBOX_PUB_RE,
        _GOOGLE_API_KEY_RE,
    ):
        out = pattern.sub("[REDACTED]", out)
    return out


_PREFIX_TOKEN_RULES: tuple[tuple[re.Pattern[str], str, str, bool, int | str, str], ...] = (
    (
        _STRIPE_PUB_RE,
        "stripe_publishable_key",
        "public_client_config",
        False,
        8,
        "Stripe publishable key intended for client-side tokenization",
    ),
    (
        _AWS_KEY_RE,
        "aws_access_key_id",
        "privileged_secret",
        True,
        4,
        "AWS IAM/STS access key ID exposed in client content",
    ),
    (
        _SLACK_TOKEN_RE,
        "slack_token",
        "privileged_secret",
        True,
        5,
        "Slack API token exposed in client content",
    ),
    (
        _MAPBOX_PUB_RE,
        "mapbox_public_token",
        "public_client_config",
        False,
        "pk.eyJ",
        "Mapbox public access token intended for browser map SDKs",
    ),
    (
        _MAPBOX_SEC_RE,
        "mapbox_secret_token",
        "privileged_secret",
        True,
        "sk.eyJ",
        "Mapbox secret access token exposed in client content",
    ),
)

_GOOGLE_MAPS_HINTS = (
    "maps.googleapis.com", "google_maps", "googlemaps",
    "maps_key", "mapsapikey", "gmaps",
)
_FIREBASE_HINTS = ("firebase", "authdomain", "measurementid", "storagebucket")


def _classify_google_api_key_context(text: str, start: int, end: int) -> tuple[str, str]:
    win_start = max(0, start - 120)
    win_end = min(len(text), end + 120)
    nl_before = text.rfind("\n", win_start, start)
    nl_after = text.find("\n", end, win_end)
    line_ctx = text[
        (nl_before + 1 if nl_before != -1 else win_start):
        (nl_after if nl_after != -1 else win_end)
    ].lower()
    full_ctx = text[win_start:win_end].lower()
    for ctx in (line_ctx, full_ctx):
        if any(hint in ctx for hint in _GOOGLE_MAPS_HINTS):
            return ("google_maps_public_key",
                    "Google Maps browser API key (public client configuration)")
        if any(hint in ctx for hint in _FIREBASE_HINTS):
            return ("firebase_public_api_key",
                    "Firebase client web API key (public client configuration)")
    return ("google_public_api_key",
            "Google browser API key (client configuration)")


def classify_client_tokens(body: str) -> list[dict[str, Any]]:
    """Classify exposed tokens into public client config vs privileged secrets.

    Never returns raw secret material; every item contains only a redacted
    prefix, length, and SHA-256 prefix.
    """
    text = _as_text(body, MAX_SPA_BODY_CHARS)
    if not text:
        return []
    found: dict[tuple[str, str], dict[str, Any]] = {}

    def record(
        token_type: str,
        classification: str,
        reportable: bool,
        prefix: str,
        raw_value: str,
        reason: str,
    ) -> None:
        item = _make_token_record(
            token_type=token_type,
            classification=classification,
            reportable=reportable,
            prefix=prefix,
            raw_value=raw_value,
            reason=reason,
        )
        found[(token_type, item["sha256_prefix"])] = item

    for pattern, token_type, classification, reportable, prefix_spec, reason in _PREFIX_TOKEN_RULES:
        for match in pattern.finditer(text):
            raw = match.group(1)
            prefix = raw[:prefix_spec] if isinstance(prefix_spec, int) else prefix_spec
            record(token_type, classification, reportable, prefix, raw, reason)

    for match in _STRIPE_SEC_RE.finditer(text):
        raw = match.group(1)
        token_type = "stripe_restricted_key" if raw.startswith("rk_") else "stripe_secret_key"
        record(token_type, "privileged_secret", True, raw[:8], raw,
               "Stripe secret/restricted API key exposed in client content")

    for match in _GITHUB_TOKEN_RE.finditer(text):
        raw = match.group(1)
        prefix = "github_pat_" if raw.startswith("github_pat_") else raw[:4]
        record("github_token", "privileged_secret", True, prefix, raw,
               "GitHub personal/OAuth/server token exposed in client content")

    for match in _LLM_SECRET_RE.finditer(text):
        raw = match.group(1)
        prefix = next((p for p in ("sk-proj-", "sk-svcacct-", "sk-ant-")
                       if raw.startswith(p)), "sk-")
        record("api_secret_key", "privileged_secret", True, prefix, raw,
               "Privileged provider API secret key exposed in client content")

    for match in _GOOGLE_API_KEY_RE.finditer(text):
        raw = match.group(1)
        token_type, reason = _classify_google_api_key_context(
            text, match.start(), match.end()
        )
        record(token_type, "public_client_config", False, "AIza", raw, reason)

    for match in _SENTRY_DSN_RE.finditer(text):
        raw = match.group(1)
        record("public_sentry_dsn", "public_client_config", False,
               f"https://***@{match.group(3)}/", raw,
               "Public Sentry browser DSN (event ingestion only)")

    for match in _PEM_HEADER_RE.finditer(text):
        end_pos = text.find("-----END ", match.end(), min(len(text), match.end() + 8192))
        if end_pos != -1:
            line_end = text.find("-----", end_pos + 9, min(len(text), end_pos + 64))
            raw = text[match.start():(line_end + 5 if line_end != -1 else match.end())]
        else:
            raw = match.group(0)
        record("pem_private_key", "privileged_secret", True,
               "-----BEGIN...PRIVATE_KEY", raw,
               "PEM private key material exposed in client response")

    for match in _DB_URI_CREDS_RE.finditer(text):
        raw = match.group(1)
        if match.group(3).lower() in _NON_SECRET_URL_USERINFO_PASSES:
            continue
        scheme = raw.split("://", 1)[0]
        record("database_uri_credential", "privileged_secret", True,
               f"{scheme}://***@{match.group(4)}", raw,
               "Database/broker URI with embedded password exposed in client response")

    ordered = sorted(
        found.values(),
        key=lambda item: (0 if item["reportable"] else 1,
                          item["token_type"],
                          item["sha256_prefix"]),
    )
    return ordered[:MAX_CLIENT_TOKENS]


def _normalize_spa_route(raw: str) -> str | None:
    text = str(raw or "").strip()
    if not text or "://" in text:
        return None
    if not text.startswith("/"):
        text = "/" + text
    path = text.split("?", 1)[0].split("#", 1)[0]
    path = _NEXT_BRACKET_CATCHALL_DOUBLE_RE.sub(r"{\1}", path)
    path = _NEXT_BRACKET_CATCHALL_RE.sub(r"{\1}", path)
    path = _NEXT_BRACKET_PARAM_RE.sub(r"{\1}", path)
    path = _JS_TEMPLATE_EXPR_RE.sub("{param}", path)
    path = re.sub(r"/{2,}", "/", path)
    if len(path) > 1:
        path = path.rstrip("/") or "/"
    if len(path) > 240:
        return None
    low = path.lower()
    if low in {"/_app", "/_document"}:
        return None
    if low.endswith(_SKIP_EXTENSIONS):
        return None
    return path


def _resolve_spa_url(raw: str, base_url: str) -> str:
    value = str(raw or "").strip()
    if not value:
        return ""
    if value.startswith(("http://", "https://")):
        return value
    base = str(base_url or "").strip()
    if not base:
        if value.startswith("static/chunks/"):
            return "/_next/" + value
        if value.startswith("assets/"):
            return "/" + value
        return value if value.startswith("/") else "/" + value
    try:
        if value.startswith("static/chunks/"):
            return urljoin(base, "/_next/" + value)
        if value.startswith("assets/"):
            return urljoin(base, "/" + value)
        return urljoin(base, value)
    except ValueError:
        return value


def _extract_next_data(text: str) -> dict[str, Any] | None:
    scan = text[:1_000_000]
    for attrs_raw, inner in _iter_tag_spans(
        scan, "script", max_attr_len=1000, skip_self_closing=True
    ):
        attrs: dict[str, str] = {}
        for attr in _HTML_ATTR_RE.finditer(attrs_raw):
            val = (attr.group(2) if attr.group(2) is not None else
                   attr.group(3) if attr.group(3) is not None else
                   attr.group(4) or "")
            attrs[attr.group(1).lower()] = val
        if attrs.get("id") != "__NEXT_DATA__":
            continue
        script_type = attrs.get("type", "").lower()
        if script_type and "json" not in script_type:
            continue
        raw_json = inner.strip()
        if not raw_json:
            return None
        parsed: Any = None
        if len(raw_json) <= MAX_NEXT_DATA_JSON_CHARS:
            try:
                parsed = json.loads(raw_json)
            except (ValueError, TypeError, RecursionError):
                parsed = None
        if isinstance(parsed, dict):
            page = str(parsed.get("page") or "")[:200]
            build_id = str(parsed.get("buildId") or "")[:120]
            asset_prefix = str(parsed.get("assetPrefix") or "")[:200]
            query_obj = parsed.get("query")
            query_keys = (
                sorted(str(k)[:120] for k in query_obj.keys() if str(k).strip())[:MAX_PARAMS]
                if isinstance(query_obj, dict) else []
            )
            gssp = bool(parsed.get("gssp"))
            gip = bool(parsed.get("gip"))
            is_fallback = bool(parsed.get("isFallback"))
            locale = str(parsed.get("locale") or "")[:40]
        else:
            # Bounded head/tail fallback when __NEXT_DATA__ props exceed size limits.
            window = raw_json[:30_000] + "\n" + raw_json[-60_000:]
            m_page = re.search(r'"page"\s*:\s*"([^"\\]{1,200})"', window)
            m_build = re.search(r'"buildId"\s*:\s*"([^"\\]{1,120})"', window)
            m_prefix = re.search(r'"assetPrefix"\s*:\s*"([^"\\]{1,200})"', window)
            m_gssp = re.search(r'"gssp"\s*:\s*(true|false)', window)
            m_gip = re.search(r'"gip"\s*:\s*(true|false)', window)
            m_fallback = re.search(r'"isFallback"\s*:\s*(true|false)', window)
            m_query = re.search(r'"query"\s*:\s*\{([^}]{0,2000})\}', window)
            page = m_page.group(1) if m_page else ""
            build_id = m_build.group(1) if m_build else ""
            asset_prefix = m_prefix.group(1) if m_prefix else ""
            query_keys = (
                sorted({m.group(1)[:120]
                        for m in re.finditer(r'"([A-Za-z0-9_.-]{1,120})"\s*:', m_query.group(1))})[:MAX_PARAMS]
                if m_query else []
            )
            gssp = bool(m_gssp and m_gssp.group(1) == "true")
            gip = bool(m_gip and m_gip.group(1) == "true")
            is_fallback = bool(m_fallback and m_fallback.group(1) == "true")
            locale = ""
            if not (page or build_id or query_keys or asset_prefix):
                return None
        normalized_page = _normalize_spa_route(page) if page else None
        result: dict[str, Any] = {
            "present": True,
            "page": page,
            "normalized_page": normalized_page or "",
            "build_id": build_id,
            "asset_prefix": asset_prefix,
            "query_keys": query_keys,
            "gssp": gssp,
            "gip": gip,
            "is_fallback": is_fallback,
        }
        if locale:
            result["locale"] = locale
        return result
    return None


def _is_manifest_path(low_path: str) -> bool:
    return (
        low_path.endswith(("_buildmanifest.js", "_ssgmanifest.js",
                           "asset-manifest.json", "vite-manifest.json"))
        or "/.vite/manifest.json" in low_path
        or low_path.endswith("/manifest.json")
    )


def _extract_spa_assets_and_routes(
    scan_body: str, base_url: str
) -> tuple[list[str], list[str], list[str], list[str]]:
    manifests: list[str] = []
    manifest_seen: set[str] = set()
    chunks: list[str] = []
    chunk_seen: set[str] = set()
    next_data_urls: list[str] = []
    data_seen: set[str] = set()
    routes: list[str] = []
    route_seen: set[str] = set()

    def add_manifest(raw: str) -> None:
        resolved = _resolve_spa_url(raw.rstrip(".,;:!?)]}"), base_url)
        if not resolved or resolved in manifest_seen or len(manifests) >= MAX_SPA_CHUNKS:
            return
        manifest_seen.add(resolved)
        manifests.append(resolved)

    def add_chunk(raw: str) -> None:
        cleaned = raw.rstrip(".,;:!?)]}")
        low = cleaned.lower()
        if low.endswith(".js.map"):
            return
        resolved = _resolve_spa_url(cleaned, base_url)
        if not resolved:
            return
        if _is_manifest_path(low.split("?", 1)[0]):
            add_manifest(cleaned)
            return
        if resolved not in chunk_seen and len(chunks) < MAX_SPA_CHUNKS:
            chunk_seen.add(resolved)
            chunks.append(resolved)

    def add_route(raw: str) -> None:
        norm = _normalize_spa_route(raw)
        if norm and norm not in route_seen and len(routes) < MAX_SPA_ROUTES:
            route_seen.add(norm)
            routes.append(norm)

    def add_data_url(raw: str) -> None:
        cleaned = _redact_secrets_in_text(raw.rstrip(".,;:!?)]}"))
        cleaned = _JS_TEMPLATE_EXPR_RE.sub("{param}", cleaned)
        cleaned = _NEXT_BRACKET_CATCHALL_DOUBLE_RE.sub(r"{\1}", cleaned)
        cleaned = _NEXT_BRACKET_CATCHALL_RE.sub(r"{\1}", cleaned)
        cleaned = _NEXT_BRACKET_PARAM_RE.sub(r"{\1}", cleaned)
        resolved = _resolve_spa_url(cleaned, base_url)
        if resolved and resolved not in data_seen and len(next_data_urls) < MAX_SPA_ROUTES:
            data_seen.add(resolved)
            next_data_urls.append(resolved)

    for match in _ASSET_LINK_RE.finditer(scan_body):
        raw = (match.group(1) or match.group(2) or "").strip()
        if not raw or raw.startswith(("data:", "javascript:", "#")):
            continue
        low = raw.split("?", 1)[0].lower()
        if _is_manifest_path(low):
            add_manifest(raw)
        elif ("/_next/static/" in low or "/assets/" in low or "/chunks/" in low
              or ".chunk." in low) and low.endswith((".js", ".mjs")):
            add_chunk(raw)

    for match in _ABS_URL_RE.finditer(scan_body):
        raw = match.group(0)
        low = raw.split("?", 1)[0].lower()
        if "/_next/data/" in low:
            add_data_url(raw)
        elif _is_manifest_path(low):
            add_manifest(raw)
        elif ("/_next/static/" in low or "/assets/" in low or "/chunks/" in low
              or ".chunk." in low) and low.endswith((".js", ".mjs")):
            add_chunk(raw)

    for match in _SPA_ASSET_PATH_RE.finditer(scan_body):
        add_chunk(match.group(1))
    for match in _DYNAMIC_IMPORT_RE.finditer(scan_body):
        add_chunk(match.group(1))
    for match in _CHUNK_OR_MANIFEST_RE.finditer(scan_body):
        raw = match.group(1)
        if _is_manifest_path(raw.split("?", 1)[0].lower()):
            add_manifest(raw)
        else:
            add_chunk(raw)

    for match in _SPA_NEXT_DATA_URL_RE.finditer(scan_body):
        add_data_url(match.group(1))

    for match in _SPA_DYNAMIC_ROUTE_RE.finditer(scan_body):
        add_route(match.group(1))

    if "__BUILD_MANIFEST" in scan_body or "sortedPages" in scan_body:
        for match in _BUILD_MANIFEST_KEY_RE.finditer(scan_body):
            add_route(match.group(1))
        for match in _SORTED_PAGES_RE.finditer(scan_body):
            for item in _QUOTED_ROUTE_ITEM_RE.finditer(match.group(1)):
                add_route(item.group(1))

    return sorted(manifests), sorted(chunks), sorted(next_data_urls), sorted(routes)


def _extract_rsc_and_actions(scan_body: str) -> tuple[list[str], list[str]]:
    markers: set[str] = set()
    for match in _RSC_MARKER_RE.finditer(scan_body):
        canonical = _RSC_MARKER_CANONICAL.get(match.group(0).lower())
        if canonical:
            markers.add(canonical)
        if len(markers) >= MAX_SPA_MARKERS:
            break
    actions: list[str] = []
    seen_actions: set[str] = set()
    for pattern in (_SERVER_ACTION_REF_RE, _SERVER_ACTION_HEADER_RE):
        for match in pattern.finditer(scan_body):
            action_id = match.group(1)
            if action_id not in seen_actions and len(actions) < MAX_SPA_MARKERS:
                seen_actions.add(action_id)
                actions.append(action_id)
    return sorted(markers), actions


def _extract_brace_bounded_window(text: str, start: int, end_limit: int) -> str:
    """Extract an inline handler body bounded by braces or end_limit."""
    window = text[start:end_limit]
    open_idx = window.find("{", 0, min(140, len(window)))
    if open_idx == -1:
        return window
    depth = 0
    quote: str | None = None
    escaped = False
    for idx in range(open_idx, len(window)):
        ch = window[idx]
        if quote is not None:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == quote:
                quote = None
            continue
        if ch in ("'", '"', "`"):
            quote = ch
        elif ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return window[:idx + 1]
    return window


def _classify_origin_check(handler_window: str) -> tuple[bool, str]:
    ignored_roots = {"location", "window", "document", "self"}
    for pattern in (_OBJ_ORIGIN_CMP_LEFT_RE, _OBJ_ORIGIN_CMP_RIGHT_RE,
                    _OBJ_ORIGIN_ALLOWLIST_RE, _OBJ_ORIGIN_REGEX_RE):
        for match in pattern.finditer(handler_window):
            if match.group(1).lower() not in ignored_roots:
                return True, "strict"
    if _DESTRUCTURED_ORIGIN_RE.search(handler_window):
        if _BARE_ORIGIN_STRICT_RE.search(handler_window):
            return True, "strict"
        if _BARE_ORIGIN_WEAK_RE.search(handler_window):
            return True, "weak"
    for match in _OBJ_ORIGIN_WEAK_RE.finditer(handler_window):
        if match.group(1).lower() not in ignored_roots:
            return True, "weak"
    return False, "none"


def _extract_postmessage_listeners(scan_body: str) -> list[dict[str, Any]]:
    matches = list(_POSTMESSAGE_LISTENER_RE.finditer(scan_body))
    if not matches:
        return []
    listeners: list[dict[str, Any]] = []
    for index, match in enumerate(matches[:MAX_POSTMESSAGE_LISTENERS]):
        start = match.start()
        end = match.end()
        next_start = (matches[index + 1].start()
                      if index + 1 < len(matches) else len(scan_body))
        kind = ("onmessage" if "onmessage" in match.group(0).lower()
                else "addEventListener")
        tail_limit = min(next_start, end + 600)
        head_tail = scan_body[end:min(next_start, end + 100)]
        handler_window = ""
        named_handler: str | None = None
        if kind == "addEventListener":
            m_named = re.match(
                r"""\s*,\s*([A-Za-z_$][A-Za-z0-9_$]{0,60})\s*(?:\)|,)""",
                head_tail,
            )
            if m_named and m_named.group(1) not in {"function", "async"}:
                named_handler = m_named.group(1)
        else:
            m_named = re.match(
                r"""\s*([A-Za-z_$][A-Za-z0-9_$]{0,60})\s*(?:[;\n\r})]|\Z)""",
                head_tail,
            )
            if m_named and m_named.group(1) not in {"function", "async"}:
                named_handler = m_named.group(1)
        if named_handler:
            lookback_start = max(0, start - 2000)
            lookback = scan_body[lookback_start:start]
            fn_re = re.compile(
                rf"""(?:\bfunction\s+{re.escape(named_handler)}\b|\b(?:const|let|var)\s+{re.escape(named_handler)}\s*=)"""
            )
            fn_matches = list(fn_re.finditer(lookback))
            if fn_matches:
                fn_start = lookback_start + fn_matches[-1].start()
                handler_window = _extract_brace_bounded_window(
                    scan_body, fn_start, min(start, fn_start + 600)
                )
        if not handler_window:
            handler_window = _extract_brace_bounded_window(
                scan_body, end, tail_limit
            )
        has_origin_check, origin_check_kind = _classify_origin_check(
            handler_window
        )
        has_sink_hint = bool(_MESSAGE_SINK_RE.search(handler_window))
        raw_snippet = scan_body[start:min(next_start, start + MAX_SNIPPET_CHARS)]
        collapsed = re.sub(r"\s+", " ", raw_snippet).strip()
        safe_snippet = _redact_secrets_in_text(collapsed)[:MAX_SNIPPET_CHARS]
        listeners.append({
            "kind": kind,
            "has_origin_check": has_origin_check,
            "origin_check_kind": origin_check_kind,
            "has_sink_hint": has_sink_hint,
            "offset": start,
            "snippet": safe_snippet,
        })
    return listeners


def _extract_graphql_operations(scan_body: str) -> list[dict[str, str]]:
    found: dict[tuple[str, str], dict[str, str]] = {}
    for match in _GRAPHQL_OP_RE.finditer(scan_body):
        op_type = match.group(1).lower()
        op_name = match.group(2)
        if op_name in _GRAPHQL_RESERVED_NAMES:
            continue
        found[(op_type, op_name)] = {"type": op_type, "name": op_name}
        if len(found) >= MAX_GRAPHQL_OPS:
            break
    for match in _GRAPHQL_OP_NAME_RE.finditer(scan_body):
        op_name = match.group(1)
        if op_name in _GRAPHQL_RESERVED_NAMES:
            continue
        if not any(existing_name == op_name for _t, existing_name in found):
            found[("operation", op_name)] = {"type": "operation", "name": op_name}
        if len(found) >= MAX_GRAPHQL_OPS:
            break
    return [found[key] for key in sorted(found)]


def _extract_role_and_feature_checks(scan_body: str) -> list[dict[str, str]]:
    found: dict[tuple[str, str], dict[str, str]] = {}
    for match in _ROLE_CHECK_RE.finditer(scan_body):
        name = match.group(1)
        found[("role_check", name)] = {"kind": "role_check", "name": name}
        if len(found) >= MAX_ROLE_FLAGS:
            break
    if len(found) < MAX_ROLE_FLAGS:
        for match in _ROLE_VALUE_RE.finditer(scan_body):
            role_val = match.group(1)
            label = f"role=={role_val}"
            found[("role_check", label)] = {"kind": "role_check", "name": label}
            if len(found) >= MAX_ROLE_FLAGS:
                break
    if len(found) < MAX_ROLE_FLAGS:
        for match in _FEATURE_FLAG_RE.finditer(scan_body):
            flag_name = match.group(1) or match.group(2) or match.group(3) or ""
            if not flag_name or flag_name in _JS_BUILTIN_PROPS:
                continue
            found[("feature_flag", flag_name)] = {
                "kind": "feature_flag", "name": flag_name
            }
            if len(found) >= MAX_ROLE_FLAGS:
                break
    return [found[key] for key in sorted(found)]


def _build_surface_hints(
    *,
    routes: list[str],
    markers: list[str],
    server_actions: list[str],
    postmessage_listeners: list[dict[str, Any]],
    graphql_operations: list[dict[str, str]],
    role_checks: list[dict[str, str]],
) -> list[dict[str, Any]]:
    hints: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()

    def add_hint(hint: dict[str, Any]) -> None:
        key = (str(hint["kind"]), str(hint["name"]))
        if key in seen:
            return
        seen.add(key)
        hints.append(hint)

    for op in graphql_operations:
        op_type = op["type"]
        add_hint({
            "kind": "graphql_operation",
            "name": op["name"],
            "operation_type": op_type,
            "vuln_class": ("access_control" if op_type == "mutation"
                           else "info_disclosure"),
            "priority": "high" if op_type == "mutation" else "medium",
        })
    for check in role_checks:
        add_hint({
            "kind": check["kind"],
            "name": check["name"],
            "vuln_class": "access_control",
            "priority": "high",
        })
    for listener in postmessage_listeners:
        weak_or_missing = (not listener["has_origin_check"]
                           or listener["origin_check_kind"] == "weak")
        add_hint({
            "kind": "postmessage_listener",
            "name": f"{listener['kind']}@{listener['offset']}",
            "has_origin_check": listener["has_origin_check"],
            "origin_check_kind": listener["origin_check_kind"],
            "has_sink_hint": listener["has_sink_hint"],
            "vuln_class": "xss",
            "priority": "high" if weak_or_missing else "low",
        })
    for action_id in server_actions:
        add_hint({
            "kind": "server_action",
            "name": action_id,
            "vuln_class": "access_control",
            "priority": "high",
        })
    for marker in markers:
        add_hint({
            "kind": "rsc_marker",
            "name": marker,
            "vuln_class": ("access_control"
                           if marker in {"Next-Action", "createServerReference"}
                           else "info_disclosure"),
            "priority": ("high" if marker in {"Next-Action", "text/x-component",
                                              "/_next/data/"}
                         else "medium"),
        })
    for route in routes:
        is_sensitive = "{" in route or any(
            seg in route.lower() for seg in ("admin", "internal", "billing",
                                             "account", "user", "org", "api")
        )
        add_hint({
            "kind": "spa_route",
            "name": route,
            "vuln_class": "access_control" if is_sensitive else "recon",
            "priority": "high" if is_sensitive else "medium",
        })

    priority_rank = {"high": 0, "medium": 1, "low": 2}
    hints.sort(key=lambda item: (
        priority_rank.get(str(item.get("priority")), 9),
        str(item.get("vuln_class") or ""),
        str(item.get("kind") or ""),
        str(item.get("name") or ""),
    ))
    return hints[:MAX_SURFACE_HINTS]


def parse_spa_metadata(body: str, base_url: str = "") -> dict[str, Any]:
    """Extract bounded SPA/Next.js/Vite/Webpack metadata and surface hints."""
    full_text = _as_text(body)
    scan_body = full_text[:MAX_SPA_BODY_CHARS]
    next_data = _extract_next_data(full_text)
    manifests, chunks, next_data_urls, manifest_routes = _extract_spa_assets_and_routes(
        scan_body, base_url
    )
    route_set = set(manifest_routes)
    if next_data and next_data.get("normalized_page"):
        route_set.add(str(next_data["normalized_page"]))
    routes = sorted(route_set)[:MAX_SPA_ROUTES]
    markers, server_actions = _extract_rsc_and_actions(scan_body)
    postmessage_listeners = _extract_postmessage_listeners(scan_body)
    graphql_operations = _extract_graphql_operations(scan_body)
    role_checks = _extract_role_and_feature_checks(scan_body)
    surface_hints = _build_surface_hints(
        routes=routes,
        markers=markers,
        server_actions=server_actions,
        postmessage_listeners=postmessage_listeners,
        graphql_operations=graphql_operations,
        role_checks=role_checks,
    )

    if (next_data is not None or manifests
            or any("/_next/" in item for item in chunks)
            or any(m in {"Next-Action", "text/x-component", "/_next/data/",
                         "__next_f", "createServerReference"} for m in markers)):
        framework = "nextjs"
    elif "__vite__mapDeps" in scan_body or "/@vite/client" in scan_body \
            or any("/assets/" in item for item in chunks):
        framework = "vite"
    elif "webpackChunk" in scan_body or "__webpack_require__" in scan_body \
            or any(".chunk." in item for item in chunks):
        framework = "webpack"
    elif routes or postmessage_listeners or graphql_operations or role_checks:
        framework = "spa"
    else:
        framework = "unknown"

    return {
        "framework": framework,
        "next_data": next_data,
        "routes": routes,
        "manifests": manifests,
        "chunks": chunks,
        "markers": markers,
        "next_data_urls": next_data_urls,
        "server_actions": server_actions,
        "postmessage_listeners": postmessage_listeners,
        "graphql_operations": graphql_operations,
        "role_checks": role_checks,
        "surface_hints": surface_hints,
    }


def _clean_js_path(raw: str) -> str | None:
    path = re.sub(r"\$\{[^}]*\}", "{param}", str(raw or "").strip())
    if not path.startswith("/") or path in {"/", "//"}:
        return None
    path_only = path.split("?", 1)[0].lower()
    if path_only.endswith(_SKIP_EXTENSIONS):
        return None
    if re.match(r"^/[a-z0-9_\-]+$", path_only) and "." in path_only:
        return None
    if len(path) > 300:
        return None
    return path


def _add_spa_routes_to_endpoints(
    base_url: str,
    base_host: str,
    spa_meta: dict[str, Any],
    endpoints: list[dict[str, Any]],
    hosts: set[str],
    seen: set[tuple[str, str]],
    *,
    source: str,
) -> None:
    next_data = spa_meta.get("next_data") or {}
    next_norm_page = str(next_data.get("normalized_page") or "")
    next_query_keys = list(next_data.get("query_keys") or [])
    placeholders = (set(_ROUTE_PLACEHOLDER_RE.findall(next_norm_page))
                    if next_norm_page else set())

    for route in spa_meta.get("routes") or []:
        if not base_host or len(endpoints) >= MAX_ENDPOINTS:
            break
        if str(route).lower().endswith(_SKIP_EXTENSIONS):
            continue
        norm = _norm_path(route)
        key = (base_host, norm)
        params: list[tuple[str, str]] = []
        if next_norm_page and norm == _norm_path(next_norm_page) and next_query_keys:
            params = [
                (k, "path" if k in placeholders else "query")
                for k in next_query_keys
            ]
        if key in seen and not params:
            continue
        seen.add(key)
        endpoints.append(_endpoint("GET", base_host, norm, params, source))
        hosts.add(base_host)

    data_candidates = list(spa_meta.get("next_data_urls") or [])
    build_id = str(next_data.get("build_id") or "")
    if next_data.get("gssp") and build_id and next_norm_page:
        suffix = "/index.json" if next_norm_page == "/" else f"{next_norm_page}.json"
        data_candidates.append(
            _resolve_spa_url(f"/_next/data/{build_id}{suffix}", base_url)
        )

    for data_url in data_candidates:
        if len(endpoints) >= MAX_ENDPOINTS:
            break
        resolved = data_url if "://" in data_url else _resolve_spa_url(data_url, base_url)
        if "://" in resolved:
            host, path = _parse_url_parts(resolved)
            params = _query_params_from_url(resolved)
        else:
            host, path = base_host, _norm_path(resolved)
            params = []
        if not host or path.lower().endswith(_SKIP_EXTENSIONS):
            continue
        key = (host, path)
        if key in seen:
            continue
        seen.add(key)
        endpoints.append(_endpoint("GET", host, path, params, source))
        hosts.add(host)


def parse_js(base_url: str, text: str) -> dict[str, Any]:
    base_host, _ = _parse_url_parts(base_url)
    body = _as_text(text, MAX_SPA_BODY_CHARS)
    endpoints: list[dict[str, Any]] = []
    hosts: set[str] = {base_host} if base_host else set()
    seen: set[tuple[str, str]] = set()

    def add_url(url: str, source: str = "js") -> None:
        url = url.rstrip(".,;:!?)]}")
        if not url.startswith(("http://", "https://")):
            return
        host, path = _parse_url_parts(url)
        if not host or len(endpoints) >= MAX_ENDPOINTS:
            return
        if path.lower().endswith(_SKIP_EXTENSIONS):
            return
        key = (host, path)
        if key in seen:
            return
        seen.add(key)
        endpoints.append(_endpoint(
            "GET", host, path, _query_params_from_url(url), source))
        hosts.add(host)

    for match in _ABS_URL_RE.finditer(body):
        if len(endpoints) >= MAX_ENDPOINTS:
            break
        add_url(match.group(0))
    for match in _JS_PATH_RE.finditer(body):
        if len(endpoints) >= MAX_ENDPOINTS:
            break
        raw = match.group(1)
        cleaned = _clean_js_path(raw)
        if cleaned is None or not base_host:
            continue
        path, _, query = cleaned.partition("?")
        key = (base_host, _norm_path(path))
        if key in seen:
            continue
        seen.add(key)
        params = _query_params_from_url("http://x/?" + query) if query else []
        endpoints.append(_endpoint(
            "GET", base_host, path, params, "js"))

    spa_meta = parse_spa_metadata(body, base_url)
    _add_spa_routes_to_endpoints(
        base_url, base_host, spa_meta, endpoints, hosts, seen, source="js"
    )
    inv = _inventory("js", "js", endpoints, hosts, recognized=True)
    inv["spa_metadata"] = spa_meta
    inv["surface_hints"] = spa_meta["surface_hints"]
    inv["client_tokens"] = classify_client_tokens(body)
    return inv


def parse_html(base_url: str, text: str) -> dict[str, Any]:
    base_host, _ = _parse_url_parts(base_url)
    full_text = _as_text(text)
    body = full_text[:MAX_SPA_BODY_CHARS]
    endpoints: list[dict[str, Any]] = []
    hosts: set[str] = {base_host} if base_host else set()
    seen_links: set[tuple[str, str]] = set()

    def resolve(raw: str) -> str | None:
        value = str(raw or "").strip()
        if not value or value.startswith(("#", "javascript:", "mailto:",
                                          "data:", "tel:")):
            return None
        try:
            return urljoin(base_url, value)
        except ValueError:
            return None

    for match in _HTML_LINK_RE.finditer(body):
        if len(endpoints) >= MAX_ENDPOINTS - 20:
            break
        resolved = resolve(match.group(1) or match.group(2) or "")
        if not resolved:
            continue
        host, path = _parse_url_parts(resolved)
        if not host:
            continue
        key = (host, path)
        if key in seen_links:
            continue
        seen_links.add(key)
        endpoints.append(_endpoint(
            "GET", host, path, _query_params_from_url(resolved), "html"))
        hosts.add(host)

    for form_attrs, form_inner in _iter_form_spans(body):
        if len(endpoints) >= MAX_ENDPOINTS:
            break
        attrs: dict[str, str] = {}
        for attr in _HTML_ATTR_RE.finditer(form_attrs):
            value = (attr.group(2) if attr.group(2) is not None else
                     attr.group(3) if attr.group(3) is not None else
                     attr.group(4) or "")
            attrs[attr.group(1).lower()] = value
        action = resolve(attrs.get("action") or base_url)
        if not action:
            continue
        method = _norm_method(attrs.get("method") or "GET")
        host, path = _parse_url_parts(action)
        if not host:
            continue
        params = _query_params_from_url(action)
        for tag in _HTML_INPUT_RE.finditer(form_inner):
            input_attrs: dict[str, str] = {}
            for attr in _HTML_ATTR_RE.finditer(tag.group(0)):
                value = (attr.group(2) if attr.group(2) is not None else
                         attr.group(3) if attr.group(3) is not None else
                         attr.group(4) or "")
                input_attrs[attr.group(1).lower()] = value
            name = input_attrs.get("name", "").strip()
            if name:
                params.append((name[:120], "form"))
            if len(params) >= MAX_PARAMS:
                break
        endpoints.append(_endpoint(method, host, path, params, "html"))
        hosts.add(host)

    spa_meta = parse_spa_metadata(full_text, base_url)
    _add_spa_routes_to_endpoints(
        base_url, base_host, spa_meta, endpoints, hosts, seen_links, source="spa"
    )
    inv = _inventory("html", "html", endpoints, hosts, recognized=True)
    inv["spa_metadata"] = spa_meta
    inv["surface_hints"] = spa_meta["surface_hints"]
    inv["client_tokens"] = classify_client_tokens(body)
    return inv


_parse_html = parse_html


def detect_document(url: str, content_type: str, body: Any) -> str:
    path = ""
    try:
        path = (urlsplit(str(url or "")).path or "").lower()
    except ValueError:
        path = ""
    ctype = str(content_type or "").lower()
    if isinstance(body, bytes):
        text = body[:200_000].decode("utf-8", "replace")
    else:
        text = str(body or "")[:200_000]
    stripped = text.lstrip()

    if path.endswith("/robots.txt") or path == "/robots.txt":
        return "robots"
    if "sitemap" in path and path.endswith((".xml", ".xml.gz", ".txt")):
        return "sitemap"
    if ("openapi" in path or "swagger" in path) and (
            "json" in ctype or "yaml" in ctype or not ctype
            or path.endswith((".json", ".yaml", ".yml"))):
        return "openapi"
    if path.endswith((".js", ".mjs")) or "javascript" in ctype \
            or "ecmascript" in ctype:
        return "js"
    if "application/json" in ctype or "text/json" in ctype \
            or stripped.startswith("{") or stripped.startswith("["):
        parsed: Any = None
        try:
            parsed = json.loads(text)
        except ValueError:
            parsed = None
        if isinstance(parsed, dict):
            if "openapi" in parsed or "swagger" in parsed \
                    or ("paths" in parsed and "info" in parsed):
                return "openapi"
            if "__schema" in parsed or (
                    isinstance(parsed.get("data"), dict)
                    and "__schema" in parsed["data"]):
                return "graphql"
        if path.endswith("/graphql") or path.endswith("/graphql/"):
            return "graphql"
        return "json"
    if "xml" in ctype or stripped.startswith("<urlset") \
            or stripped.startswith("<sitemapindex") \
            or "<urlset" in stripped[:500] or "<sitemapindex" in stripped[:500]:
        if "urlset" in stripped[:1000] or "sitemapindex" in stripped[:1000] \
                or _LOC_RE.search(stripped[:4000]):
            return "sitemap"
        return "xml"
    if "text/html" in ctype or "application/xhtml" in ctype \
            or stripped[:200].lower().startswith(("<!doctype html", "<html")):
        return "html"
    return "other"


_ABS_HOST_RE = re.compile(
    r"(?:https?:)?//([A-Za-z0-9](?:[A-Za-z0-9.\-]{0,250}[A-Za-z0-9])?)")
_SCRIPT_SRC_RE = re.compile(
    r"""<script\b[^>]*?\bsrc\s*=\s*(?:"([^"]{1,500})"|'([^']{1,500})')""",
    re.I)
_ASSET_LINK_RE = re.compile(
    r"""<(?:script|link)\b[^>]*?\b(?:src|href)\s*=\s*(?:"([^"]{1,500})"|'([^']{1,500})')""",
    re.I)


def extract_hosts(base_url: str, body: Any) -> list[str]:
    """Extract hostnames from response text, relative to base_url."""
    text = body.decode("utf-8", "replace") if isinstance(body, bytes) \
        else str(body or "")
    hosts: set[str] = set()
    base_host = _norm_host_from_url(base_url)
    if base_host:
        hosts.add(base_host)
    for match in _ABS_HOST_RE.finditer(text[:400_000]):
        host = _norm_host(match.group(1))
        if host and "." in host:
            hosts.add(host)
    return sorted(hosts)


def extract_js_assets(base_url: str, headers: dict[str, Any] | None,
                      body: Any) -> list[str]:
    """Return absolute same/in-scope-looking JS bundle URLs in an HTML/JS body."""
    text = _as_text(body, MAX_SPA_BODY_CHARS)
    header_map = {str(k).lower(): str(v) for k, v in (headers or {}).items()}
    content_type = header_map.get("content-type", "").lower()
    urls: list[str] = []
    seen: set[str] = set()
    candidates: list[str] = []
    is_html = ("html" in content_type or "<script" in text[:5000].lower()
               or "<link" in text[:5000].lower())
    if is_html:
        for match in _ASSET_LINK_RE.finditer(text):
            raw = match.group(1) or match.group(2) or ""
            if raw.strip():
                candidates.append(raw.strip())
    try:
        base_path = (urlsplit(str(base_url or "")).path or "").lower()
    except ValueError:
        base_path = ""
    is_js = ("javascript" in content_type or "ecmascript" in content_type
             or base_path.endswith((".js", ".mjs")))
    if is_html or is_js:
        for pattern in (_SPA_ASSET_PATH_RE, _DYNAMIC_IMPORT_RE,
                        _CHUNK_OR_MANIFEST_RE):
            for match in pattern.finditer(text):
                raw = match.group(1).strip()
                if raw:
                    candidates.append(raw)
    for raw in candidates:
        if raw.startswith(("data:", "javascript:", "#")):
            continue
        absolute = _resolve_spa_url(raw, base_url)
        if not absolute or "://" not in absolute:
            try:
                absolute = urljoin(base_url, raw)
            except ValueError:
                continue
        try:
            path = (urlsplit(absolute).path or "").lower()
        except ValueError:
            path = ""
        if not (path.endswith((".js", ".mjs")) or path.endswith(".js.map")):
            continue
        if path.endswith(".js.map"):
            continue
        if absolute not in seen:
            seen.add(absolute)
            urls.append(absolute)
            if len(urls) >= MAX_SPA_CHUNKS:
                break
    return urls


def parse_response(url: str, status: int, headers: dict[str, Any] | None,
                   body: Any) -> dict[str, Any]:
    header_map = {str(key).lower(): str(value)
                  for key, value in (headers or {}).items()}
    content_type = header_map.get("content-type", "")
    text = body[:400_000].decode("utf-8", "replace") if isinstance(body, bytes) \
        else str(body or "")[:400_000]
    document = detect_document(url, content_type, text)
    if not (200 <= int(status or 0) < 300):
        host = _norm_host_from_url(url)
        return _inventory(document, "response", [],
                          [host] if host else [], recognized=False)
    try:
        if document == "robots":
            return parse_robots(url, text)
        if document == "sitemap":
            return parse_sitemap(url, text)
        if document == "openapi":
            return parse_openapi(url, text)
        if document == "graphql":
            return parse_graphql_introspection(url, text)
        if document == "js":
            return parse_js(url, text)
        if document == "html":
            return _parse_html(url, text)
    except Exception:
        host = _norm_host_from_url(url)
        return _inventory(document, "response", [],
                          [host] if host else [], recognized=False)
    host = _norm_host_from_url(url)
    return _inventory(document, "response", [], [host] if host else [],
                      recognized=False)


def recon_probe_targets(base_url: str) -> list[dict[str, Any]]:
    base = str(base_url or "").strip()
    try:
        parsed = urlsplit(base)
    except ValueError:
        return []
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        return []
    root = f"{parsed.scheme}://{parsed.netloc}"
    introspection = (
        '{"query": "query IntrospectionQuery { __schema { queryType { name } '
        'mutationType { name } types { name kind fields { name args { name } '
        'type { name kind ofType { name kind } } } } } }"}')
    return [
        {"purpose": "robots", "method": "GET",
         "url": f"{root}/robots.txt"},
        {"purpose": "sitemap", "method": "GET",
         "url": f"{root}/sitemap.xml"},
        {"purpose": "openapi", "method": "GET",
         "url": f"{root}/openapi.json"},
        {"purpose": "swagger", "method": "GET",
         "url": f"{root}/swagger.json"},
        {"purpose": "well_known_openapi", "method": "GET",
         "url": f"{root}/.well-known/openapi.json"},
        {"purpose": "graphql_introspection", "method": "POST",
         "url": f"{root}/graphql",
         "headers": {"Content-Type": "application/json"},
         "body": introspection},
    ]


class SurfaceGraph:
    """Canonical, deterministically ordered hosts/endpoints/parameters."""

    def __init__(self) -> None:
        self.hosts: set[str] = set()
        self.endpoints: dict[tuple[str, str, str], dict[str, Any]] = {}

    def add_host(self, host: str) -> str:
        normalized = _norm_host(host)
        if normalized:
            self.hosts.add(normalized)
        return normalized

    def add_endpoint(self, method: str, host: str, path: str, params: Any = (),
                     source: str = "") -> str:
        normalized_host = self.add_host(host)
        normalized_method = _norm_method(method)
        normalized_path = _norm_path(path)
        if not normalized_host:
            return ""
        key = (normalized_host, normalized_path, normalized_method)
        incoming = _normalize_params(params)
        existing = self.endpoints.get(key)
        if existing is None:
            sources = {part for part in str(source or "").split(",") if part}
            self.endpoints[key] = {
                "method": normalized_method,
                "host": normalized_host,
                "path": normalized_path,
                "params": [{"name": name, "location": location}
                           for name, location in incoming],
                "source": ",".join(sorted(sources)),
            }
        else:
            merged = sorted(set(
                [(item["name"], item["location"]) for item in existing["params"]]
                + incoming))[:MAX_PARAMS]
            existing["params"] = [{"name": name, "location": location}
                                  for name, location in merged]
            sources = {part for part in existing.get("source", "").split(",")
                       if part}
            sources.update(part for part in str(source or "").split(",") if part)
            existing["source"] = ",".join(sorted(sources))
        return f"{normalized_method} {normalized_host}{normalized_path}"

    def merge_inventory(self, inventory: dict[str, Any] | None) -> "SurfaceGraph":
        if not isinstance(inventory, dict):
            return self
        for host in inventory.get("hosts") or []:
            self.add_host(str(host))
        for item in inventory.get("endpoints") or []:
            if not isinstance(item, dict):
                continue
            host = str(item.get("host") or "")
            if not host and item.get("url"):
                host = _norm_host_from_url(str(item["url"]))
            self.add_endpoint(
                str(item.get("method") or "GET"), host,
                str(item.get("path") or "/"), item.get("params") or (),
                str(item.get("source") or inventory.get("source") or ""))
        return self

    def endpoint_rows(self) -> list[str]:
        return sorted(f"{item['method']} {item['host']}{item['path']}"
                      for item in self.endpoints.values())

    def to_dict(self) -> dict[str, Any]:
        ordered = [self.endpoints[key] for key in sorted(self.endpoints)]
        return {
            "hosts": sorted(self.hosts),
            "endpoints": ordered,
            "endpoint_rows": self.endpoint_rows(),
            "counts": {
                "hosts": len(self.hosts),
                "endpoints": len(ordered),
                "params": sum(len(item["params"]) for item in ordered),
            },
        }


def _event_in_run(event: Any, run_id: str | None) -> bool:
    if not run_id:
        return True
    return str((event.payload or {}).get("run_id") or "") == str(run_id)


def project_surface(store: Any, run_id: str | None = None) -> SurfaceGraph:
    graph = SurfaceGraph()
    events = store.events_by_type("surface.inventory")
    for event in events:
        if not _event_in_run(event, run_id):
            continue
        graph.merge_inventory(event.payload)
    return graph
