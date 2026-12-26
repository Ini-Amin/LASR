"""Deterministic recon parsers and a canonical surface graph.

This module is stdlib-only and does no network I/O. HTTP responses and
explicit recon tools feed normalized inventory records into ``surface.inventory``
events; ``SurfaceGraph`` and ``project_surface`` replay those records into a
sorted, deduplicated map of hosts, endpoints, and parameters.
"""
from __future__ import annotations

import json
import bisect
import re
import xml.etree.ElementTree as ET
from typing import Any, Iterable
from urllib.parse import parse_qsl, urljoin, urlsplit

MAX_ENDPOINTS = 200
MAX_PARAMS = 60
MAX_LINKS = 160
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


def _iter_form_spans(body: str):
    """Yield (attrs, inner) for <form ...>...</form> spans without regex
    backtracking (a linear scan instead of <form...>(.*?)</form>)."""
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
        attrs = body[after:tag_end]
        if len(attrs) > 600:
            pos = tag_end + 1
            continue
        close_index = bisect.bisect_right(closes, tag_end)
        if close_index >= len(closes):
            pos = tag_end + 1
            continue
        close = closes[close_index]
        yield attrs, body[tag_end + 1:close]
        pos = close + 7


def _norm_host_from_url(url: str) -> str:
    try:
        parsed = urlsplit(str(url or "").strip())
    except ValueError:
        return ""
    return (parsed.netloc or "").lower().rstrip(".")


def _norm_host(host: str) -> str:
    return str(host or "").strip().lower().rstrip(".")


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
    return (parsed.netloc or "").lower(), _norm_path(parsed.path)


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


def parse_js(base_url: str, text: str) -> dict[str, Any]:
    base_host, _ = _parse_url_parts(base_url)
    body = str(text or "")[:300_000]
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
    return _inventory("js", "js", endpoints, hosts, recognized=True)


def _parse_html(base_url: str, text: str) -> dict[str, Any]:
    base_host, _ = _parse_url_parts(base_url)
    body = str(text or "")[:300_000]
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
    return _inventory("html", "html", endpoints, hosts, recognized=True)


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
    text = body.decode("utf-8", "replace") if isinstance(body, bytes) \
        else str(body or "")
    header_map = {str(k).lower(): str(v) for k, v in (headers or {}).items()}
    content_type = header_map.get("content-type", "").lower()
    urls: list[str] = []
    seen: set[str] = set()
    candidates: list[str] = []
    if "html" in content_type or "<script" in text[:5000].lower() \
            or "<link" in text[:5000].lower():
        for match in _ASSET_LINK_RE.finditer(text[:400_000]):
            raw = match.group(1) or match.group(2) or ""
            if raw.strip():
                candidates.append(raw.strip())
    for raw in candidates:
        if raw.startswith(("data:", "javascript:", "#")):
            continue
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
