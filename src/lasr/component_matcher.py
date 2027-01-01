"""Component/stack fingerprinter and offline-first CVE/OSV advisory matcher.

Pure Python standard library module that:
1. Extracts detected software components (name, version, ecosystem, source)
   from EventStore HTTP/JS/browser observations, raw text/headers, or local
   dependency manifests (``package.json``, ``requirements.txt``, ``go.mod``,
   ``composer.json``, ``Cargo.toml``).
2. Matches versioned components against:
   - Built-in curated high-signal version-range CVE rules (offline)
   - Operator-supplied local GHSA, CISA KEV, and EPSS files (via ``vulnintel``)
   - Optional SSRF-safe live OSV.dev batch queries (``allow_online=True``)
3. Enriches candidate advisories with OWASP/CWE/WSTG taxonomy labels. Matches
   are version-based candidates and always require live verification.
"""
from __future__ import annotations

import argparse
import json
import re
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Mapping, Sequence

from .network_guard import GuardedHTTPHandler, GuardedHTTPSHandler, NetworkGuard
from .secret_hygiene import redact_value
from .store import EventStore
from .taxonomy import classify_text
from .vulnintel import load_epss, load_ghsa, load_kev

OSV_QUERYBATCH_URL = "https://api.osv.dev/v1/querybatch"
MAX_COMPONENTS = 200
MAX_ONLINE_BATCH = 50
MAX_OSV_RESPONSE_BYTES = 524_288


class ComponentMatchError(ValueError):
    """Validation or I/O error in component fingerprinting/matching."""


_HEADER_PRODUCT_RE = re.compile(
    r"\b([A-Za-z][A-Za-z0-9._-]{1,40})/([0-9]+(?:\.[0-9]+){1,3}(?:[-+][A-Za-z0-9._-]+)?)"
)
_META_GENERATOR_RE = re.compile(
    r"""<meta[^>]+name=["']generator["'][^>]+content=["']([^"']{2,120})["']""",
    re.I,
)
_META_GEN_REV_RE = re.compile(
    r"""<meta[^>]+content=["']([^"']{2,120})["'][^>]+name=["']generator["']""",
    re.I,
)
_BODY_VERSION_PATTERNS: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    ("jquery", "npm", re.compile(r"\bjquery(?:\.min)?(?:\.js)?[\s/@v=-]+([0-9]+\.[0-9]+(?:\.[0-9]+)?)", re.I)),
    ("lodash", "npm", re.compile(r"\blodash(?:\.min)?(?:\.js)?[\s/@v=-]+([0-9]+\.[0-9]+(?:\.[0-9]+)?)", re.I)),
    ("dompurify", "npm", re.compile(r"\bdompurify(?:\.min)?(?:\.js)?[\s/@v=-]+([0-9]+\.[0-9]+(?:\.[0-9]+)?)", re.I)),
    ("axios", "npm", re.compile(r"\baxios[\s/@v=-]+([0-9]+\.[0-9]+(?:\.[0-9]+)?)", re.I)),
    ("next", "npm", re.compile(r"\bnext(?:\.js)?[\s/@v=-]+([0-9]+\.[0-9]+(?:\.[0-9]+)?)", re.I)),
    ("react", "npm", re.compile(r"\breact(?:-dom)?(?:\.production)?[\s/@v=-]+([0-9]+\.[0-9]+(?:\.[0-9]+)?)", re.I)),
    ("vue", "npm", re.compile(r"\bvue(?:\.runtime)?(?:\.min)?[\s/@v=-]+([0-9]+\.[0-9]+(?:\.[0-9]+)?)", re.I)),
    ("angular", "npm", re.compile(r"\bangular(?:js)?(?:\.min)?[\s/@v=-]+([0-9]+\.[0-9]+(?:\.[0-9]+)?)", re.I)),
    ("bootstrap", "npm", re.compile(r"\bbootstrap(?:\.bundle)?(?:\.min)?[\s/@v=-]+([0-9]+\.[0-9]+(?:\.[0-9]+)?)", re.I)),
    ("moment", "npm", re.compile(r"\bmoment(?:\.min)?\.js[\s/@v=-]+([0-9]+\.[0-9]+(?:\.[0-9]+)?)", re.I)),
    ("wordpress", "wordpress", re.compile(r"\bwordpress[\s/v]+([0-9]+\.[0-9]+(?:\.[0-9]+)?)", re.I)),
    ("drupal", "drupal", re.compile(r"\bdrupal[\s/v]+([0-9]+\.[0-9]+(?:\.[0-9]+)?)", re.I)),
)
_STACK_MARKERS: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    ("sfcc-demandware", "ecommerce", re.compile(r"/on/demandware\.store/|/dw/shop/v\d+|window\.dw\b", re.I)),
    ("next", "npm", re.compile(r"/_next/static/|__NEXT_DATA__", re.I)),
    ("wordpress", "wordpress", re.compile(r"/wp-content/|/wp-includes/", re.I)),
    ("shopify", "ecommerce", re.compile(r"cdn\.shopify\.com|Shopify\.theme", re.I)),
)
_HEADER_ECOSYSTEM_HINTS: dict[str, str] = {
    "express": "npm",
    "next.js": "npm",
    "next": "npm",
    "php": "php",
    "nginx": "web_server",
    "apache": "web_server",
    "openssl": "openssl",
    "tomcat": "Maven",
    "jetty": "Maven",
    "asp.net": "NuGet",
    "gunicorn": "PyPI",
    "uvicorn": "PyPI",
    "werkzeug": "PyPI",
    "django": "PyPI",
    "flask": "PyPI",
}

# Built-in offline curated high-signal version-range rules.
# Each entry specifies: component (lowercase), ecosystem, min_inc, max_exc,
# cve, severity, title, cwe_ids.
_CURATED_ADVISORIES: tuple[dict[str, Any], ...] = (
    {
        "component": "jquery",
        "ecosystem": "npm",
        "min_inc": "1.2.0",
        "max_exc": "3.5.0",
        "cve": "CVE-2020-11022",
        "severity": "medium",
        "title": "jQuery HTML parsing XSS via htmlPrefilter (< 3.5.0)",
        "cwe_ids": ["CWE-79"],
    },
    {
        "component": "lodash",
        "ecosystem": "npm",
        "min_inc": "0.0.0",
        "max_exc": "4.17.21",
        "cve": "CVE-2021-23337",
        "severity": "high",
        "title": "Lodash template command injection / prototype pollution (< 4.17.21)",
        "cwe_ids": ["CWE-94", "CWE-1321"],
    },
    {
        "component": "dompurify",
        "ecosystem": "npm",
        "min_inc": "0.0.0",
        "max_exc": "3.1.3",
        "cve": "CVE-2024-47875",
        "severity": "high",
        "title": "DOMPurify nesting-based mXSS sanitizer bypass (< 3.1.3)",
        "cwe_ids": ["CWE-79"],
    },
    {
        "component": "next",
        "ecosystem": "npm",
        "min_inc": "11.1.4",
        "max_exc": "14.2.25",
        "cve": "CVE-2025-29927",
        "severity": "critical",
        "title": "Next.js middleware authorization bypass via x-middleware-subrequest (< 14.2.25)",
        "cwe_ids": ["CWE-285"],
    },
    {
        "component": "next",
        "ecosystem": "npm",
        "min_inc": "15.0.0",
        "max_exc": "15.2.3",
        "cve": "CVE-2025-29927",
        "severity": "critical",
        "title": "Next.js 15.x middleware authorization bypass via x-middleware-subrequest (< 15.2.3)",
        "cwe_ids": ["CWE-285"],
    },
    {
        "component": "express",
        "ecosystem": "npm",
        "min_inc": "0.0.0",
        "max_exc": "4.19.2",
        "cve": "CVE-2024-29041",
        "severity": "medium",
        "title": "Express.js open redirect in res.location() / res.redirect() (< 4.19.2)",
        "cwe_ids": ["CWE-601"],
    },
    {
        "component": "axios",
        "ecosystem": "npm",
        "min_inc": "0.0.0",
        "max_exc": "1.7.4",
        "cve": "CVE-2024-39338",
        "severity": "high",
        "title": "Axios SSRF and credential leakage on unexpected path-relative URLs (< 1.7.4)",
        "cwe_ids": ["CWE-918"],
    },
    {
        "component": "django",
        "ecosystem": "PyPI",
        "min_inc": "4.2.0",
        "max_exc": "4.2.15",
        "cve": "CVE-2024-42005",
        "severity": "high",
        "title": "Django QuerySet.values()/values_list() SQL injection in JSONField (< 4.2.15)",
        "cwe_ids": ["CWE-89"],
    },
    {
        "component": "requests",
        "ecosystem": "PyPI",
        "min_inc": "0.0.0",
        "max_exc": "2.32.0",
        "cve": "CVE-2024-35195",
        "severity": "medium",
        "title": "Python requests Session TLS verify=False persistence across host requests (< 2.32.0)",
        "cwe_ids": ["CWE-295"],
    },
    {
        "component": "apache",
        "ecosystem": "web_server",
        "min_inc": "2.4.0",
        "max_exc": "2.4.60",
        "cve": "CVE-2024-38476",
        "severity": "high",
        "title": "Apache HTTP Server mod_proxy / backend response header confusion (< 2.4.60)",
        "cwe_ids": ["CWE-829"],
    },
    {
        "component": "nginx",
        "ecosystem": "web_server",
        "min_inc": "1.25.0",
        "max_exc": "1.25.4",
        "cve": "CVE-2024-24989",
        "severity": "medium",
        "title": "nginx HTTP/3 QUIC null pointer dereference (< 1.25.4)",
        "cwe_ids": ["CWE-476"],
    },
    {
        "component": "php",
        "ecosystem": "php",
        "min_inc": "8.2.0",
        "max_exc": "8.2.20",
        "cve": "CVE-2024-4577",
        "severity": "critical",
        "title": "PHP CGI argument injection on Windows locales (< 8.2.20)",
        "cwe_ids": ["CWE-78"],
    },
)


def _norm_component_name(name: str) -> str:
    cleaned = str(name or "").strip().lower()
    if cleaned in ("apache-httpd", "httpd"):
        return "apache"
    if cleaned in ("next.js", "nextjs"):
        return "next"
    if cleaned == "expressjs":
        return "express"
    return cleaned


def _parse_version_tuple(version: str) -> tuple[int, ...] | None:
    text = str(version or "").strip().lstrip("vV")
    if not text:
        return None
    base = re.split(r"[-+]", text, maxsplit=1)[0]
    parts = base.split(".")
    nums: list[int] = []
    for part in parts[:4]:
        m = re.match(r"^(\d+)", part.strip())
        if not m:
            break
        nums.append(int(m.group(1)))
    if not nums:
        return None
    while len(nums) < 3:
        nums.append(0)
    return tuple(nums)


def _version_in_range(
    version: str,
    *,
    min_inc: str | None = None,
    max_exc: str | None = None,
    max_inc: str | None = None,
) -> bool:
    v = _parse_version_tuple(version)
    if v is None:
        return False
    if min_inc:
        lo = _parse_version_tuple(min_inc)
        if lo is not None and v < lo:
            return False
    if max_exc:
        hi = _parse_version_tuple(max_exc)
        if hi is not None and v >= hi:
            return False
    if max_inc:
        hi_i = _parse_version_tuple(max_inc)
        if hi_i is not None and v > hi_i:
            return False
    return True


def _add_component(
    bucket: dict[tuple[str, str], dict[str, Any]],
    *,
    name: str,
    version: str,
    ecosystem: str,
    source: str,
    confidence: str = "medium",
) -> None:
    norm = _norm_component_name(name)
    ver = str(version or "").strip()
    if not norm or len(norm) > 80:
        return
    key = (norm, ver)
    existing = bucket.get(key)
    if existing is None:
        if len(bucket) >= MAX_COMPONENTS:
            return
        bucket[key] = {
            "name": norm,
            "version": ver or None,
            "ecosystem": ecosystem or _HEADER_ECOSYSTEM_HINTS.get(norm, "unknown"),
            "confidence": confidence,
            "sources": [str(redact_value(source))[:160]] if source else [],
        }
    else:
        if source:
            safe_src = str(redact_value(source))[:160]
            if safe_src not in existing["sources"] and len(existing["sources"]) < 8:
                existing["sources"].append(safe_src)


def extract_components_from_headers(
    headers: Mapping[str, Any] | None, *, source: str = "http_headers",
) -> list[dict[str, Any]]:
    """Extract software components and versions from HTTP response headers."""
    if not isinstance(headers, Mapping):
        return []
    bucket: dict[tuple[str, str], dict[str, Any]] = {}
    low = {str(k).lower(): str(v) for k, v in headers.items() if v is not None}

    for hdr_name in ("server", "x-powered-by", "x-generator", "via"):
        val = low.get(hdr_name, "")
        if not val or val == "[REDACTED]":
            continue
        matched_any = False
        for m in _HEADER_PRODUCT_RE.finditer(val):
            matched_any = True
            prod = _norm_component_name(m.group(1))
            _add_component(
                bucket,
                name=prod,
                version=m.group(2),
                ecosystem=_HEADER_ECOSYSTEM_HINTS.get(prod, "web_server"),
                source=f"{source}:{hdr_name}",
                confidence="high",
            )
        if not matched_any and hdr_name == "x-powered-by":
            token = val.split(",", 1)[0].strip().lower()
            if token in ("express", "next.js", "php", "asp.net"):
                prod = _norm_component_name(token)
                _add_component(
                    bucket,
                    name=prod,
                    version="",
                    ecosystem=_HEADER_ECOSYSTEM_HINTS.get(prod, "unknown"),
                    source=f"{source}:{hdr_name}",
                    confidence="medium",
                )
    if "x-aspnet-version" in low:
        _add_component(
            bucket,
            name="asp.net",
            version=low["x-aspnet-version"].strip(),
            ecosystem="NuGet",
            source=f"{source}:x-aspnet-version",
            confidence="high",
        )
    if "x-nextjs-cache" in low or "x-nextjs-matched-path" in low:
        _add_component(
            bucket, name="next", version="", ecosystem="npm",
            source=f"{source}:x-nextjs", confidence="medium",
        )
    if "x-dw-request-base-id" in low or "x-salesforce-si" in low:
        _add_component(
            bucket, name="sfcc-demandware", version="", ecosystem="ecommerce",
            source=f"{source}:x-dw", confidence="high",
        )
    return list(bucket.values())


def extract_components_from_body(
    text: str, *, source: str = "body",
) -> list[dict[str, Any]]:
    """Extract software components and versions from HTML/JS response text."""
    if not isinstance(text, str) or not text:
        return []
    sample = text[:262_144]
    bucket: dict[tuple[str, str], dict[str, Any]] = {}

    for pat in (_META_GENERATOR_RE, _META_GEN_REV_RE):
        for m in pat.finditer(sample):
            gen = m.group(1).strip()
            vm = re.match(r"^([A-Za-z][A-Za-z0-9._ -]{1,40}?)\s+([0-9]+(?:\.[0-9]+){1,3})", gen)
            if vm:
                prod = _norm_component_name(vm.group(1).replace(" ", "-"))
                _add_component(
                    bucket, name=prod, version=vm.group(2),
                    ecosystem=_HEADER_ECOSYSTEM_HINTS.get(prod, prod),
                    source=f"{source}:meta_generator", confidence="high",
                )

    for comp_name, eco, pat in _BODY_VERSION_PATTERNS:
        bm = pat.search(sample)
        if bm:
            _add_component(
                bucket, name=comp_name, version=bm.group(1),
                ecosystem=eco, source=f"{source}:version_banner", confidence="medium",
            )

    for comp_name, eco, pat in _STACK_MARKERS:
        if pat.search(sample) and not any(k[0] == comp_name for k in bucket):
            _add_component(
                bucket, name=comp_name, version="",
                ecosystem=eco, source=f"{source}:stack_marker", confidence="low",
            )
    return list(bucket.values())


def extract_components_from_manifest(
    path: str | Path,
) -> list[dict[str, Any]]:
    """Extract dependency name/version pairs from a local package manifest."""
    fpath = Path(path).expanduser().resolve()
    if not fpath.is_file():
        raise ComponentMatchError(f"manifest file does not exist: {path}")
    fname = fpath.name.lower()
    try:
        text = fpath.read_text(encoding="utf-8", errors="replace")[:1_048_576]
    except OSError as exc:
        raise ComponentMatchError(f"cannot read manifest: {exc}") from exc

    bucket: dict[tuple[str, str], dict[str, Any]] = {}

    def _clean_ver(raw: str) -> str:
        s = str(raw or "").strip()
        m = re.search(r"([0-9]+(?:\.[0-9]+){1,3})", s)
        return m.group(1) if m else ""

    if fname == "package.json":
        try:
            data = json.loads(text)
        except json.JSONDecodeError as exc:
            raise ComponentMatchError(f"invalid package.json: {exc}") from exc
        if isinstance(data, dict):
            for section in ("dependencies", "devDependencies", "peerDependencies"):
                deps = data.get(section)
                if isinstance(deps, dict):
                    for pkg, ver in deps.items():
                        _add_component(
                            bucket, name=str(pkg), version=_clean_ver(str(ver)),
                            ecosystem="npm", source=f"{fname}:{section}",
                            confidence="high",
                        )
    elif fname == "requirements.txt" or fname.endswith("-requirements.txt"):
        for line in text.splitlines():
            clean = line.split("#", 1)[0].strip()
            if not clean or clean.startswith(("-", "git+", "http")):
                continue
            m = re.match(r"^([A-Za-z0-9._-]+)(?:\[[^\]]+\])?\s*(?:==|>=|~=)\s*([0-9][0-9A-Za-z._-]*)", clean)
            if m:
                _add_component(
                    bucket, name=m.group(1), version=_clean_ver(m.group(2)),
                    ecosystem="PyPI", source=fname, confidence="high",
                )
    elif fname == "go.mod":
        for line in text.splitlines():
            clean = line.split("//", 1)[0].strip()
            m = re.match(r"^(?:require\s+)?([A-Za-z0-9._/-]+\.[A-Za-z0-9._/-]+)\s+v([0-9][0-9A-Za-z._-]*)", clean)
            if m:
                _add_component(
                    bucket, name=m.group(1), version=_clean_ver(m.group(2)),
                    ecosystem="Go", source=fname, confidence="high",
                )
    elif fname == "composer.json":
        try:
            data = json.loads(text)
        except json.JSONDecodeError as exc:
            raise ComponentMatchError(f"invalid composer.json: {exc}") from exc
        if isinstance(data, dict):
            for section in ("require", "require-dev"):
                deps = data.get(section)
                if isinstance(deps, dict):
                    for pkg, ver in deps.items():
                        if "/" not in str(pkg) and str(pkg).lower() != "php":
                            continue
                        _add_component(
                            bucket, name=str(pkg), version=_clean_ver(str(ver)),
                            ecosystem="Packagist" if "/" in str(pkg) else "php",
                            source=f"{fname}:{section}", confidence="high",
                        )
    elif fname == "cargo.toml":
        in_deps = False
        for line in text.splitlines():
            stripped = line.strip()
            if stripped.startswith("["):
                in_deps = stripped in ("[dependencies]", "[dev-dependencies]")
                continue
            if not in_deps or not stripped or stripped.startswith("#"):
                continue
            m = re.match(r'^([A-Za-z0-9_-]+)\s*=\s*(?:"([^"]+)"|\{[^}]*version\s*=\s*"([^"]+)")', stripped)
            if m:
                _add_component(
                    bucket, name=m.group(1), version=_clean_ver(m.group(2) or m.group(3) or ""),
                    ecosystem="crates.io", source=fname, confidence="high",
                )
    else:
        raise ComponentMatchError(
            f"unsupported manifest {fname!r}; supported: package.json, "
            "requirements.txt, go.mod, composer.json, Cargo.toml"
        )
    return list(bucket.values())


_CHUNK_LIB_VERSION_RE = re.compile(
    r"(?:^|[/._@?-])("
    r"jquery|react|react-dom|next|vue|angular|lodash|axios|bootstrap|moment|"
    r"dompurify|svelte|nuxt|gatsby|webpack|sentry|posthog|keycloak|keycloak-js|"
    r"graphql|apollo|express|ember|backbone|handlebars|mustache|underscore|"
    r"marked|highlight|prism|chart|d3|three|swiper|quill|ckeditor|tinymce|"
    r"datatables|select2|alpine|htmx|tailwind|fontawesome|lucide"
    r")[/@._-]v?(\d+\.\d+(?:\.\d+){0,2})(?=[/._?-]|$)",
    re.I,
)
_NODE_MODULES_PKG_RE = re.compile(
    r"node_modules/((?:@[a-z0-9._-]+/)?[a-z0-9._-]+)(?:/|$)",
    re.I,
)
_FRAMEWORK_CHUNK_HINTS: tuple[tuple[re.Pattern[str], str, str], ...] = (
    (re.compile(r"/_next/static/", re.I), "next", "npm"),
    (re.compile(r"/_nuxt/", re.I), "nuxt", "npm"),
    (re.compile(r"/wp-content/|/wp-includes/", re.I), "wordpress", "Packagist"),
    (re.compile(r"webpack[-_]?runtime|chunk-vendors", re.I), "webpack", "npm"),
    (re.compile(r"demandware\.static|/on/demandware\.store", re.I), "salesforce-commerce-cloud", "unknown"),
    (re.compile(r"keycloak(?:\.min)?\.js", re.I), "keycloak-js", "npm"),
)


def _extract_components_from_chunk_paths(
    paths: Sequence[str], *, source: str,
) -> list[dict[str, Any]]:
    """Extract framework/library components from JS chunk URLs and sourcemap paths."""
    bucket: dict[tuple[str, str], dict[str, Any]] = {}
    for raw in paths:
        text = str(raw or "").strip()
        if not text:
            continue
        for m in _CHUNK_LIB_VERSION_RE.finditer(text):
            _add_component(
                bucket,
                name=m.group(1),
                version=m.group(2),
                ecosystem="npm",
                source=f"js_chunk:{source}",
                confidence="high",
            )
        for nm in _NODE_MODULES_PKG_RE.finditer(text):
            pkg = nm.group(1).strip()
            if pkg and len(pkg) <= 80:
                _add_component(
                    bucket,
                    name=pkg,
                    version="",
                    ecosystem="npm",
                    source=f"sourcemap:{source}",
                    confidence="medium",
                )
        for pat, cname, eco in _FRAMEWORK_CHUNK_HINTS:
            if pat.search(text):
                _add_component(
                    bucket,
                    name=cname,
                    version="",
                    ecosystem=eco,
                    source=f"chunk_path:{source}",
                    confidence="medium",
                )
    return list(bucket.values())


def extract_components_from_run(
    store: EventStore, run_id: str,
) -> list[dict[str, Any]]:
    """Aggregate fingerprinted components across all EventStore observations for a run."""
    bucket: dict[tuple[str, str], dict[str, Any]] = {}
    seen_shas: set[str] = set()
    events = store.list_events(limit=1_000_000)

    def _merge(items: Sequence[Mapping[str, Any]]) -> None:
        for item in items:
            srcs = item.get("sources") or []
            src = str(srcs[0]) if srcs else ""
            _add_component(
                bucket,
                name=str(item.get("name") or ""),
                version=str(item.get("version") or ""),
                ecosystem=str(item.get("ecosystem") or "unknown"),
                source=src,
                confidence=str(item.get("confidence") or "medium"),
            )

    def _ingest_js_report(rep: Mapping[str, Any], src_url: str) -> None:
        chunk_paths: list[str] = []
        inv = rep.get("inventory")
        if isinstance(inv, Mapping):
            for k in ("script_sources", "webpack_chunks", "source_maps"):
                vals = inv.get(k)
                if isinstance(vals, list):
                    chunk_paths.extend(str(v) for v in vals if v)
            if inv.get("next_actions"):
                _add_component(
                    bucket, name="next", version="", ecosystem="npm",
                    source=f"js_inventory:{src_url}", confidence="high",
                )
        for sm in rep.get("sourcemaps") or rep.get("source_maps_inspected") or ():
            if isinstance(sm, Mapping):
                for s_item in sm.get("sources") or sm.get("sample_sources") or ():
                    chunk_paths.append(str(s_item))
        if rep.get("url"):
            chunk_paths.append(str(rep["url"]))
        if rep.get("source_name"):
            chunk_paths.append(str(rep["source_name"]))
        if chunk_paths:
            _merge(_extract_components_from_chunk_paths(chunk_paths, source=src_url))
        # Also scan findings snippets & bodies if present
        snippet_blob = "\n".join(
            str(f.get("snippet") or "") + "\n" + str(f.get("context") or "")
            for f in (rep.get("findings") or ())[:100]
            if isinstance(f, Mapping)
        )
        if snippet_blob.strip():
            _merge(extract_components_from_body(snippet_blob, source=src_url))
        for sub_key in ("chunks", "reports", "chunk_reports"):
            sub_list = rep.get(sub_key)
            if isinstance(sub_list, list):
                for sub in sub_list[:50]:
                    if isinstance(sub, Mapping):
                        sub_u = str(sub.get("url") or sub.get("source_name") or src_url)
                        _ingest_js_report(sub, sub_u)

    for ev in events:
        p = ev.payload or {}
        if p.get("run_id") != run_id:
            continue
        if ev.event_type == "harness.evidence_recorded":
            sha = str(p.get("sha256") or "")
            tool = str(p.get("tool") or "")
            if not sha or sha in seen_shas:
                continue
            if tool not in (
                "harness_http_observation",
                "harness_js_analysis",
                "harness_js_audit",
                "harness_browser_observation",
            ):
                continue
            seen_shas.add(sha)
            raw = store.get_evidence(sha)
            if not raw:
                continue
            try:
                blob = json.loads(raw.decode("utf-8", errors="replace"))
            except Exception:
                continue
            if not isinstance(blob, dict):
                continue
            src_url = str(blob.get("final_url") or blob.get("request_url") or blob.get("url") or p.get("url") or tool)
            _merge(extract_components_from_headers(blob.get("response_headers"), source=src_url))
            if isinstance(blob.get("body"), str):
                _merge(extract_components_from_body(blob["body"], source=src_url))
            if isinstance(blob.get("result"), dict):
                res = blob["result"]
                _merge(extract_components_from_headers(res.get("headers"), source=src_url))
                if isinstance(res.get("body"), str):
                    _merge(extract_components_from_body(res["body"], source=src_url))
            if tool in ("harness_js_analysis", "harness_js_audit") or isinstance(blob.get("inventory"), Mapping):
                _ingest_js_report(blob, src_url)
        elif ev.event_type == "browser.network":
            recs = p.get("records") or ()
            if not any(
                isinstance(r, dict) and (r.get("headers") or r.get("body_preview"))
                for r in recs
            ):
                b_sha = str(p.get("evidence_sha256") or "")
                raw_blob = store.get_evidence(b_sha) if b_sha else None
                if raw_blob:
                    try:
                        loaded = json.loads(raw_blob.decode("utf-8", errors="replace"))
                        if isinstance(loaded, list):
                            recs = loaded
                    except Exception:
                        pass
            chunk_urls: list[str] = []
            for rec in recs:
                if not isinstance(rec, dict) or rec.get("kind") != "response":
                    continue
                r_url = str(rec.get("url") or "browser.network")
                chunk_urls.append(r_url)
                _merge(extract_components_from_headers(rec.get("headers"), source=r_url))
                if isinstance(rec.get("body_preview"), str):
                    _merge(extract_components_from_body(rec["body_preview"], source=r_url))
            if chunk_urls:
                _merge(_extract_components_from_chunk_paths(chunk_urls, source="browser.network"))

    return sorted(
        bucket.values(),
        key=lambda c: (c["version"] is None, c["name"], c["version"] or ""),
    )


def _query_osv_batch(
    components: Sequence[Mapping[str, Any]], *, timeout: float = 10.0,
) -> tuple[list[dict[str, Any]], list[str]]:
    """SSRF-safe live OSV.dev batch lookup for ecosystem-tagged versioned components."""
    osv_ecosystems = {"npm", "PyPI", "Go", "Maven", "Packagist", "crates.io", "NuGet", "RubyGems"}
    queries: list[dict[str, Any]] = []
    meta: list[Mapping[str, Any]] = []
    for comp in components:
        eco = str(comp.get("ecosystem") or "")
        ver = str(comp.get("version") or "").strip()
        name = str(comp.get("name") or "").strip()
        if eco in osv_ecosystems and ver and name:
            queries.append({"version": ver, "package": {"name": name, "ecosystem": eco}})
            meta.append(comp)
            if len(queries) >= MAX_ONLINE_BATCH:
                break
    if not queries:
        return [], []

    guard = NetworkGuard()
    allowed, reason = guard.check("api.osv.dev", 443)
    if not allowed:
        return [], [f"osv_blocked: {reason}"]

    payload = json.dumps({"queries": queries}).encode("utf-8")
    req = urllib.request.Request(
        OSV_QUERYBATCH_URL,
        data=payload,
        headers={"Content-Type": "application/json", "User-Agent": "LASR-component-matcher/0.7"},
        method="POST",
    )
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        GuardedHTTPHandler(guard, None),
        GuardedHTTPSHandler(guard, None),
    )
    try:
        with opener.open(req, timeout=min(max(1.0, float(timeout)), 20.0)) as resp:
            raw = resp.read(MAX_OSV_RESPONSE_BYTES)
        parsed = json.loads(raw.decode("utf-8", errors="replace"))
    except (urllib.error.URLError, OSError, json.JSONDecodeError, ValueError) as exc:
        return [], [f"osv_error: {type(exc).__name__}: {exc}"[:200]]

    matches: list[dict[str, Any]] = []
    results = parsed.get("results") if isinstance(parsed, dict) else None
    if not isinstance(results, list):
        return [], []
    for comp, item in zip(meta, results):
        if not isinstance(item, dict):
            continue
        for vuln in (item.get("vulns") or ())[:10]:
            if not isinstance(vuln, dict):
                continue
            vid = str(vuln.get("id") or "").strip()
            if not vid:
                continue
            aliases = [str(a) for a in (vuln.get("aliases") or ()) if str(a).strip()]
            cve = next((a for a in aliases if a.upper().startswith("CVE-")), vid)
            matches.append({
                "component": comp["name"],
                "version": comp["version"],
                "ecosystem": comp["ecosystem"],
                "advisory_id": vid,
                "cve": cve,
                "severity": "unknown",
                "title": str(vuln.get("summary") or f"OSV advisory {vid}"),
                "source": "osv_live",
                "match_confidence": "version_range_candidate",
            })
    return matches, []


def match_components(
    components: Sequence[Mapping[str, Any]],
    *,
    ghsa_path: str | Path | None = None,
    kev_path: str | Path | None = None,
    epss_path: str | Path | None = None,
    allow_online: bool = False,
    timeout: float = 10.0,
) -> dict[str, Any]:
    """Match detected components against offline advisories and optional live OSV."""
    clean_comps = [dict(c) for c in components[:MAX_COMPONENTS] if isinstance(c, Mapping)]
    kev_map = load_kev(kev_path) if kev_path else {}
    epss_map = load_epss(epss_path) if epss_path else {}
    ghsa_list = load_ghsa(ghsa_path) if ghsa_path else []

    matches: list[dict[str, Any]] = []
    seen_keys: set[tuple[str, str, str]] = set()
    errors: list[str] = []

    def _append_match(entry: dict[str, Any]) -> None:
        key = (
            str(entry.get("component") or "").lower(),
            str(entry.get("version") or ""),
            str(entry.get("cve") or entry.get("advisory_id") or "").upper(),
        )
        if key in seen_keys:
            return
        seen_keys.add(key)
        cve_upper = str(entry.get("cve") or "").upper()
        if cve_upper in kev_map:
            entry["kev"] = kev_map[cve_upper]
            entry["in_kev"] = True
        else:
            entry["in_kev"] = False
        if cve_upper in epss_map:
            entry["epss"] = epss_map[cve_upper]["epss"]
            entry["epss_percentile"] = epss_map[cve_upper]["percentile"]
        tax = classify_text(f"{entry.get('title', '')} {' '.join(entry.get('cwe_ids') or ())}")
        entry["owasp_ids"] = [item["id"] for item in tax.get("owasp") or ()]
        if not entry.get("cwe_ids"):
            entry["cwe_ids"] = [item["id"] for item in tax.get("cwe") or ()]
        matches.append(entry)

    # 1. Offline curated version-range catalog
    for comp in clean_comps:
        cname = _norm_component_name(str(comp.get("name") or ""))
        ver = str(comp.get("version") or "").strip()
        if not cname or not ver:
            continue
        for rule in _CURATED_ADVISORIES:
            if rule["component"] != cname:
                continue
            if _version_in_range(ver, min_inc=rule.get("min_inc"), max_exc=rule.get("max_exc")):
                _append_match({
                    "component": cname,
                    "version": ver,
                    "ecosystem": comp.get("ecosystem") or rule["ecosystem"],
                    "advisory_id": rule["cve"],
                    "cve": rule["cve"],
                    "severity": rule["severity"],
                    "title": rule["title"],
                    "cwe_ids": list(rule.get("cwe_ids") or ()),
                    "source": "curated_offline",
                    "match_confidence": "version_range_candidate",
                    "sources": list(comp.get("sources") or ()),
                })

    # 2. Local GHSA file matching by package name
    if ghsa_list:
        comp_by_name = {
            _norm_component_name(str(c.get("name") or "")): c for c in clean_comps
        }
        for adv in ghsa_list:
            text_blob = f"{adv.get('summary', '')} {adv.get('package', '')}".lower()
            for cname, comp in comp_by_name.items():
                if not cname or len(cname) < 3:
                    continue
                if re.search(rf"\b{re.escape(cname)}\b", text_blob):
                    _append_match({
                        "component": cname,
                        "version": comp.get("version"),
                        "ecosystem": comp.get("ecosystem") or "unknown",
                        "advisory_id": str(adv.get("ghsa_id") or adv.get("cve") or ""),
                        "cve": str(adv.get("cve") or adv.get("ghsa_id") or ""),
                        "severity": str(adv.get("severity") or "unknown").lower(),
                        "title": str(adv.get("summary") or "Local GHSA advisory"),
                        "cwe_ids": list(adv.get("cwes") or ()),
                        "cvss_score": adv.get("cvss_score"),
                        "source": "local_ghsa",
                        "match_confidence": "advisory_name_candidate",
                        "sources": list(comp.get("sources") or ()),
                    })

    # 3. Optional live OSV.dev batch lookup
    if allow_online:
        osv_hits, osv_errs = _query_osv_batch(clean_comps, timeout=timeout)
        errors.extend(osv_errs)
        for hit in osv_hits:
            _append_match(hit)

    sev_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3, "unknown": 4, "info": 5}
    matches.sort(
        key=lambda m: (
            not m.get("in_kev", False),
            sev_rank.get(str(m.get("severity") or "unknown").lower(), 4),
            str(m.get("component") or ""),
            str(m.get("cve") or ""),
        )
    )
    return {
        "component_count": len(clean_comps),
        "versioned_component_count": sum(1 for c in clean_comps if c.get("version")),
        "components": clean_comps,
        "match_count": len(matches),
        "matches": matches,
        "allow_online": bool(allow_online),
        "sink_linked_candidates": [],
        "sink_linked_count": 0,
        "errors": errors,
        "_untrusted": True,
    }


_SINK_LINK_RULES: tuple[tuple[tuple[str, ...], tuple[str, ...], str], ...] = (
    (("jquery",), ("jquery_html", "jquery_append_dynamic"),
     "jQuery HTML/append sink reachable with a vulnerable jQuery version"),
    (("lodash", "underscore"), ("unsafe_object_merge",),
     "unsafe merge/copy sink reachable with a vulnerable lodash/underscore version"),
)
_SINK_NAME_RE = re.compile(r"sink '([^']+)'")


def link_advisories_to_js_sinks(
    matches: Sequence[Mapping[str, Any]],
    findings: Sequence[Mapping[str, Any]],
    *,
    max_candidates: int = 50,
) -> list[dict[str, Any]]:
    """Link component advisories to dangerous sinks found in analyzed JS.

    A vulnerable library version alone is a candidate; the same version
    plus a reachable sink (e.g. jQuery ``.html(userInput)``) in analyzed
    bundles is a far stronger, still-to-verify candidate. Pure offline
    join over already-produced matches/findings.
    """
    linked: list[dict[str, Any]] = []
    seen: set[tuple[Any, ...]] = set()
    for match in matches or ():
        if not isinstance(match, Mapping):
            continue
        comp = str(match.get("component") or "").strip().lower()
        if not comp:
            continue
        for comp_names, sink_checks, reason in _SINK_LINK_RULES:
            if comp not in comp_names and not any(
                    name in comp for name in comp_names):
                continue
            for finding in findings or ():
                if not isinstance(finding, Mapping):
                    continue
                detail = str(finding.get("detail") or "")
                sink_match = _SINK_NAME_RE.search(detail)
                sink_name = sink_match.group(1) if sink_match else ""
                check = str(finding.get("check") or "")
                haystack = " ".join([
                    detail,
                    str(finding.get("snippet") or ""),
                    str(finding.get("context") or ""),
                ]).lower()
                is_sink = (
                    sink_name in sink_checks
                    or check in sink_checks
                    or (comp == "jquery" and (".html(" in haystack
                                              or ".append(" in haystack)))
                if not is_sink:
                    continue
                key = (
                    comp, str(match.get("version") or ""),
                    str(match.get("cve") or match.get("advisory_id") or ""),
                    check, sink_name, str(finding.get("line") or ""),
                    str(finding.get("source_url")
                        or finding.get("source_file") or ""),
                )
                if key in seen:
                    continue
                seen.add(key)
                linked.append({
                    "component": comp,
                    "version": match.get("version"),
                    "cve": match.get("cve") or match.get("advisory_id"),
                    "severity": match.get("severity"),
                    "title": match.get("title"),
                    "sink_check": check,
                    "sink_name": sink_name or None,
                    "sink_line": finding.get("line"),
                    "sink_detail": detail[:240],
                    "source_url": str(finding.get("source_url")
                                      or finding.get("source_file") or ""),
                    "confidence": "advisory_plus_sink_candidate",
                    "reason": reason,
                })
                if len(linked) >= max_candidates:
                    return linked
    return linked


def add_component_matcher_parser(sub: argparse._SubParsersAction[Any]) -> None:
    """Register ``lasr match-components`` CLI subcommand."""
    p = sub.add_parser(
        "match-components",
        help="fingerprint stack/components from a harness run or manifest and match offline/OSV CVEs",
    )
    p.add_argument("--db", default=None, help="harness SQLite EventStore path")
    p.add_argument("--run-id", default=None, help="harness run ID to fingerprint")
    p.add_argument("--manifest", action="append", default=[],
                   help="local manifest file (package.json, requirements.txt, go.mod, composer.json, Cargo.toml)")
    p.add_argument("--ghsa", default=None, help="optional local GHSA JSON file")
    p.add_argument("--kev", default=None, help="optional local CISA KEV JSON file")
    p.add_argument("--epss", default=None, help="optional local EPSS CSV file")
    p.add_argument("--allow-online", action="store_true",
                   help="enable SSRF-safe live OSV.dev batch lookup for versioned dependencies")
    p.add_argument("--json", action="store_true", dest="as_json")


def cmd_match_components(args: argparse.Namespace) -> None:
    comps: list[dict[str, Any]] = []
    if args.db and args.run_id:
        store = EventStore(args.db)
        try:
            comps.extend(extract_components_from_run(store, args.run_id))
        finally:
            store.close()
    for mpath in args.manifest or ():
        comps.extend(extract_components_from_manifest(mpath))
    if not comps and not (args.db and args.run_id) and not args.manifest:
        raise ComponentMatchError("supply --db + --run-id and/or --manifest")
    report = match_components(
        comps,
        ghsa_path=args.ghsa,
        kev_path=args.kev,
        epss_path=args.epss,
        allow_online=bool(args.allow_online),
    )
    if args.as_json:
        print(json.dumps(report, indent=2, sort_keys=True))
        return
    print(
        f"match-components: {report['component_count']} component(s) "
        f"({report['versioned_component_count']} versioned), "
        f"{report['match_count']} candidate advisory match(es)"
    )
    for m in report["matches"]:
        kev_tag = " [KEV]" if m.get("in_kev") else ""
        print(
            f"  [{str(m['severity']).upper()}]{kev_tag} {m['component']}@{m['version']} -> "
            f"{m['cve']} ({m['title']})"
        )
