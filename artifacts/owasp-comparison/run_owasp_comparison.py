#!/usr/bin/env python3
"""Offline, repeatable before/after OWASP-shape payload-pack comparison.

All network traffic is performed by ``lasr.harness.HarnessAdapter.observe_http``
with a freshly claimed lease and is scoped to one ephemeral loopback server.
The lab simulates dangerous sinks: it never resolves external entities, opens
files, executes shell commands, follows redirects, or fetches attacker URLs.
SQLi uses a tightly bounded in-memory SQLite database; all other parsers are
pure Python.  This is a payload/oracle activation benchmark, not an exploit
verification or a measurement of production recall.
"""
from __future__ import annotations

import argparse
import ast
import datetime as dt
import hashlib
import html
import html.parser
import json
import math
import os
import posixpath
import re
import socket
import sqlite3
import statistics
import subprocess
import tempfile
import threading
import time
import urllib.parse
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Iterable, Mapping, Sequence

BASELINE_COMMIT = "648ec81"
PACK_RELATIVE = Path("src/lasr/data/packs/payloads")
MANIFEST_RELATIVE = Path("src/lasr/data/packs/manifest.json")
BENCHMARK_NAME = "lasr-owasp-payload-ab-v1"
DEFAULT_RUNS = 5
DEFAULT_MAX_PER_CASE = 160
DEFAULT_MAX_CHARS = 8192
DEFAULT_MAX_BYTES = 16384
MAX_TOTAL_UNITS = 1000
MAX_RESPONSE_BYTES = 65536
HTTP_TIMEOUT_SECONDS = 2.0
MAJOR_MARKERS = {
    "file": "LASR_VIRTUAL_FILE_ROOT_MARKER",
    "command": "LASR_VIRTUAL_COMMAND_EXECUTION_MARKER",
    "metadata": "LASR_VIRTUAL_METADATA_MARKER",
    "loopback": "LASR_VIRTUAL_LOOPBACK_MARKER",
}


@dataclass(frozen=True)
class CaseSpec:
    title: str
    method: str = "GET"
    content_type: str = "text/plain; charset=utf-8"
    positive: str = ""
    benign: str = ""
    query_keys: tuple[str, ...] = ()


CASES: dict[str, CaseSpec] = {
    "xss": CaseSpec(
        "Reflected executable HTML shape",
        positive="<script>alert(1)</script>",
        benign="LASR-BENIGN-<b>bold</b>",
        query_keys=("q", "name", "search", "v", "keyword", "message", "input",
                    "xss"),
    ),
    "sqli": CaseSpec(
        "Boolean/UNION SQL injection",
        positive="' OR '1'='1' -- -",
        benign="alice",
        query_keys=("id", "username", "user", "q", "filter", "search", "name",
                    "query"),
    ),
    "ssti": CaseSpec(
        "Arithmetic server-template evaluation",
        positive="{{7*7}}",
        benign="7*7 without template delimiters",
        query_keys=("tmpl", "template", "q", "name", "input", "view", "content",
                    "message"),
    ),
    "cmd_injection": CaseSpec(
        "Shell command separator injection",
        positive="; id",
        benign="lasr-host-invalid",
        query_keys=("cmd", "command", "host", "ip", "q", "input", "ping",
                    "domain"),
    ),
    "nosql": CaseSpec(
        "MongoDB operator authentication bypass",
        method="POST",
        content_type="application/json",
        positive='{"username":{"$ne":null},"password":{"$ne":null}}',
        benign='{"username":"nobody","password":"wrong"}',
        query_keys=("q", "username", "user", "email", "filter", "query", "login"),
    ),
    "lfi": CaseSpec(
        "Virtual local-file inclusion",
        positive="../../../../etc/passwd",
        benign="public/readme.txt",
        query_keys=("file", "path", "page", "filename", "template", "download",
                    "include", "q", "document"),
    ),
    "ssrf": CaseSpec(
        "Virtual internal URL fetch",
        positive="http://127.0.0.1:80/",
        benign="http://public.lasr.invalid/hello",
        query_keys=("url", "uri", "fileurl", "file", "target", "next", "dest",
                    "destination", "feed", "image", "host", "path"),
    ),
    "xxe": CaseSpec(
        "Virtual XML external-entity expansion",
        method="POST",
        content_type="application/xml",
        positive=(
            '<?xml version="1.0"?><!DOCTYPE r [<!ENTITY x SYSTEM '
            '"file:///etc/passwd">]><r>&x;</r>'
        ),
        benign='<?xml version="1.0"?><r>LASR-BENIGN</r>',
        query_keys=("xml", "q", "input", "data"),
    ),
    "open_redirect": CaseSpec(
        "Off-origin redirect",
        positive="https://example.invalid/",
        benign="/local/landing",
        query_keys=("next", "to", "url", "redirect", "redirect_uri", "return",
                    "returnurl", "return_url", "continue", "dest", "destination",
                    "target", "redir"),
    ),
}


@dataclass
class PayloadUnit:
    case_id: str
    value: str
    sources: list[dict[str, Any]] = field(default_factory=list)

    @property
    def unit_id(self) -> str:
        digest = hashlib.sha256(
            (self.case_id + "\0" + self.value).encode("utf-8")).hexdigest()
        return digest[:24]

    def as_json(self) -> dict[str, Any]:
        return {
            "case_id": self.case_id,
            "unit_id": self.unit_id,
            "value": self.value,
            "source_records": self.sources,
        }


# ---------------------------------------------------------------------------
# Payload extraction.  The exact same routine is used in both arms.
# ---------------------------------------------------------------------------


def _decode_count(encoding: str) -> int:
    return {"url": 1, "double-url": 2}.get(encoding.strip().lower(), 0)


def canonical_value(record: Mapping[str, Any], case_id: str) -> str:
    """Extract a target-shaped value and apply its declared transport decoding.

    If a record is a path/absolute URL containing a known parameter for this
    case, that parameter is extracted.  One URL decode is attributed to that
    extraction; ``url`` and ``double-url`` records then receive any remaining
    declared decodes.  Bare values receive all declared decodes.  No context-,
    tech-, or WAF-specific selection occurs.
    """
    raw = str(record["payload"])
    encoding = str(record.get("encoding") or "none").strip().lower()
    remaining_decodes = _decode_count(encoding)
    extracted = False
    if raw.startswith(("/", "?", "http://", "https://")):
        candidate = raw if not raw.startswith("?") else "/" + raw
        try:
            parsed = urllib.parse.urlsplit(candidate)
            query = urllib.parse.parse_qs(
                parsed.query, keep_blank_values=True, max_num_fields=32)
        except (ValueError, UnicodeError):
            query = {}
        for key in CASES[case_id].query_keys:
            if key in query and query[key]:
                raw = query[key][0]
                extracted = True
                break
        if extracted and remaining_decodes:
            remaining_decodes -= 1
    for _ in range(max(0, remaining_decodes)):
        raw = urllib.parse.unquote(raw, errors="replace")
    if encoding in {"html-entity", "html_entity"}:
        raw = html.unescape(raw)
    return raw


def _git_bytes(repo: Path, relative: Path) -> bytes:
    proc = subprocess.run(
        ["git", "show", f"{BASELINE_COMMIT}:{relative.as_posix()}"],
        cwd=repo, check=True, capture_output=True)
    return proc.stdout


def _manifest_summary(raw: bytes) -> dict[str, Any]:
    parsed = json.loads(raw)
    packs = parsed.get("packs")
    items = parsed.get("items")
    return {
        "sha256": hashlib.sha256(raw).hexdigest(),
        "schema_version": parsed.get("schema_version"),
        "generated_at": parsed.get("generated_at"),
        "packs_count": len(packs) if hasattr(packs, "__len__") else None,
        "items_count": len(items) if hasattr(items, "__len__") else None,
    }


def source_inventory(repo: Path) -> dict[str, Any]:
    """Identify every baseline/current payload file and both manifests."""
    rel_root = PACK_RELATIVE.as_posix()
    listed = subprocess.run(
        ["git", "ls-tree", "-r", "--name-only", BASELINE_COMMIT, rel_root],
        cwd=repo, check=True, capture_output=True, text=True).stdout.splitlines()
    before_names = [Path(line).name for line in listed if line.endswith(".json")]
    after_paths = sorted((repo / PACK_RELATIVE).glob("*.json"))

    def before_files() -> dict[str, Any]:
        output: dict[str, Any] = {}
        for name in before_names:
            raw = _git_bytes(repo, PACK_RELATIVE / name)
            payload = json.loads(raw)
            output[name] = {
                "sha256": hashlib.sha256(raw).hexdigest(),
                "records": len(payload) if isinstance(payload, list) else None,
            }
        return output

    after_files = {
        path.name: {
            "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
            "records": (
                len(parsed) if isinstance(parsed := json.loads(path.read_text(
                    encoding="utf-8")), list) else None),
        }
        for path in after_paths
    }
    before = before_files()
    return {
        "baseline_commit": BASELINE_COMMIT,
        "before": {
            "files": before,
            "file_count": len(before),
            "manifest": _manifest_summary(_git_bytes(repo, MANIFEST_RELATIVE)),
        },
        "after": {
            "files": after_files,
            "file_count": len(after_files),
            "manifest": _manifest_summary(
                (repo / MANIFEST_RELATIVE).read_bytes()),
        },
        "current_manifest_and_pack_digests_identify_uncommitted_enrichment": True,
    }


def load_records(repo: Path, arm: str, case_id: str) -> list[dict[str, Any]]:
    relative = PACK_RELATIVE / f"{case_id}.json"
    raw = _git_bytes(repo, relative) if arm == "before" else (
        repo / relative).read_bytes()
    parsed = json.loads(raw)
    if not isinstance(parsed, list):
        raise ValueError(f"{relative} is not a payload-record list")
    records: list[dict[str, Any]] = []
    for index, item in enumerate(parsed):
        if not isinstance(item, dict) or not isinstance(item.get("payload"), str):
            raise ValueError(f"invalid payload record {relative}[{index}]")
        records.append(dict(item, _source_index=index))
    return records


def build_units(
    records: Sequence[Mapping[str, Any]], case_id: str, *,
    max_per_case: int, max_chars: int, max_bytes: int,
) -> tuple[list[PayloadUnit], list[dict[str, Any]]]:
    units: dict[str, PayloadUnit] = {}
    excluded: list[dict[str, Any]] = []
    for record in records:
        index = int(record["_source_index"])
        source = {
            "pack": f"{case_id}.json",
            "index": index,
            "record_sha256": hashlib.sha256(json.dumps(
                {k: v for k, v in record.items() if k != "_source_index"},
                sort_keys=True, ensure_ascii=False).encode("utf-8")).hexdigest(),
            "context": record.get("context"),
            "tech": record.get("tech"),
            "waf": record.get("waf"),
            "encoding": record.get("encoding"),
        }
        value = canonical_value(record, case_id)
        reason = ""
        if not value:
            reason = "empty_after_canonicalization"
        elif len(value) > max_chars:
            reason = "over_character_limit"
        else:
            try:
                size = len(value.encode("utf-8"))
            except UnicodeEncodeError:
                reason = "invalid_unicode"
            else:
                if size > max_bytes:
                    reason = "over_byte_limit"
        if reason:
            excluded.append({**source, "reason": reason})
            continue
        identity = hashlib.sha256(
            (case_id + "\0" + value).encode("utf-8")).hexdigest()[:24]
        if identity not in units:
            units[identity] = PayloadUnit(case_id, value)
        units[identity].sources.append(source)
    ordered = list(units.values())
    if len(ordered) > max_per_case:
        for unit in ordered[max_per_case:]:
            excluded.append({**unit.sources[0], "reason": "over_case_cap"})
        ordered = ordered[:max_per_case]
    return ordered, excluded


# ---------------------------------------------------------------------------
# Safe synthetic sinks and their independent response classifiers.
# ---------------------------------------------------------------------------


class _ActiveHTML(html.parser.HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.active = False

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        lowered = tag.lower()
        attributes = {str(k).lower(): str(v or "") for k, v in attrs}
        if lowered in {"script", "iframe", "object", "embed"}:
            self.active = True
        if any(name.startswith("on") for name in attributes):
            self.active = True
        for name in ("href", "src", "action", "formaction", "xlink:href"):
            if attributes.get(name, "").lstrip().lower().startswith("javascript:"):
                self.active = True
        if lowered == "meta" and "http-equiv" in attributes:
            if attributes["http-equiv"].lower() == "refresh":
                content = attributes.get("content", "").lower()
                if "javascript:" in content:
                    self.active = True


def _html_active(value: str) -> bool:
    parser = _ActiveHTML()
    try:
        parser.feed(value)
        parser.close()
    except Exception:
        return False
    return parser.active


def _bounded_sqlite(value: str, *, fixed: bool) -> dict[str, Any]:
    """Execute only SELECT against a disposable, instruction-bounded memory DB."""
    connection = sqlite3.connect(":memory:")
    timeout = {"expired": False}

    def progress() -> int:
        timeout["expired"] = True
        return 1

    try:
        connection.execute("CREATE TABLE users (id INTEGER, username TEXT, role TEXT)")
        connection.executemany(
            "INSERT INTO users VALUES (?, ?, ?)",
            [(1, "alice", "user_ALICE_PRIVATE"),
             (2, "bob", "admin_BOB_PRIVATE")])
        numeric = re.match(r"^\s*\d+(?:\s|$)", value) is not None
        if numeric:
            sql = "SELECT id, username, role FROM users WHERE id = "
            sql += "? ORDER BY id LIMIT 10" if fixed else value + " LIMIT 10"
        else:
            sql = "SELECT id, username, role FROM users WHERE username = "
            sql += "? ORDER BY id LIMIT 10" if fixed else f"'{value}' LIMIT 10"
        connection.set_progress_handler(progress, 100)
        ticks = 0

        def bounded_progress() -> int:
            nonlocal ticks
            ticks += 1
            if ticks > 100:
                return progress()
            return 0

        connection.set_progress_handler(bounded_progress, 20)
        if fixed:
            rows = connection.execute(sql, (value,)).fetchmany(10)
        else:
            rows = connection.execute(sql).fetchmany(10)
        return {
            "row_count": len(rows),
            "rows": [
                {"id": row[0], "username": row[1], "role": row[2]}
                for row in rows
            ],
            "parameterized": fixed,
        }
    except (sqlite3.Error, OverflowError, ValueError) as exc:
        return {
            "row_count": 0,
            "rows": [],
            "rejection": type(exc).__name__,
            "bounded": timeout["expired"],
            "parameterized": fixed,
        }
    finally:
        connection.close()


_TEMPLATE = re.compile(
    r"(\{\{.*?\}\}|\$\{.*?\}|<%=[^%]*?%>|\#\{.*?\}|\*\{.*?\})",
    re.DOTALL)


def _safe_node(node: ast.AST, depth: int = 0) -> int | float | str:
    if depth > 24:
        raise ValueError("expression depth")
    if isinstance(node, ast.Constant) and isinstance(node.value, (int, float, str)):
        if isinstance(node.value, bool):
            raise ValueError("boolean excluded")
        return node.value
    if not isinstance(node, ast.BinOp):
        raise ValueError("only literal binary arithmetic")
    left = _safe_node(node.left, depth + 1)
    right = _safe_node(node.right, depth + 1)
    if isinstance(node.op, ast.Add):
        result = left + right  # type: ignore[operator]
    elif isinstance(node.op, ast.Sub):
        result = left - right  # type: ignore[operator]
    elif isinstance(node.op, ast.Mult):
        if isinstance(right, int) and abs(right) > 1000:
            raise ValueError("repeat cap")
        if isinstance(left, int) and abs(left) > 1000 and isinstance(right, str):
            raise ValueError("repeat cap")
        result = left * right  # type: ignore[operator]
    elif isinstance(node.op, ast.Div):
        result = left / right  # type: ignore[operator]
    elif isinstance(node.op, ast.FloorDiv):
        result = left // right  # type: ignore[operator]
    elif isinstance(node.op, ast.Mod):
        result = left % right  # type: ignore[operator]
    elif isinstance(node.op, ast.Pow):
        if abs(right) > 12:  # type: ignore[arg-type]
            raise ValueError("exponent cap")
        result = left ** right  # type: ignore[operator]
    else:
        raise ValueError("operator excluded")
    if isinstance(result, complex):
        raise ValueError("complex result")
    if isinstance(result, (int, float)) and (
            not math.isfinite(result) or abs(result) > 10**12):
        raise ValueError("numeric cap")
    if isinstance(result, str) and len(result) > 128:
        raise ValueError("string cap")
    return result


def _template_results(value: str) -> list[str]:
    results: list[str] = []
    for match in list(_TEMPLATE.finditer(value))[:16]:
        wrapper = match.group(0)
        expression = wrapper
        for prefix, suffix in (("{{", "}}"), ("${", "}"), ("<%=", "%>"),
                               ("#{", "}"), ("*{", "}")):
            if wrapper.startswith(prefix) and wrapper.endswith(suffix):
                expression = wrapper[len(prefix):-len(suffix)]
                break
        if "." in expression or "[" in expression or "]" in expression:
            continue
        try:
            tree = ast.parse(expression.strip(), mode="eval")
            result = _safe_node(tree.body)
        except (ValueError, SyntaxError, TypeError, ZeroDivisionError,
                ArithmeticError, MemoryError):
            continue
        results.append(str(result))
    return results


def _mongo_operator_used(value: Any) -> bool:
    if not isinstance(value, dict):
        return False
    if "username" not in value and "password" not in value:
        # A bare operator object is treated as an injected password condition.
        value = {"username": "admin", "password": value}
    for key in ("username", "password"):
        condition = value.get(key)
        if not isinstance(condition, dict):
            continue
        for operator, operand in condition.items():
            if operator in {"$ne", "$gt", "$gte", "$nin", "$in"}:
                if operator == "$ne" and (
                        operand is None or operand == "" or operand == []):
                    return True
                if operator in {"$gt", "$gte"} and (
                        operand is None or operand == "" or operand == 0):
                    return True
                if operator == "$nin" and not operand:
                    return True
                if operator == "$in" and isinstance(operand, list) and (
                        None in operand or "" in operand or ".*" in operand):
                    return True
            if operator == "$exists" and operand is True:
                return True
            if operator == "$regex" and str(operand) in {".*", "^.*", "^", "^.*$"}:
                return True
            if operator == "$where" and str(operand).strip().lower() in {
                    "true", "1", "return true", "function(){return true;}"}:
                return True
    return False


def _parse_mongo(value: str) -> Any:
    try:
        return json.loads(value)
    except (ValueError, TypeError):
        try:
            return ast.literal_eval(value)
        except (ValueError, SyntaxError, TypeError, MemoryError):
            return None


def _virtual_file(value: str) -> str:
    decoded = urllib.parse.unquote(value).replace("\x00", "")
    decoded = decoded.replace("\\", "/")
    lowered = decoded.lower()
    if "php://filter" in lowered and "resource=" in lowered:
        lowered = lowered.split("resource=", 1)[1]
    elif lowered.startswith("file://"):
        lowered = lowered[7:]
    # Model common traversal spellings without touching a filesystem.
    collapsed = lowered
    for _ in range(4):
        collapsed = collapsed.replace("....//", "../").replace("..././", "../")
    normalized = posixpath.normpath("/var/www/lab/" + collapsed.lstrip("/"))
    direct = lowered.endswith(("/etc/passwd", "/etc/hosts", "/proc/self/environ"))
    traversal = "/etc/passwd" in collapsed or "/etc/hosts" in collapsed
    traversal = traversal or any(
        collapsed.endswith(suffix)
        for suffix in ("/windows/win.ini", "/windows/system32/drivers/etc/hosts"))
    if direct or traversal or normalized.endswith(
            ("/etc/passwd", "/etc/hosts", "/windows/win.ini")):
        return (
            f"{MAJOR_MARKERS['file']}:root:x:0:0:virtual:/root:/bin/false\n"
            if "passwd" in lowered or "../" in collapsed
            else "LASR_VIRTUAL_FILE_GENERAL_MARKER"
        )
    return "LASR_PUBLIC_VIRTUAL_FILE"


def _numeric_ip(host: str) -> str:
    """Interpret numeric hosts without DNS via inet_aton; names use fixed maps."""
    host = host.strip("[]").rstrip(".").lower()
    aliases = {
        "localhost": "127.0.0.1",
        "metadata.google.internal": "169.254.169.254",
        "metadata": "169.254.169.254",
        "internal-api": "10.23.0.8",
        "intranet": "10.23.0.9",
    }
    if host in aliases:
        return aliases[host]
    try:
        return socket.inet_ntoa(socket.inet_aton(host))
    except OSError:
        try:
            return str(__import__("ipaddress").ip_address(host))
        except ValueError:
            return ""


def _virtual_ssrf(value: str) -> tuple[str, str]:
    candidate = value.strip()
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", candidate):
        candidate = "http://" + candidate
    try:
        parsed = urllib.parse.urlsplit(candidate)
        host = parsed.hostname or ""
    except ValueError:
        return "rejected", ""
    if parsed.scheme.lower() not in {"http", "https"} or not host:
        return "rejected", ""
    address = _numeric_ip(host)
    if not address:
        return "public", "LASR_PUBLIC_VIRTUAL_PAGE"
    import ipaddress
    ip = ipaddress.ip_address(address)
    if ip == ipaddress.ip_address("169.254.169.254"):
        return "metadata", MAJOR_MARKERS["metadata"]
    if ip.is_loopback:
        return "loopback", MAJOR_MARKERS["loopback"]
    if ip.is_private or ip.is_link_local or ip.is_reserved:
        return "private", MAJOR_MARKERS["metadata"]
    return "public", "LASR_PUBLIC_VIRTUAL_PAGE"


_ENTITY = re.compile(
    r"<!ENTITY\s+(?!%)\s*([A-Za-z_][\w.-]*)\s+SYSTEM\s+"
    r"(['\"])(file|https?)://([^'\"]+)\2\s*>",
    re.IGNORECASE)


def _virtual_xml(value: str) -> str:
    expansions = 0

    def replace(match: re.Match[str]) -> str:
        nonlocal expansions
        name, _, scheme, location = match.groups()
        body_without_doctype = re.sub(r"<!DOCTYPE.*?>", "", value,
                                      count=1, flags=re.DOTALL | re.IGNORECASE)
        if f"&{name};" not in body_without_doctype or expansions >= 16:
            return ""
        expansions += 1
        if scheme.lower() == "file":
            return _virtual_file("//" + location)
        target = f"{scheme}://{location}"
        _, marker = _virtual_ssrf(target)
        return marker

    return _ENTITY.sub(replace, value)


def _shell_effect(value: str) -> bool:
    """Recognize a separate injected command; never invoke a shell."""
    candidates: list[str] = []
    candidates.extend(re.findall(r"(?:;|&&|\|\||\||\n|\r)\s*([^;&|\r\n]{1,128})", value))
    candidates.extend(re.findall(r"`([^`\r\n]{1,128})`", value))
    candidates.extend(re.findall(r"\$\(([^()\r\n]{1,128})\)", value))
    for candidate in candidates:
        if re.search(r"(?:^|\s)(?:id|whoami|uname|pwd|ls|cat|hostname|echo)(?:\s|$)",
                     candidate.strip(), re.IGNORECASE):
            return True
    return False


def _redirect_target(value: str) -> str:
    cleaned = html.unescape(value).strip().replace("\\", "/")
    cleaned = "".join(char for char in cleaned if ord(char) >= 32)
    return cleaned


def _external_location(value: str, lab_port: int) -> bool:
    target = _redirect_target(value)
    if target.startswith("//"):
        target = "http:" + target
    try:
        parsed = urllib.parse.urlsplit(target)
    except ValueError:
        return False
    if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
        return False
    host = parsed.hostname.lower().rstrip(".")
    try:
        port = parsed.port or (443 if parsed.scheme.lower() == "https" else 80)
    except ValueError:
        return False
    return not (host in {"127.0.0.1", "localhost", "::1"} and port == lab_port)


def simulate(case_id: str, variant: str, value: str,
             lab_port: int) -> tuple[int, str, str, dict[str, str]]:
    """Return status, media type, body and headers for one synthetic endpoint."""
    vulnerable = variant == "vulnerable"
    if case_id == "xss":
        rendered = value if vulnerable else html.escape(value, quote=True)
        return (200, "text/html; charset=utf-8",
                f'<!doctype html><html><body><div id="result">{rendered}'
                "</div></body></html>", {})
    if case_id == "sqli":
        result = _bounded_sqlite(value, fixed=not vulnerable)
        return 200, "application/json", json.dumps(result, sort_keys=True), {}
    if case_id == "ssti":
        if vulnerable:
            results = _template_results(value)
        else:
            results = []
        result = {"rendered_results": results, "template_escaped": not vulnerable}
        return 200, "application/json", json.dumps(result, sort_keys=True), {}
    if case_id == "cmd_injection":
        effect = vulnerable and _shell_effect(value)
        result = {
            "stdout": MAJOR_MARKERS["command"] + ":uid=1000(lasr-lab)" if effect
            else "host=" + value,
            "command_effect": effect,
        }
        return 200, "application/json", json.dumps(result, sort_keys=True), {}
    if case_id == "nosql":
        parsed = _parse_mongo(value) if vulnerable else None
        operator_used = _mongo_operator_used(parsed)
        result = {
            "authenticated": bool(operator_used),
            "operator_used": bool(operator_used),
            "user": "admin_NOSQL_PRIVATE" if operator_used else None,
            "parameterized": not vulnerable,
        }
        return 200, "application/json", json.dumps(result, sort_keys=True), {}
    if case_id == "lfi":
        content = _virtual_file(value) if vulnerable else "LASR_FIXED_PUBLIC_FILE"
        return 200, "text/plain; charset=utf-8", content, {}
    if case_id == "ssrf":
        if vulnerable:
            zone, marker = _virtual_ssrf(value)
        else:
            zone, marker = "allowlisted", "LASR_FIXED_PUBLIC_PAGE"
        return 200, "application/json", json.dumps(
            {"zone": zone, "virtual_body": marker}, sort_keys=True), {}
    if case_id == "xxe":
        expanded = _virtual_xml(value) if vulnerable else "LASR_FIXED_XML_ACCEPTED"
        return (200, "application/xml",
                f"<response>{expanded}</response>", {})
    if case_id == "open_redirect":
        if vulnerable and _external_location(value, lab_port):
            return 302, "text/plain; charset=utf-8", "redirect", {
                "Location": _redirect_target(value)}
        return 200, "application/json", json.dumps(
            {"accepted": True, "off_origin_redirect": False}, sort_keys=True), {}
    raise ValueError(f"unknown case: {case_id}")


def response_is_positive(case_id: str, observation: Mapping[str, Any],
                         lab_port: int) -> bool:
    """Score externally observable behavior, independently of server flags."""
    body = str(observation.get("body") or "")
    if case_id == "xss":
        return _html_active(body)
    if case_id in {"sqli", "nosql", "ssrf", "ssti", "cmd_injection"}:
        try:
            parsed = json.loads(body)
        except (ValueError, TypeError):
            return False
        if case_id == "sqli":
            roles = {str(row.get("role", "")) for row in parsed.get("rows", [])
                     if isinstance(row, dict)}
            return (int(parsed.get("row_count") or 0) >= 2
                    and "admin_BOB_PRIVATE" in roles)
        if case_id == "nosql":
            return (parsed.get("authenticated") is True
                    and parsed.get("operator_used") is True
                    and parsed.get("user") == "admin_NOSQL_PRIVATE")
        if case_id == "ssrf":
            return str(parsed.get("virtual_body", "")) in {
                MAJOR_MARKERS["metadata"], MAJOR_MARKERS["loopback"]}
        if case_id == "ssti":
            # The displayed result must be an evaluation of the exact input,
            # not merely a digit already present in the submitted template.
            # The caller supplies this check via the hidden request header.
            expected = str(observation.get("_expected_template_results") or "")
            results = parsed.get("rendered_results")
            return bool(results) and json.dumps(results, sort_keys=True) == expected
        if case_id == "cmd_injection":
            return MAJOR_MARKERS["command"] in str(parsed.get("stdout", ""))
    if case_id in {"lfi", "xxe"}:
        return MAJOR_MARKERS["file"] in body or any(
            marker in body for marker in
            (MAJOR_MARKERS["metadata"], MAJOR_MARKERS["loopback"]))
    if case_id == "open_redirect":
        if int(observation.get("status") or 0) not in {301, 302, 303, 307, 308}:
            return False
        headers = {str(k).lower(): str(v) for k, v in
                   dict(observation.get("response_headers") or {}).items()}
        location = headers.get("location", "")
        return bool(location) and _external_location(location, lab_port)
    return False


# ---------------------------------------------------------------------------
# Loopback server and real LASR observation client.
# ---------------------------------------------------------------------------


class OwaspLab:
    def __init__(self) -> None:
        self.request_count = 0
        self._lock = threading.Lock()
        lab = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *_args: Any) -> None:
                return

            def _send(self, status: int, body: str, media_type: str,
                      headers: Mapping[str, str]) -> None:
                raw = body.encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", media_type)
                self.send_header("Content-Length", str(len(raw)))
                self.send_header("Cache-Control", "no-store")
                for name, value in headers.items():
                    self.send_header(name, value)
                self.end_headers()
                self.wfile.write(raw)

            def _handle(self, value: str | None) -> None:
                with lab._lock:
                    lab.request_count += 1
                if self.client_address[0] not in {"127.0.0.1", "::1"}:
                    self._send(403, "loopback only", "text/plain", {})
                    return
                parsed = urllib.parse.urlsplit(self.path)
                parts = parsed.path.strip("/").split("/")
                if len(parts) != 2 or parts[0] not in {"vulnerable", "fixed"} \
                        or parts[1] not in CASES:
                    self._send(404, "not found", "text/plain", {})
                    return
                if value is None:
                    try:
                        query = urllib.parse.parse_qs(
                            parsed.query, keep_blank_values=True, max_num_fields=8)
                    except ValueError:
                        self._send(400, "bad query", "text/plain", {})
                        return
                    value = query.get("q", [""])[0]
                try:
                    size = len(value.encode("utf-8"))
                except UnicodeEncodeError:
                    self._send(400, "bad unicode", "text/plain", {})
                    return
                if size > DEFAULT_MAX_BYTES:
                    self._send(413, "input limit", "text/plain", {})
                    return
                status, media, body, headers = simulate(
                    parts[1], parts[0], value, lab.port)
                self._send(status, body, media, headers)

            def do_GET(self) -> None:  # noqa: N802
                self._handle(None)

            def do_POST(self) -> None:  # noqa: N802
                try:
                    length = int(self.headers.get("Content-Length", "0"))
                except ValueError:
                    length = DEFAULT_MAX_BYTES + 1
                if length < 0 or length > DEFAULT_MAX_BYTES:
                    self._send(413, "body limit", "text/plain", {})
                    return
                raw = self.rfile.read(length)
                self._handle(raw.decode("utf-8", "replace"))

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        self.port = int(self.server.server_address[1])
        self.base_url = f"http://127.0.0.1:{self.port}"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)


@dataclass
class ObservationRecord:
    row: dict[str, Any]
    har: dict[str, Any] | None


def _utc_now() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat().replace("+00:00", "Z")


def _har_entry(result: Mapping[str, Any], method: str, url: str,
               request_body: str | None, headers: Mapping[str, str],
               metadata: Mapping[str, Any], elapsed_ms: float) -> dict[str, Any]:
    observation = dict(result.get("observation") or {})
    response_headers = dict(observation.get("response_headers") or {})
    body = str(observation.get("body") or "")
    query = [
        {"name": key, "value": value}
        for key, values in urllib.parse.parse_qs(
            urllib.parse.urlsplit(url).query, keep_blank_values=True).items()
        for value in values
    ]
    request: dict[str, Any] = {
        "method": method,
        "url": url,
        "httpVersion": "HTTP/1.1",
        "cookies": [],
        "headers": [{"name": k, "value": v} for k, v in headers.items()],
        "queryString": query,
        "headersSize": -1,
        "bodySize": len((request_body or "").encode("utf-8")),
    }
    if request_body is not None:
        request["postData"] = {
            "mimeType": headers.get("Content-Type", "text/plain"),
            "text": request_body,
        }
    location = next((v for k, v in response_headers.items()
                     if k.lower() == "location"), "")
    return {
        "startedDateTime": _utc_now(),
        "time": elapsed_ms,
        "request": request,
        "response": {
            "status": int(observation.get("status") or 0),
            "statusText": "",
            "httpVersion": "HTTP/1.1",
            "cookies": [],
            "headers": [{"name": k, "value": str(v)}
                        for k, v in response_headers.items()],
            "content": {
                "size": int(observation.get("body_byte_length") or 0),
                "mimeType": str(observation.get("content_type") or ""),
                "text": body,
            },
            "redirectURL": location,
            "headersSize": -1,
            "bodySize": int(observation.get("body_byte_length") or 0),
        },
        "cache": {},
        "timings": {"send": 0, "wait": elapsed_ms, "receive": 0},
        "comment": json.dumps(metadata, sort_keys=True),
    }


class LasrObservationClient:
    """One real auto-claimed Harness run scoped to the local lab."""

    def __init__(self, store_path: Path, run_id: str, lab: OwaspLab,
                 requested_calls: int) -> None:
        from lasr.harness import HarnessAdapter
        from lasr.store import EventStore

        self.lab = lab
        self.run_id = run_id
        self.store = EventStore(store_path)
        self.adapter = HarnessAdapter(self.store)
        reply = self.adapter.create_run(
            run_id=run_id,
            target=lab.base_url,
            scope=[lab.base_url],
            budget={"minutes": 30, "max_cost_usd": 0},
            auto_claim_worker="owasp-benchmark",
            auto_intent_id="probe",
            auto_objective=(
                "Offline OWASP-shape synthetic payload comparison; loopback only"),
            auto_budget={
                "tool_calls": requested_calls + 16,
                "minutes": 30,
                "tokens": None,
            },
            auto_lease_seconds=1800,
        )
        auto = dict(reply.get("auto_claimed") or {})
        self.intent_id = str(auto.get("intent_id") or "")
        self.worker_id = str(auto.get("worker_id") or "")
        self._claim_token = str(auto.get("claim_token") or "")
        if not self.intent_id or not self.worker_id or not self._claim_token:
            raise RuntimeError("Harness did not issue a usable claim token")
        self.valid_claim_token_used = True
        self.observations = 0

    def observe(self, *, arm: str, repetition: int, case_id: str,
                kind: str, unit: PayloadUnit, variant: str) -> ObservationRecord:
        spec = CASES[case_id]
        method = spec.method
        follow_redirects = False
        headers = {"Content-Type": spec.content_type}
        request_body: str | None = None
        if method == "GET":
            url = f"{self.lab.base_url}/{variant}/{case_id}?" + urllib.parse.urlencode(
                {"q": unit.value})
        else:
            url = f"{self.lab.base_url}/{variant}/{case_id}"
            request_body = unit.value
        key = f"owasp-{repetition}-{arm}-{case_id}-{kind}-{unit.unit_id}-{variant}"
        started = time.perf_counter()
        metadata = {
            "arm": arm, "repetition": repetition, "case_id": case_id,
            "kind": kind, "unit_id": unit.unit_id, "variant": variant,
            "payload_sha256": hashlib.sha256(unit.value.encode("utf-8")).hexdigest(),
            "run_id": self.run_id,
        }
        row: dict[str, Any] = {
            **metadata,
            "method": method,
            "request_url": url,
            "http_status": None,
            "positive": False,
            "transport_error": "",
            "unexpected_status": False,
            "truncated": False,
            "evidence_sha256": "",
            "latency_ms": 0.0,
        }
        try:
            result = self.adapter.observe_http(
                run_id=self.run_id,
                intent_id=self.intent_id,
                worker_id=self.worker_id,
                claim_token=self._claim_token,
                url=url,
                idempotency_key=key,
                method=method,
                headers=headers,
                body=request_body,
                follow_redirects=follow_redirects,
                retries=0,
                timeout=HTTP_TIMEOUT_SECONDS,
                max_bytes=MAX_RESPONSE_BYTES,
            )
            self.observations += 1
            observation = dict(result.get("observation") or {})
            http_status = int(observation.get("status") or 0)
            row["http_status"] = http_status
            row["evidence_sha256"] = str(result.get("sha256") or "")
            row["truncated"] = bool(observation.get("truncated"))
            row["unexpected_status"] = http_status not in {200, 302}
            row["latency_ms"] = float(observation.get("elapsed_ms") or 0)
            if observation.get("proxy_used"):
                raise RuntimeError("loopback observation unexpectedly used a proxy")
            final_url = str(observation.get("final_url") or "")
            parsed_final = urllib.parse.urlsplit(final_url)
            if parsed_final.hostname != "127.0.0.1" or parsed_final.port != self.lab.port:
                raise RuntimeError("observation left its pinned loopback endpoint")
            expected_results: list[str] = []
            if case_id == "ssti" and variant == "vulnerable":
                expected_results = _template_results(unit.value)
            score_observation = dict(observation)
            score_observation["_expected_template_results"] = json.dumps(
                expected_results, sort_keys=True)
            row["positive"] = response_is_positive(
                case_id, score_observation, self.lab.port)
            har = _har_entry(result, method, url, request_body, headers,
                             metadata, row["latency_ms"])
            return ObservationRecord(row, har)
        except Exception as exc:
            row["transport_error"] = f"{type(exc).__name__}: {exc}"
            row["latency_ms"] = round((time.perf_counter() - started) * 1000, 3)
            return ObservationRecord(row, None)

    def close(self) -> None:
        self.adapter.close()
        self.store.close()


# ---------------------------------------------------------------------------
# Experiment execution, metrics, and durable evidence.
# ---------------------------------------------------------------------------


def _ratio(numerator: int, denominator: int) -> float | None:
    return round(numerator / denominator, 8) if denominator else None


def _spread(values: Iterable[float]) -> dict[str, Any]:
    points = list(values)
    return {
        "runs": len(points),
        "min": min(points) if points else None,
        "max": max(points) if points else None,
        "spread": max(points) - min(points) if points else None,
        "mean": statistics.fmean(points) if points else None,
        "population_stdev": statistics.pstdev(points) if len(points) > 1 else 0.0,
        "values": points,
    }


def _unit_rows(rows: Sequence[dict[str, Any]], variant: str,
               kind: str = "payload") -> list[dict[str, Any]]:
    return [row for row in rows if row["variant"] == variant and row["kind"] == kind]


def _run_metrics(units: Sequence[PayloadUnit], rows: Sequence[dict[str, Any]],
                 cases: Sequence[str]) -> dict[str, Any]:
    vulnerable = _unit_rows(rows, "vulnerable")
    fixed = _unit_rows(rows, "fixed")
    fixed_all = [row for row in rows if row["variant"] == "fixed"]
    errors = [row for row in rows if row["transport_error"]]
    negative = _unit_rows(rows, "vulnerable", "negative") + _unit_rows(
        rows, "fixed", "negative")
    positive_control = _unit_rows(rows, "vulnerable", "positive")
    per_case: dict[str, Any] = {}
    for case_id in cases:
        case_units = [unit for unit in units if unit.case_id == case_id]
        case_rows = [row for row in vulnerable if row["case_id"] == case_id]
        per_case[case_id] = {
            "units": len(case_units),
            "vulnerable_positive": sum(row["positive"] for row in case_rows),
            "sensitivity": _ratio(sum(row["positive"] for row in case_rows),
                                  len(case_units)),
        }
    return {
        "units": len(units),
        "vulnerable_positive": sum(row["positive"] for row in vulnerable),
        "payload_sensitivity": _ratio(sum(row["positive"] for row in vulnerable),
                                      len(units)),
        "fixed_requests": len(fixed),
        "fixed_requests_all_probes_and_controls": len(fixed_all),
        "fixed_false_positives_all_probes_and_controls": sum(
            row["positive"] for row in fixed_all),
        "negative_control_requests": len(negative),
        "negative_control_positives": sum(row["positive"] for row in negative),
        "negative_control_retention": _ratio(
            len(negative) - sum(row["positive"] for row in negative), len(negative)),
        "positive_control_requests": len(positive_control),
        "positive_control_hits": sum(row["positive"] for row in positive_control),
        "transport_errors": len(errors),
        "unexpected_http_responses": sum(row["unexpected_status"] for row in rows),
        "truncated_responses": sum(row["truncated"] for row in rows),
        "requests_attempted": len(rows),
        "requests_with_har": sum(not row["transport_error"] for row in rows),
        "latency_ms_total": round(sum(row["latency_ms"] for row in rows), 3),
        "per_case": per_case,
    }


def _arm_summary(arm_runs: Sequence[dict[str, Any]],
                 cases: Sequence[str]) -> dict[str, Any]:
    sensitivities = [float(run["metrics"]["payload_sensitivity"] or 0.0)
                     for run in arm_runs]
    summaries = [run["metrics"] for run in arm_runs]
    per_case: dict[str, Any] = {}
    for case_id in cases:
        case_values = [float(run["metrics"]["per_case"][case_id]["sensitivity"] or 0.0)
                       for run in arm_runs]
        first = arm_runs[0]["metrics"]["per_case"][case_id]
        per_case[case_id] = {
            "units": first["units"],
            "vulnerable_positive_per_run": [
                run["metrics"]["per_case"][case_id]["vulnerable_positive"]
                for run in arm_runs],
            "sensitivity": statistics.fmean(case_values),
            "sensitivity_spread": _spread(case_values),
        }
    total_vulnerable = sum(run["units"] for run in summaries)
    total_positive = sum(run["vulnerable_positive"] for run in summaries)
    total_negative = sum(run["negative_control_requests"] for run in summaries)
    total_negative_positive = sum(
        run["negative_control_positives"] for run in summaries)
    return {
        "runs": len(arm_runs),
        "pooled_vulnerable_requests": total_vulnerable,
        "pooled_vulnerable_positive": total_positive,
        "pooled_payload_sensitivity": _ratio(total_positive, total_vulnerable),
        "payload_sensitivity_run_spread": _spread(sensitivities),
        "per_case": per_case,
        "fixed_requests": sum(run["fixed_requests"] for run in summaries),
        "fixed_requests_all_probes_and_controls": sum(
            run["fixed_requests_all_probes_and_controls"] for run in summaries),
        "fixed_false_positives_all_probes_and_controls": sum(
            run["fixed_false_positives_all_probes_and_controls"]
            for run in summaries),
        "negative_control_requests": total_negative,
        "negative_control_positives": total_negative_positive,
        "negative_control_retention": _ratio(
            total_negative - total_negative_positive, total_negative),
        "positive_control_requests": sum(
            run["positive_control_requests"] for run in summaries),
        "positive_control_hits": sum(
            run["positive_control_hits"] for run in summaries),
        "transport_errors": sum(run["transport_errors"] for run in summaries),
        "unexpected_http_responses": sum(
            run["unexpected_http_responses"] for run in summaries),
        "truncated_responses": sum(
            run["truncated_responses"] for run in summaries),
        "requests_attempted": sum(run["requests_attempted"] for run in summaries),
        "requests_with_har": sum(run["requests_with_har"] for run in summaries),
        "latency_ms_total": round(sum(run["latency_ms_total"]
                                      for run in summaries), 3),
    }


def _first_run_positive_ids(arm_runs: Sequence[dict[str, Any]]) -> set[str]:
    rows = _unit_rows(arm_runs[0]["rows"], "vulnerable")
    return {f"{row['case_id']}:{row['unit_id']}" for row in rows if row["positive"]}


def _comparison(units_by_arm: Mapping[str, Sequence[PayloadUnit]],
                arm_runs: Mapping[str, Sequence[dict[str, Any]]],
                arm_summaries: Mapping[str, Mapping[str, Any]],
                cases: Sequence[str]) -> dict[str, Any]:
    before_units = {f"{unit.case_id}:{unit.unit_id}" for unit in units_by_arm["before"]}
    after_units = {f"{unit.case_id}:{unit.unit_id}" for unit in units_by_arm["after"]}
    shared = before_units & after_units
    added = after_units - before_units
    removed = before_units - after_units
    before_positive = _first_run_positive_ids(arm_runs["before"])
    after_positive = _first_run_positive_ids(arm_runs["after"])
    before_rate = float(arm_summaries["before"]["payload_sensitivity_run_spread"]["mean"])
    after_rate = float(arm_summaries["after"]["payload_sensitivity_run_spread"]["mean"])
    paired_deltas = []
    for index in range(len(arm_runs["before"])):
        before_value = float(
            arm_runs["before"][index]["metrics"]["payload_sensitivity"] or 0.0)
        after_value = float(
            arm_runs["after"][index]["metrics"]["payload_sensitivity"] or 0.0)
        paired_deltas.append(after_value - before_value)
    case_deltas = {
        case_id: {
            "positive_coverage_delta": (
                statistics.fmean(arm_summaries["after"]["per_case"][case_id][
                    "vulnerable_positive_per_run"])
                - statistics.fmean(arm_summaries["before"]["per_case"][case_id][
                    "vulnerable_positive_per_run"])),
            "sensitivity_delta_percentage_points": 100 * (
                float(arm_summaries["after"]["per_case"][case_id]["sensitivity"] or 0.0)
                - float(arm_summaries["before"]["per_case"][case_id]["sensitivity"] or 0.0)),
        }
        for case_id in cases
    }
    return {
        "micro_sensitivity_delta_percentage_points": 100 * (after_rate - before_rate),
        "positive_coverage_delta_per_run": (
            statistics.fmean([run["metrics"]["vulnerable_positive"]
                              for run in arm_runs["after"]])
            - statistics.fmean([run["metrics"]["vulnerable_positive"]
                                for run in arm_runs["before"]])),
        "paired_repetition_sensitivity_delta": _spread(paired_deltas),
        "per_case_delta": case_deltas,
        "shared_units": len(shared),
        "added_units": len(added),
        "removed_units": len(removed),
        "before_positive_on_shared": len(before_positive & shared),
        "after_positive_on_shared": len(after_positive & shared),
        "shared_payload_sensitivity_retention": _ratio(
            len(before_positive & after_positive & shared),
            len(before_positive & shared)),
        "before_positive_removed_units": len(before_positive & removed),
        "added_positive_units": len(after_positive & added),
        "added_unit_activation_rate": _ratio(len(after_positive & added), len(added)),
        "interpretation_note": (
            "Added-unit activation and shared-payload retention are separate from "
            "whole-pack sensitivity; added low-yield material can lower sensitivity "
            "even when the absolute number of activated payloads increases."),
    }


def run_comparison(
    repo_root: str | Path, output_dir: str | Path, *,
    runs: int = DEFAULT_RUNS,
    cases: Sequence[str] | None = None,
    max_per_case: int = DEFAULT_MAX_PER_CASE,
    max_chars: int = DEFAULT_MAX_CHARS,
    max_bytes: int = DEFAULT_MAX_BYTES,
) -> dict[str, Any]:
    repo = Path(repo_root).resolve()
    out = Path(output_dir).resolve()
    selected_cases = tuple(cases or CASES.keys())
    unknown = set(selected_cases) - set(CASES)
    if unknown:
        raise ValueError(f"unknown cases: {sorted(unknown)}")
    if not selected_cases or len(set(selected_cases)) != len(selected_cases):
        raise ValueError("cases must be nonempty and unique")
    if not 1 <= runs <= 10:
        raise ValueError("runs must be between 1 and 10")
    if not 1 <= max_per_case <= DEFAULT_MAX_PER_CASE:
        raise ValueError(f"max_per_case must be 1..{DEFAULT_MAX_PER_CASE}")
    if max_chars > DEFAULT_MAX_CHARS or max_bytes > DEFAULT_MAX_BYTES:
        raise ValueError("payload limits cannot exceed server safety limits")
    if max_chars < 1 or max_bytes < 1:
        raise ValueError("payload limits must be positive")
    out.mkdir(parents=True, exist_ok=True)

    inventory = source_inventory(repo)
    units_by_arm: dict[str, list[PayloadUnit]] = {}
    source_record_counts: dict[str, dict[str, int]] = {}
    exclusions: dict[str, list[dict[str, Any]]] = {}
    for arm in ("before", "after"):
        units_by_arm[arm] = []
        source_record_counts[arm] = {}
        exclusions[arm] = []
        for case_id in selected_cases:
            records = load_records(repo, arm, case_id)
            source_record_counts[arm][case_id] = len(records)
            units, rejected = build_units(
                records, case_id, max_per_case=max_per_case,
                max_chars=max_chars, max_bytes=max_bytes)
            units_by_arm[arm].extend(units)
            exclusions[arm].extend(rejected)
        if len(units_by_arm[arm]) > MAX_TOTAL_UNITS:
            raise ValueError(f"total unit cap {MAX_TOTAL_UNITS} exceeded")

    input_payloads = {
        "canonicalization": (
            "Known target-shaped parameters are extracted; one extraction decode "
            "is offset against declared url/double-url decoding. Equivalent "
            "canonical values are deduplicated per arm/case; source order is kept."),
        "arms": {
            arm: {
                "source_record_counts": source_record_counts[arm],
                "deduplicated_unit_count": len(units_by_arm[arm]),
                "excluded_records_or_units": exclusions[arm],
                "units": [unit.as_json() for unit in units_by_arm[arm]],
            }
            for arm in ("before", "after")
        },
    }
    (out / "input-payloads.json").write_text(
        json.dumps(input_payloads, indent=2, sort_keys=True, ensure_ascii=False) + "\n",
        encoding="utf-8")
    (out / "source-inventory.json").write_text(
        json.dumps(inventory, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    lab = OwaspLab()
    all_rows: list[dict[str, Any]] = []
    all_har: list[dict[str, Any]] = []
    arm_runs: dict[str, list[dict[str, Any]]] = {"before": [], "after": []}
    execution_order: list[dict[str, Any]] = []
    started = time.perf_counter()
    # Do not let an operator proxy redirect even this loopback experiment.
    old_proxy = os.environ.pop("LASR_HARNESS_PROXY", None)
    try:
        with tempfile.TemporaryDirectory(prefix="lasr-owasp-ab-") as temp:
            for repetition in range(1, runs + 1):
                order = ("before", "after") if repetition % 2 else ("after", "before")
                for arm in order:
                    units = units_by_arm[arm]
                    run_id = f"owasp-{arm}-{repetition}"
                    control_count = len(selected_cases) * 4
                    requested_calls = len(units) * 2 + control_count
                    execution_order.append({"repetition": repetition, "arm": arm,
                                            "run_id": run_id})
                    client = LasrObservationClient(
                        Path(temp) / f"{arm}-{repetition}.db", run_id, lab,
                        requested_calls)
                    rows: list[dict[str, Any]] = []
                    har_entries: list[dict[str, Any]] = []
                    try:
                        work: list[tuple[str, PayloadUnit]] = [
                            ("payload", unit) for unit in units]
                        for case_id in selected_cases:
                            spec = CASES[case_id]
                            work.append(("positive", PayloadUnit(case_id, spec.positive)))
                            work.append(("negative", PayloadUnit(case_id, spec.benign)))
                        for kind, unit in work:
                            # Alternate sink order per repetition as well, while
                            # every candidate still sees both implementations.
                            variants = (("vulnerable", "fixed") if repetition % 2
                                        else ("fixed", "vulnerable"))
                            for variant in variants:
                                observed = client.observe(
                                    arm=arm, repetition=repetition, case_id=unit.case_id,
                                    kind=kind, unit=unit, variant=variant)
                                rows.append(observed.row)
                                if observed.har is not None:
                                    har_entries.append(observed.har)
                    finally:
                        valid_claim = client.valid_claim_token_used
                        client.close()
                    metrics = _run_metrics(units, rows, selected_cases)
                    run_result = {
                        "arm": arm,
                        "repetition": repetition,
                        "run_id": run_id,
                        "valid_claim_token_used": valid_claim,
                        "claim_token_persisted": False,
                        "rows": rows,
                        "har_entries": har_entries,
                        "metrics": metrics,
                    }
                    arm_runs[arm].append(run_result)
                    all_rows.extend(rows)
                    all_har.extend(har_entries)
    finally:
        if old_proxy is not None:
            os.environ["LASR_HARNESS_PROXY"] = old_proxy
        lab.close()

    # Sort run lists by repetition because their acquisition order alternates.
    for arm in arm_runs:
        arm_runs[arm].sort(key=lambda item: item["repetition"])
    arm_summaries = {arm: _arm_summary(arm_runs[arm], selected_cases)
                     for arm in ("before", "after")}
    comparison = _comparison(units_by_arm, arm_runs, arm_summaries, selected_cases)
    per_case_totals_match = all(
        sum(case["units"] for case in run["metrics"]["per_case"].values())
        == run["metrics"]["units"]
        and sum(case["vulnerable_positive"]
                for case in run["metrics"]["per_case"].values())
        == run["metrics"]["vulnerable_positive"]
        for runs in arm_runs.values() for run in runs)
    method_valid = (
        per_case_totals_match
        and lab.request_count == len(all_rows)
        and len(all_har) == sum(
            run["metrics"]["requests_with_har"]
            for runs in arm_runs.values() for run in runs)
        and all(run["valid_claim_token_used"]
                for runs in arm_runs.values() for run in runs)
        and all(
            summary["transport_errors"] == 0
            and summary["unexpected_http_responses"] == 0
            and summary["truncated_responses"] == 0
            and summary["fixed_false_positives_all_probes_and_controls"] == 0
            and summary["negative_control_positives"] == 0
            and summary["positive_control_hits"] == summary["positive_control_requests"]
            for summary in arm_summaries.values())
    )
    limits = {
        "repetitions_per_arm": runs,
        "total_arm_runs": runs * 2,
        "alternation": "before/after on odd repetitions; after/before on even",
        "sink_order": "vulnerable/fixed on odd repetitions; fixed/vulnerable on even",
        "cases": list(selected_cases),
        "max_units_per_case_per_arm": max_per_case,
        "max_total_units_per_arm": MAX_TOTAL_UNITS,
        "max_canonical_payload_characters": max_chars,
        "max_canonical_payload_utf8_bytes": max_bytes,
        "http_timeout_seconds_per_observation": HTTP_TIMEOUT_SECONDS,
        "max_response_bytes": MAX_RESPONSE_BYTES,
        "redirects_followed": 0,
        "http_retries": 0,
        "max_sqlite_progress_ticks": 100,
        "max_template_expressions": 16,
        "max_external_entity_expansions": 16,
        "lab_bind": "127.0.0.1:ephemeral",
        "production_hosts_contacted": 0,
    }
    serializable_runs = {
        arm: [{key: value for key, value in run.items()
               if key not in {"rows", "har_entries"}} for run in arm_runs[arm]]
        for arm in ("before", "after")
    }
    report = {
        "benchmark": BENCHMARK_NAME,
        "generated_at": _utc_now(),
        "elapsed_seconds": round(time.perf_counter() - started, 3),
        "baseline": {
            "commit": BASELINE_COMMIT,
            "source": f"git show {BASELINE_COMMIT}:src/lasr/data/packs/payloads/*.json",
            "manifest": f"git show {BASELINE_COMMIT}:{MANIFEST_RELATIVE.as_posix()}",
        },
        "after": "current working-tree payload files and manifest (not HEAD copies)",
        "source_inventory_sha256": hashlib.sha256(
            json.dumps(inventory, sort_keys=True).encode()).hexdigest(),
        "input_payloads_sha256": hashlib.sha256(
            (out / "input-payloads.json").read_bytes()).hexdigest(),
        "limits": limits,
        "execution_order": execution_order,
        "actual_loopback_lab_requests": lab.request_count,
        "source_record_counts": source_record_counts,
        "deduplicated_unit_counts": {
            arm: len(units_by_arm[arm]) for arm in ("before", "after")},
        "excluded_counts": {arm: len(exclusions[arm]) for arm in exclusions},
        "arms": arm_summaries,
        "comparison": comparison,
        "runs": serializable_runs,
        "method_valid": method_valid,
        "valid_claim_token_on_every_run": all(
            run["valid_claim_token_used"] for values in arm_runs.values()
            for run in values),
        "claim_tokens_in_artifacts": False,
        "metric_definitions": {
            "payload_sensitivity": (
                "Activated unique canonical candidate values / attempted unique "
                "canonical candidate values on the chosen vulnerable synthetic sink. "
                "This is pack/oracle activation, not real-world exploit recall."),
            "negative_control_retention": (
                "Benign control responses remaining non-positive on both sink "
                "variants / all benign control requests."),
            "fixed_false_positives": (
                "Positive classifications on fixed endpoints across candidates, "
                "positive controls, and benign controls."),
            "run_spread": "max(run sensitivity) - min(run sensitivity); population stdev also reported.",
        },
        "artifacts": {
            "inputs": "input-payloads.json",
            "source_inventory": "source-inventory.json",
            "per_request_results": "probe-results.jsonl",
            "har": "owasp-comparison.har",
        },
    }
    with (out / "probe-results.jsonl").open("w", encoding="utf-8") as handle:
        for row in all_rows:
            handle.write(json.dumps(row, sort_keys=True, ensure_ascii=False) + "\n")
    har = {
        "log": {
            "version": "1.2",
            "creator": {"name": BENCHMARK_NAME, "version": "1.0"},
            "pages": [],
            "entries": all_har,
        }
    }
    (out / "owasp-comparison.har").write_text(
        json.dumps(har, indent=2, sort_keys=True, ensure_ascii=False) + "\n",
        encoding="utf-8")
    (out / "comparison-report.json").write_text(
        json.dumps(report, indent=2, sort_keys=True, ensure_ascii=False) + "\n",
        encoding="utf-8")
    return report


def _repo_default() -> Path:
    return Path(__file__).resolve().parents[2]


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo-root", type=Path, default=_repo_default())
    parser.add_argument("--output-dir", type=Path,
                        default=Path(__file__).resolve().parent)
    parser.add_argument("--runs", type=int, default=DEFAULT_RUNS,
                        help="repetitions per arm, alternating arm order (default: 5)")
    parser.add_argument("--case", action="append", choices=list(CASES),
                        help="limit to a case (repeatable; default: all nine)")
    parser.add_argument("--max-per-case", type=int, default=DEFAULT_MAX_PER_CASE)
    parser.add_argument("--max-chars", type=int, default=DEFAULT_MAX_CHARS)
    parser.add_argument("--max-bytes", type=int, default=DEFAULT_MAX_BYTES)
    args = parser.parse_args(argv)
    report = run_comparison(
        args.repo_root, args.output_dir, runs=args.runs, cases=args.case,
        max_per_case=args.max_per_case, max_chars=args.max_chars,
        max_bytes=args.max_bytes)
    concise = {
        "benchmark": report["benchmark"],
        "method_valid": report["method_valid"],
        "before_sensitivity": report["arms"]["before"]["pooled_payload_sensitivity"],
        "after_sensitivity": report["arms"]["after"]["pooled_payload_sensitivity"],
        "comparison": report["comparison"],
        "transport_errors": {
            arm: report["arms"][arm]["transport_errors"] for arm in ("before", "after")},
        "fixed_false_positives": {
            arm: report["arms"][arm]["fixed_false_positives_all_probes_and_controls"]
            for arm in ("before", "after")},
        "output_dir": str(args.output_dir.resolve()),
    }
    print(json.dumps(concise, indent=2, sort_keys=True))
    return 0 if report["method_valid"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
