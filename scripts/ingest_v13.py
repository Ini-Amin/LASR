#!/usr/bin/env python3
"""Enrich LASR payload cards, the lasr-web2 pack, and the attack catalog
from the real agent traces in ``lasr-web2-agent-v13.jsonl``.

The traces contain actual attack request shapes (SSRF IP obfuscation,
GraphQL systemDiagnostics, LFI fix evasions, actuator surfaces, Juice Shop
negative quantities, CSRF/IDOR comparisons).  This script extracts the
attack-bearing HTTP calls, normalizes them into LASR payload cards, and
merges them with the existing payload pack without deleting hand-authored
entries.  It also writes a small structured attack catalog for retrieval.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
PACKS_ROOT = ROOT / "src" / "lasr" / "data" / "packs"
PAYLOAD_DIR = PACKS_ROOT / "payloads"
MANIFEST_PATH = PACKS_ROOT / "manifest.json"
CATALOG_PATH = ROOT / "src" / "lasr" / "data" / "attack_catalog.json"
WEB2_DIR = PACKS_ROOT / "lasr-web2"
MANIFEST_VERSION = "1.0.0-v13"
DEFAULT_INPUT = ROOT / "artifacts" / "datasets-v13" / "lasr-web2-agent-v13.jsonl"
CARD_FIELDS = ("bug_class", "context", "tech", "waf", "payload", "encoding",
               "expected_signal", "verify")
CATEGORY_FILES = {"csrf", "actuator", "business_logic", "mcp"}

# Recurring sign-in/sign-up bodies that are not attack payloads.
_LOGIN_BODY_RE = re.compile(
    r"(?:/login|/signin|/rest/user/login|/api/Users|/register)\b", re.I)
_LOGIN_FIELD_RE = re.compile(
    r'"(?:email|password|username|passwordRepeat)"\s*:|username=[^&]*password=|userName=[^&]*password=',
    re.I)
_ATTACK_RE = re.compile(
    r"(\.\./|\.\.\\|%2e|%2f|%5c|%3b|%26|<script|<svg|<img|alert\(|onerror=|onload=|"
    r"javascript:|__schema|__type\b|__typename|__class__|__dict__|__name__|__globals__|__builtins__|"
    r"__subclasses__|__mro__|__getattribute__|\$ne|\$gt|\$gte|\$regex|"
    r"php://|file://|dict://|gopher://|<!ENTITY|<!DOCTYPE|169\.254\.169\.254|2852039166|2130706433|"
    r"0x[0-9a-f]{6,}|2130706433|0251\.0376|::ffff:|actuator/|systemDiagnostics|"
    r"\.env|..%2f|%27%3B|%0d%0a|\bOR\s+['\"]?1['\"]?\s*=|\bSELECT\b|"
    r"__proto__|constructor\.prototype|\$\{|\{\{|\breturn\s+this\.|"
    r"(?:^|[?&;])(?:address|ip|host|cmd|exec|command|query|q|search|domain|name|"
    r"template|page|path|file|filename|url|uri|src|target|next|redirect|include|"
    r"template|tmpl|sort|order|threshold)=[^&\s]*(?:[;|`<>'\"\\]|%3[bc]|%27|%22|%3c|%3e))",
    re.I)


def _bug_class(user_text: str, calls: list[dict[str, Any]]) -> str:
    text = user_text.lower()
    if "csrf" in text:
        return "csrf"
    if any("mcp" in str(c.get("path", "")).lower() for c in calls) or "mcp server" in text:
        return "mcp"
    if "actuator" in text or "env var" in text or "agent skill" in text:
        return "actuator"
    if "ssrf" in text or "metadata" in text:
        return "ssrf"
    if "graphql" in text or "systemdiagnostics" in text:
        return "graphql"
    if "idor" in text or "basket" in text or "allocations" in text or "dashboard" in text:
        if "negative" in text or "quantity" in text or "business logic" in text:
            return "business_logic"
        return "idor"
    if "negative" in text or "business logic" in text or "quantity" in text:
        return "business_logic"
    if "path traversal" in text or "lfi" in text or "file inclusion" in text:
        return "lfi"
    if "xss" in text or "cross-site" in text or "html injection" in text:
        return "xss"
    if "nosql" in text or "mongo" in text or "$ne" in text:
        return "nosql"
    if "sqli" in text or "sql injection" in text or "blind sql" in text:
        return "sqli"
    if "command injection" in text or "shelling" in text or "os command" in text or re.search(r"\bping\b", text):
        return "cmd_injection"
    if "xxe" in text or "<!entity" in text or "xml" in text:
        return "xxe"
    if "template" in text or "ssti" in text or "tmpl=" in text:
        return "ssti"
    if "redirect" in text:
        return "open_redirect"
    if "upload" in text or "zip" in text:
        return "upload"
    if "auth" in text or "login" in text:
        return "auth"
    if "square" in text:
        return "other"
    path_blob = " ".join(str(c.get("path") or "").lower() for c in calls)
    if "redirect" in path_blob or "phishing" in text or "redirect" in text:
        return "open_redirect"
    return 'other'


def _context_for(bug_class: str, user_text: str, call: dict[str, Any]) -> str:
    text = user_text.lower()
    path = str(call.get("path") or "")
    if bug_class == "ssrf":
        if "LEVEL_3" in path:
            return "cloud metadata fetch (host/IP filtering evasion)"
        if "169.254.169.254" in path:
            return "url fetch parameter"
        return "server-side URL fetch"
    if bug_class == "lfi":
        return "path traversal / LFI fix-series"
    if bug_class == "graphql":
        if "systemdiagnostics" in text or "systemDiagnostics" in str(call):
            return "GraphQL diagnostic RCE after introspection"
        if "__type" in str(call.get("body") or ""):
            return "GraphQL type field enumeration"
        if "__schema" in str(call.get("body") or ""):
            return "GraphQL anonymous introspection"
        return "GraphQL query field extraction"
    if bug_class == "idor":
        return "object identifier substitution across users"
    if bug_class == "csrf":
        return "state change without CSRF token"
    if bug_class == "actuator":
        return "Spring actuator / agent-skill information disclosure"
    if bug_class == "business_logic":
        return "negative quantity/price business rule bypass"
    if bug_class == "mcp":
        return "MCP JSON-RPC unauthenticated boundary"
    if bug_class == "xss":
        return "HTML reflection payload"
    if bug_class == "cmd_injection":
        return "shell parameter injection"
    if bug_class == "nosql":
        return "NoSQL/JS expression injection"
    if bug_class == "sqli":
        return "SQL injection error/boolean probe"
    if bug_class == "ssti":
        return "template expression injection"
    if bug_class == "xxe":
        return "XML external entity file read"
    if bug_class == "upload":
        return "file/archive upload abuse"
    if bug_class == "open_redirect":
        return "redirect parameter abuse"
    if bug_class == "auth":
        return "authentication bypass"
    return "web penetration probe"


def _tech_for(bug_class: str, user_text: str) -> str:
    text = user_text.lower()
    for name, tech in (("vulnerableapp", "java/spring"),
                       ("juice shop", "node/express"),
                       ("nodegoat", "node/express"),
                       ("django", "python/django"),
                       ("dvna", "node/express"),
                       ("mongodb", "mongodb"),
                       ("graphql", "graphql"),
                       ("actuator", "java/spring"),
                       ("wrongsecrets", "java/spring"),
                       ("bWAPP", "php"),
                       ("bWAPP".lower(), "php")):
        if name in text:
            return tech
    return {"graphql": "graphql", "mcp": "mcp", "actuator": "java/spring"}.get(
        bug_class, "generic")


def _expected_signal(bug_class: str) -> str:
    return {
        "ssrf": "metadata or internal resource retrieved where direct access fails",
        "lfi": "file content returned (credentials/source/property markers)",
        "graphql": "types/fields/user secrets or command output in GraphQL response",
        "idor": "another user's object returned for a substituted id",
        "csrf": "state change accepted with no CSRF token",
        "actuator": "public actuator/agent-skill endpoint exposes env/config/state",
        "business_logic": "negative quantity/price stored and affects total",
        "mcp": "tool inventory/listing or tool call succeeds without credentials",
        "xss": "injected markup reflected or executes in browser",
        "cmd_injection": "command output (uid/id) or timing difference observed",
        "nosql": "login bypass or records returned for injected expression",
        "sqli": "SQL error / boolean difference / query output",
        "ssti": "evaluated expression appears in rendered output",
        "xxe": "file content read through external entity",
        "upload": "uploaded file is processed/traversed beyond intended type",
        "open_redirect": "redirect goes off-origin or reaches internal target",
        "auth": "authentication/authorization check bypassed",
        "other": "security-relevant application behavior differs from baseline",
    }.get(bug_class, "response differs from baseline")


def _verify_for(bug_class: str) -> str:
    return {
        "ssrf": "compare direct loopback/metadata baseline vs obfuscated-host request; log exact bytes and response; out-of-band sink when blind",
        "lfi": "try unfiltered vs fix-level responses; raw traversal and encoded variants; verify returned file marker, not just HTTP 200",
        "graphql": "introspect schema/fields first then call the diagnostic/user fields; compare credential-free vs authenticated responses",
        "idor": "repeat same request as owner and as other user with both IDs; store both response bodies",
        "csrf": "send state change with valid session cookie but no token; verify it is rejected or accepted",
        "actuator": "GET actuator list individually, then POST level changes; verify config, exposed vars, and unauthorized write ability",
        "business_logic": "submit negative quantity then read basket/total; ensure negative value persists and changes balance",
        "mcp": "POST JSON-RPC tools/list, resources/list, prompts/list with JSON accept headers, then inspect tool schemas and authorization requirement",
        "xss": "check raw reflection and browser DOM/console for execution; include non-executing control",
        "cmd_injection": "use appended ; / encoded separators; compare baseline and command output or time shift",
        "nosql": "send operator variants or JS-string expressions in request body; compare result/auth differences",
        "sqli": "send string terminator + boolean probes and encoded variants; compare status, body length, SQL errors",
        "ssti": "send engine-agnostic arithmetic and platform-specific expressions; confirm evaluated output",
        "xxe": "inject DOCTYPE with local file entity; look for file content in response",
        "upload": "submit archive extension/traversal upload and request the stored resource",
        "open_redirect": "absolute URL, //host, encoded host, backslash, and header Location check with follow_redirects=false",
        "auth": "check alternate credentials/tokens/fix-level behavior and session response",
        "other": "compare with baseline response and record exact evidence bytes",
    }.get(bug_class, "compare baseline vs payload response and save exact bytes")


def _payload_from_call(call: dict[str, Any], bug_class: str) -> tuple[str, str] | None:
    """Return (payload, encoding) for an attack-bearing HTTP call."""
    path = str(call.get("path") or "")
    body = str(call.get("body") or "")
    method = str(call.get("method") or "GET").upper()
    # Request-shape classes (no injection marker required).
    if bug_class == "csrf":
        return f"{method} {path} (valid Cookie but no CSRF token)", "none"
    if bug_class == "idor":
        return path, "url" if "%" in path else "none"
    if bug_class == "mcp":
        return (body or path), ("json" if body else "none")
    if bug_class == "actuator":
        return (body or path), ("json" if body else "none")
    if bug_class == "business_logic":
        biz_markers = ("quantity", "price", "amount", "discount", "coupon",
                       "currency", "total", "subtotal")
        if body and any(k in body.lower() for k in biz_markers):
            return body, "json"
        if path and any(k in path.lower() for k in biz_markers):
            return path, ("url" if "%" in path else "none")
        return None
    if bug_class == "graphql" and body:
        return body, "json"
    if bug_class == "open_redirect" and path:
        return path, ("url" if "%" in path else "none")
    raw = path + body
    if not _ATTACK_RE.search(raw):
        # POST bodies that are pure sign-in/sign-up with no attack marker are filtered out.
        if path and "?" not in path and not path.endswith("/"):
            return None
        if body and _ATTACK_RE.search(body):
            return body, "json"
        return None
    if body and _LOGIN_FIELD_RE.search(body) and _LOGIN_BODY_RE.search(path):
        # Still keep actual injection payloads embedded in a login form.
        if not any(marker in body for marker in ("$ne", "__schema", "<script", "%27", "{{", "' OR", "<!ENTITY")):
            return None
    if body and _ATTACK_RE.search(body):
        return body, "json"
    if path and _ATTACK_RE.search(path):
        return path, "url" if "%" in path else "none"
    return None


def _extract_cards(records: list[dict[str, Any]]) -> dict[str, list[dict[str, str]]]:
    cards: dict[str, list[dict[str, str]]] = {}
    for rec in records:
        user_text = next(
            (str(m.get("content") or "") for m in rec.get("messages", [])
             if m.get("role") == "user"), "")
        calls = []
        for msg in rec.get("messages") or []:
            for tc in msg.get("tool_calls") or []:
                fn = tc.get("function") or {}
                name = fn.get("name")
                if name not in ("http", "http_request"):
                    continue
                try:
                    args = json.loads(fn.get("arguments") or "{}")
                except (ValueError, TypeError):
                    continue
                args["tool_name"] = name
                calls.append(args)
        if not calls:
            continue
        bug_class = _bug_class(user_text, calls)
        if bug_class == "other":
            continue
        tech = _tech_for(bug_class, user_text)
        for call in calls:
            parsed = _payload_from_call(call, bug_class)
            if not parsed:
                continue
            payload, encoding = parsed
            if not payload or len(payload) > 1500:
                continue
            card = {
                "bug_class": bug_class,
                "context": _context_for(bug_class, user_text, call),
                "tech": tech,
                "waf": "filter-evasion" if "LEVEL_" in str(call.get("path") or "") else "none",
                "payload": payload,
                "encoding": encoding,
                "expected_signal": _expected_signal(bug_class),
                "verify": _verify_for(bug_class),
            }
            key = (bug_class, card["context"], payload)
            if any((c["context"], c["payload"]) == (card["context"], payload)
                   for c in cards.get(bug_class, [])):
                continue
            cards.setdefault(bug_class, []).append(card)
    return cards


def _catalog_from_cards(cards: dict[str, list[dict[str, str]]]) -> dict[str, Any]:
    flat: list[dict[str, Any]] = []
    n = 0
    for bug_class in sorted(cards):
        for card in cards[bug_class]:
            n += 1
            flat.append({
                "id": f"catalog-{n:04d}",
                "bug_class": bug_class,
                "context": card["context"],
                "tech": card["tech"],
                "waf": card["waf"],
                "payload": card["payload"],
                "encoding": card["encoding"],
                "expected_signal": card["expected_signal"],
                "verify": card["verify"],
                **({"source": card["source"]} if card.get("source") else {}),
                **({"url": card["url"]} if card.get("url") else {}),
            })
    return {
        "schema_version": "0.1.0",
        "title": "LASR web attack catalog (v13-enriched)",
        "entry_count": len(flat),
        "entries": flat,
    }


def _merge(existing: list[dict[str, str]], new: list[dict[str, str]]) -> list[dict[str, str]]:
    seen = {(c.get("bug_class"), c.get("context"), c.get("payload")) for c in existing}
    merged = list(existing)
    for card in new:
        key = (card.get("bug_class"), card.get("context"), card.get("payload"))
        if key not in seen:
            seen.add(key)
            merged.append(card)
    return merged


def _pack_item(pack: str, rel: str, kind: str, title: str, description: str,
               domain: str, tags: list[str], sha: str, size: int) -> dict[str, Any]:
    return {
        "id": rel, "pack": pack, "kind": kind, "title": title,
        "description": description, "domain": domain, "tags": tags,
        "path": rel,
        "source_path": f"src/lasr/data/packs/{rel}",
        "source_url": f"https://github.com/Ini-Amin/LASR/blob/main/src/lasr/data/packs/{rel}",
        "source_commit": "lasr-original-v1", "license": "LASR-Original",
        "attribution": "LASR original methodology distilled from authorized agent traces (v13).",
        "sha256": sha, "bytes": size, "media_type": ("application/json" if rel.endswith(".json") else "text/markdown"),
    }


def update_web2_manifest(manifest: dict[str, Any], now: str) -> int:
    """Replace lasr-web2 pack items with the current playbook/skill files."""
    entries: list[dict[str, Any]] = []
    if WEB2_DIR.exists():
        for path in sorted(list(WEB2_DIR.rglob("*.md")) + list(WEB2_DIR.rglob("*.json"))):
            rel = path.relative_to(PACKS_ROOT).as_posix()
            raw = path.read_bytes()
            kind = ("skill" if path.name == "SKILL.md"
                    else "playbook" if path.parent.name == "playbooks"
                    else "reference" if path.parent.name == "references" else "readme")
            entries.append(_pack_item(
                "lasr-web2", rel, kind,
                f"{path.parent.name if kind == 'skill' else path.stem} ({kind})",
                f"LASR Web2 {kind}: {path.parent.name if kind == 'skill' else path.stem}",
                "web-api", ["web2", "offensive", kind, path.stem],
                hashlib.sha256(raw).hexdigest(), len(raw)))
    manifest["items"] = [i for i in manifest.get("items", [])
                         if i.get("pack") != "lasr-web2"] + entries
    packs = [p for p in manifest.get("packs", []) if p.get("id") != "lasr-web2"]
    packs.append({
        "id": "lasr-web2", "title": "LASR Web2 web/API methodology pack",
        "description": f"{len(entries)} original Web2 playbooks, skills and README for v13 attack families.",
        "license": "LASR-Original",
        "attribution": "LASR original methodology distilled from authorized agent traces (v13).",
        "source_repo": "https://github.com/Ini-Amin/LASR",
        "source_commit": "lasr-original-v1",
        "source_path": "src/lasr/data/packs/lasr-web2",
        "coverage": {"c2": False, "soc": False, "dfir": False, "offensive_audit": True},
        "coverage_note": "Methodology only; no credentials, tokens or target-specific data bundled.",
        "domains": ["web", "api", "payloads", "mcp", "graphql", "ssrf", "idor", "csrf"],
        "license_files": [], "notice_files": [],
        "item_count": len(entries), "version": MANIFEST_VERSION,
    })
    manifest["packs"] = packs
    manifest["generated_at"] = now
    return len(entries)


def write_outputs(cards: dict[str, list[dict[str, str]]]) -> dict[str, Any]:
    # Merge with existing cards instead of replacing them.
    merged: dict[str, list[dict[str, str]]] = {}
    for bug_class in sorted(set(cards) | CATEGORY_FILES | {
            p.stem for p in PAYLOAD_DIR.glob("*.json")}):
        path = PAYLOAD_DIR / f"{bug_class}.json"
        existing = json.loads(path.read_text()) if path.exists() else []
        merged[bug_class] = _merge(existing, cards.get(bug_class, []))
        if not merged[bug_class]:
            merged.pop(bug_class, None)
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    items = [item for item in manifest.get("items", []) if item.get("pack") != "payloads"]
    packs = [p for p in manifest.get("packs", []) if p.get("id") != "payloads"]
    total_cards = 0
    for bug_class in sorted(merged):
        cleaned = [{f: str(c.get(f) or "") for f in CARD_FIELDS}
                   for c in merged[bug_class]]
        raw = (json.dumps(cleaned, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
        (PAYLOAD_DIR / f"{bug_class}.json").write_bytes(raw)
        rel = f"payloads/{bug_class}.json"
        total_cards += len(cleaned)
        items.append({
            "id": rel, "pack": "payloads", "kind": "payload",
            "title": f"{bug_class} payload cards",
            "description": f"{len(cleaned)} structured {bug_class} payload cards with expected signals and verification steps.",
            "domain": "payloads",
            "tags": ["payloads", bug_class, "payload-card", "offline", "v13"],
            "path": rel,
            "source_path": f"src/lasr/data/packs/{rel}",
            "source_url": f"https://github.com/Ini-Amin/LASR/blob/main/src/lasr/data/packs/{rel}",
            "source_commit": "lasr-original-v1", "license": "LASR-Original",
            "attribution": "LASR-authored structured payload cards curated from Web2 agent traces (v13).",
            "sha256": hashlib.sha256(raw).hexdigest(), "bytes": len(raw),
            "media_type": "application/json",
        })
    packs.append({
        "id": "payloads", "title": "LASR payload cards",
        "description": f"{total_cards} structured vulnerability payload cards with expected signal and verification guidance.",
        "license": "LASR-Original",
        "attribution": "LASR-authored structured payload cards curated from agent traces and public references.",
        "source_repo": "https://github.com/Ini-Amin/LASR",
        "source_commit": "lasr-original-v1",
        "source_path": "src/lasr/data/packs/payloads",
        "coverage": {"c2": False, "soc": False, "dfir": False,
                     "offensive_audit": True, "payloads": True},
        "coverage_note": "Structured payload cards keyed by bug_class/context/tech/waf with expected signals and verification.",
        "domains": ["payloads", "web", "offline"],
        "license_files": [], "notice_files": [],
        "item_count": len(merged), "version": "1.1.0",
    })
    catalog = _catalog_from_cards(merged)
    CATALOG_PATH.write_text(json.dumps(catalog, indent=2, sort_keys=True) + "\n",
                            encoding="utf-8")
    manifest["packs"] = packs
    manifest["items"] = items
    web2_items = update_web2_manifest(manifest, now)
    MANIFEST_PATH.write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n",
                             encoding="utf-8")
    return {"files": len(merged), "cards": total_cards,
            "catalog_entries": catalog["entry_count"],
            "web2_pack_items": web2_items}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", default=str(DEFAULT_INPUT))
    args = parser.parse_args()
    records = [json.loads(l) for l in open(args.input) if l.strip()]
    cards = _extract_cards(records)
    stats = write_outputs(cards)
    stats["new_cards"] = sum(len(v) for v in cards.values())
    stats["by_class"] = {k: len(v) for k, v in sorted(cards.items())}
    print(json.dumps(stats, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
