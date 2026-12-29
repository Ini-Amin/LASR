"""Skill playbooks, specialist roles, trace search, and semantic dedup.

Everything here is deterministic and stdlib-only. Playbooks are operator
authored instructions (built in or loaded from a skills directory); target
content never becomes a playbook. Specialists are focused worker personas
selected by the planner or inferred from the intent. Trace search reads the
append-only event ledger and returns bounded, secret-redacted snippets.
Semantic dedup catches near-duplicate findings that differ in wording but
describe the same issue on the same endpoint.
"""
from __future__ import annotations

import json
import math
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable, Mapping
from urllib.parse import parse_qsl, urlsplit

from .coverage import TEST_CLASSES, classify_intent
from .secret_hygiene import redact_value

SKILL_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
MAX_SKILL_FILE_BYTES = 64 * 1024
MAX_SKILL_STEPS = 24
MAX_SKILL_TEXT = 4_000
MAX_SPECIALIST_TEXT = 2_000

class SkillError(ValueError):
    """Invalid custom skill or specialist definition."""

def _normalize_name(value: str) -> str:
    name = str(value or "").strip().lower()
    if not name:
        return ""
    if " " in name and SKILL_NAME_RE.match(name.replace(" ", "-")):
        name = name.replace(" ", "-")
    return name

def _default_skills_dir() -> Path | None:
    env = os.environ.get("LASR_SKILLS_DIR", "").strip()
    if env:
        return Path(env).expanduser()
    candidate = Path.home() / ".config" / "lasr" / "skills"
    return candidate if candidate.is_dir() else None

def _as_text_list(value: Any, field_name: str, *, limit: int = MAX_SKILL_STEPS) -> tuple[str, ...]:
    if value is None:
        return ()
    if isinstance(value, str):
        items = [line.strip() for line in value.splitlines() if line.strip()]
    elif isinstance(value, (list, tuple)):
        items = [str(item).strip() for item in value if str(item).strip()]
    else:
        raise SkillError(f"{field_name} must be a list of strings")
    if len(items) > limit:
        items = items[:limit]
    return tuple(item[:1000] for item in items)

def _as_classes(value: Any) -> tuple[str, ...]:
    if value is None:
        return ()
    if isinstance(value, str):
        items = [part.strip() for part in value.split(",") if part.strip()]
    elif isinstance(value, (list, tuple)):
        items = [str(part).strip() for part in value if str(part).strip()]
    else:
        raise SkillError("classes must be a list or comma-separated string")
    classes: list[str] = []
    for item in items:
        if item not in TEST_CLASSES:
            raise SkillError(f"unknown test class {item!r}; allowed: {', '.join(TEST_CLASSES)}")
        if item not in classes:
            classes.append(item)
    return tuple(classes)

@dataclass(frozen=True)
class Skill:
    name: str
    title: str
    description: str
    classes: tuple[str, ...] = ()
    steps: tuple[str, ...] = ()
    evidence: tuple[str, ...] = ()
    preconditions: tuple[str, ...] = ()
    pitfalls: tuple[str, ...] = ()
    source: str = "builtin"
    path: str = ""
    sha256: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name, "title": self.title,
            "description": self.description, "classes": list(self.classes),
            "steps": list(self.steps), "evidence": list(self.evidence),
            "preconditions": list(self.preconditions),
            "pitfalls": list(self.pitfalls),
            "source": self.source, "sha256": self.sha256,
        }

    def render(self, max_chars: int = MAX_SKILL_TEXT) -> str:
        lines = [f"Skill playbook: {self.name} ({self.title})",
                 self.description]
        if self.preconditions:
            lines.append("")
            lines.append("Preconditions:")
            for item in self.preconditions:
                lines.append(f"- {item}")
        lines.append("")
        lines.append("Method:")
        for index, step in enumerate(self.steps, 1):
            lines.append(f"{index}. {step}")
        if self.pitfalls:
            lines.append("")
            lines.append("Known misjudgments:")
            for item in self.pitfalls:
                lines.append(f"- {item}")
        if self.evidence:
            lines.append("")
            lines.append("Evidence discipline:")
            for item in self.evidence:
                lines.append(f"- {item}")
        return "\n".join(lines)[:max_chars]

# Built-in playbooks. Each one is a short, concrete method with evidence
# rules; they are guidance for the worker, not permission to leave scope.
_BUILTIN_SKILLS: tuple[Skill, ...] = (
    Skill(
        name="api-recon",
        title="API recon",
        description="Map the API surface, docs, endpoints, parameters, and auth boundaries.",
        classes=("recon",),
        steps=(
            "Fetch the root, /robots.txt, /sitemap.xml, and common docs paths (/openapi.json, /swagger.json, /api-docs) with http_request.",
            "Inspect HTML and JavaScript bundles for API paths, query parameters, and hostnames; record only in-scope hosts as facts.",
            "Probe discovered endpoints with safe GET/OPTIONS requests and compare status, content type, and response shape.",
            "Identify authentication boundaries (anonymous, session, token, admin) and record each endpoint with its observed behavior.",
            "Write back concrete facts for assets, parameters, and dead ends; do not record a finding until behavior is verified.",
        ),
        evidence=(
            "Quote the exact status line or response fragment that supports each fact.",
            "Keep evidence_sha256 and a verbatim evidence_quote from the tool result.",
        ),
    ),
    Skill(
        name="api-security",
        title="API security",
        description="Test API authentication, authorization, input handling, and business rules end to end.",
        classes=("auth", "access_control", "injection", "xss", "ssrf",
                 "misconfig", "business_logic", "info_disclosure"),
        steps=(
            "Map the endpoint and its expected role or tenant before testing.",
            "Test authentication and session handling: missing token, expired token, altered claims, logout reuse.",
            "Test object and function authorization by comparing two accounts or roles on the same identifier.",
            "Test input handling with one controlled payload at a time; compare against a baseline response.",
            "Verify any suspected issue with a second request or independent evidence before recording it confirmed.",
        ),
        evidence=(
            "Record the baseline and the changed response, not just the payload.",
            "A finding needs verified=true, concrete evidence, verification_method, evidence_sha256, and a verbatim evidence_quote.",
        ),
    ),
    Skill(
        name="auth",
        title="Authentication",
        description="Test login, logout, sessions, tokens, MFA, and password reset flows.",
        classes=("auth",),
        steps=(
            "Map the login, logout, registration, reset, and MFA endpoints and their parameters.",
            "Compare anonymous, authenticated, and expired-session responses.",
            "Inspect tokens and cookies for claims, expiry, scope, and reuse after logout.",
            "Test one auth weakness at a time and verify with a fresh session.",
        ),
        evidence=(
            "Capture the request/response pair that proves the auth state change.",
            "Do not use real operator credentials; use declared test accounts only.",
        ),
    ),
    Skill(
        name="access-control",
        title="Access control",
        description="Test IDOR, BOLA, BFLA, role boundaries, and tenant isolation.",
        classes=("access_control",),
        steps=(
            "Identify object identifiers, roles, and tenants visible to the test account.",
            "Request the same object as a different account or role and compare status and body.",
            "Test horizontal (same role, other owner) and vertical (lower role to higher role) access separately.",
            "Confirm the difference is authorization, not caching or a missing resource, with a second request.",
        ),
        evidence=(
            "Quote both the allowed and denied responses with the identifiers used.",
            "Record the acting role/account in the finding description.",
        ),
    ),
    Skill(
        name="injection",
        title="Injection",
        description="Test SQL, NoSQL, command, template, XXE, and LDAP injection with differential checks.",
        classes=("injection",),
        steps=(
            "Establish a baseline response for the parameter or body field.",
            "Send one benign probe first, then a controlled payload; compare status, length, timing, and error text.",
            "Use time-based or boolean differential checks when output is not reflected.",
            "Repeat the proving request to rule out noise before recording a finding.",
        ),
        evidence=(
            "Quote the baseline and the changed response or timing measurement.",
            "State the exact parameter, payload, and verification method.",
        ),
    ),
    Skill(
        name="xss",
        title="Cross-site scripting",
        description="Test reflected, stored, and DOM XSS in the correct output context.",
        classes=("xss",),
        steps=(
            "Find every place input is reflected or stored, including HTML, attributes, scripts, and JSON.",
            "Start with a harmless marker, then test context-appropriate payloads one at a time.",
            "Embed a unique canary nonce in the payload (window.__lasr_xss, console, alert) and confirm with browser xss_probe; reflection alone is not execution.",
            "Run xss_probe with a benign URL as the negative control; it must return executed=false.",
            "Check whether a CSP or encoding blocks execution before claiming impact.",
        ),
        evidence=(
            "Quote the exact response fragment showing the unencoded payload.",
            "Attach the xss_probe evidence bundle and proof screenshot carrying the nonce.",
            "For stored XSS, verify the payload persists and executes on a fresh read, ideally as another identity.",
        ),
    ),
    Skill(
        name="ssrf",
        title="Server-side request forgery",
        description="Test URL-fetching features for server-side request forgery and redirect abuse.",
        classes=("ssrf",),
        steps=(
            "Identify parameters that accept URLs, hostnames, webhooks, imports, or image sources.",
            "Test a benign in-scope URL first, then a controlled alternate URL and compare responses.",
            "Check redirect handling and URL parser differences with one variation at a time.",
            "Confirm the server fetched the target, not the client, using a unique marker or callback.",
        ),
        evidence=(
            "Quote the response or callback that proves server-side fetching.",
            "Record the exact URL parameter and payload.",
        ),
    ),
    Skill(
        name="misconfig",
        title="Security misconfiguration",
        description="Test headers, CORS, TLS, debug pages, default credentials, and exposed files.",
        classes=("misconfig",),
        steps=(
            "Inspect response headers, CORS behavior, error pages, and directory listings.",
            "Check common exposed files and debug endpoints with safe GET requests.",
            "Test default credentials only against declared test accounts or documented defaults.",
            "Separate cosmetic header gaps from exploitable misconfiguration.",
        ),
        preconditions=(
            "Confirm a block/challenge response is not a cached proxy reply before attributing it.",
        ),
        pitfalls=(
            "A 403/429 from a WAF is not proof the endpoint is secure.",
            "A missing security header alone is cosmetic unless an exploitable path is shown.",
        ),
        evidence=(
            "Quote the header, error page, or response that proves the configuration.",
            "State why the configuration has security impact.",
        ),
    ),
    Skill(
        name="business-logic",
        title="Business logic",
        description="Test workflows, pricing, coupons, refunds, races, and rate limits.",
        classes=("business_logic",),
        steps=(
            "Map the normal workflow and the state transitions the server enforces.",
            "Test one rule at a time: quantity, price, coupon reuse, refund, or step skipping.",
            "For race conditions, send concurrent requests and compare final state.",
            "Verify the server accepted the invalid state, not just that the UI changed.",
        ),
        evidence=(
            "Quote the server response showing the invalid state or balance.",
            "Record the sequence of requests needed to reproduce it.",
        ),
    ),
    Skill(
        name="info-disclosure",
        title="Information disclosure",
        description="Test verbose errors, stack traces, source maps, backups, and sensitive data exposure.",
        classes=("info_disclosure",),
        steps=(
            "Trigger controlled errors and inspect status, body, and headers for internal details.",
            "Check source maps, backups, logs, and metadata files with safe GET requests.",
            "Distinguish public data from secrets or internal implementation details.",
            "Redact any discovered secret in notes and findings; never print operator secrets.",
        ),
        evidence=(
            "Quote the disclosed fragment and identify why it is sensitive.",
            "Do not paste full credentials or tokens into the finding.",
        ),
    ),
    Skill(
        name="codeaudit",
        title="Code audit",
        description="Review source code for trust boundaries, dangerous sinks, and reachable entry points.",
        classes=("recon", "injection", "xss", "access_control", "auth",
                 "ssrf", "misconfig", "business_logic", "info_disclosure"),
        steps=(
            "Map entry points, authentication checks, and data flows from source files.",
            "Trace untrusted input to dangerous sinks and note missing validation or authorization.",
            "Rank candidates by reachability and impact; verify the strongest candidate at runtime.",
            "Record file paths and line references in facts and findings.",
        ),
        evidence=(
            "Quote the relevant source lines and the runtime response that confirms reachability.",
            "A code-only suspicion stays held until runtime evidence is bound.",
        ),
    ),
)

@dataclass
class SkillLibrary:
    skills: dict[str, Skill] = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)
    _custom_names: set[str] = field(default_factory=set)

    def __post_init__(self) -> None:
        if not self.skills:
            self.skills = {skill.name: skill for skill in _BUILTIN_SKILLS}

    @classmethod
    def load(cls, custom_dir: str | Path | None = None) -> "SkillLibrary":
        library = cls()
        if custom_dir:
            directory = Path(custom_dir).expanduser()
            if not directory.is_dir():
                raise SkillError(f"skills directory does not exist: {directory}")
            library.load_directory(directory)
            return library
        default_directory = _default_skills_dir()
        if default_directory is not None and default_directory.is_dir():
            # User discovery is best-effort: one malformed custom file
            # must not take down the whole library (or a hunt) - errors
            # are collected on the library for the caller to surface.
            library.load_directory(default_directory, strict=False)
        return library

    def load_directory(
        self, directory: str | Path, *, strict: bool = True,
    ) -> None:
        directory = Path(directory)
        if not directory.is_dir():
            raise SkillError(f"skills directory does not exist: {directory}")
        # Recursive discovery at any depth (flat files at the root and
        # nested folders alike), excluding dotfiles/dot-dirs and the
        # specialists/ subdirectory (loaded separately as specialists).
        candidates: list[Path] = []
        for path in sorted(directory.rglob("*")):
            if not path.is_file() or path.name.startswith("."):
                continue
            rel_parts = path.relative_to(directory).parts
            if any(part.startswith(".") for part in rel_parts):
                continue
            if rel_parts and rel_parts[0] == "specialists":
                continue
            if path.suffix.lower() in {".json", ".md"}:
                candidates.append(path)
        for path in candidates:
            try:
                if path.stat().st_size > MAX_SKILL_FILE_BYTES:
                    raise SkillError(f"skill file too large: {path.name}")
                if path.suffix.lower() == ".json":
                    skill = _parse_skill_json(path)
                else:
                    skill = _parse_skill_markdown(path)
            except (SkillError, OSError) as exc:
                if strict:
                    raise
                self.errors.append(f"{path.name}: {exc}")
                continue
            self.skills[skill.name] = skill
            self._custom_names.add(skill.name)

    def names(self) -> list[str]:
        return sorted(self.skills)

    def get(self, name: str) -> Skill | None:
        return self.skills.get(_normalize_name(name))

    def resolve(self, name: str) -> Skill | None:
        return self.get(name)

    def catalog(self) -> list[dict[str, Any]]:
        return [self.skills[name].to_dict() for name in self.names()]

    def prompt_catalog(self, max_chars: int = 3_000) -> str:
        # Custom (operator) skills first so they survive truncation;
        # anything omitted is still named in a compact tail line.
        ordered = (
            [n for n in sorted(self._custom_names) if n in self.skills]
            + [n for n in self.names() if n not in self._custom_names])
        if not ordered:
            return "(no skill playbooks loaded)"
        kept: list[str] = []
        omitted: list[str] = []
        used = 0
        for name in ordered:
            line = f"- {name}: {self.skills[name].description}"
            if used + len(line) + 1 > max_chars:
                omitted.append(name)
            else:
                kept.append(line)
                used += len(line) + 1
        if omitted:
            tail = f"(+{len(omitted)} more skills: {', '.join(omitted)})"
            budget = max_chars - used - 1
            if budget > 0:
                kept.append(tail[:budget])
        return "\n".join(kept)[:max_chars] or (
            f"- {ordered[0]}: {self.skills[ordered[0]].description}"
        )[:max_chars]

    def render(self, name: str, max_chars: int = MAX_SKILL_TEXT) -> str:
        skill = self.get(name)
        if skill is None:
            return f"No playbook found for skill '{name}'."
        return skill.render(max_chars=max_chars)

def _parse_skill_json(path: Path) -> Skill:
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise SkillError(f"invalid skill JSON {path.name}: {exc}") from exc
    if not isinstance(raw, dict):
        raise SkillError(f"skill JSON {path.name} must be an object")
    name = _normalize_name(raw.get("name") or path.stem)
    if not SKILL_NAME_RE.match(name):
        raise SkillError(f"invalid skill name {name!r} in {path.name}")
    title = str(raw.get("title") or name).strip()[:200]
    description = str(raw.get("description") or "").strip()[:1000]
    if not description:
        raise SkillError(f"skill {name!r} needs a description")
    steps = _as_text_list(raw.get("steps") or raw.get("method"), "steps")
    if not steps:
        raise SkillError(f"skill {name!r} needs at least one step")
    evidence = _as_text_list(raw.get("evidence"), "evidence", limit=12)
    preconditions = _as_text_list(raw.get("preconditions"), "preconditions",
                                  limit=12)
    pitfalls = _as_text_list(raw.get("pitfalls")
                             or raw.get("known_misjudgments"), "pitfalls",
                             limit=12)
    classes = _as_classes(raw.get("classes"))
    return Skill(name=name, title=title, description=description,
                 classes=classes, steps=steps, evidence=evidence,
                 preconditions=preconditions, pitfalls=pitfalls,
                 source="custom", path=str(path),
                 sha256=_sha256(path.read_bytes()))

def _parse_skill_markdown(path: Path) -> Skill:
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise SkillError(f"cannot read skill {path.name}: {exc}") from exc
    meta: dict[str, str] = {}
    body = text
    if text.startswith("---"):
        parts = text.split("---", 2)
        if len(parts) == 3:
            body = parts[2]
            for line in parts[1].splitlines():
                if ":" not in line:
                    continue
                key, _, value = line.partition(":")
                meta[key.strip().lower()] = value.strip()
    name = _normalize_name(meta.get("name") or path.stem)
    if not SKILL_NAME_RE.match(name):
        raise SkillError(f"invalid skill name {name!r} in {path.name}")
    lines = [line.rstrip() for line in body.splitlines()]
    title = meta.get("title", "").strip()
    if not title:
        for line in lines:
            if line.startswith("# "):
                title = line[2:].strip()
                break
    title = (title or name)[:200]
    steps: list[str] = []
    evidence: list[str] = []
    preconditions: list[str] = []
    pitfalls: list[str] = []
    in_evidence = False
    section = "body"
    paragraphs: list[str] = []
    current: list[str] = []

    def _flush() -> None:
        nonlocal current
        if not current:
            return
        joined = " ".join(current)
        current = []
        if section == "preconditions":
            preconditions.append(joined)
        elif section == "pitfalls":
            pitfalls.append(joined)
        elif section == "evidence":
            evidence.append(joined)
        else:
            paragraphs.append(joined)

    def _section_for(heading: str) -> str:
        if heading in {"evidence", "evidence discipline", "evidence rules"}:
            return "evidence"
        if heading in {"preconditions", "precondition", "prerequisites"}:
            return "preconditions"
        if heading in {"known misjudgments", "known-misjudgments",
                       "pitfalls", "misjudgments"}:
            return "pitfalls"
        if heading in {"method", "steps", "procedure"}:
            return "steps"
        return "body"

    for line in lines:
        stripped = line.strip()
        if not stripped:
            _flush()
            continue
        if stripped.startswith("#"):
            _flush()
            heading = stripped.lstrip("#").strip().lower().rstrip(":")
            section = _section_for(heading)
            in_evidence = section == "evidence"
            continue
        lowered = stripped.lower().rstrip(":")
        if lowered in {"evidence", "evidence discipline", "evidence rules",
                       "preconditions", "precondition", "prerequisites",
                       "known misjudgments", "pitfalls", "misjudgments",
                       "method", "steps", "procedure"}:
            _flush()
            section = _section_for(lowered)
            in_evidence = section == "evidence"
            continue
        bullet = re.match(r"^(?:[-*]|\d+[.)])\s+(.*)$", stripped)
        if bullet:
            item = bullet.group(1).strip()
            if section == "preconditions":
                preconditions.append(item)
            elif section == "pitfalls":
                pitfalls.append(item)
            elif section == "evidence" or in_evidence:
                evidence.append(item)
            else:
                steps.append(item)
        else:
            current.append(stripped)
    _flush()
    description = meta.get("description", "").strip()
    if not description and paragraphs:
        description = paragraphs[0]
    if not description:
        raise SkillError(f"skill {name!r} needs a description")
    if not steps:
        steps = paragraphs[1:] if len(paragraphs) > 1 else paragraphs
    if not steps:
        raise SkillError(f"skill {name!r} needs at least one step")
    classes = _as_classes(meta.get("classes"))
    return Skill(name=name, title=title, description=description[:1000],
                 classes=classes,
                 steps=_as_text_list(steps, "steps"),
                 evidence=_as_text_list(evidence, "evidence", limit=12),
                 preconditions=_as_text_list(preconditions, "preconditions",
                                             limit=12),
                 pitfalls=_as_text_list(pitfalls, "pitfalls", limit=12),
                 source="custom", path=str(path),
                 sha256=_sha256(path.read_bytes()))

def _sha256(data: bytes) -> str:
    import hashlib
    return hashlib.sha256(data).hexdigest()

# -- specialists -----------------------------------------------------------

ALL_TOOL_NAMES = ("http_request", "shell", "read_file", "write_file",
                  "record_finding", "add_note", "browser", "execute_code",
                  "search_trace", "trace_search", "fetch_source",
                  "search_packs", "read_pack", "payload_lookup",
                  "compose_payload", "research_search", "research_scrape",
                  "save_script", "run_script", "list_scripts")
WRITE_BACK_TOOLS = {"record_finding", "add_note", "search_trace", "trace_search"}

@dataclass(frozen=True)
class Specialist:
    name: str
    title: str
    description: str
    classes: tuple[str, ...] = ()
    skills: tuple[str, ...] = ()
    tools: tuple[str, ...] = ()
    prompt: str = ""
    source: str = "builtin"

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name, "title": self.title,
            "description": self.description, "classes": list(self.classes),
            "skills": list(self.skills), "tools": list(self.tools),
            "prompt": self.prompt, "source": self.source,
        }

    def render(self, max_chars: int = MAX_SPECIALIST_TEXT) -> str:
        lines = [f"Specialist: {self.name} ({self.title})", self.description]
        if self.prompt:
            lines.append(self.prompt)
        if self.tools:
            lines.append("Preferred tools: " + ", ".join(self.tools))
        return "\n".join(lines)[:max_chars]

def _all_tools() -> tuple[str, ...]:
    return ALL_TOOL_NAMES

_BUILTIN_SPECIALISTS: tuple[Specialist, ...] = (
    Specialist(
        name="generalist", title="Generalist",
        description="Balanced worker for mixed or broad intents.",
        classes=(), skills=("api-security",), tools=_all_tools(),
        prompt="Cover recon, verification, and write-back; pick the narrowest next test.",
    ),
    Specialist(
        name="recon", title="Recon specialist",
        description="Maps surface, endpoints, parameters, and auth boundaries.",
        classes=("recon",), skills=("api-recon",), tools=_all_tools(),
        prompt="Prefer safe discovery requests; record assets and dead ends as facts before probing deeper.",
    ),
    Specialist(
        name="auth", title="Authentication specialist",
        description="Tests login, sessions, tokens, MFA, and reset flows.",
        classes=("auth",), skills=("auth",), tools=_all_tools(),
        prompt="Compare anonymous, authenticated, and expired-session behavior; never use operator credentials.",
    ),
    Specialist(
        name="access_control", title="Access control specialist",
        description="Tests IDOR, BOLA, BFLA, role, and tenant boundaries.",
        classes=("access_control",), skills=("access-control",), tools=_all_tools(),
        prompt="Compare the same object across accounts or roles and quote both responses.",
    ),
    Specialist(
        name="injection", title="Injection specialist",
        description="Tests SQL, NoSQL, command, template, XXE, and LDAP injection.",
        classes=("injection",), skills=("injection",), tools=_all_tools(),
        prompt="Use a baseline and one controlled payload at a time; repeat the proving request.",
    ),
    Specialist(
        name="xss", title="XSS specialist",
        description="Tests reflected, stored, and DOM cross-site scripting.",
        classes=("xss",), skills=("xss",), tools=_all_tools(),
        prompt="Match the payload to the output context and confirm execution or quote the unencoded output.",
    ),
    Specialist(
        name="ssrf", title="SSRF specialist",
        description="Tests server-side URL fetching and redirect abuse.",
        classes=("ssrf",), skills=("ssrf",), tools=_all_tools(),
        prompt="Prove the server performed the fetch with a unique marker or callback.",
    ),
    Specialist(
        name="misconfig", title="Misconfiguration specialist",
        description="Tests headers, CORS, TLS, debug pages, and exposed files.",
        classes=("misconfig",), skills=("misconfig",), tools=_all_tools(),
        prompt="Separate cosmetic gaps from exploitable configuration and quote the response.",
    ),
    Specialist(
        name="business_logic", title="Business logic specialist",
        description="Tests workflows, pricing, coupons, refunds, races, and rate limits.",
        classes=("business_logic",), skills=("business-logic",), tools=_all_tools(),
        prompt="Verify the server accepted the invalid state, not just a UI change.",
    ),
    Specialist(
        name="info_disclosure", title="Disclosure specialist",
        description="Tests verbose errors, source maps, backups, and sensitive exposure.",
        classes=("info_disclosure",), skills=("info-disclosure",), tools=_all_tools(),
        prompt="Redact discovered secrets and explain why the disclosed fragment is sensitive.",
    ),
    Specialist(
        name="codeaudit", title="Code audit specialist",
        description="Reviews source for reachable trust boundaries and dangerous sinks.",
        classes=("recon", "injection", "xss", "access_control", "auth",
                 "ssrf", "misconfig", "business_logic", "info_disclosure"),
        skills=("codeaudit",),
        tools=("read_file", "write_file", "shell", "http_request",
               "execute_code", "search_trace", "search_packs", "read_pack",
               "add_note", "record_finding"),
        prompt="Trace untrusted input to sinks, record file references, and verify candidates at runtime.",
    ),
)

@dataclass
class SpecialistRegistry:
    specialists: dict[str, Specialist] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not self.specialists:
            self.specialists = {item.name: item for item in _BUILTIN_SPECIALISTS}

    @classmethod
    def load(cls, custom_dir: str | Path | None = None) -> "SpecialistRegistry":
        registry = cls()
        directory = Path(custom_dir).expanduser() if custom_dir else _default_skills_dir()
        if directory is not None:
            spec_dir = directory / "specialists"
            if spec_dir.is_dir():
                registry.load_directory(spec_dir)
        return registry

    def load_directory(self, directory: str | Path) -> None:
        directory = Path(directory)
        if not directory.is_dir():
            raise SkillError(f"specialists directory does not exist: {directory}")
        for path in sorted(directory.glob("*.json")):
            if path.name.startswith("."):
                continue
            if path.stat().st_size > MAX_SKILL_FILE_BYTES:
                raise SkillError(f"specialist file too large: {path.name}")
            specialist = _parse_specialist_json(path)
            self.specialists[specialist.name] = specialist

    def names(self) -> list[str]:
        return sorted(self.specialists)

    def get(self, name: str) -> Specialist | None:
        return self.specialists.get(_normalize_name(name))

    def catalog(self) -> list[dict[str, Any]]:
        return [self.specialists[name].to_dict() for name in self.names()]

    def prompt_catalog(self, max_chars: int = 2_000) -> str:
        lines = [f"- {item.name}: {item.description}"
                 for item in (self.specialists[name] for name in self.names())]
        return "\n".join(lines)[:max_chars] or "(no specialists loaded)"

    def resolve(self, name: str | None = None, *, skill: str = "",
                title: str = "", instruction: str = "", reason: str = "") -> Specialist:
        if name:
            explicit = self.get(name)
            if explicit is not None:
                return explicit
        if skill:
            normalized = _normalize_name(skill)
            direct = self.get(normalized)
            if direct is not None:
                return direct
            for specialist in self.specialists.values():
                if normalized in specialist.skills:
                    return specialist
        classes = classify_intent({"skill": skill, "title": title,
                                   "instruction": instruction, "reason": reason})
        if len(classes) == 1 and classes[0] != "other":
            matched = self.get(classes[0])
            if matched is not None:
                return matched
        return self.get("generalist") or next(iter(self.specialists.values()))

def _parse_specialist_json(path: Path) -> Specialist:
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise SkillError(f"invalid specialist JSON {path.name}: {exc}") from exc
    if not isinstance(raw, dict):
        raise SkillError(f"specialist JSON {path.name} must be an object")
    name = _normalize_name(raw.get("name") or path.stem)
    if not SKILL_NAME_RE.match(name):
        raise SkillError(f"invalid specialist name {name!r} in {path.name}")
    title = str(raw.get("title") or name).strip()[:200]
    description = str(raw.get("description") or "").strip()[:1000]
    if not description:
        raise SkillError(f"specialist {name!r} needs a description")
    classes = _as_classes(raw.get("classes"))
    skills = tuple(_normalize_name(item) for item in _as_text_list(raw.get("skills"), "skills", limit=12))
    tools_raw = _as_text_list(raw.get("tools"), "tools", limit=len(ALL_TOOL_NAMES))
    tools = tuple(tool for tool in tools_raw if tool in ALL_TOOL_NAMES)
    prompt = str(raw.get("prompt") or "").strip()[:MAX_SPECIALIST_TEXT]
    return Specialist(name=name, title=title, description=description,
                      classes=classes, skills=skills, tools=tools,
                      prompt=prompt, source="custom")

def rank_tool_schemas(schemas: list[dict[str, Any]], query: str, *,
                      limit: int = 16,
                      always: Iterable[str] = ()) -> list[dict[str, Any]]:
    """Opt-in BM25 re-ranking of worker tool schemas for one intent.

    Mandatory write-back tools, custom adapter tools, and names in ``always``
    are retained regardless of score. When the query has no lexical overlap
    with any tool, the full input is returned unchanged (fail-open).
    """
    from .models import ContextItem
    from .retrieval import BM25Index
    from .tools_base import TOOL_SCHEMAS, WORKER_TOOL_SCHEMAS
    if limit <= 0 or not str(query or "").strip() or not schemas:
        return list(schemas)
    items: list[ContextItem] = []
    seen: set[str] = set()
    for schema in schemas:
        fn = schema.get("function") or {}
        name = str(fn.get("name") or "")
        if not name or name in seen:
            continue
        seen.add(name)
        params = (fn.get("parameters") or {}).get("properties") or {}
        content = " ".join([name, str(fn.get("description") or ""),
                            " ".join(str(key) for key in params)])
        items.append(ContextItem(item_id=name, category="tool_schema",
                                 content=content, summary=content))
    scores = dict(BM25Index(items).search(str(query)))
    if not scores:
        return list(schemas)
    builtin = {
        str((s.get("function") or {}).get("name") or "")
        for s in (*TOOL_SCHEMAS, *WORKER_TOOL_SCHEMAS)}
    mandatory = set(WRITE_BACK_TOOLS) | {str(name) for name in always}
    mandatory.update(name for name in seen if name not in builtin)
    ranked_order = sorted(
        range(len(schemas)),
        key=lambda index: (
            -scores.get(str((schemas[index].get("function") or {}).get("name") or ""), 0.0),
            index))
    kept: set[str] = set()
    for index in ranked_order:
        if len(kept) >= limit:
            break
        name = str((schemas[index].get("function") or {}).get("name") or "")
        if name:
            kept.add(name)
    kept.update(mandatory)
    return [schema for index, schema in enumerate(schemas)
            if str((schema.get("function") or {}).get("name") or "") in kept]


def filter_tool_schemas(schemas: list[dict[str, Any]],
                        specialist: Specialist | None) -> list[dict[str, Any]]:
    """Keep specialist tools, write-back tools, and custom adapter tools."""
    if specialist is None or not specialist.tools:
        return list(schemas)
    allowed = set(specialist.tools) | WRITE_BACK_TOOLS
    kept: list[dict[str, Any]] = []
    for schema in schemas:
        name = str((schema.get("function") or {}).get("name") or "")
        if name in allowed or name not in ALL_TOOL_NAMES:
            kept.append(schema)
    return kept

def resolve_specialist(registry: SpecialistRegistry, name: str | None = None, *,
                       skill: str = "", title: str = "", instruction: str = "",
                       reason: str = "") -> Specialist:
    return registry.resolve(name, skill=skill, title=title,
                            instruction=instruction, reason=reason)

# -- trace search ----------------------------------------------------------

_TRACE_STOPWORDS = {"a", "an", "the", "and", "or", "of", "to", "in", "on",
                    "for", "with", "is", "was", "be", "at", "by", "from"}

def _trace_tokens(text: str) -> list[str]:
    return [token for token in re.findall(r"[a-z0-9_]+", str(text or "").lower())
            if token and token not in _TRACE_STOPWORDS]

def _trace_documents(events: Iterable[Any], run_id: str = "") -> list[dict[str, Any]]:
    docs: list[dict[str, Any]] = []
    for event in events:
        etype = str(getattr(event, "event_type", ""))
        payload = getattr(event, "payload", None) or {}
        if not isinstance(payload, dict):
            continue
        if run_id and payload.get("run_id") != run_id:
            continue
        seq = int(getattr(event, "seq", 0) or 0)
        kind = ""
        tool = ""
        text = ""
        intent_id = payload.get("intent_id")
        if etype == "hunt.tool_call":
            kind = "tool_call"
            tool = str(payload.get("tool") or "")
            args = payload.get("arguments")
            try:
                args_text = json.dumps(args, sort_keys=True, default=str)
            except (TypeError, ValueError):
                args_text = str(args)
            text = f"{tool} {args_text}"
        elif etype == "hunt.tool_result":
            kind = "tool_result"
            tool = str(payload.get("tool") or "")
            result = payload.get("result")
            try:
                result_text = json.dumps(result, sort_keys=True, default=str)
            except (TypeError, ValueError):
                result_text = str(result)
            text = f"{tool} {result_text}"
        elif etype in {"hunt.finding", "hunt.finding_upgraded", "hunt.finding_duplicate"}:
            kind = "finding"
            tool = "record_finding"
            text = " ".join(str(payload.get(key) or "") for key in
                            ("title", "severity", "description", "evidence",
                             "verification_method", "evidence_quote"))
        elif etype in {"hunt.fact", "hunt.hint", "hunt.reason", "hunt.note"}:
            kind = etype.split(".", 1)[1]
            tool = "add_note"
            text = " ".join(str(payload.get(key) or "") for key in
                            ("text", "source", "confidence"))
        elif etype == "hunt.llm_call":
            kind = "llm_call"
            tool = str(payload.get("role") or "")
            calls = payload.get("tool_calls") or []
            try:
                calls_text = json.dumps(calls, sort_keys=True, default=str)
            except (TypeError, ValueError):
                calls_text = str(calls)
            text = f"{payload.get('content') or ''} {calls_text}"
        elif etype in {"hunt.intent_created", "hunt.intent_claimed",
                       "hunt.intent_completed", "hunt.intent_blocked",
                       "hunt.intent_failed", "hunt.intent_requeued"}:
            kind = "intent"
            intent_id = payload.get("intent_id") or payload.get("id")
            text = " ".join(str(payload.get(key) or "") for key in
                            ("title", "instruction", "reason", "skill",
                             "specialist", "result_summary", "blocked_reason",
                             "error", "status"))
        elif etype == "hunt.scope_denied":
            kind = "denial"
            tool = "http_request"
            text = " ".join(str(payload.get(key) or "") for key in
                            ("url", "host", "error", "message"))
        elif etype == "gate.decision":
            kind = "gate"
            tool = str(payload.get("tool") or "")
            text = " ".join(str(payload.get(key) or "") for key in
                            ("reason", "disposition", "message"))
        elif etype in {"hunt.skill_used", "hunt.specialist_used"}:
            kind = "skill"
            text = " ".join(str(payload.get(key) or "") for key in
                            ("skill", "specialist", "source"))
        else:
            continue
        if not text.strip():
            continue
        docs.append({
            "seq": seq, "event_type": etype, "kind": kind, "tool": tool,
            "intent_id": str(intent_id) if intent_id else "",
            "role": str(payload.get("role") or ""),
            "evidence_sha256": str(payload.get("evidence_sha256") or ""),
            "text": text,
        })
    return docs

def _snippet(text: str, query_terms: list[str], max_chars: int) -> str:
    lowered = text.lower()
    position = -1
    for term in query_terms:
        found = lowered.find(term)
        if found >= 0 and (position < 0 or found < position):
            position = found
    if position < 0:
        position = 0
    start = max(0, position - max_chars // 3)
    end = min(len(text), start + max_chars)
    snippet = re.sub(r"\s+", " ", text[start:end]).strip()
    if start > 0:
        snippet = "..." + snippet
    if end < len(text):
        snippet = snippet + "..."
    return str(redact_value(snippet))

_TRACE_KIND_WEIGHTS = {
    "finding": 1.25,
    "fact": 1.15, "hint": 1.15, "reason": 1.15, "note": 1.15,
    "tool_result": 1.05,
    "intent": 1.0, "denial": 1.0,
    "gate": 0.9,
    "llm_call": 0.85,
    "tool_call": 0.8, "skill": 0.8,
}

def search_trace(store: Any, query: str = "", *, run_id: str = "",
                 tool: str = "", intent_id: str = "", kind: str = "",
                 limit: int = 10, max_snippet: int = 400,
                 events: list[Any] | None = None) -> dict[str, Any]:
    """Search the event trace and return bounded, redacted snippets."""
    if events is None:
        try:
            events = store.list_events(limit=1_000_000)
        except Exception:
            events = []
    docs = _trace_documents(events, run_id=run_id)
    if tool:
        wanted_tool = str(tool).strip().lower()
        docs = [doc for doc in docs if doc["tool"].lower() == wanted_tool]
    else:
        # Prior trace searches are self-referential noise; ask for them
        # explicitly with tool="search_trace" when needed.
        docs = [doc for doc in docs if doc["tool"] != "search_trace"]
    if intent_id:
        docs = [doc for doc in docs if doc["intent_id"] == str(intent_id)]
    if kind:
        wanted_kinds = {part.strip().lower() for part in str(kind).split(",")
                        if part.strip()}
        docs = [doc for doc in docs if doc["kind"].lower() in wanted_kinds]
    query_terms = _trace_tokens(query)
    limit = max(1, min(int(limit or 10), 100))
    max_snippet = max(80, min(int(max_snippet or 400), 2_000))
    if not query_terms:
        if str(query or "").strip():
            return {"query": query, "matches": [], "count": 0,
                    "truncated": False, "total": 0}
        selected = sorted(docs, key=lambda doc: doc["seq"], reverse=True)[:limit]
        matches = [{
            "seq": doc["seq"], "event_type": doc["event_type"],
            "kind": doc["kind"], "tool": doc["tool"],
            "intent_id": doc["intent_id"], "role": doc["role"],
            "evidence_sha256": doc["evidence_sha256"], "score": 0.0,
            "snippet": _snippet(doc["text"], [], max_snippet),
        } for doc in selected]
        return {"query": query, "matches": matches, "count": len(matches),
                "truncated": len(docs) > limit, "total": len(docs)}
    tokenized = [(doc, _trace_tokens(doc["text"])) for doc in docs]
    df: dict[str, int] = {}
    for _, terms in tokenized:
        for term in set(terms):
            df[term] = df.get(term, 0) + 1
    total_docs = max(1, len(tokenized))
    phrase = " ".join(query_terms)
    scored: list[tuple[float, dict[str, Any]]] = []
    for doc, terms in tokenized:
        if not terms:
            continue
        counts: dict[str, int] = {}
        for term in terms:
            counts[term] = counts.get(term, 0) + 1
        score = 0.0
        matched = 0
        for term in set(query_terms):
            frequency = counts.get(term, 0)
            if not frequency:
                continue
            matched += 1
            idf = math.log(1.0 + (total_docs - df.get(term, 0) + 0.5)
                           / (df.get(term, 0) + 0.5))
            score += idf * (1.0 + math.log(frequency))
        if not matched:
            continue
        if phrase and phrase in " ".join(terms):
            score += 2.0
        if matched == len(set(query_terms)):
            score += 0.5
        score *= _TRACE_KIND_WEIGHTS.get(doc["kind"], 1.0)
        scored.append((score, doc))
    scored.sort(key=lambda pair: (-pair[0], -pair[1]["seq"]))
    selected_pairs = scored[:limit]
    matches = [{
        "seq": doc["seq"], "event_type": doc["event_type"],
        "kind": doc["kind"], "tool": doc["tool"],
        "intent_id": doc["intent_id"], "role": doc["role"],
        "evidence_sha256": doc["evidence_sha256"],
        "score": round(pair_score, 4),
        "snippet": _snippet(doc["text"], query_terms, max_snippet),
    } for pair_score, doc in selected_pairs]
    return {"query": query, "matches": matches, "count": len(matches),
            "truncated": len(scored) > limit, "total": len(scored)}

# -- semantic finding dedup ------------------------------------------------

_SEMANTIC_STOPWORDS = {
    "a", "an", "the", "in", "on", "at", "via", "of", "to", "for", "with",
    "and", "or", "is", "are", "was", "were", "be", "by", "from", "as",
    "parameter", "param", "endpoint", "page", "found", "issue", "vulnerability",
    "vulnerable", "bug", "problem", "possible", "potential", "confirmed",
    "allows", "allow", "can", "could", "may", "might", "that", "this",
    "using", "through", "when", "into", "over", "under", "its", "their",
    "missing", "header", "headers", "present", "absent", "response",
    "server", "site", "web", "application", "app", "value", "values",
    "input", "field", "fields", "data", "request", "causes", "cause",
    "triggers", "trigger", "returns", "return", "shows", "show",
}

# Deterministic security-term canonicalisation so reworded findings collide
# without an embedding model. Multi-word phrases are replaced before tokens
# are split; single words map to one canonical token.
_SEMANTIC_PHRASES: tuple[tuple[str, str], ...] = (
    ("cross site scripting", "xss"),
    ("cross-site scripting", "xss"),
    ("sql injection", "sqli"),
    ("nosql injection", "nosqli"),
    ("server side request forgery", "ssrf"),
    ("server-side request forgery", "ssrf"),
    ("broken object level authorization", "idor"),
    ("broken object access", "idor"),
    ("insecure direct object reference", "idor"),
    ("information disclosure", "info_disclosure"),
    ("business logic", "business_logic"),
    ("access control", "access_control"),
    ("open redirect", "open_redirect"),
    ("command injection", "cmdi"),
    ("local file inclusion", "lfi"),
    ("remote code execution", "rce"),
)
_SEMANTIC_WORDS: dict[str, str] = {
    "reflected": "reflect", "reflection": "reflect", "reflects": "reflect",
    "reflecting": "reflect",
    "authentication": "auth", "authorization": "authz",
    "authorisation": "authz",
    "scripting": "xss",
    "bola": "idor", "bfla": "authz",
    "disclosure": "info_disclosure", "leak": "info_disclosure",
    "leaks": "info_disclosure", "leaked": "info_disclosure",
    "misconfiguration": "misconfig", "misconfigured": "misconfig",
    "vulnerability": "vuln", "vulnerabilities": "vuln",
    "bypass": "bypass", "bypasses": "bypass", "bypassed": "bypass",
    "unescaped": "unescaped", "unencoded": "unescaped",
    "encoding": "encode", "encoded": "encode",
    "execution": "exec", "execute": "exec", "executed": "exec",
    "injection": "inject", "injected": "inject",
}

def _canonicalize_semantic_text(text: str) -> str:
    lowered = str(text or "").lower()
    for phrase, replacement in _SEMANTIC_PHRASES:
        lowered = lowered.replace(phrase, replacement)
    tokens = re.findall(r"[a-z0-9_]+", lowered)
    return " ".join(_SEMANTIC_WORDS.get(token, token) for token in tokens)

_HTML_TAG_RE = re.compile(r"</?[A-Za-z][^<>]*>")

def _split_endpoint(value: str) -> tuple[str, str]:
    """Split ``host/path`` into host and path; relative paths have no host."""
    host, sep, rest = value.partition("/")
    if not sep:
        return "", value
    return host, "/" + rest

def _endpoints_agree(left: str, right: str) -> bool:
    if left == right:
        return True
    left_host, left_path = _split_endpoint(left)
    right_host, right_path = _split_endpoint(right)
    if left_path != right_path:
        return False
    return not (left_host and right_host and left_host != right_host)

def _extract_endpoint(text: str) -> tuple[str, tuple[str, ...]]:
    # Strip markup first: "</script>" would otherwise look like the path
    # "/script", and closing tags are the most common "endpoint" in HTML
    # evidence.
    cleaned = _HTML_TAG_RE.sub(" ", text)
    match = re.search(r"https?://[^\s'\"<>)]+", cleaned)
    if not match:
        match = re.search(r"(?<![\w.])/[A-Za-z0-9_\-./~%]+(?:\?[^\s'\"<>)]*)?",
                          cleaned)
    if not match:
        return "", ()
    try:
        parsed = urlsplit(match.group(0).rstrip(".,;:"))
    except ValueError:
        return "", ()
    params = tuple(sorted({name for name, _ in
                           parse_qsl(parsed.query, keep_blank_values=True)}))
    path = parsed.path.rstrip("/") or "/"
    host = parsed.netloc.lower()
    # Keep the host so the same path on two assets does not collapse into one
    # finding; relative evidence keeps a bare path.
    return (f"{host}{path}" if host else path), params

def _finding_endpoint(finding: Mapping[str, Any]) -> tuple[str, tuple[str, ...]]:
    for key in ("evidence", "description", "title"):
        path, params = _extract_endpoint(str(finding.get(key) or ""))
        if path:
            return path, params
    return "", ()

def _semantic_tokens(text: str, drop: set[str]) -> list[str]:
    tokens = [token for token in _canonicalize_semantic_text(text).split()
              if token and token not in _SEMANTIC_STOPWORDS and token not in drop]
    return tokens

def _cosine_counts(left: dict[str, float], right: dict[str, float]) -> float:
    if not left or not right:
        return 0.0
    dot = sum(value * right.get(key, 0.0) for key, value in left.items())
    left_norm = math.sqrt(sum(value * value for value in left.values()))
    right_norm = math.sqrt(sum(value * value for value in right.values()))
    if not left_norm or not right_norm:
        return 0.0
    return dot / (left_norm * right_norm)

def _trigrams(text: str) -> set[str]:
    normalized = _canonicalize_semantic_text(text)
    if len(normalized) < 3:
        return {normalized} if normalized else set()
    return {normalized[index:index + 3]
            for index in range(len(normalized) - 2)}

def semantic_finding_similarity(left: Mapping[str, Any],
                                right: Mapping[str, Any]) -> float:
    """Deterministic 0..1 similarity for two findings.

    Endpoint paths must agree when both findings name one. Token cosine and
    character-trigram overlap catch reworded titles; severity is ignored so
    the same issue reported at two severities still deduplicates.
    """
    left_path, left_params = _finding_endpoint(left)
    right_path, right_params = _finding_endpoint(right)
    if left_path and right_path and not _endpoints_agree(left_path, right_path):
        return 0.0
    left_title = str(left.get("title") or "")
    right_title = str(right.get("title") or "")
    if not left_title.strip() or not right_title.strip():
        return 0.0
    left_norm = _canonicalize_semantic_text(left_title)
    right_norm = _canonicalize_semantic_text(right_title)
    if left_norm and left_norm == right_norm:
        base = 1.0
    else:
        drop = set(left_params) | set(right_params)
        left_text = " ".join(str(left.get(key) or "") for key in
                             ("title", "description"))
        right_text = " ".join(str(right.get(key) or "") for key in
                              ("title", "description"))
        left_tokens = _semantic_tokens(left_text, drop)
        right_tokens = _semantic_tokens(right_text, drop)
        if not left_tokens or not right_tokens:
            return 0.0
        left_counts: dict[str, float] = {}
        for token in left_tokens:
            left_counts[token] = left_counts.get(token, 0.0) + 1.0
        right_counts: dict[str, float] = {}
        for token in right_tokens:
            right_counts[token] = right_counts.get(token, 0.0) + 1.0
        cosine = _cosine_counts(left_counts, right_counts)
        left_tri = _trigrams(left_title)
        right_tri = _trigrams(right_title)
        trigram = (len(left_tri & right_tri) / len(left_tri | right_tri)
                   if left_tri and right_tri else 0.0)
        base = 0.7 * cosine + 0.3 * trigram
        if min(len(left_norm), len(right_norm)) >= 8 and (
                left_norm in right_norm or right_norm in left_norm):
            base = max(base, 0.9)
    if left_path and right_path:
        if left_params and right_params and not (set(left_params) & set(right_params)):
            base *= 0.9
    elif left_path or right_path:
        base *= 0.9
    return round(max(0.0, min(1.0, base)), 6)

def finding_similarity(left: Mapping[str, Any],
                       right: Mapping[str, Any]) -> float:
    return semantic_finding_similarity(left, right)

def find_semantic_duplicate(
        finding: Mapping[str, Any], existing: Iterable[Mapping[str, Any]],
        threshold: float = 0.55, *,
        require_endpoint: bool = True) -> tuple[Mapping[str, Any] | None, float]:
    """Return the most similar existing finding at or above threshold.

    With ``require_endpoint`` (the default) both findings must name an
    endpoint path and the paths must agree. That keeps semantic matching
    anchored to the same asset; exact fingerprint dedup still handles
    findings without a URL.
    """
    finding_path, _ = _finding_endpoint(finding)
    if require_endpoint and not finding_path:
        return None, 0.0
    best: Mapping[str, Any] | None = None
    best_score = 0.0
    for candidate in existing:
        if not isinstance(candidate, Mapping):
            continue
        candidate_path, _ = _finding_endpoint(candidate)
        if require_endpoint and not candidate_path:
            continue
        score = semantic_finding_similarity(finding, candidate)
        if score > best_score:
            best_score = score
            best = candidate
    if best is not None and best_score >= float(threshold):
        return best, best_score
    return None, best_score

# Convenience aliases for callers and tests.
load_skills = SkillLibrary.load
load_specialists = SpecialistRegistry.load
trace_search = search_trace
