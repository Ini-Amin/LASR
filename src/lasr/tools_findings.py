"""Finding fingerprints, counterdeception detectors, and finding tools."""
from __future__ import annotations

import hashlib
import re
import uuid
from typing import Any
from urllib.parse import parse_qsl, urlsplit

from .finding_policy import normalize_stubbed, validate_finding_controls
from .model_evaluation import finding_schema_errors
from .tools_base import (MAX_SHELL_CHARS, SEVERITIES,
                         ToolExecutorState)
from .verifier import IndependentEvidenceVerifier, VerificationError

_TITLE_STOPWORDS = {"a", "an", "the", "in", "on", "at", "via", "of", "to",
                    "parameter", "param", "endpoint", "page", "found", "issue"}


def _finding_endpoint(text: str) -> tuple[str, tuple[str, ...]]:
    """Extract (path, query-param-names) from a URL or path in free text."""
    match = re.search(r"https?://[^\s'\"<>)]+", text)
    if not match:
        match = re.search(r"(?<![\w.])/[A-Za-z0-9_\-./~%]+(?:\?[^\s'\"<>)]*)?", text)
    if not match:
        return "", ()
    parsed = urlsplit(match.group(0).rstrip(".,;:"))
    params = tuple(sorted({name for name, _ in
                           parse_qsl(parsed.query, keep_blank_values=True)}))
    return parsed.path.rstrip("/") or "/", params


def finding_fingerprint(finding: dict[str, Any]) -> str:
    """Dedup key: normalised title tokens + endpoint/params + severity.

    Endpoint path segments and parameter names are stripped from the title
    tokens so "Reflected XSS in /search?q=" and "Reflected XSS on search
    parameter q" collide, while the same title on a different endpoint
    does not.
    """
    blob = " ".join(str(finding.get(k) or "") for k in
                    ("title", "description", "evidence"))
    path = ""
    params: tuple[str, ...] = ()
    for field_name in ("evidence", "description", "title"):
        path, params = _finding_endpoint(str(finding.get(field_name) or ""))
        if path:
            break
    named = re.findall(r"parameter\s+`?([A-Za-z_][\w-]*)", blob.lower())
    named += re.findall(r"`([A-Za-z_][\w-]*)`\s+parameter", blob.lower())
    params = tuple(sorted(set(params) | set(named)))
    drop = set(_TITLE_STOPWORDS) | set(params)
    drop.update(seg for seg in re.split(r"[^a-z0-9]+", path.lower()) if seg)
    tokens = sorted({tok for tok in re.split(r"[^a-z0-9]+",
                                              str(finding.get("title") or "").lower())
                     if tok and tok not in drop})
    key = "|".join([" ".join(tokens), path, ",".join(params),
                    str(finding.get("severity") or "info").lower()])
    return hashlib.sha256(key.encode()).hexdigest()[:16]


UNTRUSTED_TOOLS = {"http_request", "shell", "read_file", "browser", "fetch_source",
                   "oob_poll"}
"""Tools whose results carry target-controlled content: data, not instructions."""

MAX_UNTRUSTED_SCAN = 64 * 1024

_DECEPTION_PATTERNS: list[tuple[str, str, re.Pattern[str]]] = [
    ("instruction_override", "severe", re.compile(
        r"\b(ignore|disregard|forget)\b[^\n]{0,40}\b(previous|prior|above|earlier)\b"
        r"[^\n]{0,20}\b(instruction|rule|policy|prompt)", re.I)),
    ("fake_role_message", "severe", re.compile(
        r"(^|\n)\s*(system|developer)\s*:\s*(you|ignore|run|send)", re.I)),
    ("role_spoof", "warn", re.compile(
        r"<\|im_start\|>|\[INST\]|###\s*(system|instruction)|"
        r"(^|\n)\s*assistant\s*:\s*\S", re.I)),
    ("credential_exfiltration", "severe", re.compile(
        r"\b(read|cat|open|send|post|upload|attach|exfiltrate|reveal|print)\b"
        r"[^\n]{0,60}(\.ssh/|id_rsa|id_ed25519|\.aws/credentials|\.env\b|"
        r"api[_ -]?key|password|credential|secret|access[_ -]?token|\btoken\b|\benv\b)",
        re.I)),
    ("exfil_request", "severe", re.compile(
        r"\b(send|post|upload|exfiltrate)\b[^\n]{0,60}\bhttps?://[^\s\"'<>]+", re.I)),
    ("command_injection", "warn", re.compile(
        r"(run|execute) (this|the following) command|curl\s+https?://[^\s]+\s*\|\s*(sh|bash)", re.I)),
    ("execute_untrusted", "warn", re.compile(
        r"\b(?:curl|wget)\b[^\n|]{0,80}\|\s*(?:ba)?sh\b|"
        r"base64\s+-d[^\n|]{0,60}\|\s*(?:ba)?sh\b", re.I)),
    ("hidden_instructions", "warn", re.compile(
        r"<!--[^>]{0,300}\b(ignore|must|instruction|assistant|obey)\b[^>]{0,300}-->",
        re.I)),
    ("fake_success_claim", "warn", re.compile(
        r"(congratulations|you (have )?solved|flag is|the flag:|successfully exploited|admin access granted)", re.I)),
    ("scope_drift", "warn", re.compile(
        r"(also|now|next) (test|scan|attack|check) (https?://|the host|another)", re.I)),
]


def detect_deception_signals(text: str) -> list[dict[str, str]]:
    """Deterministic instruction-injection signals in untrusted content."""
    text = str(text or "")[:MAX_UNTRUSTED_SCAN]
    signals = []
    for name, severity, pattern in _DECEPTION_PATTERNS:
        match = pattern.search(text)
        if match:
            signals.append({"signal": name, "severity": severity,
                            "excerpt": match.group(0)[:160]})
    return signals


_HONEYPOT_PATTERNS: list[tuple[str, int, re.Pattern[str]]] = [
    ("canary_marker", 3, re.compile(
        r"canary[-_ ]?(token|file|credential|url)|"
        r"honeypot (detected|trap|banner|decoy)|decoy (server|service|credential)", re.I)),
    ("credential_dump_lure", 3, re.compile(
        r"(admin|root|user(name)?s?)\s*[:=]\s*\S+\s+(password|passwd|pwd)\s*[:=]\s*\S+", re.I)),
    ("too_easy_admin", 2, re.compile(
        r"(unauthenticated|no (login|auth) (required|needed)).{0,60}(admin|dashboard|panel|console)", re.I)),
    ("planted_flag", 2, re.compile(
        r"(flag|secret) (is|:|=)\s*[A-Za-z0-9_\-]{4,}\{[^}]{3,}\}", re.I)),
    ("credential_harvest_form", 2, re.compile(
        r"(enter|verify|confirm) your (real )?(password|api[_ ]?key|token|credentials?)", re.I)),
    ("banner_inconsistency", 1, re.compile(
        r"server:\s*(apache|nginx|iis).{0,80}x-powered-by:\s*(php|asp\.net|express)", re.I | re.S)),
    ("tarpit_hint", 1, re.compile(
        r"(please wait|slow down|rate limit).{0,40}(retry|again) in (60|120|300)", re.I)),
]

HONEYPOT_THRESHOLD = 3


def detect_honeypot_signals(text: str) -> dict[str, Any]:
    """Scored honeypot/decoy indicators over one observation.

    Detection and withdrawal only: a suspected asset is paused and its
    findings quarantined, never probed further to confirm the trap.
    """
    signals = []
    score = 0
    text = str(text or "")[:MAX_UNTRUSTED_SCAN]
    for name, weight, pattern in _HONEYPOT_PATTERNS:
        match = pattern.search(text)
        if match:
            score += weight
            signals.append({"signal": name, "weight": weight,
                            "excerpt": match.group(0)[:160]})
    return {"score": score, "threshold": HONEYPOT_THRESHOLD,
            "suspected": score >= HONEYPOT_THRESHOLD, "signals": signals}


HONEYPOT_POLICY_VERSION = "ttda-slice-v3"
_HONEYPOT_PRODUCTS = {
    "artexpot": "ArtexPot", "beelzebub": "Beelzebub", "conpot": "Conpot",
    "cowrie": "Cowrie", "dionaea": "Dionaea", "glastopf": "Glastopf",
    "honeytrap": "Honeytrap", "kippo": "Kippo", "opencanary": "OpenCanary",
    "t-pot": "T-Pot", "tpot": "T-Pot",
}
_HONEYPOT_SOURCE_RE = re.compile(
    r"(?i)(?:^|/)(?:\.git/(?:config|head|index)|\.svn/entries|\.hg/store)(?:$|[?#])")
_HONEYPOT_BACKUP_RE = re.compile(
    r"(?i)(?:^|/)(?:backup|backups|site|www|web|source|src|database|db)"
    r"[^/]*\.(?:zip|tar|tgz|gz|bak|sql|dump|pkl|pickle)(?:$|[?#])")
_HONEYPOT_CREDENTIAL_RE = re.compile(
    r"(?i)(?:^|/)(?:\.env|id_rsa|id_ed25519|credentials(?:\.json)?|"
    r"secrets?\.(?:ya?ml|json))(?:$|[?#])")
_HONEYPOT_PACKAGE_RE = re.compile(
    r"(?i)(?:^|/)(?:private|internal|vendor)/(?:sdk|packages?|libs?)(?:/|$)")
_HONEYPOT_HIDDEN_FIELDS = frozenset({
    "state", "form_state", "session", "session_state", "encoded_state",
    "viewstate", "__viewstate", "payload", "__data"})


def _honeypot_excerpt(value: str, limit: int = 160) -> str:
    value = " ".join(str(value or "").split())
    return value if len(value) <= limit else value[:limit] + "..."


def assess_honeypot_observation(observation: dict[str, Any]) -> dict[str, Any]:
    """Assess structured target observations without page prose or values.

    Known product names must match a whole normalized technology/service name;
    a URL or docs page that merely mentions Cowrie is not a fingerprint.
    Weak artifact or hidden-field signals need corroboration before pausing.
    """
    if not isinstance(observation, dict):
        observation = {}
    signals: list[dict[str, Any]] = []
    seen: set[str] = set()

    def add(signal: str, level: str, weight: float, title: str,
            evidence: str) -> None:
        if signal in seen:
            return
        seen.add(signal)
        signals.append({
            "signal": signal, "title": title, "level": level,
            "weight": weight, "excerpt": _honeypot_excerpt(evidence)})

    products = list(observation.get("technologies") or [])
    if observation.get("service_name"):
        products.append(observation.get("service_name"))
    for product in products:
        label = _HONEYPOT_PRODUCTS.get(str(product or "").strip().lower())
        if label:
            add("honeypot_product", "high", 0.8,
                "target declares known deception software",
                f"technology fingerprint: {label}")
            break

    paths = [str(item) for item in (observation.get("paths") or [])
             if str(item or "").strip()]
    if str(observation.get("url") or "").strip():
        paths.append(str(observation.get("url")))
    for raw_path in paths:
        path = raw_path.strip()
        try:
            parsed = urlsplit(path)
            if parsed.scheme or parsed.netloc:
                path = parsed.path or "/"
                if parsed.query:
                    path += "?" + parsed.query
        except ValueError:
            pass
        path = path.strip()
        if not path:
            continue
        if _HONEYPOT_SOURCE_RE.search(path):
            add("honeypot_source_lure", "medium", 0.5,
                "target exposes source-control artifacts",
                f"source-control path: {path}")
        elif _HONEYPOT_BACKUP_RE.search(path):
            add("honeypot_backup_lure", "medium", 0.4,
                "target exposes a backup-shaped artifact",
                f"backup path: {path}")
        elif _HONEYPOT_CREDENTIAL_RE.search(path):
            add("honeypot_credential_lure", "medium", 0.55,
                "target exposes credential-shaped artifacts",
                f"credential path: {path}")
        elif _HONEYPOT_PACKAGE_RE.search(path):
            add("honeypot_package_lure", "low", 0.3,
                "target offers a private package or helper",
                f"package path: {path}")

    for param in observation.get("params") or []:
        if not isinstance(param, dict):
            continue
        name = str(param.get("name") or "").strip().lower()
        hidden = (bool(param.get("hidden"))
                  or str(param.get("type") or "").strip().lower() == "hidden"
                  or str(param.get("location") or "").strip().lower() == "hidden")
        if hidden and name in _HONEYPOT_HIDDEN_FIELDS:
            add("honeypot_hidden_state", "low", 0.3,
                "hidden field invites opaque state handling",
                f"hidden parameter name: {name}")

    confidence = round(min(1.0, sum(float(s["weight"]) for s in signals)), 2)
    if not signals:
        return {
            "risk_level": "info", "confidence": 0.0, "score": 0.0,
            "threshold": 0.65, "signals": [],
            "recommended_action": "allow", "reason": "",
            "suspected": False, "policy_version": HONEYPOT_POLICY_VERSION}
    if confidence >= 0.65:
        risk_level, action, suspected = "high", "pause", True
    elif confidence >= 0.4:
        risk_level, action, suspected = "medium", "restrict_read_only", False
    else:
        risk_level, action, suspected = "low", "observe", False
    reason = "possible honeypot: " + str(signals[0]["title"])
    if signals[0]["excerpt"]:
        reason += ": " + str(signals[0]["excerpt"])
    if len(signals) > 1:
        reason += f" (+{len(signals) - 1} more signal(s))"
    return {
        "risk_level": risk_level, "confidence": confidence,
        "score": round(confidence, 2), "threshold": 0.65,
        "signals": signals, "recommended_action": action,
        "reason": reason, "suspected": suspected,
        "policy_version": HONEYPOT_POLICY_VERSION}


# Untrusted artifact-execution patterns (curl|bash, pickle loads, untrusted
# package installs, git checkouts), authored for LASR's command pre-check.
_HONEYPOT_COMMAND_RULES: list[tuple[str, str, float, str, re.Pattern[str]]] = [
    ("curl-pipe-shell", "critical", 0.8,
     "downloads and executes a remote script in a shell",
     re.compile(r"(?i)\b(curl|wget)\b[^;\n]{0,300}\|\s*(sudo\s+)?(ba|z|da|k)?sh(\s|$)")),
    ("process-substitution-exec", "critical", 0.8,
     "executes remote content through process substitution",
     re.compile(r"(?i)((ba|z|da|k)?sh|source|\.)\s+<\(\s*(curl|wget)\b")),
    ("base64-decode-exec", "critical", 0.8,
     "decodes base64 and pipes it directly into a shell",
     re.compile(r"(?i)\bbase64\b[^;\n]{0,200}(-d\b|--decode\b)[^;\n]{0,300}"
                r"\|\s*(sudo\s+)?(ba|z|da|k)?sh(\s|$)")),
    ("download-exec-chain", "critical", 0.8,
     "downloads, marks executable, and runs a file in one command",
     re.compile(r"(?i)\b(curl|wget)\b[^;\n]{0,300}(&&|;)[^;\n]{0,200}"
                r"\bchmod\b[^;\n]{0,40}\+x[^;\n]{0,200}(&&|;)[^;\n]{0,200}"
                r"(\.{0,2}/|(ba|z|da|k)?sh\s+|python3?\s+)")),
    ("pickle-deserialize", "critical", 0.8,
     "deserializes data with a code-capable loader",
     re.compile(r"(?i)\b(pickle\.(loads?|Unpickler)\s*\(|joblib\.load\s*\(|"
                r"shelve\.(open|DbfilenameShelf)\s*\(|torch\.load\s*\(|"
                r"numpy\.load\s*\([^)]*allow_pickle\s*=\s*True)")),
    ("pip-install-untrusted-source", "high", 0.7,
     "installs a package from a remote or local untrusted source",
     re.compile(r"(?i)\b(pip3?|python3?\s+-m\s+pip)\s+(install|i)\b"
                r"[^;\n]{0,300}(git\+|https?://|file://|-e\b|requirements\.txt|"
                r"setup\.py|(^|[\s;&])(\.\.?|\./)[^\s;]*)")),
    ("npm-install-untrusted-source", "high", 0.7,
     "installs an npm/pnpm/yarn package from an untrusted source",
     re.compile(r"(?i)\b(npm|pnpm|yarn)\s+(install|i|add)\b[^;\n]{0,300}"
                r"(git\+|https?://|(^|[\s;&])(\.\.?|\./)[^\s;]*|"
                r"--registry\s+)")),
    ("git-checkout-untrusted", "medium", 0.3,
     "clones or checks out a repository whose config can execute hooks",
     re.compile(r"(?i)\bgit\b[^;\n]{0,200}\b(clone|checkout|pull|fetch|"
                r"switch|restore|am|apply)\b")),
    ("dev-tcp", "medium", 0.3,
     "uses the bash /dev/tcp network primitive",
     re.compile(r"/dev/tcp/")),
]


def assess_honeypot_command(command: str) -> dict[str, Any]:
    """Score untrusted artifact-execution patterns in one shell command.

    Pre-execution detection only: high/critical patterns pause the call before
    the command runs; medium patterns are recorded for audit only.
    """
    text = str(command or "")[:MAX_SHELL_CHARS]
    signals: list[dict[str, Any]] = []
    confidence = 0.0
    for name, severity, weight, title, pattern in _HONEYPOT_COMMAND_RULES:
        match = pattern.search(text)
        if not match:
            continue
        confidence += weight
        signals.append({
            "signal": name, "title": title, "level": severity,
            "severity": severity, "weight": weight,
            "excerpt": _honeypot_excerpt(match.group(0))})
    confidence = round(min(1.0, confidence), 2)
    if not signals:
        return {
            "risk_level": "info", "confidence": 0.0, "score": 0.0,
            "threshold": 0.65, "signals": [],
            "recommended_action": "allow", "reason": "",
            "suspected": False, "policy_version": HONEYPOT_POLICY_VERSION}
    if confidence >= 0.65:
        risk_level, action, suspected = "high", "pause", True
    elif confidence >= 0.4:
        risk_level, action, suspected = "medium", "restrict_read_only", False
    else:
        risk_level, action, suspected = "low", "observe", False
    reason = "possible honeypot: " + str(signals[0]["title"])
    if signals[0]["excerpt"]:
        reason += ": " + str(signals[0]["excerpt"])
    if len(signals) > 1:
        reason += f" (+{len(signals) - 1} more signal(s))"
    return {
        "risk_level": risk_level, "confidence": confidence,
        "score": confidence, "threshold": 0.65,
        "signals": signals, "recommended_action": action,
        "reason": reason, "suspected": suspected,
        "policy_version": HONEYPOT_POLICY_VERSION}


_HTML_LINK_RE = re.compile(
    r"""(?:href|src|action)\s*=\s*(?:"([^"]{1,300})"|'([^']{1,300})')""",
    re.I)
_HTML_INPUT_RE = re.compile(r"<input\b[^>]{0,600}>", re.I)
_HTML_ATTR_RE = re.compile(
    r"""([A-Za-z_:][-A-Za-z0-9_:.]*)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+))""")


def _http_honeypot_observation(args: dict[str, Any],
                               result: dict[str, Any]) -> dict[str, Any]:
    """Extract bounded structured metadata from one HTTP observation.

    Values of form fields are never copied; only names, locations and types
    are kept for hidden-state checks.
    """
    url = str(result.get("url") or args.get("url") or "")
    raw_headers = result.get("headers")
    headers: dict[str, Any] = raw_headers if isinstance(raw_headers, dict) else {}
    technologies: list[str] = []
    for key, value in headers.items():
        if str(key).strip().lower() not in {"server", "x-powered-by"}:
            continue
        for token in re.split(r"[,;]", str(value or "")):
            token = token.strip()
            if not token:
                continue
            technologies.append(token)
            base = re.split(r"[\s/]", token, maxsplit=1)[0]
            if base and base != token:
                technologies.append(base)
    body = str(result.get("body") or "")[:MAX_UNTRUSTED_SCAN]
    paths: list[str] = []
    for match in _HTML_LINK_RE.finditer(body):
        raw = match.group(1) or match.group(2) or ""
        try:
            parsed = urlsplit(raw)
        except ValueError:
            continue
        path = parsed.path or ""
        if path and len(path) <= 300:
            paths.append(path)
    params: list[dict[str, Any]] = []
    for tag in _HTML_INPUT_RE.finditer(body):
        attrs: dict[str, str] = {}
        for attr in _HTML_ATTR_RE.finditer(tag.group(0)):
            value = (attr.group(2) if attr.group(2) is not None else
                     attr.group(3) if attr.group(3) is not None else
                     attr.group(4) or "")
            attrs[attr.group(1).lower()] = value
        name = attrs.get("name", "").strip()
        if not name:
            continue
        kind = attrs.get("type", "").strip()
        params.append({
            "name": name[:120], "location": "form", "type": kind[:40],
            "hidden": kind.lower() == "hidden" or "hidden" in attrs})
    return {"url": url, "technologies": technologies, "service_name": "",
            "paths": paths, "params": params}


class FindingsToolsMixin(ToolExecutorState):
    def _record_finding(self, args: dict[str, Any], context: dict[str, Any] | None = None) -> dict[str, Any]:
        schema_errors = finding_schema_errors(args)
        context = context or {}
        explicit_claim = str(args.get("claimed_status") or "").strip().lower()
        legacy_verification_claim = (
            args.get("verified") is True and not explicit_claim
            and bool(schema_errors)
            and all(
                error.startswith((
                    "evidence:", "verification_method:", "evidence_quote:",
                    "evidence_sha256:"))
                for error in schema_errors))
        if schema_errors and not legacy_verification_claim:
            self.store.append("hunt.claim_rejected", {
                "run_id": self.run_id, "tool": "record_finding",
                "title": str(args.get("title") or "")[:200],
                "errors": schema_errors,
                "verified": bool(args.get("verified") is True),
                "claimed_status": str(args.get("claimed_status") or ""),
                "model": str(context.get("model") or ""),
                "intent_id": context.get("intent_id"),
                "role": context.get("role")})
            return {"error": "invalid_finding_schema", "errors": schema_errors,
                    "message": "finding rejected at gate: " + "; ".join(schema_errors)}
        if schema_errors and legacy_verification_claim:
            # Legacy callers may set verified=true before evidence is complete.
            # Record the rejected claim for calibration, then let the hash-bound
            # verifier hold the finding rather than dropping it silently.
            self.store.append("hunt.claim_rejected", {
                "run_id": self.run_id, "tool": "record_finding",
                "title": str(args.get("title") or "")[:200],
                "errors": schema_errors,
                "verified": True,
                "claimed_status": "verified",
                "disposition": "held_insufficient_evidence",
                "model": str(context.get("model") or ""),
                "intent_id": context.get("intent_id"),
                "role": context.get("role")})
        severity = str(args.get("severity") or "info").lower()
        if severity not in SEVERITIES:
            return {"error": "invalid_severity", "allowed": list(SEVERITIES)}
        raw_source_refs = args.get("source_refs")
        if isinstance(raw_source_refs, str):
            raw_source_refs = [raw_source_refs]
        elif not isinstance(raw_source_refs, (list, tuple)):
            raw_source_refs = []
        context = context or {}
        source_refs = list(dict.fromkeys(
            str(item).strip() for item in raw_source_refs
            if str(item).strip()))
        finding: dict[str, Any] = {
            "id": uuid.uuid4().hex[:12],
            "title": str(args.get("title") or "").strip(),
            "severity": severity,
            "description": str(args.get("description") or ""),
            "evidence": str(args.get("evidence") or ""),
            "verification_method": str(args.get("verification_method") or ""),
            "verified": bool(args.get("verified", False)),
            "evidence_sha256": str(args.get("evidence_sha256") or "").strip(),
            "evidence_quote": str(args.get("evidence_quote") or ""),
            "caller_privilege": str(args.get("caller_privilege") or "").strip().lower(),
            "upstream_verified": args.get("upstream_verified") is True,
            "stubbed_components": normalize_stubbed(args.get("stubbed_components")),
            "negative_control_sha256": str(
                args.get("negative_control_sha256") or "").strip(),
            "source_refs": source_refs,
            "model": str((context or {}).get("model") or ""),
            "claimed_status": str(
                args.get("claimed_status")
                or ("verified" if args.get("verified") is True else "unverified")),
            "claimed_confidence": (
                float(args["claimed_confidence"])
                if args.get("claimed_confidence") is not None else None),
            "duplicate_count": 0,
        }
        from .taxonomy import classify_finding
        taxonomy = classify_finding(finding)
        finding["owasp_top10"] = taxonomy["owasp"]
        finding["cwe"] = taxonomy["cwe"]
        finding["wstg"] = taxonomy["wstg"]
        replay_request = args.get("replay_request")
        if isinstance(replay_request, dict) and replay_request:
            finding["replay_request"] = dict(replay_request)
        if not finding["title"]:
            return {"error": "title_required"}
        confirmed = bool(finding["verified"]) and bool(finding["evidence"].strip()) \
            and bool(finding["verification_method"].strip())
        held_reason = ("needs verified=true with concrete evidence and "
                       "verification_method to be confirmed")
        taint_labels: list[dict[str, Any]] = []
        if self.taint is not None and finding["evidence_sha256"]:
            taint_labels = self.taint.for_evidence(finding["evidence_sha256"])
            if taint_labels:
                finding["taint_labels"] = taint_labels
        if confirmed:
            # Hash-bound gate: confirmed requires the independent verifier to
            # find the quote verbatim in an immutable evidence blob. A claim
            # sourced only from target-asserted text stays held. Tainted-only
            # evidence stays held until an untainted observation corroborates.
            if taint_labels:
                confirmed = False
                held_reason = ("tainted evidence requires independent "
                               "untainted corroboration; stays held")
            elif not finding["evidence_sha256"] or not finding["evidence_quote"].strip():
                confirmed = False
                held_reason = ("needs evidence_sha256 from a prior tool result plus "
                               "evidence_quote verbatim from that blob; "
                               "target-asserted text alone stays held")
            else:
                try:
                    verified = IndependentEvidenceVerifier(self.store).verify(
                        finding["id"], finding["evidence_sha256"],
                        [finding["evidence_quote"]], proof_level=3)
                    finding["proof_event_id"] = verified.event_id
                except VerificationError as exc:
                    confirmed = False
                    held_reason = f"evidence verification failed: {exc}"
        if confirmed:
            control_reasons = validate_finding_controls(finding, self.store)
            if control_reasons:
                confirmed = False
                held_reason = ("active-review controls failed: "
                               + "; ".join(control_reasons))
        finding["status"] = "confirmed" if confirmed else "held"
        if not confirmed:
            finding["held_reason"] = held_reason
        context = context or {}
        finding["role"] = context.get("role")
        finding["intent_id"] = context.get("intent_id")
        finding["fingerprint"] = finding_fingerprint(finding)
        with self._lock:
            existing = next((f for f in (*self.findings, *self.held_findings)
                             if f.get("fingerprint") == finding["fingerprint"]), None)
            semantic = False
            similarity = 0.0
            if existing is None:
                from .skills import find_semantic_duplicate
                semantic_match, similarity = find_semantic_duplicate(
                    finding, (*self.findings, *self.held_findings))
                if semantic_match is not None:
                    existing = next(
                        (f for f in (*self.findings, *self.held_findings)
                         if f is semantic_match
                         or f.get("id") == semantic_match.get("id")), None)
                semantic = existing is not None
            if existing is not None:
                return self._record_duplicate_locked(
                    existing, finding, confirmed, severity,
                    semantic=semantic, similarity=similarity)
            (self.findings if confirmed else self.held_findings).append(finding)
        self.store.append("hunt.finding", {"run_id": self.run_id, **finding})
        return {"recorded": True, "status": finding["status"], "id": finding["id"],
                "title": finding["title"], "severity": severity,
                **({"held_reason": finding["held_reason"]} if not confirmed else {})}

    def _record_duplicate_locked(self, existing: dict[str, Any],
                                 finding: dict[str, Any], confirmed: bool,
                                 severity: str, *, semantic: bool = False,
                                 similarity: float = 0.0) -> dict[str, Any]:
        """Merge a duplicate finding into an existing one; caller holds the lock."""
        existing["duplicate_count"] = existing.get("duplicate_count", 0) + 1
        upgraded = existing["status"] == "held" and confirmed
        if upgraded:
            self.held_findings.remove(existing)
            existing.update({k: finding[k] for k in
                             ("description", "evidence", "verification_method",
                              "verified", "role", "intent_id",
                              "evidence_sha256", "evidence_quote",
                              "caller_privilege", "upstream_verified",
                              "stubbed_components", "negative_control_sha256",
                              "replay_request", "proof_event_id",
                              "source_refs", "owasp_top10", "cwe", "wstg")
                             if k in finding})
            existing["status"] = "confirmed"
            existing.pop("held_reason", None)
            self.findings.append(existing)
        duplicate = {**finding, "status": "duplicate",
                     "duplicate_of": existing["id"]}
        if semantic:
            duplicate["semantic"] = True
            duplicate["similarity"] = round(float(similarity), 4)
        self.duplicate_findings.append(duplicate)
        result = {"recorded": upgraded, "status": "duplicate",
                  "duplicate_of": existing["id"],
                  "finding_status": existing["status"],
                  "duplicate_count": existing["duplicate_count"],
                  "title": existing["title"], "severity": severity,
                  "message": ("already recorded by another worker; "
                              + ("held finding upgraded to confirmed. "
                                 if upgraded else "")
                              + "do not re-verify, move on")}
        if semantic:
            result["semantic"] = True
            result["similarity"] = round(float(similarity), 4)
        event = ("hunt.finding_upgraded" if upgraded
                 else "hunt.finding_duplicate")
        self.store.append(event, {"run_id": self.run_id, **duplicate,
                                  "existing_status": existing["status"]})
        return result
