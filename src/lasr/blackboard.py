"""Typed blackboard primitives, intent admission, and loop guards.

Facts are qualified observations: an observed statement may carry the
identity, method, endpoint, HTTP status, and conditions it was actually made
under, plus the identities it does NOT cover. A conclusive blocked/safe
verdict is only accepted with an explicit identity and hash-bound evidence,
so a 403 seen as identity A can never be recorded as "endpoint inaccessible"
for identity B. Hints are unverified leads from the planner, operator, or
target text. Reasons explain why an intent exists or why a conclusion was
drawn. All three are append-only entries on the shared blackboard and are
projected into bounded, optionally scoped snapshots for planner and worker
context.

Intent admission rejects intents without a reason, duplicates of existing
intents, and intents beyond the configured caps. Loop guards detect repeated
identical tool calls, repeated identical failures, and rounds with no new
facts or findings.
"""
from __future__ import annotations

import hashlib
import json
import re
import threading
import unicodedata
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

KINDS = ("fact", "hint", "reason", "note")
CONFIDENCES = ("observed", "inferred")
FACT_SOURCES = ("tool_output", "target_response", "operator_input", "inference",
                "planner", "worker", "agent")
CONCLUSIVE_VERDICTS = {"blocked", "safe", "secure", "denied", "inaccessible",
                       "allowed", "vulnerable", "not_vulnerable",
                       "not vulnerable"}
_CONCLUSION_RE = re.compile(
    r"\b(blocked|denied|forbidden|inaccessible|unreachable|"
    r"cannot be accessed|can't be accessed|not accessible|"
    r"access denied|tidak bisa diakses|tidak dapat diakses|safe|secure|"
    r"not vulnerable|endpoint (?:is )?(?:blocked|denied|inaccessible))\b",
    re.I)


def _normalize_status(value: Any) -> Any:
    if value is None:
        return ""
    if isinstance(value, bool):
        return value
    if isinstance(value, int):
        return value
    if isinstance(value, float) and value.is_integer():
        return int(value)
    text = str(value).strip()
    if text.isdigit():
        return int(text)
    return text


def _normalize_conditions(value: Any) -> dict[str, Any]:
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise BlackboardError(
            "invalid_observation", "conditions must be an object")
    return {str(k): v for k, v in value.items()}


def _normalize_str_list(value: Any, field_name: str) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        value = [value]
    if not isinstance(value, (list, tuple)):
        raise BlackboardError(
            "invalid_observation", f"{field_name} must be a list of strings")
    out: list[str] = []
    for item in value:
        text = str(item or "").strip()
        if text and text not in out:
            out.append(text)
    return out


def is_conclusive_observation(text: str, verdict: str = "") -> bool:
    """True when a fact claims a blocked/safe style verdict for an endpoint."""
    normalized = str(verdict or "").strip().lower()
    if normalized in CONCLUSIVE_VERDICTS:
        return True
    return bool(_CONCLUSION_RE.search(str(text or "")))


class BlackboardError(ValueError):
    """Structured blackboard validation failure."""

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _new_id() -> str:
    return uuid.uuid4().hex[:12]


def normalize_text(text: str) -> str:
    """Lowercase, strip punctuation, collapse whitespace for dedupe."""
    return " ".join(re.sub(r"[^a-z0-9]+", " ", str(text or "").lower()).split())


def classify_kind(category: str = "", kind: str | None = None) -> str:
    """Map an explicit kind or a free-form category to a blackboard kind."""
    if kind is not None and str(kind).strip():
        value = str(kind).strip().lower()
        aliases = {"facts": "fact", "hints": "hint", "reasons": "reason",
                   "notes": "note"}
        value = aliases.get(value, value)
        if value not in KINDS:
            raise BlackboardError(
                "invalid_kind",
                f"kind must be one of {', '.join(KINDS)}; got {kind!r}")
        return value
    value = str(category or "").strip().lower()
    if value in {"fact", "facts", "observed", "observation"}:
        return "fact"
    if value in {"hint", "hints", "hypothesis", "lead", "leads", "suspicion",
                 "unverified", "target_claim"}:
        return "hint"
    if value in {"reason", "reasons", "rationale", "why"}:
        return "reason"
    return "note"


@dataclass
class Fact:
    id: str
    text: str
    source: str = "tool_output"
    confidence: str = "observed"
    evidence_sha256: str = ""
    quote: str = ""
    category: str = "fact"
    intent_id: str | None = None
    role: str | None = None
    created_at: str = ""
    kind: str = "fact"
    identity: str = ""
    method: str = ""
    endpoint: str = ""
    status: Any = ""
    conditions: dict[str, Any] = field(default_factory=dict)
    untested_identities: list[str] = field(default_factory=list)
    verdict: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {"id": self.id, "kind": self.kind, "text": self.text,
                "source": self.source, "confidence": self.confidence,
                "evidence_sha256": self.evidence_sha256, "quote": self.quote,
                "category": self.category, "intent_id": self.intent_id,
                "role": self.role, "created_at": self.created_at,
                "identity": self.identity, "method": self.method,
                "endpoint": self.endpoint, "status": self.status,
                "conditions": dict(self.conditions),
                "untested_identities": list(self.untested_identities),
                "verdict": self.verdict}


@dataclass
class Hint:
    id: str
    text: str
    origin: str = "planner"
    category: str = "hint"
    intent_id: str | None = None
    role: str | None = None
    created_at: str = ""
    kind: str = "hint"

    def to_dict(self) -> dict[str, Any]:
        return {"id": self.id, "kind": self.kind, "text": self.text,
                "origin": self.origin, "category": self.category,
                "intent_id": self.intent_id, "role": self.role,
                "created_at": self.created_at}


@dataclass
class Reason:
    id: str
    text: str
    intent_id: str | None = None
    refs: list[str] = field(default_factory=list)
    category: str = "reason"
    role: str | None = None
    created_at: str = ""
    kind: str = "reason"

    def to_dict(self) -> dict[str, Any]:
        return {"id": self.id, "kind": self.kind, "text": self.text,
                "intent_id": self.intent_id, "refs": list(self.refs),
                "category": self.category, "role": self.role,
                "created_at": self.created_at}


class Blackboard:
    """Thread-safe typed entry list shared with ToolExecutor.notes."""

    def __init__(self, store: Any = None, run_id: str = "",
                 entries: list[dict[str, Any]] | None = None):
        self.store = store
        self.run_id = run_id
        self._entries = entries if entries is not None else []
        self._lock = threading.Lock()

    @property
    def entries(self) -> list[dict[str, Any]]:
        return self._entries

    def _append(self, entry: dict[str, Any], event_type: str) -> dict[str, Any]:
        with self._lock:
            self._entries.append(entry)
        if self.store is not None:
            self.store.append(event_type, {"run_id": self.run_id, **entry})
        return entry

    @staticmethod
    def _quote_variants(text: str) -> list[str]:
        """Normalize typography/whitespace so pretty quotes still match."""
        raw = str(text or "")
        variants = [raw]
        normalized = unicodedata.normalize("NFKC", raw)
        replacements = {
            "\u2018": "'", "\u2019": "'", "\u201a": "'", "\u201b": "'",
            "\u2032": "'", "\u201c": '"', "\u201d": '"', "\u201e": '"',
            "\u201f": '"', "\u2033": '"', "\u2013": "-", "\u2014": "-",
            "\u2212": "-", "\u2026": "...", "\u00a0": " ",
        }
        for old_char, new_char in replacements.items():
            normalized = normalized.replace(old_char, new_char)
        if normalized != raw:
            variants.append(normalized)
        for value in list(variants):
            collapsed = re.sub(r"\s+", " ", value).strip()
            if collapsed not in variants:
                variants.append(collapsed)
        return [value for value in variants if value]

    def _validate_evidence(self, evidence_sha256: str, quote: str) -> None:
        if not evidence_sha256:
            return
        if self.store is None:
            raise BlackboardError(
                "evidence_unverifiable",
                "evidence_sha256 requires an event store to verify the blob")
        blob = self.store.get_evidence(evidence_sha256)
        if blob is None:
            raise BlackboardError(
                "evidence_not_found",
                f"no evidence blob with sha256 {evidence_sha256}")
        if quote:
            text_blob = blob.decode("utf-8", "replace")
            quote_variants = self._quote_variants(quote)
            blob_variants = [text_blob, *self._quote_variants(text_blob)[1:]]
            # Unwrap JSON-encoded observation envelopes (e.g.
            # harness_http_observation) so raw JSON quotes like
            # '{"name":"x","enabled":true}' match the actual body text
            # instead of failing against JSON-escaped '\"name\"'.
            try:
                from .verifier import _observation_body_text
                inner_body = _observation_body_text(blob)
            except Exception:
                inner_body = ""
            if inner_body:
                blob_variants.append(inner_body)
                blob_variants.extend(self._quote_variants(inner_body)[1:])
            matched = any(
                q.encode("utf-8") in blob or q in text_blob
                or any(q in bv for bv in blob_variants)
                for q in quote_variants)
            if not matched:
                preview_src = inner_body or text_blob
                snippet = " ".join(preview_src[:120].split())
                raise BlackboardError(
                    "quote_not_in_evidence",
                    "quote does not occur verbatim in the evidence blob; "
                    f"use a verbatim substring such as {snippet!r}")

    @staticmethod
    def _endpoint_parts(value: str) -> tuple[str, str, str]:
        text = str(value or "").strip()
        method = ""
        parts = text.split(" ", 1)
        if len(parts) == 2 and parts[0].upper() in {
                "GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"}:
            method, text = parts[0].upper(), parts[1].strip()
        host, path = "", "/"
        if "://" in text:
            from urllib.parse import urlsplit
            parsed = urlsplit(text)
            host = (parsed.netloc or parsed.hostname or "").lower()
            path = parsed.path or "/"
        else:
            host, sep, rest = text.partition("/")
            path = "/" + rest if sep else "/"
            host = host.lower()
        return method, host, path

    def _validate_metadata(self, evidence_sha256: str, *, identity: str,
                           method: str, endpoint: str, status: Any) -> None:
        """Bind observation metadata to the tool result that produced evidence."""
        if not evidence_sha256 or self.store is None:
            return
        if not (identity or method or endpoint or status != ""):
            return
        try:
            events = self.store.list_events(limit=1_000_000)
        except Exception as exc:
            raise BlackboardError(
                "metadata_validation_failed",
                f"could not verify observation metadata: {exc}") from exc
        pending: dict[tuple[str, str, str], list[dict[str, Any]]] = {}
        candidates: list[dict[str, Any]] = []
        for event in events:
            payload = event.payload or {}
            if self.run_id and str(payload.get("run_id") or "") != self.run_id:
                continue
            if event.event_type == "hunt.tool_call":
                key = (str(payload.get("tool") or ""),
                       str(payload.get("intent_id") or ""),
                       str(payload.get("role") or ""))
                pending.setdefault(key, []).append(
                    payload.get("arguments") or {})
            elif event.event_type == "hunt.tool_result":
                key = (str(payload.get("tool") or ""),
                       str(payload.get("intent_id") or ""),
                       str(payload.get("role") or ""))
                queue = pending.get(key)
                arguments = queue.pop(0) if queue else {}
                result = payload.get("result") or {}
                tool_name = str(payload.get("tool") or "")
                direct = (
                    str(result.get("evidence_sha256") or "") == evidence_sha256
                    or str(result.get("response_body_sha256") or "") == evidence_sha256
                    or str(result.get("inspected_sha256") or "") == evidence_sha256)
                if direct:
                    candidates.append({"tool": tool_name,
                                       "arguments": arguments,
                                       "result": result})
                # An inspect_evidence result links a blob back to the HTTP
                # tool result that originally produced it. Prefer that origin
                # over a shell wrapper (which has no HTTP metadata itself).
                inspected = (str(result.get("inspected_sha256") or "")
                             == evidence_sha256
                             or str(result.get("sha256_or_path") or "")
                             == evidence_sha256)
                origin = result.get("origin") if isinstance(
                    result.get("origin"), dict) else {}
                if tool_name == "inspect_evidence" and inspected and origin:
                    origin_tool = str(origin.get("tool") or "")
                    if origin_tool and origin_tool != "shell":
                        candidates.insert(0, {
                            "tool": origin_tool,
                            "arguments": {
                                "method": origin.get("method") or "GET",
                                "url": origin.get("url") or "",
                                "identity": origin.get("identity") or "anonymous"},
                            "result": {"status": origin.get("status")}})
                    elif origin.get("url"):
                        candidates.append({
                            "tool": origin_tool or "shell",
                            "arguments": {
                                "method": origin.get("method") or "GET",
                                "url": origin.get("url") or "",
                                "identity": origin.get("identity") or "anonymous"},
                            "result": {"status": origin.get("status")}})
            elif event.event_type == "identity.request":
                if str(payload.get("evidence_sha256") or "") == evidence_sha256:
                    candidates.append({"tool": "identity_request",
                                       "arguments": {
                        "method": "GET", "url": payload.get("url"),
                        "identity": payload.get("identity")},
                        "result": {"status": payload.get("status")}})
        if not candidates:
            return
        fact_method, fact_host, fact_path = self._endpoint_parts(endpoint)
        for candidate in candidates:
            arguments = candidate["arguments"]
            result = candidate["result"]
            result_status = result.get("status")
            if status != "" and isinstance(result_status, int) \
                    and status != result_status:
                continue
            if status != "" and not isinstance(result_status, int) \
                    and result_status not in (None, ""):
                continue
            call_identity = str(arguments.get("identity")
                                or result.get("identity") or "anonymous").strip()
            if identity and identity != call_identity:
                continue
            call_method = str(arguments.get("method") or "GET").upper()
            if method and method != call_method:
                continue
            if endpoint:
                url = str(arguments.get("url") or result.get("url") or "")
                if not url:
                    continue
                _m, call_host, call_path = self._endpoint_parts(url)
                if fact_host and fact_host != call_host:
                    continue
                if fact_path and fact_path != call_path:
                    continue
            return
        available = []
        for candidate in candidates[:3]:
            arguments = candidate["arguments"]
            result = candidate["result"]
            available.append(
                f"tool={candidate.get('tool') or '?'} "
                f"method={str(arguments.get('method') or '').upper() or '-'} "
                f"endpoint={arguments.get('url') or result.get('url') or '-'} "
                f"identity={arguments.get('identity') or result.get('identity') or 'anonymous'} "
                f"status={result.get('status', '-')}")
        detail = "; ".join(available) or "no matching tool result"
        raise BlackboardError(
            "evidence_metadata_mismatch",
            "observation identity/method/endpoint/status does not match the "
            "tool result that produced evidence_sha256; evidence source: "
            f"{detail}. Pass those exact values, omit the optional metadata, "
            "or cite the http_request evidence_sha256 instead.")

    def add_fact(self, text: str, *, source: str = "tool_output",
                 confidence: str = "observed", evidence_sha256: str = "",
                 quote: str = "", category: str = "fact",
                 intent_id: str | None = None,
                 role: str | None = None, identity: str = "",
                 method: str = "", endpoint: str = "", status: Any = None,
                 conditions: dict[str, Any] | None = None,
                 untested_identities: Any = None,
                 verdict: str = "") -> dict[str, Any]:
        text = str(text or "").strip()
        if not text:
            raise BlackboardError("text_required", "fact text is required")
        source = str(source or ("planner" if role == "planner" else "tool_output")).strip()
        if source not in FACT_SOURCES:
            raise BlackboardError(
                "invalid_source",
                f"source must be one of {', '.join(FACT_SOURCES)}; got {source!r}")
        confidence = str(confidence or ("inferred" if source == "inference"
                                        else "observed")).strip().lower()
        if confidence not in CONFIDENCES:
            raise BlackboardError(
                "invalid_confidence",
                f"confidence must be one of {', '.join(CONFIDENCES)}; got {confidence!r}")
        evidence_sha256 = str(evidence_sha256 or "").strip()
        quote = str(quote or "")
        identity = str(identity or "").strip()
        method = str(method or "").strip().upper()
        endpoint = str(endpoint or "").strip()
        status_value = _normalize_status(status)
        conditions = _normalize_conditions(conditions)
        untested = _normalize_str_list(untested_identities,
                                       "untested_identities")
        verdict = str(verdict or "").strip().lower()
        if identity and identity in untested:
            raise BlackboardError(
                "invalid_observation",
                "identity cannot also be listed in untested_identities")
        qualified = bool(identity or method or endpoint
                         or status_value != "" or verdict)
        if is_conclusive_observation(text, verdict):
            if not identity:
                raise BlackboardError(
                    "unqualified_conclusion",
                    "blocked/safe conclusions require an explicit identity "
                    "(use 'anonymous' for unauthenticated observations); "
                    "record the unqualified version as a hint instead")
            if not evidence_sha256:
                raise BlackboardError(
                    "unqualified_conclusion",
                    "conclusive blocked/safe observations require "
                    "evidence_sha256 bound to the proving tool result")
        if qualified and confidence == "observed" and not evidence_sha256:
            raise BlackboardError(
                "evidence_required",
                "qualified observed facts require evidence_sha256")
        self._validate_evidence(evidence_sha256, quote)
        self._validate_metadata(evidence_sha256, identity=identity,
                                method=method, endpoint=endpoint,
                                status=status_value)
        entry = Fact(id=_new_id(), text=text, source=source,
                     confidence=confidence, evidence_sha256=evidence_sha256,
                     quote=quote, category=category or "fact",
                     intent_id=intent_id, role=role,
                     created_at=_now(), identity=identity, method=method,
                     endpoint=endpoint, status=status_value,
                     conditions=conditions, untested_identities=untested,
                     verdict=verdict).to_dict()
        return self._append(entry, "hunt.fact")

    def add_hint(self, text: str, *, origin: str = "planner",
                 category: str = "hint", intent_id: str | None = None,
                 role: str | None = None) -> dict[str, Any]:
        text = str(text or "").strip()
        if not text:
            raise BlackboardError("text_required", "hint text is required")
        origin = str(origin or role or "planner").strip()
        entry = Hint(id=_new_id(), text=text, origin=origin,
                     category=category or "hint", intent_id=intent_id,
                     role=role, created_at=_now()).to_dict()
        return self._append(entry, "hunt.hint")

    def add_reason(self, text: str, *, intent_id: str | None = None,
                   refs: list[str] | tuple[str, ...] = (),
                   category: str = "reason",
                   role: str | None = None) -> dict[str, Any]:
        text = str(text or "").strip()
        if not text:
            raise BlackboardError("text_required", "reason text is required")
        entry = Reason(id=_new_id(), text=text, intent_id=intent_id,
                       refs=[str(r) for r in refs], category=category or "reason",
                       role=role, created_at=_now()).to_dict()
        return self._append(entry, "hunt.reason")

    def add_note(self, text: str, *, category: str = "note",
                 kind: str | None = None, source: str = "",
                 confidence: str = "", evidence_sha256: str = "",
                 quote: str = "", intent_id: str | None = None,
                 role: str | None = None, identity: str = "",
                 method: str = "", endpoint: str = "", status: Any = None,
                 conditions: dict[str, Any] | None = None,
                 untested_identities: Any = None,
                 verdict: str = "") -> dict[str, Any]:
        resolved = classify_kind(category, kind)
        if resolved == "fact":
            return self.add_fact(
                text, source=source or ("planner" if role == "planner"
                                        else "tool_output"),
                confidence=confidence, evidence_sha256=evidence_sha256,
                quote=quote, category=category or "fact",
                intent_id=intent_id, role=role, identity=identity,
                method=method, endpoint=endpoint, status=status,
                conditions=conditions,
                untested_identities=untested_identities, verdict=verdict)
        if resolved == "hint":
            return self.add_hint(text, origin=role or "planner",
                                 category=category or "hint",
                                 intent_id=intent_id, role=role)
        if resolved == "reason":
            return self.add_reason(text, intent_id=intent_id,
                                   category=category or "reason", role=role)
        text = str(text or "").strip()
        if not text:
            raise BlackboardError("text_required", "note text is required")
        entry = {"id": _new_id(), "kind": "note", "text": text,
                 "category": category or "note", "intent_id": intent_id,
                 "role": role, "created_at": _now()}
        return self._append(entry, "hunt.note")

    def counts(self) -> dict[str, int]:
        with self._lock:
            entries = list(self._entries)
        counts = {"facts": 0, "hints": 0, "reasons": 0, "notes": 0}
        for entry in entries:
            kind = entry.get("kind") or "note"
            if kind == "fact":
                counts["facts"] += 1
            elif kind == "hint":
                counts["hints"] += 1
            elif kind == "reason":
                counts["reasons"] += 1
            else:
                counts["notes"] += 1
        counts["total"] = len(entries)
        return counts

    def snapshot(self, limit: int = 20, *, intent_id: str | None = None,
                 identity: str | None = None, endpoint: str | None = None,
                 host: str | None = None,
                 method: str | None = None) -> dict[str, list[dict[str, Any]]]:
        """Bounded view, optionally scoped to one intent/identity/endpoint.

        With ``intent_id`` set, entries for that intent plus global entries
        (no intent) are kept. Identity/host/endpoint/method filters match the
        qualified observation fields, falling back to the entry text.
        """
        with self._lock:
            entries = list(self._entries)

        def matches(entry: dict[str, Any]) -> bool:
            if intent_id and entry.get("intent_id") not in (intent_id, None, ""):
                return False
            if identity and str(entry.get("identity") or "") != identity:
                return False
            if method and str(entry.get("method") or "").upper() != method.upper():
                return False
            haystack = " ".join(str(entry.get(k) or "") for k in
                                ("endpoint", "text"))
            if endpoint and endpoint not in haystack:
                return False
            if host and host not in haystack:
                return False
            return True

        filtered = [e for e in entries if matches(e)]
        facts = [e for e in filtered
                 if (e.get("kind") or "note") in {"fact", "note"}][-limit:]
        hints = [e for e in filtered if e.get("kind") == "hint"][-limit:]
        reasons = [e for e in filtered if e.get("kind") == "reason"][-limit:]
        return {"facts": facts, "hints": hints, "reasons": reasons}


@dataclass
class AdmissionDecision:
    admitted: bool
    reason_code: str = ""
    message: str = ""
    duplicate_of: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {"admitted": self.admitted, "reason_code": self.reason_code,
                "message": self.message, "duplicate_of": self.duplicate_of}


def _field(item: Any, name: str) -> str:
    if isinstance(item, dict):
        return str(item.get(name) or "")
    return str(getattr(item, name, "") or "")


class IntentAdmission:
    """Admission control for planner intents."""

    def __init__(self, *, max_intents: int = 64,
                 max_intents_per_round: int = 8,
                 require_reason: bool = True):
        self.max_intents = int(max_intents)
        self.max_intents_per_round = int(max_intents_per_round)
        self.require_reason = bool(require_reason)

    def check(self, *, title: str, instruction: str, reason: str = "",
              existing: Any = (), round_added: int = 0,
              round_limit: int | None = None) -> AdmissionDecision:
        title = str(title or "").strip()
        instruction = str(instruction or "").strip()
        reason = str(reason or "").strip()
        if not title or not instruction:
            return AdmissionDecision(
                False, "missing_fields", "title and instruction are required")
        if self.require_reason and not reason:
            return AdmissionDecision(
                False, "reason_required",
                "reason is required: say why this intent is worth running")
        norm_title = normalize_text(title)
        norm_instruction = normalize_text(instruction)
        for item in existing:
            existing_title = normalize_text(_field(item, "title"))
            existing_instruction = normalize_text(_field(item, "instruction"))
            existing_id = _field(item, "id") or None
            if norm_title == existing_title \
                    and norm_instruction == existing_instruction:
                return AdmissionDecision(
                    False, "duplicate_intent",
                    f"intent duplicates existing '{_field(item, 'title')}' "
                    f"({existing_id}); narrow or split it instead",
                    duplicate_of=existing_id)
            if norm_instruction == existing_instruction:
                return AdmissionDecision(
                    False, "duplicate_instruction",
                    f"instruction duplicates existing intent "
                    f"'{_field(item, 'title')}' ({existing_id})",
                    duplicate_of=existing_id)
        if len(existing) >= self.max_intents:
            return AdmissionDecision(
                False, "intent_cap",
                f"intent cap reached ({self.max_intents})")
        limit = self.max_intents_per_round
        if round_limit is not None:
            limit = max(1, min(limit, int(round_limit)))
        if int(round_added) >= limit:
            return AdmissionDecision(
                False, "round_intent_cap",
                f"per-round intent cap reached ({limit})")
        return AdmissionDecision(True)


def canonical_json(value: Any) -> str:
    try:
        return json.dumps(value, sort_keys=True, separators=(",", ":"),
                          default=str)
    except (TypeError, ValueError):
        return str(value)


_VOLATILE_RESULT_KEYS = {"id", "created_at", "timestamp", "elapsed_seconds",
                         "duration_seconds", "exchange_evidence_sha256",
                         "retry_history", "_hint", "_hint_count",
                         "_escalation_required", "_escalation_hint",
                         "_verification_required", "_untrusted"}
_VOLATILE_HEADER_KEYS = {"date"}


def _result_hash(result: Any) -> str:
    if isinstance(result, dict):
        cleaned = {k: v for k, v in result.items()
                   if k not in _VOLATILE_RESULT_KEYS}
        headers = cleaned.get("headers")
        if isinstance(headers, dict):
            cleaned["headers"] = {
                k: v for k, v in headers.items()
                if str(k).lower() not in _VOLATILE_HEADER_KEYS}
    else:
        cleaned = result
    return hashlib.sha256(canonical_json(cleaned).encode("utf-8")).hexdigest()


@dataclass
class LoopHit:
    kind: str
    tool: str
    count: int
    block: bool
    message: str
    signature: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {"kind": self.kind, "tool": self.tool, "count": self.count,
                "block": self.block, "message": self.message,
                "signature": self.signature}


class LoopGuard:
    """Per-intent loop guard for repeated calls and repeated failures."""

    def __init__(self, threshold: int = 3):
        self.threshold = max(2, int(threshold))
        self.last_sig = ""
        self.last_hash = ""
        self.streak = 0
        self.fail_counts: dict[str, int] = {}

    def observe(self, tool: str, arguments: Any, result: Any) -> LoopHit | None:
        sig = f"{tool}:{canonical_json(arguments)}"
        is_error = isinstance(result, dict) and bool(result.get("error"))
        result_hash = _result_hash(result)
        if is_error:
            self.last_sig = ""
            self.last_hash = ""
            self.streak = 0
            key = f"{sig}\x00{result_hash}"
            self.fail_counts[key] = self.fail_counts.get(key, 0) + 1
            count = self.fail_counts[key]
            if count >= self.threshold:
                return LoopHit(
                    "failure_loop", tool, count, True,
                    f"loop guard: {tool} returned the same error {count} times "
                    "for identical input; stop retrying and change approach",
                    signature=sig)
            return None
        prefix = f"{sig}\x00"
        for key in list(self.fail_counts):
            if key.startswith(prefix):
                del self.fail_counts[key]
        if sig == self.last_sig and result_hash == self.last_hash:
            self.streak += 1
        else:
            self.last_sig = sig
            self.last_hash = result_hash
            self.streak = 1
        if self.streak == self.threshold:
            return LoopHit(
                "repeated_tool_call", tool, self.streak, False,
                f"loop guard: {tool} repeated the same call and result "
                f"{self.streak} times; change approach, record a fact or "
                "finding, or finish", signature=sig)
        if self.streak > self.threshold:
            return LoopHit(
                "repeated_tool_call", tool, self.streak, True,
                f"loop guard: {tool} repeated the same call {self.streak} "
                "times; intent paused", signature=sig)
        return None

_STEP_BACK_REASONS = {
    "loop_guard": ("repeated_loop",
                   "Step back: repeated identical calls or identical results "
                   "were detected. Do not retry the same request unchanged. "
                   "Re-read the evidence, change the hypothesis, identity, "
                   "parameter, or endpoint, or record what was actually "
                   "observed and finish."),
    "tool_error": ("repeated_errors",
                   "Step back: the same tool error repeated. Repeating the "
                   "call will not change the result. Change approach: use a "
                   "different tool or input, narrow the probe, or record the "
                   "blocked state with evidence and finish."),
    "no_progress": ("repeated_no_progress",
                    "Step back: recent rounds produced no new facts, notes, "
                    "intents or findings. Reconsider the current hypothesis "
                    "instead of repeating probes. Change approach, queue a "
                    "materially different test, or conclude with the open "
                    "questions stated."),
    "denial": ("repeated_denials",
               "Step back: scope or policy denials repeated. Do not retry "
               "denied targets. Change approach: stay inside the declared "
               "scope, test the remaining surface, or conclude."),
    "honeypot": ("honeypot_detected",
                 "Step back: a suspected decoy/honeypot was hit. Stop "
                 "interacting with that asset and change approach to "
                 "corroborate findings from an independent in-scope surface."),
}

DEFAULT_STEP_BACK_THRESHOLDS: dict[str, int] = {
    "loop_guard": 1,
    "tool_error": 2,
    "no_progress": 2,
    "denial": 2,
    "honeypot": 1,
}


@dataclass(frozen=True)
class StepBackDecision:
    signal: str
    reason: str
    scope: str
    detail: str
    message: str
    prompts_emitted: int
    prompts_cap: int
    window: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "signal": self.signal,
            "reason": self.reason,
            "scope": self.scope,
            "detail": self.detail,
            "message": self.message,
            "prompts_emitted": self.prompts_emitted,
            "prompts_cap": self.prompts_cap,
            "window": self.window,
        }


class StepBackAdvisor:
    """Deterministic step-back triggers with a hard reconsideration cap.

    Counts repeated failure signals per scope and surfaces a bounded
    ``StepBackDecision`` when a threshold trips. Each signal is recorded at
    most once per ``(scope, signal, window)`` and at most ``max_prompts``
    reconsiderations are emitted for a run.
    """

    def __init__(self, *, max_prompts: int = 3,
                 thresholds: dict[str, int] | None = None):
        self.max_prompts = max(0, int(max_prompts))
        merged = dict(DEFAULT_STEP_BACK_THRESHOLDS)
        if thresholds:
            merged.update({str(k): max(1, int(v))
                           for k, v in thresholds.items()})
        self.thresholds = merged
        self.prompts_emitted = 0
        self._counts: dict[tuple[str, str, str], int] = {}
        self._emitted_windows: set[tuple[str, str, str]] = set()
        self.history: list[dict[str, Any]] = []

    def observe(self, signal: str, *, scope: str = "run",
                detail: str = "", window: str | None = None
                ) -> StepBackDecision | None:
        if signal not in _STEP_BACK_REASONS:
            raise BlackboardError(
                "invalid_step_back_signal",
                f"unknown step-back signal {signal!r}")
        threshold = self.thresholds.get(signal, 1)
        key = (str(scope), signal,
               str(detail) if signal == "tool_error" else "")
        count = self._counts.get(key, 0) + 1
        self._counts[key] = count
        if count < threshold:
            return None
        if self.prompts_emitted >= self.max_prompts:
            return None
        window_key = str(window) if window is not None else "run"
        dedupe = (str(scope), signal, window_key)
        if dedupe in self._emitted_windows:
            return None
        self._emitted_windows.add(dedupe)
        self._counts[key] = 0
        reason, template = _STEP_BACK_REASONS[signal]
        detail_text = f" Observed: {detail}." if detail else ""
        self.prompts_emitted += 1
        decision = StepBackDecision(
            signal=signal, reason=reason, scope=str(scope),
            detail=str(detail), message=template + detail_text,
            prompts_emitted=self.prompts_emitted,
            prompts_cap=self.max_prompts, window=window_key)
        self.history.append(decision.to_dict())
        return decision
