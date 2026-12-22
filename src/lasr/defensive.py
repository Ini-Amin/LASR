"""Layer-2 defensive pack: candidate rules from verified findings, 0-FP gated.

Authorized verification produces confirmed findings. This module turns each
confirmed finding with a replay request into a candidate detection pattern
(method + path + distinctive query/body tokens), then replays that pattern
offline against operator-supplied legitimate traffic. Only candidates with
zero matches on legitimate traffic enter the rule pack; anything with a
false positive, unverifiable body, or no validation traffic stays out and is
reported honestly. No network calls: validation is a deterministic matcher
over recorded traffic items.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import uuid
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlsplit

from .store import select_run_id

_UNRESERVED = frozenset(
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._~")
_HEX_ESCAPE = re.compile(r"%([0-9A-Fa-f]{2})")

_STOP_TOKENS = {"true", "false", "null", "content", "type", "application",
                "json", "text", "html", "charset", "utf-8", "header"}
_TOKEN_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_\-.]{2,}")


def _tokens(text: str, *, min_len: int = 4, cap: int = 5) -> list[str]:
    out: list[str] = []
    for match in _TOKEN_RE.finditer(str(text or "")):
        token = match.group(0).lower()
        if len(token) < min_len or token in _STOP_TOKENS:
            continue
        if token not in out:
            out.append(token)
        if len(out) >= cap:
            break
    return out


def _body_text(body: Any) -> str:
    if body is None:
        return ""
    if isinstance(body, bytes):
        return body.decode("utf-8", "replace")
    if isinstance(body, (dict, list)):
        return json.dumps(body, sort_keys=True, default=str)
    return str(body)

def _normalize_path(path: Any) -> str:
    """Decode unreserved escapes and resolve dot segments without merging slashes."""
    raw = str(path or "/")
    if not raw.startswith("/"):
        raw = "/" + raw

    def decode(match: re.Match[str]) -> str:
        character = chr(int(match.group(1), 16))
        return character if character in _UNRESERVED else "%" + match.group(1).upper()

    raw = _HEX_ESCAPE.sub(decode, raw)
    segments = raw.split("/")
    out: list[str] = []
    for segment in segments:
        if segment == ".":
            continue
        if segment == "..":
            if len(out) > 1:
                out.pop()
            continue
        out.append(segment)
    if not out:
        return "/"
    if out[0] != "":
        out.insert(0, "")
    return "/".join(out) or "/"

def _normalize_header(name: str, value: Any) -> str:
    text = " ".join(str(value or "").strip().split())
    if name.lower() == "content-type":
        return text.split(";", 1)[0].strip().lower()
    return text

def _body_has_token(body: str, token: str) -> bool:
    if not token:
        return False
    pattern = r"(?<![a-z0-9_.-])" + re.escape(token) + r"(?![a-z0-9_.-])"
    return re.search(pattern, body.lower()) is not None


def _pattern_digest(pattern: dict[str, Any]) -> str:
    return hashlib.sha256(json.dumps(
        pattern, sort_keys=True, default=str).encode()).hexdigest()[:12]


def candidate_from_finding(finding: dict[str, Any]) -> dict[str, Any] | None:
    """Build one candidate pattern from a confirmed finding, or None."""
    if str(finding.get("status") or "") != "confirmed":
        return None
    replay = finding.get("replay_request")
    if not isinstance(replay, dict) or not replay.get("url"):
        return None
    url = str(replay["url"])
    parsed = urlsplit(url)
    method = str(replay.get("method") or "GET").upper()
    path = _normalize_path(parsed.path or "/")
    query_contains = [f"{k}={v}" for k, v in parse_qsl(parsed.query) if v][:5]
    body_contains = _tokens(_body_text(replay.get("body")))
    # Never derive the request signature from the response quote: that text
    # never appears in the request, so the pattern would silently stop
    # matching and every GET finding would be dropped.
    raw_headers = replay.get("headers")
    headers: dict[str, Any] = raw_headers if isinstance(raw_headers, dict) else {}
    header_contains = {
        str(k): str(v) for k, v in headers.items()
        if str(k).lower() not in {"cookie", "authorization", "x-bug-bounty"}
    }
    pattern = {"method": method, "path": path,
               "query_contains": query_contains,
               "body_contains": body_contains,
               "header_contains": header_contains}
    if match_candidate(pattern, replay) != "match":
        return None
    digest = hashlib.sha256(json.dumps(
        {"finding": finding.get("id"), **pattern}, sort_keys=True,
        default=str).encode()).hexdigest()[:12]
    return {"id": f"def-{digest}", "source_finding_id": finding.get("id"),
            "source_title": finding.get("title", ""),
            "evidence_sha256": finding.get("evidence_sha256", ""),
            "pattern": pattern, "pattern_sha256": _pattern_digest(pattern)}


def _run_findings(events: list[Any], selected: str) -> dict[str, dict[str, Any]]:
    """Fold finding, upgrade, and reviewer events into final finding state."""
    findings: dict[str, dict[str, Any]] = {}
    reviewed: dict[str, str] = {}
    for event in events:
        payload = event.payload or {}
        if selected and payload.get("run_id") != selected:
            continue
        if event.event_type == "hunt.finding":
            fid = str(payload.get("id") or "")
            if fid:
                findings[fid] = dict(payload)
        elif event.event_type == "hunt.finding_upgraded":
            existing_id = str(payload.get("duplicate_of")
                              or payload.get("id") or "")
            if not existing_id:
                continue
            merged = dict(findings.get(existing_id) or {"id": existing_id})
            for key, value in payload.items():
                if key not in {"status", "duplicate_of", "existing_status"}:
                    merged[key] = value
            merged["id"] = existing_id
            merged["status"] = "confirmed"
            findings[existing_id] = merged
        elif event.event_type == "finding.reviewed":
            fid = str(payload.get("finding_id") or "")
            verdict = str(payload.get("verdict") or "").strip().lower()
            if fid and verdict:
                reviewed[fid] = verdict
        elif event.event_type == "honeypot.findings_quarantined":
            intent_id = payload.get("intent_id")
            for finding in findings.values():
                if finding.get("intent_id") == intent_id \
                        and finding.get("status") == "confirmed":
                    finding["status"] = "suspected_decoy"
    for fid, verdict in reviewed.items():
        reviewed_finding = findings.get(fid)
        if reviewed_finding is None:
            continue
        # A honeypot quarantine is authoritative: a later reviewer "uphold"
        # must not resurrect a suspected decoy into a confirmed finding.
        if reviewed_finding.get("status") == "suspected_decoy":
            continue
        if verdict in {"downgrade_held", "reject"}:
            reviewed_finding["status"] = "held"
        elif verdict == "uphold":
            reviewed_finding["status"] = "confirmed"
    return findings


def extract_candidates(events: list[Any], run_id: str | None = None) -> list[dict[str, Any]]:
    selected = select_run_id(events, run_id)
    candidates: list[dict[str, Any]] = []
    seen: set[str] = set()
    for finding in _run_findings(events, selected).values():
        candidate = candidate_from_finding(finding)
        if candidate and candidate["id"] not in seen:
            seen.add(candidate["id"])
            candidates.append(candidate)
    return candidates


def _traffic_view(item: dict[str, Any]) -> dict[str, Any]:
    url = str(item.get("url") or "")
    parsed = urlsplit(url)
    raw_headers = item.get("headers")
    headers: dict[str, Any] = raw_headers if isinstance(raw_headers, dict) else {}
    query_pairs = [(str(k), str(v)) for k, v in parse_qsl(
        parsed.query, keep_blank_values=True)]
    return {"method": str(item.get("method") or "GET").upper(),
            "path": _normalize_path(parsed.path or "/"),
            "query_pairs": query_pairs,
            "headers": {str(k).lower(): str(v) for k, v in headers.items()},
            "body": item.get("body"),
            "label": str(item.get("label") or "")}


def match_candidate(pattern: dict[str, Any], traffic: dict[str, Any]) -> str:
    """Return 'match' | 'unverifiable' | 'no_match' for one traffic view."""
    view = _traffic_view(traffic)
    if view["method"] != str(pattern.get("method") or "GET").upper():
        return "no_match"
    if view["path"] != _normalize_path(pattern.get("path") or "/"):
        return "no_match"
    pairs = [(k.lower(), v.lower()) for k, v in view["query_pairs"]]
    needles = pattern.get("query_contains") or []
    if isinstance(needles, str):
        needles = [needles]
    for needle in needles:
        key, separator, value = str(needle).partition("=")
        if separator:
            if (key.lower(), value.lower()) not in pairs:
                return "no_match"
        elif not any(key.lower() == pair_key or key.lower() == pair_value
                     for pair_key, pair_value in pairs):
            return "no_match"
    header_contains = pattern.get("header_contains") or {}
    if not isinstance(header_contains, dict):
        return "no_match"
    for name, value in header_contains.items():
        header_name = str(name).lower()
        if header_name not in view["headers"]:
            return "no_match"
        if _normalize_header(header_name, view["headers"][header_name]) \
                != _normalize_header(header_name, value):
            return "no_match"
    body_tokens = pattern.get("body_contains") or []
    if isinstance(body_tokens, str):
        body_tokens = [body_tokens]
    if body_tokens:
        if view["body"] is None:
            return "unverifiable"
        body = _body_text(view["body"]).lower()
        if any(not _body_has_token(body, str(token).lower())
               for token in body_tokens):
            return "no_match"
    return "match"


def validate_candidate(candidate: dict[str, Any],
                       legitimate_traffic: list[dict[str, Any]]) -> dict[str, Any]:
    checked = len(legitimate_traffic)
    false_positive_labels: list[str] = []
    unverifiable = 0
    for index, item in enumerate(legitimate_traffic):
        outcome = match_candidate(candidate["pattern"], item)
        if outcome == "match":
            false_positive_labels.append(
                str(item.get("label") or f"traffic[{index}]"))
        elif outcome == "unverifiable":
            unverifiable += 1
    if checked == 0:
        verdict = "no_traffic"
    elif false_positive_labels:
        verdict = "reject_fp"
    elif unverifiable:
        verdict = "unverifiable"
    else:
        verdict = "pass_zero_fp"
    return {"candidate_id": candidate["id"],
            "source_finding_id": candidate.get("source_finding_id"),
            "verdict": verdict, "legitimate_checked": checked,
            "false_positives": len(false_positive_labels),
            "false_positive_labels": false_positive_labels,
            "unverifiable": unverifiable}


def build_defensive_pack(store: Any = None, run_id: str | None = None, *,
                         events: list[Any] | None = None,
                         legitimate_traffic: list[dict[str, Any]] | None = None,
                         include_patterns: bool = False) -> dict[str, Any]:
    """Candidates from confirmed findings, each validated against traffic.

    Raw pattern values (query values, body tokens, header values) can carry
    operator secrets from real traffic, so the default export keeps only
    metadata and a pattern digest. Pass ``include_patterns=True`` (CLI
    ``--include-patterns``) with sanitized traffic to emit full match rules.
    """
    if events is None:
        if store is None:
            raise ValueError("build_defensive_pack requires a store or events")
        events = store.list_events(limit=1_000_000)
    selected = select_run_id(events, run_id)
    candidates = extract_candidates(events, selected or None)
    traffic = list(legitimate_traffic or [])
    validated: list[dict[str, Any]] = []
    rules: list[dict[str, Any]] = []
    for candidate in candidates:
        result = validate_candidate(candidate, traffic)
        entry = {k: v for k, v in candidate.items() if k != "pattern"}
        if include_patterns:
            entry["pattern"] = candidate["pattern"]
        entry["validation"] = result
        validated.append(entry)
        if result["verdict"] == "pass_zero_fp":
            rule = {
                "id": candidate["id"],
                "action": "log_and_block_candidate",
                "source_finding_id": candidate.get("source_finding_id"),
                "evidence_sha256": candidate.get("evidence_sha256", ""),
                "pattern_sha256": candidate.get("pattern_sha256", ""),
                "validation": {"legitimate_checked": result["legitimate_checked"],
                               "false_positives": 0}}
            if include_patterns:
                rule["match"] = candidate["pattern"]
            rules.append(rule)
    summary = {
        "candidates": len(validated),
        "passed_zero_fp": sum(1 for c in validated
                              if c["validation"]["verdict"] == "pass_zero_fp"),
        "rejected_fp": sum(1 for c in validated
                           if c["validation"]["verdict"] == "reject_fp"),
        "unverifiable": sum(1 for c in validated
                            if c["validation"]["verdict"] == "unverifiable"),
        "no_traffic": sum(1 for c in validated
                          if c["validation"]["verdict"] == "no_traffic"),
        "legitimate_checked": len(traffic),
        "rules_emitted": len(rules),
    }
    return {"schema_version": 1, "run_id": selected,
            "source": "confirmed findings with replay_request",
            "validation": "offline matcher over operator-supplied legitimate traffic",
            "patterns_included": bool(include_patterns),
            "summary": summary, "candidates": validated, "rules": rules}


def load_traffic_file(path: str | Path) -> list[dict[str, Any]]:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if isinstance(data, dict):
        data = data.get("traffic") or data.get("items") or []
    if not isinstance(data, list) or not all(isinstance(x, dict) for x in data):
        raise ValueError("traffic file must be a JSON list of traffic objects")
    return data


def write_defensive_pack(pack: dict[str, Any], out_path: str | Path) -> Path:
    destination = Path(out_path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    tmp = destination.with_name(
        f".{destination.name}.{uuid.uuid4().hex[:8]}.tmp")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = os.open(tmp, flags, 0o600)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(json.dumps(pack, indent=2, sort_keys=True))
    except Exception:
        try:
            tmp.unlink()
        except OSError:
            pass
        raise
    os.replace(tmp, destination)
    return destination
