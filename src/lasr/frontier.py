"""Deterministic blind-spot frontier over the hunt event ledger.

The coverage matrix answers "was this endpoint tested for this vuln class at
all?". The frontier answers the stricter Active-SLAM question: "which
(endpoint, identity, method, vuln_class) combinations still have no verdict
for the identity that matters?" A 403 observed as identity A marks only the
A cell blocked; the same endpoint stays untested for identity B. Unqualified
facts (no identity) never close a cell. The planner snapshot carries the top
frontier cells as priorities, and the team loop treats a non-empty frontier
as an open obligation when the planner tries to conclude.
"""
from __future__ import annotations

from typing import Any
from urllib.parse import urlsplit

from .blackboard import is_conclusive_observation
from .coverage import (TEST_CLASSES, analyze_hunt, classify_intent,
                       classify_text, parse_tool_assets)
from .store import select_run_id

_RANK = {"untested": 0, "blocked": 1, "tested": 2, "finding": 3}
_CLASS_PRIORITY = {"auth": 0, "access_control": 0, "recon": 1,
                   "injection": 2, "xss": 2, "ssrf": 2, "misconfig": 3,
                   "info_disclosure": 3, "business_logic": 4, "other": 5}
_BLOCKED_STATUSES = {403, 429, 503}
_DENIED_ERRORS = {"out_of_scope", "ambiguous_url", "out_of_scope_redirect",
                  "policy_denied"}


def _in_run(event: Any, run_id: str) -> bool:
    if not run_id:
        return True
    return (event.payload or {}).get("run_id") == run_id


def _parse_endpoint_row(row: str) -> tuple[str, str, str]:
    parts = str(row).split(" ", 1)
    if len(parts) == 2:
        method, rest = parts
    else:
        method, rest = "GET", row
    host, sep, path = rest.partition("/")
    return method.upper(), host, ("/" + path if sep else "/")


_METHODS = {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}


def _match_endpoint(value: str, rows: list[str], method: str = "") -> str:
    value = str(value or "").strip()
    if not value:
        return ""
    value_method = ""
    rest = value
    head, sep, tail = value.partition(" ")
    if sep and head.upper() in _METHODS:
        value_method = head.upper()
        rest = tail.strip()
    wanted_method = str(method or "").upper()
    if wanted_method and value_method and wanted_method != value_method:
        return ""
    effective_method = value_method or wanted_method
    target_host = ""
    target_path = ""
    if "://" in rest:
        url_text = rest
        scheme_at = url_text.find("http", 0, url_text.find("://") + 3)
        if scheme_at > 0:
            url_text = url_text[scheme_at:]
        parsed = urlsplit(url_text)
        target_host = (parsed.hostname or "").lower()
        if parsed.port:
            target_host = f"{target_host}:{parsed.port}"
        target_path = parsed.path or "/"
    elif rest.startswith("/"):
        if not value_method:
            return ""
        target_path = rest.split(" ", 1)[0]
    elif rest and " " not in rest and "/" in rest:
        target_host, _, path = rest.partition("/")
        target_host = target_host.lower()
        target_path = "/" + path
    else:
        return ""
    if "/" not in target_path:
        target_path = "/"
    for row in rows:
        row_method, row_host, row_path = _parse_endpoint_row(row)
        if effective_method and row_method != effective_method:
            continue
        if target_host and row_host.lower() != target_host:
            continue
        if not row_path:
            continue
        if target_path == row_path:
            return row
        if row_path != "/" and target_path.startswith(row_path) \
                and target_path[len(row_path)] == "/":
            return row
    return ""


def build_frontier(store: Any = None, run_id: str | None = None, *,
                   events: list[Any] | None = None,
                   identities: Any = None,
                   frontier_limit: int = 50) -> dict[str, Any]:
    """Project the blind-spot frontier from recorded events only (no network)."""
    if events is None:
        if store is None:
            raise ValueError("build_frontier requires a store or events")
        events = store.list_events(limit=1_000_000)
    selected = select_run_id(events, run_id)
    run_events = [e for e in events if _in_run(e, selected)]
    analysis = analyze_hunt(store, selected or None, events=events) \
        if store is not None else analyze_hunt(None, selected or None, events=events)
    rows = list(analysis.matrix.rows)
    for node in analysis.asset_graph.nodes_of_type("endpoint"):
        row = str(node.get("attributes", {}).get("row") or node.get("label") or "")
        if row and row not in rows:
            rows.append(row)
    rows = sorted(set(rows))

    identity_set: list[str] = []

    def note_identity(name: Any) -> str:
        text = str(name or "").strip()
        if text and text not in identity_set:
            identity_set.append(text)
        return text

    if identities is not None:
        if isinstance(identities, str):
            identities = [identities]
        for name in identities:
            note_identity(name)

    intent_classes: dict[str, list[str]] = {}
    intent_assets: dict[str, set[str]] = {}
    seeded_rows = set(analysis.matrix.rows)
    pending: dict[tuple[str, str, str], list[dict[str, Any]]] = {}

    # First pass: intent classes, identity universe, intent asset touches.
    for event in run_events:
        payload = event.payload or {}
        if event.event_type == "hunt.intent_created":
            intent_id = str(payload.get("id") or "")
            if intent_id:
                intent_classes[intent_id] = classify_intent(payload)
        elif event.event_type == "hunt.tool_call":
            arguments = payload.get("arguments") or {}
            note_identity(arguments.get("identity"))
            for name in arguments.get("identities") or []:
                note_identity(name)
            intent_id = str(payload.get("intent_id") or "")
            for spec in parse_tool_assets(str(payload.get("tool") or ""), arguments):
                if spec.get("kind") == "endpoint":
                    row = f"{spec['method'].upper()} {spec['host']}{spec['path']}"
                    intent_assets.setdefault(intent_id, set()).add(row)
        elif event.event_type == "hunt.fact":
            note_identity(payload.get("identity"))
            for name in payload.get("untested_identities") or []:
                note_identity(name)
        elif event.event_type == "identity.request":
            note_identity(payload.get("identity"))
        elif event.event_type in {"hunt.finding", "hunt.finding_upgraded"}:
            note_identity(payload.get("identity")
                          or payload.get("caller_privilege") or "anonymous")

    if not identity_set:
        identity_set = ["anonymous"]

    cells: dict[tuple[str, str, str], dict[str, Any]] = {}

    def cell(row: str, identity: str, vuln_class: str) -> dict[str, Any]:
        key = (row, identity, vuln_class)
        found = cells.get(key)
        if found is None:
            found = {"endpoint": row, "identity": identity,
                     "vuln_class": vuln_class, "verdict": "untested",
                     "evidence_sha256": "", "intent_ids": [],
                     "finding_ids": [], "blocked_by": "",
                     "waf_vendor": ""}
            cells[key] = found
        return found

    def mark(row: str, identity: str, vuln_class: str, verdict: str, *,
             intent_id: str = "", finding_id: str = "",
             evidence_sha256: str = "", blocked_by: str = "",
             waf_vendor: str = "") -> None:
        if not row or vuln_class not in TEST_CLASSES:
            return
        target = cell(row, identity, vuln_class)
        # Latest observation wins (a later 200 supersedes an earlier 403 and
        # vice versa); a finding verdict is sticky.
        if target["verdict"] == "finding" and verdict != "finding":
            pass
        else:
            target["verdict"] = verdict
        if verdict == "blocked":
            target["blocked_by"] = blocked_by or target.get("blocked_by", "")
            if waf_vendor:
                target["waf_vendor"] = waf_vendor
        elif verdict == "tested":
            target["blocked_by"] = ""
            target["waf_vendor"] = ""
        if evidence_sha256 and not target["evidence_sha256"]:
            target["evidence_sha256"] = evidence_sha256
        if intent_id and intent_id not in target["intent_ids"]:
            target["intent_ids"].append(intent_id)
        if finding_id and finding_id not in target["finding_ids"]:
            target["finding_ids"].append(finding_id)

    for row in rows:
        for identity in identity_set:
            for vuln_class in TEST_CLASSES:
                cell(row, identity, vuln_class)

    # Coverage marks are class-level only: with a single anonymous identity
    # universe they may close anonymous cells; otherwise they stay global
    # evidence and never masquerade as per-identity verdicts.
    if identity_set == ["anonymous"]:
        for row, columns in analysis.matrix.cells.items():
            for vuln_class, data in columns.items():
                status = str(data.get("status") or "untested")
                if status in {"tested", "blocked", "finding"}:
                    mark(row, "anonymous", vuln_class, status)

    for event in run_events:
        payload = event.payload or {}
        etype = event.event_type
        if etype == "hunt.fact":
            identity = str(payload.get("identity") or "").strip()
            if not identity:
                continue  # unqualified facts close nothing
            row = _match_endpoint(str(payload.get("endpoint") or ""),
                                  rows, str(payload.get("method") or ""))
            if not row:
                row = _match_endpoint(str(payload.get("text") or ""), rows,
                                      str(payload.get("method") or ""))
            if not row:
                continue
            classes = classify_text(" ".join(str(payload.get(k) or "") for k in
                                             ("text", "category", "verdict")))
            verdict_value = str(payload.get("verdict") or "").lower()
            status_value = payload.get("status")
            safe_verdict = verdict_value in {"not_vulnerable", "safe", "clean"}
            blocked = (not safe_verdict and (
                verdict_value in {"blocked", "denied", "inaccessible"}
                or (isinstance(status_value, int)
                    and status_value in _BLOCKED_STATUSES)
                or is_conclusive_observation(
                    str(payload.get("text") or ""), verdict_value)))
            verdict = "blocked" if blocked else "tested"
            intent_id = str(payload.get("intent_id") or "")
            for vuln_class in classes:
                mark(row, identity, vuln_class, verdict, intent_id=intent_id,
                     evidence_sha256=str(payload.get("evidence_sha256") or ""))
        elif etype == "hunt.tool_call":
            tool = str(payload.get("tool") or "")
            arguments = payload.get("arguments") or {}
            key = (tool, str(payload.get("intent_id") or ""),
                   str(payload.get("role") or ""))
            pending.setdefault(key, []).append(
                {"arguments": arguments, "intent_id": payload.get("intent_id")})
        elif etype == "hunt.tool_result":
            tool = str(payload.get("tool") or "")
            result = payload.get("result") or {}
            key = (tool, str(payload.get("intent_id") or ""),
                   str(payload.get("role") or ""))
            queue = pending.get(key)
            call = queue.pop(0) if queue else {}
            arguments = (call or {}).get("arguments") or {}
            intent_id = str(payload.get("intent_id") or "")
            classes = intent_classes.get(intent_id) or ["other"]
            call_identities = [str(arguments.get("identity") or "").strip()]
            for name in arguments.get("identities") or []:
                call_identities.append(str(name or "").strip())
            call_identities = [n for n in dict.fromkeys(call_identities) if n]
            if not call_identities:
                call_identities = ["anonymous"]
            error = str(result.get("error") or "")
            status_value = result.get("status")
            canary = result.get("_canary") or []
            waf_blocking = any(
                isinstance(signal, dict)
                and str(signal.get("signal") or "")
                in {"waf_blocking", "waf_or_rate_limit"}
                for signal in canary)
            waf_vendor = next((str(signal.get("vendor") or "")
                               for signal in canary
                               if isinstance(signal, dict)
                               and str(signal.get("signal") or "")
                               in {"waf_blocking", "waf_or_rate_limit"}
                               and signal.get("vendor")), "")
            blocked_by = ""
            if error in _DENIED_ERRORS or (
                    isinstance(status_value, int)
                    and status_value in _BLOCKED_STATUSES):
                verdict = "blocked"
                blocked_by = ("waf" if waf_blocking else
                              ("policy" if error in _DENIED_ERRORS else "app"))
            elif error:
                # A timeout or transport error observed no endpoint verdict;
                # leave the cell untested instead of closing it as covered.
                continue
            elif isinstance(status_value, int):
                verdict = "tested"
            elif tool == "browser" and (result.get("url")
                                        or result.get("action") == "goto"):
                verdict = "tested"
            elif tool == "shell":
                if (result.get("status") == "ok"
                        and result.get("exit_code") == 0
                        and not result.get("timed_out")):
                    verdict = "tested"
                else:
                    continue
            else:
                verdict = "tested"
            for spec in parse_tool_assets(tool, arguments):
                if spec.get("kind") != "endpoint":
                    continue
                row = f"{spec['method'].upper()} {spec['host']}{spec['path']}"
                if row not in rows:
                    continue
                for identity in call_identities:
                    for vuln_class in classes:
                        mark(row, identity, vuln_class, verdict,
                             intent_id=intent_id,
                             evidence_sha256=str(
                                 result.get("evidence_sha256") or ""),
                             blocked_by=blocked_by,
                             waf_vendor=waf_vendor if blocked_by == "waf" else "")
        elif etype in {"hunt.finding", "hunt.finding_upgraded"}:
            identity = str(payload.get("identity")
                           or payload.get("caller_privilege")
                           or "anonymous").strip() or "anonymous"
            intent_id = str(payload.get("intent_id") or "")
            classes = classify_text(
                " ".join(str(payload.get(k) or "") for k in
                         ("title", "description", "verification_method")))
            if classes == ["other"] and intent_id in intent_classes:
                classes = intent_classes[intent_id]
            target_rows = sorted(intent_assets.get(intent_id, seeded_rows))
            finding_id = str(payload.get("id") or "")
            for row in target_rows:
                for vuln_class in classes:
                    mark(row, identity, vuln_class, "finding",
                         intent_id=intent_id, finding_id=finding_id,
                         evidence_sha256=str(
                             payload.get("evidence_sha256") or ""))

    counts = {"untested": 0, "tested": 0, "blocked": 0, "finding": 0}
    for data in cells.values():
        counts[data["verdict"]] += 1
    total = len(cells)
    covered = counts["tested"] + counts["finding"]
    actionable = [data for data in cells.values()
                  if data["verdict"] in {"untested", "blocked"}]
    reachable_rows = {data["endpoint"] for data in cells.values()
                      if data["verdict"] in {"tested", "finding"}}
    reachable_identities = {data["identity"] for data in cells.values()
                            if data["verdict"] in {"tested", "finding"}}
    reachability = {
        "endpoints": len(reachable_rows),
        "endpoints_total": len(rows),
        "identities": len(reachable_identities),
        "identities_total": len(identity_set),
    }
    actionable.sort(key=lambda d: (
        0 if d["verdict"] == "blocked" else 1,
        _CLASS_PRIORITY.get(d["vuln_class"], 5),
        d["endpoint"], d["identity"], d["vuln_class"]))
    limit = max(0, int(frontier_limit))
    return {
        "run_id": selected,
        "identities": list(identity_set),
        "endpoints": rows,
        "classes": list(TEST_CLASSES),
        "counts": {**counts, "total": total, "covered": covered,
                   "coverage_ratio": round(covered / total, 4) if total else 0.0,
                   "actionable": len(actionable),
                   "waf_blocked": sum(
                       1 for data in cells.values()
                       if data.get("blocked_by") == "waf")},
        "saturated": bool(total and not actionable),
        "universal_coverage": bool(total and not actionable),
        "open": bool(actionable),
        "attempted": bool(intent_assets),
        "reachability": reachability,
        "frontier": actionable[:limit],
    }


def rank_expansions(store: Any = None, run_id: str | None = None, *,
                    events: list[Any] | None = None,
                    limit: int = 10) -> dict[str, Any]:
    """Bounded best-first expansion order over untested/blocked frontier cells.

    Scores each actionable cell by vulnerability-class priority, blocked
    visibility (WAF/policy surface worth a browser retry), host starvation
    (hosts holding a disproportionate share of untested cells are spread
    out), identity scarcity, and class rarity. This is the deterministic
    state-space expansion order the planner/correlator consume; it makes
    no network calls.
    """
    result = build_frontier(store, run_id, events=events,
                            frontier_limit=1_000_000)
    cells = list(result.get("frontier") or [])
    if not cells:
        return {"run_id": result.get("run_id"), "ranked": [],
                "counts": result.get("counts") or {}}

    def _host(row: str) -> str:
        text = str(row or "")
        rest = text.split(" ", 1)[1] if " " in text else text
        return rest.split("/", 1)[0].strip().lower()

    host_counts: dict[str, int] = {}
    class_counts: dict[str, int] = {}
    identity_counts: dict[str, int] = {}
    for c in cells:
        h = _host(str(c.get("endpoint") or ""))
        host_counts[h] = host_counts.get(h, 0) + 1
        k = str(c.get("vuln_class") or "")
        class_counts[k] = class_counts.get(k, 0) + 1
        i = str(c.get("identity") or "")
        identity_counts[i] = identity_counts.get(i, 0) + 1
    max_host = max(host_counts.values()) or 1
    max_class = max(class_counts.values()) or 1
    max_identity = max(identity_counts.values()) or 1

    ranked: list[dict[str, Any]] = []
    for c in cells:
        host = _host(str(c.get("endpoint") or ""))
        vclass = str(c.get("vuln_class") or "")
        ident = str(c.get("identity") or "")
        reasons: list[str] = []
        score = float(6 - _CLASS_PRIORITY.get(vclass, 5))
        reasons.append(f"class_priority={vclass}")
        if c.get("verdict") == "blocked":
            score += 2.0
            reasons.append(f"blocked_by={c.get('blocked_by') or 'unknown'}")
        host_share = host_counts.get(host, 0) / max_host
        if host_share < 1.0:
            score += 1.5 * (1.0 - host_share)
            reasons.append("host_starvation")
        class_share = class_counts.get(vclass, 0) / max_class
        if class_share < 1.0:
            score += 1.0 * (1.0 - class_share)
            reasons.append("class_rarity")
        identity_share = identity_counts.get(ident, 0) / max_identity
        if identity_share < 1.0:
            score += 1.0 * (1.0 - identity_share)
            reasons.append("identity_scarcity")
        ranked.append({
            "endpoint": c.get("endpoint"), "identity": ident,
            "vuln_class": vclass, "verdict": c.get("verdict"),
            "score": round(score, 4), "reasons": reasons,
        })
    ranked.sort(key=lambda r: (-r["score"], str(r["endpoint"]),
                               str(r["identity"]), str(r["vuln_class"])))
    return {"run_id": result.get("run_id"),
            "ranked": ranked[:max(0, int(limit))],
            "counts": result.get("counts") or {}}
