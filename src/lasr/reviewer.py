"""Adversarial reviewer / falsification role for confirmed findings.

The reviewer receives each candidate confirmed finding with its hash-bound
evidence excerpt, verification method, intent, and tool trace references,
then tries to falsify it. Output is a structured verdict per finding:
uphold, downgrade_held, or reject. Downgrade/reject moves the finding to
held and records a finding.reviewed event. Deterministic gates (hash-bound
quote verification and honeypot quarantine) run before any reviewer call.
"""
from __future__ import annotations

import json
import math
from typing import Any, Callable

from .active_verifier import (minimize_request, removable_fields,
                              verify_replay)
from .delivery import REVIEW_VERDICTS, _parse_json_object, proof_level_for_finding
from .finding_policy import validate_finding_controls

REVIEWER_SYSTEM = """You are an adversarial reviewer for security findings.
For each finding, try to falsify it before upholding it. Consider:
- an alternative benign explanation for the same observation;
- a missing precondition or setup step;
- evidence that does not actually show the claimed impact;
- behavior that is expected or duplicate of known behavior;
- a suspected decoy or honeypot source;
- a stub, root/CDP shortcut, missing upstream verification, or a negative
  control that does not differ from the claimed evidence.
- for XSS/injection claims: no benign-marker execution evidence (a unique
  LASR marker reflected AND executed in the DOM/dialog). A sink merely
  present in a JS bundle, or a payload string in a request, is NOT proof;
  downgrade_held and name the missing characterization (baseline benign
  marker + raw-vs-DOM differential) as missing_evidence.
Return ONLY a JSON object with this shape:
{"reviews": [{"finding_id": "...", "verdict": "uphold|downgrade_held|reject",
  "reasons": ["..."], "missing_evidence": ["..."], "confidence": 0.0}]}
Use uphold only when the evidence supports the claim as stated. Use
downgrade_held when the claim is plausible but under-evidenced. Use reject
when the evidence contradicts the claim or the claim is not a finding.
Never invent evidence. confidence is a number from 0.0 to 1.0.
"""


class ReviewerError(ValueError):
    """Structured reviewer failure."""


class FalsificationReviewer:
    def __init__(self, provider: Any, store: Any, *, run_id: str = "",
                 reserve_llm: Callable[[], None] | None = None,
                 on_call: Callable[[Any, list[dict[str, Any]]], None] | None = None,
                 max_calls: int = 4, batch_size: int = 10,
                 max_evidence_chars: int = 2000, tools: Any = None,
                 minimize_replays: bool = True,
                 max_minimization_attempts: int = 4):
        if max_calls < 0:
            raise ValueError("max_calls must be >= 0")
        if batch_size < 1:
            raise ValueError("batch_size must be >= 1")
        self.provider = provider
        self.store = store
        self.run_id = run_id
        self.reserve_llm = reserve_llm
        self.on_call = on_call
        self.max_calls = int(max_calls)
        self.batch_size = int(batch_size)
        self.max_evidence_chars = max(200, int(max_evidence_chars))
        self.tools = tools
        self.minimize_replays = bool(minimize_replays)
        self.max_minimization_attempts = max(0, int(max_minimization_attempts))

    def _already_reviewed(self) -> set[str]:
        reviewed: set[str] = set()
        try:
            events = self.store.list_events(limit=1_000_000)
        except Exception:
            return reviewed
        for event in events:
            if event.event_type != "finding.reviewed":
                continue
            payload = event.payload or {}
            if self.run_id and payload.get("run_id") not in (None, "", self.run_id):
                continue
            fid = str(payload.get("finding_id") or "")
            if fid:
                reviewed.add(fid)
        return reviewed

    def _bound(self, finding: dict[str, Any]) -> bool:
        """Deterministic gate: evidence blob exists and quote occurs verbatim."""
        sha = str(finding.get("evidence_sha256") or "")
        quote = str(finding.get("evidence_quote") or "")
        if not sha or not quote or self.store is None:
            return False
        blob = self.store.get_evidence(sha)
        if blob is None:
            return False
        return quote in blob.decode("utf-8", errors="replace")

    def _precheck(self, finding: dict[str, Any]
                  ) -> tuple[list[str], bool | None, dict[str, Any]]:
        """Deterministic active checks: controls, negative control, clean replay."""
        reasons = validate_finding_controls(finding, self.store)
        replay_verified: bool | None = None
        replay_info: dict[str, Any] = {}
        replay_request = finding.get("replay_request")
        if isinstance(replay_request, dict) and replay_request:
            if finding.get("replay_verified") is True:
                replay_verified = True
                replay_info = {
                    "match_mode": "preverified",
                    "status": None,
                    "minimal_request": finding.get("minimized_replay_request"),
                    "removed_fields": [],
                    "minimization_attempts": 0,
                }
                return reasons, replay_verified, replay_info
            expected = str(finding.get("evidence_sha256") or "")
            context = {"role": "reviewer", "intent_id": finding.get("intent_id")}
            outcome = verify_replay(
                self.tools, replay_request,
                expected_sha256=expected,
                expected_quote=str(finding.get("evidence_quote") or ""),
                context=context)
            actual = outcome.get("evidence_sha256", "")
            matched = bool(outcome.get("matched"))
            replay_verified = matched
            replay_info = {
                "match_mode": outcome.get("match_mode", ""),
                "status": outcome.get("status"),
                "minimal_request": None,
                "removed_fields": [],
                "minimization_attempts": 0,
            }
            if matched and self.minimize_replays and self.tools is not None \
                    and removable_fields(replay_request):
                minimized = minimize_request(
                    self.tools, replay_request,
                    expected_sha256=expected,
                    expected_quote=str(finding.get("evidence_quote") or ""),
                    max_removals=self.max_minimization_attempts,
                    context=context)
                replay_info["minimal_request"] = minimized.get("request")
                replay_info["removed_fields"] = list(
                    minimized.get("removed") or [])
                replay_info["minimization_attempts"] = int(
                    minimized.get("attempts") or 0)
                try:
                    self.store.append("finding.minimized", {
                        "run_id": self.run_id,
                        "finding_id": finding.get("id"),
                        "original_request": replay_request,
                        "minimal_request": minimized.get("request"),
                        "removed_fields": replay_info["removed_fields"],
                        "attempts": replay_info["minimization_attempts"],
                        "match_mode": minimized.get("match_mode")})
                except Exception:
                    pass
            try:
                self.store.append("finding.replayed", {
                    "run_id": self.run_id,
                    "finding_id": finding.get("id"),
                    "request": replay_request,
                    "expected_sha256": expected,
                    "actual_sha256": actual,
                    "matched": matched,
                    "match_mode": outcome.get("match_mode", ""),
                    "error": outcome.get("error")})
            except Exception:
                pass
            if outcome.get("error"):
                reasons.append(f"replay failed: {outcome.get('error')}")
            elif not matched:
                reasons.append("replay evidence hash mismatch")
        return reasons, replay_verified, replay_info

    def _payload(self, finding: dict[str, Any],
                 intent_traces: dict[str, list[dict[str, Any]]] | None) -> dict[str, Any]:
        sha = str(finding.get("evidence_sha256") or "")
        excerpt = ""
        if sha and self.store is not None:
            blob = self.store.get_evidence(sha)
            if blob is not None:
                excerpt = blob.decode("utf-8", errors="replace")[:self.max_evidence_chars]
        intent_id = finding.get("intent_id")
        trace = []
        if intent_traces and intent_id:
            trace = list(intent_traces.get(str(intent_id), []))[:20]
        return {
            "finding_id": finding.get("id"),
            "title": finding.get("title", ""),
            "severity": finding.get("severity", ""),
            "description": finding.get("description", ""),
            "evidence": finding.get("evidence", ""),
            "verification_method": finding.get("verification_method", ""),
            "evidence_sha256": sha,
            "evidence_quote": finding.get("evidence_quote", ""),
            "caller_privilege": finding.get("caller_privilege", ""),
            "upstream_verified": finding.get("upstream_verified"),
            "stubbed_components": list(finding.get("stubbed_components") or []),
            "negative_control_sha256": finding.get("negative_control_sha256", ""),
            "replay_request": finding.get("replay_request"),
            "replay_verified": finding.get("replay_verified"),
            "proof_level": proof_level_for_finding(finding, self.store),
            "intent_id": intent_id,
            "evidence_excerpt": excerpt,
            "trace": trace,
        }

    def _record_failure(self, finding_ids: list[str], error: str,
                        model: str) -> None:
        try:
            self.store.append("finding.review_failed", {
                "run_id": self.run_id, "finding_ids": list(finding_ids),
                "error": error[:1000], "reviewer_model": model})
        except Exception:
            pass

    def review_findings(self, findings: list[dict[str, Any]], *,
                        intent_traces: dict[str, list[dict[str, Any]]] | None = None,
                        force: bool = False) -> list[dict[str, Any]]:
        """Review confirmed findings in bounded batches; record events."""
        candidates = [f for f in findings
                      if isinstance(f, dict) and f.get("id")
                      and f.get("status") == "confirmed"]
        if not candidates:
            return []
        reviewed = set() if force else self._already_reviewed()
        candidates = [f for f in candidates if str(f["id"]) not in reviewed]
        unbound = [f for f in candidates if not self._bound(f)]
        if unbound:
            candidates = [f for f in candidates if self._bound(f)]
            try:
                self.store.append("finding.review_skipped", {
                    "run_id": self.run_id,
                    "finding_ids": [str(f["id"]) for f in unbound],
                    "reason": "unbound_evidence",
                    "reviewer_model": getattr(self.provider, "model", "")})
            except Exception:
                pass
        decisions: list[dict[str, Any]] = []
        # A finding whose evidence blob or verbatim quote is missing cannot be
        # confirmed: skipping it left it "confirmed" forever. Hold it with a
        # deterministic verdict instead of dropping it on the floor.
        for finding in unbound:
            decision = {
                "run_id": self.run_id,
                "finding_id": str(finding["id"]),
                "title": str(finding.get("title") or ""),
                "verdict": "downgrade_held",
                "reasons": [
                    "unbound evidence: evidence blob or verbatim quote is "
                    "missing from the store"],
                "missing_evidence": ["evidence_sha256", "evidence_quote"],
                "confidence": 1.0,
                "reviewer_model": "deterministic",
                "proof_level": 2,
                "deterministic": True,
            }
            decisions.append(decision)
            try:
                self.store.append("finding.reviewed", decision)
            except Exception:
                pass
        if not candidates:
            return decisions
        replay_verified_by_id: dict[str, bool] = {}
        replay_info_by_id: dict[str, dict[str, Any]] = {}
        llm_candidates: list[dict[str, Any]] = []
        for finding in candidates:
            reasons, replay_verified, replay_info = self._precheck(finding)
            fid = str(finding["id"])
            if replay_verified is not None:
                replay_verified_by_id[fid] = replay_verified
            if replay_info:
                replay_info_by_id[fid] = replay_info
            if not reasons:
                llm_candidates.append(finding)
                continue
            decision = {
                "run_id": self.run_id,
                "finding_id": fid,
                "title": str(finding.get("title") or ""),
                "verdict": "downgrade_held",
                "reasons": reasons,
                "missing_evidence": [],
                "confidence": 1.0,
                "reviewer_model": "deterministic",
                "proof_level": 2,
                "deterministic": True,
            }
            if replay_verified is not None:
                decision["replay_verified"] = replay_verified
            if replay_info:
                decision["replay"] = replay_info
            decisions.append(decision)
            try:
                self.store.append("finding.reviewed", decision)
            except Exception:
                pass
        candidates = llm_candidates
        if not candidates:
            return decisions
        calls = 0
        model_name = getattr(self.provider, "model", "")
        for offset in range(0, len(candidates), self.batch_size):
            batch = candidates[offset:offset + self.batch_size]
            if calls >= self.max_calls:
                try:
                    self.store.append("finding.review_skipped", {
                        "run_id": self.run_id,
                        "finding_ids": [str(f["id"]) for f in batch],
                        "reason": "max_reviewer_calls",
                        "reviewer_model": model_name})
                except Exception:
                    pass
                continue
            payload = {
                "findings": [self._payload(f, intent_traces) for f in batch],
            }
            messages = [
                {"role": "system", "content": REVIEWER_SYSTEM},
                {"role": "user", "content": json.dumps(payload, default=str)},
            ]
            try:
                if self.reserve_llm is not None:
                    self.reserve_llm()
                response = self.provider.chat(messages, None)
                calls += 1
            except Exception as exc:
                self._record_failure([str(f["id"]) for f in batch],
                                     f"{type(exc).__name__}: {exc}", model_name)
                break
            if self.on_call is not None:
                try:
                    self.on_call(response, messages)
                except Exception:
                    pass
            model = getattr(response, "model", "") or model_name
            parsed = _parse_json_object(getattr(response, "content", ""))
            if parsed is None or not isinstance(parsed.get("reviews"), list):
                self._record_failure([str(f["id"]) for f in batch],
                                     "reviewer response was not a JSON reviews object",
                                     model)
                continue
            by_id: dict[str, dict[str, Any]] = {}
            for item in parsed["reviews"]:
                if isinstance(item, dict) and item.get("finding_id"):
                    by_id[str(item["finding_id"])] = item
            missing: list[str] = []
            for finding in batch:
                fid = str(finding["id"])
                item = by_id.get(fid)
                if item is None:
                    missing.append(fid)
                    continue
                verdict = str(item.get("verdict") or "").strip().lower()
                if verdict not in REVIEW_VERDICTS:
                    missing.append(fid)
                    continue
                reasons = [str(r) for r in (item.get("reasons") or []) if str(r).strip()]
                missing_evidence = [str(r) for r in
                                    (item.get("missing_evidence") or [])
                                    if str(r).strip()]
                if verdict != "uphold" and not reasons:
                    reasons = [f"reviewer verdict {verdict} without stated reason"]
                try:
                    confidence = float(item.get("confidence") or 0.0)
                except (TypeError, ValueError):
                    confidence = 0.0
                if not math.isfinite(confidence):
                    confidence = 0.0
                confidence = max(0.0, min(1.0, confidence))
                decision = {
                    "run_id": self.run_id,
                    "finding_id": fid,
                    "title": str(finding.get("title") or ""),
                    "verdict": verdict,
                    "reasons": reasons,
                    "missing_evidence": missing_evidence,
                    "confidence": confidence,
                    "reviewer_model": model,
                    "proof_level": 4 if verdict == "uphold" else 2,
                }
                if fid in replay_verified_by_id:
                    decision["replay_verified"] = replay_verified_by_id[fid]
                if fid in replay_info_by_id:
                    decision["replay"] = replay_info_by_id[fid]
                decisions.append(decision)
                try:
                    self.store.append("finding.reviewed", decision)
                except Exception:
                    pass
            if missing:
                self._record_failure(missing,
                                     "reviewer response omitted or invalid verdict",
                                     model)
        return decisions

    def apply_decisions(self, tools: Any, decisions: list[dict[str, Any]]) -> dict[str, int]:
        """Apply reviewer verdicts to a ToolExecutor's finding lists."""
        counts = {"uphold": 0, "downgrade_held": 0, "reject": 0}
        lock = getattr(tools, "_lock", None)
        if lock is None:
            from threading import Lock
            lock = Lock()
        with lock:
            for decision in decisions:
                fid = str(decision.get("finding_id") or "")
                verdict = str(decision.get("verdict") or "")
                if verdict not in counts:
                    continue
                existing = next((f for f in tools.findings
                                 if str(f.get("id")) == fid), None)
                if existing is None:
                    continue
                existing["reviewer_verdict"] = verdict
                existing["reviewer_reasons"] = list(decision.get("reasons") or [])
                existing["reviewer_missing_evidence"] = list(
                    decision.get("missing_evidence") or [])
                existing["reviewer_confidence"] = decision.get("confidence")
                existing["reviewer_model"] = decision.get("reviewer_model", "")
                existing["reviewer_deterministic"] = bool(
                    decision.get("deterministic"))
                if "replay_verified" in decision:
                    existing["replay_verified"] = decision["replay_verified"]
                replay_info = decision.get("replay")
                if isinstance(replay_info, dict):
                    if replay_info.get("minimal_request"):
                        existing["minimal_request"] = replay_info["minimal_request"]
                    existing["replay_removed_fields"] = list(
                        replay_info.get("removed_fields") or [])
                    existing["replay_match_mode"] = replay_info.get("match_mode", "")
                counts[verdict] += 1
                if verdict in {"downgrade_held", "reject"}:
                    tools.findings.remove(existing)
                    existing["status"] = "held"
                    reason_text = "; ".join(existing["reviewer_reasons"]) \
                        or "reviewer did not uphold the finding"
                    existing["held_reason"] = f"reviewer {verdict}: {reason_text}"
                    tools.held_findings.append(existing)
        return counts

    def review_and_apply(self, tools: Any, findings: list[dict[str, Any]] | None = None,
                         *, intent_traces: dict[str, list[dict[str, Any]]] | None = None,
                         force: bool = False) -> dict[str, Any]:
        decisions = self.review_findings(
            list(findings if findings is not None else tools.findings),
            intent_traces=intent_traces, force=force)
        counts = self.apply_decisions(tools, decisions)
        return {"decisions": decisions, "counts": counts}


def collect_intent_traces(store: Any, run_id: str = "", *,
                          max_items: int = 20) -> dict[str, list[dict[str, Any]]]:
    """Collect bounded tool-call references per intent for the reviewer payload."""
    traces: dict[str, list[dict[str, Any]]] = {}
    try:
        events = store.list_events(limit=1_000_000)
    except Exception:
        return traces
    for event in events:
        if event.event_type != "hunt.tool_call":
            continue
        payload = event.payload or {}
        if run_id and payload.get("run_id") not in (None, "", run_id):
            continue
        intent_id = payload.get("intent_id")
        if not intent_id:
            continue
        items = traces.setdefault(str(intent_id), [])
        if len(items) >= max_items:
            continue
        args = payload.get("arguments")
        if isinstance(args, dict):
            args = {key: str(value)[:200] for key, value in list(args.items())[:12]}
        items.append({
            "seq": event.seq,
            "tool": payload.get("tool", ""),
            "arguments": args,
            "role": payload.get("role", ""),
        })
    return traces
