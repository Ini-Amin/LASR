"""Correlation-aware passive TTDA honeypot / tarpit quarantine engine.

Pure Python standard library offline correlator over persisted EventStore
events. Never sends additional requests to suspected decoys: instead, it
correlates passive deception signals (TTDA guard warnings/blocks, honeyguard
trap hits, deception banner markers, uniform-body wildcard responses across
many distinct paths, and synthetic tarpit latency patterns) per host so
``sitemap`` and ``add_intents_batch`` automatically avoid wasting budget on
quarantined hosts.
"""
from __future__ import annotations

import json
import urllib.parse
from typing import Any, Mapping

from .store import EventStore

QUARANTINE_THRESHOLD = 60
_DECEPTION_HEADER_MARKERS = (
    "x-honeypot", "x-tarpit", "x-canary", "x-decoy",
)
_DECEPTION_VALUE_MARKERS = (
    "opencanary", "canarytoken", "cowrie", "glastopf", "dionaea", "honeypot",
)


def _norm_host(raw: str) -> str:
    text = str(raw or "").strip()
    if not text:
        return ""
    if "://" in text:
        parsed = urllib.parse.urlsplit(text)
        return (parsed.hostname or "").lower().rstrip(".")
    return text.split("/", 1)[0].split(":", 1)[0].lower().rstrip(".")


def evaluate_run_quarantine(
    store: EventStore,
    run_id: str,
) -> dict[str, Any]:
    """Correlate passive deception signals across a run's EventStore events."""
    events = store.list_events(limit=1_000_000)
    host_scores: dict[str, int] = {}
    host_reasons: dict[str, list[str]] = {}
    host_signals: dict[str, list[dict[str, Any]]] = {}
    manual_override: dict[str, bool] = {}

    # Per-host passive correlation trackers for wildcard / tarpit detection
    body_paths_by_host: dict[str, dict[str, set[str]]] = {}
    slow_paths_by_host: dict[str, set[str]] = {}
    seen_obs_shas: set[str] = set()

    def _add_signal(
        host: str, points: int, reason: str, signal_kind: str,
        detail: str = "",
    ) -> None:
        h = _norm_host(host)
        if not h:
            return
        host_scores[h] = min(100, host_scores.get(h, 0) + points)
        reasons = host_reasons.setdefault(h, [])
        if reason not in reasons:
            reasons.append(reason)
        sigs = host_signals.setdefault(h, [])
        if len(sigs) < 25:
            sigs.append({
                "kind": signal_kind,
                "points": points,
                "reason": reason,
                "detail": detail[:200],
            })

    for ev in events:
        p = ev.payload or {}
        if p.get("run_id") != run_id:
            continue
        etype = ev.event_type

        if etype == "harness.host_quarantined":
            h = _norm_host(str(p.get("host") or ""))
            if h:
                manual_override[h] = True
                _add_signal(
                    h, 100,
                    str(p.get("reason") or "explicit_operator_quarantine"),
                    "manual_quarantine",
                )
        elif etype == "harness.host_unquarantined":
            h = _norm_host(str(p.get("host") or ""))
            if h:
                manual_override[h] = False

        elif etype.startswith("ttda."):
            h = _norm_host(str(p.get("host") or p.get("url") or ""))
            action = str(p.get("action") or p.get("decision") or "").lower()
            score = p.get("score")
            if action in ("block", "quarantine", "deny") or etype in ("ttda.blocked", "ttda.quarantined"):
                _add_signal(
                    h, 65,
                    f"ttda_guard_block:{p.get('reason') or action}",
                    "ttda_block",
                    str(p.get("reason") or ""),
                )
            elif etype in ("ttda.warning", "ttda.fingerprint") or (
                isinstance(score, (int, float)) and float(score) >= 0.5
            ):
                _add_signal(
                    h, 35,
                    f"ttda_deception_signal:{p.get('reason') or etype}",
                    "ttda_warning",
                    str(p.get("reason") or ""),
                )

        elif etype.startswith("honeyguard."):
            h = _norm_host(str(p.get("host") or p.get("target") or "local-repo"))
            _add_signal(
                h, 70,
                f"honeyguard_trap:{p.get('kind') or 'trap_artifact'}",
                "honeyguard_trap",
                str(p.get("path") or ""),
            )

        elif etype == "harness.evidence_recorded" and p.get("tool") == "harness_http_observation":
            sha = str(p.get("sha256") or "")
            raw_url = str(p.get("url") or "")
            h = _norm_host(raw_url)
            if not h or not sha or sha in seen_obs_shas:
                continue
            seen_obs_shas.add(sha)
            raw = store.get_evidence(sha)
            if not raw:
                continue
            try:
                obs = json.loads(raw.decode("utf-8", errors="replace"))
            except Exception:
                continue
            if not isinstance(obs, dict):
                continue
            status = int(obs.get("status") or 0)
            elapsed_ms = float(obs.get("elapsed_ms") or 0.0)
            resp_hdrs = obs.get("response_headers") or {}
            low_hdrs = {
                str(k).lower(): str(v).lower()
                for k, v in (resp_hdrs.items() if isinstance(resp_hdrs, Mapping) else ())
            }
            for marker in _DECEPTION_HEADER_MARKERS:
                if marker in low_hdrs:
                    _add_signal(
                        h, 75, f"deception_header:{marker}",
                        "deception_header", f"{marker}={low_hdrs[marker][:80]}",
                    )
            hdr_blob = " ".join(low_hdrs.values())
            for val_marker in _DECEPTION_VALUE_MARKERS:
                if val_marker in hdr_blob:
                    _add_signal(
                        h, 75, f"deception_banner:{val_marker}",
                        "deception_banner", val_marker,
                    )

            path = urllib.parse.urlsplit(raw_url).path or "/"
            bsha = str(obs.get("body_sha256") or "")
            if status == 200 and bsha and int(obs.get("body_byte_length") or 0) > 0:
                body_paths_by_host.setdefault(h, {}).setdefault(bsha, set()).add(path)
            if elapsed_ms >= 5000.0:
                slow_paths_by_host.setdefault(h, set()).add(path)

    # Correlate multi-path identical soft-200 / tarpit latency patterns
    for h, by_body in body_paths_by_host.items():
        max_same_paths = max((len(paths) for paths in by_body.values()), default=0)
        if max_same_paths >= 6:
            _add_signal(
                h, 40,
                f"correlated_wildcard_200 ({max_same_paths} distinct paths share identical 200 body)",
                "wildcard_200_correlation",
            )
    for h, slow_paths in slow_paths_by_host.items():
        if len(slow_paths) >= 3:
            _add_signal(
                h, 35,
                f"correlated_tarpit_latency ({len(slow_paths)} distinct paths >= 5000ms)",
                "tarpit_latency_correlation",
            )

    all_hosts = sorted(set(host_scores) | set(manual_override))
    assessments: dict[str, dict[str, Any]] = {}
    quarantined_hosts: list[str] = []
    for h in all_hosts:
        score = host_scores.get(h, 0)
        is_q = manual_override[h] if h in manual_override else (score >= QUARANTINE_THRESHOLD)
        if is_q:
            quarantined_hosts.append(h)
        assessments[h] = {
            "host": h,
            "score": score,
            "quarantined": is_q,
            "reasons": host_reasons.get(h, []),
            "signals": host_signals.get(h, []),
        }

    return {
        "run_id": run_id,
        "threshold": QUARANTINE_THRESHOLD,
        "quarantined_hosts": quarantined_hosts,
        "quarantined_count": len(quarantined_hosts),
        "host_assessments": assessments,
    }


def is_host_quarantined(
    quarantine_report: Mapping[str, Any], host: str,
) -> tuple[bool, list[str]]:
    """Return ``(quarantined, reasons)`` for ``host`` from an evaluated report."""
    h = _norm_host(host)
    if not h:
        return False, []
    assessments = quarantine_report.get("host_assessments") or {}
    entry = assessments.get(h) if isinstance(assessments, Mapping) else None
    if not isinstance(entry, Mapping):
        return False, []
    return bool(entry.get("quarantined", False)), list(entry.get("reasons") or ())
