"""Explicit 5-stage core hunt flow: recon -> hunt -> verify -> judge -> draft_report.

Unifies the core execution lifecycle across TeamEngine and HuntEngine with
deterministic stage transitions, event-store telemetry, deterministic replay
verification (even when the LLM judge is disabled), and secret-redacted draft
report output.
"""
from __future__ import annotations

import json
import os
import tempfile
import time
from pathlib import Path
from typing import Any, Callable

from .active_verifier import minimize_request, removable_fields, verify_replay
from .credential_broker import (
    CredentialBroker,
    OperatorVault,
    build_identity_jar_from_dict,
)
from .delivery import build_report_draft, render_report_draft
from .finding_policy import validate_finding_controls
from .identities import IdentityJar
from .imap_client import ReadOnlyImapClient
from .redaction import finalize_report_draft

FLOW_STAGES: tuple[str, ...] = (
    "recon",
    "hunt",
    "verify",
    "judge",
    "draft_report",
)


def resolve_runtime_broker_and_identities(
    config: Any,
    workspace: Path,
) -> tuple[dict[str, str], Any, Any, Any, bool]:
    """Resolve (extra_headers, credential_broker, imap_client, identities, owns_broker).

    Never leaks raw secrets into prompts/configs. If ``config.credential_broker``
    was injected directly, returns ``owns_broker=False`` so caller does not close it.
    """
    extra_headers: dict[str, str] = dict(getattr(config, "extra_headers", None) or {})
    broker = getattr(config, "credential_broker", None)
    imap_client = getattr(config, "imap_client", None)
    owns_broker = False

    program_slug = str(getattr(config, "program_slug", "") or "").strip()
    cred_names = list(getattr(config, "credential_names", None) or [])
    mailbox_name = str(getattr(config, "mailbox_name", "") or "").strip()
    vault_path = getattr(config, "vault_path", None)
    secret_header_names = tuple(getattr(config, "secret_header_names", None) or ())

    vault: OperatorVault | None = None
    if broker is None and (
        program_slug or cred_names or mailbox_name or vault_path or extra_headers
    ):
        if program_slug or cred_names or mailbox_name or vault_path:
            vault = OperatorVault(vault_path)
            broker = CredentialBroker.from_vault(
                vault,
                program_slug=program_slug,
                credential_names=cred_names,
                mailbox_name=mailbox_name,
                extra_headers=extra_headers,
                secret_header_names=secret_header_names,
            )
            owns_broker = True
        elif extra_headers:
            from .credential_broker import HeaderEntry, is_secret_header_name
            secret_set = {n.strip().lower() for n in secret_header_names if n.strip()}
            entries = [
                HeaderEntry(
                    k, v,
                    secret=(k.strip().lower() in secret_set or is_secret_header_name(k)),
                )
                for k, v in extra_headers.items()
                if str(k).strip() and str(v).strip()
            ]
            if entries:
                broker = CredentialBroker(headers=entries)
                owns_broker = True

    if broker is not None:
        merged_headers = dict(broker.headers_for_http())
        merged_headers.update(extra_headers)
        extra_headers = merged_headers
        if imap_client is None and broker.mailbox is not None:
            imap_client = ReadOnlyImapClient(broker.mailbox)

    identities = None
    identities_path = getattr(config, "identities_path", None)
    if identities_path:
        identities = IdentityJar.load(
            identities_path, jar_path=workspace / "identity_jars.json",
        )
    elif vault is not None and program_slug:
        prog = vault.get_program(program_slug)
        if prog is not None:
            if prog.identities_path:
                identities = IdentityJar.load(
                    prog.identities_path, jar_path=workspace / "identity_jars.json",
                )
            elif prog.identities:
                identities = build_identity_jar_from_dict(
                    prog.identities, jar_path=workspace / "identity_jars.json",
                )

    return extra_headers, broker, imap_client, identities, owns_broker


def _write_mode_600(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(text)
        os.replace(tmp_name, path)
        os.chmod(path, 0o600)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


class HuntStageTracker:
    """Ordered lifecycle tracker for the 5 core hunt stages."""

    def __init__(self, run_id: str, emit: Callable[[str, dict[str, Any]], Any]):
        self.run_id = run_id
        self._emit = emit
        self._started: dict[str, float] = {}
        self._stages: dict[str, dict[str, Any]] = {
            stage: {
                "stage": stage,
                "status": "pending",
                "elapsed_seconds": 0.0,
                "details": {},
            }
            for stage in FLOW_STAGES
        }

    def start(self, stage: str, details: dict[str, Any] | None = None) -> None:
        self._started[stage] = time.monotonic()
        info = dict(details or {})
        self._stages[stage] = {
            "stage": stage,
            "status": "running",
            "elapsed_seconds": 0.0,
            "details": info,
        }
        self._emit("flow.stage.started", {
            "run_id": self.run_id,
            "stage": stage,
            "details": info,
        })

    def complete(
        self,
        stage: str,
        *,
        status: str = "completed",
        details: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        started = self._started.get(stage)
        elapsed = round(time.monotonic() - started, 4) if started is not None else 0.0
        merged = {
            **dict(self._stages.get(stage, {}).get("details") or {}),
            **dict(details or {}),
        }
        record = {
            "stage": stage,
            "status": status,
            "elapsed_seconds": elapsed,
            "details": merged,
        }
        self._stages[stage] = record
        self._emit("flow.stage.completed", {
            "run_id": self.run_id,
            "stage": stage,
            "status": status,
            "elapsed_seconds": elapsed,
            "details": merged,
        })
        return record

    def snapshot(self) -> dict[str, Any]:
        return {
            "order": list(FLOW_STAGES),
            "stages": {stage: dict(self._stages[stage]) for stage in FLOW_STAGES},
        }


def run_recon_stage(
    tracker: HuntStageTracker,
    *,
    tools: Any,
    target: str | None,
    scope: list[str],
    identify: tuple[str, str],
    extra_headers: dict[str, str] | None = None,
    credential_broker: Any = None,
    imap_client: Any = None,
    program_name: str = "",
    auto_recon: bool = False,
    resumed: bool = False,
    blackboard: Any = None,
) -> dict[str, Any]:
    """Stage 1 (recon): record non-secret readiness and optional baseline recon."""
    header_names = sorted({
        identify[0],
        *(extra_headers or {}).keys(),
        *(credential_broker.headers_for_http().keys()
          if credential_broker is not None else ()),
    })
    broker_meta: dict[str, Any] = (
        credential_broker.agent_metadata()
        if credential_broker is not None
        else {
            "credentials": [],
            "headers": [{"name": name, "secret": False} for name in header_names],
            "mailbox": {
                "configured": imap_client is not None,
                "read_only": True,
            },
            "subagent_raw_access": False,
        }
    )
    cred_list = broker_meta.get("credentials")
    mailbox_meta = broker_meta.get("mailbox")
    start_details: dict[str, Any] = {
        "program_name": program_name,
        "target": target or "",
        "scope_count": len(scope),
        "header_names": header_names,
        "credentials_count": len(cred_list) if isinstance(cred_list, list) else 0,
        "imap_configured": bool(
            isinstance(mailbox_meta, dict) and mailbox_meta.get("configured")
        ),
        "auto_recon": bool(auto_recon and not resumed and target),
    }
    tracker.start("recon", start_details)

    surface_summary: dict[str, Any] = {"bootstrapped": False}
    if auto_recon and not resumed and target:
        try:
            recon_out = tools.execute(
                "recon_surface",
                {"url": target},
                {"role": "recon", "intent_id": "flow:recon"},
            )
            if isinstance(recon_out, dict) and not recon_out.get("error"):
                counts = dict(recon_out.get("counts") or {})
                endpoints = list(recon_out.get("endpoints") or [])
                hosts = list(recon_out.get("hosts") or [])
                surface_summary = {
                    "bootstrapped": True,
                    "counts": counts,
                    "hosts": hosts[:20],
                    "endpoints": endpoints[:40],
                }
                if blackboard is not None and (endpoints or hosts):
                    try:
                        blackboard.add_fact(
                            f"Initial recon bootstrap on {target}: "
                            f"{len(hosts)} host(s), {len(endpoints)} endpoint(s).",
                            source="tool_output",
                            role="recon",
                            confidence="observed",
                        )
                    except Exception:
                        pass
            else:
                surface_summary = {
                    "bootstrapped": False,
                    "error": str((recon_out or {}).get("error") or "recon_failed"),
                }
        except Exception as exc:
            surface_summary = {
                "bootstrapped": False,
                "error": f"{type(exc).__name__}: {exc}",
            }

    return tracker.complete("recon", status="completed", details={
        **start_details,
        "surface": surface_summary,
    })


def run_verify_stage(
    tracker: HuntStageTracker,
    *,
    tools: Any,
    store: Any,
    run_id: str,
    emit: Callable[[str, dict[str, Any]], Any],
    minimize_replays: bool = True,
    max_minimization_attempts: int = 2,
    skip_replay: bool = False,
) -> dict[str, Any]:
    """Stage 3 (verify): deterministic evidence, control, and replay verification."""
    candidates = list(getattr(tools, "findings", []) or [])
    tracker.start("verify", {"candidates": len(candidates)})
    if not candidates:
        return tracker.complete("verify", status="skipped", details={
            "candidates": 0, "verified": 0, "downgraded": 0, "replayed": 0,
        })

    verified_count = 0
    downgraded_count = 0
    replayed_count = 0
    minimized_count = 0
    kept: list[dict[str, Any]] = []

    for finding in candidates:
        reasons = validate_finding_controls(finding, store)
        sha = str(finding.get("evidence_sha256") or "")
        quote = str(finding.get("evidence_quote") or "")
        if not sha or not quote:
            reasons.append("missing evidence_sha256 or evidence_quote")
        elif store is not None:
            blob = store.get_evidence(sha)
            if blob is None:
                reasons.append("evidence blob missing from store")
            elif quote not in blob.decode("utf-8", errors="replace"):
                reasons.append("evidence_quote not found verbatim in evidence blob")

        replay_request = finding.get("replay_request")
        replay_verified = finding.get("replay_verified")
        if (not reasons and not skip_replay
                and isinstance(replay_request, dict) and replay_request
                and replay_verified is None):
            context = {
                "role": "verifier",
                "intent_id": finding.get("intent_id"),
            }
            outcome = verify_replay(
                tools,
                replay_request,
                expected_sha256=sha,
                expected_quote=quote,
                context=context,
            )
            replayed_count += 1
            matched = bool(outcome.get("matched"))
            replay_verified = matched
            finding["replay_verified"] = matched
            minimal_req = None
            removed_fields: list[str] = []
            min_attempts = 0
            if (matched and minimize_replays and tools is not None
                    and removable_fields(replay_request)):
                minimized = minimize_request(
                    tools,
                    replay_request,
                    expected_sha256=sha,
                    expected_quote=quote,
                    max_removals=max_minimization_attempts,
                    context=context,
                )
                minimal_req = minimized.get("request")
                removed_fields = list(minimized.get("removed") or [])
                min_attempts = int(minimized.get("attempts") or 0)
                if removed_fields and isinstance(minimal_req, dict):
                    finding["minimized_replay_request"] = minimal_req
                    minimized_count += 1
                    emit("finding.minimized", {
                        "run_id": run_id,
                        "finding_id": finding.get("id"),
                        "original_request": replay_request,
                        "minimal_request": minimal_req,
                        "removed_fields": removed_fields,
                        "attempts": min_attempts,
                        "match_mode": minimized.get("match_mode"),
                    })
            emit("finding.replayed", {
                "run_id": run_id,
                "finding_id": finding.get("id"),
                "matched": matched,
                "match_mode": outcome.get("match_mode", ""),
                "status": outcome.get("status"),
                "expected_sha256": sha,
                "actual_sha256": outcome.get("evidence_sha256", ""),
                "error": outcome.get("error", ""),
                "removed_fields": removed_fields,
                "minimization_attempts": min_attempts,
            })
            if not matched:
                reasons.append(
                    "replay verification failed: "
                    f"{outcome.get('error') or outcome.get('match_mode') or 'mismatch'}"
                )

        if reasons:
            downgraded_count += 1
            finding["status"] = "held"
            finding["verified"] = False
            finding["held_reason"] = "; ".join(reasons)
            tools.held_findings.append(finding)
            emit("finding.verified", {
                "run_id": run_id,
                "finding_id": finding.get("id"),
                "verified": False,
                "reasons": reasons,
                "replay_verified": replay_verified,
            })
        else:
            verified_count += 1
            kept.append(finding)
            event = emit("finding.verified", {
                "run_id": run_id,
                "finding_id": finding.get("id"),
                "verified": True,
                "replay_verified": replay_verified,
            })
            if event is not None and getattr(event, "event_id", None):
                finding.setdefault("proof_event_id", event.event_id)

    tools.findings = kept
    return tracker.complete("verify", status="completed", details={
        "candidates": len(candidates),
        "verified": verified_count,
        "downgraded": downgraded_count,
        "replayed": replayed_count,
        "minimized": minimized_count,
    })


def _write_draft_artifacts(
    delivery: dict[str, Any],
    *,
    workspace: Path,
    credential_broker: Any = None,
    disk_pressure: bool = False,
) -> tuple[dict[str, Any], bool, str, Path, Path, Any]:
    """Build, redact, and write report-draft artifacts. Returns metadata."""
    raw_draft = build_report_draft(delivery)
    finalized = finalize_report_draft(raw_draft)
    content = dict(finalized.content) if isinstance(finalized.content, dict) else {}
    if credential_broker is not None:
        content = credential_broker.mask_value(content)
    content["redacted"] = True
    content["output_sha256"] = finalized.output_sha256
    content["redactions_applied"] = finalized.redactions_applied

    markdown = render_report_draft(content)
    markdown = markdown.replace(
        "# LASR Report Draft (UNREDACTED)",
        "# LASR Report Draft (REDACTED)",
        1,
    )
    if credential_broker is not None:
        markdown = credential_broker.mask_text(markdown)

    json_path = Path(workspace) / "report-draft.json"
    md_path = Path(workspace) / "report-draft.md"
    written = False
    write_error = ""
    if not disk_pressure:
        try:
            _write_mode_600(json_path, json.dumps(content, indent=2, sort_keys=True) + "\n")
            _write_mode_600(md_path, markdown)
            written = True
        except OSError as exc:
            write_error = f"{type(exc).__name__}: {exc}"
    info: dict[str, Any] = {
        "written": written,
        "redacted": True,
        "redactions_applied": finalized.redactions_applied,
        "output_sha256": finalized.output_sha256,
        "verified_findings": len(content.get("findings") or []),
        "excluded_unverified": int(content.get("excluded_unverified") or 0),
        "held_findings": int(content.get("held_findings") or 0),
        "json_path": str(json_path) if written else "",
        "markdown_path": str(md_path) if written else "",
        **({"error": write_error} if write_error else {}),
    }
    return info, written, write_error, json_path, md_path, finalized


def refresh_draft_report(
    *,
    workspace: Path,
    run_id: str,
    goal: str = "",
    target: str = "",
    status: str = "running",
    summary: str = "",
    findings: list[dict[str, Any]] | None = None,
    held_findings: list[dict[str, Any]] | None = None,
    limitations: list[str] | None = None,
    next_steps: list[str] | None = None,
    credential_broker: Any = None,
    disk_pressure: bool = False,
) -> dict[str, Any]:
    """Incrementally refresh report-draft.md/json during a live run."""
    delivery = {
        "run_id": run_id,
        "goal": goal,
        "target": target,
        "status": status,
        "summary": summary,
        "findings": list(findings or []),
        "held_findings": list(held_findings or []),
        "limitations": list(limitations or []),
        "next_steps": list(next_steps or []),
    }
    info, _written, _error, _json, _md, _finalized = _write_draft_artifacts(
        delivery,
        workspace=workspace,
        credential_broker=credential_broker,
        disk_pressure=disk_pressure,
    )
    info["live"] = True
    info["run_id"] = run_id
    return info


def run_draft_report_stage(
    tracker: HuntStageTracker,
    *,
    delivery: dict[str, Any],
    workspace: Path,
    run_id: str,
    emit: Callable[[str, dict[str, Any]], Any],
    credential_broker: Any = None,
    disk_pressure: bool = False,
) -> dict[str, Any]:
    """Stage 5 (draft_report): build & write redacted draft report artifacts."""
    tracker.start("draft_report", {"run_id": run_id})
    info, written, _write_error, _json, _md, _finalized = _write_draft_artifacts(
        delivery,
        workspace=workspace,
        credential_broker=credential_broker,
        disk_pressure=disk_pressure,
    )
    emit("hunt.draft_report", {"run_id": run_id, **info})
    return tracker.complete(
        "draft_report",
        status=("completed" if written or disk_pressure else "degraded"),
        details=info,
    )
