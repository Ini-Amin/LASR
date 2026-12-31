"""Triager-ready reproducible PoC & submission packager.

Transforms verified LASR EventStore findings and HTTP observations into:
- Sanitized dual-actor ``curl`` reproduction commands parameterized with
  environment variables (``$ACTOR_A_TOKEN``, ``$ACTOR_B_TOKEN``) so triagers
  can run them immediately without exposing operator secrets.
- Self-contained Python stdlib replay verification scripts.
- Side-by-side normalized differential summaries (from ``differential_oracle``).
- Automated pre-submission triage gate & CVSS 3.1 validation (from ``triage_gate``).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import shlex
from pathlib import Path
from typing import Any, Mapping, Sequence

from .differential_oracle import _load_observation_from_store, compare_responses
from .secret_hygiene import redact_value
from .store import EventStore
from .taxonomy import classify_finding
from .triage_gate import (
    check_cvss_consistency,
    evaluate_finding_triage,
    parse_and_score_cvss31,
)

_AUTH_HEADER_ENV_SUFFIX = {
    "authorization": "AUTH_HEADER",
    "cookie": "COOKIE",
    "x-api-key": "API_KEY",
    "x-auth-token": "AUTH_TOKEN",
    "x-csrf-token": "CSRF_TOKEN",
}
SUPPORTED_PLATFORMS = ("generic", "hackerone", "bugcrowd", "intigriti")


def _env_var_name(actor_prefix: str, header_name: str) -> str:
    clean_actor = "".join(
        ch if ch.isalnum() else "_" for ch in str(actor_prefix or "ACTOR").upper()
    ).strip("_") or "ACTOR"
    suffix = _AUTH_HEADER_ENV_SUFFIX.get(header_name.lower(), "SECRET_HEADER")
    return f"{clean_actor}_{suffix}"


def generate_sanitized_curl(
    obs: Mapping[str, Any],
    *,
    actor_prefix: str = "ACTOR_A",
) -> tuple[str, list[str]]:
    """Render a runnable, zero-secret ``curl`` command for an observation."""
    method = str(obs.get("method") or "GET").upper()
    url = str(obs.get("request_url") or obs.get("final_url") or "https://target.invalid/")
    req_headers = obs.get("request_headers") or {}
    env_vars: list[str] = []

    parts = ["curl", "-i", "-sS", "-X", shlex.quote(method)]
    if isinstance(req_headers, Mapping):
        for name, value in sorted(req_headers.items()):
            lower = str(name).lower()
            if lower in {"host", "content-length", "connection"}:
                continue
            val_str = str(value)
            if val_str == "[REDACTED]" or lower in _AUTH_HEADER_ENV_SUFFIX:
                env_name = _env_var_name(actor_prefix, str(name))
                env_vars.append(env_name)
                parts.extend(["-H", f'"{name}: ${env_name}"'])
            else:
                parts.extend(["-H", shlex.quote(f"{name}: {val_str}")])

    req_body = obs.get("request_body")
    if isinstance(req_body, Mapping) and req_body.get("preview"):
        preview = str(req_body["preview"])
        if not preview.startswith("<binary"):
            parts.extend(["--data-raw", shlex.quote(preview)])

    parts.append(shlex.quote(url))
    return " \\\n  ".join(parts), sorted(set(env_vars))


def generate_python_replay_script(
    steps: Sequence[tuple[str, Mapping[str, Any]]],
    *,
    title: str = "LASR Verification Replay",
) -> str:
    """Build a self-contained stdlib Python 3 replay script using env tokens."""
    lines = [
        "#!/usr/bin/env python3",
        f'"""Reproducible verification script: {title}',
        "",
        "Supply actor credentials via environment variables before running.",
        '"""',
        "import json",
        "import os",
        "import urllib.error",
        "import urllib.request",
        "",
        "def send(label, method, url, headers, body=None):",
        '    req = urllib.request.Request(url, data=(body.encode("utf-8") if body else None), headers=headers, method=method)',
        "    try:",
        "        with urllib.request.urlopen(req, timeout=15) as resp:",
        '            text = resp.read(65536).decode("utf-8", errors="replace")',
        '            print(f"[{label}] HTTP {resp.status} ({len(text)} chars)")',
        "            print(text[:400])",
        "            return resp.status, text",
        "    except urllib.error.HTTPError as exc:",
        '        text = exc.read(65536).decode("utf-8", errors="replace") if exc.fp else ""',
        '        print(f"[{label}] HTTP {exc.code} ({len(text)} chars)")',
        "        print(text[:400])",
        "        return exc.code, text",
        "",
        'if __name__ == "__main__":',
    ]
    for actor_prefix, obs in steps:
        method = str(obs.get("method") or "GET").upper()
        url = str(obs.get("request_url") or obs.get("final_url") or "https://target.invalid/")
        hdr_exprs: list[str] = []
        for name, value in sorted((obs.get("request_headers") or {}).items()):
            lower = str(name).lower()
            if lower in {"host", "content-length", "connection"}:
                continue
            if str(value) == "[REDACTED]" or lower in _AUTH_HEADER_ENV_SUFFIX:
                env_name = _env_var_name(actor_prefix, str(name))
                hdr_exprs.append(f'{json.dumps(str(name))}: os.environ.get({json.dumps(env_name)}, "")')
            else:
                hdr_exprs.append(f"{json.dumps(str(name))}: {json.dumps(str(value))}")
        req_body = obs.get("request_body")
        body_lit = "None"
        if isinstance(req_body, Mapping) and req_body.get("preview"):
            prev = str(req_body["preview"])
            if not prev.startswith("<binary"):
                body_lit = json.dumps(prev)
        lines.append(
            f"    send({json.dumps(actor_prefix)}, {json.dumps(method)}, "
            f"{json.dumps(url)}, {{{', '.join(hdr_exprs)}}}, {body_lit})"
        )
    return "\n".join(lines) + "\n"


def _collect_run_findings(store: EventStore, run_id: str) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    for ev in store.list_events(limit=1_000_000):
        p = ev.payload or {}
        if p.get("run_id") != run_id:
            continue
        if ev.event_type == "hunt.finding":
            f = dict(p)
            f.setdefault("finding_id", p.get("id") or "")
            f.setdefault("proof_level", p.get("computed_proof_level") or p.get("claimed_proof_level"))
            f.setdefault("proof_level_basis", p.get("upstream_verification_basis") or "")
            findings.append(f)
        elif ev.event_type == "harness.finding_recorded":
            f = dict(p.get("finding") or {})
            f.setdefault("finding_id", p.get("finding_id") or "")
            f.setdefault("intent_id", p.get("intent_id") or "")
            f.setdefault("evidence_sha256", p.get("evidence_sha256") or "")
            f.setdefault("negative_control_sha256", p.get("negative_control_sha256") or "")
            f.setdefault("proof_level", p.get("proof_level"))
            f.setdefault("proof_level_basis", p.get("proof_level_basis") or "")
            f.setdefault("status", "confirmed")
            findings.append(f)
        elif ev.event_type in {"finding.confirmed", "finding.recorded"}:
            f = dict(p)
            f.setdefault("status", "confirmed" if ev.event_type == "finding.confirmed" else "held")
            findings.append(f)
    return findings


def package_triager_submission(
    store: EventStore,
    run_id: str,
    *,
    finding_id: str | None = None,
    cvss_vector: str | None = None,
    include_python_poc: bool = True,
    platform: str = "generic",
) -> dict[str, Any]:
    """Assemble a triager-ready submission bundle for verified run findings."""
    norm_platform = str(platform or "generic").strip().lower()
    if norm_platform not in SUPPORTED_PLATFORMS:
        raise ValueError(
            f"unsupported platform {platform!r}; expected one of "
            + ", ".join(SUPPORTED_PLATFORMS)
        )
    all_findings = _collect_run_findings(store, run_id)
    if finding_id:
        selected = [
            f for f in all_findings
            if str(f.get("finding_id") or f.get("id") or "") == finding_id
        ]
    else:
        selected = all_findings

    packages: list[dict[str, Any]] = []
    header_label = {
        "generic": "LASR Triager-Ready Submission Package",
        "hackerone": "HackerOne Submission Draft (LASR Evidence-Verified)",
        "bugcrowd": "Bugcrowd Submission Draft (LASR Evidence-Verified)",
        "intigriti": "Intigriti Submission Draft (LASR Evidence-Verified)",
    }[norm_platform]
    md_sections: list[str] = [f"# {header_label} — `{run_id}`", ""]

    if not selected:
        md_sections.append("_No recorded findings matched the selection criteria._")
        return {
            "run_id": run_id,
            "platform": norm_platform,
            "finding_count": 0,
            "packages": [],
            "markdown": "\n".join(md_sections) + "\n",
        }

    for idx, finding in enumerate(selected, start=1):
        fid = str(finding.get("finding_id") or finding.get("id") or f"finding-{idx}")
        title = str(finding.get("title") or fid)
        severity = str(finding.get("severity") or "info").lower()
        ev_sha = str(finding.get("evidence_sha256") or finding.get("evidence_ref") or "").removeprefix("sha256:")
        neg_sha = str(finding.get("negative_control_sha256") or finding.get("negative_control_ref") or "").removeprefix("sha256:")

        triage_eval = evaluate_finding_triage(finding)
        taxonomy_info = finding.get("taxonomy") or classify_finding(finding)
        cwe_ids = list(finding.get("cwe_ids") or [
            item["id"] for item in (taxonomy_info.get("cwe") or ())
        ])
        owasp_ids = list(finding.get("owasp_ids") or [
            item["id"] for item in (taxonomy_info.get("owasp") or ())
        ])
        wstg_ids = list(finding.get("wstg_ids") or (taxonomy_info.get("wstg") or ()))
        vec = cvss_vector or str(finding.get("cvss_vector") or "")
        cvss_info: dict[str, Any] | None = None
        cvss_warnings: list[str] = []
        if vec:
            try:
                cvss_info = parse_and_score_cvss31(vec)
                cvss_warnings = check_cvss_consistency(vec, finding)
            except Exception as exc:
                cvss_warnings = [f"invalid CVSS vector: {exc}"]

        pos_obs: dict[str, Any] | None = None
        neg_obs: dict[str, Any] | None = None
        diff_summary: dict[str, Any] | None = None
        curl_steps: list[dict[str, Any]] = []
        replay_pairs: list[tuple[str, Mapping[str, Any]]] = []

        if ev_sha:
            try:
                pos_obs = _load_observation_from_store(store, run_id, ev_sha)
                actor_a = str(pos_obs.get("identity_label") or "ACTOR_A")
                cmd, env_vars = generate_sanitized_curl(pos_obs, actor_prefix=actor_a)
                curl_steps.append({
                    "role": "primary_observation",
                    "actor": actor_a,
                    "evidence_ref": f"sha256:{ev_sha}",
                    "status": pos_obs.get("status"),
                    "auth_fingerprints": pos_obs.get("auth_fingerprints") or {},
                    "required_env_vars": env_vars,
                    "curl": cmd,
                })
                replay_pairs.append((actor_a, pos_obs))
            except Exception:
                pos_obs = None

        if neg_sha and neg_sha != ev_sha:
            try:
                neg_obs = _load_observation_from_store(store, run_id, neg_sha)
                actor_b = str(neg_obs.get("identity_label") or "ACTOR_B")
                if pos_obs and actor_b == str(pos_obs.get("identity_label") or "ACTOR_A"):
                    actor_b = "NEGATIVE_CONTROL"
                cmd, env_vars = generate_sanitized_curl(neg_obs, actor_prefix=actor_b)
                curl_steps.append({
                    "role": "negative_control",
                    "actor": actor_b,
                    "evidence_ref": f"sha256:{neg_sha}",
                    "status": neg_obs.get("status"),
                    "auth_fingerprints": neg_obs.get("auth_fingerprints") or {},
                    "required_env_vars": env_vars,
                    "curl": cmd,
                })
                replay_pairs.append((actor_b, neg_obs))
            except Exception:
                neg_obs = None

        if pos_obs is not None and neg_obs is not None:
            diff_summary = compare_responses(
                pos_obs, neg_obs,
                baseline_label=str(pos_obs.get("identity_label") or "primary"),
                candidate_label=str(neg_obs.get("identity_label") or "negative_control"),
            )
            diff_summary.pop("_untrusted", None)

        py_poc = (
            generate_python_replay_script(replay_pairs, title=title)
            if (include_python_poc and replay_pairs) else None
        )

        pkg = redact_value({
            "finding_id": fid,
            "title": title,
            "severity": severity,
            "proof_level": finding.get("proof_level"),
            "proof_level_basis": finding.get("proof_level_basis"),
            "evidence_ref": f"sha256:{ev_sha}" if ev_sha else None,
            "negative_control_ref": f"sha256:{neg_sha}" if neg_sha else None,
            "triage_gate": triage_eval,
            "taxonomy": taxonomy_info,
            "cwe_ids": cwe_ids,
            "owasp_ids": owasp_ids,
            "wstg_ids": wstg_ids,
            "cvss": cvss_info,
            "cvss_warnings": cvss_warnings,
            "differential_summary": diff_summary,
            "curl_reproduction": curl_steps,
            "python_poc": py_poc,
        })
        packages.append(pkg)

        triage_verdict = str(
            triage_eval.get("verdict")
            or triage_eval.get("decision")
            or "unknown"
        )
        triage_score = (
            triage_eval.get("score")
            if triage_eval.get("score") is not None
            else triage_eval.get("readiness_score", 0)
        )
        md_sections.extend([
            f"## {idx}. [{severity.upper()}] {title} (`{fid}`)",
            "",
            f"- **Triage Gate:** `{triage_verdict}` (score={triage_score})",
            f"- **Proof Level:** `{finding.get('proof_level')}` "
            f"({finding.get('proof_level_basis') or 'verified'})",
        ])
        if triage_verdict != "pass" and triage_eval.get("reasons"):
            md_sections.append(
                "- **Triage Warnings:** "
                + "; ".join(str(r) for r in triage_eval["reasons"])
            )
        if cvss_info:
            md_sections.append(
                f"- **CVSS 3.1:** `{cvss_info['base_score']}` "
                f"({cvss_info['severity']}) — `{cvss_info['vector']}`"
            )
        if cwe_ids or owasp_ids or wstg_ids:
            tbits: list[str] = []
            if cwe_ids:
                tbits.append("CWE: " + ", ".join(f"`{c}`" for c in cwe_ids))
            if owasp_ids:
                tbits.append("OWASP: " + ", ".join(f"`{o}`" for o in owasp_ids))
            if wstg_ids:
                tbits.append("WSTG: " + ", ".join(f"`{w}`" for w in wstg_ids))
            md_sections.append("- **Taxonomy:** " + " | ".join(tbits))
        if finding.get("description"):
            md_sections.extend(["", "### Summary", "", str(redact_value(finding["description"]))])
        if norm_platform != "generic":
            default_impact = (
                f"Verified {severity} severity issue backed by LASR proof level "
                f"{finding.get('proof_level')} "
                f"({finding.get('proof_level_basis') or 'verified'})."
            )
            if diff_summary:
                default_impact += (
                    f" Differential check: `{diff_summary.get('classification')}` "
                    f"(status pair `{diff_summary.get('status_pair')}`, "
                    f"distinct auth fingerprints: "
                    f"`{diff_summary.get('distinct_auth_fingerprints')}`)."
                )
            md_sections.extend([
                "",
                "### Evidence & Negative Control Provenance",
                "",
                "| Artifact | SHA-256 Reference |",
                "|---|---|",
                f"| Primary Observation | `{pkg['evidence_ref'] or 'n/a'}` |",
                f"| Negative Control | `{pkg['negative_control_ref'] or 'n/a'}` |",
                "",
                "### Impact",
                "",
                str(redact_value(finding.get("impact") or default_impact)),
                "",
                "### Remediation",
                "",
                str(redact_value(
                    finding.get("remediation")
                    or "Enforce server-side validation and least-privilege checks on the affected endpoint and verify against the negative control."
                )),
            ])
        if diff_summary:
            md_sections.extend([
                "",
                "### Side-by-Side Normalized Differential",
                "",
                f"- **Classification:** `{diff_summary['classification']}`",
                f"- **Status Pair:** `{diff_summary['status_pair']}` | "
                f"**Similarity:** `{diff_summary['structural_similarity']}`",
                f"- **Distinct Auth Fingerprints:** `{diff_summary['distinct_auth_fingerprints']}`",
                f"- **Shared Sensitive Keys:** `{diff_summary['json_diff']['shared_sensitive_keys']}`",
                f"- **Signals:** `{diff_summary['signals']}`",
            ])
        if curl_steps:
            md_sections.extend(["", "### Reproducible cURL Commands (Sanitized)", ""])
            for step in curl_steps:
                env_note = (
                    " (requires: " + ", ".join(f"`${v}`" for v in step["required_env_vars"]) + ")"
                    if step["required_env_vars"] else ""
                )
                md_sections.extend([
                    f"**{step['role']}** (`{step['actor']}`, HTTP {step['status']}, "
                    f"`{step['evidence_ref']}`){env_note}:",
                    "```bash",
                    step["curl"],
                    "```",
                    "",
                ])
        if py_poc:
            md_sections.extend([
                "### Executable Python Verification Script",
                "```python",
                py_poc.rstrip(),
                "```",
                "",
            ])

    markdown = "\n".join(md_sections) + "\n"
    return {
        "run_id": run_id,
        "platform": norm_platform,
        "finding_count": len(packages),
        "packages": packages,
        "markdown": markdown,
        "markdown_sha256": hashlib.sha256(markdown.encode("utf-8")).hexdigest(),
    }


def add_poc_packager_parser(sub: argparse._SubParsersAction[Any]) -> None:
    """Register ``lasr poc-package`` CLI command."""
    p = sub.add_parser(
        "poc-package",
        help="generate triager-ready PoC submission (sanitized curl, Python replay, diff, triage gate)",
    )
    p.add_argument("--db", default="lasr.db", help="SQLite event database path")
    p.add_argument("--run-id", required=True, help="harness or hunt run id")
    p.add_argument("--finding-id", default=None, help="optional single finding id")
    p.add_argument("--cvss", default=None, help="optional CVSS 3.1 vector string")
    p.add_argument(
        "--platform", choices=list(SUPPORTED_PLATFORMS), default="generic",
        help="report template format (generic, hackerone, bugcrowd, intigriti)",
    )
    p.add_argument("--out", default=None, help="write Markdown + Python PoC files into directory")
    p.add_argument("--json", action="store_true", help="emit structured JSON")


def cmd_poc_package(args: argparse.Namespace) -> None:
    store = EventStore(args.db)
    try:
        result = package_triager_submission(
            store,
            args.run_id,
            finding_id=args.finding_id,
            cvss_vector=args.cvss,
            platform=getattr(args, "platform", "generic"),
        )
    finally:
        store.close()
    if args.out:
        out_dir = Path(args.out)
        out_dir.mkdir(parents=True, exist_ok=True)
        (out_dir / "SUBMISSION.md").write_text(result["markdown"], encoding="utf-8")
        for pkg in result["packages"]:
            if pkg.get("python_poc"):
                safe_id = "".join(ch if ch.isalnum() or ch in "-_" else "_" for ch in pkg["finding_id"])
                (out_dir / f"verify_{safe_id}.py").write_text(pkg["python_poc"], encoding="utf-8")
    if args.json:
        print(json.dumps(result, indent=2, sort_keys=True))
        return
    print(result["markdown"])
