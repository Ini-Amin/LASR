"""SARIF 2.1.0 export for LASR delivery contracts.

Builds an OASIS SARIF 2.1.0 document from the typed delivery contract
(``lasr.delivery.build_delivery``) so findings can be uploaded to GitHub code
scanning (``github/codeql-action/upload-sarif``) or any SARIF consumer.

Design (clean-room, LASR-specific):
- Rules are keyed on CWE ids extracted from the finding's ``cwe`` list
  (``CWE-NNN``), falling back to the finding id when no CWE is present.
- Levels collapse LASR severities: critical/high -> ``error``,
  medium -> ``warning``, low/info -> ``note``. The raw severity, proof level,
  evidence hash and taxonomy ids stay in ``result.properties`` and
  ``rule.properties``.
- LASR findings are DAST-shaped (no source lines), so each result carries a
  SARIF ``logicalLocations`` entry for the target URL (or the finding's
  recorded URL/endpoint when present).
- Output is deterministic (sorted rules, stable result order) and can be
  written to a mode-600 file atomically.
"""
from __future__ import annotations

import json
import os
import re
import tempfile
from pathlib import Path
from typing import Any

from . import __version__

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
SARIF_VERSION = "2.1.0"
TOOL_NAME = "LASR"
TOOL_URI = "https://github.com/Ini-Amin/LASR"

SEVERITY_TO_LEVEL = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
    "info": "note",
}
SEVERITY_TO_SCORE = {
    "critical": "9.5",
    "high": "8.0",
    "medium": "5.5",
    "low": "2.0",
    "info": "0.0",
}
_CWE_RE = re.compile(r"(?i)\bcwe[-_ :]*(\d{1,4})\b")


def normalize_cwe(value: Any) -> str:
    """Return ``CWE-NNN`` from a dict/string/number, or ``""``."""
    if isinstance(value, dict):
        value = value.get("id") or value.get("cwe") or value.get("name") or ""
    text = str(value or "").strip()
    if not text:
        return ""
    match = _CWE_RE.search(text)
    if match:
        return f"CWE-{int(match.group(1))}"
    if text.isdigit():
        return f"CWE-{int(text)}"
    return text.upper() if text.upper().startswith("CWE-") else ""


def _cwe_list(finding: dict[str, Any]) -> list[str]:
    result: list[str] = []
    raw = finding.get("cwe") or []
    if isinstance(raw, (str, dict)):
        raw = [raw]
    if isinstance(raw, list):
        for item in raw:
            cwe = normalize_cwe(item)
            if cwe and cwe not in result:
                result.append(cwe)
    return result


def _cwe_name(finding: dict[str, Any], cwe_id: str) -> str:
    raw = finding.get("cwe") or []
    if isinstance(raw, (str, dict)):
        raw = [raw]
    for item in raw:
        if isinstance(item, dict) and normalize_cwe(item) == cwe_id:
            name = str(item.get("name") or "").strip()
            if name:
                return name
    return ""


def _rule_id(finding: dict[str, Any]) -> str:
    cwes = _cwe_list(finding)
    if cwes:
        return cwes[0]
    finding_id = str(finding.get("id") or "").strip()
    return f"LASR-{finding_id or 'finding'}"


def _target_href(delivery: dict[str, Any], finding: dict[str, Any]) -> str:
    for key in ("url", "endpoint", "file_path", "location"):
        value = finding.get(key)
        if isinstance(value, dict):
            value = value.get("url") or value.get("path") or ""
        if isinstance(value, str) and value.strip():
            return value.strip()
    return str(delivery.get("target") or "").strip()


def _message_text(finding: dict[str, Any]) -> str:
    title = str(finding.get("title") or "Finding").strip()
    severity = str(finding.get("severity") or "info").strip()
    parts = [f"{title} ({severity})"]
    description = str(finding.get("description") or "").strip()
    if description:
        parts.append(description[:2000])
    verification = str(finding.get("verification_method") or "").strip()
    if verification:
        parts.append(f"Verification: {verification[:500]}")
    quote = str(finding.get("evidence_quote") or "").strip()
    if quote:
        parts.append(f"Evidence quote: {quote[:500]}")
    return "\n".join(parts)


def _rule_object(rule_id: str, finding: dict[str, Any],
                  cwe_name: str = "") -> dict[str, Any]:
    severity = str(finding.get("severity") or "info").strip().lower()
    cwes = _cwe_list(finding)
    name = cwe_name or (_cwe_name(finding, cwes[0]) if cwes else "")
    short = (f"{name} ({rule_id})" if name and name != rule_id
             else rule_id)
    rule: dict[str, Any] = {
        "id": rule_id,
        "name": rule_id,
        "shortDescription": {"text": short[:200]},
        "defaultConfiguration": {
            "level": SEVERITY_TO_LEVEL.get(severity, "note")},
        "properties": {
            "tags": ["security", *[f"external/cwe/{cwe.lower()}"
                                    for cwe in cwes]],
            "security-severity": SEVERITY_TO_SCORE.get(severity, "0.0"),
            "lasr/severity": severity,
        },
    }
    return rule


def _result_object(delivery: dict[str, Any], finding: dict[str, Any],
                    rule_index: int) -> dict[str, Any]:
    rule_id = _rule_id(finding)
    severity = str(finding.get("severity") or "info").strip().lower()
    level = SEVERITY_TO_LEVEL.get(severity, "note")
    finding_id = str(finding.get("id") or "")
    href = _target_href(delivery, finding)
    result: dict[str, Any] = {
        "ruleId": rule_id,
        "ruleIndex": rule_index,
        "level": level,
        "message": {"text": _message_text(finding)},
        "partialFingerprints": {"lasrFindingId": finding_id},
        "properties": {
            "lasr": {
                "finding_id": finding_id,
                "severity": severity,
                "status": str(finding.get("status") or ""),
                "proof_level": finding.get("proof_level"),
                "proof_label": str(finding.get("proof_label") or ""),
                "evidence_sha256": str(
                    finding.get("evidence_sha256") or ""),
                "caller_privilege": str(
                    finding.get("caller_privilege") or ""),
                "upstream_verified": bool(
                    finding.get("upstream_verified")),
                "replay_verified": bool(finding.get("replay_verified")),
                "duplicate_count": finding.get("duplicate_count", 0),
                "owasp_top10": [
                    item.get("id") if isinstance(item, dict) else str(item)
                    for item in (finding.get("owasp_top10") or [])],
                "wstg": [str(item)
                          for item in (finding.get("wstg") or [])],
                "cwe": _cwe_list(finding),
                "intent_id": str(finding.get("intent_id") or ""),
                "held_reason": str(finding.get("held_reason") or ""),
            },
        },
    }
    if href:
        result["locations"] = [{
            "logicalLocations": [{
                "name": href[:2000],
                "fullyQualifiedName": href,
                "kind": "url",
            }],
        }]
    return result


def build_sarif(delivery: dict[str, Any], *,
                 tool_version: str | None = None,
                 include_held: bool = False) -> dict[str, Any]:
    """Build a SARIF 2.1.0 document from a LASR delivery contract."""
    if not isinstance(delivery, dict):
        raise TypeError("delivery must be an object")
    findings = [item for item in (delivery.get("findings") or [])
                 if isinstance(item, dict)]
    if include_held:
        findings.extend(item for item in (delivery.get("held_findings") or [])
                         if isinstance(item, dict))
    rules: dict[str, dict[str, Any]] = {}
    rule_order: list[str] = []
    for finding in findings:
        rule_id = _rule_id(finding)
        if rule_id not in rules:
            rules[rule_id] = _rule_object(rule_id, finding)
            rule_order.append(rule_id)
    ordered_rules = [rules[rule_id] for rule_id in sorted(rule_order)]
    index_by_id = {rule["id"]: index
                    for index, rule in enumerate(ordered_rules)}
    results = [_result_object(delivery, finding,
                               index_by_id[_rule_id(finding)])
                for finding in findings]
    run_id = str(delivery.get("run_id") or "")
    run: dict[str, Any] = {
        "tool": {
            "driver": {
                "name": TOOL_NAME,
                "version": str(tool_version or __version__),
                "informationUri": TOOL_URI,
                "rules": ordered_rules,
            }
        },
        "automationDetails": {"id": f"lasr/{run_id or 'run'}"},
        "invocations": [{
            "executionSuccessful": True,
            "commandLine": "lasr delivery --sarif",
            "properties": {
                "status": str(delivery.get("status") or ""),
                "target": str(delivery.get("target") or ""),
            },
        }],
        "results": results,
        "properties": {
            "lasr": {
                "run_id": run_id,
                "target": str(delivery.get("target") or ""),
                "goal": str(delivery.get("goal") or "")[:500],
                "status": str(delivery.get("status") or ""),
                "schema_version": delivery.get("schema_version"),
                "generated_at": str(delivery.get("generated_at") or ""),
                "finding_count": len(delivery.get("findings") or []),
                "held_count": len(delivery.get("held_findings") or []),
            }
        },
    }
    return {
        "$schema": SARIF_SCHEMA,
        "version": SARIF_VERSION,
        "runs": [run],
    }


def write_sarif(delivery: dict[str, Any], path: str | Path, *,
                 tool_version: str | None = None,
                 include_held: bool = False) -> Path:
    """Atomically write a SARIF document to ``path`` with mode 0600."""
    destination = Path(path)
    document = build_sarif(delivery, tool_version=tool_version,
                            include_held=include_held)
    payload = (json.dumps(document, indent=2, sort_keys=True,
                           ensure_ascii=True) + "\n").encode("utf-8")
    destination.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(
        prefix=".sarif-", dir=str(destination.parent))
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_name, destination)
        os.chmod(destination, 0o600)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise
    return destination
