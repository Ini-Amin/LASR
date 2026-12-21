"""Offline vulnerability intelligence enrichment: CISA KEV, EPSS, GHSA.

Artifacts are operator-supplied local files. Nothing is fetched from the
network; malformed input fails closed with ``VulnIntelError``.
"""
from __future__ import annotations

import csv
import json
from pathlib import Path
from typing import Any

VULNINTEL_SCHEMA_VERSION = 1


class VulnIntelError(ValueError):
    """A vulnerability-intelligence artifact is malformed or unreadable."""


def _read_json(path: str | Path, label: str) -> Any:
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except OSError as exc:
        raise VulnIntelError(f"cannot read {label} file: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise VulnIntelError(f"invalid {label} JSON: {exc}") from exc


def load_kev(path: str | Path) -> dict[str, dict[str, Any]]:
    raw = _read_json(path, "KEV")
    if not isinstance(raw, dict) or not isinstance(raw.get("vulnerabilities"), list) \
            or not raw["vulnerabilities"]:
        raise VulnIntelError(
            "KEV JSON must contain a non-empty 'vulnerabilities' list")
    catalog: dict[str, dict[str, Any]] = {}
    for index, item in enumerate(raw["vulnerabilities"]):
        if not isinstance(item, dict):
            raise VulnIntelError(f"KEV entry #{index} must be an object")
        cve = str(item.get("cveID") or "").strip().upper()
        if not cve:
            raise VulnIntelError(f"KEV entry #{index} is missing cveID")
        ransomware_raw = str(
            item.get("knownRansomwareCampaignUse") or "").strip().lower()
        catalog[cve] = {
            "cve": cve,
            "vendor": str(item.get("vendorProject") or ""),
            "product": str(item.get("product") or ""),
            "name": str(item.get("vulnerabilityName") or ""),
            "date_added": str(item.get("dateAdded") or ""),
            "description": str(item.get("shortDescription") or ""),
            "required_action": str(item.get("requiredAction") or ""),
            "due_date": str(item.get("dueDate") or ""),
            "ransomware": ransomware_raw == "known",
        }
    return catalog


def load_epss(path: str | Path) -> dict[str, dict[str, Any]]:
    try:
        text = Path(path).read_text(encoding="utf-8-sig")
    except OSError as exc:
        raise VulnIntelError(f"cannot read EPSS file: {exc}") from exc
    try:
        rows = list(csv.DictReader(text.splitlines()))
    except csv.Error as exc:
        raise VulnIntelError(f"invalid EPSS CSV: {exc}") from exc
    if not rows:
        raise VulnIntelError("EPSS CSV is empty")
    fieldnames = set(rows[0].keys())
    if not {"cve", "epss", "percentile"} <= fieldnames:
        raise VulnIntelError(
            "EPSS CSV must have cve, epss, and percentile columns")
    scores: dict[str, dict[str, Any]] = {}
    for index, row in enumerate(rows, start=2):
        cve = str(row.get("cve") or "").strip().upper()
        if not cve:
            raise VulnIntelError(f"EPSS row {index} is missing cve")
        try:
            epss = float(str(row.get("epss") or "").strip())
            percentile = float(str(row.get("percentile") or "").strip())
        except ValueError as exc:
            raise VulnIntelError(
                f"EPSS row {index} has a non-numeric score") from exc
        if not (0.0 <= epss <= 1.0) or not (0.0 <= percentile <= 1.0):
            raise VulnIntelError(
                f"EPSS row {index} score/percentile must be within [0, 1]")
        scores[cve] = {
            "cve": cve,
            "epss": epss,
            "percentile": percentile,
        }
    return scores


def _advisory_cwe_ids(item: dict[str, Any]) -> list[str]:
    identifiers: list[str] = []
    cwes = item.get("cwes")
    if isinstance(cwes, list):
        for cwe in cwes:
            if isinstance(cwe, dict):
                value = str(cwe.get("cwe_id") or cwe.get("id") or "").strip()
                if value:
                    identifiers.append(value)
            elif isinstance(cwe, str) and cwe.strip():
                identifiers.append(cwe.strip())
    raw_ids = item.get("cwe_ids")
    if isinstance(raw_ids, list):
        for value in raw_ids:
            text = str(value).strip()
            if text:
                identifiers.append(text)
    elif isinstance(raw_ids, str) and raw_ids.strip():
        identifiers.append(raw_ids.strip())
    return list(dict.fromkeys(identifiers))


def _advisory_cvss(item: dict[str, Any]) -> tuple[float | None, str]:
    cvss = item.get("cvss")
    if isinstance(cvss, dict):
        score = cvss.get("score", cvss.get("base_score"))
        vector = str(cvss.get("vector_string") or "").strip()
    else:
        score = item.get("cvss_score", item.get("cvss"))
        vector = str(item.get("cvss_vector") or "").strip()
    if score is None or score == "":
        return None, vector
    try:
        value = float(score)
    except (TypeError, ValueError) as exc:
        raise VulnIntelError(f"invalid CVSS score: {score!r}") from exc
    if not (0.0 <= value <= 10.0):
        raise VulnIntelError(f"CVSS score out of range: {value}")
    return value, vector


def load_ghsa(path: str | Path) -> list[dict[str, Any]]:
    raw = _read_json(path, "GHSA")
    if not isinstance(raw, list):
        raise VulnIntelError("GHSA JSON must be a list of advisories")
    normalized: list[dict[str, Any]] = []
    for index, item in enumerate(raw):
        if not isinstance(item, dict):
            raise VulnIntelError(f"GHSA advisory #{index} must be an object")
        ghsa_id = str(item.get("ghsa_id") or "").strip()
        if not ghsa_id:
            raise VulnIntelError(f"GHSA advisory #{index} is missing ghsa_id")
        cve_id = item.get("cve_id")
        cve = str(cve_id).strip().upper() if cve_id else ""
        cvss_score, cvss_vector = _advisory_cvss(item)
        normalized.append({
            "ghsa": ghsa_id,
            "cve": cve,
            "title": str(item.get("summary") or ""),
            "severity": str(item.get("severity") or ""),
            "cwe_ids": _advisory_cwe_ids(item),
            "cvss_score": cvss_score,
            "cvss_vector": cvss_vector,
        })
    return normalized


def _normalize_advisory(item: dict[str, Any]) -> dict[str, Any]:
    if "ghsa" in item and "cve" in item and "title" in item:
        return {
            "ghsa": str(item.get("ghsa") or ""),
            "cve": str(item.get("cve") or "").upper(),
            "title": str(item.get("title") or ""),
            "severity": str(item.get("severity") or ""),
            "cwe_ids": [str(cwe) for cwe in (item.get("cwe_ids") or [])],
            "cvss_score": item.get("cvss_score"),
            "cvss_vector": str(item.get("cvss_vector") or ""),
        }
    ghsa_id = str(item.get("ghsa_id") or item.get("ghsa") or "").strip()
    if not ghsa_id:
        raise VulnIntelError("advisory is missing ghsa_id")
    cve_id = item.get("cve_id", item.get("cve"))
    cve = str(cve_id).strip().upper() if cve_id else ""
    cvss_score, cvss_vector = _advisory_cvss(item)
    return {
        "ghsa": ghsa_id,
        "cve": cve,
        "title": str(item.get("summary") or item.get("title") or ""),
        "severity": str(item.get("severity") or ""),
        "cwe_ids": _advisory_cwe_ids(item),
        "cvss_score": cvss_score,
        "cvss_vector": cvss_vector,
    }


def enrich(advisories: Any, *, kev: dict[str, dict[str, Any]] | None = None,
           epss: dict[str, dict[str, Any]] | None = None) -> list[dict[str, Any]]:
    if not isinstance(advisories, list):
        raise VulnIntelError("advisories must be a list")
    kev = kev or {}
    epss = epss or {}
    records: list[dict[str, Any]] = []
    for index, raw in enumerate(advisories):
        if not isinstance(raw, dict):
            raise VulnIntelError(f"advisory #{index} must be an object")
        advisory = _normalize_advisory(raw)
        cve = advisory["cve"]
        kev_entry = kev.get(cve) if cve else None
        epss_entry = epss.get(cve) if cve else None
        cvss_score = advisory["cvss_score"]
        if cvss_score is not None:
            cvss_score = float(cvss_score)
        epss_score = float(epss_entry["epss"]) if epss_entry else None
        priority = (
            (100.0 if kev_entry else 0.0)
            + (20.0 * epss_score if epss_score is not None else 0.0)
            + (float(cvss_score) if cvss_score is not None else 0.0)
            + (2.0 if kev_entry and kev_entry.get("ransomware") else 0.0))
        records.append({
            "cve": cve,
            "ghsa": advisory["ghsa"],
            "title": advisory["title"],
            "severity": advisory["severity"],
            "kev": kev_entry is not None,
            "ransomware": bool(kev_entry and kev_entry.get("ransomware")),
            "kev_details": kev_entry or {},
            "epss": epss_score,
            "epss_percentile": (
                float(epss_entry["percentile"]) if epss_entry else None),
            "cvss_score": cvss_score,
            "cvss_vector": advisory["cvss_vector"],
            "cwe_ids": advisory["cwe_ids"],
            "priority_score": round(priority, 4),
        })
    records.sort(key=lambda item: (-item["priority_score"], item["ghsa"]))
    return records
