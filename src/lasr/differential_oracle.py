"""Deterministic HTTP response normalizer & cross-actor differential oracle.

Normalizes dynamic response noise (UUIDs, timestamps, request IDs, nonces,
ephemeral tokens, volatile headers) and computes structural/semantic diffs
across two or more HTTP observations (for example, Owner vs Peer vs Anonymous,
or API v1 vs v2) to distinguish true authorization parity or partial field
disclosure from soft-200 error envelopes and SPA fallback shells.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
from pathlib import Path
from typing import Any, Mapping

from .harness_observation import redact_headers
from .redaction import redact_text_for_model
from .secret_hygiene import redact_value
from .store import EventStore

_VALUE_DIFF_SECRET_TOKENS: tuple[str, ...] = (
    "token", "secret", "password", "passwd", "apikey", "api_key",
    "auth", "jwt", "bearer", "cookie", "session", "credential",
    "private_key", "access_key", "csrf", "xsrf", "signature",
    "hmac", "intercom", "chat_hash", "support_hash",
)


def _redact_diff_leaf(path: str, value: Any) -> Any:
    """Redact sensitive JSON field values (tokens, chat hashes, secrets) in diffs."""
    lower_path = str(path or "").lower()
    if any(tok in lower_path for tok in _VALUE_DIFF_SECRET_TOKENS):
        if value in (None, "", [], {}, "<VOLATILE>"):
            return value
        digest = hashlib.sha256(str(value).encode("utf-8", "replace")).hexdigest()[:12]
        return f"[REDACTED_FIELD:sha256:{digest}]"
    red = redact_value(value)
    if isinstance(red, str):
        return redact_text_for_model(red)
    return red

_ISO_TS_RE = re.compile(
    r"\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?\b"
)
_UUID_RE = re.compile(
    r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"
)
_HEX_TOKEN_RE = re.compile(r"\b[0-9a-fA-F]{24,128}\b")
_EPOCH_RE = re.compile(r"\b1[6-9]\d{8,11}\b")

VOLATILE_JSON_KEYS = frozenset({
    "timestamp", "created_at", "updated_at", "server_time", "request_id",
    "trace_id", "correlation_id", "span_id", "nonce", "csrf_token",
    "xsrf_token", "etag", "expires_at", "iat", "exp", "jti", "duration_ms",
    "latency_ms", "elapsed_ms",
})
VOLATILE_HEADERS = frozenset({
    "date", "etag", "x-request-id", "x-trace-id", "x-correlation-id",
    "cf-ray", "age", "x-runtime", "x-amzn-requestid", "x-amz-request-id",
    "x-amz-id-2", "set-cookie", "report-to", "nel", "server-timing",
    "x-served-by", "x-timer", "x-cache-hits",
})
SIGNIFICANT_HEADERS = frozenset({
    "content-type", "cache-control", "vary", "x-cache", "location",
    "www-authenticate", "access-control-allow-origin",
    "access-control-allow-credentials", "x-frame-options",
    "content-security-policy",
})
_SENSITIVE_DATA_KEYS = frozenset({
    "email", "phone", "mobile", "address", "ssn", "dob", "balance", "iban",
    "account_number", "routing_number", "api_key", "secret", "token",
    "private_key", "password_hash", "credit_card", "card_last4", "tax_id",
    "salary", "billing", "invoice", "pii",
})
_ERROR_KEYS = frozenset({
    "error", "errors", "error_code", "error_message", "fault", "detail",
})
_ERROR_PHRASES = (
    "unauthorized", "forbidden", "access denied", "not authorized",
    "permission denied", "invalid token", "authentication required",
    "login required", "not found", "resource does not exist",
)
_SPA_MARKERS = (
    'id="root"', "id='root'", 'id="app"', "id='app'", "__NEXT_DATA__",
    "__NUXT__", "data-reactroot", "ng-version=",
)


def normalize_text(text: str) -> str:
    """Replace dynamic timestamps, UUIDs, epochs, and long hex tokens."""
    out = _ISO_TS_RE.sub("<TS>", text)
    out = _UUID_RE.sub("<UUID>", out)
    out = _HEX_TOKEN_RE.sub("<HEX>", out)
    out = _EPOCH_RE.sub("<EPOCH>", out)
    return out


def _normalize_json_value(value: Any, *, key_name: str = "") -> Any:
    if key_name.lower() in VOLATILE_JSON_KEYS:
        return "<VOLATILE>"
    if isinstance(value, dict):
        return {
            str(k): _normalize_json_value(v, key_name=str(k))
            for k, v in sorted(value.items(), key=lambda kv: str(kv[0]))
        }
    if isinstance(value, list):
        return [_normalize_json_value(item) for item in value]
    if isinstance(value, str):
        return normalize_text(value)
    return value


def _flatten_json(
    value: Any, prefix: str = "", *, max_entries: int = 500,
) -> tuple[set[str], dict[str, Any]]:
    """Return (schema_paths, leaf_values) for structural & semantic diffing."""
    schema: set[str] = set()
    leaves: dict[str, Any] = {}

    def _walk(node: Any, path: str) -> None:
        if len(leaves) >= max_entries:
            return
        if isinstance(node, dict):
            if not node and path:
                schema.add(f"{path}:empty_obj")
                leaves[path] = {}
                return
            for k in sorted(node.keys(), key=str):
                child = f"{path}.{k}" if path else str(k)
                _walk(node[k], child)
        elif isinstance(node, list):
            arr_path = f"{path}[]" if path else "[]"
            if not node:
                schema.add(f"{arr_path}:empty_list")
                leaves[arr_path] = []
                return
            for idx, item in enumerate(node[:15]):
                _walk(item, arr_path if isinstance(item, dict) else f"{path}[{idx}]")
        else:
            tname = type(node).__name__
            key = path or "$root"
            schema.add(f"{key}:{tname}")
            if key not in leaves:
                leaves[key] = node

    _walk(value, prefix)
    return schema, leaves


def _detect_soft_error(status: int, parsed_json: Any, body_text: str) -> bool:
    if status >= 400:
        return True
    if isinstance(parsed_json, dict):
        lower_keys = {str(k).lower() for k in parsed_json.keys()}
        if parsed_json.get("ok") is False or parsed_json.get("success") is False:
            return True
        if lower_keys and lower_keys.issubset(
            _ERROR_KEYS | {"code", "status", "message", "ok", "success",
                           "request_id", "trace_id", "timestamp"}
        ) and bool(lower_keys & _ERROR_KEYS):
            return True
        msg = " ".join(
            str(parsed_json.get(k, "")).lower()
            for k in ("error", "message", "detail", "error_message")
            if k in parsed_json
        )
        if msg and any(phrase in msg for phrase in _ERROR_PHRASES):
            return True
    lowered_body = body_text[:2048].lower()
    if len(body_text) < 400 and any(p in lowered_body for p in _ERROR_PHRASES):
        return True
    return False


def _detect_spa_shell(content_type: str, body_text: str) -> bool:
    ct = content_type.lower()
    if "html" not in ct and not body_text.lstrip().lower().startswith(("<!doctype html", "<html")):
        return False
    head = body_text[:8192]
    return any(marker in head for marker in _SPA_MARKERS)


def _line_shingles(text: str) -> set[str]:
    lines = [
        " ".join(line.split())
        for line in text.splitlines()
        if line.strip()
    ]
    return set(lines[:200])


def normalize_response(
    *,
    status: int,
    headers: Mapping[str, str] | None = None,
    body: str = "",
    content_type: str | None = None,
    identity_label: str | None = None,
    auth_fingerprints: Mapping[str, str] | None = None,
    url: str = "",
) -> dict[str, Any]:
    """Build a normalized structural fingerprint of one HTTP response."""
    hdrs = {str(k).lower(): str(v) for k, v in (headers or {}).items()}
    ct = str(content_type or hdrs.get("content-type") or "").split(";", 1)[0].strip().lower()
    stable_headers = {
        k: v for k, v in hdrs.items()
        if k not in VOLATILE_HEADERS and k in SIGNIFICANT_HEADERS
    }
    raw_body = str(body or "")
    parsed_json: Any = None
    is_json = False
    if raw_body.strip().startswith(("{", "[")):
        try:
            parsed_json = json.loads(raw_body)
            is_json = True
        except Exception:
            parsed_json = None

    if is_json:
        norm_json = _normalize_json_value(parsed_json)
        norm_text = json.dumps(norm_json, sort_keys=True, separators=(",", ":"))
        schema_paths, leaf_values = _flatten_json(norm_json)
        shingles = set(schema_paths)
    else:
        norm_text = normalize_text(raw_body)
        schema_paths = set()
        leaf_values = {}
        shingles = _line_shingles(norm_text)

    soft_error = _detect_soft_error(int(status), parsed_json, raw_body)
    spa_shell = _detect_spa_shell(ct, raw_body)

    return {
        "status": int(status),
        "url": url,
        "content_type": ct,
        "is_json": is_json,
        "soft_error": soft_error,
        "spa_shell": spa_shell,
        "raw_body_bytes": len(raw_body.encode("utf-8")),
        "normalized_body_sha256": hashlib.sha256(
            norm_text.encode("utf-8")
        ).hexdigest(),
        "schema_paths": sorted(schema_paths),
        "leaf_values": leaf_values,
        "shingles": sorted(shingles),
        "stable_headers": redact_headers(stable_headers),
        "identity_label": identity_label,
        "auth_fingerprints": dict(auth_fingerprints or {}),
    }


def _jaccard(a: set[str], b: set[str]) -> float:
    if not a and not b:
        return 1.0
    union = a | b
    return round(len(a & b) / len(union), 4) if union else 0.0


def compare_responses(
    baseline: Mapping[str, Any],
    candidate: Mapping[str, Any],
    *,
    baseline_label: str = "baseline",
    candidate_label: str = "candidate",
) -> dict[str, Any]:
    """Compare two normalized HTTP responses (or raw observation dicts)."""
    b_norm = (
        baseline if "normalized_body_sha256" in baseline
        else normalize_response(
            status=int(baseline.get("status") or 0),
            headers=baseline.get("response_headers") or baseline.get("headers"),
            body=str(baseline.get("body") or ""),
            content_type=baseline.get("content_type"),
            identity_label=baseline.get("identity_label"),
            auth_fingerprints=baseline.get("auth_fingerprints"),
            url=str(baseline.get("final_url") or baseline.get("request_url") or ""),
        )
    )
    c_norm = (
        candidate if "normalized_body_sha256" in candidate
        else normalize_response(
            status=int(candidate.get("status") or 0),
            headers=candidate.get("response_headers") or candidate.get("headers"),
            body=str(candidate.get("body") or ""),
            content_type=candidate.get("content_type"),
            identity_label=candidate.get("identity_label"),
            auth_fingerprints=candidate.get("auth_fingerprints"),
            url=str(candidate.get("final_url") or candidate.get("request_url") or ""),
        )
    )

    b_status = int(b_norm["status"])
    c_status = int(c_norm["status"])
    exact_norm = (
        b_status == c_status
        and b_norm["normalized_body_sha256"] == c_norm["normalized_body_sha256"]
    )
    b_shingles = set(b_norm["shingles"])
    c_shingles = set(c_norm["shingles"])
    similarity = _jaccard(b_shingles, c_shingles)

    b_leaves: dict[str, Any] = dict(b_norm.get("leaf_values") or {})
    c_leaves: dict[str, Any] = dict(c_norm.get("leaf_values") or {})
    b_keys = set(b_leaves)
    c_keys = set(c_leaves)
    shared_keys = sorted(b_keys & c_keys)
    only_baseline = sorted(b_keys - c_keys)
    only_candidate = sorted(c_keys - b_keys)

    identical_leaf_keys: list[str] = []
    value_diffs: list[dict[str, Any]] = []
    shared_sensitive_keys: list[str] = []
    for k in shared_keys:
        leaf_name = k.rsplit(".", 1)[-1].split("[", 1)[0].lower()
        bv, cv = b_leaves[k], c_leaves[k]
        if bv == cv:
            identical_leaf_keys.append(k)
            if bv not in (None, "", [], {}, "<VOLATILE>") and (
                leaf_name in _SENSITIVE_DATA_KEYS
                or any(s in leaf_name for s in ("email", "phone", "balance", "ssn", "iban", "secret"))
            ):
                shared_sensitive_keys.append(k)
        elif len(value_diffs) < 30:
            value_diffs.append({
                "path": k,
                "baseline": _redact_diff_leaf(k, bv),
                "candidate": _redact_diff_leaf(k, cv),
            })

    b_hdrs = dict(b_norm.get("stable_headers") or {})
    c_hdrs = dict(c_norm.get("stable_headers") or {})
    header_diffs: dict[str, dict[str, Any]] = {}
    for hk in sorted(set(b_hdrs) | set(c_hdrs)):
        if b_hdrs.get(hk) != c_hdrs.get(hk):
            header_diffs[hk] = {
                "baseline": _redact_diff_leaf(hk, b_hdrs.get(hk)),
                "candidate": _redact_diff_leaf(hk, c_hdrs.get(hk)),
            }

    signals: list[str] = []
    b_fps = dict(b_norm.get("auth_fingerprints") or {})
    c_fps = dict(c_norm.get("auth_fingerprints") or {})
    if b_fps and c_fps and b_fps == c_fps:
        signals.append("auth_fingerprints_identical_warning")

    if c_norm["spa_shell"] and not b_norm["spa_shell"]:
        classification = "soft_error_or_fallback"
        signals.append("candidate_spa_fallback_shell")
    elif c_status in (401, 403, 404) and 200 <= b_status < 300:
        classification = "access_denied_divergent"
    elif c_norm["soft_error"] and not b_norm["soft_error"]:
        classification = "soft_error_or_fallback"
        signals.append("candidate_soft_error_envelope")
    elif exact_norm:
        classification = "identical_normalized"
        if 200 <= b_status < 300 and not b_norm["soft_error"]:
            signals.append("cross_context_response_parity")
    elif (
        200 <= b_status < 300
        and 200 <= c_status < 300
        and not c_norm["soft_error"]
        and b_norm["is_json"]
        and c_norm["is_json"]
    ):
        if b_keys == c_keys and b_keys:
            classification = (
                "identical_normalized" if not value_diffs
                else "same_structure_different_values"
            )
        elif shared_keys and len(identical_leaf_keys) >= max(1, len(shared_keys) // 2):
            classification = "subset_disclosure"
            signals.append("shared_identical_fields_subset")
        else:
            classification = "status_or_schema_divergent"
    else:
        classification = "status_or_schema_divergent"

    if shared_sensitive_keys:
        signals.append(
            f"shared_sensitive_values ({', '.join(shared_sensitive_keys[:5])})"
        )
    if any(k in header_diffs for k in ("cache-control", "vary", "x-cache")):
        signals.append("cache_header_divergence")

    return {
        "baseline_label": b_norm.get("identity_label") or baseline_label,
        "candidate_label": c_norm.get("identity_label") or candidate_label,
        "status_pair": [b_status, c_status],
        "status_match": b_status == c_status,
        "exact_normalized_match": exact_norm,
        "structural_similarity": similarity,
        "classification": classification,
        "signals": signals,
        "baseline_soft_error": b_norm["soft_error"],
        "candidate_soft_error": c_norm["soft_error"],
        "baseline_spa_shell": b_norm["spa_shell"],
        "candidate_spa_shell": c_norm["spa_shell"],
        "distinct_auth_fingerprints": bool(b_fps != c_fps) if (b_fps or c_fps) else None,
        "json_diff": {
            "shared_key_count": len(shared_keys),
            "identical_leaf_count": len(identical_leaf_keys),
            "shared_sensitive_keys": shared_sensitive_keys[:20],
            "only_in_baseline": only_baseline[:30],
            "only_in_candidate": only_candidate[:30],
            "value_diffs": value_diffs,
        },
        "header_diffs": header_diffs,
        "_untrusted": True,
    }


def compare_matrix(
    observations: Mapping[str, Mapping[str, Any]],
) -> dict[str, Any]:
    """Pairwise differential comparison across named observations/actors."""
    labels = sorted(observations.keys())
    normalized = {
        label: (
            obs if "normalized_body_sha256" in obs
            else normalize_response(
                status=int(obs.get("status") or 0),
                headers=obs.get("response_headers") or obs.get("headers"),
                body=str(obs.get("body") or ""),
                content_type=obs.get("content_type"),
                identity_label=obs.get("identity_label") or label,
                auth_fingerprints=obs.get("auth_fingerprints"),
                url=str(obs.get("final_url") or obs.get("request_url") or ""),
            )
        )
        for label, obs in observations.items()
    }
    pairs: list[dict[str, Any]] = []
    for i, left in enumerate(labels):
        for right in labels[i + 1:]:
            diff = compare_responses(
                normalized[left], normalized[right],
                baseline_label=left, candidate_label=right,
            )
            diff.pop("_untrusted", None)
            pairs.append(diff)
    return {
        "actors": labels,
        "pair_count": len(pairs),
        "pairs": pairs,
        "parity_pairs": [
            (p["baseline_label"], p["candidate_label"])
            for p in pairs
            if p["classification"] == "identical_normalized"
            and not p["baseline_soft_error"]
        ],
        "_untrusted": True,
    }


def _load_observation_from_store(
    store: EventStore, run_id: str, evidence_ref: str,
) -> dict[str, Any]:
    """Load and parse a stored evidence blob, enforcing run ownership."""
    sha = (
        evidence_ref.split(":", 1)[1]
        if evidence_ref.startswith("sha256:") else evidence_ref
    )
    if run_id:
        prov = store.evidence_provenance(sha)
        if not any(row.get("run_id") == run_id for row in prov):
            raise ValueError(
                f"evidence ref {evidence_ref!r} does not belong to run {run_id!r}"
            )
    blob = store.get_evidence(sha)
    if blob is None:
        raise ValueError(f"evidence ref {evidence_ref!r} not found in EventStore")
    text = blob.decode("utf-8", errors="replace")
    try:
        parsed = json.loads(text)
    except Exception:
        return {"status": 200, "body": text, "headers": {}}
    if isinstance(parsed, dict) and "status" in parsed and "body" in parsed:
        return parsed
    return {"status": 200, "body": text, "headers": {"content-type": "application/json"}}


def compare_evidence_pair(
    store: EventStore,
    run_id: str,
    baseline_ref: str,
    candidate_ref: str,
    *,
    baseline_label: str = "baseline",
    candidate_label: str = "candidate",
) -> dict[str, Any]:
    """Compare two stored EventStore observations by ``sha256:...`` ref."""
    base_obs = _load_observation_from_store(store, run_id, baseline_ref)
    cand_obs = _load_observation_from_store(store, run_id, candidate_ref)
    result = compare_responses(
        base_obs, cand_obs,
        baseline_label=baseline_label,
        candidate_label=candidate_label,
    )
    result["run_id"] = run_id
    result["baseline_ref"] = baseline_ref
    result["candidate_ref"] = candidate_ref
    return result


def add_diff_oracle_parser(sub: argparse._SubParsersAction[Any]) -> None:
    """Register ``lasr diff-oracle`` CLI command."""
    p = sub.add_parser(
        "diff-oracle",
        help="normalize and semantically compare two HTTP observations or evidence refs",
    )
    p.add_argument("--db", default="lasr.db", help="SQLite event database path")
    p.add_argument("--run-id", default="", help="run id for evidence refs")
    p.add_argument("--baseline", default=None, help="baseline evidence ref (sha256:...)")
    p.add_argument("--candidate", default=None, help="candidate evidence ref (sha256:...)")
    p.add_argument("--baseline-file", default=None, help="baseline response JSON file")
    p.add_argument("--candidate-file", default=None, help="candidate response JSON file")
    p.add_argument("--baseline-label", default="baseline")
    p.add_argument("--candidate-label", default="candidate")
    p.add_argument("--json", action="store_true", help="emit JSON diff")


def cmd_diff_oracle(args: argparse.Namespace) -> None:
    if args.baseline_file and args.candidate_file:
        b_obj = json.loads(Path(args.baseline_file).read_text(encoding="utf-8"))
        c_obj = json.loads(Path(args.candidate_file).read_text(encoding="utf-8"))
        diff = compare_responses(
            b_obj, c_obj,
            baseline_label=args.baseline_label,
            candidate_label=args.candidate_label,
        )
    elif args.baseline and args.candidate:
        store = EventStore(args.db)
        try:
            diff = compare_evidence_pair(
                store, args.run_id, args.baseline, args.candidate,
                baseline_label=args.baseline_label,
                candidate_label=args.candidate_label,
            )
        finally:
            store.close()
    else:
        raise ValueError(
            "diff-oracle requires either --baseline/--candidate refs "
            "or --baseline-file/--candidate-file"
        )
    if args.json:
        print(json.dumps(diff, indent=2, sort_keys=True))
        return
    print(
        f"diff-oracle [{diff['classification']}] "
        f"{diff['baseline_label']}({diff['status_pair'][0]}) vs "
        f"{diff['candidate_label']}({diff['status_pair'][1]}) "
        f"similarity={diff['structural_similarity']}"
    )
    if diff["signals"]:
        print("  signals: " + ", ".join(diff["signals"]))
    jd = diff["json_diff"]
    if jd["shared_sensitive_keys"]:
        print("  shared sensitive keys: " + ", ".join(jd["shared_sensitive_keys"]))
