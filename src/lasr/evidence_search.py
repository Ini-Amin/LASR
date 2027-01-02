"""Offline full-text/regex search over EventStore evidence and sanitized HAR 1.2 export.

Pure Python standard library utilities operating solely on persisted EventStore
events and content-addressed blobs:
1. ``search_run_evidence`` — searches across all stored observations and evidence
   blobs for a run without forcing the agent to call ``get_evidence`` one hash at
   a time. All returned snippets are redacted and marked ``_untrusted=True``.
2. ``export_run_har`` — builds a sanitized HAR 1.2 archive from ``observe_http``,
   ``browser.fetch``, and ``browser.network`` records so multi-step flows can be
   inspected in browser DevTools / proxy tools or attached to triage reports with
   zero raw credentials.
"""
from __future__ import annotations

from datetime import datetime, timezone
import json
import re
import urllib.parse
from typing import Any

from . import __version__
from .fts5_index import FTS5Index, evidence_fts5_path_for, fts5_available
from .harness_observation import SENSITIVE_HEADERS, _redact_url
from .secret_hygiene import redact_secrets
from .store import EventStore

_MAX_BLOB_SCAN_BYTES = 1_048_576
_MAX_SNIPPETS_PER_BLOB = 3
_SENSITIVE_HDR_LOWER = frozenset(h.lower() for h in SENSITIVE_HEADERS) | frozenset({
    "x-xsrf-token", "x-csrf-token", "set-cookie", "cookie", "authorization",
    "proxy-authorization", "x-api-key", "api-key",
})


class EvidenceSearchError(ValueError):
    """Validation error for evidence search or HAR export."""


def _iso_utc(ts: Any) -> str:
    try:
        val = float(ts)
        if val > 0:
            return datetime.fromtimestamp(val, tz=timezone.utc).isoformat().replace("+00:00", "Z")
    except (TypeError, ValueError, OSError):
        pass
    return datetime.now(tz=timezone.utc).isoformat().replace("+00:00", "Z")


def _extract_searchable_text(raw: bytes) -> str:
    text = raw[:_MAX_BLOB_SCAN_BYTES].decode("utf-8", errors="replace")
    try:
        parsed = json.loads(text)
    except Exception:
        return text
    if not isinstance(parsed, dict):
        return text
    parts: list[str] = []
    for key in ("url", "request_url", "final_url", "method"):
        if parsed.get(key):
            parts.append(f"{key}: {parsed[key]}")
    for hdr_key in ("response_headers", "headers", "request_headers"):
        hdrs = parsed.get(hdr_key)
        if isinstance(hdrs, dict):
            for hk, hv in hdrs.items():
                parts.append(f"{hk}: {hv}")
    if isinstance(parsed.get("body"), str):
        parts.append(parsed["body"])
    elif isinstance(parsed.get("result"), dict):
        res = parsed["result"]
        if isinstance(res.get("body"), str):
            parts.append(res["body"])
        else:
            parts.append(json.dumps(res, sort_keys=True, ensure_ascii=False))
    else:
        parts.append(text)
    return "\n".join(parts)


_MAX_BINARY_SCAN_BYTES = 16 * 1024 * 1024


def _search_binary_bytes(
    raw: bytes,
    needle: str,
    *,
    regex: bool = False,
    encoding: str = "auto",
    snip_cap: int = 240,
) -> tuple[list[dict[str, Any]], list[str]]:
    """Search raw binary evidence bytes for ASCII, UTF-16LE, or hex patterns with exact offsets."""
    buf = raw[:_MAX_BINARY_SCAN_BYTES]
    enc = str(encoding or "auto").strip().lower()
    half = max(24, snip_cap // 2)
    hits: list[dict[str, Any]] = []

    def _fmt_context(start: int, end: int) -> str:
        lo = max(0, start - half)
        hi = min(len(buf), end + half)
        chunk = "".join(chr(b) if 32 <= b <= 126 else "." for b in buf[lo:hi])
        prefix = "..." if lo > 0 else ""
        suffix = "..." if hi < len(buf) else ""
        return redact_secrets(f"{prefix}{chunk}{suffix}")[:snip_cap + 6]

    if enc == "hex" or needle.lower().startswith("hex:"):
        hex_str = needle[4:] if needle.lower().startswith("hex:") else needle
        cleaned = re.sub(r"[\s:_-]+", "", hex_str)
        try:
            target_b = bytes.fromhex(cleaned)
        except ValueError as exc:
            raise EvidenceSearchError(f"invalid hex search pattern: {exc}") from exc
        if not target_b:
            raise EvidenceSearchError("hex search pattern must be non-empty")
        pos = buf.find(target_b)
        while pos != -1 and len(hits) < 20:
            hits.append({
                "offset": pos,
                "offset_hex": f"0x{pos:x}",
                "encoding": "hex",
                "snippet": _fmt_context(pos, pos + len(target_b)),
            })
            pos = buf.find(target_b, pos + max(1, len(target_b)))
    elif regex:
        try:
            pat_b = re.compile(needle.encode("utf-8"), re.IGNORECASE)
        except re.error as exc:
            raise EvidenceSearchError(f"invalid binary regex pattern: {exc}") from exc
        for m in pat_b.finditer(buf):
            hits.append({
                "offset": m.start(),
                "offset_hex": f"0x{m.start():x}",
                "encoding": "ascii",
                "snippet": _fmt_context(m.start(), m.end()),
            })
            if len(hits) >= 20:
                break
    else:
        targets: list[tuple[str, bytes]] = []
        if enc in ("auto", "ascii"):
            targets.append(("ascii", needle.encode("utf-8")))
        if enc in ("auto", "utf16le"):
            targets.append(("utf16le", needle.encode("utf-16le")))
        buf_lower = buf.lower()
        for t_enc, t_bytes in targets:
            if not t_bytes:
                continue
            t_low = t_bytes.lower() if t_enc == "ascii" else t_bytes
            hay = buf_lower if t_enc == "ascii" else buf
            pos = hay.find(t_low)
            while pos != -1 and len(hits) < 20:
                hits.append({
                    "offset": pos,
                    "offset_hex": f"0x{pos:x}",
                    "encoding": t_enc,
                    "snippet": _fmt_context(pos, pos + len(t_bytes)),
                })
                pos = hay.find(t_low, pos + max(1, len(t_bytes)))

    hits.sort(key=lambda h: h["offset"])
    snippets = [f"@{h['offset_hex']} ({h['encoding']}): {h['snippet']}" for h in hits[:_MAX_SNIPPETS_PER_BLOB]]
    return hits[:20], snippets


def _is_likely_binary(raw: bytes) -> bool:
    if not raw:
        return False
    sample = raw[:2048]
    if b"\x00" in sample:
        return True
    try:
        sample.decode("utf-8")
        return False
    except UnicodeDecodeError:
        return True


def _query_evidence_fts5(
    store: EventStore,
    run_id: str,
    candidates: list[dict[str, Any]],
    needle: str,
    *,
    limit: int,
) -> tuple[dict[str, float], dict[str, str], int]:
    """Incrementally index unencrypted text blobs in sidecar FTS5 and rank via BM25."""
    if getattr(store, "_evidence_key", None) is not None or not fts5_available():
        return {}, {}, 0
    fts_path = evidence_fts5_path_for(getattr(store, "path", ":memory:"))
    if fts_path == ":memory:":
        return {}, {}, 0
    source_key = f"ev:{run_id}"
    idx = FTS5Index(fts_path)
    try:
        existing = idx.list_doc_stats(source=source_key)
        to_upsert: list[dict[str, Any]] = []
        newly_scanned = 0
        for row in candidates:
            sha = str(row.get("sha256") or "")
            if not sha:
                continue
            doc_id = f"{run_id}:{sha}"
            if doc_id in existing:
                continue
            raw = store.get_evidence(sha)
            if not raw:
                continue
            newly_scanned += 1
            if _is_likely_binary(raw):
                continue
            body_text = redact_secrets(_extract_searchable_text(raw))
            to_upsert.append({
                "doc_id": doc_id,
                "source": source_key,
                "category": str(row.get("tool") or ""),
                "title": _redact_url(str(row.get("url") or "")) if row.get("url") else "",
                "tags": f"{row.get('method') or ''} {row.get('status') or ''} {row.get('kind') or ''}".strip(),
                "body": body_text,
                "sha256": sha,
                "size_bytes": len(raw),
                "extra": {"sha256": sha},
            })
        if to_upsert:
            idx.upsert_many(to_upsert)
        hits = idx.search(needle, source=source_key, limit=max(10, limit * 4))
        scores: dict[str, float] = {}
        snippets: dict[str, str] = {}
        for h in hits:
            h_sha = str(h.get("sha256") or (h.get("extra") or {}).get("sha256") or "")
            if h_sha:
                scores[h_sha] = float(h.get("bm25_score") or h.get("score") or 0.0)
                if h.get("snippet"):
                    snippets[h_sha] = redact_secrets(str(h["snippet"]))
        return scores, snippets, newly_scanned
    except Exception:
        return {}, {}, 0
    finally:
        idx.close()


def search_run_evidence(
    store: EventStore,
    run_id: str,
    *,
    query: str,
    regex: bool = False,
    binary: bool = False,
    encoding: str = "auto",
    host: str = "",
    method: str = "",
    status: int | None = None,
    tool: str = "",
    limit: int = 25,
    snippet_chars: int = 240,
) -> dict[str, Any]:
    """Search across all stored evidence blobs for ``run_id``."""
    needle = str(query or "").strip()
    if not needle:
        raise EvidenceSearchError("query must be a non-empty string")
    if len(needle) > 500:
        raise EvidenceSearchError("query must be at most 500 characters")

    pattern: re.Pattern[str] | None = None
    if regex:
        try:
            pattern = re.compile(needle, re.IGNORECASE)
        except re.error as exc:
            raise EvidenceSearchError(f"invalid regex pattern: {exc}") from exc
    needle_lower = needle.lower()

    host_filter = str(host or "").strip().lower().rstrip(".")
    method_filter = str(method or "").strip().upper()
    tool_filter = str(tool or "").strip().lower()
    cap = max(1, min(int(limit), 100))
    snip_cap = max(60, min(int(snippet_chars), 800))
    half = max(24, snip_cap // 2)

    events = store.list_events(limit=1_000_000)
    seen_sha: set[str] = set()
    blobs_scanned = 0
    matches: list[dict[str, Any]] = []
    truncated = False

    # Harvest blob references from *every* event in this run, not only
    # harness.evidence_recorded / browser.network: browser fetch/screenshot
    # and hunt tool events store blobs under their own event types
    # (browser.fetch, browser.xss_probe, hunt.tool_call results, ...).
    # evidence.stored events carry sha + provenance for every put_evidence.
    hint_by_sha: dict[str, dict[str, Any]] = {}

    def _hint(sha: str) -> dict[str, Any]:
        return hint_by_sha.setdefault(sha, {})

    for ev in events:
        p0 = ev.payload or {}
        if p0.get("run_id") != run_id:
            continue
        for key in ("evidence_sha256", "sha256", "body_sha256"):
            sha0 = str(p0.get(key) or "")
            if not sha0:
                continue
            hint = _hint(sha0)
            for src_key, dst_key in (("url", "url"), ("final_url", "url"),
                                     ("page_url", "url"),
                                     ("method", "method"),
                                     ("status", "status"),
                                     ("http_status", "status"),
                                     ("tool", "tool"),
                                     ("intent_id", "intent_id"),
                                     ("kind", "kind")):
                if p0.get(src_key) not in (None, "") and not hint.get(dst_key):
                    hint[dst_key] = p0.get(src_key)
            if not hint.get("tool"):
                hint["tool"] = str(p0.get("action") or ev.event_type)
        if ev.event_type == "evidence.stored":
            sha0 = str(p0.get("sha256") or "")
            if sha0:
                hint = _hint(sha0)
                if p0.get("tool") and not hint.get("tool"):
                    hint["tool"] = p0.get("tool")

    extra_candidates: list[dict[str, Any]] = [
        {"sha256": sha, **hint} for sha, hint in hint_by_sha.items()
        if sha not in seen_sha
    ]

    # Collect all candidate metadata once so SQLite FTS5 BM25 can accelerate
    # non-regex, non-binary text searches without reading every blob twice.
    all_candidates: list[dict[str, Any]] = []
    seen_cand: set[str] = set()
    for ev in events:
        p = ev.payload or {}
        if p.get("run_id") != run_id:
            continue
        if ev.event_type == "harness.evidence_recorded":
            c_sha = str(p.get("sha256") or "")
            c_url = str(p.get("url") or "")
            c_method = str(p.get("method") or "").upper()
            c_status = p.get("http_status")
            c_tool = str(p.get("tool") or "")
            c_kind = str(p.get("kind") or "")
            c_intent = str(p.get("intent_id") or "")
            c_ident = p.get("identity_label")
        elif ev.event_type == "browser.network":
            c_sha = str(p.get("evidence_sha256") or "")
            recs = p.get("records") or []
            first_resp = next(
                (r for r in recs if isinstance(r, dict) and r.get("kind") == "response"),
                recs[0] if recs and isinstance(recs[0], dict) else {},
            )
            c_url = str(first_resp.get("url") or "")
            c_method = str(first_resp.get("request_method") or first_resp.get("method") or "").upper()
            c_status = first_resp.get("status")
            c_tool = "browser_network"
            c_kind = "response"
            c_intent = str(p.get("intent_id") or "")
            c_ident = None
        else:
            continue
        if not c_sha or c_sha in seen_cand:
            continue
        seen_cand.add(c_sha)
        all_candidates.append({
            "sha256": c_sha, "url": c_url, "method": c_method,
            "status": c_status, "tool": c_tool, "kind": c_kind,
            "intent_id": c_intent, "identity_label": c_ident,
        })
    for cand in extra_candidates:
        c_sha = str(cand.get("sha256") or "")
        if not c_sha or c_sha in seen_cand:
            continue
        seen_cand.add(c_sha)
        all_candidates.append(cand)

    fts_scores: dict[str, float] = {}
    fts_snippets: dict[str, str] = {}
    search_engine = "linear_scan"
    can_use_fts5 = (
        not regex
        and not binary
        and encoding == "auto"
        and not needle.lower().startswith("hex:")
        and len(all_candidates) > 0
    )
    if can_use_fts5:
        fts_scores, fts_snippets, _fts_indexed = _query_evidence_fts5(
            store, run_id, all_candidates, needle, limit=cap
        )
        if fts_scores:
            search_engine = "sqlite_fts5_bm25"

    if fts_scores:
        # Fast path: only inspect FTS5 BM25 candidate blobs matching filters
        ranked_cands = sorted(
            [c for c in all_candidates if str(c.get("sha256") or "") in fts_scores],
            key=lambda c: (-fts_scores[str(c["sha256"])], str(c["sha256"])),
        )
        for cand in ranked_cands:
            sha = str(cand.get("sha256") or "")
            ev_url = str(cand.get("url") or "")
            ev_method = str(cand.get("method") or "").upper()
            ev_status = cand.get("status")
            ev_tool = str(cand.get("tool") or "")
            ev_kind = str(cand.get("kind") or "")
            ev_host = (urllib.parse.urlsplit(ev_url).netloc or "").lower()
            if host_filter and ev_host != host_filter and not ev_host.startswith(host_filter + ":"):
                continue
            if method_filter and ev_method != method_filter:
                continue
            if status is not None and ev_status != int(status):
                continue
            if tool_filter and ev_tool.lower() != tool_filter:
                continue
            raw = store.get_evidence(sha)
            if not raw:
                continue
            blobs_scanned += 1
            haystack = _extract_searchable_text(raw)
            hay_lower = haystack.lower()
            hit_spans_f: list[tuple[int, int]] = []
            pos = hay_lower.find(needle_lower)
            while pos != -1:
                hit_spans_f.append((pos, pos + len(needle_lower)))
                if len(hit_spans_f) >= 20:
                    break
                pos = hay_lower.find(needle_lower, pos + max(1, len(needle_lower)))
            if len(matches) >= cap:
                truncated = True
                break
            if hit_spans_f:
                snips_f: list[str] = []
                for start, end in hit_spans_f[:_MAX_SNIPPETS_PER_BLOB]:
                    lo = max(0, start - half)
                    hi = min(len(haystack), end + half)
                    chunk = haystack[lo:hi].replace("\r", " ").replace("\n", " ")
                    prefix = "..." if lo > 0 else ""
                    suffix = "..." if hi < len(haystack) else ""
                    snips_f.append(redact_secrets(f"{prefix}{chunk}{suffix}")[:snip_cap + 6])
                m_cnt = len(hit_spans_f)
            else:
                snips_f = [fts_snippets[sha]] if fts_snippets.get(sha) else []
                m_cnt = 1
            matches.append({
                "evidence_ref": f"sha256:{sha}",
                "sha256": sha,
                "intent_id": str(cand.get("intent_id") or ""),
                "kind": ev_kind,
                "tool": ev_tool,
                "url": _redact_url(ev_url) if ev_url else "",
                "method": ev_method or None,
                "http_status": ev_status,
                "identity_label": cand.get("identity_label"),
                "bm25_score": fts_scores[sha],
                "match_count": m_cnt,
                "snippets": snips_f,
            })
        if matches:
            return {
                "run_id": run_id,
                "query": needle,
                "regex": False,
                "search_engine": search_engine,
                "blobs_scanned": blobs_scanned,
                "match_count": len(matches),
                "truncated": truncated,
                "matches": matches,
                "_untrusted": True,
            }
        # Fall through to linear scan if filter eliminated FTS5 hits (e.g. binary blobs)
        search_engine = "linear_scan"

    for ev in events:
        p = ev.payload or {}
        if p.get("run_id") != run_id:
            continue
        if ev.event_type == "harness.evidence_recorded":
            sha = str(p.get("sha256") or "")
            ev_url = str(p.get("url") or "")
            ev_method = str(p.get("method") or "").upper()
            ev_status = p.get("http_status")
            ev_tool = str(p.get("tool") or "")
            ev_kind = str(p.get("kind") or "")
        elif ev.event_type == "browser.network":
            sha = str(p.get("evidence_sha256") or "")
            recs = p.get("records") or []
            first_resp = next(
                (r for r in recs if isinstance(r, dict) and r.get("kind") == "response"),
                recs[0] if recs and isinstance(recs[0], dict) else {},
            )
            ev_url = str(first_resp.get("url") or "")
            ev_method = str(first_resp.get("request_method") or first_resp.get("method") or "").upper()
            ev_status = first_resp.get("status")
            ev_tool = "browser_network"
            ev_kind = "response"
        else:
            continue
        if not sha or sha in seen_sha:
            continue
        seen_sha.add(sha)

        ev_host = (urllib.parse.urlsplit(ev_url).netloc or "").lower()

        if host_filter and ev_host != host_filter and not ev_host.startswith(host_filter + ":"):
            continue
        if method_filter and ev_method != method_filter:
            continue
        if status is not None and ev_status != int(status):
            continue
        if tool_filter and ev_tool.lower() != tool_filter:
            continue

        raw = store.get_evidence(sha)
        if not raw:
            continue
        blobs_scanned += 1
        use_bin = bool(binary or encoding != "auto" or needle.lower().startswith("hex:") or _is_likely_binary(raw))
        if use_bin:
            bin_hits, binary_snippets = _search_binary_bytes(
                raw, needle, regex=regex, encoding=encoding, snip_cap=snip_cap
            )
            if not bin_hits:
                continue
            if len(matches) >= cap:
                truncated = True
                break
            matches.append({
                "evidence_ref": f"sha256:{sha}",
                "sha256": sha,
                "intent_id": str(p.get("intent_id") or ""),
                "kind": ev_kind,
                "tool": ev_tool,
                "url": _redact_url(ev_url) if ev_url else "",
                "method": ev_method or None,
                "http_status": ev_status,
                "identity_label": p.get("identity_label"),
                "binary_mode": True,
                "match_count": len(bin_hits),
                "offsets": [
                    {"offset": h["offset"], "offset_hex": h["offset_hex"], "encoding": h["encoding"]}
                    for h in bin_hits
                ],
                "snippets": binary_snippets,
            })
            continue
        haystack = _extract_searchable_text(raw)

        hit_spans: list[tuple[int, int]] = []
        if pattern is not None:
            for m in pattern.finditer(haystack):
                hit_spans.append((m.start(), m.end()))
                if len(hit_spans) >= 20:
                    break
        else:
            hay_lower = haystack.lower()
            pos = hay_lower.find(needle_lower)
            while pos != -1:
                hit_spans.append((pos, pos + len(needle_lower)))
                if len(hit_spans) >= 20:
                    break
                pos = hay_lower.find(needle_lower, pos + max(1, len(needle_lower)))

        if not hit_spans:
            continue
        if len(matches) >= cap:
            truncated = True
            break

        snippets: list[str] = []
        for start, end in hit_spans[:_MAX_SNIPPETS_PER_BLOB]:
            lo = max(0, start - half)
            hi = min(len(haystack), end + half)
            chunk = haystack[lo:hi].replace("\r", " ").replace("\n", " ")
            prefix = "..." if lo > 0 else ""
            suffix = "..." if hi < len(haystack) else ""
            snippets.append(redact_secrets(f"{prefix}{chunk}{suffix}")[:snip_cap + 6])

        matches.append({
            "evidence_ref": f"sha256:{sha}",
            "sha256": sha,
            "intent_id": str(p.get("intent_id") or ""),
            "kind": ev_kind,
            "tool": ev_tool,
            "url": _redact_url(ev_url) if ev_url else "",
            "method": ev_method or None,
            "http_status": ev_status,
            "identity_label": p.get("identity_label"),
            "match_count": len(hit_spans),
            "snippets": snippets,
        })

    # Second pass: blobs referenced by any other event type in this run
    # (browser.fetch, tool results, evidence.stored provenance, ...).
    for cand in extra_candidates:
        sha = str(cand.get("sha256") or "")
        if not sha or sha in seen_sha:
            continue
        seen_sha.add(sha)
        ev_url = str(cand.get("url") or "")
        ev_method = str(cand.get("method") or "").upper()
        ev_status = cand.get("status")
        ev_tool = str(cand.get("tool") or "")
        ev_kind = str(cand.get("kind") or "")
        if not ev_tool:
            try:
                prov = store.evidence_provenance(sha)
            except Exception:
                prov = []
            ev_tool = str(prov[0].get("tool") or "") if prov else ""
        ev_host = (urllib.parse.urlsplit(ev_url).netloc or "").lower()
        if host_filter and ev_host != host_filter \
                and not ev_host.startswith(host_filter + ":"):
            continue
        if method_filter and ev_method != method_filter:
            continue
        if status is not None and ev_status != int(status):
            continue
        if tool_filter and ev_tool.lower() != tool_filter:
            continue
        raw = store.get_evidence(sha)
        if not raw:
            continue
        blobs_scanned += 1
        use_bin2 = bool(binary or encoding != "auto" or needle.lower().startswith("hex:") or _is_likely_binary(raw))
        if use_bin2:
            bin_hits2, binary_snippets2 = _search_binary_bytes(
                raw, needle, regex=regex, encoding=encoding, snip_cap=snip_cap
            )
            if not bin_hits2:
                continue
            if len(matches) >= cap:
                truncated = True
                break
            matches.append({
                "evidence_ref": f"sha256:{sha}",
                "sha256": sha,
                "intent_id": str(cand.get("intent_id") or ""),
                "kind": ev_kind,
                "tool": ev_tool,
                "url": _redact_url(ev_url) if ev_url else "",
                "method": ev_method or None,
                "http_status": ev_status,
                "identity_label": None,
                "binary_mode": True,
                "match_count": len(bin_hits2),
                "offsets": [
                    {"offset": h["offset"], "offset_hex": h["offset_hex"], "encoding": h["encoding"]}
                    for h in bin_hits2
                ],
                "snippets": binary_snippets2,
            })
            continue
        haystack = _extract_searchable_text(raw)
        hit_spans2: list[tuple[int, int]] = []
        if pattern is not None:
            for m in pattern.finditer(haystack):
                hit_spans2.append((m.start(), m.end()))
                if len(hit_spans2) >= 20:
                    break
        else:
            hay_lower = haystack.lower()
            pos = hay_lower.find(needle_lower)
            while pos != -1:
                hit_spans2.append((pos, pos + len(needle_lower)))
                if len(hit_spans2) >= 20:
                    break
                pos = hay_lower.find(needle_lower, pos + max(1, len(needle_lower)))
        if not hit_spans2:
            continue
        if len(matches) >= cap:
            truncated = True
            break
        snippets2: list[str] = []
        for start, end in hit_spans2[:_MAX_SNIPPETS_PER_BLOB]:
            lo = max(0, start - half)
            hi = min(len(haystack), end + half)
            chunk = haystack[lo:hi].replace("\r", " ").replace("\n", " ")
            prefix = "..." if lo > 0 else ""
            suffix = "..." if hi < len(haystack) else ""
            snippets2.append(redact_secrets(f"{prefix}{chunk}{suffix}")[:snip_cap + 6])
        matches.append({
            "evidence_ref": f"sha256:{sha}",
            "sha256": sha,
            "intent_id": str(cand.get("intent_id") or ""),
            "kind": ev_kind,
            "tool": ev_tool,
            "url": _redact_url(ev_url) if ev_url else "",
            "method": ev_method or None,
            "http_status": ev_status,
            "identity_label": None,
            "match_count": len(hit_spans2),
            "snippets": snippets2,
        })

    return {
        "run_id": run_id,
        "query": needle,
        "regex": bool(regex),
        "search_engine": search_engine,
        "blobs_scanned": blobs_scanned,
        "match_count": len(matches),
        "truncated": truncated,
        "matches": matches,
        "_untrusted": True,
    }


def _har_headers(raw_hdrs: Any) -> list[dict[str, str]]:
    if not isinstance(raw_hdrs, dict):
        return []
    out: list[dict[str, str]] = []
    for k, v in sorted(raw_hdrs.items(), key=lambda kv: str(kv[0]).lower()):
        name = str(k)
        val = "[REDACTED]" if name.lower() in _SENSITIVE_HDR_LOWER else redact_secrets(str(v))
        out.append({"name": name, "value": val})
    return out


def _har_query_string(url: str) -> list[dict[str, str]]:
    safe_url = _redact_url(url)
    parsed = urllib.parse.urlsplit(safe_url)
    return [
        {"name": k, "value": v}
        for k, v in urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)
    ]


def export_run_har(
    store: EventStore,
    run_id: str,
    *,
    host: str = "",
    limit: int = 200,
) -> dict[str, Any]:
    """Export sanitized HAR 1.2 entries from EventStore HTTP & browser observations."""
    host_filter = str(host or "").strip().lower().rstrip(".")
    cap = max(1, min(int(limit), 1000))
    events = store.list_events(limit=1_000_000)

    entries: list[dict[str, Any]] = []
    hosts_seen: set[str] = set()
    seen_shas: set[str] = set()
    truncated = False

    def _add_entry(
        *,
        started_iso: str,
        elapsed_ms: float,
        method: str,
        url: str,
        req_headers: Any,
        req_body: str | None,
        status: int,
        resp_headers: Any,
        resp_body: str,
        content_type: str,
        comment: str,
    ) -> None:
        nonlocal truncated
        if not url:
            return
        safe_url = _redact_url(url)
        ehost = (urllib.parse.urlsplit(safe_url).netloc or "").lower()
        if host_filter and ehost != host_filter and not ehost.startswith(host_filter + ":"):
            return
        if len(entries) >= cap:
            truncated = True
            return
        if ehost:
            hosts_seen.add(ehost)
        safe_resp_body = redact_secrets(resp_body)[:65_536]
        safe_req_body = redact_secrets(req_body)[:16_384] if req_body else ""
        req_obj: dict[str, Any] = {
            "method": str(method or "GET").upper(),
            "url": safe_url,
            "httpVersion": "HTTP/1.1",
            "cookies": [],
            "headers": _har_headers(req_headers),
            "queryString": _har_query_string(safe_url),
            "headersSize": -1,
            "bodySize": len(safe_req_body.encode("utf-8")),
        }
        if safe_req_body:
            req_obj["postData"] = {
                "mimeType": "text/plain",
                "text": safe_req_body,
            }
        resp_obj: dict[str, Any] = {
            "status": int(status or 0),
            "statusText": "",
            "httpVersion": "HTTP/1.1",
            "cookies": [],
            "headers": _har_headers(resp_headers),
            "content": {
                "size": len(safe_resp_body.encode("utf-8")),
                "mimeType": str(content_type or "application/octet-stream"),
                "text": safe_resp_body,
            },
            "redirectURL": "",
            "headersSize": -1,
            "bodySize": len(safe_resp_body.encode("utf-8")),
        }
        entries.append({
            "startedDateTime": started_iso,
            "time": round(max(0.0, float(elapsed_ms or 0.0)), 2),
            "request": req_obj,
            "response": resp_obj,
            "cache": {},
            "timings": {"send": 0, "wait": round(max(0.0, float(elapsed_ms or 0.0)), 2), "receive": 0},
            "comment": comment,
        })

    for ev in events:
        p = ev.payload or {}
        if p.get("run_id") != run_id:
            continue
        ts = _iso_utc(getattr(ev, "ts", None) or getattr(ev, "created_at", None))
        if ev.event_type == "harness.evidence_recorded":
            tool = str(p.get("tool") or "")
            sha = str(p.get("sha256") or "")
            if not sha or sha in seen_shas:
                continue
            if tool == "harness_http_observation":
                seen_shas.add(sha)
                raw = store.get_evidence(sha)
                if not raw:
                    continue
                try:
                    obs = json.loads(raw.decode("utf-8", errors="replace"))
                except Exception:
                    continue
                if not isinstance(obs, dict):
                    continue
                _add_entry(
                    started_iso=ts,
                    elapsed_ms=float(obs.get("elapsed_ms") or 0.0),
                    method=str(obs.get("method") or p.get("method") or "GET"),
                    url=str(obs.get("request_url") or p.get("url") or ""),
                    req_headers=obs.get("request_headers"),
                    req_body=obs.get("request_body"),
                    status=int(obs.get("status") or p.get("http_status") or 0),
                    resp_headers=obs.get("response_headers"),
                    resp_body=str(obs.get("body") or ""),
                    content_type=str(obs.get("content_type") or ""),
                    comment=f"intent={p.get('intent_id', '')} tool={tool} ref=sha256:{sha}",
                )
            elif tool == "harness_browser_observation" and p.get("browser_action") == "fetch":
                seen_shas.add(sha)
                raw = store.get_evidence(sha)
                if not raw:
                    continue
                try:
                    env_obj = json.loads(raw.decode("utf-8", errors="replace"))
                except Exception:
                    continue
                res = (env_obj.get("result") or {}) if isinstance(env_obj, dict) else {}
                if not isinstance(res, dict):
                    continue
                _add_entry(
                    started_iso=ts,
                    elapsed_ms=0.0,
                    method=str(res.get("method") or "GET"),
                    url=str(res.get("url") or p.get("url") or ""),
                    req_headers={},
                    req_body=None,
                    status=int(res.get("status") or 0),
                    resp_headers=res.get("headers"),
                    resp_body=str(res.get("body") or ""),
                    content_type=str((res.get("headers") or {}).get("Content-Type") or "application/json"),
                    comment=f"intent={p.get('intent_id', '')} tool=browser_fetch ref=sha256:{sha}",
                )
        elif ev.event_type == "browser.network":
            b_sha = str(p.get("evidence_sha256") or "")
            recs = p.get("records") or []
            if b_sha and not any(
                isinstance(r, dict) and (r.get("headers") or r.get("body_preview") or r.get("post_data"))
                for r in recs
            ):
                raw_blob = store.get_evidence(b_sha)
                if raw_blob:
                    try:
                        loaded = json.loads(raw_blob.decode("utf-8", errors="replace"))
                        if isinstance(loaded, list):
                            recs = loaded
                    except Exception:
                        pass
            req_by_url: dict[str, dict[str, Any]] = {}
            for rec in recs:
                if isinstance(rec, dict) and rec.get("kind") == "request" and rec.get("url"):
                    req_by_url[str(rec["url"])] = rec
            for rec in recs:
                if not isinstance(rec, dict) or rec.get("kind") != "response":
                    continue
                r_url = str(rec.get("url") or "")
                paired = req_by_url.get(r_url, {})
                resp_hdrs = rec.get("headers") or {}
                ctype = str(
                    rec.get("content_type")
                    or next((v for k, v in resp_hdrs.items() if str(k).lower() == "content-type"), "")
                    or "application/octet-stream"
                )
                _add_entry(
                    started_iso=ts,
                    elapsed_ms=0.0,
                    method=str(rec.get("request_method") or paired.get("method") or "GET"),
                    url=r_url,
                    req_headers=paired.get("headers") or {},
                    req_body=paired.get("post_data"),
                    status=int(rec.get("status") or 0),
                    resp_headers=resp_hdrs,
                    resp_body=str(rec.get("body_preview") or ""),
                    content_type=ctype,
                    comment=f"intent={p.get('intent_id', '')} tool=browser_network ref=sha256:{b_sha}",
                )

    har = {
        "log": {
            "version": "1.2",
            "creator": {"name": "LASR", "version": __version__},
            "pages": [],
            "entries": entries,
            "comment": f"Sanitized LASR EventStore HAR export for run {run_id}",
        }
    }
    return {
        "run_id": run_id,
        "entry_count": len(entries),
        "truncated": truncated,
        "hosts": sorted(hosts_seen),
        "har": har,
    }
