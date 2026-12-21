"""Source retrieval, bundled packs, trace search, and blackboard tools."""
from __future__ import annotations

import hashlib
import time
import urllib.request
from contextlib import nullcontext
from typing import Any
from urllib.parse import urlsplit

from .blackboard import BlackboardError
from .knowledge import (MAX_SOURCE_BYTES, bundled_source_path, chunk_text,
                        select_chunks, verify_sha256)
from .network_guard import (GuardedHTTPHandler, GuardedHTTPSHandler,
                            NetworkBlockedError)
from .packs import MAX_SEARCH_LIMIT, PackError, get_default_pack_library
from .proxy import ForcedProxyHandler
from .tools_base import MAX_PACK_READ_CHARS, ToolExecutorState


class KnowledgeToolsMixin(ToolExecutorState):
    def _fetch_source(self, args: dict[str, Any],
                      context: dict[str, Any] | None = None) -> dict[str, Any]:
        context = context or {}
        index = self.source_index
        if index is None:
            return {"error": "no_source_index", "tool": "fetch_source",
                    "message": "fetch_source needs a configured source index"}
        name = str(args.get("name") or "").strip()
        query = str(args.get("query") or "").strip()
        selected_by = str(args.get("_selected_by") or "explicit")
        entry = index.get(name) if name else None
        if entry is None and not name:
            bug_class = str(args.get("bug_class") or "").strip().lower()
            if not bug_class:
                try:
                    from .coverage import classify_text
                    classes = classify_text(query)
                    bug_class = (classes[0] if classes and classes[0] != "other"
                                 else "")
                except Exception:
                    bug_class = ""
            entry = index.select(query, bug_class=bug_class) if query else None
            if entry is not None:
                selected_by = "router"
        if entry is None:
            return {"error": "unknown_source", "tool": "fetch_source",
                    "name": name,
                    "message": f"source {name!r} is not in the source manifest"}
        if selected_by == "router":
            self.store.append("knowledge.route_selected", {
                "run_id": self.run_id, "query": query,
                "selected": entry.name, "candidates": len(index.entries),
                "intent_id": context.get("intent_id"),
                "role": context.get("role"),
                "model": context.get("model", "")})
        timeout = max(1.0, min(float(args.get("timeout") or 30), 120.0))
        max_bytes = max(1024, min(int(args.get("max_bytes") or MAX_SOURCE_BYTES),
                                  MAX_SOURCE_BYTES))
        headers = {self.identify[0]: self.identify[1],
                   "User-Agent": "LASR-hunt/0.6 (autonomous security research)"}
        source_parts = urlsplit(entry.source_url)
        source_host = (source_parts.hostname or "").lower().rstrip(".")
        pacer = self.pacer or getattr(self.gate, "pacer", None)
        started = time.monotonic()
        local_path = bundled_source_path(entry.source_url)
        bundled = local_path is not None
        resp_headers: dict[str, str] = {}
        status = 200
        content_type = "text/plain; charset=utf-8"
        raw: bytes
        if local_path is not None:
            try:
                raw = local_path.read_bytes()
            except OSError as exc:
                return {"error": "fetch_failed", "tool": "fetch_source",
                        "name": entry.name, "source_url": entry.source_url,
                        "message": str(exc)}
            if len(raw) > max_bytes:
                return {"error": "source_too_large", "tool": "fetch_source",
                        "name": entry.name, "source_url": entry.source_url,
                        "max_bytes": max_bytes}
        else:
            try:
                source_port = source_parts.port or (
                    443 if source_parts.scheme == "https" else 80)
            except ValueError:
                source_port = None
            blocked = self._blocked_network(source_host, source_port, context,
                                            tool="fetch_source",
                                            url=entry.source_url)
            if blocked is not None:
                return {**blocked, "tool": "fetch_source",
                        "name": entry.name,
                        "source_url": entry.source_url}
            if pacer is not None:
                paused = pacer.paused(source_host)
                if paused is not None:
                    return {"error": "host_paused", "tool": "fetch_source",
                            "name": entry.name, "source_url": entry.source_url,
                            "host": source_host,
                            "retry_after_seconds": paused["retry_after_seconds"],
                            "message": (f"host {source_host} is paused after "
                                        "repeated blocks; retry later")}
            request = urllib.request.Request(entry.source_url, headers=headers,
                                             method="GET")

            class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
                def redirect_request(self, req, fp, code, msg, hdrs, newurl):  # noqa: ANN001
                    return None

            handlers: list[Any] = []
            if self.proxy_url:
                handlers.append(ForcedProxyHandler(self.proxy_url))
            elif self.network_guard is not None:
                handlers.append(GuardedHTTPHandler(self.network_guard, self.scope))
                handlers.append(GuardedHTTPSHandler(self.network_guard, self.scope))
            handlers.append(_NoRedirectHandler())
            opener = urllib.request.build_opener(*handlers)
            slot = pacer.slot(source_host) if pacer is not None else nullcontext()
            with slot:
                try:
                    with opener.open(request, timeout=timeout) as response:
                        raw = response.read(max_bytes + 1)
                        content_type = response.headers.get("Content-Type", "text/plain")
                        status = response.status
                        resp_headers = dict(response.headers.items())
                except urllib.error.HTTPError as exc:
                    if pacer is not None:
                        pacer.observe(source_host, exc.code,
                                      dict(exc.headers.items()) if exc.headers else {})
                    return {"error": "fetch_failed", "tool": "fetch_source",
                            "name": entry.name, "source_url": entry.source_url,
                            "status": exc.code, "message": str(exc)}
                except (urllib.error.URLError, TimeoutError, OSError) as exc:
                    blocked_error = getattr(exc, "reason", None)
                    if isinstance(blocked_error, NetworkBlockedError):
                        reason = blocked_error.reason
                        blocked_result = {
                            "error": reason, "reason": reason,
                            "host": source_host, "url": entry.source_url,
                            "message": (f"network guard blocked destination: "
                                        f"{reason}")}
                        self.store.append("hunt.network_blocked", {
                            "run_id": self.run_id, "tool": "fetch_source",
                            **blocked_result,
                            "intent_id": context.get("intent_id"),
                            "role": context.get("role")})
                        return {**blocked_result, "tool": "fetch_source",
                                "name": entry.name,
                                "source_url": entry.source_url}
                    return {"error": "fetch_failed", "tool": "fetch_source",
                            "name": entry.name, "source_url": entry.source_url,
                            "message": str(exc)}
        if pacer is not None and not bundled:
            pacer.observe(source_host, status, resp_headers)
        if len(raw) > max_bytes:
            return {"error": "source_too_large", "tool": "fetch_source",
                    "name": entry.name, "source_url": entry.source_url,
                    "max_bytes": max_bytes}
        actual_sha = hashlib.sha256(raw).hexdigest()
        if not verify_sha256(raw, entry.sha256):
            rejected_digest = self._put_evidence(
                raw, content_type, "fetch_source", context)
            self.store.append("knowledge.hash_mismatch", {
                "run_id": self.run_id, "name": entry.name,
                "source_url": entry.source_url,
                "expected_sha256": entry.sha256,
                "actual_sha256": actual_sha,
                "evidence_sha256": rejected_digest,
                "intent_id": context.get("intent_id"),
                "role": context.get("role")})
            return {"error": "hash_mismatch", "tool": "fetch_source",
                    "name": entry.name, "source_url": entry.source_url,
                    "expected_sha256": entry.sha256,
                    "actual_sha256": actual_sha,
                    "evidence_sha256": rejected_digest,
                    "message": "source bytes did not match the pinned sha256; rejected"}
        digest = self._put_evidence(raw, content_type, "fetch_source", context)
        text = raw.decode("utf-8", "replace")
        chunk_query = query or f"{entry.use} {entry.when_used}"
        max_chunks = max(1, min(int(args.get("max_chunks") or 3), 8))
        chunks = select_chunks(text, chunk_query, limit=max_chunks)
        total_chunks = len(chunk_text(text))
        self.store.append("knowledge.source_fetched", {
            "run_id": self.run_id, "name": entry.name,
            "source_url": entry.source_url,
            "sha256": actual_sha, "evidence_sha256": digest,
            "byte_length": len(raw), "chunks_returned": len(chunks),
            "total_chunks": total_chunks, "query": chunk_query,
            "chunk_sha256": [
                hashlib.sha256(
                    str(chunk.get("text") if isinstance(chunk, dict) else chunk)
                    .encode("utf-8")).hexdigest()
                for chunk in chunks],
            "chunk_chars": [
                len(str(chunk.get("text") if isinstance(chunk, dict) else chunk))
                for chunk in chunks],
            "selected_by": selected_by, "attribution": entry.attribution,
            "intent_id": context.get("intent_id"),
            "role": context.get("role"),
            "model": context.get("model", "")})
        return {"name": entry.name, "source_url": entry.source_url,
                "sha256": actual_sha, "verified": True,
                "evidence_sha256": digest, "attribution": entry.attribution,
                "chunks": chunks, "chunk_count": len(chunks),
                "total_chunks": total_chunks, "selected_by": selected_by,
                "byte_length": len(raw), "bundled": bundled,
                "elapsed_seconds": round(time.monotonic() - started, 3)}

    def _knowledge_retrieve(self, args: dict[str, Any],
                            context: dict[str, Any] | None = None) -> dict[str, Any]:
        context = context or {}
        index = self.source_index
        if index is None:
            return {"error": "no_source_index", "tool": "knowledge_retrieve",
                    "label": "no_source_index_configured",
                    "message": "knowledge_retrieve needs a configured source index"}
        query = str(args.get("query") or "").strip()
        if not query:
            return {"error": "query_required", "tool": "knowledge_retrieve",
                    "label": "missing_query"}
        bug_class = str(args.get("bug_class") or "").strip().lower()
        if not bug_class:
            from .coverage import classify_text
            classes = classify_text(query)
            bug_class = (classes[0] if classes and classes[0] != "other" else "")
        entry = index.select(query, bug_class=bug_class)
        if entry is None:
            result = {"error": "no_source_match", "tool": "knowledge_retrieve",
                      "query": query, "label": "no_manifest_entry_matched"}
            self.store.append("knowledge.retrieval_result", {
                "run_id": self.run_id, "tool": "knowledge_retrieve",
                "query": query, "bug_class": bug_class,
                "selected": "", "retrieved": False,
                "label": "no_manifest_entry_matched",
                "intent_id": context.get("intent_id"),
                "role": context.get("role"),
                "model": context.get("model", "")})
            return result
        fetch_args = {"name": entry.name, "query": query,
                      "max_chunks": int(args.get("max_chunks") or 3),
                      "_selected_by": "router"}
        result = self._fetch_source(fetch_args, context)
        if result.get("error"):
            result = {**result, "retrieval_tool": "knowledge_retrieve",
                      "label": "retrieval_failed_no_chunks_verified"}
        else:
            result = {**result, "retrieval_tool": "knowledge_retrieve",
                      "label": "source_chunks_hash_verified"}
        self.store.append("knowledge.retrieval_result", {
            "run_id": self.run_id, "tool": "knowledge_retrieve",
            "query": query, "bug_class": bug_class,
            "selected": entry.name,
            "retrieved": "error" not in result,
            "label": result.get("label", ""),
            "chunks_returned": int(result.get("chunk_count") or 0),
            "intent_id": context.get("intent_id"),
            "role": context.get("role"),
            "model": context.get("model", "")})
        return result

    def _pack_library(self) -> Any:
        if self.pack_library is not None:
            return self.pack_library
        return get_default_pack_library()

    @staticmethod
    def _pack_error(tool: str, exc: PackError, **extra: Any) -> dict[str, Any]:
        message = str(exc)
        code = message.split(":", 1)[0].strip()
        if code in {"unknown_pack", "unknown_item"}:
            return {"error": code, "tool": tool, "message": message, **extra}
        return {"error": "pack_integrity_error", "tool": tool,
                "message": "bundled pack failed integrity validation",
                **extra}

    def _search_packs(self, args: dict[str, Any],
                      context: dict[str, Any] | None = None) -> dict[str, Any]:
        query = str(args.get("query") or "").strip()
        if not query:
            return {"error": "missing_query", "tool": "search_packs",
                    "message": "search_packs needs a non-empty query"}
        pack = str(args.get("pack") or "").strip()
        domain = str(args.get("domain") or "").strip()
        try:
            raw_limit = args.get("limit")
            limit = int(5 if raw_limit is None or raw_limit == "" else raw_limit)
        except (TypeError, ValueError):
            return {"error": "invalid_limit", "tool": "search_packs",
                    "message": "limit must be an integer"}
        limit = max(1, min(limit, MAX_SEARCH_LIMIT))
        try:
            results = self._pack_library().search(
                query, pack=pack, domain=domain, limit=limit)
        except PackError as exc:
            return self._pack_error("search_packs", exc, pack=pack)
        return {"offline": True, "tool": "search_packs",
                "query": query[:500], "pack": pack, "domain": domain,
                "count": len(results), "results": results,
                "_untrusted": True}

    def _read_pack(self, args: dict[str, Any],
                   context: dict[str, Any] | None = None) -> dict[str, Any]:
        item_id = str(args.get("item_id") or "").strip()
        if not item_id:
            return {"error": "missing_item_id", "tool": "read_pack",
                    "message": "read_pack needs an item_id"}
        query = str(args.get("query") or "").strip()
        try:
            raw_offset = args.get("offset")
            offset = int(0 if raw_offset is None or raw_offset == "" else raw_offset)
            raw_chars = args.get("max_chars")
            max_chars = int(MAX_PACK_READ_CHARS if raw_chars is None
                            or raw_chars == "" else raw_chars)
        except (TypeError, ValueError):
            return {"error": "invalid_arguments", "tool": "read_pack",
                    "message": "offset and max_chars must be integers"}
        offset = max(0, offset)
        max_chars = max(1, min(max_chars, MAX_PACK_READ_CHARS))
        try:
            result = self._pack_library().read(
                item_id, query=query, offset=offset, max_chars=max_chars)
        except PackError as exc:
            return self._pack_error("read_pack", exc, item_id=item_id)
        return {**result, "tool": "read_pack", "_untrusted": True}

    def _search_trace(self, args: dict[str, Any],
                      context: dict[str, Any] | None = None) -> dict[str, Any]:
        from .skills import search_trace
        result = search_trace(
            self.store,
            query=str(args.get("query") or ""),
            run_id=self.run_id,
            tool=str(args.get("tool") or ""),
            intent_id=str(args.get("intent_id") or ""),
            kind=str(args.get("kind") or ""),
            limit=int(args.get("limit") or 10),
            max_snippet=int(args.get("max_snippet") or 400))
        result["_untrusted"] = True
        return result

    def _abstain(self, args: dict[str, Any], context: dict[str, Any] | None = None) -> dict[str, Any]:
        reason = str(args.get("reason") or "").strip()
        if not reason:
            return {"error": "reason_required",
                    "message": "abstain requires a concrete reason"}
        status = str(args.get("status") or "insufficient_evidence").strip().lower()
        if status not in {"unknown", "insufficient_evidence"}:
            return {"error": "invalid_abstention_status",
                    "allowed": ["unknown", "insufficient_evidence"]}
        raw_missing = args.get("missing_evidence") or []
        if isinstance(raw_missing, str):
            raw_missing = [raw_missing]
        if not isinstance(raw_missing, list):
            return {"error": "invalid_missing_evidence",
                    "message": "missing_evidence must be a list of strings"}
        missing = [str(item).strip() for item in raw_missing
                   if str(item).strip()]
        context = context or {}
        payload = {
            "run_id": self.run_id, "intent_id": context.get("intent_id"),
            "role": context.get("role"),
            "model": str(context.get("model") or ""),
            "reason": reason[:2000], "missing_evidence": missing,
            "status": status}
        self.store.append("hunt.abstention", payload)
        return {"recorded": True, "status": status,
                "missing_evidence": missing}

    def _add_note(self, args: dict[str, Any], context: dict[str, Any] | None = None) -> dict[str, Any]:
        context = context or {}
        try:
            entry = self.blackboard.add_note(
                str(args.get("text") or ""),
                category=str(args.get("category") or "note"),
                kind=args.get("kind"),
                source=str(args.get("source") or ""),
                confidence=str(args.get("confidence") or ""),
                evidence_sha256=str(args.get("evidence_sha256") or ""),
                quote=str(args.get("evidence_quote") or ""),
                intent_id=context.get("intent_id"),
                role=context.get("role"),
                identity=str(args.get("identity") or ""),
                method=str(args.get("method") or ""),
                endpoint=str(args.get("endpoint") or ""),
                status=args.get("status"),
                conditions=args.get("conditions") if isinstance(
                    args.get("conditions"), dict) else None,
                untested_identities=args.get("untested_identities"),
                verdict=str(args.get("verdict") or ""))
        except BlackboardError as exc:
            return {"error": exc.code, "message": exc.message}
        return {"recorded": True, "kind": entry["kind"],
                "id": entry["id"], "category": entry.get("category", "note")}
