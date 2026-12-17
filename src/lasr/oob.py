"""Deterministic out-of-band (OOB) interaction correlator.

The operator configures an OOB base URL (``--oob-base`` or
``LASR_OOB_BASE``). ``oob_issue`` mints a unique token and callback URL
for a payload; ``oob_poll`` fetches an operator-supplied interaction feed
through the normal execution gate (scope, policy, identification header,
evidence) and correlates known tokens found in the feed. Correlation is
plain substring matching over bounded, secret-redacted text, not a
verdict: an interaction is evidence that a callback happened, not proof
of exploitability by itself.
"""
from __future__ import annotations

import json
import threading
import uuid
from typing import Any
from urllib.parse import urlsplit

from .secret_hygiene import redact_secrets

MAX_TOKENS = 500
MAX_MATCHES = 100
MAX_SNIPPET_CHARS = 300
MAX_FEED_CHARS = 200_000


class OobCorrelator:
    def __init__(self, store: Any, run_id: str, base_url: str = ""):
        self.store = store
        self.run_id = run_id
        self.base_url = str(base_url or "").strip().rstrip("/")
        if self.base_url:
            parsed = urlsplit(self.base_url)
            if parsed.scheme not in {"http", "https"} or not parsed.hostname:
                raise ValueError("OOB base URL must be an absolute http(s) URL")
        self._lock = threading.Lock()
        self._tokens: dict[str, dict[str, Any]] = {}
        self._seen: set[tuple[str, str]] = set()
        self._loaded = False

    def _ensure_loaded(self) -> None:
        with self._lock:
            if self._loaded:
                return
            self._loaded = True
            try:
                events = self.store.list_events(limit=1_000_000)
            except Exception:
                return
            for event in events:
                payload = event.payload or {}
                if payload.get("run_id") != self.run_id:
                    continue
                if event.event_type == "oob.token":
                    token = str(payload.get("token") or "")
                    if token and len(self._tokens) < MAX_TOKENS:
                        self._tokens[token] = {
                            "token": token,
                            "callback_url": str(payload.get("callback_url") or ""),
                            "label": str(payload.get("label") or ""),
                        }
                elif event.event_type == "oob.interaction":
                    token = str(payload.get("token") or "")
                    digest = str(payload.get("evidence_sha256") or "")
                    if token:
                        self._seen.add((token, digest))

    def issue(self, label: str = "",
              context: dict[str, Any] | None = None) -> dict[str, Any]:
        if not self.base_url:
            return {"error": "oob_not_configured",
                    "message": "set --oob-base or LASR_OOB_BASE to an "
                               "operator-controlled callback base URL"}
        context = context or {}
        self._ensure_loaded()
        with self._lock:
            if len(self._tokens) >= MAX_TOKENS:
                return {"error": "oob_token_cap",
                        "message": f"OOB token cap reached ({MAX_TOKENS})"}
            seq = len(self._tokens) + 1
            token = f"lasr-{self.run_id[:8]}-{seq:04d}-{uuid.uuid4().hex[:12]}"
            callback_url = f"{self.base_url}/{token}"
            entry = {"token": token, "callback_url": callback_url,
                     "label": str(label or "")[:200]}
            self._tokens[token] = entry
        self.store.append("oob.token", {
            "run_id": self.run_id, **entry,
            "role": context.get("role"),
            "intent_id": context.get("intent_id")})
        return dict(entry)

    @staticmethod
    def _feed_text(body: bytes) -> str:
        raw = body[:MAX_FEED_CHARS].decode("utf-8", "replace")
        try:
            parsed = json.loads(raw)
        except (ValueError, TypeError):
            return raw
        parts: list[str] = []

        def collect(value: Any, depth: int = 0) -> None:
            if depth > 6 or len(parts) > 5000:
                return
            if isinstance(value, str):
                parts.append(value)
            elif isinstance(value, dict):
                for key, item in value.items():
                    parts.append(str(key))
                    collect(item, depth + 1)
            elif isinstance(value, (list, tuple)):
                for item in value:
                    collect(item, depth + 1)
            elif value is not None:
                parts.append(str(value))

        collect(parsed)
        return "\n".join(parts)

    def correlate(self, body: bytes, *, evidence_sha256: str = "",
                  url: str = "", context: dict[str, Any] | None = None
                  ) -> dict[str, Any]:
        context = context or {}
        self._ensure_loaded()
        text = self._feed_text(body)
        matches: list[dict[str, Any]] = []
        new_count = 0
        with self._lock:
            tokens = list(self._tokens.items())
        for token, entry in tokens:
            if len(matches) >= MAX_MATCHES:
                break
            index = text.find(token)
            if index < 0:
                continue
            start = max(0, index - 80)
            end = min(len(text), index + len(token) + 120)
            snippet = redact_secrets(text[start:end])[:MAX_SNIPPET_CHARS]
            key = (token, evidence_sha256)
            with self._lock:
                is_new = key not in self._seen
                if is_new:
                    self._seen.add(key)
            match = {"token": token, "label": entry["label"],
                     "callback_url": entry["callback_url"],
                     "snippet": snippet, "new": is_new}
            matches.append(match)
            if is_new:
                new_count += 1
                self.store.append("oob.interaction", {
                    "run_id": self.run_id, "token": token,
                    "label": entry["label"],
                    "callback_url": entry["callback_url"],
                    "url": url, "evidence_sha256": evidence_sha256,
                    "snippet": snippet,
                    "role": context.get("role"),
                    "intent_id": context.get("intent_id")})
        return {"matches": matches, "count": len(matches), "new": new_count}

    def tokens(self) -> list[dict[str, Any]]:
        self._ensure_loaded()
        with self._lock:
            return [dict(entry) for entry in self._tokens.values()]
