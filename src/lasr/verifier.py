from __future__ import annotations

import base64
import hashlib
import json
from dataclasses import dataclass

from .receipts import compile_receipt
from .store import EventStore
from .evidence_crypto import EvidenceDecryptionError


AGENT_CONTROLLED_TOOLS = frozenset({
    "execute_code", "read_file", "shell", "write_file", "save_script",
    "run_script", "harness_worker_evidence", "http.exchange",
    "proxy_request", "fetch_source_rejected", "",
})


class VerificationError(ValueError):
    pass


def _observation_body_text(body: bytes) -> str:
    try:
        data = json.loads(body.decode("utf-8", errors="replace"))
    except (ValueError, TypeError):
        return ""
    if not isinstance(data, dict):
        return ""
    if isinstance(data.get("body"), str):
        return data["body"]
    encoded = data.get("body_base64")
    if isinstance(encoded, str) and encoded:
        try:
            return base64.b64decode(encoded).decode("utf-8", errors="replace")
        except Exception:
            return ""
    return ""


@dataclass(frozen=True)
class VerifiedFinding:
    finding_id: str
    evidence_sha256: str
    proof_level: int
    quotes: tuple[str, ...]
    event_id: str
    receipts: tuple[dict, ...] = ()


class IndependentEvidenceVerifier:
    """Deterministic verifier: a model claim is not proof without immutable matching evidence."""

    def __init__(self, store: EventStore):
        self.store = store

    def verify(self, finding_id: str, evidence_sha256: str, quotes: list[str] | tuple[str, ...],
               proof_level: int, *, source_revision: str | None = None,
               current_source_revision: str | None = None) -> VerifiedFinding:
        if not finding_id or not evidence_sha256:
            raise VerificationError("finding ID and evidence hash are required")
        if proof_level < 3:
            raise VerificationError("verified status requires proof level 3 or higher")
        if source_revision and current_source_revision and source_revision != current_source_revision:
            raise VerificationError("source revision changed; evidence requires revalidation")
        if not quotes or any(not isinstance(quote, str) or not quote.strip() for quote in quotes):
            raise VerificationError("at least one non-empty verbatim quote is required")
        try:
            body = self.store.get_evidence(evidence_sha256)
        except EvidenceDecryptionError as exc:
            raise VerificationError(
                f"evidence content hash does not match its reference: {exc}"
            ) from exc
        if body is None:
            raise VerificationError("referenced evidence blob does not exist")
        actual_hash = hashlib.sha256(body).hexdigest()
        if actual_hash != evidence_sha256:
            raise VerificationError("evidence content hash does not match its reference")
        provenance = self.store.evidence_provenance(evidence_sha256)
        provenance_tools = {str(row.get("tool") or "") for row in provenance}
        if provenance_tools == {"harness_http_observation"}:
            # Observation blobs include worker-chosen request URL/headers;
            # proof quotes must come from the target response body only.
            text = _observation_body_text(body)
        else:
            text = body.decode("utf-8", errors="replace")
        receipts: list[dict] = []
        missing: list[str] = []
        for quote in quotes:
            receipt = compile_receipt(text, quote)
            if receipt is None:
                missing.append(quote)
            else:
                receipts.append(receipt)
        if missing:
            raise VerificationError("one or more proof quotes do not occur verbatim in the evidence")
        if any(r.get("status") != "verified" for r in receipts):
            raise VerificationError(
                "proof quote exceeds maximum receipt length and was downgraded "
                "to progress; quote a minimal verbatim excerpt")
        if not provenance or all(
                str(row.get("tool") or "") in AGENT_CONTROLLED_TOOLS
                for row in provenance):
            tools = ", ".join(sorted(provenance_tools))
            raise VerificationError(
                "evidence is only an agent-controlled artifact from "
                f"{tools}; needs a valid external observation")
        payload = {
            "finding_id": finding_id,
            "evidence_sha256": evidence_sha256,
            "proof_level": proof_level,
            "quotes": list(quotes),
            "receipts": receipts,
            "source_revision": source_revision,
            "verified": True,
        }
        event = self.store.append("finding.verified", payload,
                                  idempotency_key=f"finding-verified:{finding_id}:{evidence_sha256}")
        return VerifiedFinding(finding_id, evidence_sha256, proof_level,
                               tuple(quotes), event.event_id,
                               receipts=tuple(receipts))
