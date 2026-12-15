import pytest

from lasr.store import EventStore
from lasr.verifier import IndependentEvidenceVerifier, VerificationError


def test_verifier_requires_hash_bound_verbatim_proof():
    store = EventStore(":memory:")
    body = b"Account owner: alice. Access granted to profile 42."
    digest = store.put_evidence(body, "text/plain")
    verifier = IndependentEvidenceVerifier(store)
    result = verifier.verify("finding-1", digest, ["Access granted to profile 42."], 3)
    assert result.finding_id == "finding-1"
    assert result.evidence_sha256 == digest
    assert store.get_evidence(digest) == body
    store.close()


def test_verifier_rejects_missing_quotes_low_proof_and_stale_source():
    store = EventStore(":memory:")
    digest = store.put_evidence(b"exact recorded evidence", "text/plain")
    verifier = IndependentEvidenceVerifier(store)
    with pytest.raises(VerificationError, match="proof level"):
        verifier.verify("f1", digest, ["exact recorded evidence"], 2)
    with pytest.raises(VerificationError, match="verbatim"):
        verifier.verify("f1", digest, ["not present"], 3)
    with pytest.raises(VerificationError, match="revalidation"):
        verifier.verify("f1", digest, ["exact recorded evidence"], 3,
                        source_revision="old", current_source_revision="new")
    store.close()
