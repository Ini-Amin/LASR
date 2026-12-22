import pytest

from lasr.store import EventStore
from lasr.verifier import IndependentEvidenceVerifier, VerificationError


def test_verifier_requires_hash_bound_verbatim_proof():
    store = EventStore(":memory:")
    body = b"Account owner: alice. Access granted to profile 42."
    digest = store.put_evidence(body, "text/plain", run_id="r1",
                                tool="http_request", tool_call_id="c1")
    verifier = IndependentEvidenceVerifier(store)
    result = verifier.verify("finding-1", digest, ["Access granted to profile 42."], 3)
    assert result.finding_id == "finding-1"
    assert result.evidence_sha256 == digest
    assert store.get_evidence(digest) == body
    store.close()


@pytest.mark.parametrize("tool", ["execute_code", "read_file", "shell",
                                  "write_file", "save_script", "run_script", ""])
def test_verifier_rejects_agent_controlled_artifacts_only(tool):
    store = EventStore(":memory:")
    digest = store.put_evidence(b"claimed proof", "text/plain",
                                run_id="r1", tool=tool, tool_call_id="c1")
    verifier = IndependentEvidenceVerifier(store)
    with pytest.raises(VerificationError, match="agent-controlled"):
        verifier.verify("f1", digest, ["claimed proof"], 3)
    store.close()


def test_verifier_accepts_external_observation_and_rejects_untagged():
    store = EventStore(":memory:")
    verifier = IndependentEvidenceVerifier(store)
    external = store.put_evidence(b"external body", "text/plain",
                                  run_id="r1", tool="http_request",
                                  tool_call_id="c1")
    assert verifier.verify("f1", external, ["external body"], 3).proof_level == 3
    untagged = store.put_evidence(b"legacy body", "text/plain")
    with pytest.raises(VerificationError, match="external observation"):
        verifier.verify("f2", untagged, ["legacy body"], 3)
    mixed = store.put_evidence(b"shared body", "text/plain",
                               run_id="r1", tool="read_file",
                               tool_call_id="c2")
    store.put_evidence(b"shared body", "text/plain", run_id="r1",
                       tool="http_request", tool_call_id="c3")
    assert verifier.verify("f3", mixed, ["shared body"], 3).proof_level == 3
    whitespace = store.put_evidence(b"   ", "text/plain", run_id="r1",
                                    tool="http_request", tool_call_id="c4")
    with pytest.raises(VerificationError, match="non-empty verbatim quote"):
        verifier.verify("f4", whitespace, [" "], 3)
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
