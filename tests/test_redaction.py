from lasr.redaction import finalize_completed_task, finalize_report_draft


def test_report_finalization_redacts_a_copy_and_keeps_evidence_reference():
    source = {
        "title": "Security report",
        "summary": "Authorization: Bearer abcdefghijklmnopqrstuvwxyz",
        "endpoint": "https://127.0.0.1/api?access_token=private-value&view=full",
        "metadata": {"session_token": "raw-value", "token_count": 42},
        "evidence_sha256": "a" * 64,
    }
    original = {
        "title": source["title"],
        "summary": source["summary"],
        "endpoint": source["endpoint"],
        "metadata": dict(source["metadata"]),
        "evidence_sha256": source["evidence_sha256"],
    }
    artifact = finalize_report_draft(source)
    assert source == original
    assert artifact.artifact_type == "report_draft"
    assert artifact.content["metadata"]["session_token"] == "[REDACTED]"
    assert artifact.content["metadata"]["token_count"] == 42
    assert "Bearer [REDACTED]" in artifact.content["summary"]
    assert "access_token=[REDACTED]" in artifact.content["endpoint"]
    assert artifact.content["evidence_sha256"] == "a" * 64
    assert artifact.redactions_applied >= 3
    assert len(artifact.source_sha256) == 64
    assert len(artifact.output_sha256) == 64
    assert artifact.verify_output()
    artifact.content["title"] = "tampered"
    assert not artifact.verify_output()


def test_completed_task_finalization_redacts_sensitive_fields_and_patterns():
    artifact = finalize_completed_task({
        "task_id": "task-7",
        "result": "api_key=abc123secretvalue",
        "token_count": 300,
        "credentials": {"username": "analyst", "password": "secret-value"},
    })
    assert artifact.artifact_type == "completed_task"
    assert artifact.content["result"] == "api_key=[REDACTED]"
    assert artifact.content["token_count"] == 300
    assert artifact.content["credentials"] == "[REDACTED]"
    assert artifact.redactions_applied == 2


def test_finalization_does_not_change_non_sensitive_text():
    source = {"summary": "No credential is present.", "status": "completed"}
    artifact = finalize_report_draft(source)
    assert artifact.content == source
    assert artifact.redactions_applied == 0
