import json

import pytest

from lasr.observability import JsonlLogger, RunManifest


def test_jsonl_logger_preserves_operational_fields_and_emits_spans(tmp_path):
    path = tmp_path / "events.jsonl"
    logger = JsonlLogger(path, "run-1")
    with logger.span("context.compile", provider="local", token_count=120):
        logger.emit("context.selected", item_count=3, authorization_status="approved")
    content = path.read_text(encoding="utf-8")
    records = [json.loads(line) for line in content.splitlines()]
    assert records[0]["event"] == "span.started"
    assert records[0]["fields"]["token_count"] == 120
    assert records[1]["fields"]["authorization_status"] == "approved"
    assert records[-1]["event"] == "span.completed"


def test_run_manifest_is_immutable_and_verifiable(tmp_path):
    path = tmp_path / "manifest.json"
    manifest = RunManifest.create(path, run_id="r1",
                                  safe_config={"mode": "offline", "token_budget": 10},
                                  repository_revision="abc123", tokenizer_name="char/4-approx")
    assert RunManifest.verify(path)
    assert manifest["safe_config"]["token_budget"] == 10
    with pytest.raises(FileExistsError):
        RunManifest.create(path, run_id="r1", safe_config={})


def test_run_manifest_rejects_credential_fields_instead_of_redacting(tmp_path):
    with pytest.raises(ValueError, match="credential fields"):
        RunManifest.create(tmp_path / "manifest.json", run_id="r1",
                           safe_config={"mode": "offline", "api_key": "do-not-store"})
