import json

import pytest

from lasr.observability import JsonlLogger, RunManifest


def test_jsonl_logger_redacts_sensitive_keys_and_emits_spans(tmp_path):
    path = tmp_path / "events.jsonl"
    logger = JsonlLogger(path, "run-1")
    with logger.span("context.compile", provider="local", api_key="secret-value"):
        logger.emit("context.selected", item_count=3, authorization="secret-auth")
    content = path.read_text(encoding="utf-8")
    assert "secret-value" not in content
    assert "secret-auth" not in content
    records = [json.loads(line) for line in content.splitlines()]
    assert records[0]["event"] == "span.started"
    assert records[-1]["event"] == "span.completed"


def test_run_manifest_is_immutable_redacted_and_verifiable(tmp_path):
    path = tmp_path / "manifest.json"
    manifest = RunManifest.create(path, run_id="r1",
                                  safe_config={"mode": "offline", "api_key": "secret-value", "budget": 10},
                                  repository_revision="abc123", tokenizer_name="char/4-approx")
    assert RunManifest.verify(path)
    assert "secret-value" not in path.read_text(encoding="utf-8")
    with pytest.raises(FileExistsError):
        RunManifest.create(path, run_id="r1", safe_config={})
    assert manifest["run_id"] == "r1"
