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

def test_run_manifest_check_reports_missing_integrity_and_mismatches(tmp_path):
    path = tmp_path / "manifest.json"
    config = {"mode": "single", "target": "https://a.test", "scope": ["a.test"],
              "max_steps": 1}
    assert RunManifest.check(path, run_id="r1", safe_config=config) == [
        "manifest_missing"]
    RunManifest.create(path, run_id="r1", safe_config=config)
    assert RunManifest.check(path, run_id="r1", safe_config=config) == []
    assert RunManifest.check(path, run_id="r1", safe_config={
        **config, "target": "https://b.test"}) == [
            "manifest_target_mismatch", "manifest_config_sha256_mismatch"]
    assert RunManifest.check(path, run_id="r1", safe_config={
        **config, "scope": ["a.test", "b.test"]}) == [
            "manifest_scope_mismatch", "manifest_config_sha256_mismatch"]
    assert RunManifest.check(path, run_id="r1", safe_config={
        **config, "max_steps": 2}) == ["manifest_config_sha256_mismatch"]
    assert RunManifest.check(path, run_id="r2", safe_config=config) == [
        "manifest_run_id_mismatch"]
    record = json.loads(path.read_text(encoding="utf-8"))
    record["run_id"] = "tampered"
    path.write_text(json.dumps(record), encoding="utf-8")
    assert RunManifest.check(path, run_id="r1", safe_config=config)[0] == \
        "manifest_integrity_mismatch"
    path.write_text("{not-json", encoding="utf-8")
    assert RunManifest.check(path, run_id="r1", safe_config=config) == [
        "manifest_unreadable"]
