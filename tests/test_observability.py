import json

import pytest

from lasr.observability import JsonlLogger, RunManifest
from lasr.engine import prepare_run_manifest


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

def test_prepare_run_manifest_wires_prompt_hashes_and_revision(tmp_path):
    ws = tmp_path / "ws"
    config = {"mode": "single", "target": "https://a.test"}
    info = prepare_run_manifest(
        ws, "r1", config, resume=False,
        prompt_hashes={"system": "a" * 64},
        repository_revision="b" * 40)
    assert info["verified"] is True
    assert info["warnings"] == []
    record = json.loads((ws / "run-manifest.json").read_text(encoding="utf-8"))
    assert record["prompt_hashes"] == {"system": "a" * 64}
    assert record["repository_revision"] == "b" * 40
    drifted = prepare_run_manifest(
        ws, "r1", config, resume=True,
        prompt_hashes={"system": "c" * 64},
        repository_revision="d" * 40)
    assert "manifest_prompt_hash_mismatch" in drifted["warnings"]
    assert "manifest_revision_mismatch" in drifted["warnings"]

def test_run_manifest_records_prompt_hashes_and_detects_drift(tmp_path):
    path = tmp_path / "manifest.json"
    config = {"mode": "team", "target": "https://a.test", "scope": ["a.test"]}
    prompts = {"planner": "a" * 64, "worker": "b" * 64}
    record = RunManifest.create(path, run_id="r1", safe_config=config,
                                repository_revision="c" * 40,
                                prompt_hashes=prompts)
    assert record["prompt_hashes"] == prompts
    assert record["repository_revision"] == "c" * 40
    assert RunManifest.verify(path)
    assert RunManifest.check(path, run_id="r1", safe_config=config,
                             repository_revision="c" * 40,
                             prompt_hashes=prompts) == []
    assert RunManifest.check(path, run_id="r1", safe_config=config,
                             prompt_hashes={"planner": "d" * 64,
                                            "worker": "b" * 64}) == [
        "manifest_prompt_hash_mismatch"]
    assert RunManifest.check(path, run_id="r1", safe_config=config,
                             repository_revision="e" * 40) == [
        "manifest_revision_mismatch"]

def test_run_manifest_hmac_signature_roundtrip_and_tamper_detection(tmp_path, monkeypatch):
    path = tmp_path / "manifest.json"
    config = {"mode": "single", "target": "https://a.test"}
    key = "operator-manifest-secret"
    record = RunManifest.create(path, run_id="r1", safe_config=config,
                                hmac_key=key)
    assert record["signature"]["algorithm"] == "hmac-sha256"
    assert record["signature"]["value"]
    assert RunManifest.verify(path, hmac_key=key)
    assert not RunManifest.verify(path)  # key required to validate signed manifest
    assert not RunManifest.verify(path, hmac_key="wrong-key")
    assert RunManifest.check(path, run_id="r1", safe_config=config,
                             hmac_key=key) == []
    assert RunManifest.check(path, run_id="r1", safe_config=config,
                             hmac_key="wrong-key") == [
        "manifest_signature_invalid"]

    tampered = json.loads(path.read_text(encoding="utf-8"))
    tampered["signature"]["value"] = "0" * 64
    path.write_text(json.dumps(tampered), encoding="utf-8")
    assert not RunManifest.verify(path, hmac_key=key)

    monkeypatch.setenv("LASR_MANIFEST_KEY", key)
    unsigned = tmp_path / "unsigned.json"
    RunManifest.create(unsigned, run_id="r1", safe_config=config)
    assert "signature" in json.loads(unsigned.read_text(encoding="utf-8"))
    assert RunManifest.verify(unsigned)

def test_run_manifest_check_warns_when_env_key_but_manifest_unsigned(tmp_path, monkeypatch):
    path = tmp_path / "manifest.json"
    config = {"mode": "single"}
    RunManifest.create(path, run_id="r1", safe_config=config)
    monkeypatch.setenv("LASR_MANIFEST_KEY", "env-key")
    warnings = RunManifest.check(path, run_id="r1", safe_config=config)
    assert "manifest_signature_missing" in warnings
    assert not RunManifest.verify(path)

def test_detect_repository_revision_marks_dirty_tree(monkeypatch):
    from types import SimpleNamespace
    import lasr.observability as obs

    sha = "a" * 40
    calls = []

    def fake_run(args, **kwargs):
        calls.append(list(args))
        if "rev-parse" in args:
            return SimpleNamespace(returncode=0, stdout=sha + "\n", stderr="")
        if "status" in args:
            return SimpleNamespace(returncode=0, stdout=" M src/lasr/tools.py\n", stderr="")
        raise AssertionError(args)

    monkeypatch.setattr(obs.subprocess, "run", fake_run)
    assert obs.detect_repository_revision() == sha + "-dirty"
    assert any("rev-parse" in call for call in calls)
    assert any("--porcelain" in call for call in calls)

    def clean_run(args, **kwargs):
        if "rev-parse" in args:
            return SimpleNamespace(returncode=0, stdout=sha + "\n", stderr="")
        if "status" in args:
            return SimpleNamespace(returncode=0, stdout="", stderr="")
        raise AssertionError(args)

    monkeypatch.setattr(obs.subprocess, "run", clean_run)
    assert obs.detect_repository_revision() == sha


def test_detect_repository_revision_uses_wheel_metadata_when_git_missing(monkeypatch):
    import lasr.observability as obs

    def missing_git(*args, **kwargs):
        raise FileNotFoundError("git")

    monkeypatch.setattr(obs.subprocess, "run", missing_git)

    class Dist:
        def read_text(self, name):
            assert name == "direct_url.json"
            return json.dumps({"vcs_info": {"commit_id": "b" * 40, "dirty": True}})

    monkeypatch.setattr(obs.importlib_metadata, "distribution", lambda name: Dist())
    assert obs.detect_repository_revision() == "b" * 40 + "-dirty"

    def missing_dist(name):
        raise obs.importlib_metadata.PackageNotFoundError(name)

    monkeypatch.setattr(obs.importlib_metadata, "distribution", missing_dist)
    assert obs.detect_repository_revision() == f"version:{obs.__version__}"
