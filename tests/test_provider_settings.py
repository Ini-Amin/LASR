"""Hermetic tests for the dashboard provider settings service."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from lasr.provider_settings import (
    SettingsError,
    atomic_setup,
    clone_connection,
    connection_models,
    create_connection,
    create_model,
    delete_connection,
    delete_model,
    get_routing,
    probe_connection,
    redacted_settings,
    save_routing,
    test_model as run_model_test,
    update_connection,
    update_model,
)
from lasr.providers import ProviderStore


def _write_store(tmp_path: Path, payload: dict) -> ProviderStore:
    path = tmp_path / "providers.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload), encoding="utf-8")
    return ProviderStore(path)


def _fake_transport(*, status: int = 200, models=("llama3", "deep-model"),
                    body: bytes | None = None, seen: list | None = None):
    def transport(url, headers, timeout):
        if seen is not None:
            seen.append({"url": url, "headers": dict(headers),
                         "timeout": timeout})
        raw = body if body is not None else json.dumps(
            {"data": [{"id": model} for model in models]}).encode("utf-8")
        return status, {}, raw
    return transport


def _v2_store(tmp_path: Path) -> ProviderStore:
    return _write_store(tmp_path, {
        "version": 2,
        "default": "fast",
        "connections": {
            "local": {
                "protocol": "openai",
                "base_url": "http://127.0.0.1:11434/v1",
                "api_key": "",
                "api_key_env": "",
                "preset": "ollama",
                "last_check": None,
            },
            "cloud": {
                "protocol": "openai",
                "base_url": "https://cloud.test/v1",
                "api_key": "super-secret-cloud-key",
                "api_key_env": "",
                "preset": "",
                "last_check": None,
            },
        },
        "profiles": {
            "fast": {
                "connection": "local", "model": "llama3",
                "planner_model": "", "worker_model": "",
                "reviewer_model": "", "reasoning_effort": "",
            },
            "deep": {
                "connection": "cloud", "model": "deep-model",
                "planner_model": "", "worker_model": "",
                "reviewer_model": "", "reasoning_effort": "high",
            },
        },
        "routing": {
            "planner": "fast",
            "reviewer": "deep",
            "reviewer_enabled": True,
            "workers": ["fast", "deep", "fast"],
            "specialists": {"injection": "deep"},
            "fallback": "deep",
        },
    })


def test_redacted_settings_aggregate_and_legacy_env_note(tmp_path):
    path = tmp_path / "providers.json"
    path.write_text(json.dumps({
        "version": 2,
        "default": "fast",
        "connections": {
            "local": {
                "protocol": "openai",
                "base_url": "http://127.0.0.1:11434/v1",
                "api_key": "", "api_key_env": "", "preset": "ollama",
                "last_check": {"ok": True, "checked_at": "2026-12-21T00:00:00Z",
                               "message": "connected; 2 model(s) available"},
            },
            "cloud": {
                "protocol": "openai",
                "base_url": "https://cloud.test/v1",
                "api_key": "super-secret-value",
                "api_key_env": "CLOUD_KEY", "preset": "", "last_check": None,
            },
        },
        "profiles": {
            "fast": {"connection": "local", "model": "llama3",
                     "planner_model": "", "worker_model": "",
                     "reviewer_model": "", "reasoning_effort": ""},
            "deep": {"connection": "cloud", "model": "deep-model",
                     "planner_model": "", "worker_model": "",
                     "reviewer_model": "", "reasoning_effort": "high"},
        },
        "routing": {
            "planner": "fast", "reviewer": "deep",
            "reviewer_enabled": True, "workers": ["fast", "fast", "deep"],
            "specialists": {"injection": "deep"}, "fallback": "",
        },
    }), encoding="utf-8")
    store = ProviderStore(path)
    env = {"CLOUD_KEY": "env-resolved-secret", "LASR_LLM_MODEL": "legacy-model"}
    aggregate = redacted_settings(
        store, env=env,
        specialist_catalog=[{"name": "injection", "title": "Injection",
                             "description": "web injection specialist"}])
    for key in ("connections", "models", "routing", "default", "presets",
                "specialists", "validation", "routing_preview", "legacy_env",
                "ready", "status_message"):
        assert key in aggregate
    assert aggregate["default"] == "fast"
    assert aggregate["presets"]["ollama"]["base_url"] == \
        "http://127.0.0.1:11434/v1"
    assert aggregate["specialists"][0]["name"] == "injection"
    dumped = json.dumps(aggregate)
    assert "super-secret-value" not in dumped
    assert "env-resolved-secret" not in dumped
    assert "legacy-model" not in dumped

    connections = {row["name"]: row for row in aggregate["connections"]}
    assert connections["local"]["models_using"] == ["fast"]
    assert connections["cloud"]["models_using"] == ["deep"]
    assert connections["local"]["health"] == "healthy"
    assert connections["local"]["key_status"] == "None"
    assert connections["cloud"]["health"] == "untested"
    assert connections["cloud"]["key_status"] == "Env: CLOUD_KEY"
    assert connections["cloud"]["key_source"] == "env:CLOUD_KEY"
    assert connections["cloud"]["env_present"] is True
    assert connections["cloud"]["has_stored_key"] is True
    assert "api_key" not in connections["cloud"]

    models = {row["name"]: row for row in aggregate["models"]}
    assert models["fast"]["connection"] == "local"
    assert models["fast"]["base_url"] == "http://127.0.0.1:11434/v1"
    assert models["fast"]["health"] == "healthy"
    assert set(models["fast"]["usage"]) == {"planner", "worker"}
    assert set(models["deep"]["usage"]) == {
        "worker", "reviewer", "specialist:injection"}
    assert models["deep"]["reasoning_effort"] == "high"
    assert models["deep"]["errors"] == []
    assert any("no API key" in w for w in models["fast"]["warnings"])
    assert models["fast"]["health"] == "healthy"

    assert aggregate["legacy_env"]["active"] is True
    assert aggregate["legacy_env"]["variables"] == ["LASR_LLM_MODEL"]
    assert "LASR_LLM_MODEL" in aggregate["legacy_env"]["message"]
    assert "legacy-model" not in aggregate["legacy_env"]["message"]
    assert aggregate["validation"]["errors"] == []
    assert any("no API key" in w for w in aggregate["validation"]["warnings"])
    assert aggregate["ready"] is True
    assert "Ready" in aggregate["status_message"]
    assert "Planner and" not in aggregate["routing_preview"]
    assert "Injection tasks use 'deep' on cloud." in aggregate["routing_preview"]


def test_connection_crud_key_preserve_clear_and_clone(tmp_path):
    store = ProviderStore(tmp_path / "providers.json")
    created = create_connection(store, {
        "name": "local", "base_url": "http://127.0.0.1:11434/v1",
        "protocol": "openai", "preset": "ollama",
        "api_key": "real-stored-secret", "api_key_env": "",
    }, env={})
    assert created["ok"] is True
    public = created["connection"]
    assert public["name"] == "local"
    assert public["has_stored_key"] is True
    assert public["key_status"] == "Stored"
    assert "real-stored-secret" not in json.dumps(created)
    data = json.loads(store.path.read_text(encoding="utf-8"))
    assert data["version"] == 2
    assert data["connections"]["local"]["api_key"] == "real-stored-secret"

    with pytest.raises(SettingsError) as dup:
        create_connection(store, {"name": "local",
                                  "base_url": "http://127.0.0.1:1/v1"}, env={})
    assert dup.value.status == 409

    for bad, match in [
        ({"name": "", "base_url": "http://x"}, "name"),
        ({"name": "bad name", "base_url": "http://x"}, "name"),
        ({"name": "bad-url", "base_url": "localhost:11434"}, "base URL"),
        ({"name": "proto", "base_url": "http://x", "protocol": "anthropic"},
         "openai"),
        ({"name": "placeholder", "base_url": "http://x",
          "api_key": "changeme"}, "placeholder"),
        ({"name": "env-placeholder", "base_url": "http://x",
          "api_key": "", "api_key_env": "KEY"},
         "placeholder"),
    ]:
        env = {"KEY": "<your-api-key>"} if bad["name"] == "env-placeholder" else {}
        with pytest.raises(SettingsError) as exc:
            create_connection(store, bad, env=env)
        assert exc.value.status == 400
        assert match.lower() in str(exc.value).lower()

    # Blank or omitted key preserves the stored key.
    updated = update_connection(store, "local", {
        "base_url": "http://127.0.0.1:11434/v1", "api_key": "",
        "api_key_env": "",
    }, env={})
    assert updated["connection"]["has_stored_key"] is True
    data = json.loads(store.path.read_text(encoding="utf-8"))
    assert data["connections"]["local"]["api_key"] == "real-stored-secret"
    updated = update_connection(store, "local", {
        "api_key_env": "LOCAL_KEY", "api_key": "",
    }, env={"LOCAL_KEY": "env-secret"})
    assert updated["connection"]["key_status"] == "Env: LOCAL_KEY"
    data = json.loads(store.path.read_text(encoding="utf-8"))
    assert data["connections"]["local"]["api_key"] == "real-stored-secret"

    updated = update_connection(store, "local", {
        "api_key_env": "", "api_key": "replacement-secret",
    }, env={})
    assert updated["connection"]["key_status"] == "Stored"
    data = json.loads(store.path.read_text(encoding="utf-8"))
    assert data["connections"]["local"]["api_key"] == "replacement-secret"

    updated = update_connection(store, "local", {"clear_key": True}, env={})
    assert updated["connection"]["has_stored_key"] is False
    assert updated["connection"]["key_status"] == "None"
    data = json.loads(store.path.read_text(encoding="utf-8"))
    assert data["connections"]["local"]["api_key"] == ""

    with pytest.raises(SettingsError) as rename:
        update_connection(store, "local", {"name": "other"}, env={})
    assert rename.value.status == 400
    with pytest.raises(SettingsError) as missing:
        update_connection(store, "ghost", {"base_url": "http://x"}, env={})
    assert missing.value.status == 404

    restored = update_connection(store, "local", {
        "api_key": "clone-secret"}, env={})
    assert restored["connection"]["has_stored_key"] is True
    cloned = clone_connection(store, "local", {"name": "local-copy"}, env={})
    assert cloned["connection"]["name"] == "local-copy"
    assert cloned["connection"]["has_stored_key"] is True
    assert "clone-secret" not in json.dumps(cloned)
    data = json.loads(store.path.read_text(encoding="utf-8"))
    assert data["connections"]["local-copy"]["api_key"] == "clone-secret"
    assert data["connections"]["local-copy"]["last_check"] is None
    auto = clone_connection(store, "local", {}, env={})
    assert auto["connection"]["name"] == "local_copy"
    auto2 = clone_connection(store, "local", {}, env={})
    assert auto2["connection"]["name"] == "local_copy_2"

    with pytest.raises(SettingsError) as clone_dup:
        clone_connection(store, "local", {"name": "local"}, env={})
    assert clone_dup.value.status == 409
    with pytest.raises(SettingsError) as clone_missing:
        clone_connection(store, "ghost", {}, env={})
    assert clone_missing.value.status == 404

    deleted = delete_connection(store, "local-copy")
    assert deleted["ok"] is True
    data = json.loads(store.path.read_text(encoding="utf-8"))
    assert "local-copy" not in data["connections"]
    with pytest.raises(SettingsError) as del_missing:
        delete_connection(store, "local-copy")
    assert del_missing.value.status == 404


def test_delete_conflicts_report_references(tmp_path):
    store = _v2_store(tmp_path)
    with pytest.raises(SettingsError) as conn_conflict:
        delete_connection(store, "local")
    assert conn_conflict.value.status == 409
    assert "models using it: fast" in str(conn_conflict.value)

    with pytest.raises(SettingsError) as model_conflict:
        delete_model(store, "fast")
    assert model_conflict.value.status == 409
    message = str(model_conflict.value)
    assert "planner" in message and "worker" in message

    data = store.load()
    data["profiles"]["spare"] = {
        "connection": "local", "model": "spare-model",
        "planner_model": "", "worker_model": "",
        "reviewer_model": "", "reasoning_effort": "",
    }
    store.save(data)
    deleted = delete_model(store, "spare")
    assert deleted["ok"] is True
    assert store.get("spare") is None
    with pytest.raises(SettingsError) as missing:
        delete_model(store, "spare")
    assert missing.value.status == 404

    # Deleting the default model that routing does not reference repairs default.
    data = store.load()
    data["routing"] = {
        "planner": "deep", "reviewer": "", "reviewer_enabled": True,
        "workers": ["deep"], "specialists": {}, "fallback": "",
    }
    data["default"] = "fast"
    store.save(data)
    delete_model(store, "fast")
    assert store.default_name() == "deep" or store.default_name() == ""


def test_routing_get_save_validation_preview_and_strict_keys(tmp_path):
    store = _v2_store(tmp_path)
    got = get_routing(store, env={})
    assert got["routing"]["planner"] == "fast"
    assert got["errors"] == []
    assert got["preview"]
    assert "Injection tasks use 'deep' on cloud." in got["preview"]
    assert any("no API key" in warning for warning in got["warnings"])

    before = store.path.read_bytes()
    invalid_cases = [
        {"planner": "", "workers": ["fast"], "reviewer_enabled": True,
         "specialists": {}},
        {"planner": "fast", "workers": [], "reviewer_enabled": True,
         "specialists": {}},
        {"planner": "ghost", "workers": ["fast"], "reviewer_enabled": True,
         "specialists": {}},
        {"planner": "fast", "workers": ["fast"], "reviewer": "ghost",
         "reviewer_enabled": True, "specialists": {}},
        {"planner": "fast", "workers": ["fast"], "reviewer_enabled": "yes",
         "specialists": {}},
        {"planner": "fast", "workers": ["fast"], "reviewer_enabled": True,
         "specialists": {"": "deep"}},
        {"planner": "fast", "workers": ["fast"], "reviewer_enabled": True,
         "specialists": {"injection": "ghost"}},
        {"planner": "fast", "workers": ["fast"], "fallback": "ghost",
         "reviewer_enabled": True, "specialists": {}},
    ]
    for bad in invalid_cases:
        with pytest.raises(SettingsError) as exc:
            save_routing(store, bad, env={})
        assert exc.value.status == 400
        assert store.path.read_bytes() == before

    # Unknown routing keys are preserved but validation ignores them.
    saved = save_routing(store, {
        "planner": "fast", "reviewer": "deep", "reviewer_enabled": True,
        "workers": ["fast", "deep"], "specialists": {"recon": "fast"},
        "fallback": "deep",
    }, env={})
    assert saved["ok"] is True
    assert saved["routing"]["workers"] == ["fast", "deep"]
    assert "Planner uses 'fast' on local." in saved["preview"]
    assert "2 workers" not in saved["preview"]
    assert store.load()["version"] == 2

    # Stored placeholder key blocks routing saves with strict keys.
    data = store.load()
    data["connections"]["cloud"]["api_key"] = "changeme"
    store.save(data)
    with pytest.raises(SettingsError) as placeholder:
        save_routing(store, data["routing"], env={})
    assert placeholder.value.status == 400
    assert "placeholder" in str(placeholder.value).lower()

    # Env source: missing env var saves with a readiness warning; placeholder blocks.
    data = store.load()
    data["connections"]["cloud"]["api_key"] = ""
    data["connections"]["cloud"]["api_key_env"] = "CLOUD_KEY"
    store.save(data)
    saved_env = save_routing(store, data["routing"], env={})
    assert saved_env["ok"] is True
    assert any("CLOUD_KEY" in w and "not set" in w
               for w in saved_env["warnings"])
    settings = redacted_settings(store, env={})
    assert settings["ready"] is False
    assert "CLOUD_KEY" in settings["status_message"]
    ready = redacted_settings(store, env={"CLOUD_KEY": "real-key"})
    assert ready["ready"] is True

    with pytest.raises(SettingsError) as env_placeholder:
        save_routing(store, data["routing"], env={"CLOUD_KEY": "****"})
    assert env_placeholder.value.status == 400
    assert "placeholder" in str(env_placeholder.value).lower()

    # Routing validation rejects an incomplete model profile.
    data = store.load()
    data["profiles"]["broken"] = {
        "connection": "local", "model": "",
        "planner_model": "", "worker_model": "",
        "reviewer_model": "", "reasoning_effort": "",
    }
    store.save(data)
    with pytest.raises(SettingsError) as broken:
        save_routing(store, {
            "planner": "fast", "reviewer": "", "reviewer_enabled": True,
            "workers": ["broken"], "specialists": {}, "fallback": "",
        }, env={"CLOUD_KEY": "real-key"})
    assert broken.value.status == 400
    assert "model name is required" in str(broken.value).lower()


def test_probe_draft_vs_saved_and_last_check_rules(tmp_path):
    store = ProviderStore(tmp_path / "providers.json")
    create_connection(store, {
        "name": "local", "base_url": "http://127.0.0.1:11434/v1",
        "protocol": "openai", "preset": "ollama",
        "api_key": "saved-secret-value", "api_key_env": "",
    }, env={})
    seen: list[dict] = []
    transport = _fake_transport(models=("llama3", "other"), seen=seen)

    # Saved values, blank key uses the stored key, updates last_check.
    result = probe_connection(store, {
        "name": "local", "base_url": "http://127.0.0.1:11434/v1",
        "protocol": "openai", "preset": "ollama",
        "api_key": "", "api_key_env": "",
    }, env={}, transport=transport)
    assert result["ok"] is True
    assert result["models"] == ["llama3", "other"]
    assert result["last_check_updated"] is True
    assert "saved-secret-value" not in json.dumps(result)
    assert seen[-1]["headers"]["Authorization"] == "Bearer saved-secret-value"
    assert seen[-1]["url"] == "http://127.0.0.1:11434/v1/models"
    assert seen[-1]["timeout"] == 10.0
    data = store.load()
    saved_check = data["connections"]["local"]["last_check"]
    assert saved_check["ok"] is True

    # Draft URL with blank key uses saved key but does not update last_check.
    draft = probe_connection(store, {
        "name": "local", "base_url": "http://127.0.0.1:9999/v1",
        "protocol": "openai", "preset": "ollama",
        "api_key": "", "api_key_env": "",
    }, env={}, transport=transport)
    assert draft["ok"] is True
    assert draft["last_check_updated"] is False
    assert seen[-1]["headers"]["Authorization"] == "Bearer saved-secret-value"
    assert seen[-1]["url"] == "http://127.0.0.1:9999/v1/models"
    assert store.load()["connections"]["local"]["last_check"] == saved_check

    # Draft key override is used transiently and does not update last_check.
    draft_key = probe_connection(store, {
        "name": "local", "base_url": "http://127.0.0.1:11434/v1",
        "api_key": "draft-secret-value", "api_key_env": "",
        "protocol": "openai", "preset": "ollama",
    }, env={}, transport=transport)
    assert draft_key["ok"] is True
    assert draft_key["last_check_updated"] is False
    assert seen[-1]["headers"]["Authorization"] == "Bearer draft-secret-value"
    assert "draft-secret-value" not in json.dumps(draft_key)
    assert store.load()["connections"]["local"]["last_check"] == saved_check

    # Probe failure for saved values updates last_check to error.
    failing = _fake_transport(status=401, body=b'{"error": "nope"}')
    failed = probe_connection(store, {
        "name": "local", "base_url": "http://127.0.0.1:11434/v1",
        "api_key": "", "api_key_env": "", "protocol": "openai",
        "preset": "ollama",
    }, env={}, transport=failing)
    assert failed["ok"] is False
    assert "401" in failed["message"]
    assert "saved-secret-value" not in failed["message"]
    assert failed["last_check_updated"] is True
    data = store.load()
    assert data["connections"]["local"]["last_check"]["ok"] is False
    settings = redacted_settings(store, env={})
    conn_rows = {row["name"]: row for row in settings["connections"]}
    assert conn_rows["local"]["health"] == "error"

    # Missing env var gives a probe error and never calls the network.
    before_calls = len(seen)
    env_missing = probe_connection(store, {
        "name": "local", "base_url": "http://127.0.0.1:11434/v1",
        "api_key": "", "api_key_env": "MISSING_KEY", "protocol": "openai",
        "preset": "ollama",
    }, env={}, transport=transport)
    assert env_missing["ok"] is False
    assert "MISSING_KEY" in env_missing["message"]
    assert len(seen) == before_calls

    # Saved connection GET /models updates last_check and returns models.
    models = connection_models(store, "local", env={}, transport=transport)
    assert models["ok"] is True
    assert models["models"] == ["llama3", "other"]
    assert seen[-1]["headers"]["Authorization"] == "Bearer saved-secret-value"
    assert store.load()["connections"]["local"]["last_check"]["ok"] is True
    with pytest.raises(SettingsError) as missing_conn:
        connection_models(store, "ghost", env={}, transport=transport)
    assert missing_conn.value.status == 404

    # Updating the connection URL resets stale last_check.
    update_connection(store, "local", {
        "base_url": "http://127.0.0.1:11435/v1"}, env={})
    data = store.load()
    assert data["connections"]["local"]["last_check"] is None


def test_model_crud_and_test_model(tmp_path):
    store = ProviderStore(tmp_path / "providers.json")
    create_connection(store, {
        "name": "local", "base_url": "http://127.0.0.1:11434/v1",
        "protocol": "openai", "preset": "ollama",
        "api_key": "saved-secret-value", "api_key_env": "",
    }, env={})
    created = create_model(store, {
        "name": "fast", "connection": "local", "model": "llama3",
        "reasoning_effort": "high", "worker_model": "legacy-worker-override",
    }, env={})
    assert created["ok"] is True
    row = created["model"]
    assert row["name"] == "fast"
    assert row["connection"] == "local"
    assert row["model"] == "llama3"
    assert row["reasoning_effort"] == "high"
    assert row["worker_model"] == "legacy-worker-override"
    assert row["usage"] == []
    assert row["errors"] == []
    assert row["health"] == "untested"
    assert "saved-secret-value" not in json.dumps(created)
    data = store.load()
    assert data["default"] == "fast"
    assert data["profiles"]["fast"]["connection"] == "local"
    assert "api_key" not in data["profiles"]["fast"]

    with pytest.raises(SettingsError) as dup:
        create_model(store, {"name": "fast", "connection": "local",
                             "model": "m"}, env={})
    assert dup.value.status == 409
    for bad, match in [
        ({"name": "bad name", "connection": "local", "model": "m"}, "name"),
        ({"name": "m1", "connection": "ghost", "model": "m"}, "connection"),
        ({"name": "m2", "connection": "local", "model": ""}, "model"),
    ]:
        with pytest.raises(SettingsError) as exc:
            create_model(store, bad, env={})
        assert exc.value.status == 400
        assert match in str(exc.value).lower()

    updated = update_model(store, "fast", {
        "reasoning_effort": "low"}, env={})
    assert updated["model"]["reasoning_effort"] == "low"
    # Omitted legacy fields are preserved.
    assert updated["model"]["worker_model"] == "legacy-worker-override"
    assert updated["model"]["model"] == "llama3"
    with pytest.raises(SettingsError) as rename:
        update_model(store, "fast", {"name": "other"}, env={})
    assert rename.value.status == 400
    with pytest.raises(SettingsError) as missing:
        update_model(store, "ghost", {"model": "m"}, env={})
    assert missing.value.status == 404

    seen: list[dict] = []
    listed = run_model_test(store, "fast", env={}, transport=_fake_transport(
        models=("llama3", "other"), seen=seen))
    assert listed["ok"] is True
    assert listed["listed"] is True
    assert "llama3" in listed["message"]
    assert "saved-secret-value" not in json.dumps(listed)
    assert seen[-1]["headers"]["Authorization"] == "Bearer saved-secret-value"
    assert store.load()["connections"]["local"]["last_check"]["ok"] is True
    assert redacted_settings(store, env={})["models"][0]["health"] == "healthy"

    not_listed = run_model_test(store, "fast", env={}, transport=_fake_transport(
        models=("other",)))
    assert not_listed["ok"] is True
    assert not_listed["listed"] is False
    assert "not listed" in not_listed["message"] or \
        "not in" in not_listed["message"]
    assert store.load()["connections"]["local"]["last_check"]["ok"] is True

    failed = run_model_test(store, "fast", env={}, transport=_fake_transport(
        status=403, body=b'{"error": "forbidden"}'))
    assert failed["ok"] is False
    assert failed["listed"] is False
    assert "403" in failed["message"]
    settings = redacted_settings(store, env={})
    assert {row["name"]: row for row in settings["connections"]}[
        "local"]["health"] == "error"
    assert settings["models"][0]["health"] == "error"

    # Placeholder keys on the connection block model saves.
    data = store.load()
    data["connections"]["local"]["api_key"] = "changeme"
    store.save(data)
    with pytest.raises(SettingsError) as key_block:
        create_model(store, {"name": "next", "connection": "local",
                             "model": "m"}, env={})
    assert key_block.value.status == 400
    assert "placeholder" in str(key_block.value).lower()

    # Auto-derived model and connection names in simple setup style helpers.
    store2 = ProviderStore(tmp_path / "other" / "providers.json")
    auto = atomic_setup(store2, {
        "preset": "ollama", "base_url": "http://127.0.0.1:11434/v1",
        "api_key": "", "api_key_env": "",
    }, {"model": "llama3:8b"}, True, env={})
    assert auto["connection"]["name"] == "ollama"
    assert auto["model"]["name"] == "llama3:8b"
    assert auto["routing"]["planner"] == "llama3:8b"


def test_redacted_health_runtime_cooldown(tmp_path):
    store = _write_store(tmp_path, {
        "version": 2,
        "default": "fast",
        "connections": {
            "local": {
                "protocol": "openai", "base_url": "http://127.0.0.1:11434/v1",
                "api_key": "", "api_key_env": "", "preset": "ollama",
                "last_check": {"ok": True, "checked_at": "t",
                               "message": "connected"},
            },
            "cloud": {
                "protocol": "openai", "base_url": "https://cloud.test/v1",
                "api_key": "", "api_key_env": "", "preset": "",
                "last_check": {"ok": False, "checked_at": "t",
                               "message": "unreachable"},
            },
            "fresh": {
                "protocol": "openai", "base_url": "http://127.0.0.1:1234/v1",
                "api_key": "", "api_key_env": "", "preset": "lmstudio",
                "last_check": None,
            },
        },
        "profiles": {
            "fast": {"connection": "local", "model": "llama3",
                     "planner_model": "", "worker_model": "",
                     "reviewer_model": "", "reasoning_effort": ""},
            "deep": {"connection": "cloud", "model": "deep-model",
                     "planner_model": "", "worker_model": "",
                     "reviewer_model": "", "reasoning_effort": ""},
            "idle": {"connection": "fresh", "model": "idle-model",
                     "planner_model": "", "worker_model": "",
                     "reviewer_model": "", "reasoning_effort": ""},
        },
        "routing": {
            "planner": "fast", "reviewer": "deep", "reviewer_enabled": True,
            "workers": ["fast", "deep"], "specialists": {}, "fallback": "",
        },
    })
    base = redacted_settings(store, env={})
    conns = {row["name"]: row["health"] for row in base["connections"]}
    assert conns == {"local": "healthy", "cloud": "error", "fresh": "untested"}
    models = {row["name"]: row["health"] for row in base["models"]}
    assert models == {"fast": "healthy", "deep": "error", "idle": "untested"}

    runtime = {"worker": {"profile": "fast", "model": "llama3",
                          "state": "open"}}
    cooled = redacted_settings(store, env={}, runtime_health=runtime)
    conns = {row["name"]: row["health"] for row in cooled["connections"]}
    models = {row["name"]: row["health"] for row in cooled["models"]}
    assert conns["local"] == "cooldown"
    assert models["fast"] == "cooldown"
    assert conns["cloud"] == "error" and models["deep"] == "error"
    assert conns["fresh"] == "untested"

    runtime2 = {
        "planner": {"profile": "idle", "circuit": {"state": "closed"}},
        "deep": {"circuit_open": True},
        "role": {"profile": "fast", "circuit": {"state": "open"}},
    }
    cooled2 = redacted_settings(store, env={}, runtime_health=runtime2)
    conns = {row["name"]: row["health"] for row in cooled2["connections"]}
    models = {row["name"]: row["health"] for row in cooled2["models"]}
    assert conns["local"] == "cooldown" and models["fast"] == "cooldown"
    assert conns["cloud"] == "cooldown" and models["deep"] == "cooldown"
    assert conns["fresh"] == "untested" and models["idle"] == "untested"

    breaker_runtime = {"worker": {"profile": "deep",
                                  "breaker": {"state": "open"}}}
    cooled3 = redacted_settings(store, env={}, runtime_health=breaker_runtime)
    conns = {row["name"]: row["health"] for row in cooled3["connections"]}
    assert conns["cloud"] == "cooldown"


def test_atomic_setup_success_no_write_on_failure_and_single_save(tmp_path, monkeypatch):
    store = ProviderStore(tmp_path / "providers.json")
    connection_draft = {
        "name": "local", "preset": "ollama",
        "base_url": "http://127.0.0.1:11434/v1", "protocol": "openai",
        "api_key": "setup-secret", "api_key_env": "",
    }
    model_draft = {
        "name": "fast", "model": "llama3", "reasoning_effort": "medium",
    }
    with pytest.raises(SettingsError) as invalid:
        atomic_setup(store, connection_draft, {"name": "fast", "model": ""},
                     True, env={})
    assert invalid.value.status == 400
    assert not store.path.exists()

    with pytest.raises(SettingsError) as placeholder:
        atomic_setup(store, {**connection_draft, "api_key": "changeme"},
                     model_draft, True, env={})
    assert placeholder.value.status == 400
    assert "placeholder" in str(placeholder.value).lower()
    assert not store.path.exists()

    calls = {"count": 0}
    original_save = store.save

    def counting_save(data):
        calls["count"] += 1
        original_save(data)

    monkeypatch.setattr(store, "save", counting_save)
    result = atomic_setup(store, connection_draft, model_draft, True, env={})
    assert result["ok"] is True
    assert calls["count"] == 1
    assert result["connection"]["name"] == "local"
    assert result["model"]["name"] == "fast"
    assert result["routing"]["planner"] == "fast"
    assert result["routing"]["workers"] == ["fast"]
    assert result["routing"]["reviewer"] == ""
    assert result["routing"]["reviewer_enabled"] is True
    assert result["preview"]
    assert "follows the first worker" in result["preview"]
    assert "setup-secret" not in json.dumps(result)
    data = store.load()
    assert data["version"] == 2
    assert data["default"] == "fast"
    assert data["connections"]["local"]["api_key"] == "setup-secret"
    assert data["profiles"]["fast"]["model"] == "llama3"
    assert data["profiles"]["fast"]["reasoning_effort"] == "medium"
    assert data["routing"]["planner"] == "fast"
    assert data["routing"]["specialists"] == {}
    assert data["routing"]["fallback"] == ""
    saved_bytes = store.path.read_bytes()

    # Failing setup after the first write leaves the file byte-identical.
    with pytest.raises(SettingsError):
        atomic_setup(store, {
            "name": "local", "base_url": "http://127.0.0.1:11434/v1",
            "api_key": "", "api_key_env": "",
        }, {"name": "fast", "model": ""}, True, env={})
    assert store.path.read_bytes() == saved_bytes

    # Re-saving keeps the stored key when blank, supports reviewer off.
    result2 = atomic_setup(store, {
        "name": "local", "preset": "ollama",
        "base_url": "http://127.0.0.1:11434/v1",
        "api_key": "", "api_key_env": "",
    }, {"name": "fast", "model": "llama3-instruct"}, False, env={})
    assert calls["count"] == 2
    assert result2["routing"]["reviewer_enabled"] is False
    assert "Reviewer is off." in result2["preview"]
    data = store.load()
    assert data["connections"]["local"]["api_key"] == "setup-secret"
    assert data["profiles"]["fast"]["model"] == "llama3-instruct"
    assert data["default"] == "fast"
