"""Hermetic tests for provider store version 2 and compatibility."""
from __future__ import annotations

import json
import stat


from lasr.providers import (
    Connection,
    ProviderProfile,
    ProviderStore,
    connection_errors,
    default_routing,
    is_placeholder_key,
    model_profile_errors,
    routing_errors,
    routing_preview,
    routing_warnings,
)


def _write(path, payload):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload), encoding="utf-8")


def test_v1_inline_profile_still_resolves(tmp_path):
    path = tmp_path / "providers.json"
    _write(path, {
        "version": 1,
        "default": "fast",
        "profiles": {
            "fast": {
                "base_url": "http://127.0.0.1:11434/v1",
                "protocol": "openai",
                "model": "llama3",
                "api_key_env": "LOCAL_KEY",
                "api_key": "stored-secret",
                "planner_model": "planner-a",
                "worker_model": "worker-a",
                "reviewer_model": "reviewer-a",
            }
        },
    })
    store = ProviderStore(path)
    profile = store.get("fast")
    assert profile is not None
    assert profile.base_url == "http://127.0.0.1:11434/v1"
    assert profile.api_key == "stored-secret"
    assert profile.api_key_env == "LOCAL_KEY"
    assert profile.planner_model == "planner-a"
    assert profile.resolve_api_key({"LOCAL_KEY": "env-key"}) == "env-key"
    assert profile.resolve_api_key({}) == ""
    assert store.routing() is None


def test_v2_round_trip_and_key_redaction(tmp_path):
    store = ProviderStore(tmp_path / "providers.json")
    payload = {
        "version": 2,
        "default": "fast",
        "connections": {
            "local": {
                "protocol": "openai",
                "base_url": "http://127.0.0.1:11434/v1",
                "api_key": "super-secret-value",
                "api_key_env": "",
                "preset": "ollama",
                "last_check": {"ok": True, "checked_at": "2026-12-21T00:00:00Z",
                               "message": "connected"},
            }
        },
        "profiles": {
            "fast": {
                "connection": "local",
                "model": "llama3",
                "planner_model": "",
                "worker_model": "",
                "reviewer_model": "",
                "reasoning_effort": "",
            }
        },
        "routing": {
            "planner": "fast",
            "reviewer": "",
            "reviewer_enabled": True,
            "workers": ["fast", "fast"],
            "specialists": {"recon": "fast"},
            "fallback": "",
        },
    }
    store.save(payload)
    data = store.load()
    assert data["version"] == 2
    saved = store.get("fast")
    assert saved is not None
    assert saved.connection == "local"
    assert saved.base_url == "http://127.0.0.1:11434/v1"
    assert saved.api_key == "super-secret-value"
    assert store.routing()["workers"] == ["fast", "fast"]
    connection = store.connections()["local"]
    public = connection.public_dict({})
    assert "super-secret-value" not in json.dumps(public)
    assert public["has_stored_key"] is True
    assert public["key_source"] == "stored"
    assert public["key_status"] == "Stored"
    assert "api_key" not in public
    assert stat.S_IMODE(store.path.stat().st_mode) == 0o600
    assert stat.S_IMODE(store.path.parent.stat().st_mode) == 0o700


def test_normalize_groups_inline_profiles_and_preserves_data(tmp_path):
    path = tmp_path / "providers.json"
    _write(path, {
        "version": 1,
        "default": "alpha",
        "profiles": {
            "alpha": {
                "base_url": "http://127.0.0.1:11434/v1", "protocol": "openai",
                "model": "m-a", "api_key": "k1", "api_key_env": "",
                "preset": "ollama", "worker_model": "worker-override",
            },
            "beta": {
                "base_url": "http://127.0.0.1:11434/v1", "protocol": "openai",
                "model": "m-b", "api_key": "k1", "api_key_env": "",
                "preset": "ollama", "reviewer_model": "reviewer-override",
            },
            "gamma": {
                "base_url": "https://example.test/v1", "protocol": "openai",
                "model": "m-c", "api_key": "k2", "api_key_env": "",
            },
        },
    })
    store = ProviderStore(path)
    normalized = store.normalized()
    assert normalized["version"] == 2
    assert set(normalized["connections"]) == {"alpha", "gamma"}
    assert normalized["connections"]["alpha"]["api_key"] == "k1"
    assert normalized["connections"]["alpha"]["base_url"] == "http://127.0.0.1:11434/v1"
    assert normalized["connections"]["gamma"]["api_key"] == "k2"
    assert normalized["profiles"]["alpha"]["connection"] == "alpha"
    assert normalized["profiles"]["beta"]["connection"] == "alpha"
    assert normalized["profiles"]["gamma"]["connection"] == "gamma"
    assert normalized["profiles"]["alpha"]["worker_model"] == "worker-override"
    assert normalized["profiles"]["beta"]["reviewer_model"] == "reviewer-override"
    assert normalized["profiles"]["alpha"]["model"] == "m-a"
    for profile in normalized["profiles"].values():
        assert "api_key" not in profile
        assert "base_url" not in profile
    assert normalized["routing"] == default_routing()
    # Reloading from disk still resolves inline profiles until first write.
    assert store.get("beta").api_key == "k1"
    assert store.get("beta").base_url.startswith("http://127.0.0.1")


def test_normalize_avoids_existing_connection_name_collision(tmp_path):
    path = tmp_path / "providers.json"
    _write(path, {
        "version": 2,
        "default": "alpha",
        "connections": {
            "alpha": {
                "protocol": "openai", "base_url": "https://explicit.test/v1",
                "api_key": "", "api_key_env": "", "preset": "", "last_check": None,
            }
        },
        "profiles": {
            "alpha": {
                "base_url": "http://127.0.0.1:11434/v1", "protocol": "openai",
                "model": "m-a", "api_key": "k-inline",
            }
        },
    })
    normalized = ProviderStore(path).normalized()
    assert normalized["connections"]["alpha"]["base_url"] == "https://explicit.test/v1"
    assert normalized["profiles"]["alpha"]["connection"] == "alpha_2"
    assert normalized["connections"]["alpha_2"]["base_url"] == "http://127.0.0.1:11434/v1"
    assert normalized["connections"]["alpha_2"]["api_key"] == "k-inline"


def test_store_add_inline_profile_stays_readable_with_routing(tmp_path):
    store = ProviderStore(tmp_path / "providers.json")
    store.save({
        "version": 2, "default": "", "connections": {}, "profiles": {},
        "routing": default_routing(),
    })
    store.add(ProviderProfile(name="inline", base_url="http://127.0.0.1:1/v1",
                              model="m", api_key="k"), make_default=True)
    assert store.get("inline").base_url == "http://127.0.0.1:1/v1"
    normalized = store.normalized()
    assert "inline" in normalized["profiles"]
    assert normalized["profiles"]["inline"]["connection"] in normalized["connections"]


def test_placeholder_detection():
    for value in ["your-api-key", "CHANGEME", "replace-me", "replace_me",
                  "todo", "example-key", "<API_KEY>", "sk-xxxx",
                  "xxxx", "****", "....", "----"]:
        assert is_placeholder_key(value), value
    for value in ["", "real-secret-123", "sk-live-abc123", "ollama", "llama3"]:
        assert not is_placeholder_key(value), value


def test_connection_and_model_and_routing_validation():
    assert connection_errors("", {"protocol": "openai", "base_url": "http://x"})
    assert connection_errors("bad name", {"protocol": "openai", "base_url": "http://x"})
    assert any("openai" in e for e in connection_errors(
        "x", {"protocol": "anthropic", "base_url": "http://x"}))
    assert any("http" in e for e in connection_errors(
        "x", {"protocol": "openai", "base_url": "localhost:11434"}))
    assert connection_errors("ok", {"protocol": "openai", "base_url": "http://x"}) == []

    connections = {
        "local": Connection(name="local", base_url="http://127.0.0.1:11434/v1",
                            api_key="changeme-key", api_key_env=""),
        "envconn": Connection(name="envconn", base_url="https://api.test/v1",
                              api_key_env="TEST_KEY"),
    }
    profiles = {
        "fast": ProviderProfile(name="fast", base_url=connections["local"].base_url,
                                protocol="openai", model="llama3",
                                connection="local", api_key="changeme-key",
                                api_key_env=""),
        "env": ProviderProfile(name="env", base_url=connections["envconn"].base_url,
                               protocol="openai", model="m",
                               connection="envconn",
                               api_key_env="TEST_KEY"),
        "broken": ProviderProfile(name="broken", base_url="not-a-url",
                                  protocol="openai", model="", connection="missing"),
        "inline": ProviderProfile(name="inline", base_url="http://127.0.0.1:1/v1",
                                  protocol="openai", model="m"),
        "nokey": ProviderProfile(name="nokey", base_url="http://127.0.0.1:1/v1",
                                 protocol="openai", model="m"),
    }
    assert model_profile_errors("broken", profiles["broken"], connections)
    assert model_profile_errors("fast", profiles["fast"], connections) == []

    routing = {
        "planner": "fast", "reviewer": "", "reviewer_enabled": True,
        "workers": ["fast", "env"], "specialists": {"injection": "inline"},
        "fallback": "",
    }
    assert routing_errors(routing, profiles, connections, env={"TEST_KEY": "real"}) == []
    # Strict key check rejects placeholder stored key but not missing env var.
    errors = routing_errors(routing, profiles, connections, strict_keys=True, env={})
    assert any("placeholder" in e for e in errors)
    routing_env_only = {**routing, "workers": ["env"], "planner": "env",
                        "specialists": {}}
    assert routing_errors(routing_env_only, profiles, connections,
                          strict_keys=True, env={}) == []
    placeholder_errors = routing_errors(
        routing_env_only, profiles, connections, strict_keys=True,
        env={"TEST_KEY": "<your-api-key>"})
    assert any("placeholder" in e for e in placeholder_errors)

    bad_routing = {"planner": "missing", "workers": [], "reviewer": "ghost",
                   "reviewer_enabled": "yes", "specialists": {"": "fast"},
                   "fallback": "nope"}
    messages = routing_errors(bad_routing, profiles, connections, env={})
    joined = " ".join(messages)
    assert "Planner model is required" not in joined  # planner is missing name, checked below
    assert "model 'missing' does not exist" in joined
    assert "Worker pool" in joined
    assert "model 'ghost' does not exist" in joined
    assert "Reviewer enabled" in joined
    assert "Specialist override name" in joined
    assert "model 'nope' does not exist" in joined

    warnings = routing_warnings(routing_env_only, profiles, connections, env={})
    assert any("TEST_KEY" in w and "not set" in w for w in warnings)
    warnings_placeholder = routing_warnings(
        routing_env_only, profiles, connections, env={"TEST_KEY": "****"})
    assert any("placeholder" in w for w in warnings_placeholder)
    local_only = routing_warnings(
        {**routing, "workers": ["fast"], "specialists": {}},
        profiles, connections, env={})
    assert any("placeholder-looking" in w for w in local_only)
    no_key = routing_warnings(
        {"planner": "nokey", "workers": ["nokey"], "specialists": {}},
        profiles, connections, env={})
    assert any("no API key" in w for w in no_key)


def test_routing_preview_plain_language():
    connections = {
        "local": Connection(name="local", base_url="http://127.0.0.1:11434/v1"),
        "cloud": Connection(name="cloud", base_url="https://api.test/v1"),
    }
    profiles = {
        "fast": ProviderProfile(name="fast", base_url="http://127.0.0.1:11434/v1",
                                model="m1", connection="local"),
        "deep": ProviderProfile(name="deep", base_url="https://api.test/v1",
                                model="m2", connection="cloud"),
        "backup": ProviderProfile(name="backup", base_url="https://api.test/v1",
                                  model="m3", connection="cloud"),
    }
    routing = {
        "planner": "fast", "reviewer": "deep", "reviewer_enabled": True,
        "workers": ["fast", "fast"], "specialists": {"injection": "deep"},
        "fallback": "backup",
    }
    preview = routing_preview(routing, profiles, connections)
    assert "Planner and 2 workers use 'fast' on local." in preview
    assert "Reviewer uses 'deep' on cloud." in preview
    assert "Injection tasks use 'deep' on cloud." in preview
    assert "Fallback is 'backup' on cloud." in preview

    off = routing_preview({**routing, "reviewer_enabled": False, "reviewer": ""},
                          profiles, connections)
    assert "Reviewer is off." in off
    follows = routing_preview({**routing, "reviewer": "", "specialists": {}},
                              profiles, connections)
    assert "Reviewer follows the first worker ('fast')." in follows
