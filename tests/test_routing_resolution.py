"""Routing precedence and saved routing resolution tests."""
from __future__ import annotations

from types import SimpleNamespace

import pytest

from lasr.providers import (
    ProviderStore,
    resolve_fallback_provider,
    resolve_hunt_plan,
    resolve_hunt_providers,
    resolve_reviewer_enabled,
    resolve_reviewer_provider,
    resolve_specialist_specs,
    resolve_worker_specs,
)


def _args(**overrides):
    base = {
        "provider": None, "planner_provider": None, "worker_provider": None,
        "reviewer_provider": None, "fallback_provider": None,
        "model": None, "planner_model": None, "worker_model": None,
        "reviewer_model": None, "fallback_model": None,
        "fallback_base_url": None, "base_url": None,
        "no_reviewer": False,
    }
    base.update(overrides)
    return SimpleNamespace(**base)


def _store(tmp_path, *, routing=True, reviewer_enabled=True,
           reviewer="deep", fallback="backup"):
    store = ProviderStore(tmp_path / "providers.json")
    payload = {
        "version": 2,
        "default": "fast",
        "connections": {
            "local": {
                "protocol": "openai", "base_url": "http://127.0.0.1:11434/v1",
                "api_key": "", "api_key_env": "", "preset": "ollama",
                "last_check": None,
            },
            "cloud": {
                "protocol": "openai", "base_url": "https://cloud.test/v1",
                "api_key": "cloud-secret", "api_key_env": "", "preset": "",
                "last_check": None,
            },
        },
        "profiles": {
            "fast": {"connection": "local", "model": "llama3",
                     "planner_model": "", "worker_model": "w-fast",
                     "reviewer_model": "", "reasoning_effort": ""},
            "deep": {"connection": "cloud", "model": "deep-model",
                     "planner_model": "deep-planner", "worker_model": "",
                     "reviewer_model": "deep-reviewer", "reasoning_effort": "high"},
            "backup": {"connection": "cloud", "model": "backup-model",
                       "planner_model": "", "worker_model": "",
                       "reviewer_model": "", "reasoning_effort": ""},
            "placeholder": {"connection": "cloud", "model": "ph-model",
                            "planner_model": "", "worker_model": "",
                            "reviewer_model": "", "reasoning_effort": ""},
        },
    }
    if routing:
        payload["routing"] = {
            "planner": "fast",
            "reviewer": reviewer,
            "reviewer_enabled": reviewer_enabled,
            "workers": ["fast", "deep", "fast"],
            "specialists": {"injection": "deep"},
            "fallback": fallback,
        }
    store.save(payload)
    return store


def test_saved_routing_resolves_pool_reviewer_specialists_and_fallback(tmp_path):
    store = _store(tmp_path)
    plan = resolve_hunt_plan(_args(), env={}, store=store)
    assert plan.planner.profile_name == "fast"
    assert plan.planner.model == "llama3"
    assert plan.planner.source == "routing"
    assert [spec.profile_name for spec in plan.workers] == ["fast", "deep", "fast"]
    assert [spec.model for spec in plan.workers] == ["w-fast", "deep-model", "w-fast"]
    assert plan.reviewer is not None and plan.reviewer.profile_name == "deep"
    assert plan.reviewer.model == "deep-reviewer"
    assert plan.reviewer.reasoning_effort == "high"
    assert plan.reviewer_enabled is True
    assert plan.fallback is not None and plan.fallback.profile_name == "backup"
    assert plan.fallback.source == "routing_fallback"
    specialists = resolve_specialist_specs(_args(), env={}, store=store)
    assert specialists["injection"].profile_name == "deep"
    assert specialists["injection"].api_key == "cloud-secret"


def test_explicit_flags_override_routing_and_collapse_pool(tmp_path):
    store = _store(tmp_path)
    plan = resolve_hunt_plan(_args(worker_provider="deep"), env={}, store=store)
    assert plan.planner.profile_name == "fast"
    assert [spec.profile_name for spec in plan.workers] == ["deep"]
    assert resolve_specialist_specs(_args(worker_provider="deep"), env={},
                                    store=store) == {}

    plan = resolve_hunt_plan(_args(provider="deep"), env={}, store=store)
    assert plan.planner.profile_name == plan.workers[0].profile_name == "deep"
    assert len(plan.workers) == 1
    assert plan.planner.model == "deep-planner"
    assert plan.workers[0].model == "deep-model"
    assert plan.reviewer is not None
    assert plan.reviewer.profile_name == "deep"

    plan = resolve_hunt_plan(_args(planner_provider="backup"), env={}, store=store)
    assert plan.planner.profile_name == "backup"
    assert [spec.profile_name for spec in plan.workers] == ["fast", "deep", "fast"]

    with pytest.raises(ValueError, match="unknown provider profile"):
        resolve_hunt_plan(_args(provider="ghost"), env={}, store=store)


def test_legacy_env_bypasses_saved_routing(tmp_path):
    store = _store(tmp_path)
    env = {
        "LASR_LLM_BASE_URL": "http://legacy.test/v1",
        "LASR_LLM_API_KEY": "legacy-key",
        "LASR_LLM_MODEL": "legacy-model",
        "LASR_PLANNER_MODEL": "legacy-planner",
        "LASR_WORKER_MODEL": "legacy-worker",
    }
    plan = resolve_hunt_plan(_args(), env=env, store=store)
    assert plan.planner.source == "legacy_env"
    assert plan.planner.base_url == "http://legacy.test/v1"
    assert plan.planner.model == "legacy-planner"
    assert len(plan.workers) == 1
    assert plan.workers[0].model == "legacy-worker"
    assert plan.workers[0].api_key == "legacy-key"
    assert plan.reviewer is not None
    assert plan.reviewer.model == "legacy-worker"
    assert plan.reviewer_enabled is True
    assert plan.fallback is None
    assert resolve_specialist_specs(_args(), env=env, store=store) == {}


def test_model_override_flags_keep_connections(tmp_path):
    store = _store(tmp_path)
    plan = resolve_hunt_plan(_args(model="common-override"), env={}, store=store)
    assert [spec.model for spec in plan.workers] == ["common-override"] * 3
    assert [spec.base_url for spec in plan.workers] == [
        "http://127.0.0.1:11434/v1", "https://cloud.test/v1",
        "http://127.0.0.1:11434/v1",
    ]
    assert plan.planner.model == "common-override"
    assert plan.reviewer.model == "common-override"

    plan = resolve_hunt_plan(_args(planner_model="p-flag", worker_model="w-flag",
                                   reviewer_model="r-flag"), env={}, store=store)
    assert plan.planner.model == "p-flag"
    assert all(spec.model == "w-flag" for spec in plan.workers)
    assert plan.reviewer.model == "r-flag"


def test_reviewer_enabled_rules(tmp_path):
    store = _store(tmp_path, reviewer_enabled=False)
    plan = resolve_hunt_plan(_args(), env={}, store=store)
    assert plan.reviewer_enabled is False and plan.reviewer is None
    assert resolve_reviewer_enabled(_args(reviewer_model="override"), env={},
                                    store=store) is True
    enabled = resolve_hunt_plan(_args(reviewer_model="override"), env={}, store=store)
    assert enabled.reviewer is not None
    assert enabled.reviewer.profile_name == "deep"
    assert enabled.reviewer.model == "override"
    assert resolve_reviewer_enabled(_args(no_reviewer=True), env={},
                                    store=store) is False

    empty_reviewer = _store(tmp_path / "empty-rev", reviewer="")
    plan = resolve_hunt_plan(_args(), env={}, store=empty_reviewer)
    assert plan.reviewer is not None
    assert plan.reviewer.profile_name == "fast"
    assert plan.reviewer.model == "w-fast"
    plan = resolve_hunt_plan(_args(reviewer_model="rev-override"), env={},
                             store=empty_reviewer)
    assert plan.reviewer.profile_name == "fast"
    assert plan.reviewer.model == "rev-override"


def test_placeholder_key_runtime_allowed_and_fallback_flag_wins(tmp_path):
    store = _store(tmp_path)
    data = store.load()
    data["connections"]["cloud"]["api_key"] = "changeme-key"
    store.save(data)
    plan = resolve_hunt_plan(_args(), env={}, store=store)
    assert plan.reviewer.api_key == "changeme-key"
    fallback = resolve_fallback_provider(
        _args(fallback_provider="backup", fallback_model="fb-flag"), env={},
        store=store)
    assert fallback.profile_name == "backup"
    assert fallback.model == "fb-flag"
    assert fallback.source == "fallback_profile"


def test_invalid_saved_routing_raises(tmp_path):
    store = _store(tmp_path)
    data = store.load()
    data["routing"]["planner"] = "ghost"
    store.save(data)
    with pytest.raises(ValueError, match="saved routing is invalid"):
        resolve_hunt_plan(_args(), env={}, store=store)
    # Explicit provider flags still bypass broken saved routing for that role.
    planner, worker = resolve_hunt_providers(_args(provider="backup"), env={},
                                             store=store)
    assert planner.profile_name == "backup"
    assert worker.profile_name == "backup"


def test_no_routing_falls_back_to_default_profile(tmp_path):
    store = _store(tmp_path, routing=False)
    plan = resolve_hunt_plan(_args(), env={}, store=store)
    assert plan.planner.profile_name == plan.workers[0].profile_name == "fast"
    assert plan.planner.source == "default_profile"
    assert len(plan.workers) == 1
    assert plan.reviewer.profile_name == "fast"
    assert plan.reviewer_enabled is True

    # Empty default routing written by normalization stays compatible.
    store.save(store.normalized())
    plan = resolve_hunt_plan(_args(), env={}, store=store)
    assert plan.planner.profile_name == "fast"
    assert len(plan.workers) == 1


def test_worker_specs_and_reviewer_direct_helpers(tmp_path):
    store = _store(tmp_path)
    worker = resolve_hunt_providers(_args(), env={}, store=store)[1]
    specs = resolve_worker_specs(_args(), worker, env={}, store=store)
    assert len(specs) == 3
    reviewer = resolve_reviewer_provider(
        _args(), worker, env={"LASR_REVIEWER_MODEL": "env-review"}, store=store)
    assert reviewer.model == "env-review"
    assert reviewer.base_url == worker.base_url


def test_provider_from_spec_exposes_profile_name():
    from lasr.cli import _provider_from_spec
    from lasr.reliability import provider_health
    spec = SimpleNamespace(model="m", base_url="http://127.0.0.1:1/v1", api_key="",
                           reasoning_effort="", profile_name="fast")
    provider = _provider_from_spec(spec, 2.0)
    assert provider.profile_name == "fast"
    assert provider_health(provider)["profile"] == "fast"
