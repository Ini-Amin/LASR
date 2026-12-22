"""Additional branch coverage for runtime, provider, session, release, URL,
benchmark-record, and authorization modules."""
from __future__ import annotations

import hashlib
import io
import json
import stat
import subprocess
import sys
import urllib.error
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import quote

import pytest

from lasr import authorization as auth_mod
from lasr import benchmark_records as bench_mod
from lasr import providers as providers_mod
from lasr import url_policy as url_mod
from lasr.authorization import (AuthorizationContext, ScopeEnforcer,
                                ScopeViolation, _decode_scoped_path,
                                _normalise_loopback_origin,
                                _normalise_path_prefix, _parse_datetime)
from lasr.benchmark_records import (GENESIS, _git_commit, _record_hash,
                                    load_records, record_benchmark,
                                    verify_records)
from lasr.providers import (PRESETS, ProviderProfile, ProviderStore,
                            ResolvedProvider, _ensure_private_dir,
                            _models_url, _urllib_get, _write_private_json,
                            check_profile, fetch_models, preset_defaults,
                            resolve_fallback_provider, resolve_hunt_providers,
                            resolve_provider_for_role,
                            resolve_reviewer_provider)
from lasr.release_gate import (_document, _read, _review, main as gate_main,
                               validate)
from lasr.sessions import (_synthesize_dangling_tool_results, list_runs,
                           load_run_state)
from lasr.store import EventStore
from lasr.tools import HuntScope
from lasr.trust_runtime import TrustRuntime
from lasr.url_policy import (AmbiguousURLError, StrictURL, _canonical_ip,
                             _normalized_paths, parse_strict_url,
                             strict_url_allowed)


# ---------------------------------------------------------------------------
# trust_runtime.py
# ---------------------------------------------------------------------------
class _Degrade:
    def __init__(self, fail: bool = False):
        self.fail = fail
        self.events: list[tuple] = []

    def record(self, *args):
        if self.fail:
            raise RuntimeError("degrade unavailable")
        self.events.append(args)


def test_trust_runtime_disabled_and_init_failures(tmp_path, monkeypatch):
    store = EventStore(tmp_path / "lasr.db")
    try:
        disabled = TrustRuntime(store, "run-off", [], target=None,
                                enabled=False)
        assert disabled.latest is None
        assert disabled.target_id == ""
        assert disabled.check("http_request") == (True, "ttda_disabled")
        assert disabled.flush_assessment() is False
        disabled.observe_result("http_request", {},
                                {"status": 200, "url": "http://x/"})

        # Init failure records through degrade; a broken degrade is swallowed.
        rec = _Degrade()
        failed = TrustRuntime(store, "run-fail", ["127.0.0.1"],
                              policy_path=tmp_path / "missing.json",
                              degrade=rec)
        assert "TTDAAssessmentError" in failed.summary()["error"]
        assert rec.events and rec.events[0][0] == "trust_runtime_init_failed"
        broken = TrustRuntime(store, "run-fail-2", ["127.0.0.1"],
                              policy_path=tmp_path / "missing.json",
                              degrade=_Degrade(fail=True))
        assert broken.guard is None
        assert broken.check("http_request")[1].startswith(
            "trust_runtime_error_fail_closed")

        # Scope construction failure is swallowed; hosts are still deduped.
        def boom(cls, **kwargs):
            raise RuntimeError("scope build failed")

        monkeypatch.setattr(HuntScope, "build", classmethod(boom))
        fallback = TrustRuntime(store, "run-scope", [" A.Test ", "a.test"],
                                enabled=False)
        assert fallback.scope is None
        assert fallback.allowed_hosts == ("a.test",)

        # Explicit scope allowed_hosts overrides the supplied host list.
        scope = SimpleNamespace(allowed_hosts=["Override.Test"])
        overridden = TrustRuntime(store, "run-override", ["ignored.test"],
                                  scope=scope, enabled=False)
        assert overridden.allowed_hosts == ("override.test",)
        assert overridden.target_id == "http://override.test"
    finally:
        store.close()


def test_trust_runtime_host_permission_fallbacks(tmp_path):
    store = EventStore(tmp_path / "lasr.db")
    try:
        class Registry:
            def __init__(self, mode):
                self.mode = mode

            def is_approved(self, host):
                if self.mode == "raise":
                    raise RuntimeError("registry down")
                return host == "approved.test"

        class Scope:
            allowed_hosts = ["allowed.test"]

            def __init__(self, mode):
                self.mode = mode

            def allows(self, host):
                if self.mode == "raise":
                    raise RuntimeError("scope down")
                return host == "scope-ok.test"

        runtime = TrustRuntime(store, "run-hosts", ["allowed.test"],
                               host_registry=Registry("raise"),
                               scope=Scope("raise"))
        assert runtime._host_allowed("allowed.test") is True
        assert runtime._host_allowed("other.test") is False

        runtime = TrustRuntime(store, "run-hosts-2", [],
                               host_registry=Registry("ok"),
                               scope=Scope("ok"))
        assert runtime._host_allowed("approved.test") is True
        assert runtime._host_allowed("scope-ok.test") is True
        assert runtime._host_allowed("nope.test") is False

        # No registry and scope without allows attribute.
        runtime = TrustRuntime(store, "run-hosts-3", ["allowed.test"],
                               scope=SimpleNamespace(
                                   allowed_hosts=["allowed.test"]))
        assert runtime._host_allowed("allowed.test") is True

        # Enabled runtime with guard cleared fails closed as unavailable.
        unavailable = TrustRuntime(store, "run-unavailable", ["127.0.0.1"])
        unavailable.guard = None
        unavailable._error = ""
        assert unavailable.check("http_request") == (
            False, "trust_runtime_unavailable_fail_closed")
    finally:
        store.close()


def test_trust_runtime_observations_throttle_and_error_paths(tmp_path,
                                                              monkeypatch):
    store = EventStore(tmp_path / "lasr.db")
    try:
        runtime = TrustRuntime(store, "run-main", ["127.0.0.1"],
                               target="http://127.0.0.1:9",
                               assessment_interval=100.0)
        assert runtime.check("http_request") == (
            True, "pre_observation_scope_authorized")
        assert runtime.summary()["pre_observation_checks"] == 1

        first = {"status": 200, "url": "http://127.0.0.1:9/a",
                 "headers": {"Server": "nginx"}, "body": "one"}
        runtime.observe_result("http_request", {"url": first["url"]}, first)
        assert runtime.summary()["assessment_rounds"] == 1

        # Non-dict or error results are ignored.
        runtime.observe_result("http_request", {}, "not-a-dict")
        runtime.observe_result("http_request", {}, {"status": 200,
                                                    "error": "timeout"})
        runtime.observe_result("http_request", {},
                               {"status": "200", "url": "http://x/"})
        # Out-of-scope host is ignored.
        runtime.observe_result("http_request", {},
                               {"status": 200,
                                "url": "http://outside.test/a"})

        # Changed observation during throttle marks assessment pending.
        second = {"status": 200, "url": "http://127.0.0.1:9/b",
                  "headers": None, "body": "two", "truncated": True}
        runtime.observe_result("http_request", {"url": second["url"]}, second)
        summary = runtime.summary()
        assert summary["pending_assessment"] is True
        assert summary["assessment_rounds"] == 1
        # check() flushes pending assessment but still throttled.
        runtime.check("http_request")
        assert runtime.summary()["pending_assessment"] is True
        # Force flush runs the deferred round and clears pending.
        assert runtime.flush_assessment(force=True) is True
        assert runtime.summary()["assessment_rounds"] == 2
        assert runtime.flush_assessment(force=False) is False

        # Blank service header value is skipped; non-service headers yield
        # no service observation.
        assert runtime._service_observation(
            {"Server": "   ", "X-Canary": "value"}) is None
        runtime.observe_result(
            "http_request", {},
            {"status": 200, "url": "http://127.0.0.1:9/c",
             "headers": {"Server": "  ", "X-Other": "yes"},
             "body": "three"})

        # Reuse an existing evidence digest when present.
        digest = store.put_evidence(b"pre-stored", "application/json",
                                    run_id="run-main", tool="test")
        runtime.observe_result(
            "http_request", {},
            {"status": 200, "url": "http://127.0.0.1:9/d",
             "headers": {"Server": "nginx"}, "body": "four",
             "evidence_sha256": digest})

        # Asset observation is only recorded once.
        disabled = TrustRuntime(store, "run-asset", ["127.0.0.1"],
                                enabled=False)
        disabled._ensure_asset_observation()
        disabled._ensure_asset_observation()
        assert len(disabled._observations) == 1

        # Trimming preserves asset metadata and removes other observations.
        disabled.max_observations = 2
        disabled._observations = {
            "asset": {"observation_type": "asset_metadata"},
            "h1": {"observation_type": "http_response"},
            "h2": {"observation_type": "http_response"},
            "h3": {"observation_type": "http_response"},
        }
        assert disabled._trim_observations() is True
        assert len(disabled._observations) == 2
        assert "asset" in disabled._observations
        assert disabled._trim_observations() is False

        # Exception during observation sets error and calls degrade; degrade
        # failure itself is swallowed.
        err_runtime = TrustRuntime(store, "run-err", ["127.0.0.1"],
                                   degrade=_Degrade(fail=True))
        monkeypatch.setattr(err_runtime, "_put_json_evidence",
                            lambda payload, tool: (_ for _ in ()).throw(
                                RuntimeError("evidence boom")))
        err_runtime.observe_result(
            "http_request", {},
            {"status": 200, "url": "http://127.0.0.1:9/e",
             "headers": {"Server": "nginx"}, "body": "x"})
        assert "RuntimeError: evidence boom" in err_runtime.summary()["error"]
    finally:
        store.close()


# ---------------------------------------------------------------------------
# providers.py
# ---------------------------------------------------------------------------
class _Args:
    def __init__(self, **kwargs):
        for name in ("provider", "planner_provider", "worker_provider",
                     "reviewer_provider", "fallback_provider", "model",
                     "planner_model", "worker_model", "reviewer_model",
                     "fallback_model", "base_url", "fallback_base_url"):
            setattr(self, name, None)
        for key, value in kwargs.items():
            setattr(self, key, value)


def test_providers_urllib_and_private_file_helpers(tmp_path, monkeypatch):
    class FakeResponse:
        status = 200
        headers = {"Content-Type": "application/json"}

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def read(self):
            return b'{"ok": true}'

    failed: dict[str, object] = {}

    class FakeOpener:
        def open(self, request, timeout=None):
            if failed:
                raise urllib.error.HTTPError(
                    "http://example.test/v1/models", 404, "not found",
                    {"X-Err": "1"}, io.BytesIO(b"missing"))
            return FakeResponse()

    def fake_build_opener(*handlers):
        assert handlers
        return FakeOpener()

    monkeypatch.setattr(providers_mod.urllib.request, "build_opener",
                        fake_build_opener)
    status, headers, raw = _urllib_get("http://example.test/v1/models",
                                       {"Accept": "application/json"}, 1.0)
    assert status == 200 and headers["Content-Type"] == "application/json"
    assert raw == b'{"ok": true}'

    failed["yes"] = True
    status, headers, raw = _urllib_get("http://example.test/v1/models", {}, 1.0)
    assert status == 404 and headers == {"X-Err": "1"} and raw == b"missing"

    monkeypatch.setenv("LASR_CONFIG_DIR", str(tmp_path / "envcfg"))
    assert providers_mod.config_dir() == tmp_path / "envcfg"
    assert providers_mod.config_path() == tmp_path / "envcfg" / "providers.json"

    with monkeypatch.context() as patch:
        patch.setattr(Path, "chmod",
                      lambda self, mode: (_ for _ in ()).throw(OSError("ro")))
        ro_dir = tmp_path / "readonly"
        _ensure_private_dir(ro_dir)
        assert ro_dir.is_dir()

    target = tmp_path / "private" / "providers.json"
    with monkeypatch.context() as patch:
        patch.setattr(providers_mod.os, "replace",
                      lambda *a: (_ for _ in ()).throw(OSError("replace")))
        with pytest.raises(OSError, match="replace"):
            _write_private_json(target, {"a": 1})
    assert not list((tmp_path / "private").glob(".providers-*"))

    target2 = tmp_path / "private2" / "providers.json"
    with monkeypatch.context() as patch:
        patch.setattr(providers_mod.os, "replace",
                      lambda *a: (_ for _ in ()).throw(OSError("replace")))
        patch.setattr(providers_mod.os, "unlink",
                      lambda *a: (_ for _ in ()).throw(OSError("unlink")))
        with pytest.raises(OSError, match="replace"):
            _write_private_json(target2, {"a": 2})

    _write_private_json(tmp_path / "good" / "providers.json", {"version": 1})
    assert stat.S_IMODE((tmp_path / "good" / "providers.json").stat().st_mode) == 0o600


def test_providers_profile_and_store_lifecycle(tmp_path):
    profile = ProviderProfile(name="p", base_url="http://127.0.0.1:1/v1",
                              model="m", api_key_env="ENV_KEY",
                              api_key="stored-key")
    assert profile.public_dict()["key_source"] == "env:ENV_KEY"
    assert profile.resolve_api_key({"ENV_KEY": "from-env"}) == "from-env"
    stored_only = ProviderProfile(name="s", base_url="http://x", api_key="k")
    assert stored_only.public_dict()["key_source"] == "stored"
    assert stored_only.resolve_api_key({}) == "k"
    none_key = ProviderProfile(name="n", base_url="http://x")
    assert none_key.public_dict()["key_source"] == "none"
    restored = ProviderProfile.from_storage("n", stored_only.to_storage())
    assert restored.api_key == "k"

    store = ProviderStore(tmp_path / "missing" / "providers.json")
    assert store.load() == {"version": 1, "default": "", "profiles": {}}
    assert store.default_name() == ""
    assert store.default_profile() is None

    bad_json = tmp_path / "bad.json"
    bad_json.write_text("{", encoding="utf-8")
    with pytest.raises(ValueError, match="unreadable"):
        ProviderStore(bad_json).load()

    shape = tmp_path / "shape.json"
    shape.write_text("[]", encoding="utf-8")
    with pytest.raises(ValueError, match="invalid shape"):
        ProviderStore(shape).load()
    shape.write_text('{"profiles": []}', encoding="utf-8")
    with pytest.raises(ValueError, match="invalid shape"):
        ProviderStore(shape).load()

    partial = tmp_path / "partial.json"
    partial.write_text(json.dumps({
        "profiles": {"a": {"base_url": "http://x", "model": "m"}, "b": 5}
    }), encoding="utf-8")
    loaded = ProviderStore(partial)
    assert loaded.load()["version"] == 1
    profiles = loaded.profiles()
    assert list(profiles) == ["a"]
    assert loaded.get("a").protocol == "openai"
    assert loaded.get("missing") is None

    path = tmp_path / "cfg" / "providers.json"
    store = ProviderStore(path)
    with pytest.raises(ValueError, match="profile name"):
        store.add(ProviderProfile(name="bad name", base_url="http://x"))
    with pytest.raises(ValueError, match="profile name"):
        store.add(ProviderProfile(name="", base_url="http://x"))
    with pytest.raises(ValueError, match="base_url"):
        store.add(ProviderProfile(name="p", base_url="ftp://x"))
    with pytest.raises(ValueError, match="protocol"):
        store.add(ProviderProfile(name="p", base_url="http://x",
                                  protocol="anthropic"))
    store.add(ProviderProfile(name="first", base_url="http://127.0.0.1:1/v1",
                              model="m1"), make_default=False)
    assert store.default_name() == "first"
    store.add(ProviderProfile(name="second", base_url="http://127.0.0.1:2/v1",
                              model="m2"))
    assert store.default_name() == "first"
    with pytest.raises(ValueError, match="unknown provider profile"):
        store.set_default("missing")
    store.set_default("second")
    assert store.default_name() == "second"
    assert store.default_profile().name == "second"
    assert stat.S_IMODE(path.parent.stat().st_mode) == 0o700
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert store.remove("missing") is False
    assert store.remove("second") is True
    assert store.default_name() == "first"
    assert store.remove("first") is True
    assert store.default_name() == ""


def test_providers_presets_fetch_models_and_check_profile(monkeypatch):
    assert preset_defaults(" Ollama ") == PRESETS["ollama"]
    with pytest.raises(ValueError, match="unknown preset"):
        preset_defaults("missing")
    assert _models_url("http://x/v1/chat/completions") == "http://x/v1/models"
    assert _models_url("http://x/v1/") == "http://x/v1/models"

    calls = []

    def transport(url, headers, timeout):
        calls.append((url, dict(headers), timeout))
        return 200, {}, json.dumps({"data": [
            {"id": "m1"}, {"name": "m2"}, {"model": "m3"},
            "m4", {"id": "m1"}, {"id": ""}, 123, {"foo": "bar"},
        ]}).encode()

    assert fetch_models("http://fake/v1/chat/completions", "secret",
                        timeout=2.5, transport=transport) == [
        "m1", "m2", "m3", "m4"]
    assert calls[0][0] == "http://fake/v1/models"
    assert calls[0][1]["Authorization"] == "Bearer secret"
    assert calls[0][2] == 2.5

    assert fetch_models("http://fake/v1", transport=lambda u, h, t: (
        200, {}, b'{"models": [{"id": "via-models"}]}')) == ["via-models"]
    assert fetch_models("http://fake/v1", transport=lambda u, h, t: (
        200, {}, b'["raw-model", {"name": "named"}]')) == [
        "raw-model", "named"]
    with pytest.raises(ValueError, match="no model list"):
        fetch_models("http://fake/v1", transport=lambda u, h, t: (
            200, {}, b'{"data": "bad"}'))
    with pytest.raises(ValueError, match="non-JSON"):
        fetch_models("http://fake/v1", transport=lambda u, h, t: (
            200, {}, b"\xff\xfe"))
    with pytest.raises(ValueError, match="rejected the API key"):
        fetch_models("http://fake/v1", transport=lambda u, h, t: (
            401, {}, b"{}"))
    with pytest.raises(ValueError, match="rejected the API key"):
        fetch_models("http://fake/v1", transport=lambda u, h, t: (
            403, {}, b"{}"))
    with pytest.raises(ValueError, match="no /models endpoint"):
        fetch_models("http://fake/v1", transport=lambda u, h, t: (
            404, {}, b"{}"))
    with pytest.raises(ValueError, match="HTTP 500"):
        fetch_models("http://fake/v1", transport=lambda u, h, t: (
            500, {}, b"{}"))
    with pytest.raises(ValueError, match="cannot reach"):
        fetch_models("http://down.test/v1",
                     transport=lambda u, h, t: (_ for _ in ()).throw(
                         urllib.error.URLError("refused")))

    ok = check_profile(ProviderProfile(name="p", base_url="http://fake/v1",
                                       api_key="k"),
                       transport=lambda u, h, t: (
                           200, {}, b'{"data": [{"id": "m"}]}'))
    assert ok["ok"] is True and ok["models"] == ["m"]
    bad = check_profile(ProviderProfile(name="p", base_url="http://fake/v1"),
                        transport=lambda u, h, t: (
                            500, {}, b"{}"))
    assert bad["ok"] is False and bad["models"] == []
    resolved = ResolvedProvider("p", "http://x", "key", "m", source="s")
    assert resolved.public_dict() == {
        "profile": "p", "base_url": "http://x", "model": "m",
        "source": "s", "has_key": True}


def test_providers_role_resolution_and_fallbacks(tmp_path):
    store = ProviderStore(tmp_path / "providers.json")
    with pytest.raises(ValueError, match=r"\(none\)"):
        resolve_provider_for_role("planner", _Args(provider="missing"),
                                  env={}, store=store)
    store.add(ProviderProfile(
        name="lab", base_url="http://lab/v1", model="m",
        planner_model="pm", worker_model="wm", reviewer_model="rm",
        api_key_env="LAB_KEY", reasoning_effort="low"), make_default=True)
    with pytest.raises(ValueError, match="available: lab"):
        resolve_provider_for_role("planner", _Args(provider="missing"),
                                  env={}, store=store)

    planner_flag = resolve_provider_for_role(
        "planner", _Args(planner_provider="lab"), env={}, store=store)
    assert planner_flag.source == "planner_flag"
    assert planner_flag.model == "pm"
    assert planner_flag.reasoning_effort == "low"

    common_flag = resolve_provider_for_role(
        "worker", _Args(provider="lab"), env={}, store=store)
    assert common_flag.source == "provider_flag"
    assert common_flag.model == "wm"

    default_reviewer = resolve_provider_for_role(
        "reviewer", _Args(), env={}, store=store)
    assert default_reviewer.source == "default_profile"
    assert default_reviewer.model == "rm"

    # Profile model fallbacks when planner/worker/reviewer fields are absent.
    bare = ProviderStore(tmp_path / "bare.json")
    bare.add(ProviderProfile(name="bare", base_url="http://lab/v1",
                             model="only"), make_default=True)
    assert resolve_provider_for_role("planner", _Args(), env={},
                                     store=bare).model == "only"
    assert resolve_provider_for_role("worker", _Args(), env={},
                                     store=bare).model == "only"
    assert resolve_provider_for_role("reviewer", _Args(), env={},
                                     store=bare).model == "only"

    # Flag model/base overrides and env override resolve_api_key.
    overridden = resolve_provider_for_role(
        "worker", _Args(provider="lab", worker_model="flag-model",
                        base_url="http://override/v1"),
        env={"LAB_KEY": "env-secret", "LASR_LLM_REASONING_EFFORT": "high"},
        store=store)
    assert overridden.model == "flag-model"
    assert overridden.base_url == "http://override/v1"
    assert overridden.api_key == "env-secret"
    assert overridden.reasoning_effort == "high"

    legacy_env = {
        "LASR_LLM_BASE_URL": "http://legacy/v1",
        "LASR_LLM_API_KEY": "legacy-key",
        "LASR_LLM_MODEL": "base-model",
        "LASR_PLANNER_MODEL": "planner-env",
        "LASR_WORKER_MODEL": "worker-env",
        "LASR_REVIEWER_MODEL": "reviewer-env",
        "LASR_LLM_REASONING_EFFORT": "medium",
    }
    for role, expected in (("planner", "planner-env"),
                           ("worker", "worker-env"),
                           ("reviewer", "reviewer-env")):
        spec = resolve_provider_for_role(role, _Args(), env=legacy_env,
                                         store=ProviderStore(
                                             tmp_path / "missing.json"))
        assert spec.model == expected
        assert spec.source == "legacy_env"
        assert spec.base_url == "http://legacy/v1"
        assert spec.api_key == "legacy-key"

    with pytest.raises(ValueError, match="no LLM provider configured"):
        resolve_provider_for_role("planner", _Args(), env={},
                                  store=ProviderStore(
                                      tmp_path / "missing.json"))

    # Missing model errors for planner and worker.
    no_planner_model = ProviderStore(tmp_path / "nomodel.json")
    no_planner_model.add(ProviderProfile(name="nomodel",
                                         base_url="http://x/v1"))
    with pytest.raises(ValueError, match="no model configured for the planner"):
        resolve_hunt_providers(_Args(), env={}, store=no_planner_model)
    no_worker_model = ProviderStore(tmp_path / "noworker.json")
    no_worker_model.add(ProviderProfile(name="noworker", base_url="http://x/v1",
                                        planner_model="planner-only"))
    with pytest.raises(ValueError, match="no model configured for the worker"):
        resolve_hunt_providers(_Args(), env={}, store=no_worker_model)

    planner, worker = resolve_hunt_providers(_Args(), env={}, store=store)
    assert planner.model == "pm" and worker.model == "wm"

    worker_spec = ResolvedProvider("lab", "http://lab/v1", "k", "wm", "low",
                                   "default_profile")
    explicit = resolve_reviewer_provider(
        _Args(reviewer_provider="lab"), worker_spec, env={}, store=store)
    assert explicit.source == "reviewer_flag"
    env_reviewer = resolve_reviewer_provider(
        _Args(), worker_spec, env={"LASR_REVIEWER_MODEL": "env-rm"},
        store=store)
    assert env_reviewer.model == "env-rm"
    assert env_reviewer.base_url == "http://lab/v1"
    fallback_worker = resolve_reviewer_provider(
        _Args(), worker_spec, env={}, store=store)
    assert fallback_worker.model == "wm"

    # resolve_fallback_provider branches.
    with pytest.raises(ValueError, match="available: lab"):
        resolve_fallback_provider(_Args(fallback_provider="missing"), env={},
                                  store=store)
    no_model = ProviderStore(tmp_path / "fallback-nomodel.json")
    no_model.add(ProviderProfile(name="nom", base_url="http://x/v1"))
    with pytest.raises(ValueError, match="has no model"):
        resolve_fallback_provider(_Args(fallback_provider="nom"), env={},
                                  store=no_model)
    fb_profile = resolve_fallback_provider(
        _Args(fallback_provider="lab"), env={"LAB_KEY": "fk"}, store=store)
    assert fb_profile.source == "fallback_profile"
    assert fb_profile.model == "m" and fb_profile.api_key == "fk"
    assert resolve_fallback_provider(_Args(), env={}, store=store) is None
    with pytest.raises(ValueError, match="requires both"):
        resolve_fallback_provider(
            _Args(), env={"LASR_FALLBACK_BASE_URL": "http://only-base"},
            store=store)
    with pytest.raises(ValueError, match="requires both"):
        resolve_fallback_provider(
            _Args(fallback_model="only-model"), env={}, store=store)
    fb_env = resolve_fallback_provider(
        _Args(), env={"LASR_FALLBACK_BASE_URL": "http://fb/v1",
                      "LASR_FALLBACK_MODEL": "fb-model",
                      "LASR_FALLBACK_API_KEY": "fb-key",
                      "LASR_LLM_REASONING_EFFORT": "high"}, store=store)
    assert fb_env.source == "fallback_env"
    assert (fb_env.base_url, fb_env.model, fb_env.api_key) == (
        "http://fb/v1", "fb-model", "fb-key")


# ---------------------------------------------------------------------------
# sessions.py
# ---------------------------------------------------------------------------
def test_sessions_list_runs_and_selection_errors(tmp_path):
    store = EventStore(tmp_path / "sessions-a.db")
    try:
        store.append("hunt.note", {"no_run": True})
        store.append("hunt.started", {"run_id": "run-a", "goal": "ga",
                                      "planner_model": "pm"})
        store.append("hunt.resumed", {"run_id": "run-a"})
        store.append("hunt.summary", {"run_id": "run-a", "status": "finished"})
        store.append("hunt.started", {"run_id": "run-b", "mode": "single",
                                      "goal": "gb", "target": "http://t"})
        runs = list_runs(store)
        assert [run["run_id"] for run in runs] == ["run-b", "run-a"]
        run_a = next(run for run in runs if run["run_id"] == "run-a")
        assert run_a["resumed"] is True
        assert run_a["status"] == "finished"
        assert run_a["mode"] == "team"
        assert run_a["events"] == 3
        assert runs[0]["mode"] == "single"

        # Auto-selects the most recent hunt.started/summary run id.
        auto = load_run_state(store)
        assert auto["run_id"] == "run-b"
        with pytest.raises(ValueError, match="run not found"):
            load_run_state(store, "missing-run")
    finally:
        store.close()

    empty = EventStore(tmp_path / "sessions-empty.db")
    try:
        empty.append("hunt.note", {"foo": "bar"})
        with pytest.raises(ValueError, match="no hunt run found"):
            load_run_state(empty)
    finally:
        empty.close()


def test_sessions_replay_all_event_types_and_upgrade(tmp_path):
    store = EventStore(tmp_path / "sessions-b.db")
    try:
        rid = "r1"
        store.append("hunt.started", {
            "run_id": rid, "mode": "team", "goal": "goal", "target": "http://t",
            "scope": ["127.0.0.1"], "workspace": "/ws"})
        store.append("hunt.manifest", {
            "run_id": rid, "verified": True, "warnings": ["warn-code"]})
        store.append("hunt.intent_created", {
            "run_id": rid, "id": "i1", "title": "T", "instruction": "I",
            "reason": "R", "skill": "S", "specialist": "SP",
            "depends_on": ["i0"]})
        store.append("hunt.intent_created", {"run_id": rid, "id": "i2"})
        store.append("hunt.intent_created", {"run_id": rid, "id": "i3"})
        store.append("hunt.intent_claimed", {"run_id": rid, "intent_id": "i1",
                                             "attempt": 2})
        store.append("hunt.intent_claimed", {"run_id": rid, "intent_id": "ghost",
                                             "attempt": 1})
        store.append("hunt.intent_completed", {
            "run_id": rid, "intent_id": "i1", "status": "done", "attempt": 3,
            "facts_written": 4, "result_summary": "ok", "error": "none"})
        store.append("hunt.intent_failed", {
            "run_id": rid, "intent_id": "i3", "status": "failed"})
        store.append("hunt.intent_blocked", {
            "run_id": rid, "intent_id": "i2", "blocked_reason": "needs auth"})
        store.append("hunt.worker_error", {
            "run_id": rid, "intent_id": "i3", "error": "boom",
            "facts_written": 1})
        for kind in ("hunt.note", "hunt.fact", "hunt.hint", "hunt.reason"):
            store.append(kind, {"run_id": rid, "kind": kind, "text": kind})
        store.append("hunt.finding", {
            "run_id": rid, "id": "F-confirmed", "status": "confirmed"})
        store.append("hunt.finding", {
            "run_id": rid, "id": "F-held", "status": "pending",
            "held_reason": "needs verification", "description": "old"})
        store.append("hunt.finding_upgraded", {
            "run_id": rid, "id": "dup", "duplicate_of": "missing"})
        store.append("hunt.finding_upgraded", {
            "run_id": rid, "id": "dup2", "duplicate_of": "F-held",
            "description": "new", "evidence": "ev", "verification_method": "vm",
            "verified": True, "role": "worker", "intent_id": "i1",
            "evidence_sha256": "abc", "evidence_quote": "quote",
            "proof_event_id": "evt-1"})
        store.append("hunt.finding_duplicate", {"run_id": rid})
        store.append("hunt.message", {"run_id": rid, "message": "ignored"})
        store.append("hunt.message", {"run_id": rid, "message": {
            "role": "user", "content": "hi"}})
        store.append("hunt.message", {"run_id": rid, "message": {
            "role": "assistant", "content": "",
            "tool_calls": [
                {"id": "call-1", "function": {"name": "http_request"}},
                {"id": "call-2", "function": {}},
                {"function": {"name": "no-id"}},
            ]}})
        store.append("hunt.message", {"run_id": rid, "message": {
            "role": "tool", "tool_call_id": "call-1", "content": "ok"}})
        store.append("hunt.message", {"run_id": rid, "message": {
            "role": "assistant", "content": "done", "tool_calls": []}})
        store.append("hunt.llm_call", {
            "run_id": rid, "input_tokens": 11, "output_tokens": 7,
            "usage_estimated": True})
        store.append("hunt.llm_call", {"run_id": rid})
        store.append("hunt.tool_call", {"run_id": rid})
        store.append("hunt.intent_created", {"run_id": rid, "id": "i-running"})
        store.append("hunt.intent_claimed", {
            "run_id": rid, "intent_id": "i-running", "attempt": 1})
        store.append("hunt.summary", {
            "run_id": rid, "status": "finished", "steps": 4, "llm_calls": 2,
            "tool_calls": 1, "input_tokens": 11, "output_tokens": 7,
            "usage_estimated": True, "rounds": 2,
            "per_role": {"worker": {"llm_calls": 1}}})

        state = load_run_state(store, rid)
        assert state["mode"] == "team"
        assert state["manifest"] == {"verified": True, "warnings": ["warn-code"]}
        assert state["manifest_warnings"] == ["warn-code"]
        intents = {item["id"]: item for item in state["intents"]}
        assert intents["i1"]["status"] == "done"
        assert intents["i1"]["attempts"] == 3
        assert intents["i1"]["facts_written"] == 4
        assert intents["i1"]["result_summary"] == "ok"
        assert intents["i1"]["error"] == "none"
        assert intents["i2"]["status"] == "blocked"
        assert intents["i2"]["result_summary"] == "needs auth"
        assert intents["i3"]["status"] == "failed"
        assert intents["i3"]["error"] == "boom"
        assert intents["i-running"]["status"] == "pending"
        assert len(state["notes"]) == 4
        assert [f["id"] for f in state["findings"]] == ["F-confirmed", "F-held"]
        upgraded = state["findings"][1]
        assert upgraded["status"] == "confirmed"
        assert "held_reason" not in upgraded
        assert upgraded["description"] == "new"
        assert upgraded["evidence_quote"] == "quote"
        assert state["held_findings"] == []
        assert state["duplicate_findings"] == 1
        assert state["dangling_tool_calls"] == ["call-2"]
        synthesized = [m for m in state["messages"]
                       if m.get("role") == "tool"
                       and m.get("tool_call_id") == "call-2"]
        assert len(synthesized) == 1
        assert json.loads(synthesized[0]["content"])["tool"] == ""
        assert state["counters"] == {
            "steps": 4, "llm_calls": 2, "tool_calls": 1, "input_tokens": 11,
            "output_tokens": 7, "usage_estimated": True, "rounds": 2}
        assert state["per_role"] == {"worker": {"llm_calls": 1}}
        assert state["identify"] == "X-Bug-Bounty: Ini-Amin"
    finally:
        store.close()


def test_sessions_counters_fallback_mode_inference_and_synthesizer(tmp_path):
    store = EventStore(tmp_path / "sessions-c.db")
    try:
        store.append("hunt.started", {
            "run_id": "r-single", "goal": "g", "target": "http://t"})
        store.append("hunt.llm_call", {
            "run_id": "r-single", "input_tokens": 5, "output_tokens": 2,
            "usage_estimated": True})
        store.append("hunt.tool_call", {"run_id": "r-single"})
        store.append("hunt.intent_created", {"run_id": "r-single", "id": "i1"})
        store.append("hunt.intent_claimed", {
            "run_id": "r-single", "intent_id": "i1", "attempt": 1})
        state = load_run_state(store, "r-single")
        assert state["mode"] == "single"
        assert state["status"] == "interrupted"
        assert state["intents"][0]["status"] == "pending"
        assert state["counters"] == {
            "steps": 1, "llm_calls": 1, "tool_calls": 1, "input_tokens": 5,
            "output_tokens": 2, "usage_estimated": True, "rounds": 0}

        store.append("hunt.started", {"run_id": "r-team",
                                      "planner_model": "pm"})
        team_state = load_run_state(store, "r-team")
        assert team_state["mode"] == "team"

        messages = [
            {"role": "assistant", "content": "", "tool_calls": [
                {"id": "a1", "function": {"name": "shell"}},
                {"id": "a2", "function": {"name": "http_request"}},
            ]},
            {"role": "tool", "tool_call_id": "a1", "content": "done"},
            {"role": "user", "content": "next"},
            {"role": "assistant", "content": "no calls"},
        ]
        rebuilt, dangling = _synthesize_dangling_tool_results(messages)
        assert dangling == ["a2"]
        assert any(m.get("tool_call_id") == "a2" for m in rebuilt)
        assert any(m.get("content") == "next" for m in rebuilt)
    finally:
        store.close()


# ---------------------------------------------------------------------------
# release_gate.py
# ---------------------------------------------------------------------------
def _write(root: Path, relative: str, content: str) -> Path:
    path = root / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return path


def _roadmap_and_readme(root: Path, shipped: int = 6):
    headings, rows = [], []
    for i in range(9):
        phase = f"P{i}"
        status = "SHIPPED" if i < shipped else "PLANNED"
        headings.append(
            f"## {phase} — Phase title · {status}\n\n"
            "- [x] Acceptance criterion\n")
        rows.append(f"| {phase} — Phase title | **{status}** | Focus |")
    _write(root, "docs/roadmap.md", "\n".join(headings))
    _write(root, "README.md", "\n".join(rows))


def _release_record(root: Path, phase: str = "P5", **overrides):
    review = _write(root, f"docs/reviews/{phase.lower()}-implementation.md",
                    "Review evidence\n")
    bench = _write(root, f"docs/benchmarks/{phase.lower()}-results.md",
                   "Benchmark evidence\n")

    def evidence(path: Path):
        return {"path": path.relative_to(root).as_posix(),
                "sha256": hashlib.sha256(path.read_bytes()).hexdigest()}

    record = {
        "schema_version": 1,
        "phase": phase,
        "stage": "implementation",
        "verdict": "pass",
        "reviewer": "fixture-reviewer",
        "review_mode": "in_session",
        "implementation_revision": "a" * 40,
        "ci_run_url": "https://github.com/Ini-Amin/LASR/actions/runs/123",
        "ci_conclusion": "success",
        "review_document": evidence(review),
        "benchmark_document": evidence(bench),
        "limitations": ["Synthetic fixture only"],
        "findings": [{"id": "D1", "severity": "medium", "status": "accepted",
                      "resolution": "Accepted for fixture"}],
    }
    record.update(overrides)
    path = root / f"docs/reviews/{phase.lower()}-release.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(record), encoding="utf-8")
    return path


def test_release_gate_read_and_document_error_paths(tmp_path):
    root = tmp_path
    with pytest.raises(ValueError, match="invalid relative evidence path"):
        _read(root, "/etc/passwd", "docs/reviews")
    with pytest.raises(ValueError, match="invalid relative evidence path"):
        _read(root, "docs\\reviews\\x.md", "docs/reviews")
    with pytest.raises(ValueError, match="must be under"):
        _read(root, "docs/benchmarks/x.md", "docs/reviews")
    with pytest.raises(ValueError, match="must be under"):
        _read(root, "docs/reviews", "docs/reviews")
    with pytest.raises(ValueError, match="symbolic links"):
        target = _write(root, "docs/reviews/target.md", "data")
        link = root / "docs/reviews/link.md"
        link.symlink_to(target)
        _read(root, "docs/reviews/link.md", "docs/reviews")
    directory = root / "docs/reviews/dir.md"
    directory.mkdir(parents=True)
    with pytest.raises(ValueError, match="regular repository file"):
        _read(root, "docs/reviews/dir.md", "docs/reviews")
    valid = _write(root, "docs/reviews/ok.md", "hello")
    assert _read(root, "docs/reviews/ok.md", "docs/reviews") == b"hello"

    digest = hashlib.sha256(valid.read_bytes()).hexdigest()
    with pytest.raises(ValueError, match="must be an object"):
        _document(root, "not-an-object", "docs/reviews", "review")
    with pytest.raises(ValueError, match="Markdown"):
        _document(root, {"path": "docs/reviews/ok.txt",
                         "sha256": digest}, "docs/reviews", "review")
    with pytest.raises(ValueError, match="SHA-256"):
        _document(root, {"path": "docs/reviews/ok.md", "sha256": "short"},
                  "docs/reviews", "review")
    empty = _write(root, "docs/reviews/empty.md", "   \n")
    empty_digest = hashlib.sha256(empty.read_bytes()).hexdigest()
    with pytest.raises(ValueError, match="empty"):
        _document(root, {"path": "docs/reviews/empty.md",
                         "sha256": empty_digest}, "docs/reviews", "review")
    with pytest.raises(ValueError, match="digest does not match"):
        _document(root, {"path": "docs/reviews/ok.md",
                         "sha256": "b" * 64}, "docs/reviews", "review")
    _document(root, {"path": "docs/reviews/ok.md", "sha256": digest},
              "docs/reviews", "review")


def test_release_gate_review_validation_branches(tmp_path):
    root = tmp_path
    path = _release_record(root)
    _review(root, "P5")

    def check(overrides, message):
        _release_record(root, **overrides)
        with pytest.raises(ValueError, match=message):
            _review(root, "P5")

    path.write_text("[]", encoding="utf-8")
    with pytest.raises(ValueError, match="must be an object"):
        _review(root, "P5")
    check({"schema_version": 2}, "unsupported release record schema")
    check({"schema_version": True}, "unsupported release record schema")
    _release_record(root)
    phase_path = root / "docs/reviews/p5-release.json"
    phase_data = json.loads(phase_path.read_text(encoding="utf-8"))
    phase_data["phase"] = "P6"
    phase_path.write_text(json.dumps(phase_data), encoding="utf-8")
    with pytest.raises(ValueError, match="phase mismatch"):
        _review(root, "P5")
    check({"stage": "design"}, "implementation review")
    check({"reviewer": "  "}, "reviewer identification")
    check({"review_mode": "unknown"}, "review mode")
    check({"implementation_revision": "short"}, "full implementation commit")
    check({"ci_run_url": "https://example.test/run"},
          "repository CI run URL")
    check({"ci_conclusion": "failure"}, "successful CI")
    check({"limitations": "none"}, "limitations must be an explicit list")
    check({"limitations": ["ok", " "]}, "limitations must be an explicit list")
    check({"findings": "none"}, "findings must be an explicit list")
    check({"findings": ["not-a-dict"]}, "finding requires an ID")
    check({"findings": [{"severity": "low"}]}, "finding requires an ID")
    check({"findings": [
        {"id": "D1", "severity": "low", "status": "open"},
        {"id": "D1", "severity": "low", "status": "open"}]},
        "duplicate finding ID")
    check({"findings": [{"id": "D1", "severity": "huge",
                         "status": "open"}]}, "invalid severity")
    check({"findings": [{"id": "D1", "severity": "low",
                         "status": "weird"}]}, "invalid status")
    check({"findings": [{"id": "D1", "severity": "critical",
                         "status": "open"}]}, "unresolved critical/high")
    check({"findings": [{"id": "D1", "severity": "low",
                         "status": "resolved"}]},
          "resolution or acceptance rationale missing")
    check({"review_document": {"path": "docs/reviews/ok.pdf",
                               "sha256": "a" * 64}},
          "Markdown evidence document")

    # Duplicate JSON object field is rejected.
    _release_record(root)
    path.write_text(path.read_text(encoding="utf-8").replace(
        '{"schema_version": 1,',
        '{"schema_version": 1, "schema_version": 1,'), encoding="utf-8")
    with pytest.raises(ValueError, match="duplicate JSON field"):
        _review(root, "P5")


def test_release_gate_validate_and_main(tmp_path, monkeypatch, capsys):
    root = tmp_path / "ok"
    root.mkdir()
    _roadmap_and_readme(root, shipped=6)
    _release_record(root)
    assert validate(root) == []

    # Unreadable status documents.
    missing = tmp_path / "missing-docs"
    missing.mkdir()
    errors = validate(missing)
    assert errors and "cannot read release status documents" in errors[0]

    # Invalid roadmap heading, invalid README row, duplicate README phase.
    broken = tmp_path / "broken"
    broken.mkdir()
    _roadmap_and_readme(broken, shipped=6)
    heading_path = broken / "docs/roadmap.md"
    heading_path.write_text(heading_path.read_text(encoding="utf-8") +
                            "\n## P5 - Broken title\n"
                            "## P5 — Duplicate · SHIPPED\n", encoding="utf-8")
    readme_path = broken / "README.md"
    readme_text = readme_path.read_text(encoding="utf-8").replace(
        "| P4 — Phase title | **SHIPPED** | Focus |",
        "| P4 — Phase title | **PLANNED** | Focus |")
    readme_path.write_text(
        readme_text +
        "\n| P5 — Bad row | SHIPPED | Focus |\n"
        "| P5 — Duplicate | **SHIPPED** | Focus |\n", encoding="utf-8")
    _release_record(broken)
    errors = validate(broken)
    assert any("invalid roadmap phase heading" in e for e in errors)
    assert any("duplicate roadmap phase" in e for e in errors)
    assert any("invalid README phase row" in e for e in errors)
    assert any("duplicate README phase" in e for e in errors)
    assert any("README/roadmap status mismatch" in e for e in errors)

    # Missing roadmap/README status for a phase.
    incomplete = tmp_path / "incomplete"
    incomplete.mkdir()
    _roadmap_and_readme(incomplete, shipped=6)
    roadmap = incomplete / "docs/roadmap.md"
    roadmap.write_text("\n".join(
        line for line in roadmap.read_text(encoding="utf-8").splitlines()
        if not line.startswith("## P8 ")), encoding="utf-8")
    _release_record(incomplete)
    assert any("P8: missing roadmap or README status" in e
               for e in validate(incomplete))

    # Missing checklist, unchecked checklist, and earlier planned phase.
    checklist = tmp_path / "checklist"
    checklist.mkdir()
    _roadmap_and_readme(checklist, shipped=6)
    roadmap = checklist / "docs/roadmap.md"
    rows = []
    for line in roadmap.read_text(encoding="utf-8").splitlines():
        if line.startswith("- [x]"):
            line = "- [ ] Unchecked"
        rows.append(line)
    roadmap.write_text("\n".join(rows), encoding="utf-8")
    _release_record(checklist)
    errors = validate(checklist)
    assert any("unchecked acceptance criteria" in e for e in errors)

    missing_checks = tmp_path / "missing-checks"
    missing_checks.mkdir()
    _roadmap_and_readme(missing_checks, shipped=6)
    roadmap = missing_checks / "docs/roadmap.md"
    roadmap.write_text(roadmap.read_text(encoding="utf-8").replace(
        "- [x] Acceptance criterion", "plain text"), encoding="utf-8")
    _release_record(missing_checks)
    assert any("acceptance checklist missing" in e
               for e in validate(missing_checks))

    skipped = tmp_path / "skipped"
    skipped.mkdir()
    _roadmap_and_readme(skipped, shipped=5)
    for path in (skipped / "docs/roadmap.md", skipped / "README.md"):
        lines = []
        for line in path.read_text(encoding="utf-8").splitlines():
            if line.startswith(("## P6 ", "| P6 ")):
                line = line.replace("PLANNED", "SHIPPED")
            lines.append(line)
        path.write_text("\n".join(lines), encoding="utf-8")
    _release_record(skipped, phase="P6")
    assert any("earlier phase is still PLANNED" in e
               for e in validate(skipped))

    # Rejected review record surfaces as a validate error.
    rejected = tmp_path / "rejected"
    rejected.mkdir()
    _roadmap_and_readme(rejected, shipped=6)
    _release_record(rejected, verdict="fail")
    assert any("release evidence rejected" in e for e in validate(rejected))

    monkeypatch.setattr(sys, "argv", ["release_gate", "--root", str(rejected)])
    assert gate_main() == 1
    assert "FAIL:" in capsys.readouterr().out

    monkeypatch.setattr(sys, "argv", ["release_gate", "--root", str(root)])
    assert gate_main() == 0
    assert "PASS:" in capsys.readouterr().out


# ---------------------------------------------------------------------------
# url_policy.py
# ---------------------------------------------------------------------------
def test_url_policy_parse_and_ip_canonicalization(monkeypatch):
    for bad in ("", "   ", None):
        with pytest.raises(AmbiguousURLError, match="URL is empty"):
            parse_strict_url(bad)
    with pytest.raises(AmbiguousURLError, match="whitespace or control"):
        parse_strict_url(" http://example.test/")
    with pytest.raises(AmbiguousURLError, match="whitespace or control"):
        parse_strict_url("http://example.test/\x7f")
    with pytest.raises(AmbiguousURLError, match="raw whitespace"):
        parse_strict_url("http://exa mple.test/")
    with pytest.raises(AmbiguousURLError, match="backslash"):
        parse_strict_url("http://example.test\\evil/")
    with pytest.raises(AmbiguousURLError, match="cannot be parsed"):
        parse_strict_url("http://[::1")
    with pytest.raises(AmbiguousURLError, match="absolute http"):
        parse_strict_url("ftp://example.test/")
    with pytest.raises(AmbiguousURLError, match="no authority"):
        parse_strict_url("http:/path")
    with pytest.raises(AmbiguousURLError, match="userinfo"):
        parse_strict_url("http://user@example.test/")
    with pytest.raises(AmbiguousURLError, match="Unicode host"):
        parse_strict_url("http://exämple.test/")
    with pytest.raises(AmbiguousURLError, match="percent-encoded host"):
        parse_strict_url("http://exa%6dple.test/")
    with pytest.raises(AmbiguousURLError, match="invalid port"):
        parse_strict_url("http://example.test:abc/")
    with pytest.raises(AmbiguousURLError, match="no host"):
        parse_strict_url("http://:80/")
    with pytest.raises(AmbiguousURLError, match="trailing dot"):
        parse_strict_url("http://example.test./")
    with pytest.raises(AmbiguousURLError, match="empty host label"):
        parse_strict_url("http://a..b/")
    with pytest.raises(AmbiguousURLError, match="host is too long"):
        parse_strict_url("http://" + "a" * 250 + ".com/")
    with pytest.raises(AmbiguousURLError, match="non-canonical IPv4"):
        parse_strict_url("http://127.0.0.01/")
    with pytest.raises(AmbiguousURLError, match="non-canonical IPv4"):
        parse_strict_url("http://256.1.1.1/")
    with pytest.raises(AmbiguousURLError, match="non-canonical IPv6"):
        parse_strict_url("http://[0:0:0:0:0:0:0:1]/")
    with pytest.raises(AmbiguousURLError, match="cannot be parsed"):
        parse_strict_url("http://[::g]/")
    with pytest.raises(AmbiguousURLError, match="invalid IPv6"):
        _canonical_ip("::g")

    class FakeIPv4:
        def __init__(self, value):
            self.value = value

        def __str__(self):
            return "1.2.3.4"

    with monkeypatch.context() as patch:
        patch.setattr(url_mod.ipaddress, "IPv4Address", FakeIPv4)
        with pytest.raises(AmbiguousURLError, match="non-canonical IPv4"):
            _canonical_ip("1.2.3.5")

    with pytest.raises(AmbiguousURLError, match="zone identifier"):
        _canonical_ip("fe80::1%eth0")
    assert _canonical_ip("example.test") is None

    valid = parse_strict_url("http://127.0.0.1/a//b/../%2e%2e/c?x=1")
    assert valid.scheme == "http" and valid.host == "127.0.0.1"
    assert valid.port is None
    assert any("/../" in form for form in valid.normalized_paths)
    forms = _normalized_paths("/api//x/%252e")
    assert "/api//x/%252e" in forms
    assert "/api//x/%2e" in forms
    assert "/api//x/." in forms
    ipv6 = parse_strict_url("https://[::1]:8443/path")
    assert ipv6.host == "::1" and ipv6.port == 8443

    # Path not starting with slash is rejected.
    fake = SimpleNamespace(scheme="http", netloc="example.test",
                           path="relative", query="", fragment="",
                           hostname="example.test", port=None)
    monkeypatch.setattr(url_mod, "urlsplit", lambda value: fake)
    with pytest.raises(AmbiguousURLError, match="path must start"):
        parse_strict_url("http://example.test/whatever")
    monkeypatch.setattr(url_mod, "urlsplit",
                        lambda value: __import__("urllib.parse",
                                                 fromlist=["urlsplit"]).urlsplit(value))
    restored = parse_strict_url("http://example.test/ok")
    assert isinstance(restored, StrictURL)


def test_url_policy_allowed_helper():
    class GoodScope:
        def allows(self, host):
            return host == "good.test"

    ok, reason, parsed = strict_url_allowed(
        GoodScope(), "http://good.test/path")
    assert ok is True and reason == "" and parsed.host == "good.test"

    ok, reason, parsed = strict_url_allowed(
        GoodScope(), "http://bad.test/path")
    assert (ok, reason) == (False, "out_of_scope") and parsed is not None

    ok, reason, parsed = strict_url_allowed(
        SimpleNamespace(), "http://good.test/path")
    assert (ok, reason) == (False, "out_of_scope") and parsed is not None

    ok, reason, parsed = strict_url_allowed(GoodScope(), "not-a-url")
    assert ok is False and reason.startswith("ambiguous_url:") and parsed is None


# ---------------------------------------------------------------------------
# benchmark_records.py
# ---------------------------------------------------------------------------
def test_benchmark_records_git_loader_and_validation(tmp_path, monkeypatch):
    seen = []

    def ok_run(cmd, **kwargs):
        seen.append(cmd)
        return subprocess.CompletedProcess(cmd, 0, stdout=b"deadbeef\n",
                                           stderr=b"")

    with monkeypatch.context() as patch:
        patch.setattr(bench_mod.subprocess, "run", ok_run)
        assert _git_commit(tmp_path) == "deadbeef"
    assert seen and seen[0][0] == "git" and "rev-parse" in seen[0]

    with monkeypatch.context() as patch:
        patch.setattr(bench_mod.subprocess, "run",
                      lambda *a, **k: (_ for _ in ()).throw(
                          subprocess.CalledProcessError(1, ["git"])))
        assert _git_commit() == ""
    with monkeypatch.context() as patch:
        patch.setattr(bench_mod.subprocess, "run",
                      lambda *a, **k: (_ for _ in ()).throw(
                          OSError("no git")))
        assert _git_commit() == ""

    missing = tmp_path / "missing.jsonl"
    assert load_records(missing) == []

    records_path = tmp_path / "records.jsonl"
    records_path.write_text("\n  \n" + json.dumps({"a": 1}) + "\n", encoding="utf-8")
    assert load_records(records_path) == [{"a": 1}]

    bad_json = tmp_path / "bad.jsonl"
    bad_json.write_text("{not json\n", encoding="utf-8")
    with pytest.raises(ValueError, match="line 1"):
        load_records(bad_json)

    bad_shape = tmp_path / "shape.jsonl"
    bad_shape.write_text("[1, 2]\n", encoding="utf-8")
    with pytest.raises(ValueError, match="not an object"):
        load_records(bad_shape)

    with pytest.raises(ValueError, match="label must be one of"):
        record_benchmark({"benchmark": "x"}, tmp_path / "r.jsonl",
                         label="official")
    with pytest.raises(TypeError, match="result must be a dict"):
        record_benchmark(["not", "a", "dict"], tmp_path / "r.jsonl")

    with monkeypatch.context() as patch:
        patch.setattr(bench_mod, "_git_commit", lambda: "cafebabe")
        rec = record_benchmark({"benchmark": "demo", "score": 1},
                               tmp_path / "recs" / "r.jsonl",
                               label="external", notes="note")
    assert rec["git_commit"] == "cafebabe"
    assert rec["record_hash"] == _record_hash(rec)
    assert rec["kind"] == "demo"


def test_benchmark_records_verify_error_paths(tmp_path):
    invalid = tmp_path / "invalid.jsonl"
    invalid.write_text("{broken\n", encoding="utf-8")
    report = verify_records(invalid)
    assert report["valid"] is False and report["records"] == 0
    assert "line 1" in report["errors"][0]

    path = tmp_path / "valid.jsonl"
    first = record_benchmark({"benchmark": "demo", "score": 1}, path,
                             commit="a" * 40)
    assert verify_records(path) == {"valid": True, "records": 1, "errors": []}

    # Tampered chain hash.
    tampered = tmp_path / "tampered.jsonl"
    record = dict(first)
    record["prev_hash"] = "1" * 64
    tampered.write_text(json.dumps(record, sort_keys=True) + "\n",
                        encoding="utf-8")
    report = verify_records(tampered)
    assert any("prev_hash mismatch" in e for e in report["errors"])
    assert any("record_hash mismatch" in e for e in report["errors"])

    # Tampered notes changes record_hash but leaves result_sha256 valid.
    notes_changed = tmp_path / "notes.jsonl"
    record = dict(first)
    record["notes"] = "changed"
    notes_changed.write_text(json.dumps(record, sort_keys=True) + "\n",
                             encoding="utf-8")
    report = verify_records(notes_changed)
    assert any("record_hash mismatch" in e for e in report["errors"])
    assert not any("result_sha256" in e for e in report["errors"])

    # Tampered result digest.
    result_changed = tmp_path / "result.jsonl"
    record = json.loads(json.dumps(first))
    record["result"]["score"] = 99
    record["record_hash"] = _record_hash(record)
    result_changed.write_text(json.dumps(record, sort_keys=True) + "\n",
                              encoding="utf-8")
    report = verify_records(result_changed)
    assert any("result_sha256 mismatch" in e for e in report["errors"])

    # Non-object result is flagged.
    non_object = tmp_path / "nonobject.jsonl"
    record = json.loads(json.dumps(first))
    record["result"] = []
    record["record_hash"] = _record_hash(record)
    non_object.write_text(json.dumps(record, sort_keys=True) + "\n",
                          encoding="utf-8")
    report = verify_records(non_object)
    assert any("result is not an object" in e for e in report["errors"])
    assert GENESIS == "0" * 64


# ---------------------------------------------------------------------------
# authorization.py
# ---------------------------------------------------------------------------
def _auth_scope_data(repo: Path, **overrides):
    data = {
        "schema_version": 1,
        "engagement_id": "lab-1",
        "authorization_reference": "OWNER-APPROVAL-1",
        "authorized_by": "owner",
        "authorization_statement": "Read-only local lab testing.",
        "environment": "lab",
        "valid_from": "2026-01-01",
        "valid_until": "2027-01-01T00:00:00",
        "allowed_repo_roots": [str(repo)],
        "allowed_lab_origins": ["http://127.0.0.1:3000", "http://[::1]:8080"],
        "allowed_path_prefixes": ["/api"],
        "allowed_methods": ["GET", "HEAD"],
        "max_requests": 10,
        "requests_per_second": 1000,
        "max_response_bytes": 4096,
    }
    data.update(overrides)
    return data


def _write_scope(tmp_path: Path, data) -> Path:
    path = tmp_path / "scope.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


def test_authorization_helpers_branches(tmp_path, monkeypatch):
    with pytest.raises(ValueError, match="required"):
        _parse_datetime("")
    with pytest.raises(ValueError, match="required"):
        _parse_datetime(None)
    with pytest.raises(ValueError, match="invalid authorization timestamp"):
        _parse_datetime("not-a-date")
    assert _parse_datetime("2026-01-01") == datetime(
        2026, 1, 1, tzinfo=timezone.utc)
    assert _parse_datetime("2026-01-01T10:00:00").tzinfo == timezone.utc
    assert _parse_datetime("2026-01-01T10:00:00+02:00") == datetime(
        2026, 1, 1, 8, tzinfo=timezone.utc)

    # Force the date fallback branch even though modern datetime accepts dates.
    class RaisingDateTime(datetime):
        @classmethod
        def fromisoformat(cls, value):
            raise ValueError("forced")

    with monkeypatch.context() as patch:
        patch.setattr(auth_mod, "datetime", RaisingDateTime)
        parsed = _parse_datetime("2026-01-02")
    assert parsed == datetime(2026, 1, 2, tzinfo=timezone.utc)

    for bad in (123, "relative", ""):
        with pytest.raises(ValueError, match="absolute"):
            _decode_scoped_path(bad)
    with pytest.raises(ValueError, match="invalid separator"):
        _decode_scoped_path("//double")
    with pytest.raises(ValueError, match="invalid separator"):
        _decode_scoped_path("/a\\b")
    with pytest.raises(ValueError, match="invalid separator"):
        _decode_scoped_path("/a%5cb")
    with pytest.raises(ValueError, match="control characters"):
        _decode_scoped_path("/a%00b")
    with pytest.raises(ValueError, match="repeated separators"):
        _decode_scoped_path("/a//b")
    with pytest.raises(ValueError, match="dot segments"):
        _decode_scoped_path("/a/../b")
    with pytest.raises(ValueError, match="dot segments"):
        _decode_scoped_path("/a/./b")
    nested = "/%2e"
    for _ in range(6):
        nested = quote(nested, safe="/")
    with pytest.raises(ValueError, match="too many layers"):
        _decode_scoped_path(nested)
    assert _decode_scoped_path("/api/%2561") == "/api/a"

    with pytest.raises(ValueError, match="non-empty"):
        _normalise_path_prefix(" ")
    with pytest.raises(ValueError, match="non-empty"):
        _normalise_path_prefix(None)
    with pytest.raises(ValueError, match="query or fragment"):
        _normalise_path_prefix("/api?x=1")
    with pytest.raises(ValueError, match="query or fragment"):
        _normalise_path_prefix("/api#frag")
    assert _normalise_path_prefix("/api/") == "/api"
    assert _normalise_path_prefix("/") == "/"

    assert _normalise_loopback_origin("https://127.0.0.1") == (
        "https://127.0.0.1:443")
    assert _normalise_loopback_origin("http://[::1]:8080/") == (
        "http://[::1]:8080")
    with pytest.raises(ValueError, match="plain http"):
        _normalise_loopback_origin("ftp://127.0.0.1")
    with pytest.raises(ValueError, match="plain http"):
        _normalise_loopback_origin("http://u:p@127.0.0.1")
    with pytest.raises(ValueError, match="paths, queries or fragments"):
        _normalise_loopback_origin("http://127.0.0.1:3000/path")
    with pytest.raises(ValueError, match="paths, queries or fragments"):
        _normalise_loopback_origin("http://127.0.0.1:3000?q=1")
    with pytest.raises(ValueError, match="paths, queries or fragments"):
        _normalise_loopback_origin("http://127.0.0.1:3000#frag")
    with pytest.raises(ValueError, match="must include a host"):
        _normalise_loopback_origin("http://")
    with pytest.raises(ValueError, match="literal loopback IP"):
        _normalise_loopback_origin("http://localhost:3000")
    with pytest.raises(ValueError, match="only loopback"):
        _normalise_loopback_origin("http://10.0.0.1:3000")
    with pytest.raises(ValueError, match="invalid lab origin port"):
        _normalise_loopback_origin("http://127.0.0.1:notaport")

    fake_parsed = SimpleNamespace(
        scheme="http", username=None, password=None, path="", query="",
        fragment="", hostname="127.0.0.1", port=70000)
    with monkeypatch.context() as patch:
        patch.setattr(auth_mod, "urlsplit", lambda value: fake_parsed)
        with pytest.raises(ValueError, match="between 1 and 65535"):
            _normalise_loopback_origin("http://127.0.0.1:70000")


def test_authorization_load_and_enforcer_branches(tmp_path, monkeypatch):
    repo = tmp_path / "repo"
    repo.mkdir()
    nested = repo / "src"
    nested.mkdir()
    file_path = tmp_path / "file.txt"
    file_path.write_text("x", encoding="utf-8")

    path = _write_scope(tmp_path, _auth_scope_data(repo))
    context = AuthorizationContext.load(path)
    assert context.valid_from == datetime(2026, 1, 1, tzinfo=timezone.utc)
    assert context.valid_until.tzinfo == timezone.utc
    assert context.allowed_lab_origins == (
        "http://127.0.0.1:3000", "http://[::1]:8080")

    def expect_load_error(**overrides):
        bad = _write_scope(tmp_path, _auth_scope_data(repo, **overrides))
        with pytest.raises(ValueError):
            AuthorizationContext.load(bad)

    expect_load_error(schema_version=2)
    expect_load_error(authorized_by="   ")
    expect_load_error(environment="production")
    data = _auth_scope_data(repo)
    del data["allowed_path_prefixes"]
    _write_scope(tmp_path, data)
    with pytest.raises(ValueError, match="allowed_path_prefixes"):
        AuthorizationContext.load(tmp_path / "scope.json")
    expect_load_error(valid_from="nonsense")
    expect_load_error(valid_from="2027-01-01",
                      valid_until="2026-01-01")
    expect_load_error(allowed_repo_roots="not-a-list")
    expect_load_error(allowed_lab_origins="not-a-list")
    expect_load_error(allowed_methods="GET")
    expect_load_error(allowed_repo_roots=[str(file_path)])
    expect_load_error(allowed_methods=["POST"])
    expect_load_error(max_requests=0)
    expect_load_error(requests_per_second=0)
    expect_load_error(requests_per_second="inf")
    expect_load_error(max_response_bytes=0)

    enforcer = ScopeEnforcer(context)
    active = datetime(2026, 6, 1, tzinfo=timezone.utc)
    enforcer.assert_active(active)
    with pytest.raises(ScopeViolation, match="validity"):
        enforcer.assert_active(datetime(2025, 1, 1, tzinfo=timezone.utc))
    with pytest.raises(ScopeViolation, match="validity"):
        enforcer.assert_active(datetime(2028, 1, 1, tzinfo=timezone.utc))

    assert enforcer.authorize_repository(repo) == repo.resolve()
    assert enforcer.authorize_repository(nested) == nested.resolve()
    with pytest.raises(ScopeViolation, match="outside"):
        enforcer.authorize_repository(tmp_path)
    with pytest.raises(ScopeViolation, match="directory"):
        enforcer.authorize_repository(file_path)

    target = enforcer.authorize_url(
        "http://127.0.0.1:3000/api/health?view=summary", "get", now=active)
    assert target.request_target == "/api/health?view=summary"
    assert target.host == "127.0.0.1"
    ipv6_target = enforcer.authorize_url("http://[::1]:8080/api/v1", "HEAD",
                                         now=active)
    assert ipv6_target.host == "::1"

    with pytest.raises(ScopeViolation, match="not permitted"):
        enforcer.authorize_url("http://127.0.0.1:3000/api/", "POST",
                               now=active)
    for url in ("http://127.0.0.1:3000/api/\x7f",
                "http://127.0.0.1:3000/api/\\evil"):
        with pytest.raises(ScopeViolation, match="control characters"):
            enforcer.authorize_url(url, now=active)
    with pytest.raises(ScopeViolation, match="absolute http"):
        enforcer.authorize_url("ftp://127.0.0.1:3000/api/", now=active)
    with pytest.raises(ScopeViolation, match="userinfo and URL fragments"):
        enforcer.authorize_url("http://u@127.0.0.1:3000/api/", now=active)
    with pytest.raises(ScopeViolation, match="userinfo and URL fragments"):
        enforcer.authorize_url("http://127.0.0.1:3000/api/#frag", now=active)
    with pytest.raises(ScopeViolation, match="literal loopback IP"):
        enforcer.authorize_url("http://localhost:3000/api/", now=active)
    with pytest.raises(ScopeViolation, match="only loopback"):
        enforcer.authorize_url("http://10.0.0.1:3000/api/", now=active)
    with pytest.raises(ScopeViolation, match="not listed"):
        enforcer.authorize_url("http://127.0.0.1:3001/api/", now=active)
    with pytest.raises(ScopeViolation, match="repeated separators"):
        enforcer.authorize_url("http://127.0.0.1:3000/api//admin", now=active)
    with pytest.raises(ScopeViolation, match="outside the authorized path"):
        enforcer.authorize_url("http://127.0.0.1:3000/admin", now=active)

    fake_parsed = SimpleNamespace(
        scheme="http", hostname="127.0.0.1", username=None, password=None,
        fragment=None, port=70000, path="/api", query="")
    with monkeypatch.context() as patch:
        patch.setattr(auth_mod, "urlsplit", lambda value: fake_parsed)
        with pytest.raises(ScopeViolation, match="between 1 and 65535"):
            enforcer.authorize_url("http://127.0.0.1:70000/api", now=active)
