"""Hermetic API tests for the dashboard provider settings endpoints."""
from __future__ import annotations

import json
import threading
import urllib.error
import urllib.parse
import urllib.request
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from lasr import provider_settings
from lasr.dashboard import DashboardServer
from lasr.store import EventStore

LEGACY_ENV = (
    "LASR_LLM_BASE_URL",
    "LASR_LLM_API_KEY",
    "LASR_LLM_MODEL",
    "LASR_PLANNER_MODEL",
    "LASR_WORKER_MODEL",
    "LASR_REVIEWER_MODEL",
)
TEST_ENV_KEYS = (
    "LASR_TEST_SETTINGS_KEY",
    "LASR_TEST_ENV_ONLY",
    "LASR_TEST_MISSING_KEY",
    "LASR_TEST_ALT_KEY",
)


@pytest.fixture(autouse=True)
def _clean_environment(monkeypatch):
    for name in LEGACY_ENV + TEST_ENV_KEYS:
        monkeypatch.delenv(name, raising=False)


class _ModelsHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def do_GET(self):  # noqa: N802
        server = self.server
        server.seen.append({
            "path": self.path,
            "authorization": self.headers.get("Authorization", ""),
        })
        status = server.status
        if server.body is not None:
            body = server.body
        else:
            body = json.dumps({
                "data": [{"id": model} for model in server.models]
            }).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class _ModelsServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self):
        super().__init__(("127.0.0.1", 0), _ModelsHandler)
        self.seen: list[dict] = []
        self.models = ["llama3", "qwen2.5"]
        self.status = 200
        self.body: bytes | None = None

    @property
    def base_url(self) -> str:
        return f"http://127.0.0.1:{self.server_address[1]}/v1"


@pytest.fixture
def fake_models():
    server = _ModelsServer()
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2.0)


def _request(url, *, method="GET", payload=None, raw_body=None, headers=None):
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
    else:
        data = raw_body
    request = urllib.request.Request(url, data=data, method=method)
    if data is not None:
        request.add_header("Content-Type", "application/json")
    for key, value in (headers or {}).items():
        request.add_header(key, value)
    try:
        with urllib.request.urlopen(request, timeout=15) as response:
            return response.status, json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read().decode("utf-8"))


def _quote(name: str) -> str:
    return urllib.parse.quote(name, safe="")


@contextmanager
def _dashboard(tmp_path, payload=None, *, name="providers.json"):
    providers_path = tmp_path / name
    if payload is not None:
        providers_path.parent.mkdir(parents=True, exist_ok=True)
        providers_path.write_text(json.dumps(payload), encoding="utf-8")
    db_path = tmp_path / f"{providers_path.stem}.db"
    server = DashboardServer(
        db_path, port=0, providers_path=providers_path).start()
    try:
        yield server, providers_path
    finally:
        server.close()


def _store_payload(base_url: str) -> dict:
    return {
        "version": 2,
        "default": "fast",
        "connections": {
            "local": {
                "protocol": "openai",
                "base_url": base_url,
                "api_key": "",
                "api_key_env": "",
                "preset": "ollama",
                "last_check": {
                    "ok": True, "checked_at": "2026-12-21T00:00:00Z",
                    "message": "connected; 2 model(s) available"},
            },
            "cloud": {
                "protocol": "openai",
                "base_url": base_url,
                "api_key": "cloud-secret-abc123",
                "api_key_env": "",
                "preset": "",
                "last_check": {
                    "ok": False, "checked_at": "2026-12-21T00:00:00Z",
                    "message": "unreachable"},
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
            "workers": ["fast", "fast", "deep"],
            "specialists": {"injection": "deep"},
            "fallback": "",
        },
    }


def test_settings_aggregate_with_runtime_health_and_redaction(tmp_path, monkeypatch):
    monkeypatch.setenv("LASR_TEST_SETTINGS_KEY", "env-secret-xyz789")
    payload = _store_payload("http://127.0.0.1:11434/v1")
    payload["connections"]["cloud"]["api_key_env"] = "LASR_TEST_SETTINGS_KEY"
    with _dashboard(tmp_path, payload) as (server, providers_path):
        original_store_bytes = providers_path.read_bytes()
        store = EventStore(server.db_path)
        try:
            store.append("hunt.summary", {
                "run_id": "older-run", "status": "finished",
                "provider_health": {
                    "deep": {"profile": "deep", "model": "deep-model",
                             "breaker": {"state": "open"}},
                },
            })
            store.append("hunt.summary", {
                "run_id": "latest-run", "status": "finished",
                "provider_health": {
                    "fast": {"profile": "fast", "model": "llama3",
                             "breaker": {"state": "open"}},
                },
            })
        finally:
            store.close()

        status, body = _request(server.base_url + "/api/settings")
        assert status == 200
        for key in ("connections", "models", "routing", "default", "presets",
                    "specialists", "validation", "routing_preview",
                    "legacy_env", "ready", "status_message"):
            assert key in body
        dumped = json.dumps(body)
        assert "cloud-secret-abc123" not in dumped
        assert "env-secret-xyz789" not in dumped
        assert "api_key" not in {
            key for row in body["connections"] for key in row
        }
        assert body["default"] == "fast"
        assert body["ready"] is True
        assert body["presets"]["ollama"]["base_url"] == \
            "http://127.0.0.1:11434/v1"
        assert isinstance(body["specialists"], list)
        assert body["legacy_env"]["active"] is False

        connections = {row["name"]: row for row in body["connections"]}
        assert connections["local"]["health"] == "cooldown"
        assert connections["cloud"]["health"] == "error"
        assert connections["cloud"]["key_status"] == "Env: LASR_TEST_SETTINGS_KEY"
        assert connections["cloud"]["env_present"] is True
        assert connections["cloud"]["has_stored_key"] is True
        assert connections["cloud"]["models_using"] == ["deep"]
        models = {row["name"]: row for row in body["models"]}
        assert models["fast"]["health"] == "cooldown"
        assert models["deep"]["health"] == "error"
        assert "Injection tasks use 'deep' on cloud." in body["routing_preview"]
        assert body["validation"]["errors"] == []
        assert any("no API key" in w for w in body["validation"]["warnings"])
        # The aggregate read is read-only for the provider store.
        assert providers_path.read_bytes() == original_store_bytes


def test_connection_crud_key_preservation_clone_and_conflicts(tmp_path, fake_models):
    with _dashboard(tmp_path) as (server, providers_path):
        url = server.base_url
        status, created = _request(url + "/api/connections", method="POST", payload={
            "name": "local", "base_url": fake_models.base_url,
            "protocol": "openai", "preset": "ollama",
            "api_key": "local-secret-key-001", "api_key_env": "",
        })
        assert status == 200 and created["ok"] is True
        conn = created["connection"]
        assert conn["name"] == "local"
        assert conn["has_stored_key"] is True
        assert conn["key_status"] == "Stored"
        assert "local-secret-key-001" not in json.dumps(created)
        data = json.loads(providers_path.read_text(encoding="utf-8"))
        assert data["version"] == 2
        assert data["connections"]["local"]["api_key"] == "local-secret-key-001"

        status, duplicate = _request(url + "/api/connections", method="POST", payload={
            "name": "local", "base_url": fake_models.base_url})
        assert status == 409
        assert "exists" in duplicate["error"]

        status, invalid = _request(url + "/api/connections", method="POST", payload={
            "name": "placeholder", "base_url": fake_models.base_url,
            "api_key": "changeme"})
        assert status == 400 and "placeholder" in invalid["error"].lower()
        status, invalid = _request(url + "/api/connections", method="POST", payload={
            "name": "bad-url", "base_url": "localhost:11434"})
        assert status == 400 and "base url" in invalid["error"].lower()

        # Omitted or blank key preserves the stored key.
        status, updated = _request(url + "/api/connections/local", method="PUT",
                                   payload={"base_url": fake_models.base_url,
                                            "api_key": "", "api_key_env": ""})
        assert status == 200
        assert updated["connection"]["has_stored_key"] is True
        data = json.loads(providers_path.read_text(encoding="utf-8"))
        assert data["connections"]["local"]["api_key"] == "local-secret-key-001"
        status, updated = _request(url + "/api/connections/local", method="PUT",
                                   payload={"base_url": fake_models.base_url})
        assert status == 200
        data = json.loads(providers_path.read_text(encoding="utf-8"))
        assert data["connections"]["local"]["api_key"] == "local-secret-key-001"

        # Setting api_key_env switches resolution but keeps the stored key.
        status, updated = _request(url + "/api/connections/local", method="PUT",
                                   payload={"api_key_env": "LASR_TEST_ALT_KEY"})
        assert status == 200
        assert updated["connection"]["key_status"] == "Env: LASR_TEST_ALT_KEY"
        data = json.loads(providers_path.read_text(encoding="utf-8"))
        assert data["connections"]["local"]["api_key"] == "local-secret-key-001"

        # Non-empty api_key replaces the stored key.
        status, updated = _request(url + "/api/connections/local", method="PUT",
                                   payload={"api_key_env": "",
                                            "api_key": "replacement-key-002"})
        assert status == 200
        assert updated["connection"]["key_status"] == "Stored"
        data = json.loads(providers_path.read_text(encoding="utf-8"))
        assert data["connections"]["local"]["api_key"] == "replacement-key-002"

        # clear_key removes the stored key.
        status, updated = _request(url + "/api/connections/local", method="PUT",
                                   payload={"clear_key": True})
        assert status == 200
        assert updated["connection"]["has_stored_key"] is False
        assert updated["connection"]["key_status"] == "None"
        data = json.loads(providers_path.read_text(encoding="utf-8"))
        assert data["connections"]["local"]["api_key"] == ""

        # Clone copies the stored key server-side without returning it.
        status, updated = _request(url + "/api/connections/local", method="PUT",
                                   payload={"api_key": "clone-secret-003"})
        assert status == 200
        status, cloned = _request(url + "/api/connections/local/clone",
                                  method="POST", payload={"name": "local-copy"})
        assert status == 200
        assert cloned["connection"]["name"] == "local-copy"
        assert cloned["connection"]["has_stored_key"] is True
        assert "clone-secret-003" not in json.dumps(cloned)
        data = json.loads(providers_path.read_text(encoding="utf-8"))
        assert data["connections"]["local-copy"]["api_key"] == "clone-secret-003"
        assert data["connections"]["local-copy"]["last_check"] is None

        status, auto = _request(url + "/api/connections/local/clone",
                                method="POST", payload={})
        assert status == 200
        assert auto["connection"]["name"] == "local_copy"
        status, conflict = _request(url + "/api/connections/local/clone",
                                    method="POST", payload={"name": "local"})
        assert status == 409
        status, missing_clone = _request(url + "/api/connections/ghost/clone",
                                         method="POST", payload={})
        assert status == 404
        assert missing_clone["error"] == "Connection 'ghost' was not found."

        # URL-encoded path segments, including characters not valid raw in URLs.
        for encoded_name in ("café", "team/one"):
            status, created = _request(url + "/api/connections", method="POST",
                                       payload={"name": encoded_name,
                                                "base_url": fake_models.base_url})
            assert status == 200
            path = url + "/api/connections/" + _quote(encoded_name)
            status, updated = _request(
                path, method="PUT",
                payload={"base_url": fake_models.base_url + "/"})
            assert status == 200
            assert updated["connection"]["name"] == encoded_name
            status, deleted = _request(path, method="DELETE")
            assert status == 200 and deleted["deleted"] == encoded_name

        # Referenced connection cannot be deleted; unreferenced can.
        status, model = _request(url + "/api/models", method="POST", payload={
            "name": "fast", "connection": "local", "model": "llama3"})
        assert status == 200
        status, conflict = _request(url + "/api/connections/local",
                                    method="DELETE")
        assert status == 409
        assert "models using it: fast" in conflict["error"]
        status, deleted = _request(url + "/api/connections/local-copy",
                                   method="DELETE")
        assert status == 200 and deleted["ok"] is True
        status, missing = _request(url + "/api/connections/local-copy",
                                   method="DELETE")
        assert status == 404


def test_probe_models_test_endpoint_last_check_and_draft_keys(tmp_path, fake_models):
    with _dashboard(tmp_path) as (server, providers_path):
        url = server.base_url
        status, _ = _request(url + "/api/connections", method="POST", payload={
            "name": "local", "base_url": fake_models.base_url,
            "protocol": "openai", "preset": "ollama",
            "api_key": "probe-saved-secret-123", "api_key_env": "",
        })
        assert status == 200

        # Draft URL with a blank key uses the saved key transiently.
        draft_url = f"http://127.0.0.1:{fake_models.server_address[1]}/v1/draft"
        status, draft = _request(url + "/api/connections/probe", method="POST", payload={
            "name": "local", "base_url": draft_url,
            "protocol": "openai", "preset": "ollama",
            "api_key": "", "api_key_env": "",
        })
        assert status == 200 and draft["ok"] is True
        assert draft["last_check_updated"] is False
        assert draft["models"] == ["llama3", "qwen2.5"]
        assert fake_models.seen[-1]["authorization"] == \
            "Bearer probe-saved-secret-123"
        assert "probe-saved-secret-123" not in json.dumps(draft)
        data = json.loads(providers_path.read_text(encoding="utf-8"))
        assert data["connections"]["local"]["last_check"] is None

        # A non-empty draft key is used for one request only.
        status, draft = _request(url + "/api/connections/probe", method="POST", payload={
            "name": "local", "base_url": fake_models.base_url,
            "protocol": "openai", "preset": "ollama",
            "api_key": "draft-key-456", "api_key_env": "",
        })
        assert status == 200 and draft["ok"] is True
        assert draft["last_check_updated"] is False
        assert fake_models.seen[-1]["authorization"] == "Bearer draft-key-456"
        assert "draft-key-456" not in json.dumps(draft)
        data = json.loads(providers_path.read_text(encoding="utf-8"))
        assert data["connections"]["local"]["last_check"] is None

        # New (unsaved) connection draft probes transiently and never writes.
        status, new_draft = _request(url + "/api/connections/probe", method="POST", payload={
            "name": "brand-new", "base_url": fake_models.base_url,
            "protocol": "openai", "preset": "ollama",
            "api_key": "brand-new-secret", "api_key_env": "",
        })
        assert status == 200 and new_draft["ok"] is True
        assert new_draft["last_check_updated"] is False
        data = json.loads(providers_path.read_text(encoding="utf-8"))
        assert "brand-new" not in data["connections"]

        # Saved inputs update last_check on success.
        status, saved = _request(url + "/api/connections/probe", method="POST", payload={
            "name": "local", "base_url": fake_models.base_url,
            "protocol": "openai", "preset": "ollama",
            "api_key": "", "api_key_env": "",
        })
        assert status == 200 and saved["ok"] is True
        assert saved["last_check_updated"] is True
        assert fake_models.seen[-1]["authorization"] == \
            "Bearer probe-saved-secret-123"
        assert "probe-saved-secret-123" not in json.dumps(saved)
        data = json.loads(providers_path.read_text(encoding="utf-8"))
        assert data["connections"]["local"]["last_check"]["ok"] is True
        marker = {
            "ok": True, "checked_at": "2026-01-01T00:00:00Z", "message": "old"}
        data["connections"]["local"]["last_check"] = marker
        providers_path.write_text(json.dumps(data), encoding="utf-8")

        # A draft key override on saved name/URL does not overwrite last_check.
        status, draft = _request(url + "/api/connections/probe", method="POST", payload={
            "name": "local", "base_url": fake_models.base_url,
            "protocol": "openai", "preset": "ollama",
            "api_key": "draft-override-789", "api_key_env": "",
        })
        assert status == 200 and draft["ok"] is True
        assert draft["last_check_updated"] is False
        data = json.loads(providers_path.read_text(encoding="utf-8"))
        assert data["connections"]["local"]["last_check"] == marker

        # GET /models uses the saved connection and updates last_check.
        status, listed = _request(url + "/api/connections/local/models")
        assert status == 200 and listed["ok"] is True
        assert listed["models"] == ["llama3", "qwen2.5"]
        assert listed["last_check_updated"] is True
        assert fake_models.seen[-1]["authorization"] == \
            "Bearer probe-saved-secret-123"
        assert "probe-saved-secret-123" not in json.dumps(listed)
        data = json.loads(providers_path.read_text(encoding="utf-8"))
        assert data["connections"]["local"]["last_check"]["ok"] is True

        # Probe failure returns 200 with ok false and updates last_check when
        # the saved values were used.
        fake_models.status = 401
        status, failed = _request(url + "/api/connections/probe", method="POST", payload={
            "name": "local", "base_url": fake_models.base_url,
            "protocol": "openai", "preset": "ollama",
            "api_key": "", "api_key_env": "",
        })
        assert status == 200 and failed["ok"] is False
        assert "401" in failed["message"]
        assert failed["last_check_updated"] is True
        assert "probe-saved-secret-123" not in json.dumps(failed)
        data = json.loads(providers_path.read_text(encoding="utf-8"))
        assert data["connections"]["local"]["last_check"]["ok"] is False
        status, settings = _request(url + "/api/settings")
        assert status == 200
        rows = {row["name"]: row for row in settings["connections"]}
        assert rows["local"]["health"] == "error"

        # Invalid draft base URL is a 200 probe failure without network.
        before_calls = len(fake_models.seen)
        status, invalid = _request(url + "/api/connections/probe", method="POST", payload={
            "name": "local", "base_url": "localhost:11434",
            "api_key": "", "api_key_env": ""})
        assert status == 200 and invalid["ok"] is False
        assert "base url" in invalid["message"].lower()
        assert len(fake_models.seen) == before_calls

        # Missing env var is reported without calling the network.
        status, _ = _request(url + "/api/connections", method="POST", payload={
            "name": "cloudy", "base_url": fake_models.base_url,
            "api_key": "", "api_key_env": "LASR_TEST_MISSING_KEY"})
        assert status == 200
        before_calls = len(fake_models.seen)
        status, missing_env = _request(url + "/api/connections/probe",
                                       method="POST", payload={
            "name": "cloudy", "base_url": fake_models.base_url,
            "api_key": "", "api_key_env": "LASR_TEST_MISSING_KEY"})
        assert status == 200 and missing_env["ok"] is False
        assert "LASR_TEST_MISSING_KEY" in missing_env["message"]
        assert len(fake_models.seen) == before_calls

        status, missing = _request(url + "/api/connections/ghost/models")
        assert status == 404


def test_models_routing_validation_and_model_test_api(tmp_path, fake_models):
    payload = _store_payload(fake_models.base_url)
    # Fake server lists both models for the initial happy path.
    fake_models.models = ["llama3", "deep-model"]
    with _dashboard(tmp_path, payload) as (server, providers_path):
        url = server.base_url

        status, routing = _request(url + "/api/routing")
        assert status == 200
        assert routing["routing"]["planner"] == "fast"
        assert routing["errors"] == []
        assert "Injection tasks use 'deep' on cloud." in routing["preview"]
        assert any("no API key" in w for w in routing["warnings"])

        before = providers_path.read_bytes()
        invalid_routings = [
            {"planner": "", "workers": ["fast"], "reviewer_enabled": True,
             "specialists": {}},
            {"planner": "fast", "workers": [], "reviewer_enabled": True,
             "specialists": {}},
            {"planner": "ghost", "workers": ["fast"], "reviewer_enabled": True,
             "specialists": {}},
            {"planner": "fast", "workers": ["fast"],
             "reviewer_enabled": "yes", "specialists": {}},
            {"planner": "fast", "workers": ["fast"], "reviewer_enabled": True,
             "specialists": {"injection": "ghost"}},
        ]
        for bad in invalid_routings:
            status, error = _request(url + "/api/routing", method="PUT",
                                     payload=bad)
            assert status == 400
            assert error["error"]
            assert providers_path.read_bytes() == before

        status, saved = _request(url + "/api/routing", method="PUT", payload={
            "planner": "fast", "reviewer": "deep", "reviewer_enabled": True,
            "workers": ["fast", "deep"], "specialists": {"injection": "deep"},
            "fallback": "fast",
        })
        assert status == 200 and saved["ok"] is True
        assert saved["routing"]["workers"] == ["fast", "deep"]
        assert "Planner uses 'fast' on local." in saved["preview"]
        assert "Worker pool uses " in saved["preview"]
        assert "Reviewer uses 'deep' on cloud." in saved["preview"]
        assert "Injection tasks use 'deep' on cloud." in saved["preview"]
        assert "Fallback is 'fast' on local." in saved["preview"]
        data = json.loads(providers_path.read_text(encoding="utf-8"))
        assert data["version"] == 2
        assert data["routing"]["specialists"] == {"injection": "deep"}

        status, saved = _request(url + "/api/routing", method="PUT", payload={
            "planner": "fast", "reviewer": "", "reviewer_enabled": False,
            "workers": ["fast", "deep"], "specialists": {},
            "fallback": ""})
        assert status == 200
        assert "Reviewer is off." in saved["preview"]

        # Model CRUD and validation.
        status, created = _request(url + "/api/models", method="POST", payload={
            "name": "spare", "connection": "local", "model": "spare-model",
            "reasoning_effort": "low"})
        assert status == 200
        assert created["model"]["name"] == "spare"
        assert created["model"]["connection"] == "local"
        assert created["model"]["health"] == "healthy"
        assert "cloud-secret-abc123" not in json.dumps(created)
        data = json.loads(providers_path.read_text(encoding="utf-8"))
        assert data["profiles"]["spare"]["model"] == "spare-model"

        status, duplicate = _request(url + "/api/models", method="POST",
                                     payload={"name": "spare",
                                              "connection": "local",
                                              "model": "another"})
        assert status == 409
        for bad, match in [
            ({"name": "bad name", "connection": "local", "model": "m"},
             "name"),
            ({"name": "m1", "connection": "ghost", "model": "m"},
             "connection"),
            ({"name": "m2", "connection": "local", "model": ""}, "model"),
        ]:
            status, error = _request(url + "/api/models", method="POST",
                                     payload=bad)
            assert status == 400 and match in error["error"].lower()

        status, updated = _request(url + "/api/models/spare", method="PUT",
                                   payload={"model": "spare-model-2",
                                            "reasoning_effort": "high"})
        assert status == 200
        assert updated["model"]["model"] == "spare-model-2"
        assert updated["model"]["reasoning_effort"] == "high"
        status, error = _request(url + "/api/models/spare", method="PUT",
                                 payload={"name": "renamed"})
        assert status == 400
        status, error = _request(url + "/api/models/ghost", method="PUT",
                                 payload={"model": "m"})
        assert status == 404

        # Referenced models cannot be deleted; unreferenced ones can.
        status, error = _request(url + "/api/models/fast", method="DELETE")
        assert status == 409
        assert "planner" in error["error"] and "worker" in error["error"]
        status, deleted = _request(url + "/api/models/spare", method="DELETE")
        assert status == 200 and deleted["ok"] is True
        status, error = _request(url + "/api/models/spare", method="DELETE")
        assert status == 404

        # Test model reports listed/not listed and probe failures.
        status, listed = _request(url + "/api/models/fast/test", method="POST",
                                  payload={})
        assert status == 200 and listed["ok"] is True
        assert listed["listed"] is True
        assert "llama3" in listed["message"]
        data = json.loads(providers_path.read_text(encoding="utf-8"))
        assert data["connections"]["local"]["last_check"]["ok"] is True
        assert "cloud-secret-abc123" not in json.dumps(listed)

        status, not_listed = _request(url + "/api/models/deep/test",
                                      method="POST", payload={})
        assert status == 200 and not_listed["ok"] is True
        assert not_listed["listed"] is True
        assert fake_models.seen[-1]["authorization"] == \
            "Bearer cloud-secret-abc123"

        fake_models.models = ["llama3"]
        status, not_listed = _request(url + "/api/models/deep/test",
                                      method="POST", payload={})
        assert status == 200 and not_listed["ok"] is True
        assert not_listed["listed"] is False
        assert "not in" in not_listed["message"].lower()

        fake_models.status = 403
        status, failed = _request(url + "/api/models/deep/test", method="POST",
                                  payload={})
        assert status == 200 and failed["ok"] is False
        assert failed["listed"] is False
        assert "403" in failed["message"]
        assert "cloud-secret-abc123" not in json.dumps(failed)
        status, settings = _request(url + "/api/settings")
        rows = {row["name"]: row for row in settings["connections"]}
        assert rows["cloud"]["health"] == "error"
        models = {row["name"]: row for row in settings["models"]}
        assert models["deep"]["health"] == "error"

        status, missing = _request(url + "/api/models/ghost/test", method="POST",
                                   payload={})
        assert status == 404

        # Placeholder keys block dashboard connection saves.
        fake_models.status = 200
        status, error = _request(url + "/api/connections/local", method="PUT",
                                 payload={"api_key": "changeme"})
        assert status == 400 and "placeholder" in error["error"].lower()


def test_readiness_env_warnings_do_not_block_routing_saves(tmp_path):
    payload = {
        "version": 2,
        "default": "fast",
        "connections": {
            "cloud": {
                "protocol": "openai",
                "base_url": "https://cloud.example/v1",
                "api_key": "", "api_key_env": "LASR_TEST_ENV_ONLY",
                "preset": "", "last_check": None,
            },
        },
        "profiles": {
            "fast": {
                "connection": "cloud", "model": "deep-model",
                "planner_model": "", "worker_model": "",
                "reviewer_model": "", "reasoning_effort": "",
            },
        },
        "routing": {
            "planner": "fast", "reviewer": "", "reviewer_enabled": True,
            "workers": ["fast"], "specialists": {}, "fallback": "",
        },
    }
    with _dashboard(tmp_path, payload) as (server, _providers_path):
        status, settings = _request(server.base_url + "/api/settings")
        assert status == 200
        assert settings["ready"] is False
        assert "LASR_TEST_ENV_ONLY" in settings["status_message"]
        assert settings["validation"]["errors"] == []
        assert any("LASR_TEST_ENV_ONLY" in item
                   for item in settings["validation"]["missing_env"])

        status, saved = _request(server.base_url + "/api/routing",
                                 method="PUT", payload=settings["routing"])
        assert status == 200 and saved["ok"] is True
        assert any("LASR_TEST_ENV_ONLY" in warning and "not set" in warning
                   for warning in saved["warnings"])
        assert saved["missing_env"]


def test_setup_is_atomic_and_writes_nothing_on_failure(tmp_path, fake_models):
    with _dashboard(tmp_path) as (server, providers_path):
        url = server.base_url
        connection_draft = {
            "name": "local", "preset": "ollama",
            "base_url": fake_models.base_url, "protocol": "openai",
            "api_key": "setup-secret-001", "api_key_env": "",
        }
        status, error = _request(url + "/api/setup", method="POST", payload={
            "connection": connection_draft,
            "model": {"name": "fast", "model": ""},
            "reviewer_enabled": True,
        })
        assert status == 400
        assert "model" in error["error"].lower()
        assert not providers_path.exists()

        status, error = _request(url + "/api/setup", method="POST", payload={
            "connection": {**connection_draft, "api_key": "changeme"},
            "model": {"name": "fast", "model": "llama3"},
            "reviewer_enabled": True,
        })
        assert status == 400 and "placeholder" in error["error"].lower()
        assert not providers_path.exists()

        status, result = _request(url + "/api/setup", method="POST", payload={
            "connection": connection_draft,
            "model": {"name": "fast", "model": "llama3",
                      "reasoning_effort": "medium"},
            "reviewer_enabled": False,
        })
        assert status == 200 and result["ok"] is True
        assert result["connection"]["name"] == "local"
        assert result["model"]["name"] == "fast"
        assert result["routing"]["planner"] == "fast"
        assert result["routing"]["workers"] == ["fast"]
        assert result["routing"]["reviewer_enabled"] is False
        assert "Reviewer is off." in result["preview"]
        assert "setup-secret-001" not in json.dumps(result)
        saved_bytes = providers_path.read_bytes()
        data = json.loads(saved_bytes.decode("utf-8"))
        assert data["version"] == 2
        assert data["default"] == "fast"
        assert data["connections"]["local"]["api_key"] == "setup-secret-001"
        assert data["profiles"]["fast"]["model"] == "llama3"
        assert data["routing"]["planner"] == "fast"

        # Failing setup against an existing store leaves it byte-identical.
        status, error = _request(url + "/api/setup", method="POST", payload={
            "connection": {**connection_draft, "api_key": ""},
            "model": {"name": "fast", "model": ""},
            "reviewer_enabled": True,
        })
        assert status == 400
        assert providers_path.read_bytes() == saved_bytes

        # Re-saving with a blank key keeps the stored key.
        status, result = _request(url + "/api/setup", method="POST", payload={
            "connection": {**connection_draft, "api_key": ""},
            "model": {"name": "fast", "model": "llama3-instruct"},
            "reviewer_enabled": True,
        })
        assert status == 200
        assert result["routing"]["reviewer_enabled"] is True
        data = json.loads(providers_path.read_text(encoding="utf-8"))
        assert data["connections"]["local"]["api_key"] == "setup-secret-001"
        assert data["profiles"]["fast"]["model"] == "llama3-instruct"
        status, settings = _request(url + "/api/settings")
        assert settings["ready"] is True


def test_put_delete_origin_enforcement_and_error_mapping(tmp_path, monkeypatch):
    payload = _store_payload("http://127.0.0.1:11434/v1")
    payload["routing"] = {
        "planner": "fast", "reviewer": "", "reviewer_enabled": True,
        "workers": ["fast"], "specialists": {}, "fallback": "",
    }
    # Drop cloud references so deleting the unreferenced connection succeeds.
    del payload["profiles"]["deep"]
    payload["connections"]["spare"] = {
        "protocol": "openai", "base_url": "http://127.0.0.1:9999/v1",
        "api_key": "", "api_key_env": "", "preset": "", "last_check": None,
    }
    with _dashboard(tmp_path, payload) as (server, providers_path):
        url = server.base_url
        before = providers_path.read_bytes()

        status, body = _request(
            url + "/api/connections/spare", method="PUT",
            payload={"base_url": "http://127.0.0.1:9998/v1"},
            headers={"Origin": "http://evil.example"})
        assert status == 403 and body["error"] == "loopback Origin required"
        assert providers_path.read_bytes() == before

        status, body = _request(
            url + "/api/connections/spare", method="PUT",
            payload={"base_url": "http://127.0.0.1:9998/v1"},
            headers={"Origin": f"http://127.0.0.1:{server.port + 1}"})
        assert status == 403 and body["error"] == "loopback Origin required"
        assert providers_path.read_bytes() == before

        status, body = _request(
            url + "/api/connections/spare", method="PUT",
            payload={"base_url": "http://127.0.0.1:9998/v1"},
            headers={"Origin": url})
        assert status == 200
        assert body["connection"]["base_url"] == "http://127.0.0.1:9998/v1"

        status, body = _request(
            url + "/api/connections/spare", method="PUT",
            raw_body=b"{", headers={"Origin": url})
        assert status == 400 and body["error"] == "invalid JSON body"

        status, body = _request(
            url + "/api/connections/spare", method="DELETE",
            headers={"Origin": "http://evil.example"})
        assert status == 403 and body["error"] == "loopback Origin required"
        status, body = _request(
            url + "/api/connections/spare", method="DELETE",
            headers={"Origin": f"http://localhost:{server.port}"})
        assert status == 200 and body["ok"] is True
        status, body = _request(url + "/api/connections/spare",
                                method="DELETE")
        assert status == 404

        status, body = _request(
            url + "/api/models/ghost", method="PUT", payload={"model": "x"},
            headers={"Origin": "http://evil.example"})
        assert status == 403
        status, body = _request(
            url + "/api/models/fast", method="DELETE",
            headers={"Origin": "http://evil.example"})
        assert status == 403

        # Unexpected exceptions map to 500 without leaking secret values.
        def boom(*args, **kwargs):
            raise RuntimeError("leak cloud-secret-abc123 here")

        monkeypatch.setattr(provider_settings, "redacted_settings", boom)
        status, body = _request(url + "/api/settings")
        assert status == 500
        assert body == {"error": "unexpected server error"}
        assert "cloud-secret-abc123" not in json.dumps(body)


def test_safety_demo_endpoint_returns_trimmed_offline_summary(tmp_path):
    payload = _store_payload("http://127.0.0.1:11434/v1")
    with _dashboard(tmp_path, payload) as (server, _providers_path):
        status, body = _request(server.base_url + "/api/safety-demo",
                                method="POST", payload={})
        assert status == 200
        expected = {"ok", "status", "rounds", "llm_calls", "tool_calls",
                    "blackboard", "lab_requests", "offline", "elapsed_seconds"}
        assert set(body) == expected
        assert body["ok"] is True
        assert body["status"] == "finished"
        assert body["offline"] is True
        assert body["lab_requests"] >= 2
        assert isinstance(body["blackboard"], dict)
        dumped = json.dumps(body)
        assert "cloud-secret-abc123" not in dumped
        assert "api_key" not in dumped
        assert "config" not in dumped
