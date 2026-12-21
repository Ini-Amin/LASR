"""Hermetic tests for reusable provider profiles and `lasr init`."""
from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from lasr.cli import resolve_role_models
from lasr.engine import HuntConfig
from lasr.llm import OpenAICompatibleProvider
from lasr.providers import (ProviderProfile, ProviderStore, fetch_models,
                            resolve_hunt_providers, check_profile)
from lasr.store import EventStore
from lasr.team import TeamEngine


class FakeLLMServer:
    """OpenAI-compatible fake server: GET /models and POST /chat/completions."""

    def __init__(self, models: list[str], responses: list[dict], name: str = "fake"):
        self.models = models
        self.responses = list(responses)
        self.name = name
        self.requests: list[dict] = []
        server = self

        class Handler(BaseHTTPRequestHandler):
            def _send(self, status: int, payload: dict) -> None:
                body = json.dumps(payload).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self):  # noqa: N802
                server.requests.append({"method": "GET", "path": self.path,
                                        "headers": dict(self.headers)})
                if self.path.endswith("/models"):
                    self._send(200, {"data": [{"id": m} for m in server.models]})
                else:
                    self._send(404, {"error": "not found"})

            def do_POST(self):  # noqa: N802
                length = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(length)
                body = json.loads(raw.decode() or "{}")
                server.requests.append({"method": "POST", "path": self.path,
                                        "headers": dict(self.headers), "body": body})
                if not server.responses:
                    self._send(500, {"error": "no scripted response"})
                    return
                self._send(200, server.responses.pop(0))

            def log_message(self, *args):
                pass

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.base_url = f"http://127.0.0.1:{self.httpd.server_address[1]}/v1"
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def close(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()


def _chat_tool(name: str, args: dict, call_id: str) -> dict:
    return {"choices": [{"message": {"role": "assistant", "content": None,
                                     "tool_calls": [{"id": call_id, "type": "function",
                                                     "function": {"name": name,
                                                                  "arguments": json.dumps(args)}}]},
                         "finish_reason": "tool_calls"}],
            "usage": {"prompt_tokens": 10, "completion_tokens": 5},
            "model": "fake-model"}


def _chat_text(text: str) -> dict:
    return {"choices": [{"message": {"role": "assistant", "content": text},
                         "finish_reason": "stop"}],
            "usage": {"prompt_tokens": 10, "completion_tokens": 5},
            "model": "fake-model"}


def test_two_fake_servers_planner_and_worker_land_on_different_providers(tmp_path):
    planner_server = FakeLLMServer(
        ["planner-model"], [
            _chat_tool("add_intent", {"title": "Recon", "instruction": "GET /",
                                      "reason": "prove role routing with a real intent"},
                       "p1"),
            _chat_text("queued"),
            _chat_tool("conclude", {"summary": "done"}, "p2"),
        ], name="planner")
    worker_server = FakeLLMServer(
        ["worker-model"], [
            _chat_tool("add_note", {"text": "root answered"}, "w1"),
            _chat_text("done"),
        ], name="worker")
    try:
        store = ProviderStore(tmp_path / "providers.json")
        store.add(ProviderProfile(name="p-planner", base_url=planner_server.base_url,
                                  model="planner-model", api_key_env="PLANNER_KEY"),
                  make_default=True)
        store.add(ProviderProfile(name="p-worker", base_url=worker_server.base_url,
                                  model="worker-model", api_key="worker-secret-12345"))
        args = type("Args", (), {
            "provider": None, "planner_provider": "p-planner",
            "worker_provider": "p-worker", "model": None,
            "planner_model": None, "worker_model": None,
            "base_url": None})()
        env = {"PLANNER_KEY": "planner-secret-67890"}
        planner_spec, worker_spec = resolve_hunt_providers(args, env=env, store=store)
        assert planner_spec.base_url == planner_server.base_url
        assert worker_spec.base_url == worker_server.base_url
        planner = OpenAICompatibleProvider(
            model=planner_spec.model, base_url=planner_spec.base_url,
            api_key=planner_spec.api_key)
        worker = OpenAICompatibleProvider(
            model=worker_spec.model, base_url=worker_spec.base_url,
            api_key=worker_spec.api_key)
        db = EventStore(tmp_path / "lasr.db")
        config = HuntConfig(goal="g", target="http://127.0.0.1:9999",
                            workspace=tmp_path / "ws", mode="team", workers=1)
        summary = TeamEngine(planner, worker, db, config).run()
        assert summary.status == "finished"
        assert summary.per_role["planner"]["model"] == "planner-model"
        assert summary.per_role["worker"]["model"] == "worker-model"
        planner_posts = [r for r in planner_server.requests if r["method"] == "POST"]
        worker_posts = [r for r in worker_server.requests if r["method"] == "POST"]
        assert planner_posts and worker_posts
        assert all(r["body"]["model"] == "planner-model" for r in planner_posts)
        assert all(r["body"]["model"] == "worker-model" for r in worker_posts)
        assert planner_posts[0]["headers"]["Authorization"] == "Bearer planner-secret-67890"
        assert worker_posts[0]["headers"]["Authorization"] == "Bearer worker-secret-12345"
        # Keys never appear in summary or event payloads.
        blob = json.dumps(summary.to_dict())
        events = json.dumps([e.payload for e in db.list_events(limit=500)])
        for secret in ("planner-secret-67890", "worker-secret-12345"):
            assert secret not in blob and secret not in events
        db.close()
    finally:
        planner_server.close()
        worker_server.close()


def check_profile_file_permissions_and_key_not_printed(tmp_path, capsys):
    config_dir = tmp_path / "cfg"
    store = ProviderStore(config_dir / "providers.json")
    store.add(ProviderProfile(name="local", base_url="http://127.0.0.1:11434/v1",
                              model="llama3", api_key="super-secret-key-xyz"),
              make_default=True)
    assert stat.S_IMODE(config_dir.stat().st_mode) == 0o700
    assert stat.S_IMODE((config_dir / "providers.json").stat().st_mode) == 0o600
    public = store.get("local").public_dict()
    assert "super-secret-key-xyz" not in json.dumps(public)
    assert public["key_source"] == "stored" and public["has_stored_key"] is True
    # CLI list/show never print the key.
    env = {**os.environ, "LASR_CONFIG_DIR": str(config_dir)}
    for command in (["provider", "list"], ["provider", "show", "local"]):
        proc = subprocess.run([sys.executable, "-m", "lasr.cli", *command],
                              capture_output=True, text=True, env=env)
        assert proc.returncode == 0, proc.stderr
        assert "super-secret-key-xyz" not in proc.stdout
        assert "super-secret-key-xyz" not in proc.stderr


def test_fetch_models_and_check_profile_guiding_errors(tmp_path):
    server = FakeLLMServer(["m1", "m2"], [])
    try:
        assert fetch_models(server.base_url) == ["m1", "m2"]
        profile = ProviderProfile(name="p", base_url=server.base_url, model="m1")
        result = check_profile(profile)
        assert result["ok"] and result["models"] == ["m1", "m2"]
        assert "m1" in result["message"] or "2 model" in result["message"]
    finally:
        server.close()
    bad = ProviderProfile(name="bad", base_url="http://127.0.0.1:1/v1", model="m")
    result = check_profile(bad)
    assert not result["ok"] and "lasr init" in result["message"]


def test_legacy_env_without_config_no_regression(tmp_path):
    store = ProviderStore(tmp_path / "missing.json")
    args = type("Args", (), {
        "provider": None, "planner_provider": None, "worker_provider": None,
        "model": None, "planner_model": None, "worker_model": None,
        "base_url": None})()
    env = {"LASR_LLM_BASE_URL": "http://legacy.test/v1",
           "LASR_LLM_API_KEY": "legacy-key", "LASR_LLM_MODEL": "base-model",
           "LASR_PLANNER_MODEL": "planner-env", "LASR_WORKER_MODEL": "worker-env"}
    planner, worker = resolve_hunt_providers(args, env=env, store=store)
    assert planner.base_url == "http://legacy.test/v1"
    assert planner.api_key == "legacy-key"
    assert planner.model == "planner-env"
    assert worker.model == "worker-env"
    assert planner.source == worker.source == "legacy_env"
    # resolve_role_models stays byte-for-byte compatible with the old behavior.
    ns = type("NS", (), {"model": None, "planner_model": None, "worker_model": None})()
    old = os.environ.copy()
    try:
        os.environ.clear()
        os.environ.update(env)
        assert resolve_role_models(ns) == ("planner-env", "worker-env")
    finally:
        os.environ.clear()
        os.environ.update(old)


def test_default_profile_and_guiding_error(tmp_path):
    store = ProviderStore(tmp_path / "providers.json")
    args = type("Args", (), {
        "provider": None, "planner_provider": None, "worker_provider": None,
        "model": None, "planner_model": None, "worker_model": None,
        "base_url": None})()
    with pytest.raises(ValueError) as excinfo:
        resolve_hunt_providers(args, env={}, store=store)
    assert "lasr init" in str(excinfo.value)
    store.add(ProviderProfile(name="local", base_url="http://127.0.0.1:11434/v1",
                              model="llama3"), make_default=True)
    planner, worker = resolve_hunt_providers(args, env={}, store=store)
    assert planner.profile_name == worker.profile_name == "local"
    assert planner.model == worker.model == "llama3"
    assert planner.source == "default_profile"


def test_cli_init_with_fake_server(tmp_path):
    server = FakeLLMServer(["alpha-model", "beta-model"], [])
    try:
        config_dir = tmp_path / "cfg"
        env = {**os.environ, "LASR_CONFIG_DIR": str(config_dir)}
        proc = subprocess.run(
            [sys.executable, "-m", "lasr.cli", "init", "--name", "lab",
             "--base-url", server.base_url, "--api-key-env", "LAB_KEY",
             "--model", "alpha-model", "--smoke"],
            capture_output=True, text=True, env=env, cwd=tmp_path)
        assert proc.returncode == 0, proc.stderr
        assert "alpha-model" in proc.stdout
        assert "lasr hunt --provider lab" in proc.stdout
        assert "offline" in proc.stdout.lower()
        assert stat.S_IMODE((config_dir / "providers.json").stat().st_mode) == 0o600
        saved = ProviderStore(config_dir / "providers.json").get("lab")
        assert saved is not None and saved.api_key_env == "LAB_KEY"
        assert saved.base_url == server.base_url
    finally:
        server.close()

def test_fetch_models_sends_explicit_user_agent():
    captured = {}

    def transport(url, headers, timeout):
        captured.update(headers)
        return 200, {}, b'{"data": [{"id": "m1"}]}'

    assert fetch_models("http://gateway.test/v1", "key", transport=transport) == ["m1"]
    assert captured["User-Agent"].startswith("lasr-runtime/")
    assert captured["Authorization"] == "Bearer key"
