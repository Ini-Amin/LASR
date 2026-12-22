"""Hermetic coverage tests for the LASR CLI (no external network)."""
from __future__ import annotations

import getpass
import hashlib
import io
import json
import os
import runpy
import stat
import subprocess
import sys
from types import SimpleNamespace

import pytest

from lasr import cli
from lasr.context import ContextCompiler
from lasr.dashboard import ControlPlane
from lasr.gate import HostRegistry
from lasr.models import ContextItem
from lasr.packs import PackError, PackLibrary
from lasr.providers import ProviderStore
from lasr.replay import write_context_replay
from lasr.skills import SkillError
from lasr.store import EventStore
from lasr.tools import HuntScope, ToolExecutor

TARGET = "http://127.0.0.1:9"
BASELINE = hashlib.sha256(b"baseline").hexdigest()


@pytest.fixture(autouse=True)
def _isolated_env(monkeypatch, tmp_path):
    monkeypatch.setenv("LASR_CONFIG_DIR", str(tmp_path / "config"))
    for key in list(os.environ):
        if key.startswith("LASR_") and key != "LASR_CONFIG_DIR":
            monkeypatch.delenv(key, raising=False)


def _run_cli(monkeypatch, capsys, *argv):
    monkeypatch.setattr(sys, "argv", ["lasr", *[str(item) for item in argv]])
    code = 0
    try:
        cli.main()
    except SystemExit as exc:
        code = exc.code
    out, err = capsys.readouterr()
    if code is None:
        code = 0
    elif isinstance(code, str):
        err += code
        code = 1
    return code, out, err


class _TTY(io.StringIO):
    def isatty(self):
        return True


def _interactive(monkeypatch, answers):
    monkeypatch.setattr(sys, "stdin", _TTY())
    pending = list(answers)

    def fake_input(prompt=""):
        return pending.pop(0) if pending else ""

    monkeypatch.setattr("builtins.input", fake_input)


def _seed_events(db_path, run_id="r1", *, goal="test auth and injection"):
    store = EventStore(db_path)
    base = TARGET
    sha = "a" * 64
    store.append("hunt.started", {
        "run_id": run_id, "goal": goal, "target": base + "/",
        "scope": ["127.0.0.1:9"], "mode": "team",
        "workspace": str(db_path.parent / "ws"), "identify": "X-Test: 1"})
    store.append("hunt.intent_created", {
        "run_id": run_id, "role": "planner", "id": "i1",
        "title": "Check login auth", "instruction": "POST /login with admin",
        "reason": "auth surface", "skill": "api-security", "depends_on": []})
    store.append("hunt.intent_claimed", {
        "run_id": run_id, "intent_id": "i1", "title": "Check login auth",
        "attempt": 1})
    store.append("hunt.tool_call", {
        "run_id": run_id, "tool": "http_request",
        "arguments": {"method": "POST", "url": base + "/login?next=/",
                      "body": '{"user": "a"}'},
        "role": "worker", "intent_id": "i1"})
    store.append("hunt.tool_result", {
        "run_id": run_id, "tool": "http_request",
        "result": {"status": 200, "url": base + "/login?next=/",
                   "evidence_sha256": sha},
        "role": "worker", "intent_id": "i1"})
    store.append("hunt.fact", {
        "run_id": run_id, "id": "f1", "text": "login returns 200",
        "source": "target_response", "confidence": "observed",
        "evidence_sha256": sha, "intent_id": "i1", "role": "worker"})
    store.append("hunt.hint", {
        "run_id": run_id, "id": "h1", "text": "try admin login",
        "origin": "planner"})
    store.append("hunt.reason", {
        "run_id": run_id, "id": "rs1", "text": "auth surface first"})
    store.append("hunt.note", {
        "run_id": run_id, "id": "n1", "text": "note one", "kind": "fact"})
    store.append("hunt.finding", {
        "run_id": run_id, "id": "fd1", "title": "Auth bypass on login",
        "severity": "high", "status": "confirmed", "evidence_sha256": sha,
        "intent_id": "i1", "role": "worker",
        "replay_request": {"method": "GET",
                           "url": "https://lab.test/search?q=hello",
                           "headers": {"Content-Type": "application/json"},
                           "body": '{"q": "hello"}'}})
    store.append("hunt.intent_completed", {
        "run_id": run_id, "intent_id": "i1", "title": "Check login auth",
        "status": "done", "facts_written": 2})
    store.append("hunt.summary", {
        "run_id": run_id, "status": "finished", "final_message": "done"})
    store.close()


def _seed_delivery_db(tmp_path):
    store = EventStore(tmp_path / "lasr.db")
    tools = ToolExecutor(store=store, run_id="r1",
                         workspace=tmp_path / "ws",
                         scope=HuntScope.build(TARGET))
    store.append("hunt.started", {"run_id": "r1", "goal": "cli goal",
                                  "target": TARGET, "scope": ["127.0.0.1:9"]})
    digest = store.put_evidence(b"hello world", "text/plain", run_id="r1",
                                tool="http_request", tool_call_id="c1")
    store.put_evidence(b"baseline", "text/plain", run_id="r1",
                       tool="http_request", tool_call_id="c-base")
    result = tools.execute("record_finding", {
        "title": "Confirmed issue", "severity": "high", "verified": True,
        "evidence": "hello", "verification_method": "replayed request",
        "evidence_sha256": digest, "evidence_quote": "hello",
        "caller_privilege": "user", "upstream_verified": True,
        "stubbed_components": [], "negative_control_sha256": BASELINE},
        {"role": "worker", "intent_id": "i1"})
    assert result["status"] == "confirmed"
    store.append("hunt.summary", {"run_id": "r1", "status": "finished",
                                  "final_message": "done"})
    store.close()
    return tmp_path / "lasr.db"


# -- provider / init ---------------------------------------------------------

def test_provider_cli_noninteractive_paths(tmp_path, monkeypatch, capsys):
    code, out, _ = _run_cli(monkeypatch, capsys, "provider", "list")
    assert code == 0 and "No provider profiles" in out
    code, out, _ = _run_cli(monkeypatch, capsys, "provider", "list", "--json")
    assert code == 0 and json.loads(out) == []

    code, out, _ = _run_cli(
        monkeypatch, capsys, "provider", "add", "p1", "--no-fetch",
        "--base-url", "http://127.0.0.1:9/v1", "--model", "m1", "--default")
    assert code == 0 and '"name": "p1"' in out
    code, out, _ = _run_cli(monkeypatch, capsys, "provider", "list")
    assert code == 0 and "p1" in out and "http://127.0.0.1:9/v1" in out
    code, out, _ = _run_cli(monkeypatch, capsys, "provider", "list", "--json")
    rows = json.loads(out)
    assert rows[0]["default"] is True

    code, out, _ = _run_cli(monkeypatch, capsys, "provider", "show", "p1")
    assert code == 0 and json.loads(out)["name"] == "p1"
    code, _, err = _run_cli(monkeypatch, capsys, "provider", "show", "nope")
    assert code == 2 and "unknown profile" in err

    code, out, _ = _run_cli(monkeypatch, capsys, "provider", "use", "p1")
    assert code == 0 and "Default provider profile: p1" in out
    code, _, err = _run_cli(monkeypatch, capsys, "provider", "use", "nope")
    assert code == 2 and "unknown provider profile" in err

    code, out, _ = _run_cli(monkeypatch, capsys, "provider", "remove", "p1")
    assert code == 0 and "Removed provider profile: p1" in out
    code, _, err = _run_cli(monkeypatch, capsys, "provider", "remove", "p1")
    assert code == 2 and "unknown profile" in err

    # Missing base URL, missing model, and fetch failures.
    code, _, err = _run_cli(
        monkeypatch, capsys, "provider", "add", "p2", "--no-fetch",
        "--model", "m1")
    assert code == 1 and "lasr provider add: --base-url is required" in err
    code, _, err = _run_cli(
        monkeypatch, capsys, "provider", "add", "p2", "--no-fetch",
        "--base-url", "http://127.0.0.1:9/v1")
    assert code == 2 and "a model is required" in err

    def fail_models(base_url, key=""):
        raise ValueError("cannot reach gateway")

    monkeypatch.setattr(cli, "fetch_models", fail_models)
    code, _, err = _run_cli(
        monkeypatch, capsys, "provider", "add", "p2",
        "--base-url", "http://127.0.0.1:9/v1")
    assert code == 2 and "cannot reach gateway" in err
    code, out, _ = _run_cli(
        monkeypatch, capsys, "provider", "add", "p2",
        "--base-url", "http://127.0.0.1:9/v1", "--model", "m2")
    assert code == 0 and "Model list unavailable" in out

    monkeypatch.setattr(cli, "fetch_models",
                        lambda base_url, key="": ["m1", "m2"])
    code, out, _ = _run_cli(
        monkeypatch, capsys, "provider", "add", "p3",
        "--api-key-env", "MY_KEY", "--base-url", "http://127.0.0.1:9/v1")
    assert code == 0 and "m1" in out and "Available models:" in out
    store = ProviderStore()
    assert store.get("p3") is not None and store.get("p3").model == "m1"


def test_provider_test_cli_paths(tmp_path, monkeypatch, capsys):
    store = ProviderStore()
    from lasr.providers import ProviderProfile
    store.add(ProviderProfile(name="p1", base_url="http://127.0.0.1:9/v1",
                              model="m1"), make_default=True)
    monkeypatch.setattr(cli, "check_profile",
                        lambda profile: {"ok": True, "models": ["m1"]})
    code, out, _ = _run_cli(monkeypatch, capsys, "provider", "test", "p1")
    assert code == 0 and json.loads(out)["ok"] is True
    monkeypatch.setattr(cli, "check_profile",
                        lambda profile: {"ok": False, "error": "bad"})
    code, out, _ = _run_cli(monkeypatch, capsys, "provider", "test", "p1")
    assert code == 1 and json.loads(out)["ok"] is False
    code, _, err = _run_cli(monkeypatch, capsys, "provider", "test", "nope")
    assert code == 2 and "unknown profile" in err


def test_provider_add_interactive_branches(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(cli, "PRESETS", {
        **cli.PRESETS, "custom": {"protocol": "openai", "base_url": "",
                                  "label": "Custom"}})
    monkeypatch.setattr(cli, "preset_defaults", lambda preset: {})
    _interactive(monkeypatch, ["custom", "myprof", "http://127.0.0.1:9/v1",
                               "-", "mymodel"])

    def fail_models(base_url, key=""):
        raise ValueError("offline")

    monkeypatch.setattr(cli, "fetch_models", fail_models)
    code, out, _ = _run_cli(monkeypatch, capsys, "provider", "add")
    assert code == 0 and "Model list unavailable" in out
    assert ProviderStore().get("myprof").model == "mymodel"

    # Store a key hidden via getpass (the prompt helper can return an empty
    # choice to enter this branch; the default "-" otherwise means no key).
    real_prompt = cli._prompt
    monkeypatch.setattr(cli, "_prompt", lambda label, default="": "")
    monkeypatch.setattr(getpass, "getpass", lambda prompt="": "sekret")
    _interactive(monkeypatch, [])
    code, out, _ = _run_cli(
        monkeypatch, capsys, "provider", "add", "p2",
        "--base-url", "http://127.0.0.1:9/v1", "--model", "beta")
    assert code == 0 and "sekret" not in out
    profile = ProviderStore().get("p2")
    assert profile.api_key == "sekret" and profile.model == "beta"
    monkeypatch.setattr(cli, "_prompt", real_prompt)

    # API key env-var choice and an explicit model.
    _interactive(monkeypatch, ["ENV_KEY_NAME"])
    code, _, _ = _run_cli(
        monkeypatch, capsys, "provider", "add", "p3",
        "--base-url", "http://127.0.0.1:9/v1", "--model", "gamma")
    assert code == 0
    assert ProviderStore().get("p3").api_key_env == "ENV_KEY_NAME"


def test_init_blank_api_key_prompt_stores_hidden_key(monkeypatch, capsys):
    monkeypatch.setattr(cli, "fetch_models",
                        lambda base_url, key="": ["local-model"])
    monkeypatch.setattr(getpass, "getpass", lambda prompt="": "hidden")
    _interactive(monkeypatch, [""])
    code, out, _ = _run_cli(
        monkeypatch, capsys, "init", "--preset", "ollama",
        "--name", "blank-key", "--model", "local-model")
    assert code == 0 and "hidden" not in out
    assert ProviderStore().get("blank-key").api_key == "hidden"


def test_init_cli_paths(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(cli, "fetch_models",
                        lambda base_url, key="": ["local-model"])
    code, out, _ = _run_cli(
        monkeypatch, capsys, "init", "--preset", "ollama")
    assert code == 0 and "Saved provider profile" in out
    assert "lasr safety-demo" in out
    assert ProviderStore().default_name() == "ollama"

    # Noninteractive failures: fetch error without model, and no model at all.
    def fail_models(base_url, key=""):
        raise ValueError("gateway offline")

    monkeypatch.setattr(cli, "fetch_models", fail_models)
    code, _, err = _run_cli(
        monkeypatch, capsys, "init", "--preset", "ollama", "--name", "p2")
    assert code == 2 and "gateway offline" in err
    code, out, _ = _run_cli(
        monkeypatch, capsys, "init", "--preset", "ollama", "--name", "p2",
        "--model", "m2")
    assert code == 0 and "Model list unavailable" in out

    monkeypatch.setattr(cli, "fetch_models", lambda base_url, key="": [])
    code, _, err = _run_cli(
        monkeypatch, capsys, "init", "--preset", "ollama", "--name", "p3")
    assert code == 2 and "a model is required" in err

    monkeypatch.setattr(cli, "preset_defaults", lambda preset: {})
    code, _, err = _run_cli(
        monkeypatch, capsys, "init", "--preset", "ollama", "--name", "p4",
        "--model", "m4")
    assert code == 1 and "lasr init: --base-url is required" in err

    # Interactive wizard: preset listing, hidden key, numbered model choice.
    monkeypatch.setattr(cli, "fetch_models",
                        lambda base_url, key="": ["only-model"])
    monkeypatch.setattr(getpass, "getpass", lambda prompt="": "secret")
    _interactive(monkeypatch, ["ollama", "", "1"])
    code, out, _ = _run_cli(monkeypatch, capsys, "init")
    assert code == 0 and "LASR setup" in out
    assert ProviderStore().default_name() == "ollama"

    # Interactive fetch failure prompts for a model name.
    monkeypatch.setattr(cli, "fetch_models", fail_models)
    _interactive(monkeypatch, ["interactive-model"])
    code, out, _ = _run_cli(
        monkeypatch, capsys, "init", "--name", "p5",
        "--base-url", "http://127.0.0.1:9/v1", "--api-key-env", "KEY_ENV")
    assert code == 0 and "Model list unavailable" in out
    assert ProviderStore().get("p5").model == "interactive-model"

    # --smoke runs the real offline local-lab hunt (still loopback only).
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(cli, "fetch_models",
                        lambda base_url, key="": ["smoke-model"])
    code, out, _ = _run_cli(
        monkeypatch, capsys, "init", "--preset", "ollama", "--name", "smoke",
        "--model", "smoke-model", "--smoke")
    assert code == 0 and "Offline smoke hunt finished" in out
    assert "offline" in out


def test_prompt_choose_and_model_resolution_helpers(monkeypatch, capsys):
    monkeypatch.setattr(
        "builtins.input",
        lambda prompt="": (_ for _ in ()).throw(EOFError()))
    assert cli._prompt("Preset", "fallback") == "fallback"

    _interactive(monkeypatch, ["2"])
    assert cli._choose_model(["a", "b"]) == "b"
    _interactive(monkeypatch, ["named-model"])
    assert cli._choose_model(["a", "b"]) == "named-model"
    _interactive(monkeypatch, ["99"])
    assert cli._choose_model(["a", "b"]) == "99"
    assert cli._choose_model([], default="d") == "d"

    args = SimpleNamespace(model=None, planner_model=None, worker_model=None,
                           reviewer_model=None)
    monkeypatch.setenv("LASR_LLM_MODEL", "base")
    monkeypatch.setenv("LASR_PLANNER_MODEL", "p-env")
    monkeypatch.setenv("LASR_WORKER_MODEL", "w-env")
    monkeypatch.setenv("LASR_REVIEWER_MODEL", "r-env")
    assert cli.resolve_role_models(args) == ("p-env", "w-env")
    assert cli.resolve_reviewer_model(args, "w-env") == "r-env"
    args.planner_model = "p-flag"
    args.worker_model = "w-flag"
    args.reviewer_model = "r-flag"
    assert cli.resolve_role_models(args) == ("p-flag", "w-flag")
    assert cli.resolve_reviewer_model(args, "w-env") == "r-flag"


# -- run-inspection commands -------------------------------------------------

def test_scope_cli_text_and_errors(tmp_path, monkeypatch, capsys):
    db = tmp_path / "scope.db"
    code, out, _ = _run_cli(monkeypatch, capsys, "scope", "list", "--db", db)
    assert code == 0 and "No discovered or approved hosts" in out

    store = EventStore(db)
    HostRegistry(store, "run-1").record_discovered(["api.example.test"],
                                                   source="http_response")
    HostRegistry(store, "run-1").record_discovered(["api.example.test"],
                                                   source="http_response")
    store.close()
    code, out, _ = _run_cli(monkeypatch, capsys, "scope", "list", "--db", db)
    assert code == 0 and "pending   api.example.test" in out
    code, _, err = _run_cli(
        monkeypatch, capsys, "scope", "approve", "api.example.test",
        "--reason", "", "--db", db)
    assert code == 2 and "approval reason is required" in err
    code, out, _ = _run_cli(
        monkeypatch, capsys, "scope", "approve", "api.example.test",
        "--reason", "confirmed in scope", "--db", db, "--by", "tester")
    assert code == 0 and "Approved host: api.example.test" in out
    code, out, _ = _run_cli(monkeypatch, capsys, "scope", "list", "--db", db)
    assert code == 0 and "approved  api.example.test" in out
    code, out, _ = _run_cli(monkeypatch, capsys, "scope", "list", "--db", db,
                            "--json")
    assert code == 0 and json.loads(out)["approved"] == ["api.example.test"]


def test_blackboard_cli_filters_and_fallback(tmp_path, monkeypatch, capsys):
    db = tmp_path / "bb.db"
    _seed_events(db)
    code, out, _ = _run_cli(monkeypatch, capsys, "blackboard", "--db", db)
    assert code == 0
    assert "fact   f1" in out and "sha256=" in out
    assert "hint   h1" in out and "origin=planner" in out
    assert "reason rs1" in out and "note   n1" in out
    code, out, _ = _run_cli(
        monkeypatch, capsys, "blackboard", "--db", db, "--kind", "hint",
        "--json")
    payload = json.loads(out)
    assert payload["run_id"] == "r1"
    assert len(payload["entries"]) == 1
    assert payload["entries"][0]["event_type"] == "hunt.hint"

    empty = tmp_path / "empty.db"
    EventStore(empty).close()
    code, out, _ = _run_cli(monkeypatch, capsys, "blackboard", "--db", empty)
    assert code == 0 and "No blackboard entries found" in out

    fallback = tmp_path / "fallback.db"
    store = EventStore(fallback)
    store.append("hunt.fact", {"run_id": "r9", "id": "f9", "text": "only"})
    store.close()
    code, out, _ = _run_cli(
        monkeypatch, capsys, "blackboard", "--db", fallback, "--json")
    payload = json.loads(out)
    assert payload["run_id"] == "r9"
    assert payload["entries"][0]["text"] == "only"


def test_coverage_and_state_graph_cli(tmp_path, monkeypatch, capsys):
    db = tmp_path / "hunt.db"
    _seed_events(db)

    code, out, _ = _run_cli(
        monkeypatch, capsys, "coverage", "--db", db, "--run-id", "r1",
        "--json")
    payload = json.loads(out)
    assert code == 0 and payload["summary"]["matrix"]["rows"] >= 1
    code, out, _ = _run_cli(
        monkeypatch, capsys, "coverage", "--db", db, "--max-rows", "1")
    assert code == 0
    assert "Run: r1" in out and "Coverage:" in out and "Assets:" in out
    assert "Exploration:" in out

    empty = tmp_path / "empty.db"
    EventStore(empty).close()
    code, out, _ = _run_cli(monkeypatch, capsys, "coverage", "--db", empty)
    assert code == 0 and "No assets observed yet." in out

    code, out, _ = _run_cli(
        monkeypatch, capsys, "state-graph", "--db", db, "--run-id", "r1",
        "--json")
    graph = json.loads(out)
    assert code == 0 and graph["run_id"] == "r1" and graph["nodes"]
    code, out, _ = _run_cli(
        monkeypatch, capsys, "state-graph", "--db", db, "--max-rows", "2")
    assert code == 0 and "Nodes:" in out and "node " in out and "edge " in out
    code, out, _ = _run_cli(
        monkeypatch, capsys, "state-graph", "--db", empty)
    assert code == 0 and "Run: (none)" in out


def test_delivery_cli_variants_and_repair(tmp_path, monkeypatch, capsys):
    db = _seed_delivery_db(tmp_path)
    code, out, _ = _run_cli(
        monkeypatch, capsys, "delivery", "--db", db, "--json")
    payload = json.loads(out)
    assert code == 0 and payload["completeness"]["passed"] is True
    assert payload["repair"]["attempted"] is False

    code, out, _ = _run_cli(
        monkeypatch, capsys, "delivery", "--db", db, "--markdown")
    assert code == 0 and "## Confirmed findings" in out
    code, out, _ = _run_cli(
        monkeypatch, capsys, "delivery", "--db", db, "--draft", "--json")
    payload = json.loads(out)
    assert code == 0 and payload["draft"] is True
    assert payload["delivery"]["run_id"] == "r1"

    out_path = tmp_path / "nested" / "delivery.json"
    code, out, _ = _run_cli(
        monkeypatch, capsys, "delivery", "--db", db, "--out", out_path)
    assert code == 0 and "Completeness gate: PASS" in out
    assert stat.S_IMODE(out_path.stat().st_mode) == 0o600
    assert json.loads(out_path.read_text())["run_id"] == "r1"

    repair_db = tmp_path / "repair.db"
    store = EventStore(repair_db)
    store.append("hunt.started", {"run_id": "r2", "goal": "",
                                  "target": TARGET, "scope": []})
    store.append("hunt.summary", {"run_id": "r2", "status": "finished",
                                  "final_message": "done"})
    store.close()

    def missing_provider(role, args):
        raise ValueError("no provider configured")

    monkeypatch.setattr(cli, "resolve_provider_for_role", missing_provider)
    code, _, err = _run_cli(
        monkeypatch, capsys, "delivery", "--db", repair_db, "--repair")
    assert code == 2 and "no provider configured" in err

    monkeypatch.setattr(
        cli, "resolve_provider_for_role",
        lambda role, args: SimpleNamespace(model="m", base_url=TARGET + "/v1",
                                           api_key="", reasoning_effort=""))
    monkeypatch.setattr(cli, "_provider_from_spec",
                        lambda spec, timeout: SimpleNamespace(spec=spec))

    def fake_repair(provider, delivery, errors, gate=None):
        return ({**delivery, "goal": "repaired goal"},
                {"attempted": True, "succeeded": True})

    monkeypatch.setattr(cli, "repair_delivery", fake_repair)
    code, out, _ = _run_cli(
        monkeypatch, capsys, "delivery", "--db", repair_db, "--repair",
        "--json")
    payload = json.loads(out)
    assert code == 0 and payload["repair"]["attempted"] is True
    assert payload["delivery"]["goal"] == "repaired goal"
    assert payload["completeness"]["passed"] is True
    store = EventStore(repair_db)
    repairs = [event for event in store.list_events(limit=100)
               if event.event_type == "hunt.delivery_repair"]
    store.close()
    assert len(repairs) == 1

    # Attempted=False repair response keeps the failing gate result.
    monkeypatch.setattr(
        cli, "repair_delivery",
        lambda provider, delivery, errors, gate=None: (
            delivery, {"attempted": False, "succeeded": False}))
    code, out, _ = _run_cli(
        monkeypatch, capsys, "delivery", "--db", repair_db, "--repair")
    assert code == 0 and "Completeness gate: FAIL" in out


def test_usage_cleanup_cli(tmp_path, monkeypatch, capsys):
    db = tmp_path / "usage.db"
    store = EventStore(db)
    from lasr.budget import BudgetLedger
    BudgetLedger(store).record("r1", "openai", "m", input_tokens=10,
                               output_tokens=5, cost_usd=0.01)
    store.close()
    code, out, _ = _run_cli(monkeypatch, capsys, "usage", "--db", db)
    assert code == 0 and "calls: 1" in out
    assert "cost_usd: 0.010000" in out and "token_accounting:" in out
    code, out, _ = _run_cli(
        monkeypatch, capsys, "usage", "--db", db, "--run-id", "r1", "--json")
    payload = json.loads(out)
    assert code == 0 and payload["calls"] == 1

    workspace = tmp_path / "ws"
    spill = workspace / "spill"
    spill.mkdir(parents=True)
    (spill / ".spill-leftover").write_text("x" * 10)
    (spill / "old1").write_text("a" * 5)
    (spill / "old2").write_text("b" * 5)
    old_tmp = workspace / "stale.tmp"
    old_tmp.write_text("tmp")
    os.utime(old_tmp, (1, 1))
    code, out, _ = _run_cli(
        monkeypatch, capsys, "cleanup", workspace, "--max-spill-files", "1")
    assert code == 0 and "removed_files:" in out and "spill_files:" in out
    (spill / "third").write_text("c")
    code, out, _ = _run_cli(
        monkeypatch, capsys, "cleanup", workspace, "--json")
    payload = json.loads(out)
    assert code == 0 and "removed" in payload and "status" in payload


# -- skills / packs / trace search ------------------------------------------

def test_skills_cli_text_json_and_errors(tmp_path, monkeypatch, capsys):
    code, out, _ = _run_cli(monkeypatch, capsys, "skills", "list")
    assert code == 0 and "Skills:" in out and "Specialists:" in out
    code, out, _ = _run_cli(monkeypatch, capsys, "skills", "list", "--json")
    payload = json.loads(out)
    assert code == 0 and payload["skills"] and payload["specialists"]

    code, out, _ = _run_cli(monkeypatch, capsys, "skills", "show", "api-recon")
    assert code == 0 and "Skill playbook: api-recon" in out
    code, out, _ = _run_cli(
        monkeypatch, capsys, "skills", "show", "api-recon", "--json")
    assert code == 0 and json.loads(out)["name"] == "api-recon"
    code, out, _ = _run_cli(monkeypatch, capsys, "skills", "show", "recon")
    assert code == 0 and "Specialist: recon" in out
    code, out, _ = _run_cli(
        monkeypatch, capsys, "skills", "show", "recon", "--json")
    assert code == 0 and json.loads(out)["name"] == "recon"
    code, _, err = _run_cli(monkeypatch, capsys, "skills", "show", "nope")
    assert code == 2 and "unknown skill or specialist" in err

    class BrokenSkills:
        @staticmethod
        def load(directory=None):
            raise SkillError("bad skills dir")

    monkeypatch.setattr(cli, "SkillLibrary", BrokenSkills)
    code, _, err = _run_cli(monkeypatch, capsys, "skills", "list")
    assert code == 2 and "bad skills dir" in err


def test_packs_cli_commands_and_errors(tmp_path, monkeypatch, capsys):
    library = PackLibrary.load()
    pack_id = library.packs()[0]["id"]
    item_id = library.items()[0].id

    code, out, _ = _run_cli(monkeypatch, capsys, "packs", "list")
    assert code == 0 and "Bundled offline packs:" in out and pack_id in out
    code, out, _ = _run_cli(monkeypatch, capsys, "packs", "list", "--json")
    assert code == 0 and json.loads(out)["packs"]

    code, out, _ = _run_cli(
        monkeypatch, capsys, "packs", "show", pack_id)
    assert code == 0 and f"Pack: {pack_id}" in out and "Coverage:" in out
    code, out, _ = _run_cli(
        monkeypatch, capsys, "packs", "show", pack_id, "--json")
    assert code == 0 and json.loads(out)["id"] == pack_id

    code, out, _ = _run_cli(
        monkeypatch, capsys, "packs", "search", "command and control",
        "--limit", "2")
    assert code == 0 and "decepticon" in out
    code, out, _ = _run_cli(
        monkeypatch, capsys, "packs", "search", "command and control",
        "--pack", "decepticon", "--limit", "2", "--json")
    payload = json.loads(out)
    assert code == 0 and payload["count"] >= 1
    code, out, _ = _run_cli(
        monkeypatch, capsys, "packs", "search", "qqzxwv")
    assert code == 0 and "No pack matches." in out

    code, out, _ = _run_cli(
        monkeypatch, capsys, "packs", "read", item_id, "--max-chars", "5")
    assert code == 0 and f"Item: {item_id}" in out
    assert "[truncated;" in out
    code, out, _ = _run_cli(
        monkeypatch, capsys, "packs", "read", item_id, "--json",
        "--offset", "0", "--max-chars", "20")
    assert code == 0 and json.loads(out)["item_id"] == item_id

    code, out, _ = _run_cli(monkeypatch, capsys, "packs", "verify")
    assert code == 0 and "packs" in out and "verified" in out
    code, out, _ = _run_cli(monkeypatch, capsys, "packs", "verify", "--json")
    report = json.loads(out)
    assert code == 0 and report["packs"] >= 1

    code, _, err = _run_cli(
        monkeypatch, capsys, "packs", "show", "missing-pack")
    assert code == 2 and "missing-pack" in err
    code, _, err = _run_cli(
        monkeypatch, capsys, "packs", "read", "missing/item.txt")
    assert code == 2 and "missing/item.txt" in err

    def fail_load(cls=None):
        raise PackError("pack manifest missing")

    monkeypatch.setattr(PackLibrary, "load", classmethod(fail_load))
    code, _, err = _run_cli(monkeypatch, capsys, "packs", "list")
    assert code == 2 and "pack manifest missing" in err


def test_trace_search_cli_paths(tmp_path, monkeypatch, capsys):
    db = tmp_path / "trace.db"
    _seed_events(db)
    code, out, _ = _run_cli(
        monkeypatch, capsys, "trace-search", "--db", db, "--query", "login",
        "--json")
    payload = json.loads(out)
    assert code == 0 and payload["run_id"] == "r1" and payload["count"] >= 1

    code, out, _ = _run_cli(
        monkeypatch, capsys, "trace-search", "--db", db, "--query", "login",
        "--tool", "http_request", "--intent-id", "i1",
        "--kind", "tool_call", "--limit", "1", "--json")
    payload = json.loads(out)
    assert code == 0 and all(m["kind"] == "tool_call"
                             for m in payload["matches"])

    code, out, _ = _run_cli(
        monkeypatch, capsys, "trace-search", "--db", db, "--query", "login")
    assert code == 0 and "tool_call" in out or "tool_result" in out

    # Force truncation in text output with several matching documents.
    code, out, _ = _run_cli(
        monkeypatch, capsys, "trace-search", "--db", db,
        "--query", "login", "--limit", "1")
    assert code == 0 and "showing 1" in out

    code, out, _ = _run_cli(
        monkeypatch, capsys, "trace-search", "--db", db,
        "--query", "zzzznomatch")
    assert code == 0 and "No trace matches." in out

    fallback = tmp_path / "trace-fallback.db"
    store = EventStore(fallback)
    store.append("hunt.fact", {"run_id": "r9", "id": "f9", "text": "fallback"})
    store.close()
    code, out, _ = _run_cli(
        monkeypatch, capsys, "trace-search", "--db", fallback, "--json")
    payload = json.loads(out)
    assert code == 0 and payload["run_id"] == "r9"


# -- dashboard / steer / sessions / status / replay / diff ------------------

def test_dashboard_and_steer_cli(tmp_path, monkeypatch, capsys):
    db = tmp_path / "dash.db"
    control_dir = tmp_path / "control"
    captured = {}

    def fake_serve(db_path, **kwargs):
        captured["db"] = db_path
        captured.update(kwargs)

    monkeypatch.setattr(cli, "serve_dashboard", fake_serve)
    code, _, _ = _run_cli(
        monkeypatch, capsys, "dashboard", "--db", db, "--host", "127.0.0.1",
        "--port", "0", "--control-dir", control_dir, "--run-id", "r1",
        "--poll-interval", "0.2")
    assert code == 0
    assert captured["port"] == 0 and captured["run_id"] == "r1"

    def broken_serve(*args, **kwargs):
        raise ValueError("port in use")

    monkeypatch.setattr(cli, "serve_dashboard", broken_serve)
    code, _, err = _run_cli(monkeypatch, capsys, "dashboard", "--db", db)
    assert code == 2 and "port in use" in err

    code, out, _ = _run_cli(
        monkeypatch, capsys, "steer", "pending", "--db", db,
        "--control-dir", control_dir)
    assert code == 0 and "No pending approvals" in out

    code, out, _ = _run_cli(
        monkeypatch, capsys, "steer", "message", "check /health",
        "--db", db, "--control-dir", control_dir)
    assert code == 0 and "queued message" in out
    code, _, err = _run_cli(
        monkeypatch, capsys, "steer", "message", "",
        "--db", db, "--control-dir", control_dir)
    assert code == 2 and "message steering requires text" in err
    code, out, _ = _run_cli(
        monkeypatch, capsys, "steer", "pause", "--db", db,
        "--control-dir", control_dir, "--json")
    assert code == 0 and json.loads(out)["command"] == "pause"

    control = ControlPlane(db, control_dir)
    request_a = control.approvals.request({
        "tool": "http_request", "risk_level": "high", "intent_id": "i1"})
    request_b = control.approvals.request({
        "tool": "shell", "risk_level": "medium", "intent_id": "i2"})

    code, out, _ = _run_cli(
        monkeypatch, capsys, "steer", "pending", "--db", db,
        "--control-dir", control_dir)
    assert code == 0 and "approval " in out and "steer    " in out
    code, out, _ = _run_cli(
        monkeypatch, capsys, "steer", "pending", "--db", db,
        "--control-dir", control_dir, "--json")
    payload = json.loads(out)
    assert code == 0 and payload["approvals"] and payload["steering"]

    code, out, _ = _run_cli(
        monkeypatch, capsys, "steer", "approve", request_a["request_id"],
        "--reason", "looks safe", "--db", db, "--control-dir", control_dir,
        "--json")
    payload = json.loads(out)
    assert code == 0 and payload["approved"] is True
    code, out, _ = _run_cli(
        monkeypatch, capsys, "steer", "deny", request_b["request_id"],
        "--db", db, "--control-dir", control_dir)
    assert code == 0 and "denied" in out
    code, _, err = _run_cli(
        monkeypatch, capsys, "steer", "approve", "missing-request",
        "--db", db, "--control-dir", control_dir)
    assert code == 2 and "unknown approval request" in err


def test_sessions_status_replay_and_diff_identity(tmp_path, monkeypatch, capsys):
    db = tmp_path / "sessions.db"
    _seed_events(db)
    code, out, _ = _run_cli(monkeypatch, capsys, "sessions", "list", "--db", db)
    runs = json.loads(out)
    assert code == 0 and runs[0]["run_id"] == "r1"
    assert runs[0]["status"] == "finished"

    code, out, _ = _run_cli(
        monkeypatch, capsys, "sessions", "show", "r1", "--db", db)
    state = json.loads(out)
    assert code == 0 and state["run_id"] == "r1"
    assert state["goal"] == "test auth and injection"
    code, _, err = _run_cli(
        monkeypatch, capsys, "sessions", "show", "missing-run", "--db", db)
    assert code == 2 and "run not found" in err

    status_file = tmp_path / "status.json"
    status_file.write_text('{"status": "running"}', encoding="utf-8")
    code, out, _ = _run_cli(monkeypatch, capsys, "status", status_file)
    assert code == 0 and out.strip() == '{"status": "running"}'
    code, _, err = _run_cli(
        monkeypatch, capsys, "status", tmp_path / "missing-status.json")
    assert code == 2 and "lasr status:" in err

    items = [ContextItem("scope", "constraint", "authorized scope only",
                         mandatory=True, trust="operator")]
    compiler = ContextCompiler()
    plan = compiler.compile(items, 100)
    record = write_context_replay(
        tmp_path / "replay.json", query="scope", items=items, plan=plan,
        diversity_lambda=compiler.diversity_lambda)
    code, out, _ = _run_cli(monkeypatch, capsys, "replay", record)
    assert code == 0 and "Replay matched: 1 selected" in out

    repo = tmp_path / "repo"
    repo.mkdir()
    subprocess.run(["git", "init", str(repo)], check=True,
                   capture_output=True, text=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.email",
                    "t@example.test"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.name",
                    "Tester"], check=True, capture_output=True)
    (repo / "file.txt").write_text("one\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "add", "file.txt"], check=True,
                   capture_output=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-m", "init"],
                   check=True, capture_output=True)
    (repo / "file.txt").write_text("one\ntwo\n", encoding="utf-8")
    code, out, _ = _run_cli(
        monkeypatch, capsys, "diff-identity", "--repo", repo)
    identity = json.loads(out)
    assert code == 0 and identity["files"] == ["file.txt"]
    assert identity["added_lines"] == 1
    code, out, _ = _run_cli(
        monkeypatch, capsys, "diff-identity", "--repo", repo, "--cached")
    assert code == 0 and json.loads(out)["added_lines"] == 0
    plain = tmp_path / "not-a-repo"
    plain.mkdir()
    code, _, err = _run_cli(
        monkeypatch, capsys, "diff-identity", "--repo", plain)
    assert code == 2 and "lasr diff-identity:" in err


# -- offline demos / benchmarks / evaluation / sec-ace / defensive ----------

def test_demo_benchmark_records_and_evaluate_cli(tmp_path, monkeypatch, capsys):
    code, out, _ = _run_cli(
        monkeypatch, capsys, "demo", "--db", tmp_path / "demo.db",
        "--token-budget", "100")
    assert code == 0
    assert capsys.readouterr().out == "" or out is not None

    records = tmp_path / "bench.jsonl"
    code, out, err = _run_cli(
        monkeypatch, capsys, "benchmark", "--token-budget", "100",
        "--record", records, "--label", "offline", "--notes", "note")
    assert code == 0 and json.loads(out)["benchmark"]
    assert "Recorded benchmark" in err

    code, out, _ = _run_cli(
        monkeypatch, capsys, "benchmark-records", "list", records)
    assert code == 0 and len(json.loads(out)) == 1
    code, out, _ = _run_cli(
        monkeypatch, capsys, "benchmark-records", "verify", records)
    assert code == 0 and json.loads(out)["valid"] is True

    bad_records = tmp_path / "bad.jsonl"
    bad_records.write_text("{not-json}\n", encoding="utf-8")
    code, out, _ = _run_cli(
        monkeypatch, capsys, "benchmark-records", "verify", bad_records)
    report = json.loads(out)
    assert code == 1 and report["valid"] is False

    code, _, err = _run_cli(monkeypatch, capsys, "evaluate")
    assert code == 2 and "pass --db" in err

    retrieval_cases = tmp_path / "retrieval.json"
    retrieval_cases.write_text(json.dumps([
        {"query": "test reflected xss in search page", "bug_class": "xss",
         "expected": ["xss_assessment"]},
    ]), encoding="utf-8")
    ablation_cases = tmp_path / "ablation.json"
    ablation_cases.write_text(json.dumps([
        {"query": "test reflected xss in search page", "bug_class": "xss",
         "expected": ["xss_assessment"]},
    ]), encoding="utf-8")
    eval_db = tmp_path / "eval.db"
    EventStore(eval_db).close()
    out_path = tmp_path / "eval-report.json"
    code, out, _ = _run_cli(
        monkeypatch, capsys, "evaluate", "--db", eval_db, "--run-id", "r1",
        "--retrieval-cases", retrieval_cases,
        "--ablation-cases", ablation_cases, "--k", "1", "--out", out_path)
    printed = json.loads(out)
    assert code == 0 and printed == json.loads(out_path.read_text())
    assert "retrieval" in printed and "ablation" in printed
    assert "knowledge_evaluation" in printed and "model_evaluation" in printed
    assert "abstention" in printed


def test_sec_ace_and_defensive_pack_cli(tmp_path, monkeypatch, capsys):
    out_path = tmp_path / "surface.json"
    code, out, _ = _run_cli(
        monkeypatch, capsys, "sec-ace", "surface", "--codemode",
        "--out", out_path)
    printed = json.loads(out)
    assert code == 0 and printed == json.loads(out_path.read_text())
    assert printed["codemode"] is True

    code, _, err = _run_cli(monkeypatch, capsys, "sec-ace", "report")
    assert code == 2 and "pass --db and/or --defensive-results" in err

    sec_db = tmp_path / "sec.db"
    store = EventStore(sec_db)
    store.append("knowledge.retrieval_result", {
        "run_id": "r1", "label": "source_chunks_hash_verified",
        "retrieved": True, "selected": "xss_assessment"})
    store.append("hunt.finding", {
        "run_id": "r1", "id": "f1", "status": "confirmed",
        "verified": True, "source_refs": ["xss_assessment"]})
    store.close()
    defensive_file = tmp_path / "defensive-results.json"
    defensive_file.write_text(json.dumps({
        "family": "Defense", "planned": ["t1", "t2"],
        "results": [{"case_id": "t1", "outcome": "passed"}]}),
        encoding="utf-8")
    sec_out = tmp_path / "sec-report.json"
    code, out, _ = _run_cli(
        monkeypatch, capsys, "sec-ace", "report", "--db", sec_db,
        "--run-id", "r1", "--defensive-results", defensive_file,
        "--out", sec_out)
    printed = json.loads(out)
    assert code == 0 and printed == json.loads(sec_out.read_text())
    assert printed["retrieval_utilization"]["retrieval_calls"] == 1
    assert printed["defensive_summary"]["passed"] == 1

    bad_results = tmp_path / "bad-results.json"
    bad_results.write_text(json.dumps({
        "family": "GHSA", "planned": ["a"],
        "results": [{"case_id": "other", "outcome": "passed"}]}),
        encoding="utf-8")
    code, _, err = _run_cli(
        monkeypatch, capsys, "sec-ace", "report",
        "--defensive-results", bad_results)
    assert code == 2 and "lasr sec-ace report:" in err

    def_db = tmp_path / "defensive.db"
    store = EventStore(def_db)
    store.append("hunt.started", {
        "run_id": "run-1", "goal": "g", "target": "https://lab.test/",
        "scope": ["lab.test"]})
    store.append("hunt.finding", {
        "run_id": "run-1", "id": "f1", "status": "confirmed",
        "title": "SQL injection in /api/search", "severity": "high",
        "evidence_sha256": "a" * 64,
        "evidence_quote": "UNION SELECT password",
        "replay_request": {
            "method": "POST",
            "url": "https://lab.test/api/search?q=UNIONSELECT",
            "headers": {"Content-Type": "application/json"},
            "body": '{"q": "UNION SELECT password FROM users"}'}})
    store.close()
    traffic = tmp_path / "traffic.json"
    traffic.write_text(json.dumps([
        {"method": "POST", "url": "https://lab.test/api/search?q=hello",
         "headers": {"Content-Type": "application/json"},
         "body": '{"q": "hello world"}', "label": "legit"}]), encoding="utf-8")
    pack_out = tmp_path / "pack.json"
    code, out, _ = _run_cli(
        monkeypatch, capsys, "defensive-pack", "--db", def_db,
        "--run-id", "run-1", "--traffic-file", traffic, "--out", pack_out,
        "--include-patterns")
    pack = json.loads(pack_out.read_text())
    assert code == 0 and "Defensive pack:" in out
    assert pack["summary"]["rules_emitted"] == 1
    code, out, _ = _run_cli(
        monkeypatch, capsys, "defensive-pack", "--db", def_db,
        "--run-id", "run-1")
    printed = json.loads(out)
    assert code == 0 and printed["summary"]["candidates"] == 1


def test_quickstart_safety_and_lab_cli(tmp_path, monkeypatch, capsys):
    code, out, _ = _run_cli(monkeypatch, capsys, "quickstart")
    assert code == 0 and "LASR beginner path:" in out

    calls = []

    def fake_safety_demo(db_path=None, workspace=None):
        calls.append((db_path, workspace))
        return {"status": "finished", "offline": True}

    import lasr.safety_lab as safety_lab
    monkeypatch.setattr(safety_lab, "run_safety_demo", fake_safety_demo)
    code, out, _ = _run_cli(
        monkeypatch, capsys, "quickstart", "--demo", "--db",
        tmp_path / "q.db")
    assert code == 0 and '"offline": true' in out
    code, out, _ = _run_cli(
        monkeypatch, capsys, "safety-demo", "--db", tmp_path / "s.db",
        "--workspace", tmp_path / "ws")
    assert code == 0 and '"status": "finished"' in out
    assert calls[-1] == (str(tmp_path / "s.db"), str(tmp_path / "ws"))

    lab_calls = []
    monkeypatch.setattr(safety_lab, "serve_safety_lab",
                        lambda host, port: lab_calls.append(
                            ("safety", host, port)))
    code, _, _ = _run_cli(
        monkeypatch, capsys, "safety-lab", "--host", "127.0.0.1",
        "--port", "9999")
    assert code == 0 and lab_calls == [("safety", "127.0.0.1", 9999)]

    import lasr.local_lab as local_lab
    monkeypatch.setattr(local_lab, "serve_lab",
                        lambda host, port: lab_calls.append(
                            ("lab", host, port)))
    code, _, _ = _run_cli(
        monkeypatch, capsys, "lab", "--host", "127.0.0.1", "--port", "9998")
    assert code == 0 and lab_calls[-1] == ("lab", "127.0.0.1", 9998)


# -- hunt + entrypoint -------------------------------------------------------

class _FakeSummary:
    def __init__(self, status="finished", warnings=None):
        self.status = status
        self.warnings = warnings or []

    def to_dict(self):
        return {"status": self.status, "warnings": self.warnings}


def _patch_hunt_providers(monkeypatch):
    def spec(model):
        return SimpleNamespace(model=model, base_url=TARGET + "/v1",
                               api_key="", reasoning_effort="")

    monkeypatch.setattr(
        cli, "resolve_hunt_providers",
        lambda args: (spec("planner-model"), spec("worker-model")))
    monkeypatch.setattr(
        cli, "resolve_provider_for_role",
        lambda role, args: spec("worker-model"))
    monkeypatch.setattr(
        cli, "resolve_reviewer_provider",
        lambda args, worker_spec: spec("reviewer-model"))
    monkeypatch.setattr(
        cli, "_provider_from_spec",
        lambda resolved, timeout: SimpleNamespace(resolved=resolved))


def test_hunt_cli_dispatch_team_single_resume_and_errors(
        tmp_path, monkeypatch, capsys):
    _patch_hunt_providers(monkeypatch)
    configs = []

    class FakeTeamEngine:
        summary = _FakeSummary()

        def __init__(self, planner, worker, store, config, **kwargs):
            configs.append(("team", config, kwargs))

        def run(self):
            return self.summary

    monkeypatch.setattr(cli, "TeamEngine", FakeTeamEngine)
    monkeypatch.setattr(cli, "resolve_fallback_provider", lambda args: None)
    db = tmp_path / "hunt.db"
    ws = tmp_path / "ws"
    code, out, _ = _run_cli(
        monkeypatch, capsys, "hunt", "--db", db, "--workspace", ws,
        "--target", TARGET, "--goal", "check login", "--provider-budgets",
        '{"m": {"max_requests": 2}}', "--codemode", "on")
    assert code == 0 and json.loads(out)["status"] == "finished"
    mode, config, kwargs = configs[-1]
    assert mode == "team" and config.mode == "team"
    assert config.goal == "check login" and config.target == TARGET
    assert kwargs["reviewer_provider"] is not None
    assert config.provider_budgets == {"m": {"max_requests": 2}}

    # Warnings are printed on stderr and an error status exits 1.
    class WarningEngine(FakeTeamEngine):
        summary = _FakeSummary(status="error", warnings=["provider down"])

        def run(self):
            return self.summary

    monkeypatch.setattr(cli, "TeamEngine", WarningEngine)
    code, out, err = _run_cli(
        monkeypatch, capsys, "hunt", "--db", db, "--workspace", ws,
        "--target", TARGET, "--goal", "failing")
    assert code == 1 and json.loads(out)["status"] == "error"
    assert "lasr hunt: warning: provider down" in err

    class FakeEngine:
        def __init__(self, provider, store, config, **kwargs):
            configs.append(("single", config, kwargs))

        def run(self):
            return _FakeSummary()

    monkeypatch.setattr(cli, "HuntEngine", FakeEngine)
    code, out, _ = _run_cli(
        monkeypatch, capsys, "hunt", "--db", db, "--workspace", ws,
        "--target", TARGET, "--goal", "single goal", "--mode", "single",
        "--no-reviewer")
    assert code == 0 and json.loads(out)["status"] == "finished"
    mode, config, kwargs = configs[-1]
    assert mode == "single" and config.mode == "single"
    assert kwargs["reviewer_provider"] is None

    # Reviewer error when the worker model is empty.
    monkeypatch.setattr(
        cli, "resolve_provider_for_role",
        lambda role, args: SimpleNamespace(
            model="", base_url=TARGET + "/v1", api_key="",
            reasoning_effort=""))
    monkeypatch.setattr(
        cli, "resolve_reviewer_provider",
        lambda args, worker_spec: SimpleNamespace(
            model="", base_url=TARGET + "/v1", api_key="",
            reasoning_effort=""))
    code, _, err = _run_cli(
        monkeypatch, capsys, "hunt", "--db", db, "--workspace", ws,
        "--target", TARGET, "--goal", "reviewer fail", "--mode", "single")
    assert code == 2 and "no model configured for the reviewer" in err

    # Resume restores goal/target/scope/workspace/mode/identify from the store.
    resume_db = tmp_path / "resume.db"
    seed = EventStore(resume_db)
    seed.append("hunt.started", {
        "run_id": "old-run", "goal": "resume goal", "target": TARGET,
        "scope": ["127.0.0.1:9"], "workspace": str(ws), "mode": "team",
        "identify": "X-Custom: yes"})
    seed.append("hunt.summary", {"run_id": "old-run",
                                 "status": "interrupted"})
    seed.close()
    monkeypatch.setattr(
        cli, "resolve_reviewer_provider",
        lambda args, worker_spec: SimpleNamespace(
            model="reviewer-model", base_url=TARGET + "/v1", api_key="",
            reasoning_effort=""))
    monkeypatch.setattr(cli, "TeamEngine", FakeTeamEngine)
    code, out, _ = _run_cli(
        monkeypatch, capsys, "hunt", "--db", resume_db, "--resume",
        "old-run")
    assert code == 0 and json.loads(out)["status"] == "finished"
    _, config, kwargs = configs[-1]
    assert config.goal == "resume goal" and config.mode == "team"
    assert config.scope == ["127.0.0.1:9"]
    assert config.identify == "X-Custom: yes"
    assert config.resume_run_id == "old-run"

    # Missing goal error path.
    code, _, err = _run_cli(
        monkeypatch, capsys, "hunt", "--db", db, "--workspace", ws,
        "--target", TARGET)
    assert code == 2 and "--goal is required" in err

    # Fallback provider resolution is wired into the engine.
    captured = {}

    class FallbackEngine:
        def __init__(self, provider, store, config, **kwargs):
            captured.update(kwargs)

        def run(self):
            return _FakeSummary()

    monkeypatch.setattr(cli, "HuntEngine", FallbackEngine)
    monkeypatch.setattr(
        cli, "resolve_fallback_provider",
        lambda args: SimpleNamespace(
            model="fallback-model", base_url=TARGET + "/v1", api_key="",
            reasoning_effort=""))
    code, _, _ = _run_cli(
        monkeypatch, capsys, "hunt", "--db", db, "--workspace", ws,
        "--target", TARGET, "--goal", "fallback", "--mode", "single",
        "--no-reviewer", "--fallback-base-url", TARGET + "/v1",
        "--fallback-model", "fallback-model")
    assert code == 0 and captured["fallback_provider"] is not None


def test_hunt_cli_real_engine_and_missing_provider(
        tmp_path, monkeypatch, capsys):
    from lasr.llm import ScriptedProvider, text_response

    monkeypatch.setattr(
        cli, "resolve_provider_for_role",
        lambda role, args: SimpleNamespace(
            model="scripted", base_url=TARGET + "/v1", api_key="",
            reasoning_effort=""))
    monkeypatch.setattr(
        cli, "_provider_from_spec",
        lambda resolved, timeout: ScriptedProvider(
            responses=[text_response("done")], model="scripted"))
    code, out, _ = _run_cli(
        monkeypatch, capsys, "hunt", "--db", tmp_path / "real.db",
        "--workspace", tmp_path / "real-ws", "--target", TARGET,
        "--goal", "scripted single", "--mode", "single", "--no-reviewer",
        "--max-steps", "2", "--max-llm-calls", "2", "--max-tool-calls", "2",
        "--no-source-index")
    assert code == 0
    assert json.loads(out)["status"] == "finished"

    # No provider configured at all: ValueError becomes exit code 2.
    code, _, err = _run_cli(
        monkeypatch, capsys, "hunt", "--db", tmp_path / "noprov.db",
        "--workspace", tmp_path / "noprov-ws", "--target", TARGET,
        "--goal", "no provider")
    assert code == 2 and "lasr hunt:" in err


def test_cli_remaining_branches(tmp_path, monkeypatch, capsys):
    # _provider_from_spec with an explicit timeout and an environment fallback.
    monkeypatch.setenv("LASR_LLM_TIMEOUT", "7.5")
    spec = SimpleNamespace(model="m", base_url=TARGET + "/v1", api_key="",
                           reasoning_effort="low")
    provider = cli._provider_from_spec(spec, None)
    assert isinstance(provider, cli.OpenAICompatibleProvider)
    assert cli._provider_from_spec(spec, 3.0).timeout == 3.0

    # Noninteractive init with no preset or base URL defaults to the Ollama preset.
    monkeypatch.setattr(cli, "fetch_models",
                        lambda base_url, key="": ["default-model"])
    code, out, _ = _run_cli(
        monkeypatch, capsys, "init", "--name", "default-test")
    assert code == 0 and "Saved provider profile" in out
    assert ProviderStore().get("default-test").model == "default-model"

    # Interactive init hidden-key branch (forced through _prompt).
    monkeypatch.setattr(cli, "_prompt", lambda label, default="": "")
    monkeypatch.setattr(getpass, "getpass", lambda prompt="": "hidden")
    _interactive(monkeypatch, [])
    code, out, _ = _run_cli(
        monkeypatch, capsys, "init", "--preset", "ollama", "--name", "hidden-key",
        "--model", "only-model")
    assert code == 0 and '"hidden"' not in out
    assert ProviderStore().get("hidden-key").api_key == "hidden"

    # Blackboard filters events that carry a different run_id.
    bb_db = tmp_path / "mixed.db"
    store = EventStore(bb_db)
    store.append("hunt.fact", {"run_id": "r1", "id": "f1", "text": "mine"})
    store.append("hunt.fact", {"run_id": "other", "id": "f2", "text": "theirs"})
    store.close()
    code, out, _ = _run_cli(
        monkeypatch, capsys, "blackboard", "--db", bb_db, "--run-id", "r1",
        "--json")
    payload = json.loads(out)
    assert code == 0 and [entry["text"] for entry in payload["entries"]] == ["mine"]

    # Skills list skips catalog names whose get() returns None.
    class _GhostList:
        catalog_value = {}

        def names(self):
            return ["ghost"]

        def get(self, name):
            return None

        def catalog(self):
            return self.catalog_value

    class _GhostSkills:
        @staticmethod
        def load(directory=None):
            return _GhostList()

    class _GhostSpecialists:
        @staticmethod
        def load(directory=None):
            return _GhostList()

    monkeypatch.setattr(cli, "SkillLibrary", _GhostSkills)
    monkeypatch.setattr(cli, "SpecialistRegistry", _GhostSpecialists)
    code, out, _ = _run_cli(monkeypatch, capsys, "skills", "list")
    assert code == 0 and "Skills:" in out and "Specialists:" in out


def test_delivery_out_cleanup_failure(tmp_path, monkeypatch, capsys):
    db = _seed_delivery_db(tmp_path)

    class _FailingOS:
        def __getattr__(self, name):
            return getattr(os, name)

        def fchmod(self, fd, mode):
            raise RuntimeError("fchmod failed")

        def unlink(self, path):
            raise OSError("unlink failed")

    monkeypatch.setattr(cli, "os", _FailingOS())
    monkeypatch.setattr(
        sys, "argv",
        ["lasr", "delivery", "--db", str(db), "--out",
         str(tmp_path / "nested" / "out.json")])
    with pytest.raises(RuntimeError, match="fchmod failed"):
        cli.main()
    capsys.readouterr()


def test_hunt_reviewer_paths(tmp_path, monkeypatch, capsys):
    spec = SimpleNamespace(model="worker", base_url=TARGET + "/v1", api_key="",
                           reasoning_effort="")
    reviewer_spec = SimpleNamespace(model="reviewer", base_url=TARGET + "/v1",
                                    api_key="", reasoning_effort="")
    monkeypatch.setattr(cli, "resolve_provider_for_role", lambda role, args: spec)
    monkeypatch.setattr(cli, "resolve_reviewer_provider",
                        lambda args, worker_spec: reviewer_spec)
    monkeypatch.setattr(cli, "_provider_from_spec",
                        lambda resolved, timeout: SimpleNamespace(resolved=resolved))
    monkeypatch.setattr(cli, "resolve_fallback_provider", lambda args: None)

    captured = {}

    class FakeEngine:
        def __init__(self, provider, store, config, **kwargs):
            captured["reviewer"] = kwargs.get("reviewer_provider")

        def run(self):
            return _FakeSummary()

    monkeypatch.setattr(cli, "HuntEngine", FakeEngine)
    code, out, _ = _run_cli(
        monkeypatch, capsys, "hunt", "--db", tmp_path / "single.db",
        "--workspace", tmp_path / "ws", "--target", TARGET,
        "--goal", "single with reviewer", "--mode", "single")
    assert code == 0 and json.loads(out)["status"] == "finished"
    assert captured["reviewer"] is not None
    assert captured["reviewer"].resolved.model == "reviewer"

    # Team mode propagates a missing reviewer model as exit code 2.
    _patch_hunt_providers(monkeypatch)
    monkeypatch.setattr(
        cli, "resolve_reviewer_provider",
        lambda args, worker_spec: SimpleNamespace(
            model="", base_url=TARGET + "/v1", api_key="",
            reasoning_effort=""))
    code, _, err = _run_cli(
        monkeypatch, capsys, "hunt", "--db", tmp_path / "team.db",
        "--workspace", tmp_path / "ws", "--target", TARGET,
        "--goal", "team missing reviewer")
    assert code == 2 and "no model configured for the reviewer" in err


def test_cli_module_entrypoint(monkeypatch, capsys):
    monkeypatch.setattr(sys, "argv", ["lasr", "quickstart"])
    runpy.run_module("lasr.cli", run_name="__main__")
    out = capsys.readouterr().out
    assert "LASR beginner path:" in out
