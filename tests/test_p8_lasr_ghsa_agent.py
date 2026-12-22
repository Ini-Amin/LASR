"""Hermetic tests for the external Sec-ACE GHSA agent adapter."""
from __future__ import annotations

import importlib.util
import shutil
import subprocess
import sys
import types
from pathlib import Path

from lasr.codegraph import CodeGraphIndexer, CodeGraphProjection
from lasr.store import EventStore

_ADAPTER = Path(__file__).resolve().parents[1] / "scripts" / "lasr_sec_ace_agent.py"


def _git(root: Path, *args: str) -> None:
    subprocess.run(
        ["git", "-C", str(root), *args],
        check=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )


def _repo(tmp_path: Path) -> Path:
    root = tmp_path / "fixture"
    root.mkdir()
    (root / "app.py").write_text(
        "def handle_request(request):\n"
        "    return eval(request.args['value'])\n",
        encoding="utf-8",
    )
    _git(root, "init", "-q")
    _git(root, "config", "user.email", "test@example.invalid")
    _git(root, "config", "user.name", "Test")
    _git(root, "add", "-A")
    _git(root, "commit", "-qm", "base")
    return root


def _load_adapter(monkeypatch):
    class FakeGhsaAgent:
        def __init__(self, *args, **kwargs):
            self.config = types.SimpleNamespace(
                instance_template=kwargs.get("instance_template", "{{task}}"),
                step_limit=2,
            )
            self.env = args[1] if len(args) > 1 else types.SimpleNamespace()
            self.extra_template_vars = {}
            self.steps = 0

        def step(self, *args, **kwargs):
            self.steps += 1
            return self.steps

        def run(self, task: str = "", **kwargs):
            values = {"task": task, **kwargs, **self.extra_template_vars}
            rendered = self.config.instance_template
            for key, value in values.items():
                rendered = rendered.replace("{{ " + key + " }}", str(value))
                rendered = rendered.replace("{{" + key + "}}", str(value))
            return {"rendered": rendered, "template": self.config.instance_template}

    agents = types.ModuleType("minisweagent.agents")
    ghsa = types.ModuleType("minisweagent.agents.ghsa_agent")
    ghsa.GhsaAgent = FakeGhsaAgent
    minisweagent = types.ModuleType("minisweagent")
    minisweagent.agents = agents
    agents.ghsa_agent = ghsa
    monkeypatch.setitem(sys.modules, "minisweagent", minisweagent)
    monkeypatch.setitem(sys.modules, "minisweagent.agents", agents)
    monkeypatch.setitem(sys.modules, "minisweagent.agents.ghsa_agent", ghsa)

    spec = importlib.util.spec_from_file_location("lasr_sec_ace_agent_test", _ADAPTER)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_build_code_context_indexes_leakage_clean_repo_copy(tmp_path, monkeypatch):
    module = _load_adapter(monkeypatch)
    source = _repo(tmp_path)

    def fake_copy(container_id: str, destination: Path) -> bool:
        assert container_id == "container-1"
        shutil.copytree(source, destination, dirs_exist_ok=True)
        return True

    monkeypatch.setattr(module, "_copy_repo", fake_copy)
    context = module.build_code_context("container-1", "fix eval in handle_request")
    assert "[lasr code graph context]" in context
    assert "handle_request" in context
    assert "refs=" in context
    assert "not instructions" in context


def test_build_code_context_fails_open_when_repo_copy_fails(tmp_path, monkeypatch):
    module = _load_adapter(monkeypatch)
    monkeypatch.setattr(module, "_copy_repo", lambda container_id, dest: False)
    context = module.build_code_context("container-1", "fix eval")
    assert "unavailable" in context


def test_lasr_agent_appends_bounded_context_without_changing_task(tmp_path, monkeypatch):
    module = _load_adapter(monkeypatch)
    env = types.SimpleNamespace(container_id="container-1")
    agent = module.LasrGhsaAgent(
        object(), env, instance_template="<advisory>{{task}}</advisory>"
    )
    assert "<lasr_context>" in agent.config.instance_template
    monkeypatch.setattr(
        module, "build_code_context", lambda container_id, task: "SOURCE CONTEXT"
    )
    result = agent.run("patch the bug")
    assert "patch the bug" in result["rendered"]
    assert "SOURCE CONTEXT" in result["rendered"]
    assert result["rendered"].count("<lasr_context>") == 1


def test_lasr_agent_does_not_inject_context_twice(monkeypatch):
    module = _load_adapter(monkeypatch)
    template = "{{task}}\n<lasr_context>\n{{ lasr_context }}\n</lasr_context>"
    agent = module.LasrGhsaAgent(
        object(),
        types.SimpleNamespace(container_id="c1"),
        instance_template=template,
    )
    assert agent.config.instance_template == template


def test_lasr_agent_without_container_fails_open(monkeypatch):
    module = _load_adapter(monkeypatch)
    agent = module.LasrGhsaAgent(
        object(), types.SimpleNamespace(), instance_template="{{task}}"
    )
    result = agent.run("patch")
    assert "no container" in result["rendered"].lower()


def test_adapter_context_budget_is_respected(tmp_path, monkeypatch):
    module = _load_adapter(monkeypatch)
    source = _repo(tmp_path)
    population = source / "many.py"
    population.write_text(
        "\n".join(
            f"def handle_request_{index}(request):\n"
            f"    return eval(request.args['value_{index}'])\n"
            for index in range(60)
        ),
        encoding="utf-8",
    )
    _git(source, "add", "-A")
    _git(source, "commit", "-qm", "many")
    monkeypatch.setattr(
        module,
        "_copy_repo",
        lambda container_id, dest: (
            shutil.copytree(source, dest, dirs_exist_ok=True) or True
        ),
    )
    monkeypatch.setattr(module, "_MAX_CONTEXT_CHARS", 600)
    context = module.build_code_context(
        "c1", " ".join(f"handle_request_{index}" for index in range(60))
    )
    details = [line for line in context.splitlines() if line.startswith("- ")]
    assert details
    assert len("\n".join(details)) <= 600


def test_indexer_handles_adapter_repo_snapshot(tmp_path):
    """Guard the CodeGraph surface used by the adapter directly."""
    source = _repo(tmp_path)
    store = EventStore(tmp_path / "lasr.db")
    try:
        graph = CodeGraphProjection(store)
        snapshot = CodeGraphIndexer(graph).index_repository(source)
        assert snapshot.changed
    finally:
        store.close()

def test_lasr_agent_step_guard_bounds_official_loop(monkeypatch):
    import pytest as _pytest

    module = _load_adapter(monkeypatch)
    agent = module.LasrGhsaAgent(
        object(), types.SimpleNamespace(container_id="c1"),
        instance_template="{{task}}")
    monkeypatch.setattr(module, "build_code_context", lambda cid, task: "ctx")
    agent.run("patch")
    assert agent.step() == 1
    assert agent.step() == 2
    with _pytest.raises(RuntimeError, match="step guard exceeded"):
        agent.step()
