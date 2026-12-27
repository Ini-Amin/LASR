"""Local agent CLI backend tests (no real agent CLI is executed)."""
from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from lasr.llm import LLMError, LLMResponse, ToolCall
from lasr.local_agents import (
    LOCAL_AGENT_NAMES,
    LocalAgentProvider,
    build_agent_command,
    detect_local_agents,
    extract_cli_text,
    parse_agent_reply,
    render_prompt,
    resolve_agent_name,
    strip_provider_env,
)
from lasr.providers import (
    ProviderStore,
    resolve_hunt_plan,
    resolve_provider_for_role,
)

ROOT = Path(__file__).resolve().parents[1]


def _messages():
    return [
        {"role": "system", "content": "You are LASR planner."},
        {"role": "user", "content": "Check /login"},
        {"role": "assistant", "content": "",
         "tool_calls": [{"id": "c1", "type": "function",
                          "function": {"name": "http_request",
                                       "arguments": '{"method":"GET"}'}}]},
        {"role": "tool", "tool_call_id": "c1",
         "content": "HTTP 200 hello"},
    ]


def _tools():
    return [{"type": "function",
             "function": {"name": "http_request",
                           "description": "send HTTP",
                           "parameters": {"type": "object"}}}]


def test_env_strip_and_detection(tmp_path):
    env = {"PATH": "/bin", "HOME": "/home/x",
           "OPENAI_API_KEY": "sk-x", "ANTHROPIC_API_KEY": "a",
           "LASR_LLM_API_KEY": "l", "LASR_LLM_MODEL": "m"}
    stripped = strip_provider_env(env)
    assert set(stripped) == {"PATH", "HOME"}
    fake = tmp_path / "opencode"
    fake.write_text("#!/bin/sh\necho ok\n", encoding="utf-8")
    fake.chmod(0o755)
    rows = {row["agent"]: row for row in
            detect_local_agents({"PATH": str(tmp_path)})}
    assert rows["opencode"]["available"] is True
    assert rows["opencode"]["path"] == str(fake)
    assert rows["claude"]["available"] is False
    assert set(rows) == set(LOCAL_AGENT_NAMES)
    assert resolve_agent_name("claude-code") == "claude"
    assert resolve_agent_name("agy") == "antigravity"
    with pytest.raises(ValueError, match="unknown local agent"):
        resolve_agent_name("nope")


def test_build_agent_command_flags_and_stdin():
    argv, stdin_text = build_agent_command(
        "opencode", "PROMPT", "provider/model")
    assert argv[:3] == ["opencode", "run", "--standalone"]
    assert "--format" in argv and "--agent" in argv
    assert "--agent" in argv and argv[argv.index("--agent") + 1] == "plan"
    assert "--model" in argv and argv[-1] == "PROMPT"
    assert stdin_text is None

    argv, stdin_text = build_agent_command("codex", "PROMPT", "")
    assert argv[:3] == ["codex", "exec", "--sandbox"]
    assert "--skip-git-repo-check" in argv
    assert argv[-1] == "-"
    assert stdin_text == "PROMPT"

    argv, _ = build_agent_command("claude", "PROMPT", "")
    assert argv[:2] == ["claude", "-p"]
    assert "--bare" in argv and "--strict-mcp-config" in argv
    assert "--tools" in argv and argv[argv.index("--tools") + 1] == ""
    assert argv[-2:] == ["--", "PROMPT"]

    argv, _ = build_agent_command("omp", "PROMPT", "")
    assert "--no-tools" in argv and "--no-session" in argv

    argv, _ = build_agent_command("antigravity", "PROMPT", "")
    assert argv[0] == "agy" and argv[-1] == "--print=PROMPT"
    assert "--mode" in argv and argv[argv.index("--mode") + 1] == "plan"
    assert "--sandbox" in argv and "--disable-slash-commands" in argv


def test_render_prompt_has_messages_tools_and_contract():
    prompt = render_prompt(_messages(), _tools())
    assert "SYSTEM:\nYou are LASR planner." in prompt
    assert "USER:\nCheck /login" in prompt
    assert "ASSISTANT tool_calls:" in prompt
    assert "TOOL RESULT (tool_call_id=c1):\nHTTP 200 hello" in prompt
    assert "http_request" in prompt
    assert "tool_calls" in prompt


def test_extract_cli_text_envelopes_and_ansi():
    claude = json.dumps({"type": "result", "result": '{"content":"ok"}'})
    assert extract_cli_text("claude", claude) == '{"content":"ok"}'
    opencode = "\n".join([
        json.dumps({"type": "step_start"}),
        json.dumps({"type": "text", "part": {"text": "hello "}}),
        json.dumps({"type": "text", "part": {"text": "world"}}),
    ])
    assert extract_cli_text("opencode", opencode) == "hello world"
    ansi = "\x1b[31mred\x1b[0m and \x1b]0;title\x07plain"
    assert extract_cli_text("codex", ansi) == "red and plain"


def test_extract_cli_text_omp_stream_keeps_only_assistant_reply():
    stream = "\n".join([
        "[HAI RECON] Starting intercept...",
        json.dumps({"type": "session", "id": "s1"}),
        json.dumps({"type": "message_end", "message": {
            "role": "user",
            "content": [{"type": "text", "text": "PROMPT-MUST-NOT-ECHO"}]}}),
        json.dumps({"type": "message_end", "message": {
            "role": "assistant",
            "content": [{"type": "text", "text": "assistant reply"}]}}),
        json.dumps({"type": "agent_end", "messages": [
            {"role": "user",
             "content": [{"type": "text", "text": "PROMPT-MUST-NOT-ECHO"}]},
            {"role": "assistant",
             "content": [{"type": "text", "text": "assistant reply"}]}]}),
    ])
    text = extract_cli_text("omp", stream)
    assert text == "assistant reply"
    assert "PROMPT-MUST-NOT-ECHO" not in text


def test_extract_cli_text_omp_error_without_reply_raises():
    stream = "\n".join([
        json.dumps({"type": "message_end", "message": {
            "role": "assistant", "content": [],
            "errorMessage": "503 model unavailable"}}),
        json.dumps({"type": "auto_retry_end", "success": False,
                    "finalError": "Retry cancelled"}),
    ])
    with pytest.raises(ValueError, match="503 model unavailable"):
        extract_cli_text("omp", stream)


def test_parse_agent_reply_tool_calls_fenced_and_plain_text():
    reply = parse_agent_reply(json.dumps({
        "content": "probing",
        "tool_calls": [{"name": "http_request",
                         "arguments": '{"method":"GET","url":"http://x/"}'}],
    }), model="local:opencode", input_text="input")
    assert isinstance(reply, LLMResponse)
    assert reply.content == "probing"
    assert reply.tool_calls == (ToolCall(
        id="call_0", name="http_request",
        arguments={"method": "GET", "url": "http://x/"}),)
    assert reply.usage_estimated is True
    assert reply.input_tokens > 0

    fenced = parse_agent_reply(
        "Here is my answer:\n```json\n"
        '{"content": "done", "tool_calls": []}\n```\nthanks')
    assert fenced.content == "done"
    assert fenced.tool_calls == ()

    plain = parse_agent_reply("I could not parse the page.")
    assert plain.content == "I could not parse the page."
    assert plain.tool_calls == ()


def test_provider_runner_argv_env_cwd_and_cleanup():
    seen = {}

    def runner(argv, stdin_text, env, timeout, cwd):
        seen.update(argv=argv, stdin=stdin_text, env=env, timeout=timeout,
                    cwd=cwd)
        assert os.path.isdir(cwd)
        return 0, json.dumps({
            "content": "next",
            "tool_calls": [{"name": "http_request",
                             "arguments": {"method": "GET"}}],
        }), ""

    env = {"PATH": "/usr/bin:/bin", "HOME": "/home/x",
           "OPENAI_API_KEY": "sk-should-not-leak",
           "ANTHROPIC_API_KEY": "a-should-not-leak",
           "LASR_LLM_API_KEY": "l-should-not-leak"}
    provider = LocalAgentProvider(
        agent="opencode", model="local:opencode", timeout=7.5,
        runner=runner, env=env)
    response = provider.chat(_messages(), _tools())
    assert response.content == "next"
    assert response.tool_calls[0].name == "http_request"
    assert "sk-should-not-leak" not in json.dumps(seen["env"])
    assert "a-should-not-leak" not in json.dumps(seen["env"])
    assert "l-should-not-leak" not in json.dumps(seen["env"])
    assert seen["env"]["OPENCODE_PERMISSION"] == '{"*":"deny"}'
    assert seen["env"]["NO_COLOR"] == "1"
    assert seen["timeout"] == 7.5
    assert seen["argv"][:3] == ["opencode", "run", "--standalone"]
    assert "--format" in seen["argv"] and "--agent" in seen["argv"]
    assert "--model" not in seen["argv"]
    assert not Path(seen["cwd"]).exists()


def test_provider_model_is_forwarded_to_cli():
    seen = {}

    def runner(argv, stdin_text, env, timeout, cwd):
        seen["argv"] = argv
        return 0, '{"content":"ok","tool_calls":[]}', ""

    provider = LocalAgentProvider(
        agent="claude", model="claude-sonnet-4-5", runner=runner, env={})
    provider.chat([{"role": "user", "content": "hi"}])
    assert seen["argv"][seen["argv"].index("--model") + 1] == "claude-sonnet-4-5"


def test_provider_errors_are_llm_errors():
    def failing(argv, stdin_text, env, timeout, cwd):
        return 2, "", "boom \x1b[31merror\x1b[0m"

    with pytest.raises(LLMError, match="exited with code 2") as exc:
        LocalAgentProvider(agent="claude", runner=failing, env={}).chat(
            [{"role": "user", "content": "hi"}])
    assert "boom error" in str(exc.value)
    assert "\x1b" not in str(exc.value)

    def timing_out(argv, stdin_text, env, timeout, cwd):
        raise subprocess.TimeoutExpired(argv, timeout)

    with pytest.raises(LLMError, match="timed out after 3s"):
        LocalAgentProvider(agent="claude", timeout=3.0,
                           runner=timing_out, env={}).chat(
            [{"role": "user", "content": "hi"}])

    def missing(argv, stdin_text, env, timeout, cwd):
        raise FileNotFoundError(argv[0])

    with pytest.raises(LLMError, match="not installed"):
        LocalAgentProvider(agent="claude", runner=missing, env={}).chat(
            [{"role": "user", "content": "hi"}])


def test_provider_real_subprocess_with_fake_binary(tmp_path):
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    script = bin_dir / "opencode"
    script.write_text(
        "#!/bin/sh\n"
        "printf '%s\\n' '{\"content\":\"sub-ok\",\"tool_calls\":[]}'\n",
        encoding="utf-8")
    script.chmod(script.stat().st_mode | stat.S_IXUSR)
    env = {"PATH": f"{bin_dir}:/usr/bin:/bin", "HOME": str(tmp_path),
           "OPENAI_API_KEY": "sk-leak"}
    provider = LocalAgentProvider(
        agent="opencode", timeout=10.0, env=env)
    response = provider.chat([{"role": "user", "content": "hello"}])
    assert response.content == "sub-ok"
    assert response.model == "local:opencode"


def test_resolve_provider_and_plan_for_local_agent(tmp_path):
    store = ProviderStore(tmp_path / "providers.json")
    args = SimpleNamespace(
        local_agent="opencode", local_agent_model=None, model=None,
        planner_model=None, worker_model=None, reviewer_model=None,
        provider=None, planner_provider=None, worker_provider=None,
        reviewer_provider=None, fallback_provider=None, no_reviewer=False)
    spec = resolve_provider_for_role("planner", args, env={}, store=store)
    assert spec.protocol == "local_cli"
    assert spec.base_url == "local://opencode"
    assert spec.api_key == ""
    assert spec.model == "local:opencode"
    assert spec.source == "local_agent"

    plan = resolve_hunt_plan(args, env={}, store=store)
    assert plan.planner.protocol == "local_cli"
    assert plan.workers[0].protocol == "local_cli"
    assert plan.reviewer is not None
    assert plan.reviewer.protocol == "local_cli"
    assert plan.fallback is None

    # Env var works for callers without the flag (dashboard, delivery --repair).
    env_args = SimpleNamespace(**{**vars(args), "local_agent": None})
    env_spec = resolve_provider_for_role(
        "worker", env_args, env={"LASR_LOCAL_AGENT": "claude",
                                  "LASR_LOCAL_AGENT_MODEL": "sonnet"},
        store=store)
    assert env_spec.base_url == "local://claude"
    assert env_spec.model == "sonnet"

    bad = SimpleNamespace(**{**vars(args), "local_agent": "nope"})
    with pytest.raises(ValueError, match="unknown local agent"):
        resolve_provider_for_role("worker", bad, env={}, store=store)


def test_cli_and_dashboard_provider_factories_dispatch_local(tmp_path):
    from lasr import cli, dashboard_actions
    from lasr.providers import ResolvedProvider

    spec = ResolvedProvider("local:antigravity", "local://antigravity", "",
                            "local:antigravity", "", "local_agent",
                            protocol="local_cli")
    provider = cli._provider_from_spec(spec, 5.0)
    assert isinstance(provider, LocalAgentProvider)
    assert provider.agent == "antigravity"
    dash_provider = dashboard_actions.default_provider_factory("worker", spec, 5.0)
    assert isinstance(dash_provider, LocalAgentProvider)
    assert dash_provider.agent == "antigravity"


def test_provider_local_cli_listing(tmp_path, monkeypatch, capsys):
    from lasr import cli

    fake = tmp_path / "opencode"
    fake.write_text("#!/bin/sh\n", encoding="utf-8")
    fake.chmod(0o755)
    monkeypatch.setenv("PATH", f"{tmp_path}:/usr/bin:/bin")
    cli._cmd_provider(SimpleNamespace(provider_command="local", json=True))
    rows = json.loads(capsys.readouterr().out)
    by_name = {row["agent"]: row for row in rows}
    assert by_name["opencode"]["available"] is True
    assert by_name["opencode"]["path"] == str(fake)
