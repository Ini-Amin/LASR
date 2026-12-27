"""Use an already-authenticated local agent CLI as an LLM backend.

The host machine often already has an agent CLI logged in (OpenCode, Claude
Code, Codex, Antigravity, Hermes, Oh My Pi). LASR can ask that CLI for the
next assistant turn instead of requiring a separate API key. LASR still owns
the prompt, tool schemas, scope, gate and evidence; the CLI is only a text
completion source.

Invocation is one-shot with ``shell=False`` in a temporary working directory,
and provider API-key environment variables are stripped so the CLI uses its
own stored login. The model is asked to reply with a single JSON object
``{"content": ..., "tool_calls": [{"name": ..., "arguments": {...}}]}``;
plain-text replies are accepted as content without tool calls.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import signal
import subprocess
import tempfile
from collections.abc import Callable, Mapping, Sequence
from typing import Any

from .llm import LLMError, LLMResponse, ToolCall, _estimate_tokens

LOCAL_AGENT_NAMES: tuple[str, ...] = (
    "opencode", "claude", "codex", "antigravity", "hermes", "omp")

# Provider API env vars that would make a local CLI silently bill another
# endpoint instead of its own stored login.
PROVIDER_ENV_TO_STRIP = frozenset({
    "OPENAI_API_KEY", "OPENAI_BASE_URL", "OPENAI_MODEL",
    "ANTHROPIC_API_KEY", "ANTHROPIC_BASE_URL", "ANTHROPIC_MODEL",
    "GOOGLE_API_KEY", "GEMINI_API_KEY", "GOOGLE_GENAI_API_KEY",
    "OPENROUTER_API_KEY", "DEEPSEEK_API_KEY", "GROQ_API_KEY",
    "MISTRAL_API_KEY", "COHERE_API_KEY", "XAI_API_KEY",
    "PERPLEXITY_API_KEY", "FIREWORKS_API_KEY", "TOGETHER_API_KEY",
    "AZURE_OPENAI_API_KEY", "AZURE_OPENAI_ENDPOINT",
    "LLM_API_KEY", "LLM_BASE_URL", "LLM_MODEL",
    "LASR_LLM_API_KEY", "LASR_LLM_BASE_URL", "LASR_LLM_MODEL",
    "LASR_PLANNER_MODEL", "LASR_WORKER_MODEL", "LASR_REVIEWER_MODEL",
    "LASR_FALLBACK_API_KEY", "LASR_FALLBACK_BASE_URL",
    "LASR_FALLBACK_MODEL",
    "LASR_BUNDLE_HMAC_KEY", "LASR_BUNDLE_ED25519_PUBKEY",
    "LASR_EVIDENCE_KEY",
})

# Keep single argv strings safely below Linux MAX_ARG_STRLEN (128 KiB).
MAX_ARGV_PROMPT_BYTES = 60_000

_ANSI_RE = re.compile(
    r"\x1b\[[0-9;?]*[A-Za-z]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)")

RESPONSE_INSTRUCTIONS = (
    "Reply with exactly one JSON object and no prose outside it:\n"
    '{"content": "<short text or empty>", '
    '"tool_calls": [{"name": "<tool name>", "arguments": {<JSON arguments>}}]}\n'
    'When you do not call a tool, use {"content": "<answer>", "tool_calls": []}.\n'
    "Only call tool names from the available tools. Never invent tool names."
)

CommandRunner = Callable[
    [list[str], str | None, dict[str, str], float, str | None],
    tuple[int, str, str],
]


def _agent_specs() -> dict[str, dict[str, Any]]:
    def argv_with_model(prefix: list[str], model: str,
                         suffix: list[str]) -> list[str]:
        args = list(prefix)
        if model:
            args.extend(["--model", model])
        args.extend(suffix)
        return args

    return {
        "opencode": {
            "binary": "opencode",
            "env": {"OPENCODE_PERMISSION": '{"*":"deny"}'},
            "argv": lambda prompt, model: argv_with_model(
                ["opencode", "run", "--standalone", "--format", "json",
                 "--agent", "plan"], model, [prompt]),
        },
        "claude": {
            "binary": "claude",
            "env": {},
            # --tools is variadic, so the prompt must come after "--".
            "argv": lambda prompt, model: argv_with_model(
                ["claude", "-p", "--bare", "--strict-mcp-config",
                 "--output-format", "json", "--tools", ""],
                model, ["--", prompt]),
        },
        "codex": {
            "binary": "codex",
            "env": {},
            "argv": lambda prompt, model: argv_with_model(
                ["codex", "exec", "--sandbox", "read-only",
                 "--skip-git-repo-check", "--color", "never"], model, ["-"]),
            "stdin": True,
        },
        "antigravity": {
            "binary": "agy",
            "env": {},
            # --print takes its prompt attached with "="; flags must come
            # before it or they are read as the prompt value.
            "argv": lambda prompt, model: argv_with_model(
                ["agy", "--output-format", "json", "--mode", "plan",
                 "--sandbox", "--disable-slash-commands"], model,
                [f"--print={prompt}"]),
        },
        "hermes": {
            "binary": "hermes",
            "env": {"HERMES_NO_TOOLS": "1"},
            "argv": lambda prompt, model: (
                ["hermes", "-z", prompt]
                + (["-m", model] if model else [])),
        },
        "omp": {
            "binary": "omp",
            "env": {},
            "argv": lambda prompt, model: argv_with_model(
                ["omp", "--print", "--no-tools", "--no-session",
                 "--mode=json"], model, [prompt]),
        },
    }


AGENT_SPECS = _agent_specs()


def resolve_agent_name(name: Any) -> str:
    normalized = str(name or "").strip().lower().replace("_", "-")
    aliases = {
        "claude-code": "claude", "claude_code": "claude",
        "oh-my-pi": "omp", "oh_my_pi": "omp", "ohmy pi": "omp",
        "agy": "antigravity",
    }
    normalized = aliases.get(normalized, normalized)
    if normalized not in AGENT_SPECS:
        raise ValueError(
            "unknown local agent %r; choose one of: %s"
            % (name, ", ".join(LOCAL_AGENT_NAMES)))
    return normalized


def strip_provider_env(
    env: Mapping[str, str] | None = None) -> dict[str, str]:
    source = dict(os.environ if env is None else env)
    return {key: value for key, value in source.items()
            if key not in PROVIDER_ENV_TO_STRIP}


def detect_local_agents(env: Mapping[str, str] | None = None) -> list[dict[str, Any]]:
    source = os.environ if env is None else env
    path = source.get("PATH")
    rows: list[dict[str, Any]] = []
    for name in LOCAL_AGENT_NAMES:
        binary = AGENT_SPECS[name]["binary"]
        found = shutil.which(binary, path=path)
        rows.append({"agent": name, "binary": binary,
                     "available": bool(found), "path": found or ""})
    return rows


def build_agent_command(agent: str, prompt: str,
                         model: str = "") -> tuple[list[str], str | None]:
    name = resolve_agent_name(agent)
    spec = AGENT_SPECS[name]
    prompt_bytes = len(prompt.encode("utf-8", "replace"))
    if spec.get("stdin"):
        return spec["argv"](prompt, str(model or "")), prompt
    if prompt_bytes > MAX_ARGV_PROMPT_BYTES:
        if name == "claude":
            argv = ["claude", "-p", "--bare", "--strict-mcp-config",
                    "--output-format", "json", "--tools", ""]
            if model:
                argv.extend(["--model", str(model)])
            return argv, prompt
        if name == "opencode":
            argv = ["opencode", "run", "--standalone", "--format", "json",
                    "--agent", "plan"]
            if model:
                argv.extend(["--model", str(model)])
            return argv, prompt
        if name == "omp":
            argv = ["omp", "--print", "--no-tools", "--no-session",
                    "--mode=json"]
            if model:
                argv.extend(["--model", str(model)])
            return argv, prompt
        # CLIs without a stdin prompt mode: bound argv below MAX_ARG_STRLEN
        # by keeping head (tool schemas/system) + tail (latest turns).
        head_budget = MAX_ARGV_PROMPT_BYTES // 3
        tail_budget = MAX_ARGV_PROMPT_BYTES - head_budget - 128
        bounded = (
            prompt[:head_budget]
            + "\n\n[prompt trimmed to stay below OS ARG_MAX limit]\n\n"
            + prompt[-tail_budget:]
        )
        return spec["argv"](bounded, str(model or "")), None
    argv = spec["argv"](prompt, str(model or ""))
    return argv, None


def _omp_assistant_text(cleaned: str) -> tuple[str, str]:
    """Extract only assistant text (and any error) from an OMP event stream.

    OMP --mode=json emits message_start/message_end events for both the user
    prompt and the assistant reply, so generic text collection would echo the
    prompt back as the model answer.
    """
    texts: list[str] = []
    final_texts: list[str] = []
    errors: list[str] = []
    for line in cleaned.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            event = json.loads(line)
        except (ValueError, RecursionError):
            continue
        if not isinstance(event, dict):
            continue
        etype = event.get("type")
        if etype == "message_end":
            message = event.get("message")
            if isinstance(message, dict) and message.get("role") == "assistant":
                content = message.get("content")
                if isinstance(content, list):
                    for block in content:
                        if (isinstance(block, dict)
                                and block.get("type") in {"text", "output_text"}
                                and isinstance(block.get("text"), str)
                                and block["text"]):
                            texts.append(block["text"])
                err = message.get("errorMessage")
                if isinstance(err, str) and err:
                    errors.append(err)
        elif etype == "auto_retry_end":
            err = event.get("finalError")
            if isinstance(err, str) and err and err not in errors:
                errors.append(err)
        elif etype == "agent_end":
            messages = event.get("messages")
            if isinstance(messages, list):
                for message in messages:
                    if not (isinstance(message, dict)
                            and message.get("role") == "assistant"):
                        continue
                    content = message.get("content")
                    if isinstance(content, list):
                        for block in content:
                            if (isinstance(block, dict)
                                    and block.get("type") in {"text",
                                                              "output_text"}
                                    and isinstance(block.get("text"), str)
                                    and block["text"]):
                                final_texts.append(block["text"])
    return "".join(texts) or "".join(final_texts), errors[0] if errors else ""


def _looks_like_reply(value: Any) -> bool:
    """True when a JSON value is already the {"content","tool_calls"} reply."""
    if not isinstance(value, dict):
        return False
    if "tool_calls" in value:
        return True
    return "content" in value and not any(
        key in value
        for key in ("type", "result", "response", "part", "data",
                    "message", "output"))


def extract_cli_text(agent: str, stdout: str) -> str:
    """Pull the model's text out of a CLI envelope or event stream."""
    cleaned = _ANSI_RE.sub("", str(stdout or ""))
    stripped = cleaned.strip()
    if not stripped:
        return ""
    if agent == "omp":
        text, error = _omp_assistant_text(cleaned)
        if text:
            return text
        if error:
            raise ValueError(f"local agent omp error: {error}")
    # Whole-output JSON envelope (Claude Code, Antigravity, ...).
    try:
        parsed = json.loads(stripped)
    except (ValueError, RecursionError):
        parsed = None
    if parsed is not None:
        if _looks_like_reply(parsed):
            return stripped
        text = _json_text(parsed)
        if text:
            return text
    # Newline-delimited JSON event streams (OpenCode --format json, OMP).
    lines = [line for line in cleaned.splitlines() if line.strip()]
    parsed_lines: list[Any] = []
    for line in lines:
        try:
            parsed_lines.append(json.loads(line))
        except (ValueError, RecursionError):
            parsed_lines = []
            break
    if parsed_lines and all(isinstance(item, dict) for item in parsed_lines):
        text = "".join(_json_text(item) for item in parsed_lines)
        if text:
            return text
    return cleaned.strip()


def _json_text(value: Any) -> str:
    if isinstance(value, str):
        return value
    if isinstance(value, dict):
        for key in ("result", "response", "text", "content", "message",
                    "output", "structured_output"):
            if key in value:
                text = _json_text(value[key])
                if text:
                    return text
        for key in ("part", "data", "item", "delta"):
            if key in value:
                text = _json_text(value[key])
                if text:
                    return text
        return ""
    if isinstance(value, list):
        return "".join(_json_text(item) for item in value)
    return ""


def render_prompt(messages: Sequence[Mapping[str, Any]],
                   tools: Sequence[Mapping[str, Any]] | None = None) -> str:
    parts: list[str] = []
    if tools:
        parts.append("Available tools (JSON Schema):\n"
                     + json.dumps(list(tools), ensure_ascii=False))
        parts.append(RESPONSE_INSTRUCTIONS)
    for message in messages:
        role = str(message.get("role") or "user")
        content = message.get("content")
        if not isinstance(content, str):
            content = json.dumps(content, ensure_ascii=False, default=str)
        if role == "system":
            parts.append("SYSTEM:\n" + content)
        elif role == "assistant":
            if message.get("tool_calls"):
                parts.append("ASSISTANT tool_calls:\n"
                             + json.dumps(message["tool_calls"],
                                          ensure_ascii=False))
            if content:
                parts.append("ASSISTANT:\n" + content)
        elif role == "tool":
            parts.append(
                f"TOOL RESULT (tool_call_id={message.get('tool_call_id', '')}):\n"
                + content)
        else:
            parts.append("USER:\n" + content)
    parts.append("Return the next assistant message now.")
    return "\n\n".join(parts)


def _extract_reply_object(text: str) -> Mapping[str, Any] | None:
    stripped = str(text or "").strip()
    if not stripped:
        return None
    fenced = re.sub(r"^```(?:json)?\s*|\s*```$", "", stripped, flags=re.I)
    for candidate in (stripped, fenced.strip()):
        try:
            parsed = json.loads(candidate)
        except (ValueError, RecursionError):
            continue
        if isinstance(parsed, Mapping) and (
                "content" in parsed or "tool_calls" in parsed):
            return parsed
    decoder = json.JSONDecoder()
    for match in re.finditer(r"\{", text):
        try:
            parsed, _end = decoder.raw_decode(text, match.start())
        except (ValueError, RecursionError):
            continue
        if isinstance(parsed, Mapping) and (
                "content" in parsed or "tool_calls" in parsed):
            return parsed
    return None


def parse_agent_reply(text: str, *, model: str = "",
                       input_text: str = "") -> LLMResponse:
    parsed = _extract_reply_object(text)
    content = ""
    tool_calls: list[ToolCall] = []
    if parsed is not None:
        raw_content = parsed.get("content")
        content = "" if raw_content is None else str(raw_content)
        raw_calls = parsed.get("tool_calls") or []
        if isinstance(raw_calls, Mapping):
            raw_calls = [raw_calls]
        if isinstance(raw_calls, list):
            for index, item in enumerate(raw_calls):
                if not isinstance(item, Mapping):
                    continue
                raw_function = item.get("function")
                function: Mapping[str, Any] = (
                    raw_function if isinstance(raw_function, Mapping)
                    else item)
                name = str(function.get("name") or item.get("tool")
                           or item.get("name") or "").strip()
                if not name:
                    continue
                arguments = function.get(
                    "arguments", item.get("arguments", item.get("args", {})))
                if isinstance(arguments, str):
                    try:
                        arguments = (json.loads(arguments)
                                      if arguments.strip() else {})
                    except json.JSONDecodeError:
                        arguments = {"_raw_arguments": arguments}
                if not isinstance(arguments, dict):
                    arguments = {"_raw_arguments": arguments}
                tool_calls.append(ToolCall(
                    id=str(item.get("id") or f"call_{index}"),
                    name=name, arguments=arguments))
    else:
        content = str(text or "").strip()
    return LLMResponse(
        content=content,
        tool_calls=tuple(tool_calls),
        finish_reason="stop",
        input_tokens=_estimate_tokens(input_text),
        output_tokens=_estimate_tokens(content),
        usage_estimated=True,
        model=model,
    )


def _default_runner(argv: list[str], stdin_text: str | None,
                     env: dict[str, str], timeout: float,
                     cwd: str | None) -> tuple[int, str, str]:
    proc = subprocess.Popen(
        argv,
        stdin=subprocess.PIPE if stdin_text is not None else subprocess.DEVNULL,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        env=env, cwd=cwd, start_new_session=True)
    try:
        stdout, stderr = proc.communicate(
            input=stdin_text, timeout=timeout)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError, OSError):
            proc.kill()
        proc.communicate()
        raise
    return proc.returncode, stdout, stderr


class LocalAgentProvider:
    """LLM provider backed by an installed, already-authenticated agent CLI."""

    name = "local-agent"

    def __init__(self, *, agent: str, model: str = "",
                 timeout: float = 120.0,
                 runner: CommandRunner | None = None,
                 env: Mapping[str, str] | None = None,
                 cwd: str | None = None):
        self.agent = resolve_agent_name(agent)
        self.model = str(model or f"local:{self.agent}")
        default_label = f"local:{self.agent}"
        # A plain "local:<agent>" label means: use the CLI's own default model.
        self._cli_model = "" if self.model in {
            default_label, self.agent} else self.model
        if timeout <= 0:
            raise ValueError("LLM timeout must be positive")
        self.timeout = float(timeout)
        self._runner = runner or _default_runner
        self._env = env
        self._cwd = cwd
        self.profile_name = default_label

    def chat(self, messages: Sequence[Mapping[str, Any]],
             tools: Sequence[Mapping[str, Any]] | None = None) -> LLMResponse:
        prompt = render_prompt(messages, tools)
        argv, stdin_text = build_agent_command(
            self.agent, prompt, self._cli_model)
        env = strip_provider_env(self._env)
        env.update(AGENT_SPECS[self.agent].get("env") or {})
        env.setdefault("NO_COLOR", "1")
        cwd = self._cwd
        temp_dir: str | None = None
        if cwd is None:
            temp_dir = tempfile.mkdtemp(prefix="lasr-local-agent-")
            cwd = temp_dir
        try:
            try:
                returncode, stdout, stderr = self._runner(
                    argv, stdin_text, env, self.timeout, cwd)
            except FileNotFoundError as exc:
                raise LLMError(
                    f"local agent {self.agent!r} is not installed "
                    f"(binary '{AGENT_SPECS[self.agent]['binary']}' not found on PATH)",
                    kind="client") from exc
            except subprocess.TimeoutExpired as exc:
                raise LLMError(
                    f"local agent {self.agent!r} timed out after "
                    f"{self.timeout:g}s", kind="client") from exc
            except OSError as exc:
                raise LLMError(
                    f"local agent {self.agent!r} could not start: {exc}",
                    kind="transport") from exc
        finally:
            if temp_dir is not None:
                shutil.rmtree(temp_dir, ignore_errors=True)
        if returncode != 0:
            tail = _ANSI_RE.sub("", str(stderr or stdout or ""))[-300:]
            raise LLMError(
                f"local agent {self.agent!r} exited with code {returncode}"
                + (f": {tail}" if tail.strip() else ""),
                kind="client")
        try:
            text = extract_cli_text(self.agent, stdout)
        except ValueError as exc:
            raise LLMError(str(exc)[:400], kind="client") from exc
        return parse_agent_reply(text, model=self.model, input_text=prompt)
