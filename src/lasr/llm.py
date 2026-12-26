"""LLM providers for the LASR hunt engine.

Stdlib only. The production provider speaks the OpenAI-compatible
``/chat/completions`` dialect with native ``tool_calls``; any endpoint that
implements that dialect (OpenAI, OpenRouter, local gateways, ...) works.
A scripted provider is included for hermetic tests and dry runs.
"""
from __future__ import annotations

import json
import os
import threading
import time
import urllib.error
import urllib.request
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from . import __version__

DEFAULT_BASE_URL = "https://api.openai.com/v1"
DEFAULT_TIMEOUT = 120.0


class LLMError(RuntimeError):
    """Provider call failed after any permitted retries."""

    def __init__(self, message: str, *, status: int | None = None,
                 kind: str | None = None):
        super().__init__(message)
        self.status = status
        if kind is None:
            if status == 429:
                kind = "rate_limit"
            elif status in {401, 403}:
                kind = "auth"
            elif status == 402:
                kind = "quota"
            elif status is not None and status >= 500:
                kind = "server"
            elif status is not None and status >= 400:
                kind = "client"
            else:
                kind = "transport"
        self.kind = kind
        # Rate limiting (429) is transient, not a credential/quota failure.
        self.credential_error = kind in {"auth", "quota"}

    @property
    def retryable(self) -> bool:
        return self.kind in {"rate_limit", "server", "transport"}


@dataclass(frozen=True)
class ToolCall:
    id: str
    name: str
    arguments: dict[str, Any]

    def to_message(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "type": "function",
            "function": {"name": self.name, "arguments": json.dumps(self.arguments)},
        }


@dataclass(frozen=True)
class LLMResponse:
    content: str = ""
    tool_calls: tuple[ToolCall, ...] = ()
    input_tokens: int = 0
    output_tokens: int = 0
    cached_input_tokens: int = 0
    usage_estimated: bool = False
    finish_reason: str = ""
    model: str = ""

    def to_message(self) -> dict[str, Any]:
        message: dict[str, Any] = {"role": "assistant", "content": self.content or None}
        if self.tool_calls:
            message["tool_calls"] = [call.to_message() for call in self.tool_calls]
        return message


REFUSAL_FINISH_REASONS = frozenset({"refusal", "content_filter"})


def is_refusal_finish_reason(reason: str | None) -> bool:
    """True when a provider safety system declined the turn.

    Anthropic-compatible endpoints return stop_reason "refusal"; OpenAI-compatible
    endpoints return finish_reason "content_filter". A refused turn has no text
    or tool calls, so callers must not mistake it for a normal completion.
    """
    return str(reason or "").strip().lower() in REFUSAL_FINISH_REASONS


def _estimate_tokens(text: str) -> int:
    return max(1, (len(text) + 3) // 4) if text else 0


def _parse_tool_call(raw: Any, index: int) -> ToolCall:
    if not isinstance(raw, Mapping):
        raise LLMError(f"tool_calls[{index}] is not an object")
    function = raw.get("function") or {}
    name = str(function.get("name") or raw.get("name") or "")
    arguments = function.get("arguments", raw.get("arguments", {}))
    if isinstance(arguments, str):
        try:
            arguments = json.loads(arguments) if arguments.strip() else {}
        except json.JSONDecodeError:
            arguments = {"_raw_arguments": arguments}
    if not isinstance(arguments, dict):
        arguments = {"_raw_arguments": arguments}
    return ToolCall(id=str(raw.get("id") or f"call_{index}"), name=name, arguments=arguments)


def parse_chat_response(payload: Mapping[str, Any], messages: Sequence[Mapping[str, Any]],
                        model: str = "", *, tokenizer: Any = None) -> LLMResponse:
    choices = payload.get("choices")
    if not isinstance(choices, list) or not choices:
        raise LLMError("provider response has no choices")
    choice = choices[0] if isinstance(choices[0], Mapping) else {}
    message = choice.get("message") or {}
    content = message.get("content") or ""
    if isinstance(content, list):  # some gateways return content parts
        content = "".join(str(part.get("text", "")) for part in content if isinstance(part, Mapping))
    raw_calls = message.get("tool_calls") or []
    tool_calls = tuple(_parse_tool_call(raw, i) for i, raw in enumerate(raw_calls))
    usage = payload.get("usage") if isinstance(payload.get("usage"), Mapping) else None
    if usage and (usage.get("prompt_tokens") is not None or usage.get("input_tokens") is not None):
        input_tokens = int(usage.get("prompt_tokens", usage.get("input_tokens", 0)) or 0)
        output_tokens = int(usage.get("completion_tokens", usage.get("output_tokens", 0)) or 0)
        details = usage.get("prompt_tokens_details") or {}
        cached = int(details.get("cached_tokens", usage.get("cached_input_tokens", 0)) or 0)
        estimated = False
    else:
        input_payload = json.dumps(list(messages))
        output_payload = (str(content)
                          + json.dumps([c.arguments for c in tool_calls]))
        if tokenizer is not None:
            input_tokens = max(1, int(tokenizer.count(input_payload)))
            output_tokens = int(tokenizer.count(output_payload))
        else:
            input_tokens = _estimate_tokens(input_payload)
            output_tokens = _estimate_tokens(output_payload)
        cached = 0
        estimated = True
    return LLMResponse(
        content=str(content),
        tool_calls=tool_calls,
        input_tokens=input_tokens,
        output_tokens=output_tokens,
        cached_input_tokens=min(cached, input_tokens),
        usage_estimated=estimated,
        finish_reason=str(choice.get("finish_reason") or ""),
        model=str(payload.get("model") or model),
    )


# Transport seam for tests: (url, headers, body_bytes, timeout) -> (status, headers, body_bytes)
Transport = Callable[[str, Mapping[str, str], bytes, float], tuple[int, Mapping[str, str], bytes]]


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Refuse redirects so provider API keys are never forwarded elsewhere."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _safe_error_text(text: str, api_key: str) -> str:
    if api_key and api_key in text:
        return text.replace(api_key, "[REDACTED]")
    return text


def _urllib_transport(url: str, headers: Mapping[str, str], body: bytes,
                      timeout: float) -> tuple[int, Mapping[str, str], bytes]:
    request = urllib.request.Request(url, data=body, headers=dict(headers), method="POST")
    opener = urllib.request.build_opener(_NoRedirect())
    try:
        with opener.open(request, timeout=timeout) as response:
            return response.status, dict(response.headers.items()), response.read()
    except urllib.error.HTTPError as exc:
        return exc.code, dict(exc.headers.items()) if exc.headers else {}, exc.read()


class OpenAICompatibleProvider:
    """Chat completions client with bounded retry on 429/5xx and network errors."""

    name = "openai-compatible"

    def __init__(self, *, model: str, base_url: str = DEFAULT_BASE_URL, api_key: str = "",
                 timeout: float = DEFAULT_TIMEOUT, max_retries: int = 3,
                 transport: Transport | None = None,
                 sleep: Callable[[float], None] = time.sleep,
                 extra_headers: Mapping[str, str] | None = None,
                 reasoning_effort: str | None = None,
                 tokenizer: Any = None,
                 profile_name: str = ""):
        if not model:
            raise ValueError("LLM model is required (LASR_LLM_MODEL or --model)")
        if timeout <= 0:
            raise ValueError("LLM timeout must be positive")
        if max_retries < 0:
            raise ValueError("max_retries must be >= 0")
        self.model = model
        self.base_url = (base_url or DEFAULT_BASE_URL).rstrip("/")
        self.api_key = api_key
        self.timeout = float(timeout)
        self.max_retries = int(max_retries)
        self._transport = transport or _urllib_transport
        self._sleep = sleep
        self._extra_headers = dict(extra_headers or {})
        # Env fallback here (not only from_env) so direct construction in
        # adapters also picks it up. Empty string disables explicitly.
        if reasoning_effort is None:
            reasoning_effort = os.environ.get("LASR_LLM_REASONING_EFFORT", "")
        self.reasoning_effort = reasoning_effort.strip()
        self.tokenizer = tokenizer
        self.profile_name = profile_name

    @classmethod
    def from_env(cls, *, model: str | None = None, base_url: str | None = None,
                 api_key: str | None = None, timeout: float | None = None,
                 **kwargs: Any) -> "OpenAICompatibleProvider":
        return cls(
            model=model or os.environ.get("LASR_LLM_MODEL", ""),
            base_url=base_url or os.environ.get("LASR_LLM_BASE_URL", DEFAULT_BASE_URL),
            api_key=api_key if api_key is not None else os.environ.get("LASR_LLM_API_KEY", ""),
            timeout=timeout if timeout is not None else float(os.environ.get("LASR_LLM_TIMEOUT", DEFAULT_TIMEOUT)),
            **kwargs,
        )

    @property
    def endpoint(self) -> str:
        if self.base_url.endswith("/chat/completions"):
            return self.base_url
        return self.base_url + "/chat/completions"

    def chat(self, messages: Sequence[Mapping[str, Any]],
             tools: Sequence[Mapping[str, Any]] | None = None) -> LLMResponse:
        payload: dict[str, Any] = {"model": self.model, "messages": list(messages),
                                   "stream": False}
        if self.reasoning_effort:
            payload["reasoning"] = {"effort": self.reasoning_effort}
        if tools:
            payload["tools"] = list(tools)
            payload["tool_choice"] = "auto"
        body = json.dumps(payload).encode()
        headers = {"Content-Type": "application/json",
                   "User-Agent": f"lasr-runtime/{__version__}",
                   **self._extra_headers}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        last_error: LLMError | None = None
        for attempt in range(self.max_retries + 1):
            try:
                status, response_headers, raw = self._transport(self.endpoint, headers, body, self.timeout)
            except (urllib.error.URLError, TimeoutError, OSError) as exc:
                last_error = LLMError(f"LLM transport error: {exc}")
                if attempt < self.max_retries:
                    self._sleep(min(2.0 ** attempt, 30.0))
                    continue
                raise last_error from exc
            if status == 429 or status >= 500:
                last_error = LLMError(
                    f"LLM provider returned HTTP {status}: "
                    + _safe_error_text(
                        raw[:300].decode('utf-8', 'replace'), self.api_key),
                    status=status)
                if attempt < self.max_retries:
                    self._sleep(self._retry_delay(response_headers, attempt))
                    continue
                raise last_error
            if status >= 400:
                raise LLMError(
                    f"LLM provider returned HTTP {status}: "
                    + _safe_error_text(
                        raw[:300].decode('utf-8', 'replace'), self.api_key),
                    status=status)
            try:
                parsed = json.loads(raw.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise LLMError("LLM provider returned non-JSON body: "
                               + _safe_error_text(repr(raw[:200]),
                                                  self.api_key)) from exc
            if not isinstance(parsed, Mapping):
                raise LLMError("LLM provider returned a non-object JSON body")
            return parse_chat_response(parsed, messages, self.model,
                                       tokenizer=self.tokenizer)
        raise last_error or LLMError("LLM call failed")  # pragma: no cover

    @staticmethod
    def _retry_delay(headers: Mapping[str, str], attempt: int) -> float:
        for key, value in headers.items():
            if key.lower() == "retry-after":
                try:
                    return max(0.0, min(float(value), 60.0))
                except ValueError:
                    break
        return min(2.0 ** attempt, 30.0)


@dataclass
class ScriptedProvider:
    """Deterministic provider for tests: replays queued responses in order.

    Each item is an LLMResponse, a mapping in chat-completions shape, or a
    callable receiving (messages, tools) and returning either of those.
    """

    responses: list[Any] = field(default_factory=list)
    model: str = "scripted"
    name: str = "scripted"
    calls: list[dict[str, Any]] = field(default_factory=list)
    tokenizer: Any = None
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False)

    def chat(self, messages: Sequence[Mapping[str, Any]],
             tools: Sequence[Mapping[str, Any]] | None = None) -> LLMResponse:
        with self._lock:  # parallel workers share one scripted queue
            self.calls.append({"messages": [dict(m) for m in messages],
                               "tools": list(tools) if tools else []})
            if not self.responses:
                raise LLMError("scripted provider ran out of responses")
            item = self.responses.pop(0)
        if callable(item):
            item = item(messages, tools)
        if isinstance(item, LLMResponse):
            return item
        if isinstance(item, Mapping):
            return parse_chat_response(item, messages, self.model,
                                       tokenizer=self.tokenizer)
        raise LLMError(f"unsupported scripted response: {type(item).__name__}")


def tool_call_response(name: str, arguments: dict[str, Any], *, call_id: str = "call_1",
                       content: str = "", input_tokens: int = 10,
                       output_tokens: int = 5) -> LLMResponse:
    """Convenience builder for scripted tests."""
    return LLMResponse(content=content,
                       tool_calls=(ToolCall(id=call_id, name=name, arguments=arguments),),
                       input_tokens=input_tokens, output_tokens=output_tokens,
                       finish_reason="tool_calls", model="scripted")


def text_response(content: str, *, input_tokens: int = 10, output_tokens: int = 5) -> LLMResponse:
    return LLMResponse(content=content, input_tokens=input_tokens,
                       output_tokens=output_tokens, finish_reason="stop", model="scripted")
