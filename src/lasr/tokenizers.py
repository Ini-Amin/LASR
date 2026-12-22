from __future__ import annotations

from collections.abc import Callable
from typing import Protocol


class Tokenizer(Protocol):
    name: str
    exact: bool

    def count(self, text: str) -> int: ...


class CharacterHeuristicTokenizer:
    """Fast fallback only. This estimate is not suitable for provider billing."""

    name = "char/4-approx"
    exact = False

    def count(self, text: str) -> int:
        return (len(text) + 3) // 4 if text else 0


class CallableTokenizer:
    """Adapter for an official provider SDK token-count function."""

    exact = True

    def __init__(self, name: str, counter: Callable[[str], int]):
        if not name:
            raise ValueError("tokenizer name is required")
        self.name = name
        self._counter = counter

    def count(self, text: str) -> int:
        value = int(self._counter(text))
        if value < 0:
            raise ValueError("token counter returned a negative count")
        return value


class TiktokenTokenizer:
    """OpenAI-compatible tokenizer backed by the optional tiktoken package."""

    exact = True

    def __init__(self, model_or_encoding: str):
        try:
            import tiktoken
        except ImportError as exc:
            raise RuntimeError("install LASR with the [tokenizers] extra to use tiktoken") from exc
        try:
            self._encoding = tiktoken.encoding_for_model(model_or_encoding)
        except KeyError:
            self._encoding = tiktoken.get_encoding(model_or_encoding)
        self.name = f"tiktoken:{self._encoding.name}"

    def count(self, text: str) -> int:
        # ``disallowed_special=()`` treats marker text such as
        # ``<|endoftext|>`` as ordinary tokens instead of raising.
        return len(self._encoding.encode(text, disallowed_special=()))


class HuggingFaceTokenizer:
    """Transformers tokenizer adapter; local_files_only defaults to True."""

    exact = True

    def __init__(self, model_name: str, *, local_files_only: bool = True):
        try:
            from transformers import AutoTokenizer
        except ImportError as exc:
            raise RuntimeError("install LASR with the [tokenizers] extra to use Transformers") from exc
        self._tokenizer = AutoTokenizer.from_pretrained(model_name, local_files_only=local_files_only)
        self.name = f"transformers:{model_name}"

    def count(self, text: str) -> int:
        return len(self._tokenizer.encode(text, add_special_tokens=False))


def resolve_tokenizer(spec: str | None = None, *, model: str = "") -> Tokenizer:
    """Resolve a tokenizer specification without silently claiming exactness.

    ``None``/``char/4-approx`` keeps the historical heuristic. Explicit
    ``tiktoken:`` and ``transformers:`` specs fail loudly when unavailable.
    ``auto`` uses tiktoken when the package and encoding are available and
    otherwise falls back to the heuristic with a visible ``fallback_reason``.
    """
    value = str(spec or "").strip()
    if not value or value == "char/4-approx":
        return CharacterHeuristicTokenizer()
    if value == "auto":
        candidates = [candidate for candidate in (model, "cl100k_base") if candidate]
        reason = "tiktoken unavailable"
        for candidate in candidates:
            try:
                return TiktokenTokenizer(candidate)
            except Exception as exc:
                reason = f"{type(exc).__name__}: {exc}"
        tokenizer = CharacterHeuristicTokenizer()
        tokenizer.fallback_reason = reason  # type: ignore[attr-defined]
        return tokenizer
    if value.startswith("tiktoken:"):
        target = value.split(":", 1)[1].strip()
        if not target:
            raise ValueError("tiktoken tokenizer needs a model or encoding name")
        return TiktokenTokenizer(target)
    if value.startswith("transformers:"):
        target = value.split(":", 1)[1].strip()
        if not target:
            raise ValueError("transformers tokenizer needs a model name")
        return HuggingFaceTokenizer(target)
    raise ValueError(
        "unsupported tokenizer spec; use char/4-approx, auto, "
        "tiktoken:<model|encoding>, or transformers:<model>")


def tokenizer_info(tokenizer: Tokenizer) -> dict[str, object]:
    info: dict[str, object] = {
        "name": getattr(tokenizer, "name", "unknown"),
        "exact": bool(getattr(tokenizer, "exact", False)),
    }
    reason = getattr(tokenizer, "fallback_reason", "")
    if reason:
        info["fallback_reason"] = str(reason)
    return info
