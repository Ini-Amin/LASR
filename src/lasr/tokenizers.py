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
        return len(self._encoding.encode(text))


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
