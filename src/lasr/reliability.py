"""Resource and reliability controls for hunt runs.

Covers USD pricing and usage accounting, disk budgets with cleanup,
provider concurrency limiting, a fallback circuit breaker, degradation
events, and the bounded settlement turn. All state lands in the event
store or the existing usage ledger; nothing here talks to the network.
"""
from __future__ import annotations

import json
import math
import os
import shutil
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Mapping

from .budget import BudgetExceeded
from .llm import LLMError
from .tokenizers import CharacterHeuristicTokenizer, Tokenizer

# Approximate list prices in USD per million tokens. They are defaults only:
# override with --prices-file or LASR_PRICES_FILE when a gateway has
# different pricing. Unknown models are recorded as unpriced (cost 0).
DEFAULT_PRICES: dict[str, dict[str, float]] = {
    "gpt-4o": {"input_per_million": 2.5, "output_per_million": 10.0,
               "cached_input_per_million": 1.25},
    "gpt-4o-mini": {"input_per_million": 0.15, "output_per_million": 0.6,
                    "cached_input_per_million": 0.075},
    "gpt-4.1": {"input_per_million": 2.0, "output_per_million": 8.0,
                "cached_input_per_million": 0.5},
    "gpt-4.1-mini": {"input_per_million": 0.4, "output_per_million": 1.6,
                     "cached_input_per_million": 0.1},
    "gpt-4.1-nano": {"input_per_million": 0.1, "output_per_million": 0.4,
                     "cached_input_per_million": 0.025},
    "o3-mini": {"input_per_million": 1.1, "output_per_million": 4.4,
                "cached_input_per_million": 0.55},
    "o4-mini": {"input_per_million": 1.1, "output_per_million": 4.4,
                "cached_input_per_million": 0.275},
    "claude-3-5-sonnet": {"input_per_million": 3.0, "output_per_million": 15.0,
                          "cached_input_per_million": 0.3},
    "claude-sonnet-4": {"input_per_million": 3.0, "output_per_million": 15.0,
                        "cached_input_per_million": 0.3},
    # Gateway / OpenRouter style aliases used by operator deployments.
    "at/deepseek-v4.1-flash": {"input_per_million": 0.27,
                               "output_per_million": 1.10,
                               "cached_input_per_million": 0.07},
    "deepseek-v4.1-flash": {"input_per_million": 0.27,
                            "output_per_million": 1.10,
                            "cached_input_per_million": 0.07},
    "deepseek": {"input_per_million": 0.27, "output_per_million": 1.10,
                 "cached_input_per_million": 0.07},
}


def _finite_non_negative(value: Any, name: str) -> float:
    try:
        number = float(value)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{name} must be a number") from exc
    if not math.isfinite(number) or number < 0:
        raise ValueError(f"{name} must be finite and non-negative")
    return number


@dataclass(frozen=True)
class ModelPrice:
    input_per_million: float
    output_per_million: float
    cached_input_per_million: float | None = None

    def cost_usd(self, input_tokens: int, output_tokens: int,
                 cached_input_tokens: int = 0) -> float:
        input_tokens = max(0, int(input_tokens))
        output_tokens = max(0, int(output_tokens))
        cached = min(max(0, int(cached_input_tokens)), input_tokens)
        uncached = input_tokens - cached
        cached_rate = (self.cached_input_per_million
                       if self.cached_input_per_million is not None
                       else self.input_per_million)
        return (uncached * self.input_per_million
                + cached * cached_rate
                + output_tokens * self.output_per_million) / 1_000_000.0


def _price_from_mapping(raw: Any, name: str) -> ModelPrice:
    if not isinstance(raw, Mapping):
        raise ValueError(f"price for {name!r} must be an object")
    input_rate = raw.get("input_per_million", raw.get("input"))
    output_rate = raw.get("output_per_million", raw.get("output"))
    cached_rate = raw.get("cached_input_per_million", raw.get("cached_input"))
    if input_rate is None or output_rate is None:
        raise ValueError(
            f"price for {name!r} requires input_per_million and output_per_million")
    return ModelPrice(
        input_per_million=_finite_non_negative(input_rate, f"{name}.input_per_million"),
        output_per_million=_finite_non_negative(output_rate, f"{name}.output_per_million"),
        cached_input_per_million=(None if cached_rate is None
                                  else _finite_non_negative(
                                      cached_rate, f"{name}.cached_input_per_million")))


class PriceTable:
    """Model to USD price lookup with exact, longest-prefix, and default match."""

    def __init__(self, models: Mapping[str, ModelPrice] | None = None,
                 default: ModelPrice | None = None, *, source: str = "builtin"):
        self.models = dict(DEFAULT_PRICES_MAPPING if models is None else models)
        self.default = default
        self.source = source

    @classmethod
    def load(cls, path: str | Path | None = None,
             env: Mapping[str, str] | None = None) -> "PriceTable":
        env = os.environ if env is None else env
        chosen = path or env.get("LASR_PRICES_FILE")
        if chosen:
            return cls.from_file(chosen)
        return cls()

    @classmethod
    def from_file(cls, path: str | Path) -> "PriceTable":
        try:
            data = json.loads(Path(path).read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise ValueError(f"prices file {path} is unreadable: {exc}") from exc
        return cls.from_mapping(data, source=str(path))

    @classmethod
    def from_mapping(cls, data: Any, *, source: str = "mapping") -> "PriceTable":
        if not isinstance(data, Mapping):
            raise ValueError("prices must be a JSON object")
        raw_models = data.get("models")
        if isinstance(raw_models, Mapping):
            models_raw = raw_models
            default_raw = data.get("default")
        else:
            models_raw = {key: value for key, value in data.items()
                          if key != "default"}
            default_raw = data.get("default")
        models: dict[str, ModelPrice] = {}
        for name, raw in models_raw.items():
            models[str(name)] = _price_from_mapping(raw, str(name))
        default = (_price_from_mapping(default_raw, "default")
                   if default_raw is not None else None)
        return cls(models, default, source=source)

    def price_for(self, model: str) -> tuple[ModelPrice | None, bool]:
        name = str(model or "").strip()
        if not name:
            return None, False
        if name in self.models:
            return self.models[name], True
        prefixes = [key for key in self.models if name.startswith(key)]
        if prefixes:
            return self.models[max(prefixes, key=len)], True
        if self.default is not None:
            return self.default, True
        return None, False

    def cost(self, model: str, input_tokens: int, output_tokens: int,
             cached_input_tokens: int = 0) -> tuple[float, bool]:
        price, priced = self.price_for(model)
        if price is None:
            return 0.0, False
        return price.cost_usd(input_tokens, output_tokens,
                              cached_input_tokens), priced


DEFAULT_PRICES_MAPPING: dict[str, ModelPrice] = {
    name: _price_from_mapping(raw, name) for name, raw in DEFAULT_PRICES.items()
}


def estimate_input_tokens(messages: Any, tools: Any = None, *,
                          tokenizer: Tokenizer | None = None) -> int:
    try:
        payload = json.dumps(messages, default=str)
    except (TypeError, ValueError):
        payload = str(messages)
    if tools:
        try:
            payload += json.dumps(tools, default=str)
        except (TypeError, ValueError):
            payload += str(tools)
    if tokenizer is not None:
        return max(1, int(tokenizer.count(payload)))
    return max(1, (len(payload) + 3) // 4)


class UsageTracker:
    """Reserve before a provider call, settle actual usage, release on failure.

    Reservations go through the existing BudgetLedger, so an objective USD
    budget is enforced before the call and a provider failure releases the
    reservation instead of leaking it.
    """

    def __init__(self, ledger: Any, run_id: str, prices: PriceTable, *,
                 max_cost_usd: float | None = None, store: Any = None,
                 estimated_output_tokens: int = 512,
                 lock: threading.Lock | None = None,
                 tokenizer: Tokenizer | None = None):
        if max_cost_usd is not None:
            max_cost_usd = _finite_non_negative(max_cost_usd, "max_cost_usd")
        self.ledger = ledger
        self.run_id = run_id
        self.prices = prices
        self.max_cost_usd = max_cost_usd
        self.store = store
        self.estimated_output_tokens = max(1, int(estimated_output_tokens))
        self.tokenizer = tokenizer or CharacterHeuristicTokenizer()
        self._lock = lock or threading.Lock()
        self.cost_usd = 0.0
        self.calls = 0
        self.budget_exceeded = False
        self.priced_calls = 0
        self.unpriced_calls = 0
        self.input_tokens = 0
        self.output_tokens = 0
        self.cached_input_tokens = 0
        self.by_role: dict[str, dict[str, Any]] = {}
        self.by_model: dict[str, dict[str, Any]] = {}
        self.budget_exceeded = False
        self.over_budget = False
        self._pending_estimates: dict[str, tuple[int, int]] = {}
        self.estimated_calls = 0
        self.provider_reported_calls = 0
        self.input_estimate_delta = 0
        self.input_estimate_abs_delta = 0
        self.output_estimate_delta = 0
        self.output_estimate_abs_delta = 0
        self.max_input_estimate_abs_delta = 0
        if max_cost_usd is not None:
            self.ledger.set_budget("objective", run_id, max_cost_usd=max_cost_usd)

    def begin(self, provider: Any, messages: Any, tools: Any = None) -> str:
        model = getattr(provider, "model", "") or "unknown"
        provider_name = getattr(provider, "name", "llm") or "llm"
        if self.max_cost_usd is not None:
            price, priced = self.prices.price_for(str(model))
            if price is None or not priced:
                self.budget_exceeded = True
                raise BudgetExceeded(
                    f"unpriced model {model!r} cannot be enforced under "
                    f"max_cost_usd={self.max_cost_usd}; configure a price "
                    f"entry via --prices-file or LASR_PRICES_FILE")
        est_input = estimate_input_tokens(messages, tools,
                                          tokenizer=self.tokenizer)
        est_cost, _priced = self.prices.cost(
            model, est_input, self.estimated_output_tokens)
        try:
            with self._lock:
                reservation_id = self.ledger.reserve(
                    self.run_id, provider_name,
                    estimated_cost_usd=est_cost,
                    estimated_input_tokens=est_input,
                    estimated_output_tokens=self.estimated_output_tokens)
                self._pending_estimates[reservation_id] = (
                    est_input, self.estimated_output_tokens)
                return reservation_id
        except BudgetExceeded:
            self.budget_exceeded = True
            raise

    def settle(self, reservation_id: str, *, provider: Any, response: Any,
               role: str = "", metadata: dict[str, Any] | None = None) -> dict[str, Any]:
        model = (getattr(response, "model", "")
                 or getattr(provider, "model", "") or "unknown")
        cost, priced = self.prices.cost(
            model, response.input_tokens, response.output_tokens,
            response.cached_input_tokens)
        with self._lock:
            est_input, est_output = self._pending_estimates.pop(
                reservation_id, (0, 0))
        input_delta = int(response.input_tokens) - int(est_input)
        output_delta = int(response.output_tokens) - int(est_output)
        usage_estimated = bool(response.usage_estimated)
        meta = {"usage_estimated": usage_estimated,
                "role": role, "priced": priced,
                "tokenizer": self.tokenizer.name,
                "tokenizer_exact": bool(self.tokenizer.exact),
                "estimated_input_tokens": int(est_input),
                "estimated_output_tokens": int(est_output),
                "estimate_delta_input": input_delta,
                "estimate_delta_output": output_delta,
                "provider_usage_reported": not usage_estimated}
        if metadata:
            meta.update(metadata)
        with self._lock:
            try:
                row = self.ledger.settle(
                    reservation_id, model=model,
                    input_tokens=response.input_tokens,
                    output_tokens=response.output_tokens,
                    cached_input_tokens=response.cached_input_tokens,
                    cost_usd=cost, metadata=meta)
            except BudgetExceeded:
                # Actual usage was already committed by settle(); do not
                # release the reservation or erase the overrun.
                self.budget_exceeded = True
                raise
            except Exception:
                try:
                    self.ledger.release(reservation_id)
                except Exception:
                    pass
                raise
            self.calls += 1
            self.cost_usd += cost
            if priced:
                self.priced_calls += 1
            else:
                self.unpriced_calls += 1
            self.input_tokens += int(response.input_tokens)
            self.output_tokens += int(response.output_tokens)
            self.cached_input_tokens += int(response.cached_input_tokens)
            if usage_estimated:
                self.estimated_calls += 1
            else:
                self.provider_reported_calls += 1
            self.input_estimate_delta += input_delta
            self.input_estimate_abs_delta += abs(input_delta)
            self.output_estimate_delta += output_delta
            self.output_estimate_abs_delta += abs(output_delta)
            self.max_input_estimate_abs_delta = max(
                self.max_input_estimate_abs_delta, abs(input_delta))
            role_bucket = self.by_role.setdefault(
                role or "unknown", {"calls": 0, "cost_usd": 0.0,
                                    "input_tokens": 0, "output_tokens": 0})
            role_bucket["calls"] += 1
            role_bucket["cost_usd"] += cost
            role_bucket["input_tokens"] += int(response.input_tokens)
            role_bucket["output_tokens"] += int(response.output_tokens)
            model_bucket = self.by_model.setdefault(
                model, {"calls": 0, "cost_usd": 0.0, "priced": priced})
            model_bucket["calls"] += 1
            model_bucket["cost_usd"] += cost
            if self.max_cost_usd is not None \
                    and (not priced or self.cost_usd > self.max_cost_usd + 1e-12):
                self.over_budget = True
        return {"cost_usd": cost, "priced": priced, "model": model,
                "usage_row": row}

    def release(self, reservation_id: str, *, reason: str = "",
                error: str = "") -> bool:
        with self._lock:
            self._pending_estimates.pop(reservation_id, None)
            try:
                released = bool(self.ledger.release(reservation_id))
            except Exception:
                released = False
        if self.store is not None:
            try:
                self.store.append("usage.settlement", {
                    "run_id": self.run_id, "reservation_id": reservation_id,
                    "status": "released" if released else "release_failed",
                    "reason": reason, "error": str(error)[:500]})
            except Exception:
                pass
        return released

    def summary(self) -> dict[str, Any]:
        return {
            "cost_usd": round(self.cost_usd, 6),
            "max_cost_usd": self.max_cost_usd,
            "calls": self.calls,
            "priced_calls": self.priced_calls,
            "unpriced_calls": self.unpriced_calls,
            "input_tokens": self.input_tokens,
            "output_tokens": self.output_tokens,
            "cached_input_tokens": self.cached_input_tokens,
            "by_role": {role: {**bucket,
                               "cost_usd": round(bucket["cost_usd"], 6)}
                        for role, bucket in self.by_role.items()},
            "by_model": {model: {**bucket,
                                 "cost_usd": round(bucket["cost_usd"], 6)}
                         for model, bucket in self.by_model.items()},
            "prices_source": self.prices.source,
            "budget_exceeded": self.budget_exceeded,
            "over_budget": self.over_budget,
            "token_accounting": self.token_accounting(),
        }

    def token_accounting(self) -> dict[str, Any]:
        """Honest status of token counting: char/4 heuristic vs provider usage."""
        if self.calls == 0:
            status = "no_calls"
        elif self.estimated_calls == 0:
            status = "provider_reported"
        elif self.provider_reported_calls == 0:
            status = "estimated"
        else:
            status = "mixed_estimated"
        return {
            "default_tokenizer": self.tokenizer.name,
            "exact": bool(self.tokenizer.exact),
            "status": status,
            "calls": self.calls,
            "estimated_calls": self.estimated_calls,
            "provider_reported_calls": self.provider_reported_calls,
            "estimated_share": (round(self.estimated_calls / self.calls, 4)
                                if self.calls else 0.0),
            "input_estimate_delta": self.input_estimate_delta,
            "input_estimate_abs_delta": self.input_estimate_abs_delta,
            "output_estimate_delta": self.output_estimate_delta,
            "output_estimate_abs_delta": self.output_estimate_abs_delta,
            "max_input_estimate_abs_delta": self.max_input_estimate_abs_delta,
        }


class UsageTrackingProvider:
    """Provider wrapper that reserves, settles, and releases ledger usage."""

    def __init__(self, provider: Any, tracker: UsageTracker, *, role: str = ""):
        self._provider = provider
        self.tracker = tracker
        self.role = role
        # One wrapper instance is shared by every worker thread, so the
        # settlement must be per-thread: a plain attribute would let one
        # worker read another worker's numbers.
        self._settlement = threading.local()

    @property
    def last_settlement(self) -> dict[str, Any] | None:
        return getattr(self._settlement, "value", None)

    @last_settlement.setter
    def last_settlement(self, value: dict[str, Any] | None) -> None:
        self._settlement.value = value

    @property
    def model(self) -> str:
        return getattr(self._provider, "model", "")

    @property
    def name(self) -> str:
        return getattr(self._provider, "name", "llm")

    def chat(self, messages: Any, tools: Any = None) -> Any:
        reservation = self.tracker.begin(self._provider, messages, tools)
        try:
            response = self._provider.chat(messages, tools)
        except Exception as exc:
            self.tracker.release(reservation, reason="provider_error",
                                 error=f"{type(exc).__name__}: {exc}")
            raise
        self.last_settlement = self.tracker.settle(
            reservation, provider=self._provider, response=response,
            role=self.role)
        return response

    def __getattr__(self, name: str) -> Any:
        return getattr(self._provider, name)


@dataclass
class DiskStatus:
    workspace_bytes: int = 0
    spill_bytes: int = 0
    spill_files: int = 0
    db_bytes: int = 0
    evidence_bytes: int = 0
    free_bytes: int | None = None
    max_workspace_bytes: int | None = None
    max_db_bytes: int | None = None
    over_budget: bool = False
    degraded: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "workspace_bytes": self.workspace_bytes,
            "spill_bytes": self.spill_bytes,
            "spill_files": self.spill_files,
            "db_bytes": self.db_bytes,
            "evidence_bytes": self.evidence_bytes,
            "free_bytes": self.free_bytes,
            "max_workspace_bytes": self.max_workspace_bytes,
            "max_db_bytes": self.max_db_bytes,
            "over_budget": self.over_budget,
            "degraded": self.degraded,
        }


class DiskBudget:
    """Workspace and database disk budget with safe spill cleanup.

    Cleanup only removes leftover spill temp files, oldest spill files beyond
    retention, and stale ``*.tmp`` files. It never deletes the database or
    evidence blobs.
    """

    def __init__(self, workspace: str | Path, *, db_path: str | Path | None = None,
                 max_workspace_bytes: int | None = None,
                 max_db_bytes: int | None = None,
                 max_spill_files: int = 200,
                 max_spill_bytes: int | None = None,
                 min_free_bytes: int = 0,
                 stale_tmp_seconds: float = 300.0,
                 store: Any = None):
        self.workspace = Path(workspace)
        self.db_path = Path(db_path) if db_path is not None else None
        self.max_workspace_bytes = (None if max_workspace_bytes in (None, 0)
                                    else int(max_workspace_bytes))
        self.max_db_bytes = (None if max_db_bytes in (None, 0)
                             else int(max_db_bytes))
        self.max_spill_files = max(0, int(max_spill_files))
        self.max_spill_bytes = max_spill_bytes
        self.min_free_bytes = max(0, int(min_free_bytes))
        self.stale_tmp_seconds = max(0.0, float(stale_tmp_seconds))
        self.store = store
        self._lock = threading.Lock()

    def _dir_bytes(self, path: Path) -> tuple[int, int]:
        total = 0
        files = 0
        if not path.exists():
            return 0, 0
        for item in path.rglob("*"):
            try:
                if item.is_file():
                    total += item.stat().st_size
                    files += 1
            except OSError:
                continue
        return total, files

    def _db_bytes(self) -> int:
        if self.db_path is None:
            return 0
        total = 0
        for suffix in ("", "-wal", "-shm"):
            candidate = Path(str(self.db_path) + suffix)
            try:
                if candidate.is_file():
                    total += candidate.stat().st_size
            except OSError:
                continue
        return total

    def _evidence_bytes(self) -> int:
        if self.store is None:
            return 0
        try:
            lock = getattr(self.store, "_lock", None)
            if lock is not None:
                with lock:
                    row = self.store._db.execute(
                        "SELECT COALESCE(SUM(byte_length),0) AS n "
                        "FROM evidence_blobs").fetchone()
            else:
                row = self.store._db.execute(
                    "SELECT COALESCE(SUM(byte_length),0) AS n "
                    "FROM evidence_blobs").fetchone()
            return int(row["n"]) if row else 0
        except Exception:
            return 0

    def cleanup(self) -> dict[str, int]:
        """Remove stale temp and excess spill files; return files/bytes removed."""
        removed_files = 0
        removed_bytes = 0
        now = time.time()
        with self._lock:
            spill = self.workspace / "spill"
            if spill.is_dir():
                entries: list[Path] = []
                for item in spill.iterdir():
                    try:
                        if not item.is_file():
                            continue
                        if item.name.startswith(".spill-"):
                            # Another worker may still be streaming into this
                            # spill file; leave it for a later pass once it has
                            # been abandoned for longer than the stale window.
                            if now - item.stat().st_mtime < self.stale_tmp_seconds:
                                continue
                            removed_bytes += item.stat().st_size
                            item.unlink()
                            removed_files += 1
                        else:
                            entries.append(item)
                    except OSError:
                        continue
                entries.sort(key=lambda p: p.stat().st_mtime)
                total = sum(p.stat().st_size for p in entries)
                while entries and (
                        (self.max_spill_files and len(entries) > self.max_spill_files)
                        or (self.max_spill_bytes is not None
                            and total > self.max_spill_bytes)):
                    oldest = entries.pop(0)
                    try:
                        size = oldest.stat().st_size
                        oldest.unlink()
                        total -= size
                        removed_bytes += size
                        removed_files += 1
                    except OSError:
                        continue
            if self.workspace.is_dir():
                for item in self.workspace.glob("*.tmp"):
                    try:
                        if item.is_file() and now - item.stat().st_mtime >= self.stale_tmp_seconds:
                            removed_bytes += item.stat().st_size
                            item.unlink()
                            removed_files += 1
                    except OSError:
                        continue
        return {"files": removed_files, "bytes": removed_bytes}

    def status(self) -> DiskStatus:
        workspace_bytes, _ = self._dir_bytes(self.workspace)
        spill_bytes, spill_files = self._dir_bytes(self.workspace / "spill")
        db_bytes = self._db_bytes()
        free_bytes = None
        try:
            free_bytes = shutil.disk_usage(self.workspace if self.workspace.exists()
                                           else self.workspace.parent).free
        except OSError:
            free_bytes = None
        over = False
        if self.max_workspace_bytes is not None \
                and workspace_bytes > self.max_workspace_bytes:
            over = True
        if self.max_db_bytes is not None and db_bytes > self.max_db_bytes:
            over = True
        degraded = over or (free_bytes is not None
                            and free_bytes < self.min_free_bytes)
        return DiskStatus(
            workspace_bytes=workspace_bytes, spill_bytes=spill_bytes,
            spill_files=spill_files, db_bytes=db_bytes,
            evidence_bytes=self._evidence_bytes(), free_bytes=free_bytes,
            max_workspace_bytes=self.max_workspace_bytes,
            max_db_bytes=self.max_db_bytes, over_budget=over,
            degraded=degraded)

    def allow_spill(self, size: int) -> bool:
        if self.max_workspace_bytes is None and self.min_free_bytes <= 0:
            return True
        self.cleanup()
        workspace_bytes, _ = self._dir_bytes(self.workspace)
        if self.max_workspace_bytes is not None \
                and workspace_bytes + max(0, int(size)) > self.max_workspace_bytes:
            return False
        try:
            free = shutil.disk_usage(self.workspace if self.workspace.exists()
                                     else self.workspace.parent).free
        except OSError:
            free = None
        if free is not None and free - max(0, int(size)) < self.min_free_bytes:
            return False
        return True


class ConcurrencyLimitedProvider:
    """Bound concurrent provider calls across workers with a semaphore."""

    def __init__(self, provider: Any, max_concurrency: int):
        if max_concurrency < 1:
            raise ValueError("max_concurrency must be positive")
        self._provider = provider
        self.max_concurrency = int(max_concurrency)
        self._semaphore = threading.BoundedSemaphore(self.max_concurrency)
        self._lock = threading.Lock()
        self.active = 0
        self.max_active = 0
        self.call_count = 0
        self.wait_seconds = 0.0

    @property
    def model(self) -> str:
        return getattr(self._provider, "model", "")

    @property
    def name(self) -> str:
        return getattr(self._provider, "name", "llm")

    def chat(self, messages: Any, tools: Any = None) -> Any:
        started = time.monotonic()
        with self._semaphore:
            waited = time.monotonic() - started
            with self._lock:
                self.call_count += 1
                self.active += 1
                self.max_active = max(self.max_active, self.active)
                self.wait_seconds += waited
            try:
                return self._provider.chat(messages, tools)
            finally:
                with self._lock:
                    self.active -= 1

    def stats(self) -> dict[str, Any]:
        with self._lock:
            return {"max_concurrency": self.max_concurrency,
                    "calls": self.call_count, "active": self.active,
                    "max_active": self.max_active,
                    "wait_seconds": round(self.wait_seconds, 4)}

    def __getattr__(self, name: str) -> Any:
        return getattr(self._provider, name)


class RateLimitedProvider:
    """Pace provider call starts to a client-side requests-per-minute budget."""
    def __init__(self, provider: Any, max_rpm: float, *,
                 clock: Callable[[], float] = time.monotonic,
                 sleep: Callable[[float], None] = time.sleep):
        if max_rpm <= 0:
            raise ValueError("max_rpm must be positive")
        self._provider = provider
        self.max_rpm = float(max_rpm)
        self.min_interval = 60.0 / self.max_rpm
        self._clock = clock
        self._sleep = sleep
        self._lock = threading.Lock()
        self._next_at = 0.0
        self.call_count = 0
        self.wait_seconds = 0.0

    @property
    def model(self) -> str:
        return getattr(self._provider, "model", "")

    @property
    def name(self) -> str:
        return getattr(self._provider, "name", "llm")

    def chat(self, messages: Any, tools: Any = None) -> Any:
        with self._lock:
            now = self._clock()
            wait = max(0.0, self._next_at - now)
            self._next_at = max(now, self._next_at) + self.min_interval
            self.call_count += 1
            self.wait_seconds += wait
        if wait > 0:
            self._sleep(wait)
        return self._provider.chat(messages, tools)

    def stats(self) -> dict[str, Any]:
        with self._lock:
            return {"max_rpm": self.max_rpm,
                    "min_interval_seconds": round(self.min_interval, 4),
                    "calls": self.call_count,
                    "wait_seconds": round(self.wait_seconds, 4)}

    def __getattr__(self, name: str) -> Any:
        return getattr(self._provider, name)


class CircuitOpenError(LLMError):
    """Raised when the primary provider circuit is open and no fallback exists."""


class CircuitBreaker:
    """Consecutive-failure circuit breaker with cooldown and one half-open probe."""

    def __init__(self, *, failure_threshold: int = 3,
                 cooldown_seconds: float = 30.0,
                 clock: Callable[[], float] = time.monotonic):
        if failure_threshold < 1:
            raise ValueError("failure_threshold must be >= 1")
        if cooldown_seconds < 0:
            raise ValueError("cooldown_seconds must be >= 0")
        self.failure_threshold = int(failure_threshold)
        self.cooldown_seconds = float(cooldown_seconds)
        self._clock = clock
        self._lock = threading.Lock()
        self.state = "closed"
        self.failures = 0
        self.opened_at = 0.0
        self._probe_in_flight = False

    def allow(self) -> bool:
        with self._lock:
            if self.state == "closed":
                return True
            if self.state == "open":
                if self._clock() - self.opened_at >= self.cooldown_seconds:
                    self.state = "half_open"
                    self._probe_in_flight = True
                    return True
                return False
            if self._probe_in_flight:
                return False
            self._probe_in_flight = True
            return True

    def record_success(self) -> None:
        with self._lock:
            self.state = "closed"
            self.failures = 0
            self._probe_in_flight = False

    def record_failure(self) -> None:
        with self._lock:
            self.failures += 1
            self._probe_in_flight = False
            if self.state == "half_open" or self.failures >= self.failure_threshold:
                self.state = "open"
                self.opened_at = self._clock()

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            return {"state": self.state, "failures": self.failures,
                    "failure_threshold": self.failure_threshold,
                    "cooldown_seconds": self.cooldown_seconds,
                    "opened_at": self.opened_at}


class FallbackProvider:
    """Primary provider with circuit breaker and optional fallback provider."""

    def __init__(self, primary: Any, fallback: Any = None, *,
                 breaker: CircuitBreaker | None = None,
                 on_event: Callable[[str, dict[str, Any]], None] | None = None):
        self.primary = primary
        self.fallback = fallback
        self.breaker = breaker or CircuitBreaker()
        self.on_event = on_event
        self.primary_failures = 0
        self.fallback_calls = 0
        self.fallback_failures = 0
        self._lock = threading.Lock()

    @property
    def model(self) -> str:
        return getattr(self.primary, "model", "")

    @property
    def name(self) -> str:
        return getattr(self.primary, "name", "llm")

    def _emit(self, event: str, **payload: Any) -> None:
        if self.on_event is not None:
            try:
                self.on_event(event, payload)
            except Exception:
                pass

    def chat(self, messages: Any, tools: Any = None) -> Any:
        primary_error: Exception | None = None
        if self.breaker.allow():
            try:
                response = self.primary.chat(messages, tools)
            except Exception as exc:
                primary_error = exc
                with self._lock:
                    self.primary_failures += 1
                was_open = self.breaker.state == "open"
                self.breaker.record_failure()
                snapshot = self.breaker.snapshot()
                self._emit("provider.primary_failed",
                           error=f"{type(exc).__name__}: {exc}",
                           status=getattr(exc, "status", None),
                           breaker=snapshot)
                if snapshot["state"] == "open" and not was_open:
                    self._emit("provider.circuit_open", breaker=snapshot)
            else:
                was_half_open = self.breaker.state == "half_open"
                self.breaker.record_success()
                if was_half_open:
                    self._emit("provider.circuit_closed",
                               breaker=self.breaker.snapshot())
                return response
        else:
            primary_error = CircuitOpenError("provider circuit is open")

        if self.fallback is not None:
            try:
                response = self.fallback.chat(messages, tools)
            except Exception as exc:
                with self._lock:
                    self.fallback_failures += 1
                self._emit("provider.fallback_failed",
                           error=f"{type(exc).__name__}: {exc}",
                           status=getattr(exc, "status", None))
                raise
            with self._lock:
                self.fallback_calls += 1
            self._emit("provider.fallback_used",
                       primary_error=str(primary_error),
                       model=getattr(response, "model", ""))
            return response
        if primary_error is not None:
            raise primary_error
        raise CircuitOpenError("provider circuit is open")

    def stats(self) -> dict[str, Any]:
        with self._lock:
            return {"primary_failures": self.primary_failures,
                    "fallback_calls": self.fallback_calls,
                    "fallback_failures": self.fallback_failures,
                    "breaker": self.breaker.snapshot(),
                    "has_fallback": self.fallback is not None}

    def __getattr__(self, name: str) -> Any:
        return getattr(self.primary, name)


_RATE_LIMITERS: dict[tuple[int, float], "RateLimitedProvider"] = {}
_RATE_LIMITERS_LOCK = threading.Lock()
_RATE_LIMITER_CACHE_LIMIT = 128


def _provider_root(provider: Any) -> Any:
    """Follow provider wrappers down to the object that actually calls the API."""
    seen: set[int] = set()
    current = provider
    while id(current) not in seen:
        seen.add(id(current))
        inner = getattr(current, "_provider", None)
        if inner is None or inner is current:
            break
        current = inner
    return current


def _shared_rate_limiter(provider: Any, max_rpm: float) -> "RateLimitedProvider":
    """Reuse one limiter per provider so roles cannot multiply the RPM budget.

    ``wrap_provider`` is called once per role; without sharing, N roles each
    get their own token bucket and the gateway sees up to N times the budget.
    """
    root = _provider_root(provider)
    with _RATE_LIMITERS_LOCK:
        namespace = getattr(root, "__dict__", None)
        if isinstance(namespace, dict):
            cache = namespace.get("_lasr_rate_limiters")
            if not isinstance(cache, dict):
                cache = {}
                namespace["_lasr_rate_limiters"] = cache
            limiter = cache.get(max_rpm)
            if limiter is None:
                limiter = RateLimitedProvider(provider, max_rpm)
                cache[max_rpm] = limiter
            return limiter
        # Objects without a writable __dict__ fall back to a bounded registry.
        key = (id(root), max_rpm)
        limiter = _RATE_LIMITERS.get(key)
        if limiter is None:
            limiter = RateLimitedProvider(provider, max_rpm)
            if len(_RATE_LIMITERS) >= _RATE_LIMITER_CACHE_LIMIT:
                _RATE_LIMITERS.clear()
            _RATE_LIMITERS[key] = limiter
        return limiter


def wrap_provider(provider: Any, *, max_concurrency: int = 0,
                  max_rpm: float = 0.0,
                  fallback: Any = None, breaker: CircuitBreaker | None = None,
                  on_event: Callable[[str, dict[str, Any]], None] | None = None,
                  enable_breaker: bool = False) -> Any:
    """Compose concurrency limiting and fallback circuit breaking around a provider."""
    if provider is None:
        return None
    wrapped = provider
    if max_concurrency and max_concurrency > 0:
        wrapped = ConcurrencyLimitedProvider(wrapped, max_concurrency)
    if max_rpm and max_rpm > 0:
        wrapped = _shared_rate_limiter(wrapped, max_rpm)
    if fallback is not None or enable_breaker:
        fb = fallback
        if fb is not None:
            if max_concurrency and max_concurrency > 0:
                fb = ConcurrencyLimitedProvider(fb, max_concurrency)
            if max_rpm and max_rpm > 0:
                fb = _shared_rate_limiter(fb, max_rpm)
        wrapped = FallbackProvider(wrapped, fb, breaker=breaker, on_event=on_event)
    return wrapped


def provider_health(provider: Any) -> dict[str, Any]:
    """Collect concurrency, circuit, and fallback stats from provider wrappers."""
    health: dict[str, Any] = {}
    current = provider
    seen: set[int] = set()
    while current is not None and id(current) not in seen:
        seen.add(id(current))
        if isinstance(current, FallbackProvider):
            health.update(current.stats())
            current = current.primary
        elif isinstance(current, RateLimitedProvider):
            health["rate_limit"] = current.stats()
            current = current._provider
        elif isinstance(current, ConcurrencyLimitedProvider):
            health["concurrency"] = current.stats()
            current = current._provider
        elif isinstance(current, UsageTrackingProvider):
            current = current._provider
        else:
            health.setdefault("model", getattr(current, "model", ""))
            health.setdefault("provider", getattr(current, "name", ""))
            health.setdefault("profile", getattr(current, "profile_name", ""))
            break
    # Wrappers delegate unknown attributes, so profile_name stays visible.
    health.setdefault("profile", getattr(provider, "profile_name", ""))
    return health


class DegradationLog:
    """Records degradation decisions as events and in the run summary."""

    def __init__(self, store: Any, run_id: str):
        self.store = store
        self.run_id = run_id
        self.events: list[dict[str, Any]] = []
        self._lock = threading.Lock()

    def record(self, reason: str, action: str, detail: str = "",
               **extra: Any) -> dict[str, Any]:
        payload = {"run_id": self.run_id, "reason": reason,
                   "action": action, "detail": str(detail)[:1000], **extra}
        with self._lock:
            self.events.append(payload)
        try:
            self.store.append("hunt.degraded", payload)
        except Exception:
            pass
        return payload

    def summary(self) -> dict[str, Any]:
        with self._lock:
            events = list(self.events)
        return {"degraded": bool(events), "events": events}


def settlement_messages(*, goal: str, target: str | None, status: str,
                        snapshot: str, error: str = "") -> list[dict[str, str]]:
    """Prompt for the bounded final settlement turn after an unclean stop."""
    system = (
        "You are settling a LASR security hunt that stopped with status "
        f"{status}. Write a concise final summary for the operator: what was "
        "tested, what is confirmed with evidence, what is held, and what "
        "remains untested. Do not invent evidence or claim unverified "
        "findings as confirmed. Reply with text only.")
    user = (f"Goal: {goal}\nTarget: {target or '(see scope)'}\n"
            f"Status: {status}\n")
    if error:
        user += f"Error: {error[:500]}\n"
    user += f"Shared state:\n{snapshot[:12000]}"
    return [{"role": "system", "content": system},
            {"role": "user", "content": user}]


def settlement_record(*, attempted: bool, status: str, reason: str = "",
                      model: str = "", content: str = "", error: str = "",
                      llm_calls: int = 0) -> dict[str, Any]:
    return {"attempted": attempted, "status": status, "reason": reason,
            "model": model, "content": content[:4000], "error": error[:1000],
            "llm_calls": int(llm_calls)}
