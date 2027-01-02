"""Program-aware polite pacing, retry/backoff, and block circuit breaker.

The operator supplies program guidelines (policy JSON ``program`` section,
``http`` pacing keys, CLI flags, or environment variables). Every role sees
the same guidelines in its prompt, and every HTTP request passes through one
per-host pacer: adaptive token-bucket rate limit, optional concurrency cap,
minimum delay, Retry-After/backoff, optional bounded full jitter, optional
GET dedupe, and a block-aware circuit breaker that pauses a host and notifies
the operator instead of hammering it.

Defaults are dynamic: polite pacing, retries, and block pausing are on by
default, adapt down when a host blocks and recover after successes, and are
overridden by operator program guidelines. This is honest traffic
management, not stealth or fingerprint spoofing: the operator identification
header is still sent on every request.
"""
from __future__ import annotations

import email.utils
import hashlib
import json
import math
import os
import random
import threading
import time
from contextlib import contextmanager
from dataclasses import dataclass, field, replace
from datetime import timezone
from typing import Any, Callable, Iterator

DEFAULT_BLOCK_STATUSES = (403, 429, 503)
RETRYABLE_STATUSES = (429, 503)
MAX_RETRY_AFTER_SECONDS = 300.0
MAX_REQUEST_JITTER_MS = 2_000.0
DEDUPE_MAX_ENTRIES = 256
MIN_ADAPTIVE_RPS = 0.25
RECOVERY_SUCCESS_STREAK = 5


def resolve_request_jitter_ms(
        configured: Any = None, *, env: Any = None) -> float:
    """Resolve the optional maximum full-jitter value, with a safe limit."""
    raw = configured
    if raw is None:
        source = os.environ if env is None else env
        raw = source.get("LASR_REQUEST_JITTER_MS", "")
    if isinstance(raw, bool):
        raise ValueError("request_jitter_ms must be a finite number, not boolean")
    if raw is None or (isinstance(raw, str) and not raw.strip()):
        return 0.0
    try:
        value = float(raw)
    except (TypeError, ValueError) as exc:
        raise ValueError(
            f"request_jitter_ms must be a number from 0 to {MAX_REQUEST_JITTER_MS:g}"
        ) from exc
    if not math.isfinite(value) or not 0.0 <= value <= MAX_REQUEST_JITTER_MS:
        raise ValueError(
            f"request_jitter_ms must be a finite number from 0 to {MAX_REQUEST_JITTER_MS:g}")
    return value


def draw_request_jitter_s(
        configured: Any = None, *,
        uniform: Callable[[float, float], float] | None = None) -> float:
    """Draw one full-jitter delay in [0, configured_max]. Unit: seconds."""
    max_seconds = resolve_request_jitter_ms(configured) / 1000.0
    if max_seconds == 0:
        return 0.0
    sampler = random.uniform if uniform is None else uniform
    return sampler(0.0, max_seconds)


def _norm_host(host: str) -> str:
    return str(host or "").lower().rstrip(".")


def parse_retry_after(value: Any, *, now: float | None = None) -> float | None:
    """Parse Retry-After as seconds or an HTTP-date; return seconds or None."""
    if value is None:
        return None
    text = str(value).strip()
    if not text:
        return None
    try:
        seconds = float(text)
    except ValueError:
        try:
            parsed = email.utils.parsedate_to_datetime(text)
        except (TypeError, ValueError, IndexError):
            return None
        if parsed is None:
            return None
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        current = time.time() if now is None else float(now)
        return max(0.0, parsed.timestamp() - current)
    if not math.isfinite(seconds):
        return None
    if seconds < 0:
        return 0.0
    return seconds


def _as_bool(value: Any, default: bool) -> bool:
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        lowered = value.strip().lower()
        if lowered in {"1", "true", "yes", "on"}:
            return True
        if lowered in {"0", "false", "no", "off", ""}:
            return False
    return bool(value)


def _as_float(value: Any, default: float, *, minimum: float = 0.0) -> float:
    if value is None or value == "":
        return default
    try:
        number = float(value)
    except (TypeError, ValueError):
        return default
    if number != number or number in {float("inf"), float("-inf")}:
        return default
    return max(minimum, number)


def _as_int(value: Any, default: int, *, minimum: int = 0) -> int:
    if value is None or value == "":
        return default
    try:
        number = int(value)
    except (TypeError, ValueError):
        return default
    return max(minimum, number)


def _as_optional_bool(value: Any) -> bool | None:
    if value is None or value == "":
        return None
    return _as_bool(value, False)


def _parse_statuses(value: Any, default: tuple[int, ...]) -> tuple[int, ...]:
    if isinstance(value, str):
        value = [part.strip() for part in value.split(",") if part.strip()]
    statuses: list[int] = []
    if isinstance(value, (list, tuple, set)):
        for item in value:
            try:
                statuses.append(int(item))
            except (TypeError, ValueError):
                continue
    if not statuses:
        return tuple(default or DEFAULT_BLOCK_STATUSES)
    return tuple(statuses)


def request_fingerprint(method: str, url: str, body: Any = None,
                        identity: str = "",
                        headers: dict[str, Any] | None = None) -> str:
    """Stable hash for GET/HEAD dedupe (method, URL, body, identity, headers)."""
    payload = {
        "method": str(method or "GET").upper(),
        "url": str(url or ""),
        "body": "" if body is None else str(body),
        "identity": str(identity or ""),
        "headers": sorted((str(k).lower(), str(v))
                          for k, v in (headers or {}).items()),
    }
    return hashlib.sha256(
        json.dumps(payload, sort_keys=True).encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class ProgramGuidelines:
    """Operator-configured program rules and polite traffic settings."""

    name: str = ""
    scanner_allowed: bool | None = None
    automation_allowed: bool | None = None
    max_rps: float = 0.0
    burst: int = 1
    max_concurrency: int = 1
    min_delay_ms: float = 0.0
    max_retries: int = 0
    backoff_base_seconds: float = 1.0
    backoff_max_seconds: float = 30.0
    respect_retry_after: bool = True
    block_statuses: tuple[int, ...] = DEFAULT_BLOCK_STATUSES
    block_threshold: int = 3
    pause_on_block: bool = False
    pause_seconds: float = 30.0
    dedupe_window_seconds: float = 0.0
    guidelines: str = ""
    notes: str = ""

    @classmethod
    def disabled(cls) -> "ProgramGuidelines":
        return cls()

    @classmethod
    def default(cls) -> "ProgramGuidelines":
        """Dynamic default: polite pacing, retries, and block pausing on."""
        return cls(
            max_rps=10.0, burst=5, max_concurrency=1, max_retries=3,
            backoff_base_seconds=1.0, backoff_max_seconds=30.0,
            respect_retry_after=True, block_statuses=DEFAULT_BLOCK_STATUSES,
            block_threshold=3, pause_on_block=True, pause_seconds=30.0,
            dedupe_window_seconds=0.0)

    @classmethod
    def polite(cls) -> "ProgramGuidelines":
        """Strict low-and-slow preset for scanner/automation-sensitive programs."""
        return cls(
            max_rps=2.0, burst=2, max_concurrency=1, max_retries=3,
            backoff_base_seconds=1.0, backoff_max_seconds=30.0,
            respect_retry_after=True, block_statuses=DEFAULT_BLOCK_STATUSES,
            block_threshold=3, pause_on_block=True, pause_seconds=30.0,
            dedupe_window_seconds=0.0)

    @classmethod
    def from_hunt_config(cls, config: Any) -> "ProgramGuidelines":
        base = cls.default()
        overrides: dict[str, Any] = {}
        for field_name, attr in (("name", "program_name"),
                                 ("guidelines", "program_guidelines"),
                                 ("notes", "program_notes")):
            value = getattr(config, attr, None)
            if value is not None:
                overrides[field_name] = str(value or "")
        for field_name in ("scanner_allowed", "automation_allowed",
                           "respect_retry_after", "pause_on_block"):
            value = getattr(config, field_name, None)
            if value is not None:
                overrides[field_name] = bool(value)
        for field_name in ("max_rps", "min_delay_ms", "backoff_base_seconds",
                           "backoff_max_seconds", "pause_seconds",
                           "dedupe_window_seconds"):
            value = getattr(config, field_name, None)
            if value is not None:
                overrides[field_name] = _as_float(value, 0.0)
        for field_name in ("burst", "max_concurrency", "max_retries",
                           "block_threshold"):
            value = getattr(config, field_name, None)
            if value is not None:
                overrides[field_name] = _as_int(value, 1, minimum=0)
        statuses = getattr(config, "block_statuses", None)
        if statuses is not None:
            overrides["block_statuses"] = _parse_statuses(
                statuses, base.block_statuses)
        return replace(base, **overrides)

    @classmethod
    def from_config(cls, config: dict[str, Any] | None,
                    *, defaults: "ProgramGuidelines | None" = None) -> "ProgramGuidelines":
        base = defaults or cls.disabled()
        cfg = dict(config or {})
        program = dict(cfg.get("program") or {})
        http = dict(cfg.get("http") or {})

        def pick(key: str, default: Any) -> Any:
            if key in program:
                return program.get(key)
            if key in http:
                return http.get(key)
            return default

        return cls(
            name=str(pick("name", base.name) or ""),
            scanner_allowed=_as_optional_bool(
                pick("scanner_allowed", base.scanner_allowed)),
            automation_allowed=_as_optional_bool(
                pick("automation_allowed", base.automation_allowed)),
            max_rps=_as_float(pick("max_rps", base.max_rps), base.max_rps),
            burst=_as_int(pick("burst", base.burst), base.burst, minimum=1),
            max_concurrency=_as_int(
                pick("max_concurrency", base.max_concurrency),
                base.max_concurrency, minimum=1),
            min_delay_ms=_as_float(
                pick("min_delay_ms", base.min_delay_ms), base.min_delay_ms),
            max_retries=_as_int(
                pick("max_retries", base.max_retries), base.max_retries),
            backoff_base_seconds=_as_float(
                pick("backoff_base_seconds", base.backoff_base_seconds),
                base.backoff_base_seconds),
            backoff_max_seconds=_as_float(
                pick("backoff_max_seconds", base.backoff_max_seconds),
                base.backoff_max_seconds),
            respect_retry_after=_as_bool(
                pick("respect_retry_after", base.respect_retry_after),
                base.respect_retry_after),
            block_statuses=_parse_statuses(
                pick("block_statuses", base.block_statuses),
                base.block_statuses),
            block_threshold=_as_int(
                pick("block_threshold", base.block_threshold),
                base.block_threshold),
            pause_on_block=_as_bool(
                pick("pause_on_block", base.pause_on_block),
                base.pause_on_block),
            pause_seconds=_as_float(
                pick("pause_seconds", base.pause_seconds), base.pause_seconds),
            dedupe_window_seconds=_as_float(
                pick("dedupe_window_seconds", base.dedupe_window_seconds),
                base.dedupe_window_seconds),
            guidelines=str(pick("guidelines", base.guidelines) or ""),
            notes=str(pick("notes", base.notes) or ""))

    def effective(self) -> "ProgramGuidelines":
        """Apply program-rule adjustments (e.g. scanner/automation disallowed)."""
        if self.scanner_allowed is False or self.automation_allowed is False:
            max_rps = self.max_rps if self.max_rps > 0 else 1.0
            max_rps = min(max_rps, 1.0)
            return replace(
                self, max_rps=max_rps, burst=1, max_concurrency=1,
                max_retries=max(self.max_retries, 2),
                respect_retry_after=True, pause_on_block=True,
                block_threshold=(self.block_threshold
                                 if self.block_threshold > 0 else 3))
        return self

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "scanner_allowed": self.scanner_allowed,
            "automation_allowed": self.automation_allowed,
            "max_rps": self.max_rps,
            "burst": self.burst,
            "max_concurrency": self.max_concurrency,
            "min_delay_ms": self.min_delay_ms,
            "max_retries": self.max_retries,
            "backoff_base_seconds": self.backoff_base_seconds,
            "backoff_max_seconds": self.backoff_max_seconds,
            "respect_retry_after": self.respect_retry_after,
            "block_statuses": list(self.block_statuses),
            "block_threshold": self.block_threshold,
            "pause_on_block": self.pause_on_block,
            "pause_seconds": self.pause_seconds,
            "dedupe_window_seconds": self.dedupe_window_seconds,
            "guidelines": self.guidelines,
            "notes": self.notes,
        }

    def prompt_block(self) -> str:
        scanner = ("unknown" if self.scanner_allowed is None
                   else ("allowed" if self.scanner_allowed else "disallowed"))
        automation = ("unknown" if self.automation_allowed is None
                      else ("allowed" if self.automation_allowed else "disallowed"))
        rate = (f"{self.max_rps:g}" if self.max_rps > 0 else "adaptive")
        statuses = "/".join(str(s) for s in self.block_statuses)
        lines = [
            "Program guidelines (operator-configured; follow them):",
            (f"- Program: {self.name or 'unspecified'}; scanner: {scanner}; "
             f"automation: {automation}"),
            (f"- Traffic: max_rps={rate}, burst={self.burst}, "
             f"concurrency={self.max_concurrency}, "
             f"min_delay_ms={self.min_delay_ms:g}, retries={self.max_retries}, "
             f"backoff={self.backoff_base_seconds:g}..{self.backoff_max_seconds:g}s, "
             f"respect_retry_after={'yes' if self.respect_retry_after else 'no'}, "
             f"pause_on_block={'yes' if self.pause_on_block else 'no'} after "
             f"{self.block_threshold} consecutive {statuses} for "
             f"{self.pause_seconds:g}s"),
            ("- Stay polite: dedupe endpoints/params, prefer a few high-value "
             "hypothesis-driven requests, honor Retry-After, back off on 429/503; "
             "on 403/429/503 or a WAF challenge slow down and pause; if a tool "
             "returns host_paused, do not retry that host immediately."),
        ]
        if self.scanner_allowed is False or self.automation_allowed is False:
            lines.append(
                "- Scanner/automation disallowed: use low-and-slow targeted "
                "manual-style requests, avoid broad enumeration and bursts.")
        if self.dedupe_window_seconds > 0:
            lines.append(
                f"- Identical GET/HEAD requests within "
                f"{self.dedupe_window_seconds:g}s are deduplicated.")
        if self.guidelines:
            lines.append(f"- Program rules: {self.guidelines}")
        if self.notes:
            lines.append(f"- Operator notes: {self.notes}")
        return "\n".join(lines)

def resolve_guidelines(config: Any = None, policy: Any = None) -> ProgramGuidelines:
    """Resolve dynamic defaults + CLI/config + operator policy guidelines."""
    base = (ProgramGuidelines.from_hunt_config(config) if config is not None
            else ProgramGuidelines.default())
    cfg = getattr(policy, "config", None) if policy is not None else None
    if cfg is None and isinstance(policy, dict):
        cfg = policy
    if cfg:
        base = ProgramGuidelines.from_config(cfg, defaults=base)
    return base.effective()


@dataclass
class _HostState:
    lock: threading.Lock = field(default_factory=threading.Lock)
    tokens: float = 1.0
    last_refill: float = 0.0
    last_request_at: float | None = None
    current_rps: float = 0.0
    success_streak: int = 0
    total_requests: int = 0
    retries: int = 0
    consecutive_blocks: int = 0
    paused_until: float = 0.0
    last_status: int | None = None
    last_retry_after: float | None = None
    block_signals: list[dict[str, Any]] = field(default_factory=list)
    semaphore: threading.BoundedSemaphore | None = None


class HostPacer:
    """Per-host adaptive token bucket, concurrency cap, retry delay, block pause."""

    def __init__(self, guidelines: ProgramGuidelines | None = None, *,
                 store: Any = None, run_id: str = "",
                 notify: Callable[[dict[str, Any]], Any] | None = None,
                 clock: Callable[[], float] = time.monotonic,
                 sleep: Callable[[float], None] = time.sleep):
        self.guidelines = (guidelines or ProgramGuidelines.default()).effective()
        self.store = store
        self.run_id = run_id
        self.notify = notify
        self._clock = clock
        self._sleep = sleep
        self._lock = threading.Lock()
        self._hosts: dict[str, _HostState] = {}
        self._dedupe: dict[tuple[str, str], tuple[float, dict[str, Any]]] = {}
        self.alerts: list[dict[str, Any]] = []

    def _state(self, host: str) -> _HostState:
        key = _norm_host(host)
        with self._lock:
            state = self._hosts.get(key)
            if state is None:
                state = _HostState(
                    tokens=float(max(1, self.guidelines.burst)),
                    last_refill=self._clock(),
                    current_rps=float(self.guidelines.max_rps))
                state.semaphore = threading.BoundedSemaphore(
                    max(1, self.guidelines.max_concurrency))
                self._hosts[key] = state
            return state

    def _event(self, event_type: str, payload: dict[str, Any]) -> None:
        if self.store is None:
            return
        try:
            self.store.append(event_type, {"run_id": self.run_id, **payload})
        except Exception:
            pass

    def sleep(self, seconds: float) -> None:
        if seconds > 0:
            self._sleep(float(seconds))

    def paused(self, host: str) -> dict[str, Any] | None:
        key = _norm_host(host)
        with self._lock:
            state = self._hosts.get(key)
        if state is None:
            return None
        with state.lock:
            now = self._clock()
            if state.paused_until > now:
                return {
                    "host": key,
                    "paused_until": state.paused_until,
                    "retry_after_seconds": round(state.paused_until - now, 3),
                    "consecutive_blocks": state.consecutive_blocks,
                    "last_status": state.last_status,
                    "current_rps": state.current_rps,
                }
            if state.paused_until:
                state.paused_until = 0.0
            return None

    def paused_hosts(self) -> list[dict[str, Any]]:
        with self._lock:
            keys = list(self._hosts)
        found: list[dict[str, Any]] = []
        for key in keys:
            info = self.paused(key)
            if info is not None:
                found.append(info)
        return found

    @contextmanager
    def slot(self, host: str) -> Iterator[None]:
        """Wait for pause, rate token, min delay, and a concurrency slot."""
        key = _norm_host(host)
        state = self._state(key)
        guidelines = self.guidelines
        semaphore = state.semaphore
        if semaphore is not None:
            semaphore.acquire()
        try:
            while True:
                with state.lock:
                    now = self._clock()
                    wait = 0.0
                    if state.paused_until > now:
                        wait = state.paused_until - now
                    # Refill the token bucket independently of the min-delay
                    # branch; the old elif chain disabled max_rps and adaptive
                    # WAF backoff whenever a min delay was configured.
                    if state.current_rps > 0:
                        capacity = float(max(1, guidelines.burst))
                        elapsed = max(0.0, now - state.last_refill)
                        state.tokens = min(
                            capacity,
                            state.tokens + elapsed * state.current_rps)
                        state.last_refill = now
                        if state.tokens < 1.0:
                            wait = max(wait, (1.0 - state.tokens)
                                       / state.current_rps)
                    if guidelines.min_delay_ms > 0 \
                            and state.last_request_at is not None:
                        wait = max(wait, (state.last_request_at
                                          + guidelines.min_delay_ms / 1000.0)
                                   - now)
                    if wait <= 0:
                        if state.current_rps > 0:
                            state.tokens = max(0.0, state.tokens - 1.0)
                        state.last_request_at = now
                        break
                self._sleep(wait)
            yield
        finally:
            if semaphore is not None:
                semaphore.release()

    def retry_delay(self, host: str, attempt: int,
                    retry_after: float | None = None) -> float:
        guidelines = self.guidelines
        if retry_after is not None and guidelines.respect_retry_after:
            return max(0.0, min(float(retry_after), MAX_RETRY_AFTER_SECONDS))
        delay = guidelines.backoff_base_seconds * (2 ** max(0, attempt - 1))
        return min(max(0.0, delay), max(0.0, guidelines.backoff_max_seconds))

    def record_retry(self, host: str, attempt: int, status: int,
                     delay: float, retry_after: float | None = None) -> None:
        key = _norm_host(host)
        state = self._state(key)
        with state.lock:
            state.retries += 1
        self._event("http.retry", {
            "host": key, "attempt": attempt, "status": status,
            "delay_seconds": round(float(delay), 3),
            "retry_after_seconds": (None if retry_after is None
                                    else round(float(retry_after), 3))})

    def observe(self, host: str, status: int | None,
                headers: dict[str, Any] | None = None,
                canary_signals: list[dict[str, Any]] | None = None,
                *, retry: bool = False,
                defer_retry_after: bool = False) -> dict[str, Any]:
        """Record one response; adapt rate and open the circuit on blocks.

        ``retry`` marks a retry of the same logical request: it does not count
        toward the consecutive-block threshold or halve the rate again.
        ``defer_retry_after`` leaves the Retry-After wait to the retry loop.
        """
        key = _norm_host(host)
        guidelines = self.guidelines
        lower_headers = {str(k).lower(): str(v)
                         for k, v in (headers or {}).items()}
        retry_after = parse_retry_after(lower_headers.get("retry-after"))
        signals = list(canary_signals or [])
        waf_signal = any(str(s.get("signal") or "")
                         in {"waf_blocking", "waf_or_rate_limit"}
                         for s in signals)
        blocked = (status in guidelines.block_statuses) or waf_signal
        alert: dict[str, Any] | None = None
        rate_event: dict[str, Any] | None = None
        paused_by_block = False
        state = self._state(key)
        with state.lock:
            now = self._clock()
            state.total_requests += 1
            state.last_status = status
            state.last_retry_after = retry_after
            if blocked:
                if not retry:
                    state.consecutive_blocks += 1
                    state.block_signals.append({
                        "status": status,
                        "signals": [str(s.get("signal") or "") for s in signals],
                        "at": now})
                    state.block_signals = state.block_signals[-10:]
                    if guidelines.max_rps > 0:
                        old_rps = state.current_rps
                        new_rps = max(MIN_ADAPTIVE_RPS,
                                      old_rps * 0.5 if old_rps > 0
                                      else MIN_ADAPTIVE_RPS)
                        if new_rps < old_rps:
                            state.current_rps = new_rps
                            rate_event = {
                                "host": key, "reason": "block",
                                "status": status, "old_rps": old_rps,
                                "new_rps": new_rps,
                                "consecutive_blocks": state.consecutive_blocks}
                state.success_streak = 0
                if (retry_after is not None and status in RETRYABLE_STATUSES
                        and guidelines.respect_retry_after
                        and not defer_retry_after):
                    state.paused_until = max(
                        state.paused_until,
                        now + min(retry_after, MAX_RETRY_AFTER_SECONDS))
                if (not retry and guidelines.pause_on_block
                        and guidelines.block_threshold > 0
                        and state.consecutive_blocks >= guidelines.block_threshold):
                    pause_until = max(state.paused_until,
                                      now + guidelines.pause_seconds)
                    if pause_until > state.paused_until:
                        state.paused_until = pause_until
                        paused_by_block = True
                        alert = {
                            "host": key, "reason": "block_threshold",
                            "status": status,
                            "consecutive_blocks": state.consecutive_blocks,
                            "threshold": guidelines.block_threshold,
                            "paused_until": pause_until,
                            "pause_seconds": guidelines.pause_seconds,
                            "current_rps": state.current_rps,
                            "signals": [str(s.get("signal") or "")
                                        for s in signals],
                        }
            else:
                state.consecutive_blocks = 0
                state.success_streak += 1
                if (guidelines.max_rps > 0
                        and state.current_rps < guidelines.max_rps
                        and state.success_streak >= RECOVERY_SUCCESS_STREAK):
                    old_rps = state.current_rps
                    new_rps = min(guidelines.max_rps,
                                  max(old_rps * 1.25, old_rps + 0.25))
                    if new_rps > old_rps:
                        state.current_rps = new_rps
                        rate_event = {
                            "host": key, "reason": "recovery",
                            "status": status, "old_rps": old_rps,
                            "new_rps": new_rps,
                            "success_streak": state.success_streak}
                    state.success_streak = 0
                if state.paused_until and state.paused_until <= now:
                    state.paused_until = 0.0
            info = {
                "host": key, "blocked": blocked,
                "consecutive_blocks": state.consecutive_blocks,
                "paused": state.paused_until > now,
                "paused_by_block": paused_by_block,
                "paused_until": state.paused_until,
                "retry_after_seconds": retry_after,
                "current_rps": state.current_rps,
            }
        if blocked and not retry:
            self._event("traffic.block", {
                "host": key, "status": status,
                "consecutive_blocks": info["consecutive_blocks"],
                "signals": [str(s.get("signal") or "") for s in signals],
                "retry_after_seconds": retry_after,
                "current_rps": info["current_rps"]})
        if rate_event is not None:
            self._event("traffic.rate_adjusted", rate_event)
        if alert is not None:
            self.alerts.append(alert)
            self._event("traffic.paused", alert)
            if self.notify is not None:
                try:
                    self.notify(dict(alert))
                except Exception:
                    pass
        return info

    def dedupe_lookup(self, host: str, key: str) -> dict[str, Any] | None:
        window = self.guidelines.dedupe_window_seconds
        if window <= 0:
            return None
        now = self._clock()
        host_key = _norm_host(host)
        with self._lock:
            self._prune_dedupe_locked(now)
            entry = self._dedupe.get((host_key, key))
            if entry is None:
                return None
            expires, result = entry
            if expires <= now:
                self._dedupe.pop((host_key, key), None)
                return None
            return dict(result)

    def dedupe_remember(self, host: str, key: str,
                        result: dict[str, Any]) -> None:
        window = self.guidelines.dedupe_window_seconds
        if window <= 0:
            return
        now = self._clock()
        host_key = _norm_host(host)
        with self._lock:
            self._prune_dedupe_locked(now)
            self._dedupe[(host_key, key)] = (now + window, dict(result))
            while len(self._dedupe) > DEDUPE_MAX_ENTRIES:
                oldest = min(self._dedupe,
                             key=lambda item: self._dedupe[item][0])
                self._dedupe.pop(oldest, None)

    def _prune_dedupe_locked(self, now: float) -> None:
        expired = [key for key, (expires, _result) in self._dedupe.items()
                   if expires <= now]
        for key in expired:
            self._dedupe.pop(key, None)

    def stats(self) -> dict[str, Any]:
        with self._lock:
            keys = list(self._hosts)
            alerts = [dict(alert) for alert in self.alerts]
        hosts: dict[str, Any] = {}
        for key in sorted(keys):
            state = self._hosts[key]
            with state.lock:
                now = self._clock()
                hosts[key] = {
                    "total_requests": state.total_requests,
                    "retries": state.retries,
                    "consecutive_blocks": state.consecutive_blocks,
                    "paused": state.paused_until > now,
                    "paused_until": state.paused_until,
                    "last_status": state.last_status,
                    "last_retry_after": state.last_retry_after,
                    "current_rps": state.current_rps,
                    "success_streak": state.success_streak,
                }
        return {"guidelines": self.guidelines.to_dict(),
                "hosts": hosts, "alerts": alerts}
