from __future__ import annotations

import http.client
import os
import ssl
import threading
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Callable
from urllib.parse import urlsplit

from .authorization import ScopeEnforcer, ScopeViolation
from .store import EventStore


class KillSwitch:
    def __init__(self, path: str | Path):
        self.path = Path(path)

    @property
    def tripped(self) -> bool:
        return self.path.exists()

    def trip(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        os.close(fd)

    def check(self) -> None:
        if self.tripped:
            raise ScopeViolation("LASR local-lab kill switch is active")


class RateGovernor:
    def __init__(self, max_requests: int, requests_per_second: float,
                 clock: Callable[[], float] = time.monotonic,
                 sleeper: Callable[[float], None] = time.sleep):
        self.max_requests = max_requests
        self.interval = 1.0 / requests_per_second
        self.clock = clock
        self.sleeper = sleeper
        self._lock = threading.Lock()
        self._count = 0
        self._last = 0.0

    def acquire(self) -> int:
        with self._lock:
            if self._count >= self.max_requests:
                raise ScopeViolation("local-lab request budget exhausted")
            now = self.clock()
            wait = self.interval - (now - self._last) if self._count else 0.0
            if wait > 0:
                self.sleeper(wait)
            now = self.clock()
            self._last = now
            self._count += 1
            return self._count


@dataclass(frozen=True)
class LabResponse:
    request_id: str
    status: int
    headers: dict[str, str]
    body: bytes
    evidence_sha256: str
    truncated: bool


class LocalLabClient:
    """Single local-only egress gateway. GET/HEAD only; redirects are returned, never followed."""

    def __init__(self, policy: ScopeEnforcer, store: EventStore, run_dir: str | Path,
                 timeout_seconds: float = 5.0,
                 clock: Callable[[], float] = time.monotonic,
                 sleeper: Callable[[float], None] = time.sleep):
        self.policy = policy
        self.store = store
        self.timeout_seconds = timeout_seconds
        self.kill_switch = KillSwitch(Path(run_dir) / "KILL")
        ctx = policy.context
        self.governor = RateGovernor(ctx.max_requests, ctx.requests_per_second, clock, sleeper)

    def _blocked(self, request_id: str, url: str, method: str, reason: str) -> None:
        self.store.append("lab.request.blocked", {
            "request_id": request_id, "url": url, "method": method, "reason": reason,
            "engagement_id": self.policy.context.engagement_id,
        })

    def request(self, url: str, method: str = "GET") -> LabResponse:
        method = method.upper()
        request_id = str(uuid.uuid4())
        try:
            self.kill_switch.check()
            target = self.policy.authorize_url(url, method)
            sequence = self.governor.acquire()
            self.kill_switch.check()
        except ScopeViolation as exc:
            self._blocked(request_id, url, method, str(exc))
            raise

        started = time.monotonic()
        self.store.append("lab.request.started", {
            "request_id": request_id, "url": url, "method": method,
            "request_sequence": sequence, "engagement_id": self.policy.context.engagement_id,
            "authorization_reference": self.policy.context.authorization_reference,
        })
        connection: http.client.HTTPConnection
        if target.scheme == "https":
            connection = http.client.HTTPSConnection(
                target.host, target.port, timeout=self.timeout_seconds, context=ssl.create_default_context())
        else:
            connection = http.client.HTTPConnection(target.host, target.port, timeout=self.timeout_seconds)
        try:
            # No cookies, auth headers, request bodies, redirects, proxies, or arbitrary headers.
            connection.request(method, target.request_target, headers={
                "User-Agent": "LASR-LocalLab/0.1",
                "Accept": "*/*",
                "Connection": "close",
            })
            response = connection.getresponse()
            raw_body = b"" if method == "HEAD" else response.read(self.policy.context.max_response_bytes + 1)
            truncated = len(raw_body) > self.policy.context.max_response_bytes
            body = raw_body[:self.policy.context.max_response_bytes]
            content_type = response.getheader("Content-Type") or "application/octet-stream"
            evidence_sha = self.store.put_evidence(
                body, content_type,
                run_id=str(self.policy.context.engagement_id or ""),
                tool="lab", tool_call_id=request_id)
            headers = {}
            for name in ("Content-Type", "Content-Length", "Location"):
                value = response.getheader(name)
                if value is not None:
                    headers[name.lower()] = value
            duration_ms = round((time.monotonic() - started) * 1000, 3)
            self.store.append("lab.request.completed", {
                "request_id": request_id, "url": url, "method": method,
                "status": response.status, "headers": headers, "evidence_sha256": evidence_sha,
                "truncated": truncated, "duration_ms": duration_ms,
                "redirect_followed": False,
            })
            return LabResponse(request_id, response.status, headers, body, evidence_sha, truncated)
        except Exception as exc:
            self.store.append("lab.request.failed", {
                "request_id": request_id, "url": url, "method": method,
                "error_type": type(exc).__name__,
            })
            raise
        finally:
            connection.close()
