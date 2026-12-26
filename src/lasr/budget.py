from __future__ import annotations

import json
import math
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

from .store import EventStore, IdempotencyConflict, _canonical, _utc_now


class BudgetExceeded(RuntimeError):
    pass


class ReservationError(ValueError):
    pass


class BudgetLedger:
    """Event-backed token/cost ledger; metadata is preserved verbatim until explicit finalization."""

    def __init__(self, store: EventStore):
        self.store = store

    @staticmethod
    def _validate_usage(input_tokens: int, output_tokens: int, cached_input_tokens: int, cost_usd: float) -> None:
        if min(input_tokens, output_tokens, cached_input_tokens) < 0:
            raise ValueError("token counts cannot be negative")
        if cached_input_tokens > input_tokens:
            raise ValueError("cached_input_tokens cannot exceed input_tokens")
        if not math.isfinite(cost_usd) or cost_usd < 0:
            raise ValueError("cost_usd must be finite and non-negative")

    def _set_budget_impl(self, scope_type: str, scope_id: str, *, max_cost_usd: float | None = None,
                   max_input_tokens: int | None = None, max_output_tokens: int | None = None) -> None:
        if scope_type not in {"objective", "provider"} or not scope_id:
            raise ValueError("budget scope must be objective/provider with a non-empty ID")
        if max_cost_usd is not None and (not math.isfinite(max_cost_usd) or max_cost_usd < 0):
            raise ValueError("max_cost_usd must be finite and non-negative")
        if any(x is not None and x < 0 for x in (max_input_tokens, max_output_tokens)):
            raise ValueError("token budgets cannot be negative")
        if all(x is None for x in (max_cost_usd, max_input_tokens, max_output_tokens)):
            raise ValueError("at least one budget limit is required")
        with self.store._db:
            self.store._db.execute(
                "INSERT INTO usage_budgets(scope_type,scope_id,max_cost_usd,max_input_tokens,max_output_tokens) "
                "VALUES(?,?,?,?,?) ON CONFLICT(scope_type,scope_id) DO UPDATE SET "
                "max_cost_usd=excluded.max_cost_usd,max_input_tokens=excluded.max_input_tokens,"
                "max_output_tokens=excluded.max_output_tokens",
                (scope_type, scope_id, max_cost_usd, max_input_tokens, max_output_tokens))

    def _project_usage_locked(self) -> int:
        row = self.store._db.execute(
            "SELECT last_seq FROM projection_offsets WHERE projection_name='usage-ledger'").fetchone()
        cursor = int(row["last_seq"]) if row else 0
        applied = 0
        all_rows = self.store._db.execute("SELECT * FROM events WHERE seq>? ORDER BY seq", (cursor,)).fetchall()
        for event in all_rows:
            if event["event_type"] == "usage.recorded":
                payload = self.store.decode_event_row(event)
                self.store._db.execute(
                    "INSERT OR IGNORE INTO usage_ledger(event_id,objective_id,provider,model,input_tokens,output_tokens,cached_input_tokens,cost_usd,created_at,metadata_json) "
                    "VALUES(?,?,?,?,?,?,?,?,?,?)",
                    (event["event_id"], payload["objective_id"], payload["provider"], payload["model"],
                     payload["input_tokens"], payload["output_tokens"], payload["cached_input_tokens"],
                     payload["cost_usd"], event["created_at"], _canonical(payload.get("metadata", {}))))
                applied += 1
            cursor = int(event["seq"])
        if all_rows:
            self.store._db.execute(
                "INSERT INTO projection_offsets(projection_name,last_seq) VALUES('usage-ledger',?) "
                "ON CONFLICT(projection_name) DO UPDATE SET last_seq=excluded.last_seq", (cursor,))
        return applied

    def _project_pending_impl(self) -> int:
        with self.store._db:
            return self._project_usage_locked()

    def _scope_totals(self, scope_type: str, scope_id: str) -> tuple[float, int, int]:
        column = "objective_id" if scope_type == "objective" else "provider"
        row = self.store._db.execute(
            f"SELECT COALESCE(SUM(cost_usd),0) AS cost, COALESCE(SUM(input_tokens),0) AS input_tokens, "
            f"COALESCE(SUM(output_tokens),0) AS output_tokens FROM usage_ledger WHERE {column}=?",
            (scope_id,)).fetchone()
        reserved = self.store._db.execute(
            f"SELECT COALESCE(SUM(estimated_cost_usd),0) AS cost, "
            f"COALESCE(SUM(estimated_input_tokens),0) AS input_tokens, "
            f"COALESCE(SUM(estimated_output_tokens),0) AS output_tokens FROM budget_reservations "
            f"WHERE status='reserved' AND expires_at>? AND {column}=?",
            (_utc_now(), scope_id)).fetchone()
        return (float(row["cost"]) + float(reserved["cost"]),
                int(row["input_tokens"]) + int(reserved["input_tokens"]),
                int(row["output_tokens"]) + int(reserved["output_tokens"]))

    def _reserve_impl(self, objective_id: str, provider: str, *, estimated_cost_usd: float,
                estimated_input_tokens: int, estimated_output_tokens: int,
                ttl_seconds: int = 3600, idempotency_key: str | None = None) -> str:
        if not objective_id or not provider:
            raise ValueError("objective_id and provider are required")
        self._validate_usage(estimated_input_tokens, estimated_output_tokens, 0, estimated_cost_usd)
        if ttl_seconds < 1:
            raise ValueError("ttl_seconds must be positive")
        reservation_id = str(uuid.uuid4())
        now = datetime.now(timezone.utc)
        expires = (now + timedelta(seconds=ttl_seconds)).isoformat()
        with self.store._lock:
            self.store._db.execute("BEGIN IMMEDIATE")
            try:
                self._project_usage_locked()
                if idempotency_key:
                    existing = self.store._db.execute(
                        "SELECT * FROM budget_reservations WHERE idempotency_key=?", (idempotency_key,)).fetchone()
                    if existing is not None:
                        same = (existing["objective_id"] == objective_id and existing["provider"] == provider
                                and float(existing["estimated_cost_usd"]) == float(estimated_cost_usd)
                                and int(existing["estimated_input_tokens"]) == estimated_input_tokens
                                and int(existing["estimated_output_tokens"]) == estimated_output_tokens)
                        if not same:
                            raise IdempotencyConflict("reservation idempotency key reused with different budget")
                        if existing["status"] in {"released", "expired"}:
                            raise ReservationError(f"reservation is already {existing['status']}")
                        if existing["status"] == "reserved" and existing["expires_at"] <= now.isoformat():
                            self.store._db.execute(
                                "UPDATE budget_reservations SET status='expired' WHERE reservation_id=?",
                                (existing["reservation_id"],))
                            self.store._db.commit()
                            raise ReservationError("reservation expired; create a new reservation key")
                        self.store._db.commit()
                        return existing["reservation_id"]
                for scope_type, scope_id in (("objective", objective_id), ("provider", provider)):
                    budget = self.store._db.execute(
                        "SELECT * FROM usage_budgets WHERE scope_type=? AND scope_id=?", (scope_type, scope_id)).fetchone()
                    if budget is None:
                        continue
                    cost, input_used, output_used = self._scope_totals(scope_type, scope_id)
                    if budget["max_cost_usd"] is not None and cost + estimated_cost_usd > budget["max_cost_usd"] + 1e-12:
                        raise BudgetExceeded(f"{scope_type} {scope_id} cost budget exceeded")
                    if budget["max_input_tokens"] is not None and input_used + estimated_input_tokens > budget["max_input_tokens"]:
                        raise BudgetExceeded(f"{scope_type} {scope_id} input-token budget exceeded")
                    if budget["max_output_tokens"] is not None and output_used + estimated_output_tokens > budget["max_output_tokens"]:
                        raise BudgetExceeded(f"{scope_type} {scope_id} output-token budget exceeded")
                self.store._db.execute(
                    "INSERT INTO budget_reservations(reservation_id,idempotency_key,objective_id,provider,estimated_cost_usd,"
                    "estimated_input_tokens,estimated_output_tokens,status,created_at,expires_at) VALUES(?,?,?,?,?,?,?,?,?,?)",
                    (reservation_id, idempotency_key, objective_id, provider, estimated_cost_usd,
                     estimated_input_tokens, estimated_output_tokens, "reserved", now.isoformat(), expires))
                self.store._db.commit()
            except Exception:
                self.store._db.rollback()
                raise
        return reservation_id

    def _settle_impl(self, reservation_id: str, *, model: str, input_tokens: int, output_tokens: int,
               cached_input_tokens: int = 0, cost_usd: float, metadata: dict[str, Any] | None = None) -> dict[str, Any]:
        self._validate_usage(input_tokens, output_tokens, cached_input_tokens, cost_usd)
        if not model:
            raise ValueError("model is required")
        if metadata is not None and not isinstance(metadata, dict):
            raise ValueError("usage metadata must be an object")
        self.store._assert_key_usable()
        self.store._db.execute("BEGIN IMMEDIATE")
        try:
            reservation = self.store._db.execute(
                "SELECT * FROM budget_reservations WHERE reservation_id=?", (reservation_id,)).fetchone()
            if reservation is None:
                raise ReservationError("unknown budget reservation")
            if reservation["status"] == "settled":
                row = self.store._db.execute(
                    "SELECT * FROM usage_ledger WHERE event_id=(SELECT event_id FROM events WHERE idempotency_key=?)",
                    (f"usage-reservation:{reservation_id}",)).fetchone()
                self.store._db.commit()
                return dict(row) if row else {}
            if reservation["status"] not in {"reserved", "expired"}:
                raise ReservationError(f"reservation is {reservation['status']}, not settleable")
            self._project_usage_locked()
            now = _utc_now()
            exceeded: list[str] = []
            for scope_type, scope_id in (("objective", reservation["objective_id"]),
                                         ("provider", reservation["provider"])):
                budget = self.store._db.execute(
                    "SELECT * FROM usage_budgets WHERE scope_type=? AND scope_id=?",
                    (scope_type, scope_id)).fetchone()
                if budget is None:
                    continue
                cost, input_used, output_used = self._scope_totals(scope_type, scope_id)
                # Only subtract the estimate if it was included in _scope_totals.
                if (reservation["status"] == "reserved"
                        and reservation["expires_at"] > now):
                    cost = max(0.0, cost - float(reservation["estimated_cost_usd"]))
                    input_used = max(0, input_used - int(reservation["estimated_input_tokens"]))
                    output_used = max(0, output_used - int(reservation["estimated_output_tokens"]))
                if budget["max_cost_usd"] is not None and cost + cost_usd > budget["max_cost_usd"] + 1e-12:
                    exceeded.append(f"{scope_type} {scope_id} cost budget exceeded")
                if budget["max_input_tokens"] is not None and input_used + input_tokens > budget["max_input_tokens"]:
                    exceeded.append(f"{scope_type} {scope_id} input-token budget exceeded")
                if budget["max_output_tokens"] is not None and output_used + output_tokens > budget["max_output_tokens"]:
                    exceeded.append(f"{scope_type} {scope_id} output-token budget exceeded")
            # The provider call already happened: always record its actual
            # usage before reporting the overrun, so spend cannot disappear.
            payload = {
                "objective_id": reservation["objective_id"],
                "provider": reservation["provider"],
                "model": model,
                "input_tokens": input_tokens,
                "output_tokens": output_tokens,
                "cached_input_tokens": cached_input_tokens,
                "cost_usd": float(cost_usd),
                "metadata": metadata or {},
                "reservation_id": reservation_id,
            }
            event = self.store._prepare_append_locked(
                "usage.recorded", payload,
                idempotency_key=f"usage-reservation:{reservation_id}")
            self._project_usage_locked()
            self.store._db.execute(
                "UPDATE budget_reservations SET status='settled' WHERE reservation_id=? AND status IN ('reserved','expired')",
                (reservation_id,))
            self.store._db.commit()
        except Exception:
            self.store._db.rollback()
            raise
        if exceeded:
            raise BudgetExceeded("; ".join(exceeded))
        row = self.store._db.execute(
            "SELECT * FROM usage_ledger WHERE event_id=?", (event.event_id,)).fetchone()
        return dict(row) if row else {}

    def _record_impl(self, objective_id: str, provider: str, model: str, *, input_tokens: int,
               output_tokens: int, cached_input_tokens: int = 0, cost_usd: float,
               metadata: dict[str, Any] | None = None, idempotency_key: str | None = None) -> dict[str, Any]:
        reservation_id = self.reserve(
            objective_id, provider, estimated_cost_usd=cost_usd,
            estimated_input_tokens=input_tokens, estimated_output_tokens=output_tokens,
            idempotency_key=idempotency_key)
        return self.settle(reservation_id, model=model, input_tokens=input_tokens,
                           output_tokens=output_tokens, cached_input_tokens=cached_input_tokens,
                           cost_usd=cost_usd, metadata=metadata)

    def _release_impl(self, reservation_id: str) -> bool:
        with self.store._db:
            cursor = self.store._db.execute(
                "UPDATE budget_reservations SET status='released' WHERE reservation_id=? AND status='reserved'",
                (reservation_id,))
        return cursor.rowcount == 1

    def _release_expired_impl(self) -> int:
        with self.store._db:
            cursor = self.store._db.execute(
                "UPDATE budget_reservations SET status='expired' WHERE status='reserved' AND expires_at<=?",
                (_utc_now(),))
        return cursor.rowcount

    def _summary_impl(self, *, objective_id: str | None = None, provider: str | None = None) -> dict[str, Any]:
        self.project_pending()
        clauses, params = [], []
        if objective_id is not None:
            clauses.append("objective_id=?")
            params.append(objective_id)
        if provider is not None:
            clauses.append("provider=?")
            params.append(provider)
        where = " WHERE " + " AND ".join(clauses) if clauses else ""
        row = self.store._db.execute(
            "SELECT COUNT(*) AS calls, COALESCE(SUM(input_tokens),0) AS input_tokens, "
            "COALESCE(SUM(output_tokens),0) AS output_tokens, COALESCE(SUM(cached_input_tokens),0) AS cached_input_tokens, "
            f"COALESCE(SUM(cost_usd),0) AS cost_usd FROM usage_ledger{where}", params).fetchone()
        summary = dict(row)
        _inp = int(summary.get("input_tokens") or 0)
        _cached = int(summary.get("cached_input_tokens") or 0)
        summary["cached_input_pct"] = (
            round(100.0 * _cached / _inp, 2) if _inp else None)
        if objective_id is not None:
            confirmed_findings = held_findings = 0
            for event in self.store.events_by_type("hunt.finding"):
                payload = event.payload or {}
                if str(payload.get("run_id") or "") != objective_id:
                    continue
                status = str(payload.get("status") or "").lower()
                if status == "confirmed":
                    confirmed_findings += 1
                elif status == "held":
                    held_findings += 1
            cost_usd = float(summary.get("cost_usd", 0.0) or 0.0)
            summary["confirmed_findings"] = confirmed_findings
            summary["held_findings"] = held_findings
            summary["cost_per_confirmed_finding_usd"] = (
                round(cost_usd / confirmed_findings, 6)
                if confirmed_findings else None)
        rows = self.store._db.execute(
            f"SELECT metadata_json FROM usage_ledger{where}", params).fetchall()
        estimated_calls = provider_reported_calls = 0
        delta_in = abs_in = delta_out = abs_out = max_abs = 0
        tokenizers: set[str] = set()
        exact_flags: list[bool] = []
        for metadata_row in rows:
            try:
                meta = json.loads(metadata_row["metadata_json"] or "{}")
            except Exception:
                continue
            if not isinstance(meta, dict):
                continue
            if meta.get("usage_estimated") is True:
                estimated_calls += 1
            elif "usage_estimated" in meta:
                provider_reported_calls += 1
            if meta.get("tokenizer"):
                tokenizers.add(str(meta["tokenizer"]))
            if "tokenizer_exact" in meta:
                exact_flags.append(bool(meta.get("tokenizer_exact")))
            try:
                di = int(meta.get("estimate_delta_input", 0) or 0)
                do = int(meta.get("estimate_delta_output", 0) or 0)
            except (TypeError, ValueError):
                continue
            delta_in += di
            abs_in += abs(di)
            delta_out += do
            abs_out += abs(do)
            max_abs = max(max_abs, abs(di))
        calls = int(summary.get("calls", 0) or 0)
        if calls == 0:
            status = "no_calls"
        elif estimated_calls == 0:
            status = "provider_reported"
        elif provider_reported_calls == 0:
            status = "estimated"
        else:
            status = "mixed_estimated"
        if len(tokenizers) == 1:
            default_tokenizer = next(iter(tokenizers))
        elif tokenizers:
            default_tokenizer = "mixed"
        else:
            default_tokenizer = "char/4-approx"
        exact = bool(exact_flags) and len(tokenizers) == 1 and all(exact_flags)
        summary["token_accounting"] = {
            "default_tokenizer": default_tokenizer,
            "exact": exact,
            "tokenizers": sorted(tokenizers),
            "status": status,
            "calls": calls,
            "estimated_calls": estimated_calls,
            "provider_reported_calls": provider_reported_calls,
            "estimated_share": (round(estimated_calls / calls, 4)
                                if calls else 0.0),
            "input_estimate_delta": delta_in,
            "input_estimate_abs_delta": abs_in,
            "output_estimate_delta": delta_out,
            "output_estimate_abs_delta": abs_out,
            "max_input_estimate_abs_delta": max_abs,
        }
        return summary

    # Public entry points hold the store lock (RLock; append re-enters).
    def set_budget(self, *args: Any, **kwargs: Any) -> None:
        with self.store._lock:
            return self._set_budget_impl(*args, **kwargs)

    def project_pending(self) -> int:
        with self.store._lock:
            return self._project_pending_impl()

    def reserve(self, *args: Any, **kwargs: Any) -> str:
        with self.store._lock:
            return self._reserve_impl(*args, **kwargs)

    def settle(self, *args: Any, **kwargs: Any) -> dict[str, Any]:
        with self.store._lock:
            return self._settle_impl(*args, **kwargs)

    def record(self, *args: Any, **kwargs: Any) -> dict[str, Any]:
        with self.store._lock:
            return self._record_impl(*args, **kwargs)

    def release(self, reservation_id: str) -> bool:
        with self.store._lock:
            return self._release_impl(reservation_id)

    def release_expired(self) -> int:
        with self.store._lock:
            return self._release_expired_impl()

    def summary(self, **kwargs: Any) -> dict[str, Any]:
        with self.store._lock:
            return self._summary_impl(**kwargs)
