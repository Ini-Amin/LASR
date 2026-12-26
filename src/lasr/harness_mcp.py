"""Stdio JSON-RPC MCP server: a thin wrapper over HarnessAdapter.

No external dependencies. One JSON-RPC message per line on stdin/stdout.
Claim tokens are returned only by the claim tool to its caller; status and
coverage projections never contain lease tokens.
"""
from __future__ import annotations

import base64
import binascii
import json
import sys
from typing import Any, TextIO

from .harness import HarnessAdapter, HarnessConflict, HarnessError, \
    HarnessScopeError
from .leases import LeaseConflict
from .store import EventStore, IdempotencyConflict

PROTOCOL_VERSION = "2024-11-05"
SERVER_INFO = {"name": "lasr-harness", "version": "0.1.0"}


def _tool(name: str, description: str, properties: dict[str, Any],
          required: list[str]) -> dict[str, Any]:
    return {
        "name": name,
        "description": description,
        "inputSchema": {
            "type": "object",
            "properties": properties,
            "required": required,
            "additionalProperties": False,
        },
    }


_STR = {"type": "string"}
_OBJ = {"type": "object"}
TOOLS = [
    _tool("create_run", "Create a harness run and freeze its scope.",
          {"run_id": _STR, "target": _STR,
           "scope": {"type": "array", "items": _STR}, "budget": _OBJ},
          ["run_id", "target", "scope"]),
    _tool("add_intent", "Add an intent from a task packet object.",
          {"packet": _OBJ}, ["packet"]),
    _tool("claim", "Claim an intent; returns the fencing token to caller.",
          {"run_id": _STR, "intent_id": _STR, "worker_id": _STR,
           "idempotency_key": _STR, "lease_seconds": {"type": "integer"}},
          ["run_id", "intent_id", "worker_id", "idempotency_key"]),
    _tool("heartbeat", "Renew a claim lease and report usage/coverage.",
          {"run_id": _STR, "intent_id": _STR, "worker_id": _STR,
           "claim_token": _STR, "idempotency_key": _STR, "usage": _OBJ,
           "coverage_delta": {"type": "array", "items": _OBJ},
           "lease_seconds": {"type": "integer"}},
          ["run_id", "intent_id", "worker_id", "claim_token",
           "idempotency_key"]),
    _tool("record_evidence",
          "Store worker-supplied evidence bytes (base64 or UTF-8 text). "
          "Provenance stays agent-controlled.",
          {"run_id": _STR, "intent_id": _STR, "worker_id": _STR,
           "claim_token": _STR, "kind": _STR, "idempotency_key": _STR,
           "content_base64": _STR, "content_text": _STR,
           "media_type": _STR},
          ["run_id", "intent_id", "worker_id", "claim_token", "kind",
           "idempotency_key"]),
    _tool("observe_http",
          "LASR performs a bounded GET/HEAD inside frozen run and intent "
          "scope and stores external-observation evidence.",
          {"run_id": _STR, "intent_id": _STR, "worker_id": _STR,
           "claim_token": _STR, "url": _STR, "idempotency_key": _STR,
           "method": _STR, "kind": _STR, "headers": _OBJ,
           "timeout": {"type": "number"},
           "max_bytes": {"type": "integer"}},
          ["run_id", "intent_id", "worker_id", "claim_token", "url",
           "idempotency_key"]),
    _tool("submit_result", "Submit a result packet for a claimed intent.",
          {"packet": _OBJ, "worker_id": _STR, "claim_token": _STR},
          ["packet", "worker_id", "claim_token"]),
    _tool("reopen", "Reopen a held/blocked intent (coordinator).",
          {"run_id": _STR, "intent_id": _STR, "reason": _STR,
           "idempotency_key": _STR, "coordinator": _STR},
          ["run_id", "intent_id", "reason", "idempotency_key"]),
    _tool("record_finding",
          "Coordinator finding gate for a confirmed intent outcome.",
          {"run_id": _STR, "intent_id": _STR, "finding": _OBJ,
           "idempotency_key": _STR},
          ["run_id", "intent_id", "finding", "idempotency_key"]),
    _tool("status", "Run status projection; never contains claim tokens.",
          {"run_id": _STR}, ["run_id"]),
    _tool("coverage", "Coverage matrix projection for a run.",
          {"run_id": _STR}, ["run_id"]),
]


class HarnessMCPServer:
    def __init__(self, adapter: HarnessAdapter):
        self.adapter = adapter

    def handle(self, message: dict[str, Any]) -> dict[str, Any] | None:
        if not isinstance(message, dict):
            return self._error(None, -32600, "invalid request")
        method = message.get("method")
        request_id = message.get("id")
        params = message.get("params") or {}
        if not isinstance(params, dict):
            return self._error(request_id, -32602, "params must be an object")
        if method == "notifications/initialized":
            return None
        if method == "initialize":
            return self._result(request_id, {
                "protocolVersion": params.get("protocolVersion")
                or PROTOCOL_VERSION,
                "capabilities": {"tools": {}},
                "serverInfo": SERVER_INFO,
            })
        if method == "ping":
            return self._result(request_id, {})
        if method == "tools/list":
            return self._result(request_id, {"tools": TOOLS})
        if method == "tools/call":
            return self._call_tool(request_id, params)
        if request_id is None:
            return None
        return self._error(request_id, -32601,
                           f"method not found: {method}")

    @staticmethod
    def _result(request_id: Any, result: dict[str, Any]) -> dict[str, Any]:
        return {"jsonrpc": "2.0", "id": request_id, "result": result}

    @staticmethod
    def _error(request_id: Any, code: int,
               message: str) -> dict[str, Any]:
        return {"jsonrpc": "2.0", "id": request_id,
                "error": {"code": code, "message": message}}

    def _call_tool(self, request_id: Any,
                   params: dict[str, Any]) -> dict[str, Any]:
        name = params.get("name")
        arguments = params.get("arguments") or {}
        if not isinstance(name, str) or not isinstance(arguments, dict):
            return self._error(request_id, -32602,
                               "tools/call needs name and arguments object")
        try:
            result = self._dispatch(name, arguments)
        except KeyError as exc:
            return self._tool_error(request_id, "validation",
                                    f"missing argument: {exc.args[0]}")
        except LeaseConflict as exc:
            return self._tool_error(request_id, "lease_lost", str(exc))
        except HarnessScopeError as exc:
            return self._tool_error(request_id, "scope", str(exc))
        except (HarnessConflict, IdempotencyConflict) as exc:
            return self._tool_error(request_id, "conflict", str(exc))
        except (HarnessError, ValueError, TypeError) as exc:
            return self._tool_error(request_id, "validation", str(exc))
        payload = {"ok": True, **result}
        return self._result(request_id, {
            "content": [{"type": "text",
                         "text": json.dumps(payload, sort_keys=True)}],
            "structuredContent": payload,
            "isError": False,
        })

    def _tool_error(self, request_id: Any, error: str,
                    message: str) -> dict[str, Any]:
        payload = {"ok": False, "error": error, "message": message}
        return self._result(request_id, {
            "content": [{"type": "text",
                         "text": json.dumps(payload, sort_keys=True)}],
            "structuredContent": payload,
            "isError": True,
        })

    def _dispatch(self, name: str,
                  args: dict[str, Any]) -> dict[str, Any]:
        adapter = self.adapter
        if name == "create_run":
            return adapter.create_run(
                run_id=args["run_id"], target=args["target"],
                scope=args["scope"], budget=args.get("budget"))
        if name == "add_intent":
            return adapter.add_intent(args["packet"])
        if name == "claim":
            return adapter.claim(
                run_id=args["run_id"], intent_id=args["intent_id"],
                worker_id=args["worker_id"],
                idempotency_key=args["idempotency_key"],
                lease_seconds=args.get("lease_seconds"))
        if name == "heartbeat":
            return adapter.heartbeat(
                run_id=args["run_id"], intent_id=args["intent_id"],
                worker_id=args["worker_id"],
                claim_token=args["claim_token"],
                idempotency_key=args["idempotency_key"],
                usage=args.get("usage"),
                coverage_delta=args.get("coverage_delta"),
                lease_seconds=args.get("lease_seconds"))
        if name == "record_evidence":
            if args.get("content_base64") is not None:
                try:
                    content = base64.b64decode(
                        str(args["content_base64"]), validate=True)
                except (binascii.Error, ValueError) as exc:
                    raise HarnessError(
                        "content_base64 is not valid base64") from exc
            elif args.get("content_text") is not None:
                content = str(args["content_text"]).encode()
            else:
                raise HarnessError(
                    "record_evidence needs content_base64 or content_text")
            return adapter.record_evidence(
                run_id=args["run_id"], intent_id=args["intent_id"],
                worker_id=args["worker_id"],
                claim_token=args["claim_token"], content=content,
                kind=args["kind"],
                media_type=args.get("media_type")
                or "application/octet-stream",
                idempotency_key=args["idempotency_key"])
        if name == "observe_http":
            return adapter.observe_http(
                run_id=args["run_id"], intent_id=args["intent_id"],
                worker_id=args["worker_id"],
                claim_token=args["claim_token"], url=args["url"],
                idempotency_key=args["idempotency_key"],
                method=args.get("method") or "GET",
                kind=args.get("kind") or "response",
                headers=args.get("headers"),
                timeout=args.get("timeout") or 10.0,
                max_bytes=args.get("max_bytes") or 65536)
        if name == "submit_result":
            return adapter.submit_result(
                args["packet"], worker_id=args["worker_id"],
                claim_token=args["claim_token"])
        if name == "reopen":
            return adapter.reopen(
                run_id=args["run_id"], intent_id=args["intent_id"],
                reason=args["reason"],
                idempotency_key=args["idempotency_key"],
                coordinator=args.get("coordinator") or "coordinator")
        if name == "record_finding":
            return adapter.record_finding(
                run_id=args["run_id"], intent_id=args["intent_id"],
                finding=args["finding"],
                idempotency_key=args["idempotency_key"])
        if name == "status":
            return adapter.status(args["run_id"])
        if name == "coverage":
            return adapter.coverage(args["run_id"])
        raise HarnessError(f"unknown tool: {name}")

    def serve(self, stdin: TextIO, stdout: TextIO) -> None:
        for line in stdin:
            if not line.strip():
                continue
            try:
                message = json.loads(line)
            except json.JSONDecodeError as exc:
                response: dict[str, Any] | None = self._error(
                    None, -32700, f"parse error: {exc}")
            else:
                response = self.handle(message)
            if response is not None:
                stdout.write(json.dumps(response, sort_keys=True) + "\n")
                stdout.flush()


def serve_stdio(db_path: str) -> None:
    store = EventStore(db_path)
    try:
        HarnessMCPServer(HarnessAdapter(store)).serve(sys.stdin, sys.stdout)
    finally:
        store.close()
