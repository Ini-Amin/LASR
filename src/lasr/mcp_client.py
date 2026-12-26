"""Minimal stdio MCP client for consuming external MCP servers as tools.

External servers are operator-configured only. ``LASR_MCP_SERVERS`` is a
JSON object mapping a server name to a spec::

    {"docs": {"command": ["npx", "-y", "some-mcp"], "env": {"X": "1"},
               "cwd": "/path"}}

The model can list and call tools on those servers (``mcp_list_tools`` /
``mcp_call``) but can never define a server, choose a command, or change
the environment. External tool descriptions and results are untrusted
data, like any other target/tool output.

The client speaks newline-delimited JSON-RPC 2.0 over stdio, performs the
MCP ``initialize`` handshake, and closes the child process group on exit.
"""
from __future__ import annotations

import json
import os
import select
import shlex
import signal
import subprocess
import time
from dataclasses import dataclass, field
from typing import Any

from .secret_hygiene import sanitized_shell_env

PROTOCOL_VERSION = "2025-06-18"
CLIENT_INFO = {"name": "lasr", "version": "0.5.1"}
MAX_MESSAGE_BYTES = 8 * 1024 * 1024


class MCPClientError(RuntimeError):
    """Transport or JSON-RPC error from an external MCP server."""


@dataclass
class MCPServerSpec:
    name: str
    command: list[str]
    env: dict[str, str] = field(default_factory=dict)
    cwd: str = ""


def parse_mcp_servers_config(value: Any) -> dict[str, MCPServerSpec]:
    """Parse a JSON string or mapping into ``{name: MCPServerSpec}``."""
    if value is None:
        return {}
    data: Any = value
    if isinstance(value, str):
        text = value.strip()
        if not text:
            return {}
        try:
            data = json.loads(text)
        except json.JSONDecodeError as exc:
            raise ValueError(f"LASR_MCP_SERVERS is not valid JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise ValueError("MCP server config must be a JSON object")
    servers: dict[str, MCPServerSpec] = {}
    for raw_name, raw_spec in data.items():
        name = str(raw_name or "").strip()
        if not name:
            raise ValueError("MCP server name must be non-empty")
        if not isinstance(raw_spec, dict):
            raise ValueError(f"server {name!r} config must be an object")
        raw_command = raw_spec.get("command")
        if isinstance(raw_command, str):
            command = shlex.split(raw_command)
        elif isinstance(raw_command, (list, tuple)):
            command = [str(part) for part in raw_command]
        else:
            command = []
        if not command:
            raise ValueError(f"server {name!r} needs a non-empty command")
        raw_env = raw_spec.get("env") or {}
        if not isinstance(raw_env, dict):
            raise ValueError(f"server {name!r} env must be an object")
        env = {str(key): str(item) for key, item in raw_env.items()}
        cwd = str(raw_spec.get("cwd") or "")
        servers[name] = MCPServerSpec(name=name, command=command, env=env,
                                       cwd=cwd)
    return servers


class StdioMCPClient:
    """One external MCP server over stdio (JSON-RPC 2.0, newline delimited)."""

    def __init__(self, spec: MCPServerSpec, *, timeout: float = 30.0):
        self.spec = spec
        self.timeout = float(timeout)
        self._proc: subprocess.Popen[str] | None = None
        self._buffer = ""
        self._next_id = 0
        self.server_info: dict[str, Any] = {}
        self.protocol_version = ""

    # -- lifecycle --------------------------------------------------------
    def start(self) -> "StdioMCPClient":
        env = sanitized_shell_env()
        env.update(self.spec.env)
        try:
            self._proc = subprocess.Popen(
                self.spec.command, stdin=subprocess.PIPE,
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                bufsize=1, cwd=self.spec.cwd or None, env=env,
                start_new_session=True)
        except FileNotFoundError as exc:
            raise MCPClientError(
                f"command not found: {self.spec.command[0]}") from exc
        except OSError as exc:
            raise MCPClientError(f"failed to start server: {exc}") from exc
        result = self.request("initialize", {
            "protocolVersion": PROTOCOL_VERSION,
            "capabilities": {},
            "clientInfo": CLIENT_INFO,
        })
        if isinstance(result, dict):
            self.server_info = result.get("serverInfo") or {}
            self.protocol_version = str(result.get("protocolVersion") or "")
        self.notify("notifications/initialized")
        return self

    def __enter__(self) -> "StdioMCPClient":
        return self.start()

    def __exit__(self, *exc_info: Any) -> None:
        self.close()

    def close(self) -> None:
        proc = self._proc
        self._proc = None
        if proc is None:
            return
        try:
            if proc.stdin is not None:
                proc.stdin.close()
        except OSError:
            pass
        if proc.poll() is None:
            try:
                os.killpg(proc.pid, signal.SIGTERM)
            except (ProcessLookupError, PermissionError, OSError):
                proc.terminate()
            try:
                proc.wait(timeout=2.0)
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except (ProcessLookupError, PermissionError, OSError):
                    proc.kill()
                try:
                    proc.wait(timeout=2.0)
                except subprocess.TimeoutExpired:
                    pass
        for pipe in (proc.stdout, proc.stderr):
            if pipe is not None:
                try:
                    pipe.close()
                except OSError:
                    pass

    # -- transport --------------------------------------------------------
    def _send(self, message: dict[str, Any]) -> None:
        proc = self._proc
        if proc is None or proc.stdin is None:
            raise MCPClientError("MCP server is not running")
        try:
            proc.stdin.write(json.dumps(message) + "\n")
            proc.stdin.flush()
        except (BrokenPipeError, OSError, ValueError) as exc:
            raise MCPClientError(f"failed to write to MCP server: {exc}") from exc

    def _read_message(self, deadline: float) -> dict[str, Any] | None:
        proc = self._proc
        if proc is None or proc.stdout is None:
            raise MCPClientError("MCP server is not running")
        fd = proc.stdout.fileno()
        while True:
            while "\n" in self._buffer:
                line, self._buffer = self._buffer.split("\n", 1)
                line = line.strip()
                if not line:
                    continue
                try:
                    message = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if isinstance(message, dict):
                    return message
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise MCPClientError(
                    f"MCP server {self.spec.name!r} timed out after "
                    f"{self.timeout:g}s")
            ready, _, _ = select.select([fd], [], [], remaining)
            if not ready:
                raise MCPClientError(
                    f"MCP server {self.spec.name!r} timed out after "
                    f"{self.timeout:g}s")
            try:
                chunk = os.read(fd, 65536)
            except OSError as exc:
                raise MCPClientError(
                    f"failed to read from MCP server: {exc}") from exc
            if not chunk:
                raise MCPClientError("MCP server closed the connection")
            self._buffer += chunk.decode("utf-8", "replace")
            if len(self._buffer.encode("utf-8", "replace")) > MAX_MESSAGE_BYTES:
                raise MCPClientError("MCP server message exceeds size limit")

    def request(self, method: str, params: dict[str, Any] | None = None,
               *, timeout: float | None = None) -> Any:
        self._next_id += 1
        request_id = self._next_id
        self._send({"jsonrpc": "2.0", "id": request_id,
                     "method": method, "params": params or {}})
        deadline = time.monotonic() + float(
            self.timeout if timeout is None else timeout)
        while True:
            message = self._read_message(deadline)
            if message is None:
                continue
            if "id" in message and "method" not in message:
                if message.get("id") != request_id:
                    continue
                if "error" in message:
                    error = message.get("error") or {}
                    raise MCPClientError(
                        f"JSON-RPC error {error.get('code')}: "
                        f"{error.get('message')}")
                return message.get("result")
            if "method" in message and "id" in message:
                # Server-initiated request: this minimal client supports none.
                try:
                    self._send({
                        "jsonrpc": "2.0", "id": message["id"],
                        "error": {"code": -32601,
                                  "message": "method not supported by client"}})
                except MCPClientError:
                    pass

    def notify(self, method: str,
               params: dict[str, Any] | None = None) -> None:
        self._send({"jsonrpc": "2.0", "method": method,
                     "params": params or {}})

    # -- MCP methods -------------------------------------------------------
    def list_tools(self) -> list[dict[str, Any]]:
        result = self.request("tools/list", {})
        tools = result.get("tools") if isinstance(result, dict) else None
        return [tool for tool in (tools or []) if isinstance(tool, dict)]

    def call_tool(self, name: str,
                   arguments: dict[str, Any] | None = None) -> dict[str, Any]:
        result = self.request("tools/call", {
            "name": name, "arguments": arguments or {}})
        return result if isinstance(result, dict) else {"content": [], "result": result}


def load_servers_from_env(env: Any = None) -> tuple[dict[str, MCPServerSpec], str]:
    """Return ``(servers, error)`` from ``LASR_MCP_SERVERS``."""
    source = os.environ if env is None else env
    raw = source.get("LASR_MCP_SERVERS", "")
    if not raw.strip():
        return {}, ""
    try:
        return parse_mcp_servers_config(raw), ""
    except ValueError as exc:
        return {}, str(exc)


def cmd_mcp_client(args: Any) -> int:
    """CLI: list or call tools on one configured external MCP server."""
    raw_config = getattr(args, "servers_json", None)
    if raw_config:
        try:
            servers = parse_mcp_servers_config(raw_config)
        except ValueError as exc:
            print(f"lasr mcp-client: {exc}")
            return 2
    else:
        servers, error = load_servers_from_env()
        if error:
            print(f"lasr mcp-client: {error}")
            return 2
    name = str(getattr(args, "server", "") or "").strip()
    if name not in servers:
        print(f"lasr mcp-client: unknown server {name!r}; configured: "
              f"{sorted(servers)}")
        return 2
    spec = servers[name]
    timeout = float(getattr(args, "timeout", 60.0))
    tool_name = getattr(args, "tool", None)
    raw_args = getattr(args, "args", None) or "{}"
    try:
        arguments = json.loads(raw_args)
    except json.JSONDecodeError as exc:
        print(f"lasr mcp-client: --args is not valid JSON: {exc}")
        return 2
    if not isinstance(arguments, dict):
        print("lasr mcp-client: --args must be a JSON object")
        return 2
    try:
        with StdioMCPClient(spec, timeout=timeout) as client:
            if tool_name:
                result = client.call_tool(str(tool_name), arguments)
            else:
                result = {"tools": client.list_tools()}
    except MCPClientError as exc:
        print(f"lasr mcp-client: {exc}")
        return 2
    print(json.dumps(result, indent=2, sort_keys=True, default=str))
    return 0
