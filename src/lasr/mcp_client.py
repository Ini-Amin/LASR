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

from collections.abc import Mapping
import fnmatch
import json
import os
import select
import shlex
import signal
import subprocess
import time
from dataclasses import dataclass, field
from typing import Any

from . import __version__
from .secret_hygiene import redact_value, sanitized_shell_env

PROTOCOL_VERSION = "2025-06-18"
CLIENT_INFO = {"name": "lasr", "version": __version__}
MAX_MESSAGE_BYTES = 8 * 1024 * 1024
DEFAULT_MAX_TOOLS = 64
DEFAULT_MAX_RESPONSE_BYTES = 65_536
MAX_TOOL_DESCRIPTION_CHARS = 512
MAX_TOOL_SCHEMA_BYTES = 4_096
MAX_TOOL_LIST_PAGES = 10

ZWORD_READONLY_TOOLS: tuple[str, ...] = (
    "binary_info",
    "inspect_binary",
    "file_info",
    "list_sections",
    "list_segments",
    "list_imports",
    "list_exports",
    "list_symbols",
    "list_functions",
    "list_strings",
    "search_strings",
    "search_bytes",
    "read_bytes",
    "disassemble",
    "decompile",
    "get_xrefs",
    "get_cfg",
    "get_callgraph",
    "find_gadgets",
    "diff_binaries",
    "compare_binaries",
    "diff_functions",
    "patch_diff",
    "emulate_function",
    "emulate_slice",
    "emulate_read_only",
    "trace_execution",
    "solve_constraints",
    "inspect_memory",
    "inspect_registers",
)

ZWORD_DENIED_TOOLS: tuple[str, ...] = (
    "patch_binary",
    "write_binary",
    "write_bytes",
    "write_memory",
    "save_binary",
    "apply_patch",
    "export_binary",
    "run_command",
    "shell_exec",
    "write_*",
    "patch_*",
    "modify_*",
    "delete_*",
    "exec_*",
)

REA_READONLY_TOOLS: tuple[str, ...] = (
    # Session and layout
    "open_binary",
    "close_binary",
    "binary_session",
    "binary_overview",
    "inspect_binary_layout",
    "inspect_artifact",
    "compare_artifacts",
    "list_architectures",
    "list_documents",
    # Static native binary analysis
    "list_segments",
    "list_names",
    "list_procedures",
    "search_procedures",
    "list_strings",
    "search_strings",
    "procedure_info",
    "procedure_address",
    "procedure_assembly",
    "procedure_pseudo_code",
    "procedure_callers",
    "procedure_callees",
    "procedure_references",
    "analyze_function",
    "batch_decompile",
    "read_bytes",
    "read_function_instructions",
    "xrefs",
    "find_xrefs_to_name",
    "get_call_graph",
    "build_call_path",
    "trace_call_path",
    "trace_feature",
    "trace_native_values",
    "resolve_containing_procedure",
    "resolve_native_call_targets",
    "inspect_address_context",
    "inspect_native_api",
    "inspect_native_instruction",
    "inspect_macho",
    "inspect_signature",
    "inspect_plist",
    "inspect_recorded_crash",
    "inspect_firmware_regions",
    "inspect_managed_artifact",
    "inspect_managed_members",
    "inspect_managed_native_boundaries",
    "compare_functions",
    # Static Electron / JavaScript application analysis
    "analyze_javascript_application",
    "compare_application_versions",
    "compare_javascript_export_shapes",
    "trace_application_feature",
    "trace_javascript_semantics",
    "inspect_electron_page",
    "list_electron_targets",
    # Static Android / APK analysis
    "inspect_android_package",
    "inspect_android_class",
    "inspect_android_method",
    "search_android_classes",
    "trace_android_references",
    "project_android_application_graph",
)

REA_DENIED_TOOLS: tuple[str, ...] = (
    "set_address_name",
    "set_addresses_names",
    "annotate_native_function",
    "set_bookmark",
    "unset_bookmark",
    "set_comment",
    "set_inline_comment",
    "record_unknown",
    "update_unknown",
    "goto_address",
    "current_address",
    "current_document",
    "current_procedure",
    "get_navigation_context",
    "next_address",
    "prev_address",
    "capture_browser_scenario",
    "capture_electron_scenario",
    "capture_native_ui_scenario",
    "capture_process_scenario",
    "capture_web_screenshot",
    "observe_native_calls",
    "observe_native_ui",
    "observe_web_execution",
    "observe_web_session",
    "observe_javascript_runtime",
    "extract_artifact",
    "extract_firmware",
    "recover_javascript_sources",
    "export_evidence_bundle",
    "export_web_scripts",
    "import_evidence_bundle",
    "import_managed_reconstruction",
    "set_*",
    "capture_*",
    "observe_*",
    "export_*",
    "import_*",
    "extract_*",
)


class MCPClientError(RuntimeError):
    """Transport or JSON-RPC error from an external MCP server."""


@dataclass
class MCPServerSpec:
    name: str
    command: list[str]
    env: dict[str, str] = field(default_factory=dict)
    cwd: str = ""
    allowed_tools: tuple[str, ...] | None = None
    denied_tools: tuple[str, ...] = ()
    max_tools: int = DEFAULT_MAX_TOOLS
    max_response_bytes: int = DEFAULT_MAX_RESPONSE_BYTES

    def __post_init__(self) -> None:
        if self.allowed_tools is not None:
            self.allowed_tools = tuple(
                str(item).strip() for item in self.allowed_tools
                if str(item).strip())
        self.denied_tools = tuple(
            str(item).strip() for item in (self.denied_tools or ())
            if str(item).strip())
        if isinstance(self.max_tools, bool) or not isinstance(self.max_tools, int) or self.max_tools < 1:
            raise ValueError(
                f"server {self.name!r} max_tools must be a positive integer")
        if (isinstance(self.max_response_bytes, bool)
                or not isinstance(self.max_response_bytes, int)
                or self.max_response_bytes < 1):
            raise ValueError(
                f"server {self.name!r} max_response_bytes must be a positive integer")

    def allows_tool(self, tool_name: str) -> bool:
        """Return True if tool_name passes denied_tools and allowed_tools policy."""
        name = str(tool_name or "").strip()
        if not name:
            return False
        if any(fnmatch.fnmatchcase(name, pat) for pat in self.denied_tools):
            return False
        if self.allowed_tools is not None:
            return any(fnmatch.fnmatchcase(name, pat) for pat in self.allowed_tools)
        return True


def _parse_tool_pattern_list(
    raw_val: Any, field_name: str, server_name: str,
) -> tuple[str, ...] | None:
    if raw_val is None:
        return None
    if not isinstance(raw_val, (list, tuple)):
        raise ValueError(
            f"server {server_name!r} {field_name} must be a list of tool names")
    patterns: list[str] = []
    for item in raw_val:
        if not isinstance(item, str) or not item.strip():
            raise ValueError(
                f"server {server_name!r} {field_name} entries must be non-empty strings")
        patterns.append(item.strip())
    return tuple(patterns)


def _parse_positive_int(
    raw_val: Any, field_name: str, server_name: str, default: int,
) -> int:
    if raw_val is None:
        return default
    if isinstance(raw_val, bool) or not isinstance(raw_val, int) or raw_val < 1:
        raise ValueError(
            f"server {server_name!r} {field_name} must be a positive integer")
    return int(raw_val)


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
        allowed_tools = _parse_tool_pattern_list(
            raw_spec.get("allowed_tools"), "allowed_tools", name)
        denied_tools = _parse_tool_pattern_list(
            raw_spec.get("denied_tools"), "denied_tools", name) or ()
        max_tools = _parse_positive_int(
            raw_spec.get("max_tools"), "max_tools", name, DEFAULT_MAX_TOOLS)
        max_response_bytes = _parse_positive_int(
            raw_spec.get("max_response_bytes"), "max_response_bytes", name,
            DEFAULT_MAX_RESPONSE_BYTES)
        servers[name] = MCPServerSpec(
            name=name,
            command=command,
            env=env,
            cwd=cwd,
            allowed_tools=allowed_tools,
            denied_tools=denied_tools,
            max_tools=max_tools,
            max_response_bytes=max_response_bytes,
        )
    return servers


def _redact_mcp_value(value: Any, server_env: Mapping[str, str] | None = None) -> Any:
    cleaned = redact_value(value)
    if server_env:
        cleaned = redact_value(cleaned, env=server_env)
    return cleaned


def _json_byte_len(value: Any) -> int:
    return len(json.dumps(value, ensure_ascii=False, default=str).encode("utf-8"))


def _truncate_utf8(text: str, max_bytes: int, suffix: str = "") -> str:
    if max_bytes <= 0:
        return ""
    encoded = text.encode("utf-8", "replace")
    if len(encoded) <= max_bytes:
        return text
    suffix_bytes = suffix.encode("utf-8", "replace")
    if suffix and max_bytes > len(suffix_bytes):
        keep = max_bytes - len(suffix_bytes)
        return encoded[:keep].decode("utf-8", "ignore") + suffix
    return encoded[:max_bytes].decode("utf-8", "ignore")


def _compact_input_schema(schema: Any) -> dict[str, Any]:
    if not isinstance(schema, dict):
        return {"type": "object"}
    if _json_byte_len(schema) <= MAX_TOOL_SCHEMA_BYTES:
        return schema
    compact: dict[str, Any] = {}
    if "type" in schema:
        compact["type"] = schema["type"]
    if isinstance(schema.get("required"), list):
        compact["required"] = [str(item) for item in schema["required"][:32]]
    props = schema.get("properties")
    if isinstance(props, dict):
        compact_props: dict[str, Any] = {}
        for key, prop in list(props.items())[:24]:
            if isinstance(prop, dict):
                entry: dict[str, Any] = {}
                if "type" in prop:
                    entry["type"] = prop["type"]
                if "enum" in prop and isinstance(prop["enum"], list):
                    entry["enum"] = prop["enum"][:12]
                if "description" in prop:
                    entry["description"] = _truncate_utf8(
                        str(prop["description"] or ""), 120, "...")
                compact_props[str(key)] = entry
            else:
                compact_props[str(key)] = prop
        if len(props) > 24:
            compact["_omitted_properties"] = len(props) - 24
        compact["properties"] = compact_props
    compact["_schema_truncated"] = True
    return compact


def _sanitize_tool_entry(
    tool: dict[str, Any], server_env: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    redacted = _redact_mcp_value(tool, server_env)
    if not isinstance(redacted, dict):
        return {"name": str(tool.get("name") or "")}
    entry = dict(redacted)
    if "description" in entry and entry["description"] is not None:
        desc = str(entry["description"])
        if len(desc) > MAX_TOOL_DESCRIPTION_CHARS:
            entry["description"] = (
                desc[:MAX_TOOL_DESCRIPTION_CHARS - 14] + "...[truncated]")
    if "inputSchema" in entry:
        entry["inputSchema"] = _compact_input_schema(entry["inputSchema"])
    return entry


def _extract_pagination_hint(
    result: dict[str, Any],
    arguments: dict[str, Any],
    server_name: str,
    tool_name: str,
) -> dict[str, Any] | None:
    sources: list[dict[str, Any]] = [result]
    structured = result.get("structuredContent")
    if isinstance(structured, dict):
        sources.append(structured)
    content = result.get("content")
    if isinstance(content, list):
        for item in content:
            if not isinstance(item, dict) or item.get("type") != "text":
                continue
            raw_text = str(item.get("text") or "").strip()
            if raw_text.startswith("{") and len(raw_text) < 512_000:
                try:
                    parsed = json.loads(raw_text)
                except json.JSONDecodeError:
                    continue
                if isinstance(parsed, dict):
                    sources.append(parsed)
    for src in sources:
        explicit = src.get("next_call")
        if isinstance(explicit, dict):
            next_tool = str(explicit.get("tool") or tool_name)
            next_args = explicit.get("arguments")
            return {
                "server": str(explicit.get("server") or server_name),
                "tool": next_tool,
                "arguments": dict(next_args) if isinstance(next_args, dict) else dict(arguments),
            }
    cursor_mappings = (
        (("nextCursor", "next_cursor", "cursor"), "cursor"),
        (("nextOffset", "next_offset"), "offset"),
        (("nextPage", "next_page"), "page"),
    )
    for src in sources:
        for keys, target_param in cursor_mappings:
            for key in keys:
                token = src.get(key)
                if token is not None and token != "":
                    return {
                        "server": server_name,
                        "tool": tool_name,
                        "arguments": {**arguments, target_param: token},
                    }
    return None


def _synthesize_offset_next_call(
    arguments: dict[str, Any], server_name: str, tool_name: str,
) -> dict[str, Any] | None:
    for offset_key, step_keys in (
        ("offset", ("limit", "count", "length", "size")),
        ("start", ("length", "limit", "count", "size")),
    ):
        val = arguments.get(offset_key)
        if isinstance(val, int) and not isinstance(val, bool):
            for step_key in step_keys:
                step = arguments.get(step_key)
                if isinstance(step, int) and not isinstance(step, bool) and step > 0:
                    return {
                        "server": server_name,
                        "tool": tool_name,
                        "arguments": {**arguments, offset_key: val + step},
                    }
    page = arguments.get("page")
    if isinstance(page, int) and not isinstance(page, bool):
        return {
            "server": server_name,
            "tool": tool_name,
            "arguments": {**arguments, "page": page + 1},
        }
    return None


def _sanitize_content_items(content: Any, max_bytes: int) -> list[Any]:
    if not isinstance(content, list):
        return []
    out: list[Any] = []
    for item in content:
        if not isinstance(item, dict):
            out.append(item)
            continue
        cleaned = dict(item)
        raw_data = cleaned.get("data")
        if isinstance(raw_data, str) and len(raw_data.encode("utf-8", "replace")) > max(256, max_bytes // 2):
            cleaned["data"] = f"[omitted binary payload: {len(raw_data)} chars]"
            cleaned["data_omitted"] = True
        out.append(cleaned)
    return out


def _compact_next_call(
    next_call: dict[str, Any] | None,
    max_response_bytes: int,
    server_env: Mapping[str, str] | None = None,
) -> dict[str, Any] | None:
    if next_call is None:
        return None
    cleaned = _redact_mcp_value(next_call, server_env)
    if not isinstance(cleaned, dict):
        return None
    cap = max(128, max_response_bytes // 3)
    if _json_byte_len(cleaned) <= cap:
        return cleaned
    keep_keys = {"cursor", "offset", "start", "page", "limit", "count", "length", "size"}
    raw_args = cleaned.get("arguments")
    if isinstance(raw_args, dict):
        compact_args = {
            k: v for k, v in raw_args.items()
            if k in keep_keys or _json_byte_len(v) <= 128
        }
        cleaned = {**cleaned, "arguments": compact_args}
    return cleaned


def _bound_call_result(
    raw_result: Any,
    *,
    server_name: str,
    tool_name: str,
    arguments: dict[str, Any],
    max_response_bytes: int,
    server_env: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    base: dict[str, Any] = (
        dict(raw_result)
        if isinstance(raw_result, dict)
        else {"content": [], "result": raw_result}
    )
    redacted = _redact_mcp_value(base, server_env)
    if not isinstance(redacted, dict):
        redacted = {"content": [], "result": redacted}

    original_bytes = _json_byte_len(redacted)
    is_error = bool(redacted.get("isError", False))
    provenance = {
        "source": "external_mcp",
        "server": server_name,
        "tool": tool_name,
        "untrusted": True,
    }
    next_call = _compact_next_call(
        _extract_pagination_hint(redacted, arguments, server_name, tool_name),
        max_response_bytes,
        server_env,
    )
    content = _sanitize_content_items(redacted.get("content"), max_response_bytes)

    candidate = dict(redacted)
    candidate["content"] = content
    candidate["isError"] = is_error
    candidate["_untrusted"] = True
    candidate["_provenance"] = provenance
    candidate["truncated"] = False
    if next_call is not None:
        candidate["next_call"] = next_call

    if original_bytes <= max_response_bytes and _json_byte_len(candidate) <= max_response_bytes:
        return candidate

    if next_call is None:
        next_call = _compact_next_call(
            _synthesize_offset_next_call(arguments, server_name, tool_name),
            max_response_bytes,
            server_env,
        )

    truncation_meta: dict[str, Any] = {
        "truncated": True,
        "original_bytes": original_bytes,
        "returned_bytes": 0,
        "max_response_bytes": max_response_bytes,
        "omitted_bytes": original_bytes,
    }
    output: dict[str, Any] = {
        "content": [],
        "isError": is_error,
        "_untrusted": True,
        "_provenance": provenance,
        "truncated": True,
        "truncation": truncation_meta,
    }
    if next_call is not None:
        output["next_call"] = next_call

    # If the fixed metadata envelope already exceeds a very small max_response_bytes,
    # pare back optional metadata fields to respect the caller's byte budget.
    if _json_byte_len(output) > max_response_bytes:
        for opt_key in ("_provenance", "truncation"):
            if _json_byte_len(output) <= max_response_bytes:
                break
            output.pop(opt_key, None)

    skeleton_bytes = _json_byte_len(output)
    text_budget = max(0, max_response_bytes - skeleton_bytes - 24)

    if next_call is not None:
        notice = (
            f"\n[truncated: {original_bytes} bytes exceeded max_response_bytes="
            f"{max_response_bytes}; next_call={json.dumps(next_call, sort_keys=True)}]"
        )
    else:
        notice = (
            f"\n[truncated: {original_bytes} bytes exceeded max_response_bytes="
            f"{max_response_bytes}]"
        )

    bounded_items: list[Any] = []
    if text_budget > 0 and content:
        # Preserve text items cleanly within budget; fall back to JSON summary when
        # content had only non-text entries.
        text_items = [
            item for item in content
            if isinstance(item, dict) and item.get("type") == "text"
        ]
        if text_items:
            per_item = max(1, text_budget // len(text_items))
            for idx, item in enumerate(text_items):
                suffix = notice if idx == len(text_items) - 1 else ""
                trimmed = _truncate_utf8(
                    str(item.get("text") or ""), per_item, suffix)
                if trimmed or idx == 0:
                    bounded_items.append({"type": "text", "text": trimmed})
        else:
            serialized = json.dumps(content, ensure_ascii=False, default=str)
            bounded_items.append({
                "type": "text",
                "text": _truncate_utf8(serialized, text_budget, notice),
            })
    elif text_budget > 0 and "result" in redacted:
        serialized = json.dumps(redacted.get("result"), ensure_ascii=False, default=str)
        bounded_items.append({
            "type": "text",
            "text": _truncate_utf8(serialized, text_budget, notice),
        })
    elif text_budget > 0:
        extra_payload = redacted.get("structuredContent")
        if extra_payload is None:
            extra_payload = {
                k: v for k, v in redacted.items()
                if k not in {"content", "isError"}
            }
        if extra_payload:
            serialized = json.dumps(extra_payload, ensure_ascii=False, default=str)
            bounded_items.append({
                "type": "text",
                "text": _truncate_utf8(serialized, text_budget, notice),
            })

    output["content"] = bounded_items

    # Account for JSON string escaping expansion (\n, \", etc.) so final serialized
    # payload strictly honors max_response_bytes whenever possible.
    for _ in range(5):
        final_bytes = _json_byte_len(output)
        if final_bytes <= max_response_bytes:
            break
        overshoot = final_bytes - max_response_bytes
        if output["content"] and isinstance(output["content"][-1], dict):
            current = str(output["content"][-1].get("text") or "")
            current_len = len(current.encode("utf-8", "replace"))
            new_len = max(0, current_len - overshoot - 8)
            if new_len == 0:
                output["content"] = output["content"][:-1]
            else:
                output["content"][-1]["text"] = _truncate_utf8(
                    current, new_len, "...[truncated]")
        else:
            break

    final_bytes = _json_byte_len(output)
    if "truncation" in output:
        truncation_meta["returned_bytes"] = final_bytes
        truncation_meta["omitted_bytes"] = max(0, original_bytes - final_bytes)
        while _json_byte_len(output) > max_response_bytes and output["content"]:
            last = output["content"][-1]
            if isinstance(last, dict) and last.get("text"):
                cur = str(last["text"])
                if len(cur) <= 16:
                    output["content"].pop()
                else:
                    last["text"] = _truncate_utf8(cur, len(cur.encode("utf-8")) - 16)
            else:
                output["content"].pop()
        final_bytes = _json_byte_len(output)
        truncation_meta["returned_bytes"] = final_bytes
        truncation_meta["omitted_bytes"] = max(0, original_bytes - final_bytes)
    return output


def re_mcp_preset(
    backend: str,
    *,
    server_name: str | None = None,
    command: list[str] | str | None = None,
    env: dict[str, str] | None = None,
    cwd: str = "",
    extra_allowed_tools: list[str] | tuple[str, ...] = (),
    extra_denied_tools: list[str] | tuple[str, ...] = (),
    max_tools: int | None = None,
    max_response_bytes: int | None = None,
    as_json: bool = False,
) -> dict[str, Any] | str:
    """Build a safe, bounded ``LASR_MCP_SERVERS`` config entry for RE MCP servers.

    Supported backends:
    - ``"zword"``: read-only binary/diff/emulation allowlist (blocks patch/write/exec).
    - ``"rea"``: curated read-only static binary, Electron, and Android/APK analysis
      allowlist (excludes mutating, disk-extract, and UI-drive tools by default).
    """
    normalized = str(backend or "").strip().lower()
    if normalized in {"zword", "zword-mcp"}:
        canonical = "zword"
        default_command = ["zword-mcp"]
        base_allowed = ZWORD_READONLY_TOOLS
        base_denied = ZWORD_DENIED_TOOLS
        default_max_tools = 48
    elif normalized in {"rea", "rea-agents"}:
        canonical = "rea"
        default_command = ["rea", "mcp"]
        base_allowed = REA_READONLY_TOOLS
        base_denied = REA_DENIED_TOOLS
        default_max_tools = DEFAULT_MAX_TOOLS
    else:
        raise ValueError(
            f"unknown RE MCP preset backend {backend!r}; expected 'zword' or 'rea'")

    name = str(server_name or canonical).strip()
    if not name:
        raise ValueError("server_name must be non-empty")

    if command is None:
        resolved_command = list(default_command)
    elif isinstance(command, str):
        resolved_command = shlex.split(command)
    else:
        resolved_command = [str(part) for part in command]
    if not resolved_command:
        raise ValueError("command must be non-empty")

    denied: list[str] = list(base_denied)
    for item in extra_denied_tools:
        token = str(item or "").strip()
        if token and token not in denied:
            denied.append(token)

    allowed: list[str] = []
    for item in (*base_allowed, *extra_allowed_tools):
        token = str(item or "").strip()
        if not token or token in allowed:
            continue
        if any(fnmatch.fnmatchcase(token, pat) for pat in denied):
            continue
        allowed.append(token)

    spec_entry: dict[str, Any] = {
        "command": resolved_command,
        "env": {str(k): str(v) for k, v in (env or {}).items()},
        "allowed_tools": allowed,
        "denied_tools": denied,
        "max_tools": default_max_tools if max_tools is None else int(max_tools),
        "max_response_bytes": (
            DEFAULT_MAX_RESPONSE_BYTES
            if max_response_bytes is None
            else int(max_response_bytes)
        ),
    }
    if cwd:
        spec_entry["cwd"] = str(cwd)

    config = {name: spec_entry}
    # Validate via parser so returned entries always satisfy MCPServerSpec invariants.
    parse_mcp_servers_config(config)
    if as_json:
        return json.dumps(config, indent=2, sort_keys=True)
    return config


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
        self.last_tool_catalog: dict[str, Any] = {}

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
    def list_tools_catalog(self) -> dict[str, Any]:
        """List allowed tools with bounded schemas and catalog metadata."""
        collected: list[dict[str, Any]] = []
        total_discovered = 0
        filtered_out = 0
        truncated = False
        cursor: str | None = None
        seen_cursors: set[str] = set()

        for _ in range(MAX_TOOL_LIST_PAGES):
            params: dict[str, Any] = {"cursor": cursor} if cursor else {}
            result = self.request("tools/list", params)
            if not isinstance(result, dict):
                break
            raw_tools = [
                tool for tool in (result.get("tools") or [])
                if isinstance(tool, dict)
            ]
            total_discovered += len(raw_tools)
            for tool in raw_tools:
                tool_name = str(tool.get("name") or "").strip()
                if not self.spec.allows_tool(tool_name):
                    filtered_out += 1
                    continue
                if len(collected) >= self.spec.max_tools:
                    truncated = True
                    continue
                collected.append(_sanitize_tool_entry(tool, self.spec.env))

            next_cursor = result.get("nextCursor") or result.get("next_cursor")
            if not next_cursor or not isinstance(next_cursor, str):
                break
            if len(collected) >= self.spec.max_tools:
                truncated = True
                break
            if next_cursor in seen_cursors:
                break
            seen_cursors.add(next_cursor)
            cursor = next_cursor
        else:
            truncated = True

        catalog = {
            "server": self.spec.name,
            "tools": collected,
            "total_discovered": total_discovered,
            "returned_count": len(collected),
            "filtered_count": filtered_out,
            "truncated": truncated,
            "max_tools": self.spec.max_tools,
            "_untrusted": True,
            "_provenance": {
                "source": "external_mcp",
                "server": self.spec.name,
                "untrusted": True,
            },
        }
        self.last_tool_catalog = catalog
        return catalog

    def list_tools(self) -> list[dict[str, Any]]:
        return list(self.list_tools_catalog()["tools"])

    def call_tool(self, name: str,
                   arguments: dict[str, Any] | None = None) -> dict[str, Any]:
        tool_name = str(name or "").strip()
        if not self.spec.allows_tool(tool_name):
            raise MCPClientError(
                f"tool {tool_name!r} is not allowed by policy for MCP server "
                f"{self.spec.name!r}")
        args = dict(arguments or {})
        result = self.request("tools/call", {
            "name": tool_name, "arguments": args})
        return _bound_call_result(
            result,
            server_name=self.spec.name,
            tool_name=tool_name,
            arguments=args,
            max_response_bytes=self.spec.max_response_bytes,
            server_env=self.spec.env,
        )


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
