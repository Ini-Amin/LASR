"""Codemode child process: runs one model-written script.

Protocol (JSON lines): parent sends one init line {"code", "timeout"} on
stdin. Tool functions in the script send {"id", "tool", "args"} lines on
stdout and block for the matching response line on stdin. print() is
captured and streamed back as {"notify": "stdout", "text": ...} lines so
partial output survives a timeout kill. One final {"done": true, ...}
line ends the run.

This is defense in depth, not a security sandbox: AST checks and limited
builtins reduce accidents, but the script runs with operator privileges,
the same trust level as the shell tool. All enforcement (scope,
identification header, counterdeception, evidence, budgets) happens in
the parent, which executes every inner call through ToolExecutor.execute.
"""
from __future__ import annotations

import ast
import builtins
import json
import re
import sys
import traceback
import types
from typing import Any

ALLOWED_IMPORTS = {
    "math", "json", "re", "collections", "itertools", "statistics",
    "urllib.parse", "base64", "hashlib", "datetime", "time",
}
BANNED_NAMES = {
    "open", "eval", "exec", "compile", "__import__", "input",
    "breakpoint", "help", "globals", "locals", "vars",
    "getattr", "delattr", "setattr", "__builtins__",
    "copyright", "credits", "license", "exit", "quit",
}
BANNED_IMPORT_NAMES = frozenset({
    "sys", "os", "builtins", "subprocess", "socket", "importlib",
    "io", "ctypes", "shutil", "pathlib", "signal", "threading",
    "multiprocessing", "posix", "nt", "marshal", "pickle",
})
BANNED_ATTRIBUTE_NAMES = frozenset({
    "sys", "os", "builtins", "modules", "globals", "func_globals",
    "subclasses", "mro", "gi_frame", "cr_frame", "ag_frame", "tb_frame",
    "f_builtins", "f_globals", "f_locals", "f_back", "f_code", "f_lasti",
    "f_trace", "f_lineno", "format_map",
})
_FORMAT_ATTR_TRAVERSAL_RE = re.compile(r"\{[^{}]*(?:\._|\.__|\[['\"]?__)")
EXPOSED_TOOL_NAMES = frozenset({
    "http_request", "identity_diff", "auth_diff", "http_burst",
    "recon_surface", "list_playbooks", "run_playbook", "attack_chain",
    "oob_issue", "oob_poll", "read_file", "write_file", "record_finding",
    "abstain", "add_note", "search_trace", "inspect_evidence",
    "fetch_source", "knowledge_retrieve", "search_packs", "read_pack",
    "payload_lookup", "compose_payload", "research_search",
    "research_scrape", "waf_evasion_probe", "mcp_list_tools", "mcp_call",
    "browser", "credential_status", "inbox_alias",
    "inbox_find_verification", "inbox_triager_updates",
})


def check_script(code: str) -> str | None:
    """AST gate: return a rejection reason, or None when the script may run."""
    try:
        tree = ast.parse(code)
    except SyntaxError as exc:
        return f"syntax_error: {exc.msg} (line {exc.lineno})"
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name not in ALLOWED_IMPORTS:
                    return f"import_not_allowed: {alias.name}"
        elif isinstance(node, ast.ImportFrom):
            module = node.module or ""
            if module not in ALLOWED_IMPORTS and module != "urllib":
                return f"import_not_allowed: {module}"
            for alias in node.names:
                if alias.name == "*":
                    return f"star_import_not_allowed: {module}"
                if module == "urllib" and alias.name != "parse":
                    return f"import_name_not_allowed: {module}.{alias.name}"
                if alias.name in BANNED_IMPORT_NAMES or alias.name.startswith("_"):
                    return f"import_name_not_allowed: {alias.name}"
        elif isinstance(node, ast.Name) and node.id in BANNED_NAMES:
            return f"name_not_allowed: {node.id}"
        elif isinstance(node, ast.Attribute):
            if node.attr.startswith("__"):
                return f"dunder_access_not_allowed: {node.attr}"
            if node.attr in BANNED_ATTRIBUTE_NAMES:
                return f"attribute_not_allowed: {node.attr}"
            if node.attr.startswith("_"):
                return f"private_attribute_not_allowed: {node.attr}"
        elif isinstance(node, ast.MatchClass):
            for kwd in node.kwd_attrs:
                if kwd.startswith("__"):
                    return f"dunder_access_not_allowed: {kwd}"
                if kwd in BANNED_ATTRIBUTE_NAMES:
                    return f"attribute_not_allowed: {kwd}"
                if kwd.startswith("_"):
                    return f"private_attribute_not_allowed: {kwd}"
        elif isinstance(node, ast.Call):
            func = node.func
            if isinstance(func, ast.Attribute) and func.attr == "format":
                if isinstance(func.value, ast.Constant) and isinstance(func.value.value, str):
                    if _FORMAT_ATTR_TRAVERSAL_RE.search(func.value.value):
                        return "format_attribute_traversal_not_allowed"
                else:
                    return "dynamic_format_not_allowed"
    return None


def _send(payload: dict) -> None:
    sys.stdout.write(json.dumps(payload) + "\n")
    sys.stdout.flush()


class _Rpc:
    def __init__(self) -> None:
        self._next_id = 0

    def call(self, tool: str, args: dict):
        self._next_id += 1
        _send({"id": self._next_id, "tool": tool, "args": args})
        line = sys.stdin.readline()
        if not line:
            return {"error": "codemode_parent_gone", "tool": tool}
        response = json.loads(line)
        return response.get("result")


def _apply_rlimits(timeout: float, sandbox: dict | None = None) -> None:
    try:
        import resource
    except ImportError:
        return
    sandbox = sandbox or {}
    cpu = sandbox.get("cpu_seconds")
    memory = sandbox.get("memory_bytes")
    file_size = sandbox.get("file_size_bytes")
    open_files = sandbox.get("open_files")
    processes = sandbox.get("processes")
    limits = [
        (resource.RLIMIT_CPU, max(1, int(cpu if cpu is not None else int(timeout) + 1))),
        (resource.RLIMIT_AS, int(memory if memory is not None else 512 * 1024 * 1024)),
        (resource.RLIMIT_FSIZE, int(file_size if file_size is not None else 16 * 1024 * 1024)),
        (resource.RLIMIT_NOFILE, int(open_files if open_files is not None else 64)),
    ]
    if hasattr(resource, "RLIMIT_NPROC"):
        limits.append((resource.RLIMIT_NPROC,
                       int(processes) if processes is not None else 0))
    for kind, value in limits:
        try:
            resource.setrlimit(kind, (value, value))
        except (ValueError, OSError):
            pass


def main() -> None:
    init_line = sys.stdin.readline()
    if not init_line:
        return
    init = json.loads(init_line)
    code = str(init.get("code") or "")
    timeout = float(init.get("timeout") or 120)
    _apply_rlimits(timeout, init.get("sandbox"))
    rpc = _Rpc()

    def script_print(*args, sep=" ", end="\n", **_kwargs):
        text = sep.join(str(a) for a in args) + end
        _send({"notify": "stdout", "text": text})

    def http_request(method, url, headers=None, body=None,
                     follow_redirects=True, timeout=30, max_bytes=65536,
                     identity=None, tls_impersonate=None):
        payload = {
            "method": method, "url": url, "headers": headers, "body": body,
            "follow_redirects": follow_redirects, "timeout": timeout,
            "max_bytes": max_bytes}
        if identity is not None:
            payload["identity"] = identity
        if tls_impersonate is not None:
            payload["tls_impersonate"] = tls_impersonate
        return rpc.call("http_request", payload)

    def identity_diff(url, identities=None, method="GET", headers=None,
                      body=None, follow_redirects=True, timeout=30,
                      max_bytes=65536, tls_impersonate=None):
        payload = {
            "method": method, "url": url, "headers": headers, "body": body,
            "follow_redirects": follow_redirects, "timeout": timeout,
            "max_bytes": max_bytes}
        if identities is not None:
            payload["identities"] = list(identities)
        if tls_impersonate is not None:
            payload["tls_impersonate"] = tls_impersonate
        return rpc.call("identity_diff", payload)

    def auth_diff(url, identities=None, method="GET", headers=None, body=None,
                  include_anonymous=False, setup_steps=None,
                  denied_identities=None, allowed_identities=None,
                  follow_redirects=True, timeout=30, max_bytes=65536,
                  tls_impersonate=None):
        payload = {
            "method": method, "url": url, "headers": headers, "body": body,
            "follow_redirects": follow_redirects, "timeout": timeout,
            "max_bytes": max_bytes}
        for key, value in (("identities", identities),
                           ("include_anonymous", include_anonymous),
                           ("setup_steps", setup_steps),
                           ("denied_identities", denied_identities),
                           ("allowed_identities", allowed_identities),
                           ("tls_impersonate", tls_impersonate)):
            if value is not None and value is not False:
                payload[key] = value
        return rpc.call("auth_diff", payload)

    def http_burst(url, count=5, method="GET", headers=None, body=None,
                   identity=None, delay_ms=0, follow_redirects=True,
                   timeout=30, max_bytes=65536, tls_impersonate=None):
        payload = {
            "method": method, "url": url, "count": count,
            "delay_ms": delay_ms, "follow_redirects": follow_redirects,
            "timeout": timeout, "max_bytes": max_bytes}
        if headers is not None:
            payload["headers"] = headers
        if body is not None:
            payload["body"] = body
        if identity is not None:
            payload["identity"] = identity
        if tls_impersonate is not None:
            payload["tls_impersonate"] = tls_impersonate
        return rpc.call("http_burst", payload)

    def recon_surface(url, identity=None, timeout=30, max_bytes=65536):
        payload = {"url": url, "timeout": timeout, "max_bytes": max_bytes}
        if identity is not None:
            payload["identity"] = identity
        return rpc.call("recon_surface", payload)

    def list_playbooks():
        return rpc.call("list_playbooks", {})

    def run_playbook(name, url, identity=None, params=None, dry_run=False):
        payload = {"name": name, "url": url, "dry_run": dry_run}
        if identity is not None:
            payload["identity"] = identity
        if params is not None:
            payload["params"] = dict(params)
        return rpc.call("run_playbook", payload)

    def attack_chain():
        return rpc.call("attack_chain", {})

    def mcp_list_tools(server, timeout=30):
        return rpc.call("mcp_list_tools", {"server": server,
                                             "timeout": timeout})

    def mcp_call(server, tool, arguments=None, timeout=60):
        payload = {"server": server, "tool": tool, "timeout": timeout}
        if arguments is not None:
            payload["arguments"] = arguments
        return rpc.call("mcp_call", payload)

    def waf_evasion_probe(url, paths=None, max_variants=24, timeout=30):
        payload = {"url": url, "max_variants": max_variants,
                   "timeout": timeout}
        if paths is not None:
            payload["paths"] = list(paths)
        return rpc.call("waf_evasion_probe", payload)

    def oob_issue(label=""):
        return rpc.call("oob_issue", {"label": label})

    def oob_poll(url, headers=None, timeout=30, max_bytes=65536):
        payload = {"url": url, "timeout": timeout, "max_bytes": max_bytes}
        if headers is not None:
            payload["headers"] = headers
        return rpc.call("oob_poll", payload)

    def read_file(path):
        return rpc.call("read_file", {"path": path})

    def write_file(path, content):
        return rpc.call("write_file", {"path": path, "content": content})

    def record_finding(title, severity, description="", evidence="",
                       verification_method="", verified=False,
                       evidence_sha256="", evidence_quote="",
                       caller_privilege="", upstream_verified=False,
                       stubbed_components=None, negative_control_sha256="",
                       replay_request=None, source_refs=None,
                       claimed_status=None, claimed_confidence=None):
        payload = {
            "title": title, "severity": severity, "description": description,
            "evidence": evidence, "verification_method": verification_method,
            "verified": verified, "evidence_sha256": evidence_sha256,
            "evidence_quote": evidence_quote,
            "caller_privilege": caller_privilege,
            "upstream_verified": upstream_verified,
            "stubbed_components": list(stubbed_components or []),
            "negative_control_sha256": negative_control_sha256}
        if replay_request is not None:
            payload["replay_request"] = replay_request
        if source_refs is not None:
            payload["source_refs"] = list(source_refs)
        if claimed_status is not None:
            payload["claimed_status"] = claimed_status
        if claimed_confidence is not None:
            payload["claimed_confidence"] = claimed_confidence
        return rpc.call("record_finding", payload)

    def abstain(reason, missing_evidence=None, status="insufficient_evidence"):
        payload = {"reason": reason,
                   "status": status}
        if missing_evidence is not None:
            payload["missing_evidence"] = list(missing_evidence)
        return rpc.call("abstain", payload)

    def add_note(text, category="note", kind=None, source="",
                 confidence="", evidence_sha256="", evidence_quote="",
                 identity="", method="", endpoint="", status=None,
                 conditions=None, untested_identities=None, verdict=""):
        payload = {"text": text, "category": category}
        if kind is not None:
            payload["kind"] = kind
        if source:
            payload["source"] = source
        if confidence:
            payload["confidence"] = confidence
        if evidence_sha256:
            payload["evidence_sha256"] = evidence_sha256
        if evidence_quote:
            payload["evidence_quote"] = evidence_quote
        if identity:
            payload["identity"] = identity
        if method:
            payload["method"] = method
        if endpoint:
            payload["endpoint"] = endpoint
        if status is not None:
            payload["status"] = status
        if conditions:
            payload["conditions"] = conditions
        if untested_identities:
            payload["untested_identities"] = list(untested_identities)
        if verdict:
            payload["verdict"] = verdict
        return rpc.call("add_note", payload)

    def search_trace(query="", tool="", intent_id="", kind="", limit=10,
                     max_snippet=400):
        payload = {"query": query, "limit": limit, "max_snippet": max_snippet}
        if tool:
            payload["tool"] = tool
        if intent_id:
            payload["intent_id"] = intent_id
        if kind:
            payload["kind"] = kind
        return rpc.call("search_trace", payload)

    def inspect_evidence(sha256_or_path, query="", regex="", start=0,
                         length=4000, json_path=""):
        payload = {"sha256_or_path": sha256_or_path, "start": start,
                   "length": length}
        if query:
            payload["query"] = query
        if regex:
            payload["regex"] = regex
        if json_path:
            payload["json_path"] = json_path
        return rpc.call("inspect_evidence", payload)

    def fetch_source(name="", query="", max_chunks=3, timeout=30,
                     max_bytes=524288):
        payload = {"max_chunks": max_chunks, "timeout": timeout,
                   "max_bytes": max_bytes}
        if name:
            payload["name"] = name
        if query:
            payload["query"] = query
        return rpc.call("fetch_source", payload)

    def knowledge_retrieve(query, bug_class="", max_chunks=3):
        payload = {"query": query, "max_chunks": max_chunks}
        if bug_class:
            payload["bug_class"] = bug_class
        return rpc.call("knowledge_retrieve", payload)

    def search_packs(query, pack="", domain="", limit=5):
        payload = {"query": query, "limit": limit}
        if pack:
            payload["pack"] = pack
        if domain:
            payload["domain"] = domain
        return rpc.call("search_packs", payload)

    def read_pack(item_id, query="", offset=0, max_chars=4000):
        payload = {"item_id": item_id, "offset": offset, "max_chars": max_chars}
        if query:
            payload["query"] = query
        return rpc.call("read_pack", payload)

    def payload_lookup(bug_class, context="", tech="", waf="", limit=5):
        payload = {"bug_class": bug_class, "limit": limit}
        if context:
            payload["context"] = context
        if tech:
            payload["tech"] = tech
        if waf:
            payload["waf"] = waf
        return rpc.call("payload_lookup", payload)

    def compose_payload(bug_class, snippet="", char_left="", char_right="",
                        encoding="none", waf=""):
        payload = {"bug_class": bug_class, "encoding": encoding}
        if snippet:
            payload["snippet"] = snippet
        if char_left:
            payload["char_left"] = char_left
        if char_right:
            payload["char_right"] = char_right
        if waf:
            payload["waf"] = waf
        return rpc.call("compose_payload", payload)

    def research_search(query, num_results=3):
        return rpc.call("research_search", {
            "query": query, "num_results": num_results})

    def research_scrape(url, max_chars=8000):
        return rpc.call("research_scrape", {
            "url": url, "max_chars": max_chars})

    def browser(action, **kwargs):
        return rpc.call("browser", {"action": action, **kwargs})

    def credential_status():
        return rpc.call("credential_status", {})

    def inbox_alias(tag=""):
        return rpc.call("inbox_alias", {"tag": tag})

    def inbox_find_verification(to_address="", sender="", subject_contains="",
                                since_seconds=900, wait_seconds=0):
        return rpc.call("inbox_find_verification", {
            "to_address": to_address,
            "sender": sender,
            "subject_contains": subject_contains,
            "since_seconds": since_seconds,
            "wait_seconds": wait_seconds,
        })

    def inbox_triager_updates(senders=None, max_messages=50):
        payload = {"max_messages": max_messages}
        if senders is not None:
            payload["senders"] = list(senders)
        return rpc.call("inbox_triager_updates", payload)

    def _wrap_safe_module(mod: Any, fullname: str) -> Any:
        if not isinstance(mod, types.ModuleType):
            return mod
        proxy = types.ModuleType(fullname)
        for attr in dir(mod):
            if attr.startswith("_") or attr in BANNED_IMPORT_NAMES:
                continue
            try:
                val = getattr(mod, attr)
            except Exception:
                continue
            if isinstance(val, types.ModuleType):
                if fullname == "urllib" and attr == "parse":
                    setattr(proxy, "parse", _wrap_safe_module(val, "urllib.parse"))
                continue
            setattr(proxy, attr, val)
        return proxy

    def safe_import(name, globals=None, locals=None, fromlist=(), level=0):
        if type(name) is not str:
            raise ImportError("import name must be a plain str")
        if level:
            raise ImportError("relative imports are not allowed")
        if fromlist is None:
            fromlist = ()
        if not isinstance(fromlist, (tuple, list)) or any(
                type(req) is not str for req in fromlist):
            raise ImportError("import fromlist must contain plain str entries")
        if name not in ALLOWED_IMPORTS and not any(
                module.startswith(name + ".") for module in ALLOWED_IMPORTS):
            raise ImportError(f"import_not_allowed: {name}")
        for req in fromlist:
            if req == "*" or (name == "urllib" and req != "parse") \
                    or req in BANNED_IMPORT_NAMES or req.startswith("_"):
                raise ImportError(f"import_name_not_allowed: {name}.{req}")
        raw_mod = builtins.__import__(name, globals, locals, fromlist, level)
        actual = str(getattr(raw_mod, "__name__", ""))
        if actual not in ALLOWED_IMPORTS and actual != "urllib":
            raise ImportError(f"import_not_allowed: {actual or name}")
        if name == "urllib" and fromlist and "parse" in fromlist:
            return _wrap_safe_module(raw_mod, "urllib")
        if name == "urllib.parse" and not fromlist:
            # Python returns top-level `urllib` for `import urllib.parse`
            return _wrap_safe_module(raw_mod, "urllib")
        return _wrap_safe_module(raw_mod, name)

    safe_builtins = {
        name: getattr(builtins, name)
        for name in dir(builtins)
        if name not in BANNED_NAMES and not name.startswith("__")
    }
    safe_builtins["__import__"] = safe_import
    safe_builtins["print"] = script_print
    namespace: dict = {
        "__builtins__": safe_builtins,
        "http_request": http_request,
        "identity_diff": identity_diff,
        "auth_diff": auth_diff,
        "http_burst": http_burst,
        "recon_surface": recon_surface,
        "list_playbooks": list_playbooks,
        "run_playbook": run_playbook,
        "attack_chain": attack_chain,
        "oob_issue": oob_issue,
        "oob_poll": oob_poll,
        "read_file": read_file,
        "write_file": write_file,
        "record_finding": record_finding,
        "abstain": abstain,
        "add_note": add_note,
        "search_trace": search_trace,
        "inspect_evidence": inspect_evidence,
        "search_packs": search_packs,
        "read_pack": read_pack,
        "payload_lookup": payload_lookup,
        "compose_payload": compose_payload,
        "research_search": research_search,
        "research_scrape": research_scrape,
        "waf_evasion_probe": waf_evasion_probe,
        "mcp_list_tools": mcp_list_tools,
        "mcp_call": mcp_call,
        "fetch_source": fetch_source,
        "knowledge_retrieve": knowledge_retrieve,
        "browser": browser,
        "credential_status": credential_status,
        "inbox_alias": inbox_alias,
        "inbox_find_verification": inbox_find_verification,
        "inbox_triager_updates": inbox_triager_updates,
    }
    status = "ok"
    error = ""
    try:
        exec(compile(code, "<codemode>", "exec"), namespace)  # noqa: S102
    except BaseException:  # script errors return to the model, loop continues
        status = "error"
        error = traceback.format_exc()[-2000:]
    result = namespace.get("result")
    result_error = ""
    if result is not None:
        try:
            json.dumps(result)
        except (TypeError, ValueError) as exc:
            result_error = f"result is not JSON-serializable: {exc}"
            result = None
    _send({"done": True, "status": status, "result": result,
           "result_error": result_error, "error": error})


if __name__ == "__main__":
    main()
