"""Hermetic tests for MCP client security/RE presets and CodeGraph SAST upgrades."""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from lasr.codegraph import find_auth_middleware_outliers, find_patch_diff_siblings
from lasr.mcp_client import (
    MCPClientError,
    StdioMCPClient,
    parse_mcp_servers_config,
    re_mcp_preset,
)
from lasr.store import EventStore
from lasr.tools import HuntScope, ToolExecutor


BIG_RE_FAKE_SERVER = """import json
import os
import sys

TOOLS = [
    {"name": "binary_overview", "description": "Read binary overview",
     "inputSchema": {"type": "object", "properties": {"path": {"type": "string"}}}},
    {"name": "procedure_pseudo_code", "description": "X" * 1000,
     "inputSchema": {
         "type": "object",
         "properties": {
             f"param_{i}": {"type": "string", "description": "D" * 300}
             for i in range(30)
         },
         "required": ["param_0"],
     }},
    {"name": "read_bytes", "description": "Read bytes at address",
     "inputSchema": {"type": "object",
                     "properties": {"address": {"type": "string"},
                                    "offset": {"type": "integer"},
                                    "limit": {"type": "integer"}}}},
    {"name": "analyze_javascript_application", "description": "Static Electron ASAR graph",
     "inputSchema": {"type": "object"}},
    {"name": "inspect_android_package", "description": "Static APK manifest",
     "inputSchema": {"type": "object"}},
    {"name": "set_address_name", "description": "Mutate DB symbol name",
     "inputSchema": {"type": "object"}},
    {"name": "capture_browser_scenario", "description": "Drive UI browser",
     "inputSchema": {"type": "object"}},
    {"name": "patch_binary", "description": "Patch executable bytes",
     "inputSchema": {"type": "object"}},
]
for i in range(115):
    TOOLS.append({
        "name": f"extra_ro_tool_{i:03d}",
        "description": f"Extra tool {i}",
        "inputSchema": {"type": "object"},
    })

for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    msg = json.loads(line)
    if "id" not in msg:
        continue
    method = msg.get("method", "")
    params = msg.get("params") or {}
    if method == "initialize":
        result = {
            "protocolVersion": params.get("protocolVersion", "2025-06-18"),
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "big-re-mcp", "version": "1.0"},
        }
    elif method == "tools/list":
        cursor = params.get("cursor")
        if cursor == "page2":
            result = {"tools": TOOLS[60:]}
        else:
            result = {"tools": TOOLS[:60], "nextCursor": "page2"}
    elif method == "tools/call":
        name = params.get("name")
        args = params.get("arguments") or {}
        secret = args.get("secret", "sk-ambient-secret-token-9999")
        server_secret = os.environ.get("RE_API_TOKEN", "")
        if name == "read_bytes":
            mode = args.get("mode", "paged")
            if mode == "leak_probe":
                ambient = "sk-ambient-" + "secret-token-9999"
                text = f"ok token={ambient} env={server_secret}"
                result = {"content": [{"type": "text", "text": text}], "isError": False}
            elif mode == "small":
                text = f"ok token={secret} env={server_secret}"
                result = {"content": [{"type": "text", "text": text}], "isError": False}
            elif mode == "structured":
                result = {
                    "content": [],
                    "structuredContent": {"items": ["Z" * 3000], "nextCursor": "sc-2"},
                    "isError": False,
                }
            elif mode == "offset":
                text = ("A" * 4000) + f" leak={secret}"
                result = {"content": [{"type": "text", "text": text}], "isError": False}
            else:
                text = ("B" * 4000) + f" leak={secret} env={server_secret}"
                result = {
                    "content": [{"type": "text", "text": text}],
                    "nextCursor": "cursor-2",
                    "isError": False,
                }
        else:
            result = {
                "content": [{"type": "text", "text": f"called:{name}"}],
                "isError": False,
            }
    else:
        print(json.dumps({"jsonrpc": "2.0", "id": msg["id"],
                          "error": {"code": -32601, "message": "not found"}}), flush=True)
        continue
    print(json.dumps({"jsonrpc": "2.0", "id": msg["id"], "result": result}), flush=True)
"""


def _write_fake_re_server(tmp_path: Path) -> Path:
    path = tmp_path / "big_re_mcp.py"
    path.write_text(BIG_RE_FAKE_SERVER, encoding="utf-8")
    return path


def _git(root: Path, *args: str) -> None:
    subprocess.run(
        ["git", "-C", str(root), *args],
        check=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        shell=False,
    )


def _init_repo(path: Path) -> Path:
    path.mkdir(parents=True, exist_ok=True)
    _git(path, "init")
    _git(path, "config", "user.name", "LASR Tests")
    _git(path, "config", "user.email", "lasr-tests@example.invalid")
    return path


def test_mcp_config_parses_and_validates_policy_fields():
    servers = parse_mcp_servers_config({
        "re": {
            "command": ["python3", "server.py"],
            "allowed_tools": ["binary_overview", "read_*"],
            "denied_tools": ["read_secret"],
            "max_tools": 12,
            "max_response_bytes": 2048,
        },
        "locked": {
            "command": ["python3", "server.py"],
            "allowed_tools": [],
        },
    })
    spec = servers["re"]
    assert spec.allowed_tools == ("binary_overview", "read_*")
    assert spec.denied_tools == ("read_secret",)
    assert spec.max_tools == 12
    assert spec.max_response_bytes == 2048
    assert spec.allows_tool("binary_overview") is True
    assert spec.allows_tool("read_bytes") is True
    assert spec.allows_tool("read_secret") is False
    assert spec.allows_tool("set_address_name") is False

    # Explicit empty allowlist is fail-closed.
    assert servers["locked"].allows_tool("binary_overview") is False

    for bad in (
        {"s": {"command": ["x"], "allowed_tools": "binary_overview"}},
        {"s": {"command": ["x"], "denied_tools": [""]}},
        {"s": {"command": ["x"], "max_tools": True}},
        {"s": {"command": ["x"], "max_tools": 0}},
        {"s": {"command": ["x"], "max_response_bytes": 0}},
    ):
        with pytest.raises(ValueError):
            parse_mcp_servers_config(bad)


def test_mcp_allowlist_denylist_pagination_and_schema_capping(tmp_path):
    server_path = _write_fake_re_server(tmp_path)
    cfg = {
        "re": {
            "command": [sys.executable, str(server_path)],
            "allowed_tools": [
                "binary_overview",
                "procedure_pseudo_code",
                "set_address_name",
                "extra_ro_tool_*",
            ],
            "denied_tools": ["set_address_name", "extra_ro_tool_00*"],
            "max_tools": 4,
            "max_response_bytes": 4096,
        }
    }
    spec = parse_mcp_servers_config(cfg)["re"]
    with StdioMCPClient(spec, timeout=15) as client:
        catalog = client.list_tools_catalog()
        names = [tool["name"] for tool in catalog["tools"]]
        assert len(names) == 4
        assert names == [
            "binary_overview",
            "procedure_pseudo_code",
            "extra_ro_tool_010",
            "extra_ro_tool_011",
        ]
        assert catalog["truncated"] is True
        assert catalog["total_discovered"] >= 60
        assert catalog["_untrusted"] is True

        # Oversized description & schema on procedure_pseudo_code are bounded.
        pseudo = next(
            t for t in catalog["tools"] if t["name"] == "procedure_pseudo_code"
        )
        assert len(pseudo["description"]) <= 512
        assert pseudo["description"].endswith("...[truncated]")
        assert pseudo["inputSchema"].get("_schema_truncated") is True

        # Denied / unlisted tools are blocked locally before RPC call.
        with pytest.raises(MCPClientError):
            client.call_tool("set_address_name", {"addr": "0x1000"})
        with pytest.raises(MCPClientError):
            client.call_tool("patch_binary", {})


def test_mcp_response_bounding_redaction_and_pagination_hints(tmp_path, monkeypatch):
    server_path = _write_fake_re_server(tmp_path)
    monkeypatch.setenv("LASR_LLM_API_KEY", "sk-ambient-secret-token-9999")
    server_secret = "srv-re-secret-value-4242"

    cfg = {
        "re": {
            "command": [sys.executable, str(server_path)],
            "env": {"RE_API_TOKEN": server_secret},
            "allowed_tools": ["read_bytes"],
            "max_response_bytes": 600,
        }
    }
    spec = parse_mcp_servers_config(cfg)["re"]
    with StdioMCPClient(spec, timeout=15) as client:
        # 1) Small response: untrusted provenance + secret redaction, not truncated.
        small = client.call_tool(
            "read_bytes",
            {"mode": "small", "secret": "sk-ambient-secret-token-9999"},
        )
        assert small["truncated"] is False
        assert small["_untrusted"] is True
        assert small["_provenance"]["server"] == "re"
        assert small["_provenance"]["tool"] == "read_bytes"
        text = small["content"][0]["text"]
        assert "sk-ambient-secret-token-9999" not in text
        assert server_secret not in text
        assert "[REDACTED]" in text

        # 2) Large response with server nextCursor -> bounded + next_call preserved.
        paged = client.call_tool(
            "read_bytes",
            {"mode": "paged", "address": "0x401000", "secret": "sk-ambient-secret-token-9999"},
        )
        raw_json = json.dumps(paged, ensure_ascii=False).encode("utf-8")
        assert len(raw_json) <= 600
        assert paged["truncated"] is True
        assert paged["truncation"]["original_bytes"] > 4000
        assert paged["truncation"]["returned_bytes"] <= 600
        assert paged["next_call"]["tool"] == "read_bytes"
        assert paged["next_call"]["arguments"]["cursor"] == "cursor-2"
        assert "sk-ambient-secret-token-9999" not in json.dumps(paged)
        assert server_secret not in json.dumps(paged)

        # 3) Large response with offset/limit args -> synthesized arithmetic next_call.
        offset_res = client.call_tool(
            "read_bytes",
            {"mode": "offset", "offset": 0, "limit": 256},
        )
        assert len(json.dumps(offset_res, ensure_ascii=False).encode("utf-8")) <= 600
        assert offset_res["truncated"] is True
        assert offset_res["next_call"]["arguments"]["offset"] == 256

        # 4) StructuredContent-only response -> bounded text summary + next_call.
        structured_res = client.call_tool("read_bytes", {"mode": "structured"})
        assert len(json.dumps(structured_res, ensure_ascii=False).encode("utf-8")) <= 600
        assert structured_res["truncated"] is True
        assert structured_res["content"] and structured_res["content"][0]["text"]
        assert structured_res["next_call"]["arguments"]["cursor"] == "sc-2"

    # Executor end-to-end stores redacted evidence, enforces policy, and blocks
    # operator secret arguments at the gate.
    monkeypatch.setenv("LASR_MCP_SERVERS", json.dumps(cfg))
    store = EventStore(tmp_path / "lasr.db")
    tools = ToolExecutor(
        store=store,
        run_id="mcp-re",
        workspace=tmp_path / "ws",
        scope=HuntScope.build("http://127.0.0.1:9"),
    )
    res = tools.execute("mcp_call", {
        "server": "re",
        "tool": "read_bytes",
        "arguments": {"mode": "leak_probe"},
    })
    assert "sk-ambient-secret-token-9999" not in res["text"]
    assert server_secret not in res["text"]
    assert "[REDACTED]" in res["text"]
    blob = store.get_evidence(res["evidence_sha256"]).decode("utf-8")
    assert "sk-ambient-secret-token-9999" not in blob
    assert server_secret not in blob
    lure = tools.execute("mcp_call", {
        "server": "re",
        "tool": "read_bytes",
        "arguments": {"mode": "small", "secret": "sk-ambient-secret-token-9999"},
    })
    assert lure["error"] == "operator_secret_blocked"
    blocked = tools.execute("mcp_call", {
        "server": "re",
        "tool": "set_address_name",
        "arguments": {},
    })
    assert blocked["error"] == "mcp_error"
    store.close()


def test_re_mcp_preset_zword_and_rea(tmp_path, monkeypatch):
    zword_cfg = re_mcp_preset("zword")
    zword_spec = parse_mcp_servers_config(zword_cfg)["zword"]
    assert zword_spec.allows_tool("inspect_binary") is True
    assert zword_spec.allows_tool("diff_binaries") is True
    assert zword_spec.allows_tool("emulate_function") is True
    assert zword_spec.allows_tool("read_bytes") is True
    assert zword_spec.allows_tool("patch_binary") is False
    assert zword_spec.allows_tool("write_bytes") is False
    assert zword_spec.allows_tool("shell_exec") is False
    assert zword_spec.max_tools <= 64

    rea_json = re_mcp_preset("rea", as_json=True)
    assert isinstance(rea_json, str)
    rea_spec = parse_mcp_servers_config(rea_json)["rea"]
    assert rea_spec.allows_tool("binary_overview") is True
    assert rea_spec.allows_tool("procedure_pseudo_code") is True
    assert rea_spec.allows_tool("analyze_javascript_application") is True
    assert rea_spec.allows_tool("inspect_android_package") is True
    assert rea_spec.allows_tool("inspect_android_method") is True
    assert rea_spec.allows_tool("inspect_electron_page") is True
    # Mutating and UI-drive tools excluded by default.
    for blocked_tool in (
        "set_address_name",
        "annotate_native_function",
        "set_bookmark",
        "goto_address",
        "capture_browser_scenario",
        "capture_electron_scenario",
        "observe_native_calls",
        "extract_artifact",
        "export_evidence_bundle",
    ):
        assert rea_spec.allows_tool(blocked_tool) is False

    # Custom preset overrides and unknown backend validation.
    custom = re_mcp_preset(
        "rea",
        server_name="rea_ro",
        command=[sys.executable, str(_write_fake_re_server(tmp_path))],
        extra_denied_tools=["read_bytes"],
        max_tools=10,
    )
    custom_spec = parse_mcp_servers_config(custom)["rea_ro"]
    assert custom_spec.allows_tool("read_bytes") is False
    assert custom_spec.max_tools == 10

    monkeypatch.setenv("LASR_MCP_SERVERS", json.dumps(custom))
    store = EventStore(tmp_path / "rea.db")
    tools = ToolExecutor(
        store=store,
        run_id="rea-preset",
        workspace=tmp_path / "ws_rea",
        scope=HuntScope.build("http://127.0.0.1:9"),
    )
    listed = tools.execute("mcp_list_tools", {"server": "rea_ro"})
    tool_names = {t["name"] for t in listed["tools"]}
    assert "binary_overview" in tool_names
    assert "analyze_javascript_application" in tool_names
    assert "inspect_android_package" in tool_names
    assert "set_address_name" not in tool_names
    assert "capture_browser_scenario" not in tool_names
    assert "read_bytes" not in tool_names
    store.close()

    with pytest.raises(ValueError):
        re_mcp_preset("nonexistent-re-backend")


def test_find_auth_middleware_outliers_fastapi_and_flask(tmp_path):
    repo = tmp_path / "py_service"
    (repo / "api").mkdir(parents=True)
    (repo / "web").mkdir(parents=True)

    (repo / "api" / "users.py").write_text(
        """from fastapi import APIRouter, Depends

router = APIRouter(prefix="/users")

def get_current_user():
    return {"id": 1}

@router.get("/health")
def health():
    return {"ok": True}

@router.post("/login")
def login():
    return {"token": "x"}

@router.get("/")
def list_users(user=Depends(get_current_user)):
    return []

@router.post("/")
def create_user(payload: dict, user=Depends(get_current_user)):
    return payload

@router.delete("/{user_id}")
def delete_user(user_id: int):
    return {"deleted": user_id}
""",
        encoding="utf-8",
    )

    (repo / "web" / "orders.py").write_text(
        """from flask import Flask
from auth import login_required

app = Flask(__name__)

@app.get("/healthz")
def healthz():
    return "ok"

@app.get("/metrics")
def metrics():
    return "m"

@app.post("/register")
def register():
    return "reg"

@app.post("/logout")
def logout():
    return "out"

@app.post("/signup")
def signup():
    return "up"

@app.get("/ping")
def ping():
    return "pong"

@app.get("/ready")
def ready():
    return "ready"

@app.route("/orders", methods=["GET"])
@login_required
def list_orders():
    return []

@app.post("/orders/create")
@login_required
def create_order():
    return {"ok": True}

@app.post("/orders/refund")
def refund_order():
    return {"refunded": True}
""",
        encoding="utf-8",
    )

    # Separate public-only router should not produce false positives.
    (repo / "api" / "public.py").write_text(
        """from fastapi import APIRouter

public_router = APIRouter(prefix="/public")

@public_router.get("/catalog")
def catalog():
    return []

@public_router.get("/status")
def status():
    return {"ok": True}
""",
        encoding="utf-8",
    )

    findings = find_auth_middleware_outliers(repo)
    found_targets = {(item["file"], item["method"], item["path"]) for item in findings}
    assert ("api/users.py", "DELETE", "/users/{user_id}") in found_targets
    assert ("web/orders.py", "POST", "/orders/refund") in found_targets
    assert len(findings) == 2

    users_finding = next(f for f in findings if f["file"] == "api/users.py")
    assert users_finding["peer_auth_markers"] == ["Depends(get_current_user)"]
    assert users_finding["confidence"] == "high"
    assert "router" in users_finding["router"]
    assert users_finding["line"] > 0
    assert users_finding["reason"]

    orders_finding = next(f for f in findings if f["file"] == "web/orders.py")
    assert orders_finding["peer_auth_markers"] == ["login_required"]
    assert orders_finding["confidence"] == "high"


def test_find_auth_middleware_outliers_express_and_go(tmp_path):
    repo = tmp_path / "polyglot_api"
    (repo / "js").mkdir(parents=True)
    (repo / "go").mkdir(parents=True)

    (repo / "js" / "server.js").write_text(
        """const express = require("express");
const app = express();

app.get("/health", (req, res) => res.send("ok"));
app.post("/login", (req, res) => res.send("ok"));

app.get("/api/items", requireAuth, (req, res) => res.json([]));
app.post("/api/items", authMiddleware, (req, res) => res.json({}));
app.delete("/api/items/:id", (req, res) => res.json({ deleted: true }));

const admin = express.Router();
admin.get("/audit-dump", (req, res) => res.json({ leak: true }));
admin.use(authenticate);
admin.get("/settings", (req, res) => res.json({}));
admin.post("/settings", (req, res) => res.json({}));
""",
        encoding="utf-8",
    )

    (repo / "go" / "routes.go").write_text(
        """package main

func registerRoutes(r *Router) {
    api := r.Group("/api")
    api.GET("/healthz", healthHandler)
    api.GET("/profile", AuthMiddleware(), getProfile)
    api.POST("/profile", AuthMiddleware(), updateProfile)
    api.DELETE("/account", deleteAccount)
}
""",
        encoding="utf-8",
    )

    findings = find_auth_middleware_outliers(repo)
    found = {(item["file"], item["method"], item["path"]) for item in findings}
    assert ("js/server.js", "DELETE", "/api/items/:id") in found
    assert ("js/server.js", "GET", "/audit-dump") in found
    assert ("go/routes.go", "DELETE", "/api/account") in found
    assert all(
        item["path"] not in {"/health", "/login", "/api/healthz"}
        for item in findings
    )


def test_find_patch_diff_siblings_real_git_repo_and_ref_validation(tmp_path):
    repo = _init_repo(tmp_path / "vuln_repo")
    (repo / "handlers").mkdir()

    (repo / "handlers" / "files.py").write_text(
        """import os

BASE_DIR = "/srv/data"

def download_file(name):
    target = os.path.join(BASE_DIR, name)
    with open(target, "rb") as handle:
        return handle.read()

def export_report(name):
    target = os.path.join(BASE_DIR, name)
    with open(target, "rb") as handle:
        return handle.read()

def format_label(name):
    return name.strip().upper()
""",
        encoding="utf-8",
    )
    (repo / "handlers" / "audit.py").write_text(
        """import os

BASE_DIR = "/srv/audit"

def read_audit_log(name):
    target = os.path.join(BASE_DIR, name)
    with open(target, "rb") as handle:
        return handle.read()

def safe_read_log(name):
    base = os.path.realpath(BASE_DIR)
    target = os.path.realpath(os.path.join(base, name))
    if not target.startswith(base + os.sep):
        raise ValueError("traversal")
    with open(target, "rb") as handle:
        return handle.read()
""",
        encoding="utf-8",
    )
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "initial vulnerable handlers")

    # Security fix commit patches download_file only, leaving siblings unpatched.
    (repo / "handlers" / "files.py").write_text(
        """import os

BASE_DIR = "/srv/data"

def download_file(name):
    base = os.path.realpath(BASE_DIR)
    target = os.path.realpath(os.path.join(base, name))
    if not target.startswith(base + os.sep):
        raise ValueError("invalid path")
    with open(target, "rb") as handle:
        return handle.read()

def export_report(name):
    target = os.path.join(BASE_DIR, name)
    with open(target, "rb") as handle:
        return handle.read()

def format_label(name):
    return name.strip().upper()
""",
        encoding="utf-8",
    )
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "fix path traversal in download_file")

    report = find_patch_diff_siblings(repo)
    assert report["changed_files"] == ["handlers/files.py"]
    assert report["guards"]
    assert report["guards"][0]["function"] == "download_file"
    assert "startswith" in report["guards"][0]["tokens"]
    assert "realpath" in report["guards"][0]["tokens"]

    siblings = {(s["file"], s["function"]): s for s in report["siblings"]}
    assert ("handlers/files.py", "export_report") in siblings
    assert ("handlers/audit.py", "read_audit_log") in siblings
    assert ("handlers/files.py", "format_label") not in siblings
    assert ("handlers/audit.py", "safe_read_log") not in siblings

    sib_export = siblings[("handlers/files.py", "export_report")]
    assert sib_export["confidence"] == "high"
    assert "startswith" in sib_export["missing_guards"]
    assert "open" in sib_export["shared_sinks"]

    # Ref-injection and invalid ref rejection.
    for bad_ref in (
        "--upload-pack=touch /tmp/pwned",
        "-c",
        "-n",
        "HEAD --stat",
        "HEAD~1..HEAD",
        "HEAD\n--flag",
        "",
    ):
        with pytest.raises(ValueError):
            find_patch_diff_siblings(repo, base_ref=bad_ref)
        with pytest.raises(ValueError):
            find_patch_diff_siblings(repo, target_ref=bad_ref)

    with pytest.raises(ValueError):
        find_patch_diff_siblings(repo, base_ref="nonexistent_ref_xyz")
    with pytest.raises(ValueError):
        find_patch_diff_siblings(tmp_path / "not_a_repo")


def test_find_patch_diff_siblings_auth_and_constant_time(tmp_path):
    repo = _init_repo(tmp_path / "auth_crypto_repo")
    (repo / "service.py").write_text(
        """import hmac

def update_account(db, user, data):
    return db.execute("UPDATE accounts SET name=?", (data,))

def delete_account(db, user, account_id):
    return db.execute("DELETE FROM accounts WHERE id=?", (account_id,))

def verify_webhook(sig, expected_sig):
    return sig == expected_sig

def verify_api_token(token, expected_token):
    return token == expected_token
""",
        encoding="utf-8",
    )
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "baseline")

    (repo / "service.py").write_text(
        """import hmac

def update_account(db, user, data):
    if not check_permission(user, "write"):
        raise PermissionError("forbidden")
    return db.execute("UPDATE accounts SET name=?", (data,))

def delete_account(db, user, account_id):
    return db.execute("DELETE FROM accounts WHERE id=?", (account_id,))

def verify_webhook(sig, expected_sig):
    return hmac.compare_digest(sig, expected_sig)

def verify_api_token(token, expected_token):
    return token == expected_token
""",
        encoding="utf-8",
    )
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "fix permission check and timing comparison")

    report = find_patch_diff_siblings(repo)
    found = {item["function"]: item for item in report["siblings"]}
    assert "delete_account" in found
    assert "check_permission" in found["delete_account"]["missing_guards"]
    assert "verify_api_token" in found
    assert found["verify_api_token"]["missing_guards"] == ["hmac.compare_digest"]
    assert "update_account" not in found
    assert "verify_webhook" not in found


def test_find_auth_middleware_outliers_nextjs_app_router(tmp_path):
    repo = tmp_path / "next_app"
    (repo / "app" / "api" / "admin" / "users").mkdir(parents=True)
    (repo / "app" / "api" / "admin" / "audit").mkdir(parents=True)
    (repo / "app" / "api" / "admin" / "delete").mkdir(parents=True)
    (repo / "app" / "api" / "admin" / "health").mkdir(parents=True)

    (repo / "app" / "api" / "admin" / "users" / "route.ts").write_text(
        """export async function GET(req: Request) {
  const session = await getServerSession();
  if (!session) return new Response("unauthorized", { status: 401 });
  return Response.json([]);
}
""",
        encoding="utf-8",
    )
    (repo / "app" / "api" / "admin" / "audit" / "route.ts").write_text(
        """export async function POST(req: Request) {
  const user = await requireAuth(req);
  return Response.json({ user });
}
""",
        encoding="utf-8",
    )
    (repo / "app" / "api" / "admin" / "delete" / "route.ts").write_text(
        """export async function DELETE(req: Request) {
  return Response.json({ deleted: true });
}
""",
        encoding="utf-8",
    )
    (repo / "app" / "api" / "admin" / "health" / "route.ts").write_text(
        """export async function GET() {
  return Response.json({ ok: true });
}
""",
        encoding="utf-8",
    )

    findings = find_auth_middleware_outliers(repo)
    assert [(f["method"], f["path"]) for f in findings] == [
        ("DELETE", "/api/admin/delete")
    ]


def test_find_patch_diff_siblings_js_xss_sanitization(tmp_path):
    repo = _init_repo(tmp_path / "js_xss_repo")
    (repo / "ui").mkdir()
    (repo / "ui" / "render.js").write_text(
        """function renderComment(el, text) {
  el.innerHTML = text;
}

function renderBio(el, bio) {
  el.innerHTML = bio;
}
""",
        encoding="utf-8",
    )
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "initial")

    (repo / "ui" / "render.js").write_text(
        """function renderComment(el, text) {
  el.innerHTML = DOMPurify.sanitize(text);
}

function renderBio(el, bio) {
  el.innerHTML = bio;
}
""",
        encoding="utf-8",
    )
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "sanitize comment HTML")

    report = find_patch_diff_siblings(repo)
    assert len(report["siblings"]) == 1
    sib = report["siblings"][0]
    assert sib["function"] == "renderBio"
    assert "sanitize" in sib["missing_guards"]
    assert "innerHTML" in sib["shared_sinks"]
