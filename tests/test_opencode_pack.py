"""OpenCode pack: template validity and harness MCP stdio smoke."""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACK = ROOT / "opencode"


def _frontmatter(path: Path) -> str:
    text = path.read_text(encoding="utf-8")
    assert text.startswith("---\n"), f"{path} missing frontmatter"
    return text.split("---\n", 2)[1]


def test_pack_files_exist():
    for rel in ("agent/lasr-hunter.md", "command/hunt.md",
                "command/xss.md", "command/status.md", "opencode.json",
                "README.md", "batteries.md", "vrt-matrix.md"):
        assert (PACK / rel).is_file(), rel


def test_agent_profile_frontmatter_and_rules():
    path = PACK / "agent/lasr-hunter.md"
    front = _frontmatter(path)
    assert "description:" in front
    assert "mode: primary" in front
    assert "permissions:" in front
    body = path.read_text(encoding="utf-8").lower()
    for keyword in ("scope", "negative control", "two-judge",
                    "never blind-submit", "human-only", "create_run",
                    "record_finding"):
        assert keyword in body, keyword


def test_commands_frontmatter_and_arguments():
    for name in ("hunt", "xss", "status"):
        path = PACK / "command" / f"{name}.md"
        front = _frontmatter(path)
        assert "description:" in front
        assert "agent: lasr-hunter" in front
        assert "$ARGUMENTS" in path.read_text(encoding="utf-8")


def test_opencode_json_registers_harness_mcp():
    config = json.loads((PACK / "opencode.json").read_text(encoding="utf-8"))
    server = config["mcp"]["lasr"]
    assert server["type"] == "local"
    assert server["command"][:3] == ["lasr", "harness", "mcp"]
    assert "--db" in server["command"]
    assert server["enabled"] is True


def test_harness_mcp_stdio_smoke(tmp_path):
    db = str(tmp_path / "lasr.db")
    requests = "\n".join(json.dumps(r) for r in (
        {"jsonrpc": "2.0", "id": 1, "method": "initialize",
         "params": {"protocolVersion": "2024-11-05", "capabilities": {},
                    "clientInfo": {"name": "pack-test", "version": "0"}}},
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
    )) + "\n"
    env = dict(os.environ, PYTHONPATH=str(ROOT / "src"))
    proc = subprocess.run(
        [sys.executable, "-m", "lasr.cli", "harness", "mcp", "--db", db],
        input=requests, capture_output=True, text=True, timeout=60, env=env)
    assert proc.returncode == 0, proc.stderr
    replies = [json.loads(line) for line in proc.stdout.splitlines() if line]
    by_id = {r["id"]: r for r in replies if "id" in r}
    assert by_id[1]["result"]["serverInfo"]["name"]
    tools = {t["name"] for t in by_id[2]["result"]["tools"]}
    assert {"create_run", "add_intent", "claim", "record_finding",
            "status", "coverage"} <= tools
