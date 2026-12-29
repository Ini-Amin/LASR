"""Unit, CLI, and MCP tests for lasr.source_auditor."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from lasr.cli import build_parser
from lasr.harness import HarnessAdapter
from lasr.harness_mcp import HarnessMCPServer
from lasr.source_auditor import (
    SourceAuditError,
    analyze_source_path,
    analyze_source_text,
    cmd_source_audit,
)
from lasr.store import EventStore


def test_analyze_source_text_across_languages_and_exclusions() -> None:
    py_code = "\n".join([
        "import os, pickle, subprocess, yaml, requests, xml.etree.ElementTree as ET",
        "cursor.execute(f'SELECT * FROM users WHERE id = {uid}')",
        "subprocess.run(cmd, shell=True)",
        "data = yaml.load(raw)",
        "safe = yaml.load(raw, Loader=yaml.SafeLoader)",
        "obj = pickle.loads(blob)",
        "ET.fromstring(xml_text)",
        "requests.get(url, verify=False)",
        "render_template_string(user_tpl)",
    ])
    py_rep = analyze_source_text(py_code, filename="app.py")
    py_ids = {f["rule_id"] for f in py_rep["findings"]}
    assert {
        "py_sql_string_interpolation",
        "py_subprocess_shell_true",
        "py_yaml_unsafe_load",
        "py_pickle_loads",
        "py_stdlib_xml_parser",
        "py_requests_verify_false",
        "py_render_template_string",
    } <= py_ids
    # SafeLoader call on line 5 must NOT trigger py_yaml_unsafe_load
    yaml_lines = [f["line"] for f in py_rep["findings"] if f["rule_id"] == "py_yaml_unsafe_load"]
    assert yaml_lines == [4]

    js_code = "\n".join([
        "db.query(`SELECT * FROM items WHERE name = ${name}`);",
        "child_process.exec(cmd);",
        "child_process.execFileSync('/bin/echo', ['ok']);",
        "const fn = new Function(body);",
        "const p = path.join('/data', req.query.file);",
    ])
    js_rep = analyze_source_text(js_code, filename="routes.ts")
    js_ids = {f["rule_id"] for f in js_rep["findings"]}
    assert {
        "js_sql_template_interpolation",
        "js_child_process_exec",
        "js_eval_or_function_ctor",
        "js_path_join_req_input",
    } <= js_ids
    exec_lines = [f["line"] for f in js_rep["findings"] if f["rule_id"] == "js_child_process_exec"]
    assert exec_lines == [2]

    go_code = (
        'db.Query(fmt.Sprintf("SELECT * FROM accounts WHERE id=%s", id))\n'
        "cfg := &tls.Config{InsecureSkipVerify: true}\n"
    )
    go_rep = analyze_source_text(go_code, filename="store.go")
    assert {f["rule_id"] for f in go_rep["findings"]} == {
        "go_sql_sprintf", "go_tls_insecure_skip_verify",
    }

    java_code = "\n".join([
        'stmt.executeQuery("SELECT * FROM users WHERE name=" + name);',
        "ObjectInputStream ois = new ObjectInputStream(in);",
        "DocumentBuilderFactory.newInstance();",
    ])
    java_rep = analyze_source_text(java_code, filename="Repo.java")
    assert {f["rule_id"] for f in java_rep["findings"]} == {
        "java_sql_statement_concat",
        "java_object_input_stream",
        "java_xml_document_builder",
    }

    php_code = "\n".join([
        'mysqli_query($conn, "SELECT * FROM users WHERE id=$id");',
        "unserialize($payload);",
        "unserialize($safe, ['allowed_classes' => false]);",
    ])
    php_rep = analyze_source_text(php_code, filename="index.php")
    php_ids = [f["rule_id"] for f in php_rep["findings"]]
    assert php_ids == ["php_sql_variable_interpolation", "php_unserialize_unrestricted"]

    with pytest.raises(SourceAuditError):
        analyze_source_text("print(1)", filename="README.md")


def test_analyze_source_path_cli_and_mcp(tmp_path: Path, capsys) -> None:
    repo = tmp_path / "sample_repo"
    (repo / "src").mkdir(parents=True)
    (repo / "node_modules" / "pkg").mkdir(parents=True)
    (repo / ".git").mkdir(parents=True)

    (repo / "src" / "api.py").write_text(
        "import os\nos.system(cmd)\n", encoding="utf-8",
    )
    (repo / "src" / "server.js").write_text(
        "eval(userCode);\n", encoding="utf-8",
    )
    # Ignored directories must not be scanned
    (repo / "node_modules" / "pkg" / "bad.js").write_text(
        "eval(ignored);\n", encoding="utf-8",
    )
    (repo / ".git" / "hook.py").write_text(
        "os.system('ignored')\n", encoding="utf-8",
    )

    rep = analyze_source_path(repo)
    assert rep["files_scanned"] == 2
    assert rep["languages_scanned"] == ["javascript", "python"]
    assert rep["finding_count"] == 2
    assert {f["file"] for f in rep["findings"]} == {"src/api.py", "src/server.js"}

    # CLI
    parser = build_parser()
    args = parser.parse_args(["source-audit", "--path", str(repo), "--lang", "python", "--json"])
    cmd_source_audit(args)
    cli_out = json.loads(capsys.readouterr().out)
    assert cli_out["files_scanned"] == 1
    assert cli_out["findings"][0]["rule_id"] == "py_os_system"

    # MCP offline + run-recorded mode
    store = EventStore(str(tmp_path / "src_mcp.db"))
    try:
        adapter = HarnessAdapter(store)
        server = HarnessMCPServer(adapter, coordinator_token="coord-src", toolset="web")
        offline = server.handle({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": "analyze_source", "arguments": {
                "source": "import pickle\npickle.loads(x)\n",
                "filename": "worker.py",
            }},
        })["result"]["structuredContent"]
        assert offline["ok"] is True
        assert offline["finding_count"] == 1
        assert offline["findings"][0]["rule_id"] == "py_pickle_loads"

        adapter.create_run(
            run_id="run-src", target="app.example.invalid",
            scope=["https://app.example.invalid"],
        )
        adapter.add_intent({
            "schema_version": "0.1.0", "run_id": "run-src",
            "intent_id": "int-src", "idempotency_key": "task-src-1",
            "target": "app.example.invalid",
            "scope": ["https://app.example.invalid"],
            "objective": "Static source audit",
            "constraints": [],
            "budget": {"minutes": 5, "tool_calls": 10, "tokens": None},
            "evidence_required": ["log"],
            "lease_seconds": 120,
        })
        tok = adapter.claim(
            run_id="run-src", intent_id="int-src",
            worker_id="w1", idempotency_key="claim-src-1",
        )["claim_token"]

        recorded = server.handle({
            "jsonrpc": "2.0", "id": 2, "method": "tools/call",
            "params": {"name": "analyze_source", "arguments": {
                "path": str(repo),
                "run_id": "run-src", "intent_id": "int-src",
                "worker_id": "w1", "claim_token": tok,
            }},
        })["result"]["structuredContent"]
        assert recorded["ok"] is True
        assert recorded["tool"] == "harness_source_audit"
        assert recorded["evidence_ref"].startswith("sha256:")
        assert recorded["finding_count"] == 2
    finally:
        store.close()


def test_js_taint_flow_into_dom_and_eval_sinks():
    from lasr.source_auditor import analyze_source_text
    src = (
        "function show() {\n"
        "  const q = new URLSearchParams(location.search).get('name');\n"
        "  document.getElementById('out').innerHTML = q;\n"
        "  eval(location.hash);\n"
        "}\n"
        "function clean() {\n"
        "  document.getElementById('out2').textContent = 'static';\n"
        "}\n"
        "function run(cmd) { exec(cmd); }\n"
    )
    res = analyze_source_text(src, filename="app.js", language="javascript")
    hits = {(f["rule_id"], f["line"]) for f in res["findings"]
            if f.get("engine") == "js_taint"}
    assert ("js_tainted_xss_sink", 3) in hits
    assert ("js_tainted_eval", 4) in hits
    assert ("js_tainted_command", 9) in hits
    assert all(f["line"] != 7 for f in res["findings"]
               if f.get("engine") == "js_taint")
