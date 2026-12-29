"""Unit and loopback integration tests for ``lasr.js_analyzer``."""
from __future__ import annotations

import argparse
import hashlib
import http.server
import json
import socketserver
import threading
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from lasr.harness_observation import ObservationScopeError
from lasr.js_analyzer import (
    MAX_SNIPPET_CHARS,
    JsAnalysisError,
    add_js_audit_parser,
    analyze_js_source,
    analyze_js_url,
    cmd_js_audit,
)
from lasr.network_guard import NetworkGuard


class _ThreadedHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def _start_js_lab() -> tuple[_ThreadedHTTPServer, int, list[dict[str, str]]]:
    seen_headers: list[dict[str, str]] = []

    js_payload = (
        'const token = "ok";\n'
        "async function loadUser(id) {\n"
        "  return fetch(`/api/users/${id}/profile`, {\n"
        '    headers: { "X-CSRF-Token": token, Authorization: "Bearer x" }\n'
        "  });\n"
        "}\n"
        'window.addEventListener("message", (e) => {\n'
        '  document.getElementById("out").innerHTML = e.data;\n'
        "});\n"
    ).encode("utf-8")

    html_payload = (
        "<!DOCTYPE html>\n"
        "<html>\n"
        "<head>\n"
        '  <script src="/static/vendor.js"></script>\n'
        "</head>\n"
        "<body>\n"
        "  <script>\n"
        '    location.href = new URLSearchParams(location.search).get("next");\n'
        "  </script>\n"
        "</body>\n"
        "</html>\n"
    ).encode("utf-8")

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def _send(self, code: int, body: bytes, ctype: str) -> None:
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:
            seen_headers.append({k.lower(): v for k, v in self.headers.items()})
            if self.path == "/app.js":
                self._send(200, js_payload, "application/javascript; charset=utf-8")
                return
            if self.path == "/page":
                self._send(200, html_payload, "text/html; charset=utf-8")
                return
            self._send(404, b"not found", "text/plain")

    srv = _ThreadedHTTPServer(("127.0.0.1", 0), Handler)
    port = int(srv.server_address[1])
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, port, seen_headers


@pytest.fixture()
def js_lab() -> Iterator[tuple[str, int, list[dict[str, str]]]]:
    srv, port, seen_headers = _start_js_lab()
    try:
        yield f"http://127.0.0.1:{port}", port, seen_headers
    finally:
        srv.shutdown()
        srv.server_close()


def test_dynamic_fetch_path_template_positive_and_negative() -> None:
    src = """
    async function loadData(id: string, userId: string, orderId: string): Promise<void> {
      await fetch(`/api/users/${id}/profile`);
      await axios.get("/api/" + userId + "/settings");
      await axios.post("/api/orgs/" + encodeURIComponent(id) + "/members", {});
      xhr.open("DELETE", `/v1/orders/${orderId}`);
      xhr.open("POST", "/v2/invoices/" + orderId + "/void");

      // Safe / negative controls:
      await fetch("/api/health");
      await fetch(`/api/search?q=${id}`);
      await fetch("/api/search?q=" + id);
      await axios.get("/api/" + "static");
      await fetch(`${API_BASE}/static/config`);
      xhr.open("GET", "/api/version");
      // fetch(`/api/commented/${id}`);
      const doc = "fetch(`/api/string/${id}`)";
    }
    """
    res = analyze_js_source(src, source_name="client.ts")
    dyn = [f for f in res["findings"] if f["check"] == "dynamic_fetch_path_template"]
    assert len(dyn) == 5
    assert [f["line"] for f in dyn] == [3, 4, 5, 6, 7]
    assert "/api/users/${id}/profile" in res["inventory"]["api_paths"]
    assert "/api/${userId}/settings" in res["inventory"]["api_paths"]
    assert "/v1/orders/${orderId}" in res["inventory"]["api_paths"]
    assert "/api/health" in res["inventory"]["api_paths"]


def test_postmessage_missing_weak_and_safe_origin_controls() -> None:
    src = """
    // 1. Missing origin check (addEventListener)
    window.addEventListener("message", (event) => {
      applyState(event.data);
    });

    // 2. Safe strict equality immediately after (must NOT mask #1 or flag itself)
    window.addEventListener("message", (event) => {
      if (event.origin === "https://trusted.example") {
        applyState(event.data);
      }
    });

    // 3. Safe inequality guard
    window.addEventListener("message", function (e) {
      if (e.origin !== "https://trusted.example") return;
      handle(e.data);
    });

    // 4. Safe allowlist membership (must NOT flag as weak!)
    window.addEventListener("message", (e) => {
      if (!ALLOWED_ORIGINS.includes(e.origin)) return;
      handle(e.data);
    });

    // 5. Safe Set.has allowlist
    window.onmessage = (e) => {
      if (!TRUSTED_SET.has(e.origin)) return;
      handle(e.data);
    };

    // 6. Weak origin checks: includes, indexOf, startsWith
    window.addEventListener("message", (e) => {
      if (e.origin.includes("trusted.example")) handle(e.data);
    });
    window.addEventListener("message", (e) => {
      if (e.origin.indexOf("trusted.example") !== -1) handle(e.data);
    });
    window.onmessage = (event) => {
      if (event.origin.startsWith("https://trusted")) handle(event.data);
    };

    // 7. Missing origin check on window.onmessage + commented fake check
    window.onmessage = (e) => {
      // if (e.origin === "https://trusted.example") return;
      processMsg(e.data);
    };

    // 8. Safe listener cleanup (must NOT flag)
    window.onmessage = null;

    // 9. Named safe handler with destructured params (must NOT flag)
    function safeNamedHandler({ origin, data }) {
      if (origin === "https://trusted.example") {
        processMsg(data);
      }
    }
    window.addEventListener("message", safeNamedHandler);

    // 10. Named unsafe handler (must flag missing origin)
    function unsafeNamedHandler(event) {
      processMsg(event.data);
    }
    window.addEventListener("message", unsafeNamedHandler);
    """
    res = analyze_js_source(src, source_name="messaging.js")
    missing = [
        f for f in res["findings"] if f["check"] == "postmessage_missing_origin_check"
    ]
    weak = [
        f for f in res["findings"] if f["check"] == "postmessage_weak_origin_check"
    ]
    assert len(missing) == 3
    assert len(weak) == 3
    # Ensure weak handlers did not also emit missing_origin_check on same lines
    assert set(f["line"] for f in missing).isdisjoint(f["line"] for f in weak)


def test_postmessage_safe_negative_control_zero_findings() -> None:
    safe_js = """
    window.addEventListener("message", (event: MessageEvent): void => {
      if (event.origin === "https://trusted.example") {
        console.log(event.data);
      }
    });
    """
    res = analyze_js_source(safe_js, source_name="safe.ts")
    assert res["finding_count"] == 0
    assert res["findings"] == []
    assert res["summary_by_check"] == {}


def test_unsafe_dom_sinks_positive_and_negative() -> None:
    src = """
    function render(el, html, code) {
      el.innerHTML = html;
      el.outerHTML = html;
      el.insertAdjacentHTML("beforeend", html);
      document.write(html);
      const node = <div dangerouslySetInnerHTML={{ __html: html }} />;
      eval(code);
      const fn = new Function("a", code);

      // Safe / negative controls:
      el.textContent = html;
      el.innerHTML = "";
      const existing = el.innerHTML;
      if (el.innerHTML === "ok") return existing;
      function revalidate(x) { return x; }
      // eval(commentedOut);
      const help = "never call eval(x) or document.write(y) or el.innerHTML = z";
      return [node, fn, revalidate(help)];
    }
    """
    res = analyze_js_source(src, source_name="view.tsx")
    sinks = [f for f in res["findings"] if f["check"] == "unsafe_dom_sink"]
    assert len(sinks) == 7
    assert [f["line"] for f in sinks] == [3, 4, 5, 6, 7, 8, 9]
    assert res["summary_by_check"] == {"unsafe_dom_sink": 7}


def test_client_redirect_from_url_positive_and_negative() -> None:
    src = """
    function redirects() {
      location.href = new URLSearchParams(location.search).get("next");
      window.location = location.hash.slice(1);
      location.assign(new URLSearchParams(window.location.search).get("returnTo"));
      location.replace(location.hash.substring(1));

      const params = new URLSearchParams(window.location.search);
      const target = params.get("dest");
      window.location.href = target;

      // Safe / negative controls:
      const tab = new URLSearchParams(location.search).get("tab");
      renderTab(tab);
      location.href = "/dashboard";
      window.location.assign("/logout");
      location.replace("https://trusted.example/home");
      if (location.href === location.search) return;
    }
    """
    res = analyze_js_source(src, source_name="nav.js")
    redirects = [f for f in res["findings"] if f["check"] == "client_redirect_from_url"]
    assert len(redirects) == 5
    assert [f["line"] for f in redirects] == [3, 4, 5, 6, 10]


def test_inventory_extraction_headers_graphql_apis_and_scripts() -> None:
    src = """
    import("./chunks/admin.js");
    const s = document.createElement("script");
    s.src = "https://cdn.example/sdk.mjs";
    const bundle = "/_next/static/chunks/app-123.js";

    const Q = gql`
      query GetUserAccount($id: ID!) {
        user(id: $id) { id email }
      }
    `;
    const M = "mutation DeleteProject($id: ID!) { deleteProject(id: $id) }";
    const S = "subscription OnAlert { alert { id } }";

    fetch("/graphql", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "Accept": "application/json",
        "X-CSRF-Token": csrf,
        "X-XSRF-Token": xsrf,
        "Next-Action": "40a1b2c3d4",
        "X-Requested-With": "XMLHttpRequest",
        Authorization: `Bearer ${tok}`,
        "X-Tenant-Scope": "acme",
      },
      body: JSON.stringify({ operationName: "ListInvoices", query: Q }),
    });

    const reqHeaders = new Headers();
    reqHeaders.set("X-API-Key", apiKey);
    xhr.setRequestHeader("X-Custom-Trace", "1");
    """
    res = analyze_js_source(src, source_name="app.js")
    inv = res["inventory"]
    assert inv["api_paths"] == ["/graphql"]
    assert inv["custom_headers"] == [
        "Authorization",
        "Next-Action",
        "X-API-Key",
        "X-CSRF-Token",
        "X-Custom-Trace",
        "X-Requested-With",
        "X-Tenant-Scope",
        "X-XSRF-Token",
    ]
    assert inv["graphql_operations"] == [
        "DeleteProject",
        "GetUserAccount",
        "ListInvoices",
        "OnAlert",
    ]
    assert inv["script_sources"] == [
        "./chunks/admin.js",
        "/_next/static/chunks/app-123.js",
        "https://cdn.example/sdk.mjs",
    ]


def test_html_inline_script_extraction_and_line_numbers() -> None:
    html = (
        "<!DOCTYPE html>\n"
        "<html>\n"
        "<head>\n"
        '  <script src="/static/main.js"></script>\n'
        '  <script type="application/ld+json">{"@type":"WebPage","note":"eval(ignored)"}</script>\n'
        "  <!-- <script>eval(commentedOutHtml)</script> -->\n"
        "</head>\n"
        "<body>\n"
        "  <p>Documentation: eval(x) and innerHTML = y are unsafe.</p>\n"
        '  <script type="module">\n'
        "    const id = 42;\n"
        "    fetch(`/api/accounts/${id}/export`);\n"
        "    document.body.innerHTML = payload;\n"
        "  </script>\n"
        "</body>\n"
        "</html>\n"
    )
    res = analyze_js_source(html, source_name="index.html")
    assert res["inventory"]["script_sources"] == ["/static/main.js"]
    assert res["inventory"]["api_paths"] == ["/api/accounts/${id}/export"]
    assert res["finding_count"] == 2
    by_check = {f["check"]: f for f in res["findings"]}
    assert by_check["dynamic_fetch_path_template"]["line"] == 12
    assert by_check["unsafe_dom_sink"]["line"] == 13
    assert res["line_count"] == 16
    assert res["byte_length"] == len(html.encode("utf-8"))


def test_snippet_bounding_max_findings_and_secret_redaction(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    secret_val = "sk_live_lasr_test_secret_987654321"
    monkeypatch.setenv("LASR_TEST_API_KEY", secret_val)

    long_padding = "x" * 260
    src = (
        f'const pad = "{long_padding}"; eval("{secret_val}");\n'
        "el.innerHTML = a;\n"
        "el.outerHTML = b;\n"
        "document.write(c);\n"
    )
    res = analyze_js_source(src, source_name="bundle.min.js", max_findings=2)
    assert res["finding_count"] == 2
    assert len(res["findings"]) == 2
    assert sum(res["summary_by_check"].values()) == 2
    for finding in res["findings"]:
        assert len(finding["snippet"]) <= MAX_SNIPPET_CHARS
        assert secret_val not in finding["snippet"]
        assert secret_val not in finding["detail"]
    assert "[REDACTED]" in res["findings"][0]["snippet"]


def test_analyze_js_source_validation_errors() -> None:
    with pytest.raises(JsAnalysisError):
        analyze_js_source(123)  # type: ignore[arg-type]
    with pytest.raises(JsAnalysisError):
        analyze_js_source("const x = 1;", max_findings=-1)
    with pytest.raises(JsAnalysisError):
        analyze_js_source("const x = 1;", max_findings=True)
    with pytest.raises(JsAnalysisError):
        analyze_js_url(url="", run_scope=["http://127.0.0.1:80"])


def test_analyze_js_url_loopback_and_scope_enforcement(
    js_lab: tuple[str, int, list[dict[str, str]]],
) -> None:
    base_url, port, seen_headers = js_lab
    scope = [f"http://127.0.0.1:{port}"]
    guard = NetworkGuard(allow_private=True)

    js_report = analyze_js_url(
        url=f"{base_url}/app.js",
        run_scope=scope,
        headers={"X-Custom-Probe": "lasr-ok"},
        network_guard=guard,
        timeout=5.0,
    )
    assert js_report["url"] == f"{base_url}/app.js"
    assert js_report["status"] == 200
    assert "javascript" in js_report["content_type"]
    assert len(js_report["body_sha256"]) == 64
    assert seen_headers[-1].get("x-custom-probe") == "lasr-ok"
    checks = {f["check"] for f in js_report["findings"]}
    assert {
        "dynamic_fetch_path_template",
        "postmessage_missing_origin_check",
        "unsafe_dom_sink",
    } <= checks
    assert "X-CSRF-Token" in js_report["inventory"]["custom_headers"]
    assert "Authorization" in js_report["inventory"]["custom_headers"]

    html_report = analyze_js_url(
        url=f"{base_url}/page",
        run_scope=scope,
        network_guard=guard,
    )
    assert html_report["status"] == 200
    assert "text/html" in html_report["content_type"]
    assert html_report["inventory"]["script_sources"] == ["/static/vendor.js"]
    assert html_report["summary_by_check"] == {"client_redirect_from_url": 1}
    assert html_report["findings"][0]["line"] == 8

    # Verify body_sha256 matches actual raw payload hash
    expected_html = (
        "<!DOCTYPE html>\n"
        "<html>\n"
        "<head>\n"
        '  <script src="/static/vendor.js"></script>\n'
        "</head>\n"
        "<body>\n"
        "  <script>\n"
        '    location.href = new URLSearchParams(location.search).get("next");\n'
        "  </script>\n"
        "</body>\n"
        "</html>\n"
    ).encode("utf-8")
    assert html_report["body_sha256"] == hashlib.sha256(expected_html).hexdigest()

    # Out-of-scope URL must fail closed via perform_observation
    with pytest.raises(ObservationScopeError):
        analyze_js_url(
            url=f"{base_url}/app.js",
            run_scope=["https://other.example"],
            network_guard=guard,
        )


def test_cli_js_audit_file_url_and_errors(
    js_lab: tuple[str, int, list[dict[str, str]]],
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    base_url, port, seen_headers = js_lab

    parser = argparse.ArgumentParser(prog="lasr")
    sub = parser.add_subparsers(dest="cmd", required=True)
    add_js_audit_parser(sub)

    # Local file JSON output
    sample_file = tmp_path / "sample.js"
    sample_file.write_text(
        'fetch(`/api/items/${itemId}`);\neval(userCode);\n', encoding="utf-8"
    )
    file_args = parser.parse_args(["js-audit", "--file", str(sample_file), "--json"])
    cmd_js_audit(file_args)
    file_out = json.loads(capsys.readouterr().out)
    assert file_out["finding_count"] == 2
    assert set(file_out["summary_by_check"]) == {
        "dynamic_fetch_path_template",
        "unsafe_dom_sink",
    }

    # Local file human-readable output
    text_args = parser.parse_args(["js-audit", "--file", str(sample_file)])
    cmd_js_audit(text_args)
    text_out = capsys.readouterr().out
    assert "js-audit" in text_out
    assert "2 finding(s)" in text_out
    assert "dynamic_fetch_path_template" in text_out

    # Remote loopback URL via CLI with --scope, --header, --allow-private, --timeout, --json
    url_args = parser.parse_args([
        "js-audit",
        "--url", f"{base_url}/app.js",
        "--scope", f"http://127.0.0.1:{port}",
        "--header", "X-Audit-Run: cli-test",
        "--allow-private",
        "--timeout", "5",
        "--json",
    ])
    cmd_js_audit(url_args)
    url_out = json.loads(capsys.readouterr().out)
    assert url_out["status"] == 200
    assert url_out["finding_count"] >= 3
    assert seen_headers[-1].get("x-audit-run") == "cli-test"

    # CLI validation errors
    with pytest.raises(JsAnalysisError):
        cmd_js_audit(parser.parse_args(["js-audit"]))
    with pytest.raises(JsAnalysisError):
        cmd_js_audit(parser.parse_args([
            "js-audit", "--file", str(sample_file), "--url", f"{base_url}/app.js",
        ]))
    with pytest.raises(JsAnalysisError):
        cmd_js_audit(parser.parse_args([
            "js-audit", "--file", str(tmp_path / "missing.js"),
        ]))
    with pytest.raises(JsAnalysisError):
        cmd_js_audit(parser.parse_args([
            "js-audit", "--url", f"{base_url}/app.js", "--header", "MalformedHeader",
            "--allow-private",
        ]))
    with pytest.raises(JsAnalysisError):
        cmd_js_audit(parser.parse_args([
            "js-audit", "--url", f"{base_url}/app.js", "--header", ": emptyname",
            "--allow-private",
        ]))


def test_edge_cases_empty_html_snippet_window_open_and_single_expr_arrows() -> None:
    empty = analyze_js_source("")
    assert empty["finding_count"] == 0
    assert empty["line_count"] == 0
    assert empty["byte_length"] == 0

    zero_cap = analyze_js_source("eval(x);", max_findings=0)
    assert zero_cap["finding_count"] == 0
    assert zero_cap["summary_by_check"] == {}

    # HTML snippet without .html source_name still extracts inline <script>
    snippet_html = '<div><script src="/a.js"></script><script>eval(x);</script></div>'
    html_res = analyze_js_source(snippet_html)
    assert html_res["inventory"]["script_sources"] == ["/a.js"]
    assert html_res["summary_by_check"] == {"unsafe_dom_sink": 1}

    # window.open first-arg dynamic URL + single-expression arrow message listeners
    js = """
    window.open(`/docs/${docId}/download`, "_blank");
    window.addEventListener("message", (e) => runUnsafe(e.data));
    window.onmessage = (e) => e.origin === "https://trusted.example" && runSafe(e.data);
    """
    res = analyze_js_source(js, source_name="edge.js")
    assert res["summary_by_check"] == {
        "dynamic_fetch_path_template": 1,
        "postmessage_missing_origin_check": 1,
    }



def test_js_findings_carry_offset_context():
    from lasr.js_analyzer import analyze_js_source
    code = "var x=1;$(s).html(userInput);eval(location.hash);"
    res = analyze_js_source(code)
    hits = [f for f in res["findings"] if f.get("check") == "unsafe_dom_sink"]
    assert hits
    first = hits[0]
    assert first["offset"] == 12
    assert ">>>" in first["context"] and "<<<" in first["context"]
    assert "html(userInput)" in first["context"]
