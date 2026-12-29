"""Multi-language static source code security & hygiene linter.

Pure Python standard library rule-based static analyzer (comparable to
lightweight Bandit/Semgrep checks) covering Python, JavaScript/TypeScript,
Go, Java, and PHP. Operates strictly offline on local files or inline source
text without executing target code.
"""
from __future__ import annotations

import argparse
import ast
import bisect
from dataclasses import dataclass
import json
import os
from pathlib import Path
import re
import subprocess
from typing import Any, Mapping, Sequence

from .secret_hygiene import redact_value

_SKIP_DIRS = frozenset({
    ".git", ".hg", ".svn", "node_modules", ".venv", "venv", "env",
    "__pycache__", ".mypy_cache", ".pytest_cache", ".ruff_cache",
    "dist", "build", "target", "vendor", ".next", ".nuxt", "coverage",
})

_EXT_TO_LANG: dict[str, str] = {
    ".py": "python",
    ".pyw": "python",
    ".js": "javascript",
    ".jsx": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".ts": "typescript",
    ".tsx": "typescript",
    ".go": "go",
    ".java": "java",
    ".php": "php",
    ".phtml": "php",
    ".rb": "ruby",
    ".cs": "csharp",
}

SUPPORTED_LANGUAGES = frozenset({
    "python", "javascript", "typescript", "go", "java", "php", "ruby", "csharp",
})


class SourceAuditError(ValueError):
    """Validation or I/O error raised by the static source auditor."""


@dataclass(frozen=True)
class LintRule:
    rule_id: str
    languages: frozenset[str]
    severity: str
    category: str
    pattern: re.Pattern[str]
    message: str
    remediation: str
    exclude_pattern: re.Pattern[str] | None = None


_RULES: tuple[LintRule, ...] = (
    # --- Parameterized SQL query hygiene ---
    LintRule(
        rule_id="py_sql_string_interpolation",
        languages=frozenset({"python"}),
        severity="high",
        category="sql_query",
        pattern=re.compile(
            r"\.execute\s*\(\s*(?:f[\"'][^\"']*(?:SELECT|INSERT|UPDATE|DELETE)\b|"
            r"[\"'][^\"']*(?:SELECT|INSERT|UPDATE|DELETE)\b[^\"']*[\"']\s*(?:\+|%|\.format\s*\())",
            re.IGNORECASE,
        ),
        message="Database execute() appears to build SQL via string interpolation or concatenation",
        remediation="Use parameterized query placeholders (e.g., cursor.execute(sql, params)).",
    ),
    LintRule(
        rule_id="js_sql_template_interpolation",
        languages=frozenset({"javascript", "typescript"}),
        severity="high",
        category="sql_query",
        pattern=re.compile(
            r"\.(?:query|execute)\s*\(\s*(?:`[^`]*(?:SELECT|INSERT|UPDATE|DELETE)\b[^`]*\$\{|"
            r"[\"'][^\"']*(?:SELECT|INSERT|UPDATE|DELETE)\b[^\"']*[\"']\s*\+)",
            re.IGNORECASE,
        ),
        message="Database query/execute call builds SQL via template literal or string concatenation",
        remediation="Pass bound parameters as a separate array/object argument to the DB driver.",
    ),
    LintRule(
        rule_id="go_sql_sprintf",
        languages=frozenset({"go"}),
        severity="high",
        category="sql_query",
        pattern=re.compile(
            r"\.(?:Query|QueryRow|Exec)(?:Context)?\s*\([^)]*fmt\.Sprintf\s*\(\s*[\"`][^\"`]*"
            r"(?:SELECT|INSERT|UPDATE|DELETE)\b",
            re.IGNORECASE,
        ),
        message="SQL call formats query string with fmt.Sprintf instead of bound parameters",
        remediation="Use driver placeholders ($1, ?) and pass values as variadic query arguments.",
    ),
    LintRule(
        rule_id="java_sql_statement_concat",
        languages=frozenset({"java"}),
        severity="high",
        category="sql_query",
        pattern=re.compile(
            r"\.(?:executeQuery|executeUpdate|execute)\s*\(\s*\"[^\"]*"
            r"(?:SELECT|INSERT|UPDATE|DELETE)\b[^\"]*\"\s*\+",
            re.IGNORECASE,
        ),
        message="JDBC Statement concatenates dynamic values directly into SQL string",
        remediation="Use PreparedStatement with '?' placeholders and typed setters.",
    ),
    LintRule(
        rule_id="php_sql_variable_interpolation",
        languages=frozenset({"php"}),
        severity="high",
        category="sql_query",
        pattern=re.compile(
            r"(?:mysqli_query|->query)\s*\([^)]*\"[^\"]*"
            r"(?:SELECT|INSERT|UPDATE|DELETE)\b[^\"]*\$[A-Za-z_]",
            re.IGNORECASE,
        ),
        message="PHP SQL query interpolates a variable directly into a double-quoted query string",
        remediation="Use PDO/mysqli prepared statements with bound parameters.",
    ),
    # --- Subprocess / shell invocation hygiene ---
    LintRule(
        rule_id="py_subprocess_shell_true",
        languages=frozenset({"python"}),
        severity="high",
        category="subprocess_shell",
        pattern=re.compile(
            r"\bsubprocess\.(?:run|Popen|call|check_call|check_output)\s*\([^)]*shell\s*=\s*True",
            re.DOTALL,
        ),
        message="subprocess call sets shell=True, invoking a system shell",
        remediation="Pass an explicit argv list with shell=False.",
    ),
    LintRule(
        rule_id="py_os_system",
        languages=frozenset({"python"}),
        severity="high",
        category="subprocess_shell",
        pattern=re.compile(r"\bos\.(?:system|popen)\s*\("),
        message="os.system/os.popen invokes a shell interpreter directly",
        remediation="Replace with subprocess.run([...], shell=False).",
    ),
    LintRule(
        rule_id="js_child_process_exec",
        languages=frozenset({"javascript", "typescript"}),
        severity="high",
        category="subprocess_shell",
        pattern=re.compile(r"\b(?:child_process\.)?exec(?:Sync)?\s*\("),
        exclude_pattern=re.compile(r"\bexecFile(?:Sync)?\s*\("),
        message="child_process.exec/execSync runs commands through a shell",
        remediation="Use execFile/spawn with an explicit argument array and shell: false.",
    ),
    LintRule(
        rule_id="java_runtime_exec",
        languages=frozenset({"java"}),
        severity="medium",
        category="subprocess_shell",
        pattern=re.compile(r"\bRuntime\.getRuntime\(\)\.exec\s*\("),
        message="Runtime.exec() detected; verify command arguments are strictly allowlisted",
        remediation="Prefer ProcessBuilder with a fixed executable path and validated argument list.",
    ),
    LintRule(
        rule_id="php_shell_exec_call",
        languages=frozenset({"php"}),
        severity="high",
        category="subprocess_shell",
        pattern=re.compile(r"\b(?:shell_exec|passthru|system|proc_open)\s*\("),
        message="PHP shell execution function invoked; verify strict argument escaping or avoid shell",
        remediation="Avoid shell invocation or enforce strict allowlists with escapeshellarg().",
    ),
    # --- Deserialization & unsafe loader hygiene ---
    LintRule(
        rule_id="py_yaml_unsafe_load",
        languages=frozenset({"python"}),
        severity="high",
        category="deserialization",
        pattern=re.compile(r"\byaml\.load\s*\([^)]*\)"),
        exclude_pattern=re.compile(r"Loader\s*=\s*(?:yaml\.)?(?:SafeLoader|CSafeLoader|BaseLoader)"),
        message="yaml.load() invoked without SafeLoader/BaseLoader",
        remediation="Use yaml.safe_load() or pass Loader=yaml.SafeLoader.",
    ),
    LintRule(
        rule_id="py_pickle_loads",
        languages=frozenset({"python"}),
        severity="high",
        category="deserialization",
        pattern=re.compile(r"\b(?:pickle|cPickle|dill|marshal)\.loads?\s*\("),
        message="Python pickle/marshal deserialization detected; unsafe for untrusted inputs",
        remediation="Use structured data formats such as JSON for untrusted data.",
    ),
    LintRule(
        rule_id="java_object_input_stream",
        languages=frozenset({"java"}),
        severity="high",
        category="deserialization",
        pattern=re.compile(r"\bnew\s+ObjectInputStream\s*\("),
        message="Java ObjectInputStream detected; verify ObjectInputFilter allowlist is applied",
        remediation="Prefer JSON/Protobuf or configure an explicit ObjectInputFilter allowlist.",
    ),
    LintRule(
        rule_id="php_unserialize_unrestricted",
        languages=frozenset({"php"}),
        severity="high",
        category="deserialization",
        pattern=re.compile(r"\bunserialize\s*\([^)]*\)"),
        exclude_pattern=re.compile(r"allowed_classes['\"]?\s*=>\s*false", re.IGNORECASE),
        message="PHP unserialize() called without ['allowed_classes' => false]",
        remediation="Use json_decode() or pass ['allowed_classes' => false].",
    ),
    # --- XML parser external-entity hardening ---
    LintRule(
        rule_id="py_stdlib_xml_parser",
        languages=frozenset({"python"}),
        severity="medium",
        category="xml_parser",
        pattern=re.compile(
            r"\b(?:xml\.etree\.ElementTree|xml\.dom\.minidom|xml\.sax|lxml\.etree|"
            r"ElementTree|ET|minidom)\.(?:parse|fromstring|parseString|XMLParser)\s*\([^)]*\)"
        ),
        exclude_pattern=re.compile(r"resolve_entities\s*=\s*False"),
        message="XML parser call without explicit entity-expansion hardening",
        remediation="Use defusedxml or explicitly disable DTD/external entity resolution.",
    ),
    LintRule(
        rule_id="java_xml_document_builder",
        languages=frozenset({"java"}),
        severity="medium",
        category="xml_parser",
        pattern=re.compile(r"\bDocumentBuilderFactory\.newInstance\s*\("),
        message="DocumentBuilderFactory.newInstance() requires explicit disallow-doctype-decl feature",
        remediation="Set feature http://apache.org/xml/features/disallow-doctype-decl to true.",
    ),
    # --- Dynamic template rendering hygiene ---
    LintRule(
        rule_id="py_render_template_string",
        languages=frozenset({"python"}),
        severity="medium",
        category="template_engine",
        pattern=re.compile(r"\brender_template_string\s*\("),
        message="render_template_string() compiles a string as a template; never pass untrusted input",
        remediation="Render static template files via render_template() and pass data as context variables.",
    ),
    LintRule(
        rule_id="js_eval_or_function_ctor",
        languages=frozenset({"javascript", "typescript"}),
        severity="medium",
        category="code_eval",
        pattern=re.compile(r"\b(?:eval\s*\(|new\s+Function\s*\()"),
        message="Dynamic code evaluation (eval / new Function) detected",
        remediation="Replace dynamic evaluation with structured parsing or explicit dispatch tables.",
    ),
    # --- File path & outbound HTTP validation reminders ---
    LintRule(
        rule_id="py_requests_verify_false",
        languages=frozenset({"python"}),
        severity="medium",
        category="tls_hygiene",
        pattern=re.compile(r"\brequests\.(?:get|post|put|patch|delete|request)\s*\([^)]*verify\s*=\s*False"),
        message="HTTP client call disables TLS certificate verification (verify=False)",
        remediation="Keep TLS certificate verification enabled and configure trusted CA bundles.",
    ),
    LintRule(
        rule_id="go_tls_insecure_skip_verify",
        languages=frozenset({"go"}),
        severity="medium",
        category="tls_hygiene",
        pattern=re.compile(r"\bInsecureSkipVerify\s*:\s*true\b"),
        message="Go tls.Config sets InsecureSkipVerify: true",
        remediation="Remove InsecureSkipVerify in production and configure proper RootCAs.",
    ),
    LintRule(
        rule_id="py_open_or_join_request_input",
        languages=frozenset({"python"}),
        severity="medium",
        category="path_handling",
        pattern=re.compile(
            r"\b(?:os\.path\.join|Path)\s*\([^)]*\brequest\.(?:args|form|values|json|GET|POST)\b"
        ),
        message="Filesystem path constructed directly from HTTP request parameters",
        remediation="Resolve the canonical path and verify Path.is_relative_to(base_dir) before access.",
    ),
    LintRule(
        rule_id="js_path_join_req_input",
        languages=frozenset({"javascript", "typescript"}),
        severity="medium",
        category="path_handling",
        pattern=re.compile(
            r"\bpath\.(?:join|resolve)\s*\([^)]*\breq\.(?:query|params|body)\b"
        ),
        message="Filesystem path constructed directly from req.query/params/body",
        remediation="Resolve canonical path and confirm it starts with the resolved base directory prefix.",
    ),
    LintRule(
        rule_id="py_outbound_http_request_input",
        languages=frozenset({"python"}),
        severity="medium",
        category="outbound_http",
        pattern=re.compile(
            r"\b(?:requests\.(?:get|post|put|head|request)|urllib\.request\.urlopen)\s*\("
            r"[^)]*\brequest\.(?:args|form|values|json|GET|POST)\b"
        ),
        message="Outbound HTTP request URL appears derived from incoming request input",
        remediation="Validate scheme, allowlisted hostnames, and block private IP ranges after DNS resolution.",
    ),
    # --- NoSQL query operator hygiene ---
    LintRule(
        rule_id="js_nosql_where_or_req_object",
        languages=frozenset({"javascript", "typescript"}),
        severity="high",
        category="nosql_query",
        pattern=re.compile(
            r"(?:\$where\s*:\s*(?:`[^`]*\$\{|[\"'][^\"']*[\"']\s*\+|[a-zA-Z_$][\w$.]*\b)|"
            r"\.(?:find|findOne|deleteOne|updateOne)\s*\(\s*req\.(?:body|query)\b)"
        ),
        message="NoSQL query uses $where expression or passes raw req.body/req.query directly as filter",
        remediation="Validate and coerce expected scalar fields before constructing NoSQL filter objects.",
    ),
    LintRule(
        rule_id="py_nosql_where_or_request_filter",
        languages=frozenset({"python"}),
        severity="high",
        category="nosql_query",
        pattern=re.compile(
            r"(?:[\"']\$where[\"']\s*:|\.(?:find|find_one|delete_one|update_one)\s*\(\s*request\.(?:json|get_json\(\)|args|form)\b)"
        ),
        message="NoSQL query uses $where or passes unvalidated request dict directly into collection filter",
        remediation="Extract explicit typed fields and reject keys starting with '$' in user input.",
    ),
    # --- Additional SSTI template engines ---
    LintRule(
        rule_id="py_mako_template_string",
        languages=frozenset({"python"}),
        severity="medium",
        category="template_engine",
        pattern=re.compile(r"\bmako\.template\.Template\s*\(|\bTemplate\s*\([^)]*\brequest\."),
        message="Dynamic Mako/Jinja Template() constructed with runtime string input",
        remediation="Load static template files from a trusted directory and pass user data as context only.",
    ),
    LintRule(
        rule_id="php_twig_create_template",
        languages=frozenset({"php"}),
        severity="high",
        category="template_engine",
        pattern=re.compile(r"->createTemplate\s*\("),
        message="Twig createTemplate() compiles a string as a template at runtime",
        remediation="Render pre-defined template files via render('file.twig', $context) instead.",
    ),
    LintRule(
        rule_id="java_template_dynamic_eval",
        languages=frozenset({"java"}),
        severity="high",
        category="template_engine",
        pattern=re.compile(r"\b(?:Velocity\.evaluate|new\s+Template\s*\([^,]+,\s*new\s+StringReader)\s*\("),
        message="Java template engine evaluates a dynamic runtime string template",
        remediation="Use static template resources with strict sandboxed context variables.",
    ),
    LintRule(
        rule_id="js_template_render_req_input",
        languages=frozenset({"javascript", "typescript"}),
        severity="high",
        category="template_engine",
        pattern=re.compile(
            r"\b(?:ejs|pug|nunjucks|handlebars)\.(?:render|renderString|compile)\s*\([^)]*\breq\.(?:body|query|params)\b"
        ),
        message="JS template engine compiles or renders untrusted req.body/query/params as template source",
        remediation="Keep template source static and pass user input strictly as template data.",
    ),
    LintRule(
        rule_id="rb_erb_dynamic_template",
        languages=frozenset({"ruby"}),
        severity="high",
        category="template_engine",
        pattern=re.compile(r"\bERB\.new\s*\("),
        message="Ruby ERB.new() compiles string input as executable template",
        remediation="Render static ERB view templates rather than compiling untrusted strings.",
    ),
    # --- Additional XML parser hardening ---
    LintRule(
        rule_id="php_libxml_noent",
        languages=frozenset({"php"}),
        severity="high",
        category="xml_parser",
        pattern=re.compile(r"\bLIBXML_NOENT\b"),
        message="PHP XML parser enables LIBXML_NOENT external entity substitution",
        remediation="Remove LIBXML_NOENT and keep external entity loading disabled.",
    ),
    LintRule(
        rule_id="java_xml_factory_hardening",
        languages=frozenset({"java"}),
        severity="medium",
        category="xml_parser",
        pattern=re.compile(
            r"\b(?:SAXParserFactory|XMLInputFactory|TransformerFactory)\.newInstance\s*\("
        ),
        message="Java XML factory instantiated; verify disallow-doctype-decl / external-entity restrictions",
        remediation="Enable XMLConstants.FEATURE_SECURE_PROCESSING and disable external DTDs/entities.",
    ),
    LintRule(
        rule_id="js_libxmljs_noent",
        languages=frozenset({"javascript", "typescript"}),
        severity="high",
        category="xml_parser",
        pattern=re.compile(r"\bparseXml\s*\([^)]*noent\s*:\s*true"),
        message="libxmljs parseXml enables noent: true (external entity expansion)",
        remediation="Set noent: false and disable network/DTD loading.",
    ),
    # --- Additional deserialization sinks ---
    LintRule(
        rule_id="java_jackson_default_typing",
        languages=frozenset({"java"}),
        severity="high",
        category="deserialization",
        pattern=re.compile(r"\.(?:enableDefaultTyping|activateDefaultTyping)\s*\("),
        message="Jackson polymorphic default typing enabled; verify strict PolymorphicTypeValidator allowlist",
        remediation="Disable default typing or enforce a narrow class allowlist via BasicPolymorphicTypeValidator.",
    ),
    LintRule(
        rule_id="java_xstream_or_snakeyaml",
        languages=frozenset({"java"}),
        severity="high",
        category="deserialization",
        pattern=re.compile(r"\b(?:new\s+XStream\s*\(|new\s+Yaml\s*\(\s*\)\.load\s*\()"),
        message="XStream or SnakeYAML default constructor used without SafeConstructor / type allowlist",
        remediation="Use SnakeYAML SafeConstructor or configure XStream.allowTypes(...) explicitly.",
    ),
    LintRule(
        rule_id="rb_marshal_or_yaml_load",
        languages=frozenset({"ruby"}),
        severity="high",
        category="deserialization",
        pattern=re.compile(r"\b(?:Marshal\.load|YAML\.load)\s*\("),
        message="Ruby Marshal.load / YAML.load can instantiate arbitrary classes from untrusted input",
        remediation="Use JSON.parse or YAML.safe_load with permitted_classes.",
    ),
    LintRule(
        rule_id="cs_binary_formatter",
        languages=frozenset({"csharp"}),
        severity="high",
        category="deserialization",
        pattern=re.compile(r"\bBinaryFormatter\b"),
        message=".NET BinaryFormatter is obsolete and unsafe for untrusted payloads",
        remediation="Replace BinaryFormatter with System.Text.Json or protobuf serializers.",
    ),
)

_PY_TAINT_ATTRS = frozenset({
    "args", "form", "values", "json", "GET", "POST", "data",
    "cookies", "headers", "files", "query_params",
})
_PY_TAINT_CALL_ATTRS = frozenset({"get_json", "get_data"})


def _dotted_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        parent = _dotted_name(node.value)
        return f"{parent}.{node.attr}" if parent else node.attr
    return ""


def _expr_taint_vars(node: ast.AST, tainted: Mapping[str, str]) -> set[str]:
    """Return set of taint source variable/origin labels referenced by ``node``."""
    found: set[str] = set()
    for sub in ast.walk(node):
        if isinstance(sub, ast.Name) and sub.id in tainted:
            found.add(sub.id)
        elif isinstance(sub, ast.Attribute):
            root_name = _dotted_name(sub.value)
            if (
                root_name in ("request", "flask.request", "req")
                and sub.attr in _PY_TAINT_ATTRS
            ):
                found.add(f"{root_name}.{sub.attr}")
            elif root_name == "sys" and sub.attr == "argv":
                found.add("sys.argv")
        elif isinstance(sub, ast.Call):
            fn_name = _dotted_name(sub.func)
            if fn_name in ("request.get_json", "request.get_data", "flask.request.get_json"):
                found.add(fn_name)
    return found


def _call_has_kw_bool(call: ast.Call, kw_name: str, expected: bool) -> bool:
    for kw in call.keywords:
        if kw.arg == kw_name and isinstance(kw.value, ast.Constant):
            return kw.value.value is expected
    return False


def _call_uses_safe_yaml_loader(call: ast.Call) -> bool:
    for kw in call.keywords:
        if kw.arg == "Loader":
            lname = _dotted_name(kw.value)
            if lname.endswith(("SafeLoader", "CSafeLoader", "BaseLoader")):
                return True
    return False


def _analyze_python_ast(
    source: str,
    *,
    filename: str,
    starts: Sequence[int],
    limit: int,
) -> list[dict[str, Any]]:
    """Intra-procedural Python AST taint tracker (source -> sink inside functions/module)."""
    try:
        tree = ast.parse(source, filename=filename)
    except SyntaxError:
        return []

    findings: list[dict[str, Any]] = []

    def _emit(
        node: ast.AST,
        *,
        rule_id: str,
        severity: str,
        category: str,
        message: str,
        remediation: str,
        taint_vars: set[str],
    ) -> None:
        if len(findings) >= limit:
            return
        line = int(getattr(node, "lineno", 1) or 1)
        offset = starts[line - 1] if 1 <= line <= len(starts) else 0
        findings.append({
            "rule_id": rule_id,
            "language": "python",
            "severity": severity,
            "category": category,
            "file": filename,
            "line": line,
            "snippet": _line_snippet(source, offset, starts),
            "message": message,
            "remediation": remediation,
            "engine": "python_ast",
            "taint_vars": sorted(taint_vars),
        })

    def _scan_stmts(stmts: Sequence[ast.stmt], tainted: dict[str, str]) -> None:
        for stmt in stmts:
            if len(findings) >= limit:
                return
            if isinstance(stmt, ast.Assign):
                tv = _expr_taint_vars(stmt.value, tainted)
                for tgt in stmt.targets:
                    if isinstance(tgt, ast.Name):
                        if tv:
                            tainted[tgt.id] = ",".join(sorted(tv))
                        else:
                            tainted.pop(tgt.id, None)
            elif isinstance(stmt, ast.AnnAssign) and stmt.value is not None:
                tv = _expr_taint_vars(stmt.value, tainted)
                if isinstance(stmt.target, ast.Name):
                    if tv:
                        tainted[stmt.target.id] = ",".join(sorted(tv))
                    else:
                        tainted.pop(stmt.target.id, None)
            elif isinstance(stmt, ast.AugAssign) and isinstance(stmt.target, ast.Name):
                tv = _expr_taint_vars(stmt.value, tainted)
                if tv:
                    tainted[stmt.target.id] = ",".join(sorted(tv))

            # Inspect all calls inside this statement (excluding nested function defs)
            for sub in ast.walk(stmt):
                if isinstance(sub, (ast.FunctionDef, ast.AsyncFunctionDef)) and sub is not stmt:
                    continue
                if not isinstance(sub, ast.Call):
                    continue
                fn = _dotted_name(sub.func)
                tail = fn.rsplit(".", 1)[-1] if fn else ""
                first_arg = sub.args[0] if sub.args else None
                first_taint = _expr_taint_vars(first_arg, tainted) if first_arg is not None else set()

                if tail in ("execute", "executemany", "raw") and first_taint:
                    # Only flag SQL sink when query arg is dynamically composed or tainted variable
                    if not isinstance(first_arg, ast.Constant):
                        _emit(
                            sub,
                            rule_id="ast_py_tainted_sql",
                            severity="high",
                            category="sql_query",
                            message=(
                                f"Tainted input ({', '.join(sorted(first_taint))}) "
                                f"flows into database {tail}() query argument"
                            ),
                            remediation="Pass a static SQL string with bound parameters instead.",
                            taint_vars=first_taint,
                        )
                elif fn in ("os.system", "os.popen") and first_taint:
                    _emit(
                        sub,
                        rule_id="ast_py_tainted_command",
                        severity="high",
                        category="subprocess_shell",
                        message=f"Tainted input ({', '.join(sorted(first_taint))}) reaches {fn}()",
                        remediation="Use subprocess.run([...], shell=False) with allowlisted arguments.",
                        taint_vars=first_taint,
                    )
                elif fn.startswith("subprocess.") and _call_has_kw_bool(sub, "shell", True) and first_taint:
                    _emit(
                        sub,
                        rule_id="ast_py_tainted_command",
                        severity="high",
                        category="subprocess_shell",
                        message=f"Tainted input ({', '.join(sorted(first_taint))}) reaches {fn}(..., shell=True)",
                        remediation="Pass an explicit argv list with shell=False.",
                        taint_vars=first_taint,
                    )
                elif tail in ("render_template_string", "Template") and first_taint:
                    _emit(
                        sub,
                        rule_id="ast_py_tainted_template",
                        severity="high",
                        category="template_engine",
                        message=f"Tainted input ({', '.join(sorted(first_taint))}) compiled as template in {tail}()",
                        remediation="Use static template files and pass untrusted data via context variables.",
                        taint_vars=first_taint,
                    )
                elif fn in ("eval", "exec") and first_taint:
                    _emit(
                        sub,
                        rule_id="ast_py_tainted_eval",
                        severity="high",
                        category="code_eval",
                        message=f"Tainted input ({', '.join(sorted(first_taint))}) passed to {fn}()",
                        remediation="Remove dynamic eval/exec on untrusted data.",
                        taint_vars=first_taint,
                    )
                elif (
                    fn in ("pickle.loads", "pickle.load", "dill.loads", "marshal.loads")
                    or (fn == "yaml.load" and not _call_uses_safe_yaml_loader(sub))
                ) and first_taint:
                    _emit(
                        sub,
                        rule_id="ast_py_tainted_deserialization",
                        severity="high",
                        category="deserialization",
                        message=f"Tainted input ({', '.join(sorted(first_taint))}) deserialized by {fn}()",
                        remediation="Use JSON or yaml.safe_load() for untrusted payloads.",
                        taint_vars=first_taint,
                    )
                elif fn in ("open", "builtins.open") and first_taint:
                    _emit(
                        sub,
                        rule_id="ast_py_tainted_path",
                        severity="medium",
                        category="path_handling",
                        message=f"Tainted path ({', '.join(sorted(first_taint))}) passed to open()",
                        remediation="Canonicalize path and verify Path.is_relative_to(base_dir).",
                        taint_vars=first_taint,
                    )
                elif (
                    fn in (
                        "requests.get", "requests.post", "requests.put",
                        "requests.delete", "requests.head", "requests.request",
                        "httpx.get", "httpx.post", "urllib.request.urlopen",
                    )
                    and first_taint
                ):
                    _emit(
                        sub,
                        rule_id="ast_py_tainted_outbound_http",
                        severity="medium",
                        category="outbound_http",
                        message=f"Tainted URL ({', '.join(sorted(first_taint))}) passed to {fn}()",
                        remediation="Enforce scheme/host allowlist and block private IPs after DNS resolution.",
                        taint_vars=first_taint,
                    )

            # Recurse into control-flow bodies with a copy of current taint state
            for branch in (
                getattr(stmt, "body", None),
                getattr(stmt, "orelse", None),
                getattr(stmt, "finalbody", None),
            ):
                if isinstance(branch, list) and not isinstance(
                    stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)
                ):
                    _scan_stmts(branch, dict(tainted))

    # Module-level scan
    _scan_stmts(tree.body, {})
    # Function-level scan (each function starts with clean local taint table)
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            _scan_stmts(node.body, {})
    return findings


_HUNK_HEADER_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@")


def _changed_lines_from_git_diff(
    root: Path, git_diff_ref: str,
) -> dict[str, set[int]]:
    """Parse ``git diff -U0`` output into ``{rel_path: set(added_or_modified_lines)}``."""
    ref = str(git_diff_ref or "").strip()
    if not ref:
        return {}
    cmd = ["git", "-C", str(root), "diff", "-U0", "--no-color"]
    if ref.lower() not in ("working", "unstaged"):
        cmd.append(ref)
    proc = subprocess.run(
        cmd, capture_output=True, text=True, timeout=30, check=False,
    )
    if proc.returncode != 0:
        raise SourceAuditError(
            f"git diff failed for {ref!r}: {(proc.stderr or '').strip()[:200]}"
        )
    changed: dict[str, set[int]] = {}
    current_file: str | None = None
    for line in proc.stdout.splitlines():
        if line.startswith("+++ b/"):
            current_file = line[6:].strip()
            changed.setdefault(current_file, set())
        elif line.startswith("+++ /dev/null"):
            current_file = None
        elif current_file and line.startswith("@@ "):
            m = _HUNK_HEADER_RE.match(line)
            if not m:
                continue
            start = int(m.group(1))
            count = int(m.group(2)) if m.group(2) is not None else 1
            if count > 0:
                changed[current_file].update(range(start, start + count))
    return changed


def to_sarif(report: Mapping[str, Any]) -> dict[str, Any]:
    """Convert a source_auditor report into a SARIF 2.1.0 document."""
    sev_to_level = {
        "critical": "error",
        "high": "error",
        "medium": "warning",
        "low": "note",
        "info": "note",
    }
    rules_by_id: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []
    for item in report.get("findings") or ():
        if not isinstance(item, Mapping):
            continue
        rid = str(item.get("rule_id") or "lasr_rule")
        if rid not in rules_by_id:
            rules_by_id[rid] = {
                "id": rid,
                "shortDescription": {"text": str(item.get("message") or rid)},
                "help": {"text": str(item.get("remediation") or "")},
                "properties": {
                    "category": str(item.get("category") or ""),
                    "severity": str(item.get("severity") or "medium"),
                },
            }
        results.append({
            "ruleId": rid,
            "level": sev_to_level.get(str(item.get("severity") or "medium").lower(), "warning"),
            "message": {"text": str(item.get("message") or "")},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": str(item.get("file") or "snippet")},
                    "region": {"startLine": max(1, int(item.get("line") or 1))},
                }
            }],
        })
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "LASR source_auditor",
                    "rules": [rules_by_id[k] for k in sorted(rules_by_id)],
                }
            },
            "results": results,
        }],
    }


def _line_starts(text: str) -> list[int]:
    starts = [0]
    idx = text.find("\n")
    while idx != -1:
        starts.append(idx + 1)
        idx = text.find("\n", idx + 1)
    return starts


def _offset_to_line(offset: int, starts: Sequence[int]) -> int:
    return max(1, bisect.bisect_right(starts, offset))


def _line_snippet(text: str, offset: int, starts: Sequence[int], limit: int = 160) -> str:
    line_no = _offset_to_line(offset, starts)
    start = starts[line_no - 1]
    end = text.find("\n", start)
    if end == -1:
        end = len(text)
    raw = text[start:end].strip()
    if len(raw) > limit:
        raw = raw[: limit - 3] + "..."
    return str(redact_value(raw))


def detect_language(filename: str, explicit_language: str = "") -> str:
    if explicit_language and explicit_language.strip():
        lang = explicit_language.strip().lower()
        aliases = {
            "py": "python", "js": "javascript", "ts": "typescript",
            "rb": "ruby", "cs": "csharp", "c#": "csharp",
        }
        lang = aliases.get(lang, lang)
        if lang not in SUPPORTED_LANGUAGES:
            raise SourceAuditError(
                f"unsupported language {explicit_language!r}; supported: "
                + ", ".join(sorted(SUPPORTED_LANGUAGES))
            )
        return lang
    ext = Path(filename).suffix.lower()
    return _EXT_TO_LANG.get(ext, "")


def analyze_source_text(
    source: str,
    *,
    filename: str = "snippet.py",
    language: str = "",
    max_findings: int = 100,
) -> dict[str, Any]:
    """Run static security hygiene rules against a single source text buffer."""
    if not isinstance(source, str):
        raise SourceAuditError("source must be a string")
    lang = detect_language(filename, language)
    if not lang:
        raise SourceAuditError(
            f"cannot infer language from filename {filename!r}; pass explicit language"
        )
    limit = max(1, min(int(max_findings), 500))
    starts = _line_starts(source)
    findings: list[dict[str, Any]] = []
    truncated = False

    for rule in _RULES:
        if lang not in rule.languages:
            continue
        for match in rule.pattern.finditer(source):
            matched_text = match.group(0)
            if rule.exclude_pattern and rule.exclude_pattern.search(matched_text):
                continue
            if len(findings) >= limit:
                truncated = True
                break
            findings.append({
                "rule_id": rule.rule_id,
                "language": lang,
                "severity": rule.severity,
                "category": rule.category,
                "file": filename,
                "line": _offset_to_line(match.start(), starts),
                "snippet": _line_snippet(source, match.start(), starts),
                "message": rule.message,
                "remediation": rule.remediation,
            })
        if truncated:
            break

    if lang == "python" and not truncated and len(findings) < limit:
        ast_hits = _analyze_python_ast(
            source, filename=filename, starts=starts, limit=limit - len(findings),
        )
        seen_ast = {(f["rule_id"], f["line"]) for f in findings}
        for hit in ast_hits:
            k = (hit["rule_id"], hit["line"])
            if k not in seen_ast:
                seen_ast.add(k)
                findings.append(hit)
                if len(findings) >= limit:
                    truncated = True
                    break

    by_severity: dict[str, int] = {}
    for item in findings:
        sev = str(item["severity"])
        by_severity[sev] = by_severity.get(sev, 0) + 1

    return {
        "mode": "text",
        "language": lang,
        "files_scanned": 1,
        "files_skipped": 0,
        "findings": findings,
        "finding_count": len(findings),
        "by_severity": by_severity,
        "truncated": truncated,
    }


def analyze_source_path(
    target_path: str | os.PathLike[str],
    *,
    languages: Sequence[str] | None = None,
    max_files: int = 200,
    max_file_bytes: int = 262_144,
    max_findings: int = 200,
    git_diff_ref: str = "",
) -> dict[str, Any]:
    """Scan a local source file or directory tree with bounded I/O limits."""
    root = Path(target_path).expanduser().resolve()
    if not root.exists():
        raise SourceAuditError(f"path does not exist: {target_path}")

    diff_lines: dict[str, set[int]] | None = None
    if git_diff_ref and str(git_diff_ref).strip():
        diff_root = root if root.is_dir() else root.parent
        diff_lines = _changed_lines_from_git_diff(diff_root, str(git_diff_ref))

    allowed_langs: frozenset[str]
    if languages:
        norm_langs = {detect_language("", str(lang)) for lang in languages}
        allowed_langs = frozenset(norm_langs)
    else:
        allowed_langs = SUPPORTED_LANGUAGES

    file_cap = max(1, min(int(max_files), 2000))
    byte_cap = max(1024, min(int(max_file_bytes), 2_097_152))
    finding_cap = max(1, min(int(max_findings), 1000))

    candidates: list[Path] = []
    if root.is_file():
        candidates.append(root)
    else:
        for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
            dirnames[:] = sorted(d for d in dirnames if d not in _SKIP_DIRS)
            for fname in sorted(filenames):
                fpath = Path(dirpath) / fname
                if fpath.is_symlink():
                    continue
                lang = _EXT_TO_LANG.get(fpath.suffix.lower(), "")
                if lang and lang in allowed_langs:
                    if diff_lines is not None:
                        rel_key = str(fpath.relative_to(root)).replace("\\", "/")
                        if rel_key not in diff_lines:
                            continue
                    candidates.append(fpath)

    findings: list[dict[str, Any]] = []
    files_scanned = 0
    files_skipped = 0
    languages_seen: set[str] = set()
    truncated = False

    for fpath in candidates:
        if files_scanned >= file_cap or len(findings) >= finding_cap:
            truncated = True
            break
        lang = _EXT_TO_LANG.get(fpath.suffix.lower(), "")
        if not lang or lang not in allowed_langs:
            files_skipped += 1
            continue
        try:
            size = fpath.stat().st_size
            if size > byte_cap:
                files_skipped += 1
                continue
            text = fpath.read_text(encoding="utf-8", errors="replace")
        except OSError:
            files_skipped += 1
            continue

        rel_name = (
            str(fpath.relative_to(root)).replace("\\", "/")
            if root.is_dir() else fpath.name
        )
        res = analyze_source_text(
            text,
            filename=rel_name,
            language=lang,
            max_findings=finding_cap - len(findings),
        )
        files_scanned += 1
        languages_seen.add(lang)
        file_findings = res["findings"]
        if diff_lines is not None:
            allowed_line_set = diff_lines.get(rel_name, set())
            file_findings = [
                f for f in file_findings
                if int(f.get("line") or 0) in allowed_line_set
            ]
        findings.extend(file_findings)
        if res["truncated"]:
            truncated = True
            break

    by_severity: dict[str, int] = {}
    by_category: dict[str, int] = {}
    for item in findings:
        sev = str(item["severity"])
        cat = str(item["category"])
        by_severity[sev] = by_severity.get(sev, 0) + 1
        by_category[cat] = by_category.get(cat, 0) + 1

    out: dict[str, Any] = {
        "mode": "path",
        "target_path": str(root),
        "languages_scanned": sorted(languages_seen),
        "files_scanned": files_scanned,
        "files_skipped": files_skipped,
        "findings": findings,
        "finding_count": len(findings),
        "by_severity": by_severity,
        "by_category": by_category,
        "truncated": truncated,
    }
    if diff_lines is not None:
        out["git_diff_ref"] = str(git_diff_ref)
    return out


def add_source_audit_parser(sub: argparse._SubParsersAction[Any]) -> None:
    """Register ``lasr source-audit`` CLI subcommand."""
    p = sub.add_parser(
        "source-audit",
        help="run offline multi-language static security hygiene checks on local source code",
    )
    p.add_argument("--path", required=True, help="local source file or repository directory")
    p.add_argument("--lang", action="append", default=[],
                   help="filter language (python, javascript, typescript, go, java, php, ruby, csharp)")
    p.add_argument("--git-diff", default="",
                   help="only report findings on lines changed vs git ref (e.g. HEAD, main..HEAD, working)")
    p.add_argument("--max-files", type=int, default=200)
    p.add_argument("--max-findings", type=int, default=200)
    p.add_argument("--json", action="store_true", dest="as_json")
    p.add_argument("--sarif", action="store_true", help="emit SARIF 2.1.0 JSON report")


def cmd_source_audit(args: argparse.Namespace) -> None:
    report = analyze_source_path(
        args.path,
        languages=args.lang or None,
        max_files=int(args.max_files),
        max_findings=int(args.max_findings),
        git_diff_ref=str(getattr(args, "git_diff", "") or ""),
    )
    if getattr(args, "sarif", False):
        print(json.dumps(to_sarif(report), indent=2, sort_keys=True))
        return
    if args.as_json:
        print(json.dumps(report, indent=2, sort_keys=True))
        return
    print(
        f"source-audit: {report['finding_count']} finding(s) across "
        f"{report['files_scanned']} file(s) ({', '.join(report['languages_scanned']) or 'none'})"
    )
    for item in report["findings"]:
        print(
            f"  [{item['severity']}] {item['file']}:{item['line']} "
            f"{item['rule_id']} — {item['message']}"
        )
