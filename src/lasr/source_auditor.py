"""Multi-language static source code security & hygiene linter.

Pure Python standard library rule-based static analyzer (comparable to
lightweight Bandit/Semgrep checks) covering Python, JavaScript/TypeScript,
Go, Java, and PHP. Operates strictly offline on local files or inline source
text without executing target code.
"""
from __future__ import annotations

import argparse
import bisect
from dataclasses import dataclass
import json
import os
from pathlib import Path
import re
from typing import Any, Sequence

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
}

SUPPORTED_LANGUAGES = frozenset({"python", "javascript", "typescript", "go", "java", "php"})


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
)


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
        aliases = {"py": "python", "js": "javascript", "ts": "typescript"}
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
) -> dict[str, Any]:
    """Scan a local source file or directory tree with bounded I/O limits."""
    root = Path(target_path).expanduser().resolve()
    if not root.exists():
        raise SourceAuditError(f"path does not exist: {target_path}")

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
            str(fpath.relative_to(root)) if root.is_dir() else fpath.name
        )
        res = analyze_source_text(
            text,
            filename=rel_name,
            language=lang,
            max_findings=finding_cap - len(findings),
        )
        files_scanned += 1
        languages_seen.add(lang)
        findings.extend(res["findings"])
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

    return {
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


def add_source_audit_parser(sub: argparse._SubParsersAction[Any]) -> None:
    """Register ``lasr source-audit`` CLI subcommand."""
    p = sub.add_parser(
        "source-audit",
        help="run offline multi-language static security hygiene checks on local source code",
    )
    p.add_argument("--path", required=True, help="local source file or repository directory")
    p.add_argument("--lang", action="append", default=[],
                   help="filter language (python, javascript, typescript, go, java, php)")
    p.add_argument("--max-files", type=int, default=200)
    p.add_argument("--max-findings", type=int, default=200)
    p.add_argument("--json", action="store_true", dest="as_json")


def cmd_source_audit(args: argparse.Namespace) -> None:
    report = analyze_source_path(
        args.path,
        languages=args.lang or None,
        max_files=int(args.max_files),
        max_findings=int(args.max_findings),
    )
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
