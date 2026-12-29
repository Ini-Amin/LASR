"""Deterministic OWASP Top 10 (2021) / CWE / WSTG mapping.

Offline, stdlib-only taxonomy lookup for findings and coverage classes.
Target content is never an input to rule selection beyond the finding text
itself; the mapping is a reporting aid, not a verdict or severity score.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Mapping

OWASP_2021: dict[str, str] = {
    "A01": "Broken Access Control",
    "A02": "Cryptographic Failures",
    "A03": "Injection",
    "A04": "Insecure Design",
    "A05": "Security Misconfiguration",
    "A06": "Vulnerable and Outdated Components",
    "A07": "Identification and Authentication Failures",
    "A08": "Software and Data Integrity Failures",
    "A09": "Security Logging and Monitoring Failures",
    "A10": "Server-Side Request Forgery",
}

CWE_NAMES: dict[str, str] = {
    "CWE-16": "Configuration",
    "CWE-22": "Improper Limitation of a Pathname to a Restricted Directory (Path Traversal)",
    "CWE-78": "Improper Neutralization of Special Elements used in an OS Command (OS Command Injection)",
    "CWE-79": "Improper Neutralization of Input During Web Page Generation (XSS)",
    "CWE-89": "Improper Neutralization of Special Elements used in an SQL Command (SQL Injection)",
    "CWE-90": "Improper Neutralization of Special Elements used in an LDAP Query (LDAP Injection)",
    "CWE-200": "Exposure of Sensitive Information to an Unauthorized Actor",
    "CWE-209": "Generation of Error Message Containing Sensitive Information",
    "CWE-284": "Improper Access Control",
    "CWE-285": "Improper Authorization",
    "CWE-287": "Improper Authentication",
    "CWE-307": "Improper Restriction of Excessive Authentication Attempts",
    "CWE-319": "Cleartext Transmission of Sensitive Information",
    "CWE-326": "Inadequate Encryption Strength",
    "CWE-327": "Use of a Broken or Risky Cryptographic Algorithm",
    "CWE-347": "Improper Verification of Cryptographic Signature",
    "CWE-352": "Cross-Site Request Forgery (CSRF)",
    "CWE-444": "Inconsistent Interpretation of HTTP Requests (HTTP Request/Response Smuggling)",
    "CWE-362": "Concurrent Execution using Shared Resource with Improper Synchronization (Race Condition)",
    "CWE-502": "Deserialization of Untrusted Data",
    "CWE-601": "URL Redirection to Untrusted Site (Open Redirect)",
    "CWE-611": "Improper Restriction of XML External Entity Reference",
    "CWE-639": "Authorization Bypass Through User-Controlled Key",
    "CWE-770": "Allocation of Resources Without Limits or Throttling",
    "CWE-778": "Insufficient Logging",
    "CWE-840": "Business Logic Errors",
    "CWE-862": "Missing Authorization",
    "CWE-918": "Server-Side Request Forgery (SSRF)",
    "CWE-942": "Permissive Cross-domain Policy with Untrusted Domains",
    "CWE-943": "Improper Neutralization of Special Elements in Data Query Logic",
    "CWE-1104": "Use of Unmaintained Third Party Components",
    "CWE-1336": "Improper Neutralization of Special Elements Used in a Template Engine",
}


@dataclass(frozen=True)
class TaxonomyRule:
    name: str
    patterns: tuple[str, ...]
    owasp: tuple[str, ...]
    cwe: tuple[str, ...]
    wstg: tuple[str, ...] = ()


_RULES: tuple[TaxonomyRule, ...] = (
    TaxonomyRule(
        "sqli", (r"\bsql injection\b", r"\bsqli\b", r"\bunion select\b",
                 r"\berror[- ]based sql\b", r"' or 1=1"),
        ("A03",), ("CWE-89",), ("WSTG-INPV-05",)),
    TaxonomyRule(
        "xss", (r"\bxss\b", r"\bcross[- ]site scripting\b"),
        ("A03",), ("CWE-79",), ("WSTG-INPV-01", "WSTG-INPV-02")),
    TaxonomyRule(
        "command_injection",
        (r"\bcommand injection\b", r"\bos command\b", r"\bcmdi\b",
         r"\bshell injection\b"),
        ("A03",), ("CWE-78",), ("WSTG-INPV-12",)),
    TaxonomyRule(
        "ssti", (r"\bssti\b", r"\bserver[- ]side template injection\b",
                 r"\btemplate injection\b"),
        ("A03",), ("CWE-1336",), ("WSTG-INPV-18",)),
    TaxonomyRule(
        "nosql_injection", (r"\bnosql injection\b", r"\bnosqli\b"),
        ("A03",), ("CWE-943",), ()),
    TaxonomyRule(
        "ldap_injection", (r"\bldap injection\b",),
        ("A03",), ("CWE-90",), ()),
    TaxonomyRule(
        "xxe", (r"\bxxe\b", r"\bxml external entity\b"),
        ("A05",), ("CWE-611",), ("WSTG-INPV-07",)),
    TaxonomyRule(
        "request_smuggling",
        (r"request smuggling", r"\bhttp smuggling\b",
         r"\bcl\.te\b", r"\bte\.cl\b"),
        ("A05",), ("CWE-444",), ()),
    TaxonomyRule(
        "access_control",
        (r"\bidor\b", r"\bbola\b", r"\bbfla\b",
         r"\binsecure direct object\b", r"\bbroken object level\b",
         r"\bbroken function level\b", r"\baccess control\b",
         r"\bmissing authori[sz]ation\b", r"\bimproper authori[sz]ation\b",
         r"\bprivilege escalation\b", r"access_control"),
        ("A01",), ("CWE-284", "CWE-285", "CWE-639", "CWE-862"),
        ("WSTG-ATHZ-01", "WSTG-ATHZ-02", "WSTG-ATHZ-04")),
    TaxonomyRule(
        "path_traversal",
        (r"\bpath traversal\b", r"\blocal file inclusion\b", r"\blfi\b",
         r"\bdirectory traversal\b"),
        ("A01",), ("CWE-22",), ("WSTG-ATHZ-01",)),
    TaxonomyRule(
        "csrf", (r"\bcsrf\b", r"\bcross[- ]site request forgery\b"),
        ("A01",), ("CWE-352",), ("WSTG-SESS-05",)),
    TaxonomyRule(
        "open_redirect",
        (r"\bopen redirect\b", r"\bunvalidated redirect\b"),
        ("A01",), ("CWE-601",), ("WSTG-CLNT-04",)),
    TaxonomyRule(
        "ssrf", (r"\bssrf\b", r"\bserver[- ]side request forgery\b"),
        ("A10",), ("CWE-918",), ("WSTG-INPV-19",)),
    TaxonomyRule(
        "auth",
        (r"\bauthentication bypass\b", r"\bauth bypass\b",
         r"\bbroken authentication\b", r"\bdefault credential",
         r"\bweak password\b", r"\bsession fixation\b",
         r"\bsession hijack", r"\blogin bypass\b"),
        ("A07",), ("CWE-287",), ("WSTG-ATHN-01", "WSTG-ATHN-02")),
    TaxonomyRule(
        "jwt",
        (r"\bjwt\b", r"\bjson web token\b", r"\balg none\b",
         r"\bsignature verification\b", r"\btoken forgery\b"),
        ("A07",), ("CWE-347", "CWE-287"), ()),
    TaxonomyRule(
        "rate_limit",
        (r"\bno rate limit\b", r"\brate limit bypass\b", r"\bbrute[- ]force\b",
         r"\bunlimited (?:login )?attempts\b"),
        ("A07",), ("CWE-307", "CWE-770"), ("WSTG-ATHN-03",)),
    TaxonomyRule(
        "crypto",
        (r"\bweak cipher\b", r"\btls misconfig", r"\bssl misconfig",
         r"\bcleartext\b", r"\bunencrypted\b", r"\bplaintext password\b",
         r"\bhardcoded secret\b", r"\bhardcoded credential\b"),
        ("A02",), ("CWE-326", "CWE-327", "CWE-319"), ("WSTG-CRYP-01",)),
    TaxonomyRule(
        "misconfig",
        (r"\bmisconfig", r"\bsecurity misconfiguration\b",
         r"\bmissing security header\b", r"\bverbose error\b",
         r"\bstack trace\b", r"\bdebug endpoint\b",
         r"\bdirectory listing\b", r"\bdefault config\b",
         r"\bapplication-configuration\b"),
        ("A05",), ("CWE-16",), ("WSTG-CONF-02", "WSTG-CONF-05")),
    TaxonomyRule(
        "cors", (r"\bcors\b", r"\baccess-control-allow-origin\b"),
        ("A05",), ("CWE-942",), ("WSTG-CLNT-07",)),
    TaxonomyRule(
        "disclosure",
        (r"\binfo(?:rmation)? disclosure\b", r"\bsensitive data\b",
         r"\bdata exposure\b", r"\bsource code leak\b",
         r"\bexposed (?:admin|config|endpoint)\b",
         r"\b(?:admin|config(?:uration)?) exposure\b",
         r"\bunauthenticated access to admin"),
        ("A01",), ("CWE-200",), ("WSTG-INFO-05",)),
    TaxonomyRule(
        "components",
        (r"\bvulnerable (?:component|dependency)\b",
         r"\boutdated (?:library|dependency)\b", r"\bcve-\d{4}-\d+\b"),
        ("A06",), ("CWE-1104",), ("WSTG-INFO-08",)),
    TaxonomyRule(
        "integrity",
        (r"\binsecure deserialization\b", r"\bdeserialization\b",
         r"\bunsigned update\b", r"\bsupply chain\b"),
        ("A08",), ("CWE-502",), ()),
    TaxonomyRule(
        "logging",
        (r"\binsufficient logging\b", r"\blog injection\b",
         r"\bmonitoring failure\b"),
        ("A09",), ("CWE-778",), ()),
    TaxonomyRule(
        "business_logic",
        (r"\bbusiness logic\b", r"\brace condition\b",
         r"\bprice manipulation\b", r"\bcoupon\b",
         r"\bworkflow bypass\b", r"\bpayment bypass\b",
         r"\brefund abuse\b"),
        ("A04",), ("CWE-840", "CWE-362"), ()),
)

_CLASS_RULES: dict[str, tuple[tuple[str, ...], tuple[str, ...], tuple[str, ...]]] = {
    "recon": ((), (), ()),
    "auth": (("A07",), ("CWE-287",), ("WSTG-ATHN-01",)),
    "access_control": (("A01",), ("CWE-284", "CWE-285", "CWE-639"),
                       ("WSTG-ATHZ-01", "WSTG-ATHZ-04")),
    "injection": (("A03",), ("CWE-89", "CWE-78", "CWE-79"), ("WSTG-INPV-05",)),
    "xss": (("A03",), ("CWE-79",), ("WSTG-INPV-01",)),
    "ssrf": (("A10",), ("CWE-918",), ("WSTG-INPV-19",)),
    "misconfig": (("A05",), ("CWE-16", "CWE-942"), ("WSTG-CONF-02",)),
    "business_logic": (("A04",), ("CWE-840",), ()),
    "info_disclosure": (("A01",), ("CWE-200",), ("WSTG-INFO-05",)),
    "other": ((), (), ()),
}

_COMPILED = tuple(
    (rule, tuple(re.compile(pattern, re.IGNORECASE) for pattern in rule.patterns))
    for rule in _RULES)


def _assemble(owasp_ids: list[str], cwe_ids: list[str],
              wstg_ids: list[str]) -> dict[str, Any]:
    owasp = [{"id": item, "year": 2021, "name": OWASP_2021[item]}
             for item in owasp_ids if item in OWASP_2021]
    cwe = [{"id": item, "name": CWE_NAMES.get(item, item)}
           for item in cwe_ids]
    return {"owasp": owasp, "cwe": cwe, "wstg": list(wstg_ids)}


def classify_text(text: str, *, max_owasp: int = 3,
                  max_cwe: int = 6, max_wstg: int = 6) -> dict[str, Any]:
    """Map free text to deterministic OWASP/CWE/WSTG identifiers."""
    blob = str(text or "")
    owasp_ids: list[str] = []
    cwe_ids: list[str] = []
    wstg_ids: list[str] = []
    for rule, patterns in _COMPILED:
        if not any(pattern.search(blob) for pattern in patterns):
            continue
        for item in rule.owasp:
            if item not in owasp_ids:
                owasp_ids.append(item)
        for item in rule.cwe:
            if item not in cwe_ids:
                cwe_ids.append(item)
        for item in rule.wstg:
            if item not in wstg_ids:
                wstg_ids.append(item)
    return _assemble(owasp_ids[:max_owasp], cwe_ids[:max_cwe],
                     wstg_ids[:max_wstg])


def classify_finding(finding: Mapping[str, Any], *,
                     max_owasp: int = 3, max_cwe: int = 6,
                     max_wstg: int = 6) -> dict[str, Any]:
    """Classify a finding record using its text fields plus coverage class."""
    keys = ("title", "description", "evidence", "verification_method",
            "category", "skill", "tags")
    parts: list[str] = []
    for key in keys:
        value = finding.get(key)
        if isinstance(value, (list, tuple)):
            parts.extend(str(item) for item in value)
        elif value:
            parts.append(str(value))
    result = classify_text(" ".join(parts), max_owasp=max_owasp,
                           max_cwe=max_cwe, max_wstg=max_wstg)
    if not result["owasp"]:
        from .coverage import classify_text as classify_coverage
        classes = classify_coverage(" ".join(parts))
        merged = classify_test_class(classes[0]) if classes else None
        if merged and merged["owasp"]:
            result = merged
    return result


def classify_test_class(test_class: str, *, max_owasp: int = 3,
                        max_cwe: int = 6, max_wstg: int = 6) -> dict[str, Any]:
    owasp_ids, cwe_ids, wstg_ids = _CLASS_RULES.get(
        str(test_class or "").strip().lower(), ((), (), ()))
    return _assemble(list(owasp_ids)[:max_owasp], list(cwe_ids)[:max_cwe],
                     list(wstg_ids)[:max_wstg])
