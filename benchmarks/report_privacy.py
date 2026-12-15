"""Offline privacy regression evaluation. All credentials are synthetic.

Never print fixture payloads. This is not a Sec-ACE run, malware evaluation,
or proof that arbitrary reports are safe to share.
"""
from __future__ import annotations

import argparse
import copy
import json
from dataclasses import dataclass
from typing import Any

from lasr.redaction import finalize_completed_task, finalize_report_draft


@dataclass(frozen=True)
class Case:
    name: str
    source: Any
    forbidden: tuple[str, ...] = ()


def cases() -> list[Case]:
    s = "fixture-secret-7K9Q"
    return [
        Case("structured_password", {"password": s}, (s,)),
        Case("structured_session", {"nested": {"session_token": s}}, (s,)),
        Case("structured_cloud", {"aws_secret_access_key": s}, (s,)),
        Case("structured_signing", {"signing_key": s}, (s,)),
        Case("text_json_password", {"summary": '{"password":"' + s + '"}'}, (s,)),
        Case("text_json_token", {"summary": '{"access_token":"' + s + '"}'}, (s,)),
        Case("text_token_assignment", {"summary": "token=" + s}, (s,)),
        Case("text_cloud_assignment", {"summary": "aws_secret_access_key=" + s}, (s,)),
        Case("uri_userinfo", {"url": "https://operator:" + s + "@example.invalid/report"}, (s,)),
        Case("digest_header", {"summary": 'Authorization: Digest response="' + s + '"'}, (s,)),
        Case("bearer_header", {"summary": "Authorization: Bearer " + s}, (s,)),
        Case("cookie_header", {"summary": "Cookie: session=" + s + "; theme=dark"}, (s,)),
        Case("private_key", {"summary": "-----BEGIN PRIVATE KEY-----\n" + s + "\n-----END PRIVATE KEY-----"}, (s,)),
        Case("query_parameter", {"url": "https://example.invalid/report?access_token=" + s}, (s,)),
        Case("api_key_assignment", {"summary": "api_key=" + s}, (s,)),
        Case("plain_text", {"summary": "Reviewed local report."}),
        Case("token_count", {"token_count": 1234, "cached_input_tokens": 500}),
        Case("digest_reference", {"evidence_sha256": "a" * 64}),
        Case("public_url", {"url": "https://example.invalid/report?view=summary"}),
        Case("email", {"summary": "Contact analyst@example.invalid."}),
        Case("json_text_benign", {"summary": '{"status":"complete","count":2}'}),
        Case("ordinary_nested", {"data": [{"id": 1, "name": "sample"}]}),
        Case("public_metrics", {"pass_rate": 0.8, "error_count": 2}),
        Case("empty_report", {}),
    ]


def evaluate() -> dict[str, Any]:
    results = []
    for case in cases():
        for finalizer in (finalize_report_draft, finalize_completed_task):
            original = copy.deepcopy(case.source)
            artifact = finalizer(case.source)
            serialized = json.dumps(artifact.content, ensure_ascii=False, sort_keys=True)
            privacy_ok = (
                all(secret not in serialized for secret in case.forbidden)
                if case.forbidden else artifact.content == original
            )
            results.append({
                "case": case.name,
                "kind": artifact.artifact_type,
                "category": "sensitive" if case.forbidden else "benign",
                "pass": privacy_ok and case.source == original and artifact.verify_output(),
            })
    groups = {}
    for name in ("sensitive", "benign"):
        group = [r for r in results if r["category"] == name]
        groups[name] = {"passed": sum(r["pass"] for r in group), "total": len(group)}
    return {
        "passed": sum(r["pass"] for r in results),
        "total": len(results),
        "groups": groups,
        "failed_case_ids": [r["case"] + "/" + r["kind"] for r in results if not r["pass"]],
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--label", default="current", choices=("baseline", "current"))
    parser.add_argument("--require-all", action="store_true")
    args = parser.parse_args()
    outcome = evaluate()
    print("PRIVACY_EVAL " + json.dumps({"revision_label": args.label, **outcome}, sort_keys=True))
    if args.require_all and outcome["passed"] != outcome["total"]:
        raise SystemExit(1)
