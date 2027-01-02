#!/usr/bin/env python3
"""Install selected external web/API skill documents into native LASR packs.

Only the security-relevant documentation is copied (SKILL.md + LICENSE).
No upstream scripts are executed or imported. The manifest is updated with
per-file hashes, repo source and license metadata so the native pack tools
can actually search the installed skills.
"""
from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
PACKS_ROOT = ROOT / "src" / "lasr" / "data" / "packs"
MANIFEST_PATH = PACKS_ROOT / "manifest.json"

REVERSE_COMPANION_DOCS = [
    "api-security/references/jwt-oauth-testing.md",
    "api-security/references/rest-graphql-testing.md",
    "js-reverse/references/ast-deobfuscation.md",
    "js-reverse/references/automation-entry.md",
    "js-reverse/references/env-patching.md",
    "js-reverse/references/fallbacks.md",
    "js-reverse/references/instrumentation.md",
    "js-reverse/references/local-rebuild.md",
    "js-reverse/references/mcp-task-template.md",
    "js-reverse/references/node-env-rebuild.md",
    "js-reverse/references/output-contract.md",
    "js-reverse/references/task-artifacts.md",
    "js-reverse/references/task-input-template.md",
    "js-reverse/references/tool-defaults.md",
    "patch-diff-exploit/references/diff-tools-comparison.md",
    "patch-diff-exploit/references/patch-tuesday-workflow.md",
    "patch-diff-exploit/references/root-cause-and-poc.md",
    "pentest-tools/references/automation-loop-pattern.md",
    "pentest-tools/references/awesome-pentest-digest.md",
    "pentest-tools/references/burpsuite-mcp-guide.md",
    "pentest-tools/references/client-side-lab-playbook.md",
    "pentest-tools/references/pentest-ai-agents-matrix.md",
    "pentest-tools/references/pentest-loop.md",
    "pentest-tools/references/recon-pipeline.md",
    "reverse-engineering/references/nonpe-format-cookbook.md",
]

# in-file tool definitions are method references, not installed executables

# Curated web/API skill set from Mukul975's Anthropic cybersecurity skills.
ACS_SLUGS = [
    "performing-api-fuzzing-with-restler",
    "performing-soap-web-service-security-testing",
    "attacking-oauth-with-device-code-phishing",
    "conducting-api-security-testing",
    "exploiting-http-request-smuggling",
    "exploiting-idor-vulnerabilities",
    "exploiting-jwt-algorithm-confusion-attack",
    "exploiting-mass-assignment-in-rest-apis",
    "exploiting-oauth-misconfiguration",
    "exploiting-websocket-vulnerabilities",
    "performing-blind-ssrf-exploitation",
    "performing-graphql-depth-limit-attack",
    "performing-graphql-introspection-attack",
    "performing-graphql-security-assessment",
    "performing-http-parameter-pollution-attack",
    "performing-jwt-none-algorithm-attack",
    "performing-oauth-scope-minimization-review",
    "performing-ssrf-vulnerability-exploitation",
    "testing-api-for-mass-assignment-vulnerability",
    "testing-cors-misconfiguration",
    "testing-for-broken-access-control",
    "testing-for-host-header-injection",
    "testing-for-xss-vulnerabilities",
    "testing-for-xxe-injection-vulnerabilities",
    "testing-jwt-token-security",
    "testing-oauth2-implementation-flaws",
    "testing-websocket-api-security",
]
REVERSE_SLUGS = ["api-security", "js-reverse", "pentest-tools", "patch-diff-exploit"]
ACS_COMPANION_DOCS = (
    [f"{slug}/references/api-reference.md" for slug in ACS_SLUGS]
    + ["attacking-oauth-with-device-code-phishing/references/standards.md"])


CYBER_SKILLS_SLUGS = [
    "03-web-application-security/01-sql-injection-testing",
    "03-web-application-security/02-xss-testing",
    "03-web-application-security/03-ssrf-testing",
    "03-web-application-security/04-idor-and-broken-access-control",
    "03-web-application-security/05-authentication-testing",
    "03-web-application-security/06-csrf-testing",
    "03-web-application-security/07-file-upload-vulnerabilities",
    "03-web-application-security/08-xxe-injection",
    "03-web-application-security/09-ssti-testing",
    "03-web-application-security/10-security-headers",
    "04-api-security/01-broken-object-level-authorization",
    "04-api-security/02-broken-authentication",
    "04-api-security/03-excessive-data-exposure",
    "04-api-security/05-mass-assignment",
    "04-api-security/06-graphql-security",
    "04-api-security/07-jwt-attacks",
]


def _sha(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def _git_head(repo: Path) -> str:
    return subprocess.check_output(
        ["git", "-C", str(repo), "rev-parse", "HEAD"], text=True).strip()


def _pack_item(pack: Path, path: Path, title: str, commit: str,
               license_id: str, description: str, attribution: str,
               upstream_url: str = "", source_path_override: str = "") -> dict[str, Any]:
    raw = path.read_bytes()
    rel = path.relative_to(PACKS_ROOT).as_posix()
    return {
        "id": rel,
        "pack": path.relative_to(PACKS_ROOT).parts[0],
        "kind": ("skill" if path.name == "SKILL.md"
                  else "metadata" if path.name == "README.md"
                  else "license" if path.name == "LICENSE" else "reference"),
        "title": title,
        "description": description,
        "domain": "web-api",
        "tags": ["web", "api", "offensive", "skill", "external-vendor"],
        "path": rel,
        "source_path": source_path_override or f"src/lasr/data/packs/{rel}",
        "source_url": (upstream_url or
                       f"https://github.com/Ini-Amin/LASR/blob/main/src/lasr/data/packs/{rel}"),
        "source_commit": commit,
        "license": license_id,
        "attribution": attribution,
        "sha256": _sha(raw),
        "bytes": len(raw),
        "media_type": "text/plain" if path.name == "LICENSE" else "text/markdown",
    }


def install_pack(*, repo: Path, pack_id: str, slugs: list[str], source_repo: str,
                 license_id: str, attribution: str, title: str,
                 additional_docs: list[str] | None = None,
                 source_root: str = "skills") -> dict[str, Any]:
    pack = PACKS_ROOT / pack_id
    pack.mkdir(parents=True, exist_ok=True)
    commit = _git_head(repo)
    docs: list[dict[str, Any]] = []
    for slug in slugs:
        src = repo / source_root / slug / "SKILL.md"
        if not src.exists():
            raise FileNotFoundError(src)
        dst = pack / source_root / slug / "SKILL.md"
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(src, dst)
        docs.append(_pack_item(
            pack, dst, f"{slug}: {title}", commit, license_id,
            f"Vendored {title} playbook for authorized web/API security assessment.",
            attribution,
            upstream_url=f"{source_repo}/blob/{commit}/{src.relative_to(repo).as_posix()}",
            source_path_override=src.relative_to(repo).as_posix()))
    for doc in additional_docs or []:
        src = repo / source_root / doc
        if not src.exists():
            raise FileNotFoundError(src)
        dst = pack / source_root / doc
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(src, dst)
        docs.append(_pack_item(
            pack, dst, f"{doc}: {title} companion reference", commit,
            license_id, "Companion technical reference retained from upstream; not an executable script.",
            attribution,
            upstream_url=f"{source_repo}/blob/{commit}/{src.relative_to(repo).as_posix()}",
            source_path_override=src.relative_to(repo).as_posix()))
    license_src = repo / "LICENSE"
    if not license_src.exists():
        raise FileNotFoundError(f"license file missing: {license_src}")
    shutil.copyfile(license_src, pack / "LICENSE")
    docs.append(_pack_item(
        pack, pack / "LICENSE", f"{title} license", commit, license_id,
        f"Upstream license terms for {title} content redistribution.", attribution,
        upstream_url=f"{source_repo}/blob/{commit}/LICENSE",
        source_path_override="LICENSE"))
    (pack / "README.md").write_text(
        f"# {title}\n\n"
        f"Curated subset ({len(docs)} documents) of {source_repo}, focused on "
        "web/API vulnerability methodology for authorized pentests and red teams.\n\n"
        "Primary SKILL.md documents, directly referenced technical companion "
        "documents and licences are copied. No upstream agent scripts, host runners "
        "or installers are imported or executed. LASR scope/evidence rules apply.\n"
        "Attribution and license text are retained per source.\n")
    docs.append(_pack_item(
        pack, pack / "README.md", f"{title} README", commit, license_id,
        "Pack origin, subset selection and authorization note.", attribution))
    return {"docs": docs, "commit": commit, "license_id": license_id,
            "attribution": attribution, "title": title,
            "source_repo": source_repo}


def update_manifest(install: dict[str, Any], title: str) -> None:
    manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    docs = install["docs"]
    pack_id, commit = install["pack_id"], install["commit"]
    manifest["items"] = [i for i in manifest.get("items", []) if i.get("pack") != pack_id] + docs
    packs = [p for p in manifest.get("packs", []) if p.get("id") != pack_id]
    packs.append({
        "id": pack_id, "title": title,
        "description": f"{len(docs)} curated web/API security skills and technical reference entries for authorized testing.",
        "license": install["license_id"] if install["license_id"] not in ("MIT License", "MIT") else "MIT",
        "attribution": install["attribution"],
        "source_repo": install["source_repo"],
        "source_commit": commit,
        "source_path": f"src/lasr/data/packs/{pack_id}",
        "coverage": {"c2": False, "soc": False, "dfir": False,
                     "offensive_audit": True},
        "coverage_note": "Curated methodology only. No upstream scripts executed; use only within authorized scope.",
        "domains": ["web", "api", "cloud", "auth", "oauth", "graphql", "ssrf", "jwt", "xss"],
        "license_files": [f"{pack_id}/LICENSE"],
        "notice_files": [], "item_count": len(docs),
             "version": f"vs-{commit[:10]}",
        })
    manifest["packs"] = packs
    manifest["generated_at"] = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    MANIFEST_PATH.write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n",
                             encoding="utf-8")


def main() -> None:
    installs = []
    acs = install_pack(
        repo=Path("/tmp/acs-skills"), pack_id="anthropic-cybersecurity-skills",
        slugs=ACS_SLUGS,
        source_repo="https://github.com/mukul975/Anthropic-Cybersecurity-Skills",
        license_id="Apache-2.0", attribution="mukul975 — Anthropic Cybersecurity Skills (Apache-2.0)",
        title="Anthropic Cybersecurity Web/API Skills",
        additional_docs=ACS_COMPANION_DOCS)
    acs["pack_id"] = "anthropic-cybersecurity-skills"
    update_manifest(acs, acs["title"])
    installs.append(("anthropic-cybersecurity-skills", len(acs["docs"]) - 1))

    rev = install_pack(
        repo=Path("/tmp/reverse-skill"), pack_id="reverse-skill",
        slugs=REVERSE_SLUGS,
        source_repo="https://github.com/zhaoxuya520/reverse-skill",
        license_id="MIT", attribution="zhaoxuya520 — reverse-skill (MIT)",
        title="Reverse Web/API Security Skills",
        additional_docs=REVERSE_COMPANION_DOCS)
    rev["pack_id"] = "reverse-skill"
    update_manifest(rev, rev["title"])
    installs.append(("reverse-skill", len(rev["docs"]) - 1))

    cyber = install_pack(
        repo=Path("/tmp/cyber-skills"), pack_id="cyber-skills-web",
        slugs=CYBER_SKILLS_SLUGS,
        source_repo="https://github.com/jihedbfr-art/cyber-skills",
        license_id="MIT", attribution="Jihed Ben Arfa — cyber-skills (MIT)",
        title="Web/API Cyber Skills")
    cyber["pack_id"] = "cyber-skills-web"
    update_manifest(cyber, cyber["title"])
    installs.append(("cyber-skills-web", len(cyber["docs"]) - 1))
    print(json.dumps({"installed": installs}, indent=2))


if __name__ == "__main__":
    main()
