#!/usr/bin/env python3
"""Install small static router/catalog/porting docs and correct foundation licenses.

Only reviewed static text is vendored. No upstream engine/agent/scripts are
executed. The metadata stays source-repo/commit provenance, not accidental
LASR-owned upstream attribution.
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
SPECS = [
    ("claude-bug-bounty", "/tmp/claude-bug-bounty", "shuvonsec/claude-bug-bounty",
     [("SKILL.md", "routing"), ("OPENCODE.md", "reference")]),
    ("claude-red", "/tmp/claude-red", "SnailSploit/Claude-Red",
     [("claude-skills.json", "catalog"), ("MINDMAP.md", "routing")]),
    ("claude-bughunter", "/tmp/claude-bughunter", "elementalsouls/Claude-BugHunter",
     [("ENGAGEMENTS.md", "reference"), ("USAGE.md", "reference"),
      ("SECURITY.md", "reference"), ("docs/multi-harness.md", "reference"),
      ("docs/credits.md", "reference")]),
    ("reverse-skill", "/tmp/reverse-skill", "zhaoxuya520/reverse-skill",
     [("skills/SKILL.md", "routing"), ("skills/routing.md", "routing"),
      ("skills/MASTER-ROUTING.md", "routing"), ("RULES.md", "reference"),
      ("skills/tool-index.md.template", "template")]),
]
FOUNDATION_SKILLS = (
    "bb-methodology", "bug-bounty", "bugcrowd-reporting", "meme-coin-audit",
    "report-writing", "security-arsenal", "triage-validation", "web2-recon",
)
FOUNDATION_COMMANDS = (
    "autopilot", "chain", "hunt", "intel", "memory-gc", "pickup", "recon",
    "remember", "report", "scope", "surface", "token-scan",
)


def _sha(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def _commit(repo: Path) -> str:
    return subprocess.check_output(["git", "-C", str(repo), "rev-parse", "HEAD"],
                                    text=True).strip()


def _item(rel: str, commit: str, license_name: str, kind: str, repo_url: str,
          path: str) -> dict[str, Any]:
    target = PACKS_ROOT / rel
    raw = target.read_bytes()
    return {
        "id": rel, "pack": rel.split("/", 1)[0], "kind": kind,
        "title": repo_url.rsplit("/", 1)[-1] + " porting reference",
        "description": "Static upstream routing/porting reference. No executable agent semantics implied.",
        "domain": "web-api", "tags": ["web", "api", "router", kind],
        "path": rel,
        "source_path": path,
        "source_url": f"{repo_url}/blob/{commit}/{path}",
        "source_commit": commit, "license": license_name,
        "attribution": f"{repo_url} ({license_name})",
        "sha256": _sha(raw), "bytes": len(raw), "media_type": "text/markdown",
    }


PIN_CBB = "62fb146c61d97b9d047f702db37ddfc85d7150b0"
PEST_PACKS = {
    "claude-bug-bounty": ("shuvonsec/claude-bug-bounty", "82f4512ec432765297c36e6b3ef7dc3fe5a58be2"),
    "claude-red": ("SnailSploit/Claude-Red", "6196ba7464662de34e8744d359f175d1a7bca530"),
    "claude-bughunter": ("elementalsouls/Claude-BugHunter", PIN_CBB),
    "reverse-skill": ("zhaoxuya520/reverse-skill", "d3498a1ecd8960ea7c2cca45a90a4de61bba5e42"),
}


def main() -> None:
    manifest = json.loads(MANIFEST_PATH.read_text())
    for pack_id, repo_text, source_repo, docs in SPECS:
        repo = Path(repo_text)
        pack_id_text = pack_id
        pack_root = PACKS_ROOT / pack_id_text
        if not repo.exists():
            raise FileNotFoundError(repo)
        commit = _commit(repo)
        existing_pack = next(p for p in manifest["packs"] if p["id"] == pack_id_text)
        lic = existing_pack["license"]
        for slug, kind in docs:
            src = repo / slug
            if not src.exists():
                raise FileNotFoundError(src)
            dst = pack_root / slug
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(src, dst)
            rel = dst.relative_to(PACKS_ROOT).as_posix()
            upstream_rel = slug
            upstream_url = f"https://github.com/{source_repo}/blob/{commit}/{upstream_rel}"
            manifest["items"] = [i for i in manifest["items"] if i["id"] != rel]
            manifest["items"].append(_item(
                rel, commit, lic, kind, upstream_url, upstream_rel))
        existing_pack["source_commit"] = commit
        existing_pack["item_count"] = sum(1 for i in manifest["items"] if i["pack"] == pack_id_text)
    manifest["generated_at"] = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    MANIFEST_PATH.write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n",
                             encoding="utf-8")
    # This is the direct byte pin of claude-bughunter: do not silently refresh to newer HEAD.
    cbb = next(p for p in manifest["packs"] if p["id"] == "claude-bughunter")
    cbb["source_commit"] = PIN_CBB
    for item in manifest["items"]:
        if item["pack"] == "claude-bughunter":
            item["source_commit"] = PIN_CBB
            item["source_path"] = item["path"]
            item["source_url"] = (
                f"https://github.com/elementalsouls/Claude-BugHunter/blob/{PIN_CBB}/{item['path']}")
            if "/skills/" in item["path"] or "/commands/" in item["path"]:
                slug = (item["path"].split("/")[-2] if "/skills/" in item["path"]
                        else item["path"].split("/")[-1].rsplit(".", 1)[0])
                if slug in FOUNDATION_SKILLS or slug in FOUNDATION_COMMANDS:
                    item["license"] = "MIT"
                    item["origin_repo"] = "shuvonsec/claude-bug-bounty"
                    item["attribution"] = (
                        "claude-bug-bounty foundation (MIT); selected via bugHunter at its pinned commit")
                    item["tags"] = sorted(set(item.get("tags", []) + ["mit-foundation"]))

    # All retained vendor items use their direct upstream source/commit pin.
    for item in manifest["items"]:
        mapping = PEST_PACKS.get(item["pack"])
        if not mapping:
            continue
        origin, pin = mapping
        item["source_commit"] = pin
        item["source_path"] = item["path"]
        item["source_url"] = f"https://github.com/{origin}/blob/{pin}/{item['path']}"
        pack = next(p for p in manifest["packs"] if p["id"] == item["pack"])
        pack["source_repo"] = f"https://github.com/{origin}"
        pack["source_commit"] = pin


    foundation = [s for s in FOUNDATION_SKILLS] + [s for s in FOUNDATION_COMMANDS]
    if len(foundation) != 20:
        raise AssertionError("foundation list changed")
    for item in manifest["items"]:
        if item["pack"] != "claude-bughunter":
            continue
        slug = item["id"].split("/")[-2] if "/skills/" in item["id"] \
            else item["id"].split("/")[-1].rsplit(".", 1)[0]
        if slug in FOUNDATION_SKILLS or slug in FOUNDATION_COMMANDS:
            item["license"] = "MIT"
            item["origin_repo"] = "shuvonsec/claude-bug-bounty"
            item["origin_note"] = "MIT foundation content; BugHunter is its direct byte source, not the original copyright owner."
    notice = PACKS_ROOT / "claude-bughunter" / "NOTICE-LASR.md"
    notice.write_text(
        "# LASR source-notice addition\n\n"
        "BugHunter's retained raw NOTICE is kept unmodified as source evidence. "
        "For this LASR bundle, docs/credits.md records MIT foundation content in "
        "these exact entries: skills " + ", ".join(FOUNDATION_SKILLS)
        + "; commands: " + ", ".join(FOUNDATION_COMMANDS) + ". "
        "Those 18+2 item records explicitly carry license=MIT. Do NOT apply "
        "CC-BY-4.0 wholesale to those foundation entries: the BugHunter pack "
        "adds a separate CCBY metadata layer and its own corpus.\n")
    MANIFEST_PATH.write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n",
                             encoding="utf-8")
    # register notice as record, not upstream notice
    rel = notice.relative_to(PACKS_ROOT).as_posix()
    notice_pack = next(p for p in manifest["packs"] if p["id"] == "claude-bughunter")
    item = _item(rel, PIN_CBB, notice_pack["license"], "notice",
                 "https://github.com/Ini-Amin/LASR", "src/lasr/data/packs/claude-bughunter/NOTICE-LASR.md")
    item["attribution"] = "LASR editorial correction of upstream evidence, not a source rewrite."
    items = [i for i in manifest["items"] if i["id"] != rel]
    items.append(item)
    manifest["items"] = items
    pack = next(p for p in manifest["packs"] if p["id"] == "claude-bughunter")
    pack["notice_files"] = sorted(set((pack.get("notice_files") or []) + ["claude-bughunter/NOTICE-LASR.md"]))
    pack["item_count"] = sum(1 for i in items if i.get("pack") == pack["id"])
    MANIFEST_PATH.write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n",
                             encoding="utf-8")
    counts = {p["id"]: p["item_count"] for p in manifest["packs"]}
    print(json.dumps({"pack_counts": counts, "total_items": len(manifest["items"])}, indent=2))


if __name__ == "__main__":
    main()
