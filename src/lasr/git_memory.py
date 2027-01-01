"""Git-backed distilled long-term memory + incremental SQLite FTS5 BM25 search.

Maintains a single operator-owned local Git repository (default
``~/.local/share/lasr/memory/`` or ``LASR_MEMORY_DIR``, mode ``0700``) storing
strictly redacted, human-readable, diffable Markdown artifacts:

- ``targets/<host>.md`` — living dossier per target (stack, auth/WAF posture,
  key endpoints, confirmed/held findings, blockers, and preserved operator notes).
- ``lessons/<topic>.md`` — cross-hunt lessons grouped by stack/bug class.
- ``playbooks/<slug>.md`` — curated scraped writeups / custom checklists.
- ``runs/<run_id>.md`` — concise 1-page redacted summary per synced hunt.

Raw HTTP bodies, binary blobs, cookies, JWTs, and claim leases NEVER enter
Git memory; they remain in SQLite ``EventStore`` and mode-0600 session stores.
Every file written passes through a multi-layer secret scrubbing gate before
hitting disk or Git history, and an ignored SQLite FTS5 sidecar
(``.lasr_memory_fts5.db``) provides instant incremental BM25 search even over
hand-edited Markdown files.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import subprocess
from typing import Any, Sequence

from .fts5_index import FTS5Index, fts5_available
from .redaction import redact_text_for_model
from .secret_hygiene import redact_secrets

CATEGORIES = ("targets", "lessons", "playbooks", "runs")
MAX_DOC_BYTES = 64 * 1024

_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*")
_BEARER_RE = re.compile(r"(?i)\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{12,}")
_KV_SECRET_RE = re.compile(
    r"(?i)\b(api[_-]?key|access[_-]?token|refresh[_-]?token|session[_-]?id|"
    r"password|passwd|client[_-]?secret|auth[_-]?token|set-cookie|cookie)"
    r"(\s*[:=]\s*)([^\s;,\"'<>]{6,})"
)
_KNOWN_TOKEN_RE = re.compile(
    r"\b(?:AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|"
    r"sk-[A-Za-z0-9]{20,}|xox[baprs]-[A-Za-z0-9-]{16,})\b"
)
_PEM_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"
)
_REVISION_RE = re.compile(r"^[A-Za-z0-9._~^/-]{1,80}$")


class GitMemoryError(ValueError):
    """Validation or repository error in GitMemoryStore."""


def default_memory_dir() -> Path:
    env = os.environ.get("LASR_MEMORY_DIR", "").strip()
    if env:
        return Path(env).expanduser()
    xdg = os.environ.get("XDG_DATA_HOME", "").strip()
    if xdg:
        return Path(xdg).expanduser() / "lasr" / "memory"
    return Path.home() / ".local" / "share" / "lasr" / "memory"


def open_active_memory_store() -> "GitMemoryStore | None":
    """Open GitMemoryStore only when LASR_MEMORY_DIR is configured or already exists.

    Prevents passive background hooks from silently creating directories during
    hermetic runs or unit tests while enabling seamless recall once initialized.
    """
    env = os.environ.get("LASR_MEMORY_DIR", "").strip()
    if env:
        return GitMemoryStore(Path(env).expanduser(), init_repo=True)
    default_dir = default_memory_dir()
    if default_dir.is_dir():
        return GitMemoryStore(default_dir, init_repo=False)
    return None


def _utc_now() -> str:
    return datetime.now(tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _slug(value: str, *, fallback: str = "general") -> str:
    cleaned = re.sub(r"^https?://", "", str(value or "").strip().lower())
    cleaned = re.sub(r"[^a-z0-9]+", "-", cleaned).strip("-")[:64]
    return cleaned or fallback


def scrub_for_git_memory(text: str) -> str:
    """Apply strict multi-layer redaction before writing anything to Git memory."""
    out = str(text or "")
    out = _PEM_RE.sub("[REDACTED_PRIVATE_KEY]", out)
    out = _JWT_RE.sub("[REDACTED_JWT]", out)
    out = _BEARER_RE.sub(r"\1 [REDACTED_TOKEN]", out)
    out = _KNOWN_TOKEN_RE.sub("[REDACTED_TOKEN]", out)
    out = _KV_SECRET_RE.sub(r"\1\2[REDACTED]", out)
    out = redact_secrets(out)
    out = redact_text_for_model(out)
    return out


def _extract_frontmatter_and_title(text: str, fallback_title: str) -> tuple[str, str]:
    title = fallback_title
    tags_parts: list[str] = []
    lines = text.splitlines()
    in_fm = False
    for idx, line in enumerate(lines[:40]):
        stripped = line.strip()
        if idx == 0 and stripped == "---":
            in_fm = True
            continue
        if in_fm:
            if stripped == "---":
                in_fm = False
                continue
            if ":" in stripped:
                k, _, v = stripped.partition(":")
                key = k.strip().lower()
                val = v.strip().strip("[]'\"")
                if key == "title" and val:
                    title = val
                elif key in {"tags", "stack", "target", "bug_class", "category"} and val:
                    tags_parts.append(val)
            continue
        if stripped.startswith("# ") and title == fallback_title:
            title = stripped[2:].strip()
            break
    return title[:200], " ".join(tags_parts)[:500]


class GitMemoryStore:
    """Local Git-backed distilled memory store indexed with SQLite FTS5 BM25."""

    def __init__(self, memory_dir: str | Path | None = None, *, init_repo: bool = True) -> None:
        self.root = (
            Path(memory_dir).expanduser().resolve()
            if memory_dir is not None else default_memory_dir().resolve()
        )
        self._git_bin = shutil.which("git")
        self._fts_path = self.root / ".lasr_memory_fts5.db"
        self._fts: FTS5Index | None = None
        if init_repo:
            self.ensure_initialized()

    def _run_git(self, args: Sequence[str], *, check: bool = False) -> subprocess.CompletedProcess[str] | None:
        if not self._git_bin:
            return None
        env = {
            **os.environ,
            "GIT_TERMINAL_PROMPT": "0",
            "LC_ALL": "C",
        }
        proc = subprocess.run(
            [self._git_bin, *args],
            cwd=str(self.root),
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=10,
            env=env,
        )
        if check and proc.returncode != 0:
            raise GitMemoryError(
                f"git {' '.join(args)} failed: {(proc.stderr or proc.stdout).strip()[:240]}"
            )
        return proc

    def ensure_initialized(self) -> None:
        self.root.mkdir(parents=True, exist_ok=True, mode=0o700)
        try:
            os.chmod(self.root, 0o700)
        except OSError:
            pass
        for sub in CATEGORIES:
            (self.root / sub).mkdir(exist_ok=True)
        gitignore = self.root / ".gitignore"
        if not gitignore.is_file():
            gitignore.write_text(
                ".lasr_memory_fts5.db*\n*.tmp\n.DS_Store\n",
                encoding="utf-8",
            )
        readme = self.root / "README.md"
        if not readme.is_file():
            readme.write_text(
                "# LASR Distilled Memory\n\n"
                "Git-backed, secret-redacted long-term security assessment memory.\n"
                "- `targets/`: living dossiers per target host/asset\n"
                "- `lessons/`: cross-hunt lessons grouped by stack or bug class\n"
                "- `playbooks/`: curated custom/scraped playbooks\n"
                "- `runs/`: concise redacted per-run summaries\n",
                encoding="utf-8",
            )
        if self._git_bin and not (self.root / ".git").exists():
            proc = self._run_git(["init", "-b", "main"])
            if proc is None or proc.returncode != 0:
                self._run_git(["init"])
            self._run_git(["config", "user.name", "LASR Memory"])
            self._run_git(["config", "user.email", "lasr-memory@localhost"])
            self._run_git(["config", "commit.gpgsign", "false"])
            self._run_git(["add", ".gitignore", "README.md"])
            self._run_git(["commit", "-m", "init: initialize LASR distilled memory repository"])

    def _fts_index(self) -> FTS5Index | None:
        if not fts5_available():
            return None
        if self._fts is None:
            self._fts = FTS5Index(self._fts_path)
        return self._fts

    def _resolve_rel(self, rel_path: str) -> tuple[str, Path]:
        raw = str(rel_path or "").strip().replace("\\", "/")
        if not raw or raw.startswith("/"):
            raise GitMemoryError(f"memory path must be relative: {rel_path!r}")
        pure = PurePosixPath(raw)
        if any(p in {"", ".", ".."} for p in pure.parts):
            raise GitMemoryError(f"invalid memory path: {rel_path!r}")
        norm = pure.as_posix()
        resolved = (self.root / norm).resolve()
        if resolved != self.root and self.root not in resolved.parents:
            raise GitMemoryError(f"path escapes memory repository: {rel_path!r}")
        if resolved.is_symlink():
            raise GitMemoryError(f"symlinks are forbidden in memory repository: {rel_path!r}")
        return norm, resolved

    def _commit_paths(self, rel_paths: Sequence[str], message: str) -> str | None:
        if not self._git_bin or not (self.root / ".git").exists():
            return None
        clean_msg = scrub_for_git_memory(message).replace("\n", " ").strip()[:200]
        self._run_git(["add", "--", *rel_paths])
        st = self._run_git(["status", "--porcelain", "--", *rel_paths])
        if st is None or not st.stdout.strip():
            return self.head_commit()
        commit = self._run_git(["commit", "-m", clean_msg])
        if commit is not None and commit.returncode == 0:
            return self.head_commit()
        return self.head_commit()

    def head_commit(self) -> str | None:
        if not self._git_bin or not (self.root / ".git").exists():
            return None
        proc = self._run_git(["rev-parse", "HEAD"])
        if proc is not None and proc.returncode == 0:
            return proc.stdout.strip() or None
        return None

    def sync_index(self) -> dict[str, int]:
        """Incrementally sync Markdown files in Git memory into SQLite FTS5 BM25."""
        idx = self._fts_index()
        if idx is None:
            return {"indexed": 0, "removed": 0, "total": 0}
        existing_stats = idx.list_doc_stats(source="git_memory")
        present_ids: set[str] = set()
        to_upsert: list[dict[str, Any]] = []

        for cat in CATEGORIES:
            cat_dir = self.root / cat
            if not cat_dir.is_dir():
                continue
            for md_path in sorted(cat_dir.glob("*.md")):
                if md_path.is_symlink() or not md_path.is_file():
                    continue
                rel = md_path.relative_to(self.root).as_posix()
                present_ids.add(rel)
                st = md_path.stat()
                prev = existing_stats.get(rel)
                if prev is not None and prev[0] == st.st_mtime_ns and prev[1] == st.st_size:
                    continue
                raw = md_path.read_bytes()[:MAX_DOC_BYTES]
                text = raw.decode("utf-8", "replace")
                sha = hashlib.sha256(raw).hexdigest()
                title, tags = _extract_frontmatter_and_title(text, md_path.stem)
                stem_parts = " ".join(p for p in re.split(r"[-_./]+", md_path.stem) if p)
                to_upsert.append({
                    "doc_id": rel,
                    "source": "git_memory",
                    "category": cat,
                    "title": title,
                    "tags": f"{cat} {md_path.stem} {stem_parts} {tags}".strip(),
                    "body": text,
                    "path": rel,
                    "sha256": sha,
                    "mtime_ns": st.st_mtime_ns,
                    "size_bytes": st.st_size,
                    "extra": {"category": cat, "rel_path": rel},
                })

        removed_ids = sorted(set(existing_stats) - present_ids)
        if removed_ids:
            idx.delete_docs(removed_ids)
        if to_upsert:
            idx.upsert_many(to_upsert)
        head = self.head_commit() or ""
        idx.set_meta("git_head", head)
        return {
            "indexed": len(to_upsert),
            "removed": len(removed_ids),
            "total": idx.doc_count(source="git_memory"),
        }

    def search(
        self,
        query: str,
        *,
        category: str = "",
        limit: int = 8,
    ) -> list[dict[str, Any]]:
        """Search all Git memory documents using SQLite FTS5 BM25."""
        cleaned = " ".join(str(query or "").split())
        if not cleaned:
            return []
        cat_filter = str(category or "").strip().lower()
        if cat_filter and cat_filter not in CATEGORIES:
            raise GitMemoryError(
                f"category must be one of {', '.join(CATEGORIES)} (got {category!r})"
            )
        self.sync_index()
        idx = self._fts_index()
        if idx is None:
            return []
        from .packs import _expand_synonyms, _search_tokens
        syns = _expand_synonyms(_search_tokens(cleaned))
        rows = idx.search(
            cleaned,
            source="git_memory",
            category=cat_filter,
            synonyms=syns,
            limit=max(1, min(int(limit), 30)),
        )
        return [
            {
                "path": r["path"],
                "category": r["category"],
                "title": r["title"],
                "score": r["score"],
                "bm25_score": r["bm25_score"],
                "snippet": scrub_for_git_memory(r["snippet"]),
                "source_type": "git_memory",
                "read_call": {
                    "tool": "memory",
                    "arguments": {"action": "read", "path": r["path"]},
                },
            }
            for r in rows
        ]

    def read(
        self,
        rel_path: str,
        *,
        offset: int = 0,
        max_chars: int = 4000,
    ) -> dict[str, Any]:
        norm, resolved = self._resolve_rel(rel_path)
        if not resolved.is_file():
            raise GitMemoryError(f"memory document not found: {norm!r}")
        text = resolved.read_text(encoding="utf-8", errors="replace")
        start = max(0, int(offset))
        cap = max(100, min(int(max_chars), 20_000))
        chunk = text[start:start + cap]
        return {
            "path": norm,
            "total_chars": len(text),
            "offset": start,
            "next_offset": (start + len(chunk)) if (start + len(chunk)) < len(text) else None,
            "truncated": (start + len(chunk)) < len(text),
            "content": scrub_for_git_memory(chunk),
        }

    def record_lesson(
        self,
        *,
        title: str,
        lesson: str,
        tags: Sequence[str] = (),
        stack: Sequence[str] = (),
        bug_class: str = "",
        outcome: str = "confirmed",
        target_hint: str = "",
        run_id: str = "",
    ) -> dict[str, Any]:
        """Append a redacted lesson to ``lessons/<topic>.md`` and commit."""
        clean_title = scrub_for_git_memory(str(title or "").strip())[:160]
        clean_lesson = scrub_for_git_memory(str(lesson or "").strip())[:1200]
        if not clean_title or not clean_lesson:
            raise GitMemoryError("title and lesson must be non-empty")
        topic_seed = (
            str(bug_class or "").strip()
            or (str(stack[0]) if stack else "")
            or (str(tags[0]) if tags else "")
            or "general"
        )
        slug = _slug(topic_seed, fallback="general")
        rel = f"lessons/{slug}.md"
        _, path = self._resolve_rel(rel)
        entry_fp = hashlib.sha256(
            f"{clean_title.lower()}|{clean_lesson.lower()}".encode("utf-8")
        ).hexdigest()[:12]

        existing = path.read_text(encoding="utf-8") if path.is_file() else ""
        if f"<!-- lesson:{entry_fp} -->" in existing:
            self.sync_index()
            return {
                "path": rel,
                "duplicate": True,
                "commit": self.head_commit(),
            }

        clean_tags = sorted({
            _slug(str(t), fallback="") for t in (*tags, *stack, bug_class)
            if str(t).strip()
        } - {""})
        if not existing:
            header = (
                f"---\n"
                f"title: Lessons — {slug}\n"
                f"category: lessons\n"
                f"tags: [{', '.join(clean_tags)}]\n"
                f"updated_at: {_utc_now()}\n"
                f"---\n\n"
                f"# Lessons: {slug}\n"
            )
        else:
            header = existing.rstrip() + "\n"

        meta_bits = [f"outcome={scrub_for_git_memory(outcome)}"]
        if stack:
            meta_bits.append("stack=" + ",".join(scrub_for_git_memory(str(s)) for s in stack[:6]))
        if target_hint:
            meta_bits.append("target=" + scrub_for_git_memory(target_hint))
        if run_id:
            meta_bits.append("run=" + scrub_for_git_memory(run_id))
        if clean_tags:
            meta_bits.append("tags=" + ",".join(clean_tags[:8]))

        block = (
            f"\n## {clean_title} ({_utc_now()})\n"
            f"<!-- lesson:{entry_fp} -->\n"
            f"- Meta: `{' | '.join(meta_bits)}`\n"
            f"- Takeaway: {clean_lesson}\n"
        )
        content = scrub_for_git_memory(header + block)[:MAX_DOC_BYTES]
        path.write_text(content, encoding="utf-8")
        commit = self._commit_paths([rel], f"lesson({slug}): {clean_title[:72]}")
        self.sync_index()
        return {
            "path": rel,
            "duplicate": False,
            "fingerprint": entry_fp,
            "commit": commit,
        }

    def save_playbook(
        self,
        *,
        slug: str,
        title: str,
        content: str,
        tags: Sequence[str] = (),
        source_url: str = "",
    ) -> dict[str, Any]:
        """Save a curated redacted playbook Markdown card under ``playbooks/``."""
        clean_slug = _slug(slug or title, fallback="playbook")
        clean_title = scrub_for_git_memory(str(title or clean_slug).strip())[:160]
        clean_body = scrub_for_git_memory(str(content or "").strip())
        if not clean_body:
            raise GitMemoryError("playbook content must be non-empty")
        clean_tags = sorted({_slug(str(t), fallback="") for t in tags if str(t).strip()} - {""})
        rel = f"playbooks/{clean_slug}.md"
        _, path = self._resolve_rel(rel)
        doc = (
            f"---\n"
            f"title: {clean_title}\n"
            f"category: playbooks\n"
            f"tags: [{', '.join(clean_tags)}]\n"
            f"source_url: {scrub_for_git_memory(source_url)}\n"
            f"updated_at: {_utc_now()}\n"
            f"---\n\n"
            f"# {clean_title}\n\n"
            f"{clean_body}\n"
        )
        path.write_text(scrub_for_git_memory(doc)[:MAX_DOC_BYTES], encoding="utf-8")
        commit = self._commit_paths([rel], f"playbook({clean_slug}): {clean_title[:72]}")
        self.sync_index()
        return {"path": rel, "title": clean_title, "commit": commit}

    def sync_run(self, store: Any, run_id: str) -> dict[str, Any]:
        """Distill a LASR run from EventStore into redacted Git memory and commit."""
        from .harness import HarnessAdapter, HarnessError
        from .hunt_advisor import synthesize_hunt_plan

        adapter = HarnessAdapter(store)
        try:
            st = adapter.status(run_id, include_tactical_summary=False)
            smap = adapter.sitemap(run_id=run_id, limit=150)
            plan = synthesize_hunt_plan(
                store, run_id, max_actions=6, max_packs=4, include_pack_excerpts=False
            )
        except HarnessError as exc:
            raise GitMemoryError(str(exc)) from exc

        target = str(st.get("target") or run_id)
        scope = [str(s) for s in (st.get("scope") or ())]
        stack = [str(x) for x in (plan.get("detected_stack") or ())]
        scorecard = plan.get("utilization_scorecard") or {}
        findings = list(st.get("findings") or ())
        confirmed = [f for f in findings if str(f.get("status") or "") == "confirmed"]
        held = [f for f in findings if str(f.get("status") or "") != "confirmed"]
        leads = list(st.get("leads") or ())
        blockers = list((st.get("blockers_summary") or {}).get("unique_blockers") or ())
        endpoints = list(smap.get("endpoints") or ())

        target_slug = _slug(target, fallback=_slug(run_id, fallback="target"))
        run_slug = _slug(run_id, fallback="run")
        target_rel = f"targets/{target_slug}.md"
        run_rel = f"runs/{run_slug}.md"
        _, target_path = self._resolve_rel(target_rel)
        _, run_path = self._resolve_rel(run_rel)

        # Preserve any manual "## Operator Notes" section the human added!
        operator_notes = ""
        if target_path.is_file():
            old_text = target_path.read_text(encoding="utf-8", errors="replace")
            marker = "## Operator Notes"
            pos = old_text.find(marker)
            if pos != -1:
                operator_notes = "\n" + old_text[pos:].strip() + "\n"

        ep_lines = [
            f"- `{ep.get('method', 'GET')} {ep.get('host', '')}{ep.get('path', '/')}`"
            f" (authz_tested={bool(ep.get('authz_tested'))})"
            for ep in endpoints[:25]
        ] or ["- (none recorded yet)"]

        finding_lines = [
            f"- **[{f.get('status')}]** {f.get('title')} "
            f"(cwe={','.join(f.get('cwe_ids') or []) or 'n/a'}, cvss={f.get('cvss_score') or 'n/a'})"
            for f in findings[:25]
        ] or ["- (no findings recorded)"]

        lead_lines = [
            f"- **{ld.get('title') or 'Lead'}**: {str(ld.get('summary') or '')[:200]}"
            for ld in leads[:15]
        ] or ["- (none)"]

        blocker_lines = [f"- {b}" for b in blockers[:10]] or ["- (none)"]
        missed_lines = [f"- `{m}`" for m in (scorecard.get("missed_lanes") or ())[:10]] or ["- (all applicable lanes exercised)"]

        now = _utc_now()
        run_doc = (
            f"---\n"
            f"title: Run {run_id} — {target}\n"
            f"category: runs\n"
            f"target: {target}\n"
            f"stack: [{', '.join(stack)}]\n"
            f"updated_at: {now}\n"
            f"---\n\n"
            f"# Run Summary: {run_id}\n\n"
            f"- Target: `{target}`\n"
            f"- Scope: {', '.join(f'`{s}`' for s in scope[:12])}\n"
            f"- Detected Stack: {', '.join(f'`{x}`' for x in stack) or 'unknown'}\n"
            f"- Utilization: `{scorecard.get('utilization_pct', 0)}%` "
            f"(depth_floor_complete={bool(scorecard.get('depth_floor_complete'))})\n"
            f"- Findings: {len(confirmed)} confirmed, {len(held)} held | Endpoints: {len(endpoints)}\n\n"
            f"## Findings\n" + "\n".join(finding_lines) + "\n\n"
            "## Key Leads\n" + "\n".join(lead_lines) + "\n\n"
            "## Blockers & Pitfalls\n" + "\n".join(blocker_lines) + "\n\n"
            "## Unexercised Lanes at Sync Time\n" + "\n".join(missed_lines) + "\n"
        )

        target_doc = (
            f"---\n"
            f"title: Target Dossier — {target}\n"
            f"category: targets\n"
            f"target: {target}\n"
            f"stack: [{', '.join(stack)}]\n"
            f"tags: [{', '.join(stack + [target_slug])}]\n"
            f"last_run: {run_id}\n"
            f"updated_at: {now}\n"
            f"---\n\n"
            f"# Target Dossier: {target}\n\n"
            f"- Latest synced run: `{run_id}` (`{now}`)\n"
            f"- Frozen scope: {', '.join(f'`{s}`' for s in scope[:12])}\n"
            f"- Detected stack: {', '.join(f'`{x}`' for x in stack) or 'unknown'}\n"
            f"- WAF pivot needed: `{bool(scorecard.get('waf_pivot_needed'))}`\n"
            f"- Latest utilization: `{scorecard.get('utilization_pct', 0)}%`\n\n"
            f"## Findings\n" + "\n".join(finding_lines) + "\n\n"
            "## Observed In-Scope Endpoints (top 25)\n" + "\n".join(ep_lines) + "\n\n"
            "## Leads & Hypotheses\n" + "\n".join(lead_lines) + "\n\n"
            "## Blockers & Known Dead-Ends\n" + "\n".join(blocker_lines) + "\n\n"
            "## Remaining Audit Lanes\n" + "\n".join(missed_lines) + "\n"
            + (operator_notes if operator_notes else "\n## Operator Notes\n- (add manual notes here; preserved across syncs)\n")
        )

        run_path.write_text(scrub_for_git_memory(run_doc)[:MAX_DOC_BYTES], encoding="utf-8")
        target_path.write_text(scrub_for_git_memory(target_doc)[:MAX_DOC_BYTES], encoding="utf-8")
        changed_paths = [target_rel, run_rel]

        commit_msg = (
            f"run({run_id}): sync {target} — "
            f"{len(confirmed)} confirmed, {len(held)} held, {len(endpoints)} endpoints"
        )
        commit = self._commit_paths(changed_paths, commit_msg)
        idx_stats = self.sync_index()
        return {
            "run_id": run_id,
            "target": target,
            "target_path": target_rel,
            "run_path": run_rel,
            "detected_stack": stack,
            "confirmed_count": len(confirmed),
            "held_count": len(held),
            "endpoint_count": len(endpoints),
            "commit": commit,
            "fts5": idx_stats,
        }

    def history(self, *, rel_path: str = "", limit: int = 15) -> list[dict[str, Any]]:
        if not self._git_bin or not (self.root / ".git").exists():
            return []
        cap = max(1, min(int(limit), 50))
        args = ["log", f"-n{cap}", "--pretty=format:%H%x1f%h%x1f%aI%x1f%s"]
        if rel_path:
            norm, _ = self._resolve_rel(rel_path)
            args.extend(["--", norm])
        proc = self._run_git(args)
        if proc is None or proc.returncode != 0:
            return []
        entries: list[dict[str, Any]] = []
        for line in proc.stdout.splitlines():
            parts = line.split("\x1f")
            if len(parts) == 4:
                entries.append({
                    "commit": parts[0],
                    "short_sha": parts[1],
                    "date": parts[2],
                    "message": scrub_for_git_memory(parts[3]),
                })
        return entries

    def diff(
        self,
        *,
        rel_path: str = "",
        revisions: str = "HEAD~1..HEAD",
        max_chars: int = 12_000,
    ) -> dict[str, Any]:
        if not self._git_bin or not (self.root / ".git").exists():
            return {"git_enabled": False, "diff": "", "revisions": revisions}
        rev = str(revisions or "HEAD~1..HEAD").strip()
        if rev and not _REVISION_RE.match(rev):
            raise GitMemoryError(f"invalid git revision spec: {revisions!r}")
        args = ["diff", rev] if rev else ["diff"]
        if rel_path:
            norm, _ = self._resolve_rel(rel_path)
            args.extend(["--", norm])
        proc = self._run_git(args)
        if proc is None:
            return {"git_enabled": False, "diff": "", "revisions": rev}
        if proc.returncode != 0:
            # Handle single-commit repo gracefully (diff against empty tree)
            fallback = self._run_git(
                ["show", "--stat", "--format=%h %s", "HEAD"]
                + (["--", norm] if rel_path else [])
            )
            text = fallback.stdout if fallback is not None else ""
        else:
            text = proc.stdout
        cap = max(500, min(int(max_chars), 32_000))
        cleaned = scrub_for_git_memory(text)
        return {
            "git_enabled": True,
            "revisions": rev,
            "path": rel_path or None,
            "truncated": len(cleaned) > cap,
            "diff": cleaned[:cap],
        }

    def status(self) -> dict[str, Any]:
        idx_stats = self.sync_index()
        counts = {
            cat: len(list((self.root / cat).glob("*.md")))
            if (self.root / cat).is_dir() else 0
            for cat in CATEGORIES
        }
        dirty: list[str] = []
        commits = 0
        if self._git_bin and (self.root / ".git").exists():
            st = self._run_git(["status", "--porcelain"])
            if st is not None and st.returncode == 0:
                dirty = [line.strip() for line in st.stdout.splitlines() if line.strip()][:25]
            cnt = self._run_git(["rev-list", "--count", "HEAD"])
            if cnt is not None and cnt.returncode == 0 and cnt.stdout.strip().isdigit():
                commits = int(cnt.stdout.strip())
        return {
            "memory_dir": str(self.root),
            "git_enabled": bool(self._git_bin and (self.root / ".git").exists()),
            "fts5_enabled": fts5_available(),
            "head_commit": self.head_commit(),
            "commit_count": commits,
            "counts": counts,
            "total_docs": sum(counts.values()),
            "fts5_docs": idx_stats["total"],
            "dirty_files": dirty,
        }

    def close(self) -> None:
        if self._fts is not None:
            self._fts.close()
            self._fts = None


def add_git_memory_subcommands(msub: argparse._SubParsersAction[Any]) -> None:
    """Attach Git-backed distilled memory subcommands to the ``lasr memory`` parser."""
    st = msub.add_parser("status", help="show Git memory repo status and FTS5 index counts")
    st.add_argument("--memory-dir", default=None, help="override Git memory directory")
    st.add_argument("--json", action="store_true", dest="as_json")

    sy = msub.add_parser("sync", help="distill & commit a harness run from EventStore into Git memory")
    sy.add_argument("--memory-dir", default=None, help="override Git memory directory")
    sy.add_argument("--db", default="lasr.db", help="SQLite EventStore path")
    sy.add_argument("--run-id", required=True, help="harness run id")
    sy.add_argument("--json", action="store_true", dest="as_json")

    sr = msub.add_parser("search", help="BM25 search across Git memory (targets/lessons/playbooks/runs)")
    sr.add_argument("query", help="search query")
    sr.add_argument("--memory-dir", default=None, help="override Git memory directory")
    sr.add_argument("--category", choices=["", *CATEGORIES], default="")
    sr.add_argument("--limit", type=int, default=8)
    sr.add_argument("--json", action="store_true", dest="as_json")

    rd = msub.add_parser("read", help="read a Markdown memory document")
    rd.add_argument("path", help="relative path (e.g. targets/app-example-com.md)")
    rd.add_argument("--memory-dir", default=None, help="override Git memory directory")
    rd.add_argument("--offset", type=int, default=0)
    rd.add_argument("--max-chars", type=int, default=4000)
    rd.add_argument("--json", action="store_true", dest="as_json")

    lg = msub.add_parser("log", help="show Git commit history of memory changes")
    lg.add_argument("--memory-dir", default=None, help="override Git memory directory")
    lg.add_argument("--path", default="")
    lg.add_argument("--limit", type=int, default=15)
    lg.add_argument("--json", action="store_true", dest="as_json")

    df = msub.add_parser("diff", help="show Git diff between memory revisions")
    df.add_argument("--memory-dir", default=None, help="override Git memory directory")
    df.add_argument("--path", default="")
    df.add_argument("--revisions", default="HEAD~1..HEAD")
    df.add_argument("--json", action="store_true", dest="as_json")

    rl = msub.add_parser("record-lesson", help="record a redacted cross-hunt lesson into Git memory")
    rl.add_argument("--memory-dir", default=None, help="override Git memory directory")
    rl.add_argument("--title", required=True)
    rl.add_argument("--lesson", required=True)
    rl.add_argument("--bug-class", default="")
    rl.add_argument("--stack", action="append", default=[])
    rl.add_argument("--tag", action="append", default=[])
    rl.add_argument("--outcome", default="confirmed")
    rl.add_argument("--target", default="")
    rl.add_argument("--json", action="store_true", dest="as_json")


def add_memory_parser(sub: argparse._SubParsersAction[Any]) -> None:
    """Register standalone ``lasr memory`` parser when not attached to an existing one."""
    mem = sub.add_parser(
        "memory",
        help="Git-backed distilled hunt memory + SQLite FTS5 BM25 search",
    )
    mem.add_argument("--memory-dir", default=None, help="override Git memory directory")
    msub = mem.add_subparsers(dest="memory_command", required=True)
    add_git_memory_subcommands(msub)


def cmd_memory(args: argparse.Namespace) -> None:
    store_mem = GitMemoryStore(args.memory_dir)
    try:
        cmd = args.memory_command
        if cmd == "status":
            res: Any = store_mem.status()
        elif cmd == "sync":
            from .store import EventStore
            ev_store = EventStore(args.db)
            try:
                res = store_mem.sync_run(ev_store, args.run_id)
            finally:
                ev_store.close()
        elif cmd == "search":
            hits = store_mem.search(args.query, category=args.category, limit=args.limit)
            res = {"query": args.query, "count": len(hits), "results": hits}
        elif cmd == "read":
            res = store_mem.read(args.path, offset=args.offset, max_chars=args.max_chars)
        elif cmd == "log":
            hist = store_mem.history(rel_path=args.path, limit=args.limit)
            res = {"count": len(hist), "commits": hist}
        elif cmd == "diff":
            res = store_mem.diff(rel_path=args.path, revisions=args.revisions)
        elif cmd == "record-lesson":
            res = store_mem.record_lesson(
                title=args.title,
                lesson=args.lesson,
                tags=args.tag,
                stack=args.stack,
                bug_class=args.bug_class,
                outcome=args.outcome,
                target_hint=args.target,
            )
        else:
            raise GitMemoryError(f"unknown memory command: {cmd}")
    finally:
        store_mem.close()

    if getattr(args, "as_json", False):
        print(json.dumps(res, indent=2, sort_keys=True))
        return
    if cmd == "read":
        print(res["content"])
        return
    if cmd == "diff":
        print(res["diff"] or "(no diff)")
        return
    print(json.dumps(res, indent=2, sort_keys=True))
