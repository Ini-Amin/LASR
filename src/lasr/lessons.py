"""Cross-hunt persistent lessons store for LASR.

Stores compact, redacted takeaways learned from prior verified findings,
false-positive filters, and stack-specific observations in a mode-0600 JSONL
ledger (default ``~/.local/share/lasr/lessons.jsonl`` or ``LASR_LESSONS_PATH``).
New runs and claimed intents can automatically recall the top matching lessons
without bloating prompt context or leaking credentials.
"""
from __future__ import annotations

import argparse
import contextlib
import hashlib
import json
import os
import re
import time
from pathlib import Path
from typing import Any, Sequence

from .secret_hygiene import redact_secrets

_TOKEN_RE = re.compile(r"[a-z0-9][a-z0-9_.-]{1,40}")
_STOPWORDS = frozenset({
    "the", "and", "for", "with", "that", "this", "from", "when", "into",
    "only", "also", "then", "than", "have", "been", "were", "your", "over",
    "under", "about", "after", "before", "not", "use", "using", "check",
    "test", "target", "endpoint", "http", "https",
})
_VALID_OUTCOMES = frozenset({"confirmed", "pitfall", "technique", "negative"})


def default_lessons_path(db_path: str | Path | None = None) -> Path:
    env = os.environ.get("LASR_LESSONS_PATH", "").strip()
    if env:
        return Path(env).expanduser()
    if db_path is not None and str(db_path) not in ("", ":memory:"):
        return Path(db_path).resolve().parent / "lessons.jsonl"
    return Path.home() / ".local" / "share" / "lasr" / "lessons.jsonl"


def _tokenize(text: str) -> set[str]:
    return {
        tok for tok in _TOKEN_RE.findall(str(text or "").lower())
        if len(tok) >= 2 and tok not in _STOPWORDS
    }


def _clean_tags(values: Sequence[str] | str | None) -> list[str]:
    if values is None:
        return []
    if isinstance(values, str):
        raw = [v.strip() for v in values.split(",")]
    else:
        raw = [str(v).strip() for v in values]
    out: list[str] = []
    seen: set[str] = set()
    for item in raw:
        norm = re.sub(r"[^a-z0-9_.:/-]+", "-", item.lower()).strip("-")[:48]
        if norm and norm not in seen:
            seen.add(norm)
            out.append(norm)
    return out[:16]


class LessonStore:
    """Append-safe, redacted JSONL cross-hunt memory with lexical retrieval."""

    def __init__(self, path: str | Path | None = None):
        self.path = (
            Path(path).expanduser()
            if path is not None and str(path).strip()
            else default_lessons_path()
        )

    def _load_all(self) -> list[dict[str, Any]]:
        if not self.path.exists():
            return []
        entries: dict[str, dict[str, Any]] = {}
        try:
            raw_lines = self.path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            return []
        for line in raw_lines:
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except ValueError:
                continue
            if not isinstance(obj, dict):
                continue
            lid = str(obj.get("lesson_id") or "").strip()
            if not lid:
                continue
            entries[lid] = obj
        return sorted(
            entries.values(),
            key=lambda item: (float(item.get("updated_at") or 0.0), str(item.get("lesson_id") or "")),
            reverse=True,
        )

    def _write_all(self, entries: Sequence[dict[str, Any]]) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        with contextlib.suppress(OSError):
            os.chmod(self.path.parent, 0o700)
        tmp = self.path.with_suffix(f".tmp.{os.getpid()}")
        payload = "\n".join(
            json.dumps(item, sort_keys=True, ensure_ascii=False)
            for item in entries
        ) + ("\n" if entries else "")
        fd = os.open(tmp, os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o600)
        try:
            os.write(fd, payload.encode("utf-8"))
        finally:
            os.close(fd)
        with contextlib.suppress(OSError):
            os.chmod(tmp, 0o600)
        os.replace(tmp, self.path)
        with contextlib.suppress(OSError):
            os.chmod(self.path, 0o600)

    def record(
        self,
        *,
        title: str,
        lesson: str,
        tags: Sequence[str] | str | None = None,
        stack: Sequence[str] | str | None = None,
        bug_class: str = "",
        outcome: str = "confirmed",
        target_hint: str = "",
        run_id: str = "",
        finding_id: str = "",
        evidence_ref: str = "",
    ) -> dict[str, Any]:
        clean_title = redact_secrets(str(title or "").strip())[:180]
        clean_lesson = redact_secrets(str(lesson or "").strip())[:1200]
        if not clean_title or not clean_lesson:
            raise ValueError("lesson requires non-empty title and lesson text")
        norm_outcome = str(outcome or "confirmed").strip().lower()
        if norm_outcome not in _VALID_OUTCOMES:
            norm_outcome = "technique"
        norm_bug = redact_secrets(str(bug_class or "").strip().lower())[:64]
        clean_tags = _clean_tags(tags)
        clean_stack = _clean_tags(stack)
        clean_target = redact_secrets(str(target_hint or "").strip())[:160]
        fp_src = f"{clean_title.lower()}|{norm_bug}|{clean_lesson[:200].lower()}"
        lesson_id = "lsn_" + hashlib.sha256(fp_src.encode("utf-8")).hexdigest()[:12]

        now = time.time()
        existing = self._load_all()
        by_id = {str(item["lesson_id"]): item for item in existing}
        prev = by_id.get(lesson_id)
        if prev is not None:
            merged_tags = sorted(set(prev.get("tags") or []) | set(clean_tags))[:16]
            merged_stack = sorted(set(prev.get("stack") or []) | set(clean_stack))[:16]
            record_obj: dict[str, Any] = {
                **prev,
                "title": clean_title,
                "lesson": clean_lesson,
                "tags": merged_tags,
                "stack": merged_stack,
                "bug_class": norm_bug or str(prev.get("bug_class") or ""),
                "outcome": norm_outcome,
                "hits": int(prev.get("hits") or 1) + 1,
                "updated_at": now,
            }
            if run_id:
                record_obj["last_run_id"] = str(run_id)[:80]
            if finding_id:
                record_obj["finding_id"] = str(finding_id)[:80]
            if evidence_ref:
                record_obj["evidence_ref"] = str(evidence_ref)[:96]
        else:
            record_obj = {
                "lesson_id": lesson_id,
                "title": clean_title,
                "lesson": clean_lesson,
                "tags": clean_tags,
                "stack": clean_stack,
                "bug_class": norm_bug,
                "outcome": norm_outcome,
                "target_hint": clean_target,
                "last_run_id": str(run_id or "")[:80],
                "finding_id": str(finding_id or "")[:80],
                "evidence_ref": str(evidence_ref or "")[:96],
                "hits": 1,
                "created_at": now,
                "updated_at": now,
            }
        by_id[lesson_id] = record_obj
        ordered = sorted(
            by_id.values(),
            key=lambda item: float(item.get("updated_at") or 0.0),
            reverse=True,
        )[:500]
        self._write_all(ordered)
        return record_obj

    def list_all(self, *, limit: int = 50, outcome: str = "") -> list[dict[str, Any]]:
        rows = self._load_all()
        norm_out = str(outcome or "").strip().lower()
        if norm_out:
            rows = [r for r in rows if str(r.get("outcome") or "").lower() == norm_out]
        return rows[: max(1, min(int(limit or 50), 200))]

    def recall(
        self,
        query: str = "",
        *,
        tags: Sequence[str] | str | None = None,
        stack: Sequence[str] | str | None = None,
        bug_class: str = "",
        outcome: str = "",
        limit: int = 6,
        min_score: float = 0.0,
    ) -> list[dict[str, Any]]:
        rows = self._load_all()
        if not rows:
            return []
        q_tokens = _tokenize(query)
        q_tags = set(_clean_tags(tags))
        q_stack = set(_clean_tags(stack))
        q_bug = str(bug_class or "").strip().lower()
        norm_out = str(outcome or "").strip().lower()
        has_filter = bool(q_tokens or q_tags or q_stack or q_bug)

        scored: list[tuple[float, dict[str, Any]]] = []
        for row in rows:
            if norm_out and str(row.get("outcome") or "").lower() != norm_out:
                continue
            r_tags = set(row.get("tags") or [])
            r_stack = set(row.get("stack") or [])
            r_bug = str(row.get("bug_class") or "").lower()
            r_tokens = (
                _tokenize(str(row.get("title") or ""))
                | _tokenize(str(row.get("lesson") or ""))
                | _tokenize(str(row.get("target_hint") or ""))
                | r_tags
                | r_stack
            )
            score = 0.0
            if q_tokens:
                overlap = q_tokens & r_tokens
                score += float(len(overlap)) * 2.0
            if q_tags:
                score += float(len(q_tags & r_tags)) * 3.5
            if q_stack:
                score += float(len(q_stack & r_stack)) * 4.0
            if q_bug and r_bug and (q_bug == r_bug or q_bug in r_bug):
                score += 4.5
            if not has_filter:
                score = 1.0
            if score <= 0 or (has_filter and score < float(min_score)):
                continue
            if str(row.get("outcome") or "") == "confirmed":
                score += 1.25
            score += min(float(row.get("hits") or 1) * 0.25, 2.0)
            scored.append((score, row))

        scored.sort(
            key=lambda pair: (pair[0], float(pair[1].get("updated_at") or 0.0)),
            reverse=True,
        )
        capped = max(1, min(int(limit or 6), 25))
        return [
            {**row, "relevance_score": round(score, 2)}
            for score, row in scored[:capped]
        ]

    def available_facets(self) -> dict[str, list[str]]:
        """Return deduplicated tags, stacks, and bug classes stored across lessons."""
        rows = self._load_all()
        tags: set[str] = set()
        stacks: set[str] = set()
        bug_classes: set[str] = set()
        for row in rows:
            for t in row.get("tags") or ():
                if t:
                    tags.add(str(t))
            for s in row.get("stack") or ():
                if s:
                    stacks.add(str(s))
            bc = str(row.get("bug_class") or "").strip()
            if bc:
                bug_classes.add(bc)
        return {
            "tags": sorted(tags)[:40],
            "stacks": sorted(stacks)[:30],
            "bug_classes": sorted(bug_classes)[:30],
        }

    def summary(self) -> dict[str, Any]:
        rows = self._load_all()
        by_outcome: dict[str, int] = {}
        for row in rows:
            out = str(row.get("outcome") or "technique")
            by_outcome[out] = by_outcome.get(out, 0) + 1
        return {
            "path": str(self.path),
            "count": len(rows),
            "by_outcome": by_outcome,
        }


def add_lessons_subcommand(sub: argparse._SubParsersAction[Any]) -> None:
    ls = sub.add_parser(
        "lessons",
        help="record, recall, or list cross-hunt verified lessons",
    )
    lsub = ls.add_subparsers(dest="lessons_command", required=True)

    rec = lsub.add_parser("record", help="record a redacted cross-hunt lesson")
    rec.add_argument("--title", required=True)
    rec.add_argument("--lesson", required=True)
    rec.add_argument("--tags", default="", help="comma-separated tags")
    rec.add_argument("--stack", default="", help="comma-separated stack names")
    rec.add_argument("--bug-class", default="")
    rec.add_argument("--outcome", choices=sorted(_VALID_OUTCOMES), default="confirmed")
    rec.add_argument("--target-hint", default="")
    rec.add_argument("--run-id", default="")
    rec.add_argument("--path", default=None)
    rec.add_argument("--json", action="store_true")

    qry = lsub.add_parser("recall", help="recall relevant lessons for a target or stack")
    qry.add_argument("query", nargs="?", default="")
    qry.add_argument("--tags", default="")
    qry.add_argument("--stack", default="")
    qry.add_argument("--bug-class", default="")
    qry.add_argument("--outcome", default="")
    qry.add_argument("--limit", type=int, default=6)
    qry.add_argument("--path", default=None)
    qry.add_argument("--json", action="store_true")

    lst = lsub.add_parser("list", help="list stored cross-hunt lessons")
    lst.add_argument("--outcome", default="")
    lst.add_argument("--limit", type=int, default=25)
    lst.add_argument("--path", default=None)
    lst.add_argument("--json", action="store_true")


def cmd_lessons(args: argparse.Namespace) -> None:
    store = LessonStore(getattr(args, "path", None))
    cmd = str(args.lessons_command)
    if cmd == "record":
        item = store.record(
            title=args.title,
            lesson=args.lesson,
            tags=args.tags,
            stack=args.stack,
            bug_class=args.bug_class,
            outcome=args.outcome,
            target_hint=args.target_hint,
            run_id=args.run_id,
        )
        if args.json:
            print(json.dumps(item, indent=2, sort_keys=True))
            return
        print(f"recorded {item['lesson_id']} [{item['outcome']}] {item['title']}")
        return
    if cmd == "recall":
        matches = store.recall(
            args.query,
            tags=args.tags,
            stack=args.stack,
            bug_class=args.bug_class,
            outcome=args.outcome,
            limit=args.limit,
        )
        payload = {"count": len(matches), "lessons": matches, **store.summary()}
        if args.json:
            print(json.dumps(payload, indent=2, sort_keys=True))
            return
        if not matches:
            print("No matching cross-hunt lessons.")
            return
        for m in matches:
            print(f"{m['lesson_id']} ({m['outcome']}, score={m['relevance_score']}) {m['title']}")
            print(f"  {m['lesson']}")
        return
    rows = store.list_all(limit=args.limit, outcome=args.outcome)
    payload = {"count": len(rows), "lessons": rows, **store.summary()}
    if args.json:
        print(json.dumps(payload, indent=2, sort_keys=True))
        return
    if not rows:
        print("No cross-hunt lessons stored yet.")
        return
    for r in rows:
        print(f"{r['lesson_id']} [{r['outcome']}] hits={r.get('hits', 1)} {r['title']}")
