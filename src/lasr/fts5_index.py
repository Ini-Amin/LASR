"""Stdlib-only SQLite FTS5 BM25 search engine for LASR.

Provides fast, deterministic, zero-dependency BM25 lexical retrieval across:
1. Bundled 1,015-item offline skill/knowledge packs (``PackFTS5Index``),
   cached on disk and automatically invalidated by ``manifest.json`` SHA-256.
2. Git-backed distilled memory documents (targets, lessons, playbooks, runs),
   incrementally re-indexed whenever ``HEAD`` or working-tree file stats change.
3. Unencrypted ``EventStore`` text/JSON evidence blobs (``EvidenceFTS5Index``)
   stored in a rebuildable mode-0600 ``<db>.fts5.db`` sidecar (never storing
   plaintext when ``EventStore`` encryption-at-rest is enabled).
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import sqlite3
import tempfile
from pathlib import Path
from typing import Any, Mapping, Sequence

_TOKEN_RE = re.compile(
    r"cve-\d{4}-\d{4,7}|"
    r"ghsa-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}|"
    r"cwe-\d+|"
    r"[a-z0-9][a-z0-9_.:/-]{0,63}",
    re.IGNORECASE,
)
_ATOMIC_ID_RE = re.compile(
    r"^(?:cve-\d{4}-\d{4,7}|ghsa-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}|cwe-\d+)$",
    re.IGNORECASE,
)
_PHRASE_RE = re.compile(r'"([^"]{2,120})"')


def fts5_available() -> bool:
    """Return True if the active Python sqlite3 runtime has FTS5 compiled in."""
    try:
        conn = sqlite3.connect(":memory:")
        try:
            conn.execute("CREATE VIRTUAL TABLE _t USING fts5(x)")
            return True
        finally:
            conn.close()
    except sqlite3.Error:
        return False


def _default_cache_dir() -> Path:
    env = os.environ.get("LASR_CACHE_DIR", "").strip()
    if env:
        return Path(env).expanduser()
    xdg = os.environ.get("XDG_CACHE_HOME", "").strip()
    if xdg:
        return Path(xdg).expanduser() / "lasr"
    return Path.home() / ".cache" / "lasr"


def _safe_quote_term(term: str) -> str:
    cleaned = str(term or "").replace('"', " ").strip()
    if not cleaned:
        return ""
    return f'"{cleaned}"'


def build_fts5_match_expr(
    query: str,
    *,
    synonyms: Sequence[str] = (),
    require_all_atomic: bool = True,
) -> tuple[str, list[str], list[str]]:
    """Build a safe SQLite FTS5 MATCH expression with exact phrases and atomic IDs.

    Returns ``(match_expr, base_tokens, atomic_tokens)``. Never raises FTS5
    syntax errors on punctuation, SQL/FTS5 keywords (OR/NOT/NEAR), or operators.
    """
    raw = " ".join(str(query or "").split())[:500]
    if not raw:
        return "", [], []

    phrases: list[str] = []
    for m in _PHRASE_RE.finditer(raw):
        ph = " ".join(m.group(1).split())
        if ph:
            phrases.append(ph)

    base_tokens: list[str] = []
    for tok in _TOKEN_RE.findall(raw.lower()):
        cleaned = tok.strip(".:/-")
        if not cleaned:
            continue
        if cleaned not in base_tokens:
            base_tokens.append(cleaned)

    atomic_tokens = [t for t in base_tokens if _ATOMIC_ID_RE.match(t)]
    regular_tokens = [t for t in base_tokens if t not in atomic_tokens]

    # When atomic CVE/GHSA/CWE tokens are present, require ALL of them via AND
    # so unknown CVEs never false-match generic documents.
    must_parts: list[str] = []
    for ph in phrases:
        q = _safe_quote_term(ph)
        if q:
            must_parts.append(q)
    if require_all_atomic:
        for at in atomic_tokens:
            q = _safe_quote_term(at)
            if q:
                must_parts.append(q)

    or_terms: list[str] = []
    for tok in regular_tokens[:16]:
        q = _safe_quote_term(tok)
        if q:
            or_terms.append(q)
    if not atomic_tokens:
        for syn in synonyms[:8]:
            q = _safe_quote_term(syn)
            if q and q not in or_terms:
                or_terms.append(q)

    if must_parts and or_terms:
        expr = " AND ".join(must_parts) + " AND (" + " OR ".join(or_terms) + ")"
    elif must_parts:
        expr = " AND ".join(must_parts)
    elif or_terms:
        expr = " OR ".join(or_terms)
    else:
        return "", base_tokens, atomic_tokens
    return expr, base_tokens, atomic_tokens


class FTS5Index:
    """Reusable SQLite FTS5 BM25 index (file-backed mode 0600 or ``:memory:``)."""

    SCHEMA_VERSION = "2"

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = str(db_path)
        if self.db_path != ":memory:":
            p = Path(self.db_path)
            p.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(self.db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute("PRAGMA synchronous=NORMAL")
        self._ensure_schema()
        if self.db_path != ":memory:":
            try:
                os.chmod(self.db_path, 0o600)
            except OSError:
                pass

    def _ensure_schema(self) -> None:
        self._conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS index_meta (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS doc_meta (
                doc_id TEXT PRIMARY KEY,
                source TEXT NOT NULL,
                category TEXT NOT NULL,
                title TEXT NOT NULL,
                tags TEXT NOT NULL,
                path TEXT NOT NULL DEFAULT '',
                sha256 TEXT NOT NULL DEFAULT '',
                mtime_ns INTEGER NOT NULL DEFAULT 0,
                size_bytes INTEGER NOT NULL DEFAULT 0,
                extra_json TEXT NOT NULL DEFAULT '{}'
            );
            CREATE INDEX IF NOT EXISTS idx_doc_meta_src_cat
                ON doc_meta(source, category);
            CREATE VIRTUAL TABLE IF NOT EXISTS docs_fts USING fts5(
                doc_id UNINDEXED,
                source UNINDEXED,
                category UNINDEXED,
                title,
                tags,
                body,
                tokenize = "porter unicode61 tokenchars '_-'"
            );
            """
        )
        self._conn.commit()
        cur_ver = self.get_meta("schema_version")
        if cur_ver is not None and cur_ver != self.SCHEMA_VERSION:
            self._conn.executescript(
                """
                DROP TABLE IF EXISTS docs_fts;
                CREATE VIRTUAL TABLE docs_fts USING fts5(
                    doc_id UNINDEXED,
                    source UNINDEXED,
                    category UNINDEXED,
                    title,
                    tags,
                    body,
                    tokenize = "porter unicode61 tokenchars '_-'"
                );
                DELETE FROM doc_meta;
                """
            )
            self._conn.commit()
        self._conn.execute(
            "INSERT OR REPLACE INTO index_meta(key, value) VALUES('schema_version', ?)",
            (self.SCHEMA_VERSION,),
        )
        self._conn.commit()

    def get_meta(self, key: str) -> str | None:
        row = self._conn.execute(
            "SELECT value FROM index_meta WHERE key=?", (str(key),)
        ).fetchone()
        return str(row["value"]) if row is not None else None

    def set_meta(self, key: str, value: str) -> None:
        self._conn.execute(
            "INSERT OR REPLACE INTO index_meta(key, value) VALUES(?, ?)",
            (str(key), str(value)),
        )
        self._conn.commit()

    def doc_count(self, *, source: str = "") -> int:
        if source:
            row = self._conn.execute(
                "SELECT COUNT(*) AS c FROM doc_meta WHERE source=?", (source,)
            ).fetchone()
        else:
            row = self._conn.execute("SELECT COUNT(*) AS c FROM doc_meta").fetchone()
        return int(row["c"]) if row else 0

    def list_doc_stats(self, *, source: str = "") -> dict[str, tuple[int, int, str]]:
        """Return ``{doc_id: (mtime_ns, size_bytes, sha256)}`` for incremental sync."""
        if source:
            rows = self._conn.execute(
                "SELECT doc_id, mtime_ns, size_bytes, sha256 FROM doc_meta WHERE source=?",
                (source,),
            ).fetchall()
        else:
            rows = self._conn.execute(
                "SELECT doc_id, mtime_ns, size_bytes, sha256 FROM doc_meta"
            ).fetchall()
        return {
            str(r["doc_id"]): (int(r["mtime_ns"]), int(r["size_bytes"]), str(r["sha256"]))
            for r in rows
        }

    def upsert_many(self, docs: Sequence[Mapping[str, Any]], *, clear_source: str = "") -> int:
        """Atomically insert or replace documents into ``doc_meta`` and ``docs_fts``."""
        with self._conn:
            if clear_source:
                self._conn.execute("DELETE FROM docs_fts WHERE source=?", (clear_source,))
                self._conn.execute("DELETE FROM doc_meta WHERE source=?", (clear_source,))
            count = 0
            for doc in docs:
                doc_id = str(doc["doc_id"])
                source = str(doc.get("source") or "doc")
                category = str(doc.get("category") or "")
                title = str(doc.get("title") or "")
                tags = str(doc.get("tags") or "")
                body = str(doc.get("body") or "")
                path = str(doc.get("path") or "")
                sha256 = str(doc.get("sha256") or "")
                mtime_ns = int(doc.get("mtime_ns") or 0)
                size_bytes = int(doc.get("size_bytes") or 0)
                extra_json = json.dumps(
                    doc.get("extra") or {}, sort_keys=True, ensure_ascii=False
                )
                if not clear_source:
                    self._conn.execute("DELETE FROM docs_fts WHERE doc_id=?", (doc_id,))
                self._conn.execute(
                    """
                    INSERT OR REPLACE INTO doc_meta
                    (doc_id, source, category, title, tags, path, sha256, mtime_ns, size_bytes, extra_json)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (doc_id, source, category, title, tags, path, sha256, mtime_ns, size_bytes, extra_json),
                )
                self._conn.execute(
                    """
                    INSERT INTO docs_fts(doc_id, source, category, title, tags, body)
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (doc_id, source, category, title, tags, body),
                )
                count += 1
        return count

    def delete_docs(self, doc_ids: Sequence[str]) -> int:
        if not doc_ids:
            return 0
        with self._conn:
            for did in doc_ids:
                self._conn.execute("DELETE FROM docs_fts WHERE doc_id=?", (str(did),))
                self._conn.execute("DELETE FROM doc_meta WHERE doc_id=?", (str(did),))
        return len(doc_ids)

    def search(
        self,
        query: str,
        *,
        source: str = "",
        category: str = "",
        extra_filters: Mapping[str, str] | None = None,
        synonyms: Sequence[str] = (),
        limit: int = 10,
        snippet_tokens: int = 28,
    ) -> list[dict[str, Any]]:
        """Run weighted SQLite FTS5 BM25 search with native C-speed snippets."""
        expr, base_tokens, atomic_tokens = build_fts5_match_expr(
            query, synonyms=synonyms, require_all_atomic=True
        )
        if not expr:
            return []
        cap = max(1, min(int(limit), 100))
        where_clauses = ["docs_fts MATCH ?"]
        params: list[Any] = [expr]
        if source:
            where_clauses.append("docs_fts.source = ?")
            params.append(source)
        if category:
            where_clauses.append("docs_fts.category = ?")
            params.append(category)
        if extra_filters:
            for fk, fv in extra_filters.items():
                if fk in {"domain", "kind", "stage"} and str(fv or "").strip():
                    where_clauses.append(
                        f"LOWER(COALESCE(json_extract(doc_meta.extra_json, '$.{fk}'), '')) = ?"
                    )
                    params.append(str(fv).strip().lower())
        sql = f"""
            SELECT
                docs_fts.doc_id,
                docs_fts.source,
                docs_fts.category,
                doc_meta.title,
                doc_meta.tags,
                doc_meta.path,
                doc_meta.sha256,
                doc_meta.extra_json,
                bm25(docs_fts, 0.0, 0.0, 0.0, 6.0, 4.0, 1.0) AS rank_score,
                snippet(docs_fts, 5, '', '', '...', {int(max(8, min(snippet_tokens, 64)))}) AS body_snippet
            FROM docs_fts
            JOIN doc_meta ON doc_meta.doc_id = docs_fts.doc_id
            WHERE {' AND '.join(where_clauses)}
            ORDER BY rank_score ASC, docs_fts.category ASC, docs_fts.doc_id ASC
            LIMIT ?
        """
        params.append(cap)
        try:
            rows = self._conn.execute(sql, params).fetchall()
        except sqlite3.Error:
            return []

        results: list[dict[str, Any]] = []
        phrase_lower = " ".join(str(query or "").split()).lower()
        for row in rows:
            # SQLite bm25() returns negative scores (more negative = better match);
            # add query-term coverage bonus so small corpora (N<=5) still rank
            # multi-term matches strictly above partial 1-term hits.
            bm25_pos = round(max(0.01, -float(row["rank_score"] or 0.0)), 4)
            title_l = str(row["title"] or "").lower()
            tags_l = str(row["tags"] or "").lower()
            snip_l = str(row["body_snippet"] or "").lower()
            combined_l = f"{title_l} {tags_l} {snip_l}"
            bonus = 0.0
            if phrase_lower and (phrase_lower in title_l or phrase_lower in tags_l):
                bonus += 8.0
            elif phrase_lower and phrase_lower in snip_l:
                bonus += 4.0
            if atomic_tokens:
                bonus += 12.0 * len(atomic_tokens)
            for tok in base_tokens:
                if tok in title_l:
                    bonus += 3.0
                elif tok in tags_l:
                    bonus += 2.0
                elif tok in combined_l:
                    bonus += 1.5
            try:
                extra = json.loads(str(row["extra_json"] or "{}"))
            except ValueError:
                extra = {}
            results.append({
                "doc_id": str(row["doc_id"]),
                "source": str(row["source"]),
                "category": str(row["category"]),
                "title": str(row["title"]),
                "tags": str(row["tags"]),
                "path": str(row["path"]),
                "sha256": str(row["sha256"]),
                "extra": extra if isinstance(extra, dict) else {},
                "bm25_score": bm25_pos,
                "score": round(bm25_pos + bonus, 4),
                "snippet": " ".join(str(row["body_snippet"] or "").split())[:320],
            })
        results.sort(key=lambda r: (-r["score"], r["category"], r["doc_id"]))
        return results

    def close(self) -> None:
        try:
            self._conn.close()
        except sqlite3.Error:
            pass


def pack_fts5_cache_path(packs_root: Path) -> Path:
    """Deterministic per-packs-root SQLite FTS5 cache path."""
    root_hash = hashlib.sha256(str(packs_root.resolve()).encode("utf-8")).hexdigest()[:12]
    cache_dir = _default_cache_dir()
    try:
        cache_dir.mkdir(parents=True, exist_ok=True)
        probe = cache_dir / f".probe_{os.getpid()}"
        probe.write_text("ok", encoding="utf-8")
        probe.unlink(missing_ok=True)
        return cache_dir / f"packs_fts5_{root_hash}.db"
    except OSError:
        fallback = Path(tempfile.gettempdir()) / "lasr-cache"
        fallback.mkdir(parents=True, exist_ok=True)
        return fallback / f"packs_fts5_{root_hash}.db"


def ensure_pack_fts5_index(pack_library: Any) -> FTS5Index | None:
    """Open or build a manifest-checksummed SQLite FTS5 BM25 index for PackLibrary."""
    if not fts5_available():
        return None
    manifest_path = Path(pack_library.root) / "manifest.json"
    if not manifest_path.is_file():
        return None
    manifest_sha = hashlib.sha256(manifest_path.read_bytes()).hexdigest()
    db_path = pack_fts5_cache_path(Path(pack_library.root))
    idx = FTS5Index(db_path)
    if (
        idx.get_meta("schema_version") == FTS5Index.SCHEMA_VERSION
        and idx.get_meta("manifest_sha256") == manifest_sha
        and idx.doc_count(source="pack") > 0
    ):
        return idx

    from .packs import SEARCH_EXCLUDED_KINDS

    docs: list[dict[str, Any]] = []
    for item in pack_library.items():
        if item.kind in SEARCH_EXCLUDED_KINDS:
            continue
        raw = pack_library._read_verified(item)
        text = raw.decode("utf-8", "replace")
        docs.append({
            "doc_id": item.id,
            "source": "pack",
            "category": item.pack,
            "title": item.title,
            "tags": " ".join(
                (item.description, item.domain, item.kind, " ".join(item.tags), item.path)
            ),
            "body": text,
            "path": item.path,
            "sha256": item.sha256,
            "size_bytes": item.bytes,
            "extra": {
                "pack": item.pack,
                "kind": item.kind,
                "domain": item.domain,
                "stage": item.stage,
                "description": item.description,
                "tags": list(item.tags),
                "license": item.license,
                "attribution": item.attribution,
                "source_url": item.source_url,
                "source_commit": item.source_commit,
                "version": item.version,
                "prerequisites": list(item.prerequisites),
                "verification_contract": item.verification_contract,
            },
        })
    idx.upsert_many(docs, clear_source="pack")
    idx.set_meta("schema_version", FTS5Index.SCHEMA_VERSION)
    idx.set_meta("manifest_sha256", manifest_sha)
    return idx


def evidence_fts5_path_for(store_path: str | Path) -> str | Path:
    text = str(store_path or "")
    if not text or text == ":memory:":
        return ":memory:"
    return Path(text + ".fts5.db")
