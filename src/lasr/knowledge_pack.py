"""Versioned SQLite knowledge pack with hash verification and rollback.

The embedded JSON index is the small offline core. This module stores the
same manifest in an external SQLite pack with schema versioning, provenance
metadata, a content hash, atomic update, and rollback from the last backup.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import sqlite3
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .knowledge import SourceEntry, SourceIndex, is_pinned_version

SCHEMA_VERSION = 1


class KnowledgePackError(ValueError):
    """Invalid or tampered knowledge pack."""


def _canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _rows_from_index(index: SourceIndex) -> list[dict[str, Any]]:
    rows = []
    for name in index.names():
        entry = index.entries[name]
        rows.append({
            "id": entry.id,
            "name": entry.name,
            "kind": entry.kind,
            "bug_class": entry.bug_class,
            "bug_classes": list(entry.bug_classes),
            "use_text": entry.use,
            "use_when": entry.when_used,
            "source_url": entry.source_url,
            "version": entry.version,
            "sha256": entry.sha256,
            "license": entry.license,
            "attribution": entry.attribution,
            "install_spec": dict(entry.install_spec),
        })
    return rows


def _content_hash(rows: list[dict[str, Any]]) -> str:
    ordered = sorted(rows, key=lambda row: row["name"])
    return hashlib.sha256(_canonical(ordered).encode("utf-8")).hexdigest()


def _validate_rows(rows: list[dict[str, Any]], *, require_pinned: bool) -> None:
    names: set[str] = set()
    ids: set[str] = set()
    for row in rows:
        if row["name"] in names:
            raise KnowledgePackError(f"duplicate source name {row['name']!r}")
        if row["id"] in ids:
            raise KnowledgePackError(f"duplicate source id {row['id']!r}")
        names.add(row["name"])
        ids.add(row["id"])
        if require_pinned and not is_pinned_version(str(row["version"])):
            raise KnowledgePackError(
                f"{row['id']}: version must pin a commit SHA or tag")


def _index_from_rows(rows: list[dict[str, Any]]) -> SourceIndex:
    entries = []
    for row in rows:
        entries.append(SourceEntry(
            id=str(row["id"]),
            name=str(row["name"]),
            kind=str(row["kind"]),
            bug_class=str(row["bug_class"]),
            bug_classes=tuple(row["bug_classes"] or ()),
            use=str(row["use_text"]),
            when_used=str(row["use_when"]),
            source_url=str(row["source_url"]),
            version=str(row["version"]),
            sha256=str(row["sha256"]),
            license=str(row["license"]),
            attribution=str(row["attribution"]),
            install_spec=dict(row["install_spec"] or {}),
        ))
    return SourceIndex.from_entries(entries)


def _write_pack(path: Path, index: SourceIndex, *, pack_version: str,
                provenance: dict[str, Any]) -> dict[str, Any]:
    rows = _rows_from_index(index)
    _validate_rows(rows, require_pinned=True)
    content_hash = _content_hash(rows)
    created_at = _now()
    provenance_payload = {
        "pack_version": pack_version,
        "schema_version": SCHEMA_VERSION,
        "content_sha256": content_hash,
        "entry_count": len(rows),
        "created_at": created_at,
        "index_metadata": dict(index.metadata),
        **(provenance or {}),
    }
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f"{path.name}.tmp-{uuid.uuid4().hex[:12]}")
    try:
        connection = sqlite3.connect(str(tmp))
        try:
            with connection:
                connection.execute(
                    "CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
                connection.execute(
                    "CREATE TABLE entries ("
                    "id TEXT PRIMARY KEY, name TEXT NOT NULL UNIQUE, "
                    "kind TEXT NOT NULL, bug_class TEXT NOT NULL, "
                    "bug_classes_json TEXT NOT NULL, use_text TEXT NOT NULL, "
                    "use_when TEXT NOT NULL, source_url TEXT NOT NULL, "
                    "version TEXT NOT NULL, sha256 TEXT NOT NULL, "
                    "license TEXT NOT NULL, attribution TEXT NOT NULL, "
                    "install_spec_json TEXT NOT NULL)")
                meta = {
                    "schema_version": str(SCHEMA_VERSION),
                    "pack_version": pack_version,
                    "content_sha256": content_hash,
                    "created_at": created_at,
                    "entry_count": str(len(rows)),
                    "provenance_json": _canonical(provenance_payload),
                }
                connection.executemany(
                    "INSERT INTO meta(key, value) VALUES(?, ?)",
                    list(meta.items()))
                for row in sorted(rows, key=lambda item: item["name"]):
                    connection.execute(
                        "INSERT INTO entries(id, name, kind, bug_class, "
                        "bug_classes_json, use_text, use_when, source_url, "
                        "version, sha256, license, attribution, "
                        "install_spec_json) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                        (row["id"], row["name"], row["kind"], row["bug_class"],
                         _canonical(row["bug_classes"]), row["use_text"],
                         row["use_when"], row["source_url"], row["version"],
                         row["sha256"], row["license"], row["attribution"],
                         _canonical(row["install_spec"])))
        finally:
            connection.close()
        os.replace(tmp, path)
    except Exception:
        try:
            tmp.unlink()
        except OSError:
            pass
        raise
    return {
        "path": str(path), "schema_version": SCHEMA_VERSION,
        "pack_version": pack_version, "content_sha256": content_hash,
        "entry_count": len(rows), "provenance": provenance_payload,
    }


def build_pack(path: str | Path, index: SourceIndex, *,
               pack_version: str = "", provenance: dict[str, Any] | None = None
               ) -> dict[str, Any]:
    """Atomically write a new versioned SQLite knowledge pack."""
    version = str(pack_version or index.metadata.get("index_version") or "1")
    return _write_pack(Path(path), index, pack_version=version,
                       provenance=provenance or {})


def load_pack(path: str | Path) -> tuple[SourceIndex, dict[str, Any]]:
    """Load a pack, verifying schema version and content hash."""
    pack_path = Path(path).expanduser()
    if not pack_path.exists():
        raise KnowledgePackError(f"knowledge pack not found: {pack_path}")
    try:
        connection = sqlite3.connect(f"file:{pack_path}?mode=ro", uri=True)
        connection.row_factory = sqlite3.Row
        try:
            meta = {row["key"]: row["value"] for row in
                    connection.execute("SELECT key, value FROM meta")}
            raw_rows = connection.execute(
                "SELECT id, name, kind, bug_class, bug_classes_json, use_text, "
                "use_when, source_url, version, sha256, license, attribution, "
                "install_spec_json FROM entries ORDER BY name").fetchall()
        finally:
            connection.close()
    except sqlite3.Error as exc:
        raise KnowledgePackError(f"cannot read knowledge pack {pack_path}: {exc}") from exc
    if str(meta.get("schema_version")) != str(SCHEMA_VERSION):
        raise KnowledgePackError(
            f"unsupported schema_version {meta.get('schema_version')!r}; "
            f"expected {SCHEMA_VERSION}")
    rows = []
    try:
        for row in raw_rows:
            rows.append({
                "id": row["id"], "name": row["name"], "kind": row["kind"],
                "bug_class": row["bug_class"],
                "bug_classes": json.loads(row["bug_classes_json"] or "[]"),
                "use_text": row["use_text"], "use_when": row["use_when"],
                "source_url": row["source_url"], "version": row["version"],
                "sha256": row["sha256"], "license": row["license"],
                "attribution": row["attribution"],
                "install_spec": json.loads(row["install_spec_json"] or "{}"),
            })
    except (TypeError, ValueError) as exc:
        raise KnowledgePackError(f"malformed knowledge pack rows: {exc}") from exc
    content_hash = _content_hash(rows)
    if content_hash != str(meta.get("content_sha256", "")):
        raise KnowledgePackError(
            "knowledge pack content hash mismatch; refusing tampered pack")
    if int(meta.get("entry_count", -1)) != len(rows):
        raise KnowledgePackError("knowledge pack entry_count mismatch")
    try:
        provenance = json.loads(meta.get("provenance_json") or "{}")
    except ValueError as exc:
        raise KnowledgePackError(f"malformed provenance metadata: {exc}") from exc
    index = _index_from_rows(rows)
    index.metadata = {
        **index.metadata,
        "schema_version": SCHEMA_VERSION,
        "pack_version": str(meta.get("pack_version") or ""),
        "content_sha256": content_hash,
        "provenance": provenance,
    }
    info = {
        "path": str(pack_path),
        "schema_version": SCHEMA_VERSION,
        "pack_version": str(meta.get("pack_version") or ""),
        "content_sha256": content_hash,
        "entry_count": len(rows),
        "created_at": str(meta.get("created_at") or ""),
        "provenance": provenance,
    }
    return index, info


def verify_pack(path: str | Path) -> dict[str, Any]:
    _index, info = load_pack(path)
    return info


def update_pack(path: str | Path, index: SourceIndex, *,
                pack_version: str = "",
                provenance: dict[str, Any] | None = None) -> dict[str, Any]:
    """Build a new pack, keep the previous one as .bak, then replace atomically."""
    pack_path = Path(path).expanduser()
    previous = load_pack(pack_path)[1] if pack_path.exists() else {}
    backup = pack_path.with_name(pack_path.name + ".bak")
    version = str(pack_version or index.metadata.get("index_version") or "1")
    tmp_target = pack_path.with_name(f"{pack_path.name}.update-{uuid.uuid4().hex[:12]}")
    info = _write_pack(tmp_target, index, pack_version=version,
                       provenance=provenance or {})
    try:
        if pack_path.exists():
            os.replace(pack_path, backup)
        os.replace(tmp_target, pack_path)
    except Exception:
        if not pack_path.exists() and backup.exists():
            os.replace(backup, pack_path)
        try:
            tmp_target.unlink()
        except OSError:
            pass
        raise
    info = {**info, "path": str(pack_path),
            "previous_content_sha256": previous.get("content_sha256", ""),
            "backup_path": str(backup)}
    return info


def rollback_pack(path: str | Path) -> dict[str, Any]:
    """Restore the previous pack from its .bak file atomically."""
    pack_path = Path(path).expanduser()
    backup = pack_path.with_name(pack_path.name + ".bak")
    if not backup.exists():
        raise KnowledgePackError(f"no backup pack to roll back to: {backup}")
    _index, info = load_pack(backup)
    os.replace(backup, pack_path)
    return {**info, "path": str(pack_path), "rolled_back": True}


def _main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m lasr.knowledge_pack",
        description="Build, verify, update, or roll back a versioned SQLite knowledge pack.")
    sub = parser.add_subparsers(dest="command", required=True)
    build = sub.add_parser("build", help="build a new pack from a JSON index")
    build.add_argument("--index", required=True)
    build.add_argument("--out", required=True)
    build.add_argument("--pack-version", default="")
    build.add_argument("--provenance", default="{}",
                       help="JSON object with provenance metadata")
    verify = sub.add_parser("verify", help="verify schema and content hash")
    verify.add_argument("pack")
    update = sub.add_parser("update", help="replace a pack atomically with a .bak")
    update.add_argument("--index", required=True)
    update.add_argument("--out", required=True)
    update.add_argument("--pack-version", default="")
    update.add_argument("--provenance", default="{}")
    rollback = sub.add_parser("rollback", help="restore the previous pack from .bak")
    rollback.add_argument("pack")
    args = parser.parse_args(argv)
    try:
        if args.command == "build":
            index = SourceIndex.load(args.index)
            provenance = json.loads(args.provenance)
            info = build_pack(args.out, index, pack_version=args.pack_version,
                              provenance=provenance)
        elif args.command == "verify":
            info = verify_pack(args.pack)
        elif args.command == "update":
            index = SourceIndex.load(args.index)
            provenance = json.loads(args.provenance)
            info = update_pack(args.out, index, pack_version=args.pack_version,
                               provenance=provenance)
        else:
            info = rollback_pack(args.pack)
    except (KnowledgePackError, ValueError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(info, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(_main())
