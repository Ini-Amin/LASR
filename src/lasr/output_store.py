"""Head+tail output spill for oversized tool results.

Full content is written to a private, atomic, SHA-256-named file; the model
receives a bounded head+tail view plus the spill path and digest so it can
request more with ``read_file`` when needed. Clean-room concept from the
Strix output_store scan notes; no upstream code copied.
"""
from __future__ import annotations

import hashlib
import json
import os
import uuid
from pathlib import Path
from typing import Any


def bound_text(text: str, *, head: int = 2000, tail: int = 1000) -> dict[str, Any]:
    """Split text into a bounded head+tail view without losing full length."""
    content = str(text or "")
    head = max(1, int(head))
    tail = max(0, int(tail))
    total = len(content)
    if total <= head + tail:
        return {"text": content, "truncated": False,
                "total_chars": total, "head_chars": min(total, head),
                "tail_chars": 0}
    view = (content[:head]
            + f"\n[truncated in context: {total} chars total; "
            + "full output spilled to file]\n"
            + content[-tail:] if tail else content[:head])
    return {"text": view, "truncated": True, "total_chars": total,
            "head_chars": head, "tail_chars": tail}


def bound_and_store(text: str, spill_dir: str | Path, *,
                    key: str = "", head: int = 2000,
                    tail: int = 1000) -> dict[str, Any]:
    """spill full text atomically (mode 600) and return a head+tail view."""
    content = str(text or "")
    digest = hashlib.sha256(content.encode("utf-8", "replace")).hexdigest()
    view = bound_text(content, head=head, tail=tail)
    if not view["truncated"]:
        return {**view, "spill_path": "", "sha256": digest}
    root = Path(spill_dir)
    if root.is_symlink():
        raise ValueError("spill_dir must not be a symlink")
    root.mkdir(parents=True, exist_ok=True, mode=0o700)
    if not root.is_dir() or root.is_symlink():
        raise ValueError("spill_dir must be a real directory")
    try:
        root.chmod(0o700)
    except OSError:
        pass
    label = hashlib.sha256(
        f"{key}:{digest}".encode("utf-8")).hexdigest()[:16]
    destination = root / f"spill-{label}-{digest[:12]}.txt"
    if destination.is_symlink():
        raise ValueError("spill destination must not be a symlink")
    if not destination.exists():
        temporary = destination.with_name(
            destination.name + "." + uuid.uuid4().hex + ".tmp")
        fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(content)
            os.replace(temporary, destination)
            os.chmod(destination, 0o600)
        except BaseException:
            try:
                temporary.unlink()
            except OSError:
                pass
            raise
    return {
        **view,
        "text": view["text"].replace(
            "full output spilled to file",
            f"full output in {destination.name}"),
        "spill_path": str(destination),
        "sha256": digest,
    }


def load_spill(path: str | Path, *, spill_dir: str | Path,
               max_chars: int = 200_000) -> str:
    """Read a bounded prefix from a spill file confined to ``spill_dir``."""
    root = Path(spill_dir).resolve()
    resolved = Path(path).resolve()
    if root not in resolved.parents or not resolved.is_file():
        raise ValueError("spill path is outside the authorized spill directory")
    cap = max(1, min(int(max_chars), 1_000_000))
    with resolved.open("rb") as handle:
        raw = handle.read(cap + 1)
    return raw.decode("utf-8", "replace")[:cap]


def format_spill_notice(info: dict[str, Any]) -> str:
    return json.dumps({
        "truncated": info.get("truncated"),
        "total_chars": info.get("total_chars"),
        "spill_path": info.get("spill_path"),
        "sha256": info.get("sha256"),
    }, sort_keys=True)
