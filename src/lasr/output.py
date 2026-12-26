"""Single output choke point: secret redaction, owner-only spill, nonce framing.

Every target-controlled tool result passes through here before it reaches
the model, the event store, or a spill file. Untrusted content is wrapped
in a frame carrying a fresh random nonce per result. The nonce is generated
after the content exists, so target content cannot contain the closing tag;
compaction preserves the frame and its nonce.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import tempfile
from pathlib import Path
from typing import Any

from .quarantine import annotate_result
from .secret_hygiene import redact_value

FRAME_OPEN = "[untrusted tool result: nonce={nonce} tool={tool}]"
FRAME_CLOSE = "[end untrusted tool result: nonce={nonce}]"
_FRAME_RE = re.compile(
    r"^\[untrusted tool result: nonce=(?P<nonce>[0-9a-f]+) tool=(?P<tool>[^\s\]]+)\]\n"
    r"(?P<inner>.*)\n"
    r"\[end untrusted tool result: nonce=(?P=nonce)\]$", re.S)


def new_nonce() -> str:
    return secrets.token_hex(8)


def frame_overhead(tool: str) -> int:
    """Characters added by a frame around content (nonce is always 16 hex)."""
    return (len(FRAME_OPEN.format(nonce="0" * 16, tool=tool or "tool"))
            + len(FRAME_CLOSE.format(nonce="0" * 16)) + 2)


def frame_untrusted(content: str, *, tool: str,
                    nonce: str | None = None) -> tuple[str, str]:
    """Wrap untrusted content in a nonce frame. Returns (framed, nonce)."""
    nonce = nonce or new_nonce()
    framed = (FRAME_OPEN.format(nonce=nonce, tool=tool or "tool") + "\n"
              + content + "\n" + FRAME_CLOSE.format(nonce=nonce))
    return framed, nonce


def parse_frame(content: str) -> dict[str, str] | None:
    match = _FRAME_RE.match(content or "")
    if not match:
        return None
    return {"nonce": match.group("nonce"), "tool": match.group("tool"),
            "inner": match.group("inner")}


def is_framed(content: str) -> bool:
    return parse_frame(content) is not None


def truncate_text(content: str, cap: int,
                  evidence_sha256: str | None = None) -> str:
    """Head/tail truncation for the model view; full result stays in store."""
    if len(content) <= cap:
        return content
    ref = f" evidence_sha256={evidence_sha256}" if evidence_sha256 else ""
    marker = f"\n[truncated for context; full result in event store.{ref}]\n"
    keep = max(200, cap - len(marker))
    head = keep * 2 // 3
    return content[:head] + marker + content[-(keep - head):]


def compact_framed(content: str, cap: int) -> str:
    """Truncate inner content while keeping the frame and its nonce intact."""
    parsed = parse_frame(content)
    if parsed is None:
        return truncate_text(content, cap)
    open_line = FRAME_OPEN.format(nonce=parsed["nonce"], tool=parsed["tool"])
    close_line = FRAME_CLOSE.format(nonce=parsed["nonce"])
    inner = parsed["inner"]
    overhead = len(open_line) + len(close_line) + 2
    inner_cap = max(80, cap - overhead)
    if len(inner) > inner_cap:
        marker = "\n[truncated for context; full result in event store]\n"
        keep = max(20, inner_cap - len(marker))
        head = keep * 2 // 3
        inner = inner[:head] + marker + inner[-(keep - head):]
    return open_line + "\n" + inner + "\n" + close_line


def terminal_safe(text: Any) -> str:
    """Escape C0/C1 control characters so untrusted text cannot drive a terminal."""
    out: list[str] = []
    for ch in str(text):
        code = ord(ch)
        if ch in "\n\t" or 32 <= code < 127 or code >= 160:
            out.append(ch)
        elif code < 256:
            out.append(f"\\x{code:02x}")
        else:
            out.append(f"\\u{code:04x}")
    return "".join(out)


class OutputChokePoint:
    """Redacts secrets, spills large results owner-only, and frames untrusted data."""

    def __init__(self, workspace: str | Path, *, spill_threshold: int = 8_000,
                 disk_budget: Any = None):
        self.workspace = Path(workspace)
        self.spill_threshold = int(spill_threshold)
        self.disk_budget = disk_budget

    def spill_dir(self) -> Path:
        path = self.workspace / "spill"
        if path.is_symlink():
            raise ValueError("spill directory must not be a symlink")
        path.mkdir(parents=True, exist_ok=True)
        if not path.is_dir() or path.is_symlink():
            raise ValueError("spill path must be a directory")
        try:
            path.chmod(0o700)
        except OSError:
            pass
        return path

    def spill(self, data: bytes, *, name: str) -> dict[str, Any]:
        try:
            directory = self.spill_dir()
        except (OSError, ValueError) as exc:
            digest = hashlib.sha256(data).hexdigest()
            return {"path": "", "sha256": digest, "bytes": len(data),
                    "skipped": True, "reason": "invalid_spill_dir",
                    "error": str(exc)[:200]}
        digest = hashlib.sha256(data).hexdigest()
        if (not isinstance(name, str) or not name or name in {".", ".."}
                or "/" in name or "\\" in name
                or Path(name).name != name):
            return {"path": "", "sha256": digest, "bytes": len(data),
                    "skipped": True, "reason": "invalid_spill_name"}
        target = directory / name
        if target.is_symlink():
            return {"path": "", "sha256": digest, "bytes": len(data),
                    "skipped": True, "reason": "invalid_spill_name"}
        if self.disk_budget is not None and not self.disk_budget.allow_spill(len(data)):
            return {"path": "", "sha256": digest, "bytes": len(data),
                    "skipped": True, "reason": "disk_budget"}
        fd, tmp_name = tempfile.mkstemp(prefix=".spill-", dir=str(directory))
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "wb") as handle:
                handle.write(data)
            os.replace(tmp_name, target)
            os.chmod(target, 0o600)
        except OSError as exc:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
            return {"path": "", "sha256": digest, "bytes": len(data),
                    "skipped": True, "reason": "disk_error",
                    "error": str(exc)[:300]}
        except Exception:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
            raise
        return {"path": str(target.relative_to(self.workspace)),
                "sha256": digest, "bytes": len(data)}

    def process_result(self, result: dict[str, Any], *, tool: str) -> dict[str, Any]:
        cleaned = redact_value(result)
        if not isinstance(cleaned, dict):
            cleaned = {"result": cleaned}
        cleaned = annotate_result(cleaned, tool=tool)
        try:
            serialized = json.dumps(cleaned, sort_keys=True)
        except (TypeError, ValueError):
            serialized = json.dumps(cleaned, default=str, sort_keys=True)
        if len(serialized) > self.spill_threshold and "_spill" not in cleaned:
            data = serialized.encode("utf-8")
            digest = hashlib.sha256(data).hexdigest()
            safe_tool = re.sub(r"[^A-Za-z0-9_-]", "_",
                               str(tool or "tool"))[:64] or "tool"
            info = self.spill(data, name=f"{safe_tool}-{digest[:12]}.json")
            cleaned = {**cleaned, "_spill": info}
        return cleaned
