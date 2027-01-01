"""Offline binary/firmware artifact analysis and EventStore ingestion helpers.

Pure Python standard library: inspects file magic signatures, computes Shannon
entropy, and extracts printable ASCII / UTF-16LE strings with exact byte
offsets so firmware and reverse-engineering hunts can ingest whole artifact
directories into LASR's EventStore without ad-hoc external scripts.
"""
from __future__ import annotations

import hashlib
import math
import re
from pathlib import Path
from typing import Any

MAX_INGEST_FILES = 100
MAX_INGEST_FILE_BYTES = 16 * 1024 * 1024
_ASCII_STR_RE = re.compile(rb"[\x20-\x7e]{5,200}")
_UTF16LE_STR_RE = re.compile(rb"(?:[\x20-\x7e]\x00){5,120}")


class BinaryArtifactError(ValueError):
    """Validation or I/O error during binary artifact ingestion."""


_MAGIC_TABLE: tuple[tuple[int, bytes, str], ...] = (
    (0, b"\x7fELF", "ELF binary"),
    (0, b"MZ", "PE/COFF executable (MZ)"),
    (0, b"\xcf\xfa\xed\xfe", "Mach-O 64-bit LE"),
    (0, b"\xfe\xed\xfa\xcf", "Mach-O 64-bit BE"),
    (0, b"\xce\xfa\xed\xfe", "Mach-O 32-bit LE"),
    (0, b"\xca\xfe\xba\xbe", "Mach-O Universal / Java class"),
    (0, b"PK\x03\x04", "ZIP / APK / JAR archive"),
    (0, b"\x1f\x8b\x08", "GZIP compressed data"),
    (0, b"\xfd7zXZ\x00", "XZ compressed data"),
    (0, b"]\x00\x00", "LZMA stream"),
    (0, b"(\xb5/\xfd", "Zstandard compressed data"),
    (0, b"BZh", "BZIP2 compressed data"),
    (0, b"hsqs", "SquashFS filesystem (little-endian)"),
    (0, b"sqsh", "SquashFS filesystem (big-endian)"),
    (0, b"UBI#", "UBI flash image"),
    (0, b"\x31\x18\x10\x06", "UBIFS node"),
    (0, b"ANDROID!", "Android boot image"),
    (0, b"\x27\x05\x19\x56", "U-Boot legacy uImage"),
    (0, b"\xd0\x0d\xfe\xed", "Flattened Device Tree (DTB/FIT)"),
    (0, b"070701", "CPIO newc archive"),
    (257, b"ustar", "POSIX TAR archive"),
    (0, b"%PDF-", "PDF document"),
    (0, b"SQLite format 3\x00", "SQLite 3 database"),
    (0, b"\x89PNG\r\n\x1a\n", "PNG image"),
    (0, b"\xff\xd8\xff", "JPEG image"),
    (0, b"-----BEGIN ", "PEM encoded key/certificate"),
    (0, b"dex\n", "Android Dalvik DEX"),
)


def detect_magic(raw: bytes) -> str:
    """Identify binary container or executable format from magic bytes."""
    if not raw:
        return "empty"
    for offset, sig, label in _MAGIC_TABLE:
        if len(raw) >= offset + len(sig) and raw[offset:offset + len(sig)] == sig:
            return label
    sample = raw[:4096]
    try:
        sample.decode("utf-8")
        non_print = sum(
            1 for b in sample if b < 9 or (13 < b < 32)
        )
        if non_print == 0:
            return "UTF-8 text"
    except UnicodeDecodeError:
        pass
    return "unknown binary"


def shannon_entropy(raw: bytes) -> float:
    """Compute byte-level Shannon entropy in bits/byte (0.0 to 8.0)."""
    if not raw:
        return 0.0
    # Bound scan window to 4 MiB for fast deterministic analysis
    buf = raw if len(raw) <= 4 * 1024 * 1024 else raw[:4 * 1024 * 1024]
    counts = [0] * 256
    for b in buf:
        counts[b] += 1
    total = float(len(buf))
    ent = 0.0
    for c in counts:
        if c:
            p = c / total
            ent -= p * math.log2(p)
    return round(ent, 4)


def extract_strings_with_offsets(
    raw: bytes,
    *,
    min_len: int = 5,
    max_strings: int = 60,
    include_utf16: bool = True,
) -> list[dict[str, Any]]:
    """Extract printable ASCII (and optional UTF-16LE) strings with byte offsets."""
    if not raw:
        return []
    ml = max(4, min(int(min_len), 64))
    cap = max(1, min(int(max_strings), 250))
    scan_buf = raw[:8 * 1024 * 1024]
    ascii_re = (
        _ASCII_STR_RE if ml == 5
        else re.compile(rb"[\x20-\x7e]{" + str(ml).encode("ascii") + rb",200}")
    )
    out: list[dict[str, Any]] = []
    for m in ascii_re.finditer(scan_buf):
        val = m.group(0).decode("ascii", errors="ignore").strip()
        if len(val) < ml:
            continue
        out.append({
            "offset": m.start(),
            "offset_hex": f"0x{m.start():x}",
            "encoding": "ascii",
            "value": val[:180],
        })
        if len(out) >= cap:
            return out
    if include_utf16 and len(out) < cap:
        u16_re = (
            _UTF16LE_STR_RE if ml == 5
            else re.compile(rb"(?:[\x20-\x7e]\x00){" + str(ml).encode("ascii") + rb",120}")
        )
        for m in u16_re.finditer(scan_buf):
            try:
                val = m.group(0).decode("utf-16le", errors="ignore").strip()
            except Exception:
                continue
            if len(val) < ml:
                continue
            out.append({
                "offset": m.start(),
                "offset_hex": f"0x{m.start():x}",
                "encoding": "utf16le",
                "value": val[:180],
            })
            if len(out) >= cap:
                break
    return out


def summarize_binary_bytes(
    raw: bytes,
    *,
    filename: str = "",
    max_strings: int = 40,
) -> dict[str, Any]:
    """Build a deterministic binary/firmware summary for an artifact blob."""
    magic = detect_magic(raw)
    ent = shannon_entropy(raw)
    strings = extract_strings_with_offsets(raw, max_strings=max_strings)
    return {
        "filename": filename,
        "sha256": hashlib.sha256(raw).hexdigest(),
        "byte_length": len(raw),
        "magic_type": magic,
        "head_hex": raw[:16].hex(),
        "entropy": ent,
        "encrypted_or_compressed_suspected": ent >= 7.2 and len(raw) >= 256,
        "string_sample_count": len(strings),
        "strings_with_offsets": strings,
    }


def collect_artifact_files(
    target_path: str | Path,
    *,
    max_files: int = 50,
    max_file_bytes: int = 8 * 1024 * 1024,
) -> list[tuple[Path, str]]:
    """Safely enumerate regular non-symlink artifact files under ``target_path``."""
    root = Path(target_path).expanduser()
    if root.is_symlink():
        raise BinaryArtifactError(f"symlinked artifact path is not allowed: {root}")
    if not root.exists():
        raise BinaryArtifactError(f"artifact path does not exist: {root}")
    file_cap = max(1, min(int(max_files), MAX_INGEST_FILES))
    byte_cap = max(1, min(int(max_file_bytes), MAX_INGEST_FILE_BYTES))

    if root.is_file():
        if root.stat().st_size > byte_cap:
            raise BinaryArtifactError(
                f"artifact {root.name!r} exceeds max_file_bytes={byte_cap}"
            )
        return [(root, root.name)]

    resolved_root = root.resolve()
    found: list[tuple[Path, str]] = []
    for path in sorted(root.rglob("*")):
        if path.is_symlink() or not path.is_file():
            continue
        try:
            res = path.resolve()
            if resolved_root not in res.parents and res != resolved_root:
                continue
            if path.stat().st_size > byte_cap:
                continue
        except OSError:
            continue
        rel = path.relative_to(root).as_posix()
        found.append((path, rel))
        if len(found) >= file_cap:
            break
    if not found:
        raise BinaryArtifactError(
            f"no regular files <= {byte_cap} bytes found under {root}"
        )
    return found
