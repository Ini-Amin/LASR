"""Grid image-captcha lane: slice a challenge image into tiles, score tiles with
a local solver (or manual scores), and compute click coordinates.

A grid puzzle (AWS WAF "select all squares with ...", hCaptcha/reCAPTCHA image
grids) is neither a token nor a clearance cookie: it is an image cut into NxN
tiles plus a prompt. This lane does the deterministic, offline parts of solving
it and leaves the classifier pluggable:

* ``parse_prompt`` extracts the target class from the challenge wording;
* ``slice_grid`` cuts the image into tiles and returns bbox + center + sha256;
* ``run_solver_command`` runs an external offline solver over the tile files;
* ``choose_tiles`` picks the selection above a threshold;
* ``analyze_grid`` ties it together and returns click coordinates (pixel and
  normalized) for a browser to click.

Nothing here talks to the network or imports a browser. Pillow is used when
available for image slicing; when it is missing the lane reports
``pillow_missing`` instead of crashing.
"""
from __future__ import annotations

import hashlib
import json
import re
import shlex
import subprocess
import tempfile
from pathlib import Path
from typing import Any, Iterable, Sequence

DEFAULT_ROWS = 3
DEFAULT_COLS = 3
DEFAULT_THRESHOLD = 0.5
MAX_TILES = 64
MAX_SOLVER_TIMEOUT = 120.0

_PROMPT_RE = re.compile(
    r"select\s+all\s+(?:the\s+)?(?:squares?|images?|tiles?|pictures?)"
    r"(?:\s+(?:that\s+)?(?:contain|containing|with|showing|of|depicting))?"
    r"\s*(?P<target>[^\n.!?<]{0,120})",
    re.I,
)
_PROMPT_ALT_RE = re.compile(
    r"(?:choose|pick|click)\s+all\s+(?:the\s+)?(?:squares?|images?|tiles?)"
    r"(?:\s+(?:that\s+)?(?:contain|containing|with|showing))?\s*"
    r"(?P<target>[^\n.!?<]{0,120})",
    re.I,
)
_GRID_SIZE_RE = re.compile(r"\b([2-8])\s*[x×]\s*([2-8])\b", re.I)

# Common prompt target words mapped to a canonical lowercase noun phrase.
_TARGET_CLEAN_RE = re.compile(r"[^a-z0-9 /_-]+")


class GridCaptchaError(ValueError):
    """Malformed grid-lane input."""


def _clean_target(raw: str) -> str:
    text = str(raw or "").strip().strip(":;-\"'\u201c\u201d ")
    lowered = _TARGET_CLEAN_RE.sub(" ", text.lower())
    words = [w for w in lowered.split() if w not in {
        "the", "a", "an", "all", "any", "each", "every",
    }]
    return " ".join(words)[:80]


_HTML_TAG_SPAN_RE = re.compile(r"<[^>]{0,500}>")


def parse_prompt(text: str) -> dict[str, Any]:
    """Extract target class (and optional grid size) from challenge wording."""
    raw = str(text or "")
    # Challenge wording can arrive embedded in page HTML; strip tags first so
    # the target stops at the closing tag text.
    cleaned = _HTML_TAG_SPAN_RE.sub(" ", raw)
    match = _PROMPT_RE.search(cleaned) or _PROMPT_ALT_RE.search(cleaned)
    target = _clean_target(match.group("target") if match else "")
    size = _GRID_SIZE_RE.search(cleaned)
    return {
        "prompt": raw.strip()[:300],
        "asks_select": bool(match),
        "target": target,
        "rows": int(size.group(1)) if size else None,
        "cols": int(size.group(2)) if size else None,
    }


def _require_pillow() -> Any:
    try:
        from PIL import Image  # type: ignore
    except Exception as exc:  # pragma: no cover - environment dependent
        raise GridCaptchaError(
            "pillow_missing: grid slicing needs Pillow (pip install pillow)"
        ) from exc
    return Image


def _validate_grid(rows: int, cols: int) -> tuple[int, int]:
    if isinstance(rows, bool) or not isinstance(rows, int) \
            or isinstance(cols, bool) or not isinstance(cols, int):
        raise GridCaptchaError("rows and cols must be integers")
    if not (1 <= rows <= 8 and 1 <= cols <= 8):
        raise GridCaptchaError("rows/cols must be between 1 and 8")
    if rows * cols > MAX_TILES:
        raise GridCaptchaError(f"grid has more than {MAX_TILES} tiles")
    return rows, cols


def _crop_tiles(image_bytes: bytes, rows: int, cols: int
                ) -> tuple[int, int, list[bytes]]:
    Image = _require_pillow()
    import io

    try:
        img = Image.open(io.BytesIO(image_bytes))
        img.load()
    except Exception as exc:
        raise GridCaptchaError(f"cannot read challenge image: {exc}") from exc
    width, height = img.size
    if width < cols or height < rows:
        raise GridCaptchaError(
            f"image {width}x{height} is smaller than the {cols}x{rows} grid")
    rgb = img.convert("RGB")
    tiles: list[bytes] = []
    for r in range(rows):
        y0 = round(r * height / rows)
        y1 = round((r + 1) * height / rows)
        for c in range(cols):
            x0 = round(c * width / cols)
            x1 = round((c + 1) * width / cols)
            buf = io.BytesIO()
            rgb.crop((x0, y0, x1, y1)).save(buf, format="PNG")
            tiles.append(buf.getvalue())
    return width, height, tiles


def slice_grid(image_bytes: bytes, *, rows: int = DEFAULT_ROWS,
               cols: int = DEFAULT_COLS) -> dict[str, Any]:
    """Cut a challenge image into row-major tiles with bbox/center/sha256."""
    rows, cols = _validate_grid(rows, cols)
    width, height, tile_bytes = _crop_tiles(image_bytes, rows, cols)
    tiles: list[dict[str, Any]] = []
    for r in range(rows):
        y0 = round(r * height / rows)
        y1 = round((r + 1) * height / rows)
        for c in range(cols):
            x0 = round(c * width / cols)
            x1 = round((c + 1) * width / cols)
            idx = r * cols + c
            data = tile_bytes[idx]
            tiles.append({
                "index": idx,
                "row": r,
                "col": c,
                "bbox": [x0, y0, x1, y1],
                "center": [(x0 + x1) / 2.0, (y0 + y1) / 2.0],
                "width": x1 - x0,
                "height": y1 - y0,
                "sha256": hashlib.sha256(data).hexdigest(),
            })
    return {
        "width": width,
        "height": height,
        "rows": rows,
        "cols": cols,
        "image_sha256": hashlib.sha256(image_bytes).hexdigest(),
        "tiles": tiles,
        "_tile_bytes": tile_bytes,
    }


def parse_scores(value: Any) -> list[float] | None:
    """Parse scores from a JSON list, comma string, or list of numbers."""
    if value is None:
        return None
    if isinstance(value, str):
        text = value.strip()
        if not text:
            return None
        try:
            parsed = json.loads(text)
        except (ValueError, TypeError):
            parsed = [part.strip() for part in text.split(",") if part.strip()]
        else:
            if not isinstance(parsed, list):
                raise GridCaptchaError("scores must be a list of numbers")
        value = parsed
    if not isinstance(value, (list, tuple)):
        raise GridCaptchaError("scores must be a list of numbers")
    out: list[float] = []
    for item in value:
        if isinstance(item, bool) or not isinstance(item, (int, float)):
            try:
                item = float(item)
            except (TypeError, ValueError) as exc:
                raise GridCaptchaError(
                    f"score is not a number: {item!r}") from exc
        out.append(float(item))
    return out


def choose_tiles(scores: Sequence[float], *, threshold: float = DEFAULT_THRESHOLD,
                 max_tiles: int | None = None) -> list[int]:
    """Tile indices whose score is >= threshold (highest first if capped)."""
    picked = [i for i, s in enumerate(scores) if float(s) >= float(threshold)]
    if max_tiles is not None and len(picked) > max_tiles:
        picked = sorted(picked, key=lambda i: -float(scores[i]))[:max_tiles]
        picked.sort()
    return picked


def _parse_solver_stdout(stdout: str, expected: int) -> list[float]:
    text = str(stdout or "").strip()
    if not text:
        raise GridCaptchaError("solver produced no output")
    try:
        parsed = json.loads(text)
    except (ValueError, TypeError):
        parsed = None
    if isinstance(parsed, list):
        scores = parse_scores(parsed)
    elif isinstance(parsed, dict) and isinstance(parsed.get("scores"), list):
        scores = parse_scores(parsed["scores"])
    else:
        # Lines like "3 0.91" or one bare score per line.
        indexed: dict[int, float] = {}
        raw_scores: list[float] = []
        for line in text.splitlines():
            parts = line.replace(",", " ").split()
            if not parts:
                continue
            try:
                if len(parts) >= 2 and parts[0].lstrip("#").isdigit():
                    indexed[int(parts[0].lstrip("#"))] = float(parts[1])
                else:
                    raw_scores.append(float(parts[0]))
            except ValueError:
                continue
        if indexed and len(indexed) == expected:
            scores = [indexed.get(i, 0.0) for i in range(expected)]
        else:
            scores = raw_scores
    if scores is None or len(scores) != expected:
        got = 0 if scores is None else len(scores)
        raise GridCaptchaError(
            f"solver must return {expected} scores, got {got}")
    return scores


def run_solver_command(cmd: str | Sequence[str],
                       tile_paths: Sequence[str], *,
                       timeout: float = 60.0) -> dict[str, Any]:
    """Run an external offline solver over the tile files.

    The solver is invoked as ``<cmd> <tile0.png> <tile1.png> ...`` and must
    print either a JSON list of per-tile scores, a JSON object with
    ``scores``, one score per line, or lines ``<index> <score>``.
    """
    argv = shlex.split(cmd) if isinstance(cmd, str) else [str(a) for a in cmd]
    if not argv:
        raise GridCaptchaError("solver command is empty")
    bounded = max(1.0, min(float(timeout), MAX_SOLVER_TIMEOUT))
    try:
        proc = subprocess.run(
            [*argv, *tile_paths], capture_output=True, text=True,
            timeout=bounded, check=False)
    except FileNotFoundError as exc:
        raise GridCaptchaError(f"solver not found: {argv[0]}") from exc
    except subprocess.TimeoutExpired as exc:
        raise GridCaptchaError(
            f"solver timed out after {bounded:g}s") from exc
    if proc.returncode != 0:
        raise GridCaptchaError(
            f"solver exited {proc.returncode}: "
            f"{(proc.stderr or proc.stdout or '')[:200]}")
    scores = _parse_solver_stdout(proc.stdout, len(tile_paths))
    return {"command": argv, "returncode": proc.returncode,
            "scores": scores}


def _click_entry(tile: dict[str, Any], width: int, height: int) -> dict[str, Any]:
    x, y = tile["center"]
    return {
        "index": tile["index"],
        "x": x,
        "y": y,
        "x_frac": round(x / max(1, width), 6),
        "y_frac": round(y / max(1, height), 6),
    }


def analyze_grid(
    image_path: str | Path | bytes,
    *,
    rows: int | None = None,
    cols: int | None = None,
    prompt: str = "",
    scores: Any = None,
    threshold: float = DEFAULT_THRESHOLD,
    selected: Sequence[int] | None = None,
    solver_cmd: str | None = None,
    solver_timeout: float = 60.0,
    out_dir: str | Path | None = None,
    max_tiles: int | None = None,
) -> dict[str, Any]:
    """Run the grid lane over one challenge image and return a click plan."""
    if isinstance(image_path, (bytes, bytearray)):
        image_bytes = bytes(image_path)
        source = "<bytes>"
    else:
        path = Path(image_path).expanduser()
        if not path.is_file():
            raise GridCaptchaError(f"image not found: {path}")
        image_bytes = path.read_bytes()
        source = str(path)

    parsed_prompt = parse_prompt(prompt)
    eff_rows = int(rows or parsed_prompt.get("rows") or DEFAULT_ROWS)
    eff_cols = int(cols or parsed_prompt.get("cols") or DEFAULT_COLS)
    grid = slice_grid(image_bytes, rows=eff_rows, cols=eff_cols)
    tiles: list[dict[str, Any]] = grid["tiles"]
    tile_bytes: list[bytes] = grid["_tile_bytes"]
    width, height = grid["width"], grid["height"]

    out_path: Path | None = None
    if out_dir is not None:
        out_path = Path(out_dir).expanduser()
        out_path.mkdir(parents=True, exist_ok=True)
        for tile, data in zip(tiles, tile_bytes):
            (out_path / f"tile-{tile['index']:02d}.png").write_bytes(data)

    score_list = parse_scores(scores)
    solver_info: dict[str, Any] | None = None
    if solver_cmd:
        with tempfile.TemporaryDirectory(prefix="lasr-grid-") as tmp:
            tmp_path = Path(tmp)
            tile_paths: list[str] = []
            for tile, data in zip(tiles, tile_bytes):
                fp = tmp_path / f"tile-{tile['index']:02d}.png"
                fp.write_bytes(data)
                tile_paths.append(str(fp))
            solver_info = run_solver_command(
                solver_cmd, tile_paths, timeout=solver_timeout)
            score_list = list(solver_info["scores"])

    if score_list is not None and len(score_list) != len(tiles):
        raise GridCaptchaError(
            f"scores length {len(score_list)} does not match "
            f"{len(tiles)} tiles")

    selection: list[int]
    method: str
    if selected is not None:
        selection = []
        for raw in selected:
            try:
                idx = int(raw)
            except (TypeError, ValueError) as exc:
                raise GridCaptchaError(
                    f"selection index is not an integer: {raw!r}") from exc
            if not 0 <= idx < len(tiles):
                raise GridCaptchaError(
                    f"selection index {idx} outside 0..{len(tiles) - 1}")
            if idx not in selection:
                selection.append(idx)
        selection.sort()
        method = "manual"
    elif score_list is not None:
        selection = choose_tiles(
            score_list, threshold=threshold, max_tiles=max_tiles)
        method = "solver" if solver_cmd else "scores"
    else:
        selection = []
        method = "none"

    clicks = [_click_entry(tiles[idx], width, height) for idx in selection]
    return {
        "lane": "grid",
        "source": source,
        "prompt": parsed_prompt["prompt"],
        "target": parsed_prompt["target"],
        "asks_select": parsed_prompt["asks_select"],
        "rows": eff_rows,
        "cols": eff_cols,
        "image": {
            "width": width,
            "height": height,
            "sha256": grid["image_sha256"],
        },
        "tiles": tiles,
        "scores": score_list,
        "threshold": float(threshold),
        "method": method,
        "selection": selection,
        "clicks": clicks,
        "solver": ({"command": solver_info["command"],
                    "returncode": solver_info["returncode"]}
                   if solver_info else None),
        "tiles_dir": str(out_path) if out_path else None,
        "note": (
            "Click the returned (x, y) centers in the challenge image, then "
            "submit. Score tiles offline (solver_cmd) or pass manual scores; "
            "the lane never sends network requests itself."),
    }


def _int_csv(value: str) -> list[int]:
    out: list[int] = []
    for part in str(value or "").replace(" ", ",").split(","):
        part = part.strip()
        if not part:
            continue
        try:
            out.append(int(part))
        except ValueError as exc:
            raise GridCaptchaError(f"invalid tile index: {part!r}") from exc
    return out


def run_grid_command(args: Any) -> dict[str, Any]:
    """CLI entry (``lasr captcha grid``): build the args dict for analyze_grid."""
    scores = getattr(args, "scores", None)
    scores_json = getattr(args, "scores_json", None)
    if scores_json:
        text = Path(scores_json).expanduser().read_text(encoding="utf-8")
        scores = json.loads(text)
    selected = None
    if getattr(args, "select", None):
        selected = _int_csv(args.select)
    return analyze_grid(
        args.image,
        rows=getattr(args, "rows", None),
        cols=getattr(args, "cols", None),
        prompt=str(getattr(args, "prompt", "") or ""),
        scores=scores,
        threshold=float(getattr(args, "threshold", DEFAULT_THRESHOLD)),
        selected=selected,
        solver_cmd=getattr(args, "solver_cmd", None),
        solver_timeout=float(getattr(args, "solver_timeout", 60.0)),
        out_dir=getattr(args, "out", None),
        max_tiles=getattr(args, "max_tiles", None),
    )
