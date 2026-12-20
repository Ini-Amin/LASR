"""Workspace-scoped named codemode scripts.

Scripts are persisted under ``<workspace>/.lasr/scripts`` so they survive
across intents and resumed runs. A script is only stored code plus metadata:
every save and every run is validated, and execution always goes through the
normal execute_code gate (sandbox, budgets, scope, evidence).
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .codemode_child import check_script

MAX_SCRIPTS = 50
MAX_SCRIPT_CHARS = 20_000
MAX_DESCRIPTION_CHARS = 500
SCRIPT_NAME_PATTERN = re.compile(r"^[a-z][a-z0-9_-]{1,47}$")
_STORE_DIR = Path(".lasr") / "scripts"


class ScriptError(Exception):
    code = "script_error"


class ScriptNameError(ScriptError):
    code = "invalid_script_name"


class ScriptRejected(ScriptError):
    code = "script_rejected"


class ScriptTooLarge(ScriptError):
    code = "script_too_large"


class ScriptLimitReached(ScriptError):
    code = "script_limit_reached"


class ScriptNotFound(ScriptError):
    code = "unknown_script"


class ScriptIntegrityError(ScriptError):
    code = "script_integrity_error"


@dataclass(frozen=True)
class NamedScript:
    name: str
    code: str
    description: str
    sha256: str
    updated_at: str

    def metadata(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "description": self.description,
            "sha256": self.sha256,
            "chars": len(self.code),
            "updated_at": self.updated_at,
        }


def validate_script_name(name: Any) -> str:
    if not isinstance(name, str) or not SCRIPT_NAME_PATTERN.fullmatch(name):
        raise ScriptNameError(
            "script name must match [a-z][a-z0-9_-]{1,47}")
    return name


def script_sha256(code: str) -> str:
    return hashlib.sha256(code.encode("utf-8")).hexdigest()


class ScriptStore:
    """Persistent named scripts rooted inside one run workspace."""

    def __init__(self, workspace: str | Path):
        self.workspace = Path(workspace)
        self.directory = self.workspace / _STORE_DIR

    def _path(self, name: str) -> Path:
        safe_name = validate_script_name(name)
        path = self.directory / f"{safe_name}.json"
        if path.parent != self.directory or path.name != f"{safe_name}.json":
            raise ScriptNameError("script name escapes the script store")
        return path

    def _read(self, name: str) -> NamedScript:
        path = self._path(name)
        if not path.is_file():
            raise ScriptNotFound(f"no named script {name!r}")
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, UnicodeError, json.JSONDecodeError) as exc:
            raise ScriptIntegrityError(
                f"named script {name!r} could not be read: {exc}") from exc
        if not isinstance(raw, dict) or raw.get("name") != name:
            raise ScriptIntegrityError(
                f"named script {name!r} metadata is invalid")
        code = raw.get("code")
        description = raw.get("description", "")
        digest = raw.get("sha256")
        updated_at = raw.get("updated_at", "")
        if not isinstance(code, str) or not isinstance(description, str) \
                or not isinstance(digest, str) or not isinstance(updated_at, str):
            raise ScriptIntegrityError(
                f"named script {name!r} metadata has invalid fields")
        if script_sha256(code) != digest:
            raise ScriptIntegrityError(
                f"named script {name!r} content does not match its sha256")
        return NamedScript(name=name, code=code, description=description,
                           sha256=digest, updated_at=updated_at)

    def list_scripts(self) -> list[NamedScript]:
        if not self.directory.is_dir():
            return []
        names: list[str] = []
        for path in sorted(self.directory.glob("*.json")):
            validate_script_name(path.stem)
            names.append(path.stem)
        return [self._read(name) for name in names]

    def get(self, name: str) -> NamedScript:
        return self._read(validate_script_name(name))

    def save(self, name: str, code: str, description: str = "") -> NamedScript:
        safe_name = validate_script_name(name)
        if not isinstance(code, str):
            raise ScriptRejected("script code must be a string")
        if len(code) > MAX_SCRIPT_CHARS:
            raise ScriptTooLarge(
                f"script code is {len(code)} chars, max {MAX_SCRIPT_CHARS}")
        rejection = check_script(code)
        if rejection:
            raise ScriptRejected(rejection)
        if not isinstance(description, str):
            raise ScriptRejected("script description must be a string")
        description = description.strip()
        if len(description) > MAX_DESCRIPTION_CHARS:
            raise ScriptTooLarge(
                f"description is {len(description)} chars, max "
                f"{MAX_DESCRIPTION_CHARS}")
        path = self._path(safe_name)
        if not path.exists():
            existing = (list(self.directory.glob("*.json"))
                        if self.directory.is_dir() else [])
            if len(existing) >= MAX_SCRIPTS:
                raise ScriptLimitReached(
                    f"named script limit reached ({MAX_SCRIPTS})")
        updated_at = datetime.now(timezone.utc).isoformat()
        digest = script_sha256(code)
        record: dict[str, Any] = {
            "schema_version": 1,
            "name": safe_name,
            "code": code,
            "description": description,
            "sha256": digest,
            "updated_at": updated_at,
        }
        self.directory.mkdir(parents=True, exist_ok=True)
        tmp = self.directory / f".{safe_name}.{uuid.uuid4().hex}.tmp"
        try:
            tmp.write_text(json.dumps(record, indent=2) + "\n",
                           encoding="utf-8")
            try:
                tmp.chmod(0o600)
            except OSError:
                pass
            os.replace(tmp, path)
        finally:
            if tmp.exists():
                try:
                    tmp.unlink()
                except OSError:
                    pass
        return NamedScript(name=safe_name, code=code,
                           description=description,
                           sha256=digest, updated_at=updated_at)
