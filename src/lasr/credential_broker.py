"""External mode-600 operator vault, program profiles, and scoped credential broker.

Security contract:
- Vault storage lives outside any git repository (default ``~/.config/lasr/vault.json``)
  with directory permissions ``0700`` and file permissions ``0600``.
- Raw credential values, IMAP passwords, and secret program headers NEVER enter LLM
  prompts, agent context, blackboard/memory, event logs, subagent contexts, or reports.
- Agents and subagents receive metadata only (logical name, target env var name,
  scoped tools, and boolean ``present`` status).
- ``CredentialBroker`` injects secret environment variables ONLY into explicitly
  authorized tool subprocesses scoped per tool/binary, refuses env-dumping commands,
  and registers all active secrets with ``secret_hygiene`` so any echoed value is
  immediately redacted to ``[REDACTED]``.
"""
from __future__ import annotations

import json
import os
import re
import shlex
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping, Sequence

from .identities import Identity, IdentityJar, SECRET_HEADERS
from .secret_hygiene import (
    redact_secrets,
    redact_value,
    register_runtime_secrets,
    unregister_runtime_secrets,
)
from .tools_base import parse_identify_header
from .url_policy import AmbiguousURLError, parse_strict_url

VAULT_SCHEMA_VERSION = 1
DEFAULT_VAULT_FILENAME = "vault.json"
_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_ENV_VAR_RE = re.compile(r"^[A-Z][A-Z0-9_]{1,63}$")
_HEADER_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9-]{0,127}$")
_SECRET_HEADER_HINT_RE = re.compile(
    r"(auth|token|key|secret|cookie|session|passwd|password|bearer|credential)",
    re.I,
)
_ENV_DUMP_EXECUTABLES = frozenset({
    "env", "printenv", "export", "set", "declare", "typeset",
})
_ENV_EXFIL_PATTERNS = (
    re.compile(r"/proc/(?:self|\d+|thread-self|task/\d+)/[\w./-]*environ", re.I),
    re.compile(r"/proc/[\w./-]*environ", re.I),
    re.compile(r"\bos\.environ\b", re.I),
    re.compile(r"\bprocess\.env\b", re.I),
    re.compile(r"\bprintenv\b", re.I),
)


class VaultError(ValueError):
    """Validation or storage error in the operator vault."""


class VaultSecurityError(VaultError):
    """Security boundary violation (e.g., vault path inside a git repository)."""


def default_vault_path() -> Path:
    explicit = os.environ.get("LASR_VAULT_PATH", "").strip()
    if explicit:
        return Path(explicit).expanduser()
    config_dir = os.environ.get("LASR_CONFIG_DIR", "").strip()
    if config_dir:
        return Path(config_dir).expanduser() / DEFAULT_VAULT_FILENAME
    return Path.home() / ".config" / "lasr" / DEFAULT_VAULT_FILENAME


def _inside_git_repo(path: Path) -> bool:
    """Return True when ``path`` sits inside a git repository working tree."""
    resolved = path.expanduser().resolve(strict=False)
    current = resolved if resolved.is_dir() else resolved.parent
    for candidate in (current, *current.parents):
        if (candidate / ".git").exists():
            return True
    return False


def _validate_name(value: Any, kind: str) -> str:
    text = str(value or "").strip()
    if not text or not _NAME_RE.fullmatch(text):
        raise VaultError(
            f"{kind} name must be 1-64 characters matching [A-Za-z0-9._-]")
    return text


def _validate_env_var(value: Any) -> str:
    text = str(value or "").strip()
    if not text or not _ENV_VAR_RE.fullmatch(text):
        raise VaultError(
            "env_var must be 2-64 uppercase letters/digits/underscores "
            "(starting with A-Z)")
    return text


def validate_header_pair(name: Any, value: Any) -> tuple[str, str]:
    header_name = str(name or "").strip()
    header_value = str(value or "").strip()
    if not header_name or not _HEADER_NAME_RE.fullmatch(header_name):
        raise VaultError(f"invalid HTTP header name: {header_name!r}")
    if not header_value:
        raise VaultError(f"header {header_name!r} value must not be empty")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in header_value):
        raise VaultError(f"header {header_name!r} value contains control characters")
    return header_name, header_value


def parse_header_spec(raw: str) -> tuple[str, str]:
    """Parse ``Name: Value`` into a validated header tuple."""
    if ":" not in raw:
        raise VaultError("header must use 'Name: Value' syntax")
    name, _, value = raw.partition(":")
    return validate_header_pair(name, value)


def is_secret_header_name(name: str) -> bool:
    lowered = str(name or "").strip().lower()
    return lowered in SECRET_HEADERS or bool(_SECRET_HEADER_HINT_RE.search(lowered))


def _ensure_private_dir(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    try:
        os.chmod(path, 0o700)
    except OSError:
        pass


def _write_private_json(path: Path, payload: Mapping[str, Any]) -> None:
    _ensure_private_dir(path.parent)
    fd, tmp_name = tempfile.mkstemp(prefix=".vault-", dir=str(path.parent))
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(payload, handle, indent=2, sort_keys=True)
            handle.write("\n")
        os.replace(tmp_name, path)
        os.chmod(path, 0o600)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


@dataclass(frozen=True)
class ToolCredential:
    name: str
    env_var: str
    tools: tuple[str, ...] = ()
    value: str = ""
    source_env: str = ""
    description: str = ""

    def resolve_value(self, env: Mapping[str, str] | None = None) -> str:
        source = os.environ if env is None else env
        if self.source_env:
            return str(source.get(self.source_env) or "")
        return self.value

    def is_present(self, env: Mapping[str, str] | None = None) -> bool:
        return bool(self.resolve_value(env))

    def metadata(self, env: Mapping[str, str] | None = None) -> dict[str, Any]:
        """Safe status view for agents, subagents, CLI, and logs (never raw values)."""
        return {
            "name": self.name,
            "env_var": self.env_var,
            "tools": list(self.tools),
            "present": self.is_present(env),
            "source": ("env:" + self.source_env if self.source_env
                       else ("vault" if self.value else "unset")),
            "description": self.description,
        }

    def to_storage(self) -> dict[str, Any]:
        return {
            "env_var": self.env_var,
            "tools": list(self.tools),
            "value": self.value,
            "source_env": self.source_env,
            "description": self.description,
        }

    @classmethod
    def from_storage(cls, name: str, data: Mapping[str, Any]) -> "ToolCredential":
        clean_name = _validate_name(name, "credential")
        env_var = _validate_env_var(data.get("env_var"))
        raw_tools = data.get("tools") or []
        if not isinstance(raw_tools, (list, tuple)):
            raise VaultError(f"credential {clean_name!r} tools must be a list")
        tools = tuple(dict.fromkeys(
            os.path.basename(str(item).strip())
            for item in raw_tools
            if str(item).strip()
        ))
        source_env = str(data.get("source_env") or "").strip()
        if source_env:
            source_env = _validate_env_var(source_env)
        return cls(
            name=clean_name,
            env_var=env_var,
            tools=tools,
            value=str(data.get("value") or ""),
            source_env=source_env,
            description=str(data.get("description") or "")[:240],
        )


@dataclass(frozen=True)
class HeaderEntry:
    name: str
    value: str
    secret: bool = False

    def metadata(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "secret": self.secret,
            "value": "[REDACTED]" if self.secret else self.value,
        }

    def to_storage(self) -> dict[str, Any]:
        return {"value": self.value, "secret": bool(self.secret)}

    @classmethod
    def from_storage(cls, name: str, data: Any) -> "HeaderEntry":
        if isinstance(data, Mapping):
            raw_value = data.get("value", "")
            secret = bool(data.get("secret", False)) or is_secret_header_name(name)
        else:
            raw_value = data
            secret = is_secret_header_name(name)
        clean_name, clean_value = validate_header_pair(name, raw_value)
        return cls(name=clean_name, value=clean_value, secret=secret)


@dataclass(frozen=True)
class MailboxConfig:
    name: str
    host: str
    port: int = 993
    use_ssl: bool = True
    starttls: bool = False
    username: str = ""
    password: str = ""
    password_env: str = ""
    folder: str = "INBOX"
    plus_address_template: str = ""
    triager_senders: tuple[str, ...] = ()
    read_only: bool = True

    def resolve_password(self, env: Mapping[str, str] | None = None) -> str:
        source = os.environ if env is None else env
        if self.password_env:
            return str(source.get(self.password_env) or "")
        return self.password

    def is_present(self, env: Mapping[str, str] | None = None) -> bool:
        return bool(self.host and self.username and self.resolve_password(env))

    def metadata(self, env: Mapping[str, str] | None = None) -> dict[str, Any]:
        """Safe status view without exposing IMAP password."""
        return {
            "name": self.name,
            "host": self.host,
            "port": self.port,
            "use_ssl": self.use_ssl,
            "starttls": self.starttls,
            "username": self.username,
            "folder": self.folder,
            "has_plus_template": bool(self.plus_address_template or "@" in self.username),
            "triager_senders": list(self.triager_senders),
            "read_only": True,
            "configured": self.is_present(env),
            "password_source": (
                "env:" + self.password_env if self.password_env
                else ("vault" if self.password else "unset")
            ),
        }

    def to_storage(self) -> dict[str, Any]:
        return {
            "host": self.host,
            "port": int(self.port),
            "use_ssl": bool(self.use_ssl),
            "starttls": bool(self.starttls),
            "username": self.username,
            "password": self.password,
            "password_env": self.password_env,
            "folder": self.folder,
            "plus_address_template": self.plus_address_template,
            "triager_senders": list(self.triager_senders),
            "read_only": True,
        }

    @classmethod
    def from_storage(cls, name: str, data: Mapping[str, Any]) -> "MailboxConfig":
        clean_name = _validate_name(name, "mailbox")
        host = str(data.get("host") or "").strip()
        if not host:
            raise VaultError(f"mailbox {clean_name!r} requires a host")
        try:
            port = int(data.get("port", 993))
        except (TypeError, ValueError) as exc:
            raise VaultError(f"mailbox {clean_name!r} has invalid port") from exc
        if port < 1 or port > 65535:
            raise VaultError(f"mailbox {clean_name!r} port out of range")
        username = str(data.get("username") or "").strip()
        if not username:
            raise VaultError(f"mailbox {clean_name!r} requires a username")
        password_env = str(data.get("password_env") or "").strip()
        if password_env:
            password_env = _validate_env_var(password_env)
        raw_senders = data.get("triager_senders") or []
        if not isinstance(raw_senders, (list, tuple)):
            raise VaultError(f"mailbox {clean_name!r} triager_senders must be a list")
        senders = tuple(dict.fromkeys(
            str(item).strip().lower() for item in raw_senders if str(item).strip()
        ))
        return cls(
            name=clean_name,
            host=host,
            port=port,
            use_ssl=bool(data.get("use_ssl", True)),
            starttls=bool(data.get("starttls", False)),
            username=username,
            password=str(data.get("password") or ""),
            password_env=password_env,
            folder=str(data.get("folder") or "INBOX").strip() or "INBOX",
            plus_address_template=str(data.get("plus_address_template") or "").strip(),
            triager_senders=senders,
            read_only=True,
        )


@dataclass(frozen=True)
class ProgramProfile:
    slug: str
    name: str = ""
    target: str = ""
    scope: tuple[str, ...] = ()
    identify: str = ""
    headers: tuple[HeaderEntry, ...] = ()
    credential_names: tuple[str, ...] = ()
    mailbox: str = ""
    identities: dict[str, dict[str, Any]] = field(default_factory=dict)
    identities_path: str = ""
    oob_base: str = ""
    proxy_pool: tuple[str, ...] = ()
    max_rps: float | None = None
    max_concurrency: int | None = None
    scanner_allowed: bool | None = None
    automation_allowed: bool | None = None
    program_guidelines: str = ""
    program_notes: str = ""
    roe_path: str = ""
    policy_path: str = ""
    approval_mode: str = ""

    def extra_headers_dict(self) -> dict[str, str]:
        return {entry.name: entry.value for entry in self.headers}

    def secret_header_names(self) -> tuple[str, ...]:
        return tuple(entry.name for entry in self.headers if entry.secret)

    def metadata(self) -> dict[str, Any]:
        return {
            "slug": self.slug,
            "name": self.name or self.slug,
            "target": self.target,
            "scope": list(self.scope),
            "identify": self.identify,
            "headers": [entry.metadata() for entry in self.headers],
            "credential_names": list(self.credential_names),
            "mailbox": self.mailbox,
            "identities": sorted(self.identities),
            "identities_path": self.identities_path,
            "oob_base": self.oob_base,
            "proxy_pool_count": len(self.proxy_pool),
            "max_rps": self.max_rps,
            "max_concurrency": self.max_concurrency,
            "scanner_allowed": self.scanner_allowed,
            "automation_allowed": self.automation_allowed,
            "program_guidelines": self.program_guidelines,
            "program_notes": self.program_notes,
            "roe_path": self.roe_path,
            "policy_path": self.policy_path,
            "approval_mode": self.approval_mode,
        }

    def to_storage(self) -> dict[str, Any]:
        return {
            "name": self.name or self.slug,
            "target": self.target,
            "scope": list(self.scope),
            "identify": self.identify,
            "headers": {entry.name: entry.to_storage() for entry in self.headers},
            "credential_names": list(self.credential_names),
            "mailbox": self.mailbox,
            "identities": self.identities,
            "identities_path": self.identities_path,
            "oob_base": self.oob_base,
            "proxy_pool": list(self.proxy_pool),
            "max_rps": self.max_rps,
            "max_concurrency": self.max_concurrency,
            "scanner_allowed": self.scanner_allowed,
            "automation_allowed": self.automation_allowed,
            "program_guidelines": self.program_guidelines,
            "program_notes": self.program_notes,
            "roe_path": self.roe_path,
            "policy_path": self.policy_path,
            "approval_mode": self.approval_mode,
        }

    @classmethod
    def from_storage(cls, slug: str, data: Mapping[str, Any]) -> "ProgramProfile":
        clean_slug = _validate_name(slug, "program")
        target = str(data.get("target") or "").strip()
        if target:
            try:
                parse_strict_url(target)
            except AmbiguousURLError as exc:
                raise VaultError(f"program {clean_slug!r} invalid target URL: {exc}") from exc
        identify = str(data.get("identify") or "").strip()
        if identify:
            parse_identify_header(identify)
        raw_headers = data.get("headers") or {}
        if not isinstance(raw_headers, Mapping):
            raise VaultError(f"program {clean_slug!r} headers must be an object")
        headers = tuple(
            HeaderEntry.from_storage(str(k), v)
            for k, v in raw_headers.items()
        )
        raw_scope = data.get("scope") or []
        scope = tuple(dict.fromkeys(
            str(s).strip() for s in raw_scope if str(s).strip()
        ))
        raw_creds = data.get("credential_names") or []
        creds = tuple(dict.fromkeys(
            _validate_name(item, "credential") for item in raw_creds if str(item).strip()
        ))
        raw_proxies = data.get("proxy_pool") or []
        proxies = tuple(dict.fromkeys(
            str(p).strip() for p in raw_proxies if str(p).strip()
        ))
        raw_identities = data.get("identities") or {}
        if not isinstance(raw_identities, Mapping):
            raise VaultError(f"program {clean_slug!r} identities must be an object")
        identities = {
            str(k).strip(): dict(v)
            for k, v in raw_identities.items()
            if str(k).strip() and isinstance(v, Mapping)
        }
        return cls(
            slug=clean_slug,
            name=str(data.get("name") or clean_slug).strip(),
            target=target,
            scope=scope,
            identify=identify,
            headers=headers,
            credential_names=creds,
            mailbox=str(data.get("mailbox") or "").strip(),
            identities=identities,
            identities_path=str(data.get("identities_path") or "").strip(),
            oob_base=str(data.get("oob_base") or "").strip(),
            proxy_pool=proxies,
            max_rps=(float(data["max_rps"]) if data.get("max_rps") is not None else None),
            max_concurrency=(int(data["max_concurrency"])
                             if data.get("max_concurrency") is not None else None),
            scanner_allowed=(bool(data["scanner_allowed"])
                             if data.get("scanner_allowed") is not None else None),
            automation_allowed=(bool(data["automation_allowed"])
                                if data.get("automation_allowed") is not None else None),
            program_guidelines=str(data.get("program_guidelines") or ""),
            program_notes=str(data.get("program_notes") or ""),
            roe_path=str(data.get("roe_path") or "").strip(),
            policy_path=str(data.get("policy_path") or "").strip(),
            approval_mode=str(data.get("approval_mode") or "").strip(),
        )


def build_identity_jar_from_dict(
    raw_identities: Mapping[str, Mapping[str, Any]],
    *,
    jar_path: str | Path | None = None,
) -> IdentityJar:
    """Build an ``IdentityJar`` directly from vault-stored identity specs."""
    identities: dict[str, Identity] = {}
    for name, spec in raw_identities.items():
        clean = str(name or "").strip()
        if not clean:
            continue
        headers = {str(k): str(v) for k, v in (spec.get("headers") or {}).items()}
        cookies = {str(k): str(v) for k, v in (spec.get("cookies") or {}).items()}
        identities[clean] = Identity(
            name=clean,
            headers=headers,
            cookies=cookies,
            tls_profile=str(spec.get("tls_profile") or ""),
            user_agent=str(spec.get("user_agent") or ""),
            accept_language=str(spec.get("accept_language") or ""),
            locale=str(spec.get("locale") or ""),
            timezone=str(spec.get("timezone") or ""),
            viewport=str(spec.get("viewport") or ""),
            proxy_region=str(spec.get("proxy_region") or ""),
        )
    return IdentityJar(identities, jar_path=jar_path)


class OperatorVault:
    """Mode-600 out-of-repo store for headers, credentials, IMAP, and programs."""

    def __init__(self, path: str | Path | None = None, *,
                 allow_in_repo: bool = False):
        self.path = Path(path).expanduser() if path is not None else default_vault_path()
        self.allow_in_repo = bool(allow_in_repo)
        if not self.allow_in_repo and _inside_git_repo(self.path):
            raise VaultSecurityError(
                f"vault path {self.path} is inside a git repository; "
                "store credentials outside the repo (default ~/.config/lasr/vault.json)")

    def _empty(self) -> dict[str, Any]:
        return {
            "version": VAULT_SCHEMA_VERSION,
            "headers": {},
            "credentials": {},
            "mailboxes": {},
            "programs": {},
        }

    def load_raw(self) -> dict[str, Any]:
        if not self.path.exists():
            return self._empty()
        try:
            os.chmod(self.path, 0o600)
        except OSError:
            pass
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise VaultError(f"cannot read vault {self.path}: {exc}") from exc
        if not isinstance(data, dict):
            raise VaultError("vault file must contain a JSON object")
        merged = self._empty()
        for key in ("headers", "credentials", "mailboxes", "programs"):
            section = data.get(key)
            if isinstance(section, dict):
                merged[key] = dict(section)
        return merged

    def save_raw(self, data: Mapping[str, Any]) -> None:
        if not self.allow_in_repo and _inside_git_repo(self.path):
            raise VaultSecurityError(
                f"refusing to write vault inside git repository: {self.path}")
        payload = {
            "version": VAULT_SCHEMA_VERSION,
            "headers": dict(data.get("headers") or {}),
            "credentials": dict(data.get("credentials") or {}),
            "mailboxes": dict(data.get("mailboxes") or {}),
            "programs": dict(data.get("programs") or {}),
        }
        _write_private_json(self.path, payload)

    # -- global headers --------------------------------------------------
    def headers(self) -> dict[str, HeaderEntry]:
        raw = self.load_raw()["headers"]
        return {name: HeaderEntry.from_storage(name, spec)
                for name, spec in raw.items()}

    def set_header(self, name: str, value: str, *,
                   secret: bool | None = None) -> HeaderEntry:
        clean_name, clean_value = validate_header_pair(name, value)
        is_secret = (is_secret_header_name(clean_name)
                     if secret is None else bool(secret))
        entry = HeaderEntry(clean_name, clean_value, secret=is_secret)
        data = self.load_raw()
        data["headers"][clean_name] = entry.to_storage()
        self.save_raw(data)
        return entry

    def remove_header(self, name: str) -> bool:
        data = self.load_raw()
        removed = data["headers"].pop(str(name or "").strip(), None) is not None
        if removed:
            self.save_raw(data)
        return removed

    # -- external tool credentials ---------------------------------------
    def credentials(self) -> dict[str, ToolCredential]:
        raw = self.load_raw()["credentials"]
        return {name: ToolCredential.from_storage(name, spec)
                for name, spec in raw.items()}

    def get_credential(self, name: str) -> ToolCredential | None:
        return self.credentials().get(str(name or "").strip())

    def set_credential(self, cred: ToolCredential) -> ToolCredential:
        validated = ToolCredential.from_storage(cred.name, cred.to_storage())
        data = self.load_raw()
        data["credentials"][validated.name] = validated.to_storage()
        self.save_raw(data)
        return validated

    def remove_credential(self, name: str) -> bool:
        data = self.load_raw()
        removed = data["credentials"].pop(str(name or "").strip(), None) is not None
        if removed:
            self.save_raw(data)
        return removed

    # -- IMAP mailboxes (strictly read-only) -----------------------------
    def mailboxes(self) -> dict[str, MailboxConfig]:
        raw = self.load_raw()["mailboxes"]
        return {name: MailboxConfig.from_storage(name, spec)
                for name, spec in raw.items()}

    def get_mailbox(self, name: str) -> MailboxConfig | None:
        return self.mailboxes().get(str(name or "").strip())

    def set_mailbox(self, mailbox: MailboxConfig) -> MailboxConfig:
        validated = MailboxConfig.from_storage(mailbox.name, mailbox.to_storage())
        data = self.load_raw()
        data["mailboxes"][validated.name] = validated.to_storage()
        self.save_raw(data)
        return validated

    def remove_mailbox(self, name: str) -> bool:
        data = self.load_raw()
        removed = data["mailboxes"].pop(str(name or "").strip(), None) is not None
        if removed:
            self.save_raw(data)
        return removed

    # -- reusable program profiles ---------------------------------------
    def programs(self) -> dict[str, ProgramProfile]:
        raw = self.load_raw()["programs"]
        return {slug: ProgramProfile.from_storage(slug, spec)
                for slug, spec in raw.items()}

    def get_program(self, slug: str) -> ProgramProfile | None:
        return self.programs().get(str(slug or "").strip())

    def set_program(self, profile: ProgramProfile) -> ProgramProfile:
        validated = ProgramProfile.from_storage(profile.slug, profile.to_storage())
        data = self.load_raw()
        data["programs"][validated.slug] = validated.to_storage()
        self.save_raw(data)
        return validated

    def remove_program(self, slug: str) -> bool:
        data = self.load_raw()
        removed = data["programs"].pop(str(slug or "").strip(), None) is not None
        if removed:
            self.save_raw(data)
        return removed

    def public_status(self, env: Mapping[str, str] | None = None) -> dict[str, Any]:
        """Safe status summary with zero secret values."""
        mode = None
        if self.path.exists():
            try:
                mode = oct(self.path.stat().st_mode & 0o777)
            except OSError:
                mode = None
        return {
            "path": str(self.path),
            "exists": self.path.exists(),
            "mode": mode,
            "headers": [entry.metadata() for entry in self.headers().values()],
            "credentials": [cred.metadata(env) for cred in self.credentials().values()],
            "mailboxes": [mb.metadata(env) for mb in self.mailboxes().values()],
            "programs": [prog.metadata() for prog in self.programs().values()],
        }


def _command_executables(command: str) -> tuple[list[str], list[str]]:
    """Parse a shell command into (executables, all_tokens). Fails closed on error."""
    try:
        lexer = shlex.shlex(command, posix=True, punctuation_chars=";&|")
        lexer.whitespace_split = True
        lexer.commenters = ""
        tokens = list(lexer)
    except ValueError:
        return [], []
    executables: list[str] = []
    at_start = True
    for token in tokens:
        if token and all(ch in ";&|" for ch in token):
            at_start = True
            continue
        if at_start:
            # Skip simple leading KEY=VALUE assignments.
            if "=" in token and not token.startswith("="):
                key = token.split("=", 1)[0]
                if key.replace("_", "").isalnum():
                    continue
            executables.append(os.path.basename(token))
            at_start = False
    return executables, tokens


class CredentialBroker:
    """Scoped runtime credential broker.

    - Injects credentials ONLY as env vars into explicitly allowed tool processes.
    - Refuses to inject secrets into env-dumping commands or commands referencing
      the secret env var name directly as an argument (e.g., ``echo $API_KEY``).
    - Exposes metadata only (var name, tools, present bool) to agents & subagents.
    - Registers every active secret with ``secret_hygiene`` for global output masking.
    """

    def __init__(
        self,
        *,
        credentials: Sequence[ToolCredential] = (),
        headers: Sequence[HeaderEntry] = (),
        mailbox: MailboxConfig | None = None,
        identities: Mapping[str, Mapping[str, Any]] | None = None,
        env: Mapping[str, str] | None = None,
    ):
        self._env = dict(env) if env is not None else None
        self._credentials: dict[str, ToolCredential] = {
            cred.name: cred for cred in credentials
        }
        self._headers: dict[str, HeaderEntry] = {
            entry.name: entry for entry in headers
        }
        self._mailbox = mailbox
        self._identities = dict(identities or {})
        self._registered_secrets: dict[str, str] = {}
        self._register_all_secrets()

    @classmethod
    def from_vault(
        cls,
        vault: OperatorVault,
        *,
        program_slug: str = "",
        credential_names: Sequence[str] | None = None,
        mailbox_name: str = "",
        extra_headers: Mapping[str, str] | None = None,
        secret_header_names: Sequence[str] = (),
        env: Mapping[str, str] | None = None,
    ) -> "CredentialBroker":
        program = vault.get_program(program_slug) if program_slug else None
        if program_slug and program is None:
            raise VaultError(f"unknown program profile: {program_slug!r}")

        # Merge headers: global vault headers -> program headers -> explicit CLI overrides.
        merged_headers: dict[str, HeaderEntry] = dict(vault.headers())
        if program is not None:
            for entry in program.headers:
                merged_headers[entry.name] = entry
        secret_set = {str(n).strip().lower() for n in secret_header_names if str(n).strip()}
        for k, v in (extra_headers or {}).items():
            clean_k, clean_v = validate_header_pair(k, v)
            is_sec = clean_k.lower() in secret_set or is_secret_header_name(clean_k)
            merged_headers[clean_k] = HeaderEntry(clean_k, clean_v, secret=is_sec)

        # Credentials are strictly OPT-IN via program.credential_names or explicit credential_names.
        requested_creds: list[str] = []
        if program is not None:
            requested_creds.extend(program.credential_names)
        for name in (credential_names or ()):
            clean = str(name or "").strip()
            if clean and clean not in requested_creds:
                requested_creds.append(clean)
        all_creds = vault.credentials()
        selected_creds: list[ToolCredential] = []
        for name in requested_creds:
            cred = all_creds.get(name)
            if cred is None:
                raise VaultError(f"unknown vault credential: {name!r}")
            selected_creds.append(cred)

        resolved_mailbox_name = mailbox_name or (program.mailbox if program else "")
        mailbox = None
        if resolved_mailbox_name:
            mailbox = vault.get_mailbox(resolved_mailbox_name)
            if mailbox is None:
                raise VaultError(f"unknown vault mailbox: {resolved_mailbox_name!r}")

        return cls(
            credentials=selected_creds,
            headers=list(merged_headers.values()),
            mailbox=mailbox,
            identities=(program.identities if program is not None else None),
            env=env,
        )

    def _source_env(self) -> Mapping[str, str]:
        return os.environ if self._env is None else self._env

    def _collect_secret_map(self) -> dict[str, str]:
        source = self._source_env()
        secrets: dict[str, str] = {}
        for cred in self._credentials.values():
            val = cred.resolve_value(source)
            if val:
                secrets[f"vault.cred.{cred.env_var}"] = val
        for entry in self._headers.values():
            if entry.secret and entry.value:
                secrets[f"vault.header.{entry.name}"] = entry.value
        if self._mailbox is not None:
            pw = self._mailbox.resolve_password(source)
            if pw:
                secrets[f"vault.imap.{self._mailbox.name}"] = pw
        for id_name, spec in self._identities.items():
            for hk, hv in (spec.get("headers") or {}).items():
                if is_secret_header_name(str(hk)) and str(hv):
                    secrets[f"vault.identity.{id_name}.{hk}"] = str(hv)
            for ck, cv in (spec.get("cookies") or {}).items():
                if str(cv):
                    secrets[f"vault.identity.{id_name}.cookie.{ck}"] = str(cv)
        return secrets

    def _register_all_secrets(self) -> None:
        self._registered_secrets = register_runtime_secrets(self._collect_secret_map())

    def close(self) -> None:
        if self._registered_secrets:
            unregister_runtime_secrets(self._registered_secrets)
            self._registered_secrets = {}

    @property
    def mailbox(self) -> MailboxConfig | None:
        return self._mailbox

    def headers_for_http(self) -> dict[str, str]:
        """All operator headers (including secret ones) for in-process HTTP/browser."""
        return {entry.name: entry.value for entry in self._headers.values()}

    def non_secret_headers(self) -> dict[str, str]:
        """Only non-secret operator headers safe to append to curl/wget CLI flags."""
        return {entry.name: entry.value
                for entry in self._headers.values() if not entry.secret}

    def secret_header_names(self) -> tuple[str, ...]:
        return tuple(entry.name for entry in self._headers.values() if entry.secret)

    def agent_metadata(self) -> dict[str, Any]:
        """Metadata-only view safe for planner/worker/subagent prompts and tools.

        Contains ONLY variable names, tool scopes, and presence flags — NEVER values.
        """
        source = self._source_env()
        return {
            "credentials": [
                {
                    "name": cred.name,
                    "env_var": cred.env_var,
                    "tools": list(cred.tools),
                    "present": cred.is_present(source),
                }
                for cred in sorted(self._credentials.values(), key=lambda c: c.name)
            ],
            "headers": [entry.metadata() for entry in self._headers.values()],
            "mailbox": (
                self._mailbox.metadata(source)
                if self._mailbox is not None
                else {"configured": False, "read_only": True}
            ),
            "subagent_raw_access": False,
        }

    def prompt_block(self) -> str:
        """Compact non-secret summary block for planner/worker system prompts."""
        meta = self.agent_metadata()
        lines: list[str] = []
        if meta["headers"]:
            header_names = ", ".join(
                f"{item['name']}{'(secret)' if item['secret'] else ''}"
                for item in meta["headers"]
            )
            lines.append(f"Mandatory program headers (enforced automatically): {header_names}")
        if meta["credentials"]:
            parts = []
            for item in meta["credentials"]:
                status = "present" if item["present"] else "missing"
                scope = "/".join(item["tools"]) if item["tools"] else "unscoped"
                parts.append(f"{item['env_var']} ({status}, tools={scope})")
            lines.append(
                "Brokered tool credentials (values never shown; injected per-tool by broker): "
                + ", ".join(parts)
            )
        mb = meta["mailbox"]
        if mb.get("configured"):
            lines.append(
                f"Read-only IMAP mailbox configured: {mb.get('name')} "
                f"(folder={mb.get('folder')}, read_only=true; use inbox_alias / "
                "inbox_find_verification / inbox_triager_updates; sending mail is disabled)."
            )
        return "\n".join(lines)

    def env_for_tool(self, tool_name: str) -> dict[str, str]:
        """Return ONLY credentials explicitly scoped to ``tool_name``."""
        target = os.path.basename(str(tool_name or "").strip())
        if not target:
            return {}
        source = self._source_env()
        injected: dict[str, str] = {}
        for cred in self._credentials.values():
            if target in cred.tools:
                value = cred.resolve_value(source)
                if value:
                    injected[cred.env_var] = value
        return injected

    def env_for_shell_command(self, command: str) -> tuple[dict[str, str], list[str]]:
        """Return ``(scoped_env, injected_var_names)`` for a shell command.

        Never injects secrets into env-dumping binaries or commands that
        explicitly reference a secret env var in shell arguments/exfil patterns.
        """
        executables, _tokens = _command_executables(command)
        if not executables:
            return {}, []
        if any(exe in _ENV_DUMP_EXECUTABLES for exe in executables):
            return {}, []
        if any(pattern.search(command) for pattern in _ENV_EXFIL_PATTERNS):
            return {}, []
        if "/proc/" in command.lower() and "environ" in command.lower():
            return {}, []
        source = self._source_env()
        injected: dict[str, str] = {}
        for cred in self._credentials.values():
            if not cred.tools:
                continue
            # Refuse injection if the command explicitly expands the secret var
            # (e.g. `echo $SHODAN_API_KEY` or `curl ...?k=$SHODAN_API_KEY`).
            var_ref = re.compile(
                rf"\$\{{?{re.escape(cred.env_var)}\b",
            )
            if var_ref.search(command):
                continue
            # A credential is injected only when every executable in the
            # command pipeline is permitted for that credential. Otherwise a
            # chained command such as `curl ...; sh -c ...` inherits secrets.
            if executables and all(exe in cred.tools for exe in executables):
                value = cred.resolve_value(source)
                if value:
                    injected[cred.env_var] = value
        return injected, sorted(injected)

    def mask_text(self, text: str) -> str:
        """Mask all brokered secrets and global env secrets in ``text``."""
        masked = redact_secrets(text)
        for value in sorted(self._collect_secret_map().values(), key=len, reverse=True):
            if len(value) >= 6 and value in masked:
                masked = masked.replace(value, "[REDACTED]")
        return masked

    def mask_value(self, value: Any) -> Any:
        """Recursively mask all brokered secrets in nested JSON-like values."""
        cleaned = redact_value(value)
        secret_vals = sorted(
            (v for v in self._collect_secret_map().values() if len(v) >= 6),
            key=len,
            reverse=True,
        )
        if not secret_vals:
            return cleaned

        def _scrub(node: Any) -> Any:
            if isinstance(node, str):
                out = node
                for secret in secret_vals:
                    if secret in out:
                        out = out.replace(secret, "[REDACTED]")
                return out
            if isinstance(node, dict):
                return {k: _scrub(v) for k, v in node.items()}
            if isinstance(node, list):
                return [_scrub(item) for item in node]
            if isinstance(node, tuple):
                return tuple(_scrub(item) for item in node)
            return node

        return _scrub(cleaned)
