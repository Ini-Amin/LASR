"""Reusable provider profiles and `lasr init` support.

Profiles live in a JSON file (default ``~/.config/lasr/providers.json``) with
directory mode 700 and file mode 600. A profile stores either the name of an
environment variable holding the API key or the key itself. Public views never
return the key value.
"""
from __future__ import annotations

import json
import os
import re
import tempfile
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Mapping

from . import __version__

DEFAULT_CONFIG_DIR = Path(os.environ.get("LASR_CONFIG_DIR", Path.home() / ".config" / "lasr"))
CONFIG_FILENAME = "providers.json"

PRESETS: dict[str, dict[str, str]] = {
    "ollama": {"protocol": "openai", "base_url": "http://127.0.0.1:11434/v1",
               "label": "Ollama local gateway"},
    "lmstudio": {"protocol": "openai", "base_url": "http://127.0.0.1:1234/v1",
                 "label": "LM Studio local gateway"},
    "vllm": {"protocol": "openai", "base_url": "http://127.0.0.1:8000/v1",
             "label": "vLLM local gateway"},
    "litellm": {"protocol": "openai", "base_url": "http://127.0.0.1:4000/v1",
                "label": "LiteLLM local gateway"},
    "llamacpp": {"protocol": "openai", "base_url": "http://127.0.0.1:8080/v1",
                 "label": "llama.cpp local gateway"},
    "openai": {"protocol": "openai", "base_url": "https://api.openai.com/v1",
               "label": "OpenAI"},
    "openrouter": {"protocol": "openai", "base_url": "https://openrouter.ai/api/v1",
                   "label": "OpenRouter"},
}

# (url, headers, timeout) -> (status, headers, body)
GetTransport = Callable[[str, Mapping[str, str], float], tuple[int, Mapping[str, str], bytes]]


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Refuse redirects in provider model discovery (SSRF via 30x)."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _urllib_get(url: str, headers: Mapping[str, str], timeout: float) -> tuple[int, Mapping[str, str], bytes]:
    request = urllib.request.Request(url, headers=dict(headers), method="GET")
    opener = urllib.request.build_opener(_NoRedirect())
    try:
        with opener.open(request, timeout=timeout) as response:
            return response.status, dict(response.headers.items()), response.read()
    except urllib.error.HTTPError as exc:
        return exc.code, dict(exc.headers.items()) if exc.headers else {}, exc.read()


def config_dir() -> Path:
    return Path(os.environ.get("LASR_CONFIG_DIR", str(DEFAULT_CONFIG_DIR)))


def config_path() -> Path:
    return config_dir() / CONFIG_FILENAME


def _ensure_private_dir(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True)
    try:
        path.chmod(0o700)
    except OSError:
        pass


def _write_private_json(path: Path, payload: dict[str, Any]) -> None:
    _ensure_private_dir(path.parent)
    fd, tmp_name = tempfile.mkstemp(prefix=".providers-", dir=str(path.parent))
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


@dataclass
class Connection:
    name: str
    base_url: str = ""
    protocol: str = "openai"
    api_key: str = ""
    api_key_env: str = ""
    preset: str = ""
    last_check: dict[str, Any] | None = None

    def resolve_api_key(self, env: Mapping[str, str] | None = None) -> str:
        source = os.environ if env is None else env
        if self.api_key_env:
            return source.get(self.api_key_env, "")
        return self.api_key

    def public_dict(self, env: Mapping[str, str] | None = None) -> dict[str, Any]:
        source = os.environ if env is None else env
        env_present = bool(source.get(self.api_key_env, "")) if self.api_key_env else False
        key_source = ("env:" + self.api_key_env if self.api_key_env
                      else ("stored" if self.api_key else "none"))
        key_status = ("Env: " + self.api_key_env if self.api_key_env
                      else ("Stored" if self.api_key else "None"))
        return {
            "name": self.name,
            "protocol": self.protocol,
            "base_url": self.base_url,
            "preset": self.preset,
            "api_key_env": self.api_key_env,
            "has_stored_key": bool(self.api_key),
            "key_source": key_source,
            "key_status": key_status,
            "env_present": env_present,
            "key_present": bool(self.resolve_api_key(source)),
            "last_check": self.last_check,
        }

    def to_storage(self) -> dict[str, Any]:
        return {
            "protocol": self.protocol,
            "base_url": self.base_url,
            "api_key": self.api_key,
            "api_key_env": self.api_key_env,
            "preset": self.preset,
            "last_check": self.last_check,
        }

    @classmethod
    def from_storage(cls, name: str, data: Mapping[str, Any]) -> "Connection":
        raw_check = data.get("last_check")
        check = dict(raw_check) if isinstance(raw_check, Mapping) else None
        return cls(
            name=name,
            base_url=str(data.get("base_url") or ""),
            protocol=str(data.get("protocol") or "openai"),
            api_key=str(data.get("api_key") or ""),
            api_key_env=str(data.get("api_key_env") or ""),
            preset=str(data.get("preset") or ""),
            last_check=check,
        )


@dataclass
class ProviderProfile:
    name: str
    base_url: str
    protocol: str = "openai"
    model: str = ""
    planner_model: str = ""
    worker_model: str = ""
    reviewer_model: str = ""
    api_key_env: str = ""
    api_key: str = ""
    reasoning_effort: str = ""
    preset: str = ""
    connection: str = ""

    def public_dict(self) -> dict[str, Any]:
        """Profile view safe to print: never includes the key value."""
        return {
            "name": self.name,
            "connection": self.connection,
            "protocol": self.protocol,
            "base_url": self.base_url,
            "model": self.model,
            "planner_model": self.planner_model,
            "worker_model": self.worker_model,
            "reviewer_model": self.reviewer_model,
            "api_key_env": self.api_key_env,
            "key_source": ("env:" + self.api_key_env if self.api_key_env
                           else ("stored" if self.api_key else "none")),
            "has_stored_key": bool(self.api_key),
            "reasoning_effort": self.reasoning_effort,
            "preset": self.preset,
        }

    def to_storage(self) -> dict[str, Any]:
        return {
            "base_url": self.base_url, "protocol": self.protocol,
            "model": self.model, "planner_model": self.planner_model,
            "worker_model": self.worker_model, "reviewer_model": self.reviewer_model,
            "api_key_env": self.api_key_env,
            "api_key": self.api_key, "reasoning_effort": self.reasoning_effort,
            "preset": self.preset,
            **({"connection": self.connection} if self.connection else {}),
        }

    @classmethod
    def from_storage(cls, name: str, data: Mapping[str, Any]) -> "ProviderProfile":
        return cls(
            name=name,
            base_url=str(data.get("base_url") or ""),
            protocol=str(data.get("protocol") or "openai"),
            model=str(data.get("model") or ""),
            planner_model=str(data.get("planner_model") or ""),
            worker_model=str(data.get("worker_model") or ""),
            reviewer_model=str(data.get("reviewer_model") or ""),
            api_key_env=str(data.get("api_key_env") or ""),
            api_key=str(data.get("api_key") or ""),
            reasoning_effort=str(data.get("reasoning_effort") or ""),
            preset=str(data.get("preset") or ""),
            connection=str(data.get("connection") or ""),
        )

    def resolve_api_key(self, env: Mapping[str, str] | None = None) -> str:
        source = os.environ if env is None else env
        if self.api_key_env:
            return source.get(self.api_key_env, "")
        return self.api_key


def default_routing() -> dict[str, Any]:
    return {"planner": "", "reviewer": "", "reviewer_enabled": True,
            "workers": [], "specialists": {}, "fallback": ""}


def _merge_routing(raw: Any) -> dict[str, Any]:
    routing = default_routing()
    if isinstance(raw, Mapping):
        for key, value in raw.items():
            routing[key] = value
    if not isinstance(routing.get("workers"), list):
        routing["workers"] = []
    if not isinstance(routing.get("specialists"), Mapping):
        routing["specialists"] = {}
    else:
        routing["specialists"] = dict(routing["specialists"])
    return routing


_PLACEHOLDER_WORDS = ("your-api-key", "changeme", "replace-me", "replace_me",
                      "todo", "example-key")


def is_placeholder_key(value: str) -> bool:
    text = str(value or "").strip()
    if not text:
        return False
    lowered = text.lower()
    if any(word in lowered for word in _PLACEHOLDER_WORDS):
        return True
    if lowered.startswith("sk-xxx"):
        return True
    if text.startswith("<") and text.endswith(">") and len(text) > 2:
        return True
    return bool(re.fullmatch(r"(?:x+|\*+|-+|\.+)", lowered))


def _profile_model_fields(raw: Mapping[str, Any], connection: str) -> dict[str, Any]:
    return {
        "connection": connection,
        "model": str(raw.get("model") or ""),
        "planner_model": str(raw.get("planner_model") or ""),
        "worker_model": str(raw.get("worker_model") or ""),
        "reviewer_model": str(raw.get("reviewer_model") or ""),
        "reasoning_effort": str(raw.get("reasoning_effort") or ""),
    }


def _connection_tuple(raw: Mapping[str, Any]) -> tuple[str, str, str, str, str]:
    return (
        str(raw.get("protocol") or "openai"),
        str(raw.get("base_url") or ""),
        str(raw.get("api_key") or ""),
        str(raw.get("api_key_env") or ""),
        str(raw.get("preset") or ""),
    )


@dataclass
class ProviderStore:
    path: Path = field(default_factory=config_path)

    def load(self) -> dict[str, Any]:
        if not self.path.exists():
            return {"version": 1, "default": "", "profiles": {}}
        try:
            os.chmod(self.path, 0o600)
        except OSError:
            pass
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise ValueError(f"provider config {self.path} is unreadable: {exc}") from exc
        if not isinstance(data, dict) or not isinstance(data.get("profiles", {}), dict):
            raise ValueError(f"provider config {self.path} has an invalid shape")
        if "connections" in data and not isinstance(data.get("connections"), dict):
            raise ValueError(f"provider config {self.path} has an invalid shape")
        if "routing" in data and data.get("routing") is not None \
                and not isinstance(data.get("routing"), dict):
            raise ValueError(f"provider config {self.path} has an invalid shape")
        data.setdefault("version", 1)
        data.setdefault("default", "")
        data.setdefault("profiles", {})
        data.setdefault("connections", {})
        return data

    def save(self, data: dict[str, Any]) -> None:
        _write_private_json(self.path, data)

    def connections(self) -> dict[str, Connection]:
        data = self.load()
        return {name: Connection.from_storage(name, raw)
                for name, raw in data.get("connections", {}).items()
                if isinstance(raw, Mapping)}

    def profiles(self) -> dict[str, ProviderProfile]:
        data = self.load()
        connections = {name: Connection.from_storage(name, raw)
                       for name, raw in data.get("connections", {}).items()
                       if isinstance(raw, Mapping)}
        resolved: dict[str, ProviderProfile] = {}
        for name, raw in data["profiles"].items():
            if not isinstance(raw, Mapping):
                continue
            profile = ProviderProfile.from_storage(name, raw)
            if profile.connection:
                connection = connections.get(profile.connection)
                if connection is not None:
                    profile.base_url = connection.base_url
                    profile.protocol = connection.protocol
                    profile.api_key = connection.api_key
                    profile.api_key_env = connection.api_key_env
                    profile.preset = connection.preset
                else:
                    profile.base_url = ""
                    profile.api_key = ""
                    profile.api_key_env = ""
                    profile.preset = ""
            resolved[name] = profile
        return resolved

    def routing(self) -> dict[str, Any] | None:
        data = self.load()
        raw = data.get("routing")
        if not isinstance(raw, Mapping):
            return None
        return _merge_routing(raw)

    def normalized(self) -> dict[str, Any]:
        data = self.load()
        connections: dict[str, dict[str, Any]] = {}
        for name, raw in data.get("connections", {}).items():
            if isinstance(raw, Mapping):
                connections[name] = Connection.from_storage(name, raw).to_storage()
        used = set(connections)

        def unique_name(base: str) -> str:
            candidate = base or "connection"
            if candidate not in used:
                used.add(candidate)
                return candidate
            suffix = 2
            while f"{candidate}_{suffix}" in used:
                suffix += 1
            name = f"{candidate}_{suffix}"
            used.add(name)
            return name

        inline_index: dict[tuple[str, str, str, str, str], str] = {}
        profiles: dict[str, dict[str, Any]] = {}
        for name in sorted(data.get("profiles", {})):
            raw = data["profiles"][name]
            if not isinstance(raw, Mapping):
                continue
            if raw.get("connection"):
                connection_name = str(raw.get("connection"))
                profiles[name] = _profile_model_fields(raw, connection_name)
                continue
            key = _connection_tuple(raw)
            existing_name = inline_index.get(key)
            if existing_name is None:
                existing_name = unique_name(name)
                inline_index[key] = existing_name
                protocol, base_url, api_key, api_key_env, preset = key
                connections[existing_name] = {
                    "protocol": protocol, "base_url": base_url,
                    "api_key": api_key, "api_key_env": api_key_env,
                    "preset": preset, "last_check": None,
                }
            profiles[name] = _profile_model_fields(raw, existing_name)
        routing = _merge_routing(data.get("routing")) if data.get("routing") is not None \
            else default_routing()
        return {
            "version": 2,
            "default": str(data.get("default") or ""),
            "connections": connections,
            "profiles": profiles,
            "routing": routing,
        }

    def get(self, name: str) -> ProviderProfile | None:
        return self.profiles().get(name)

    def default_name(self) -> str:
        return str(self.load().get("default") or "")

    def default_profile(self) -> ProviderProfile | None:
        name = self.default_name()
        return self.get(name) if name else None

    def add(self, profile: ProviderProfile, *, make_default: bool = False) -> None:
        if not profile.name or any(c.isspace() for c in profile.name):
            raise ValueError("profile name must be non-empty without spaces")
        if not profile.base_url.startswith(("http://", "https://")):
            raise ValueError("profile base_url must start with http:// or https://")
        if profile.protocol != "openai":
            raise ValueError("only the openai-compatible protocol is supported")
        data = self.load()
        data["profiles"][profile.name] = profile.to_storage()
        if make_default or not data.get("default"):
            data["default"] = profile.name
        self.save(data)

    def remove(self, name: str) -> bool:
        data = self.load()
        if name not in data["profiles"]:
            return False
        del data["profiles"][name]
        if data.get("default") == name:
            data["default"] = next(iter(data["profiles"]), "")
        self.save(data)
        return True

    def set_default(self, name: str) -> None:
        data = self.load()
        if name not in data["profiles"]:
            raise ValueError(f"unknown provider profile: {name}")
        data["default"] = name
        self.save(data)


def _connection_mapping(connection: Connection | Mapping[str, Any]) -> dict[str, Any]:
    if isinstance(connection, Connection):
        return {"protocol": connection.protocol, "base_url": connection.base_url}
    return dict(connection)


def connection_errors(name: str, connection: Connection | Mapping[str, Any]) -> list[str]:
    errors: list[str] = []
    if not str(name).strip() or any(c.isspace() for c in str(name)):
        errors.append("Connection name must be non-empty without spaces.")
    raw = _connection_mapping(connection)
    protocol = str(raw.get("protocol") or "openai")
    if protocol != "openai":
        errors.append(f"Connection '{name}': only the openai-compatible protocol is supported.")
    base_url = str(raw.get("base_url") or "").strip()
    if not base_url.startswith(("http://", "https://")):
        errors.append(f"Connection '{name}': base URL must start with http:// or https://.")
    return errors


def model_profile_errors(name: str, profile: ProviderProfile,
                         connections: Mapping[str, Connection]) -> list[str]:
    errors: list[str] = []
    if profile.connection and profile.connection not in connections:
        errors.append(
            f"Model '{name}': connection '{profile.connection}' does not exist.")
    if not str(profile.model or "").strip():
        errors.append(f"Model '{name}': model name is required.")
    base_url = str(profile.base_url or "").strip()
    if not base_url.startswith(("http://", "https://")):
        errors.append(f"Model '{name}': base URL must start with http:// or https://.")
    if str(profile.protocol or "openai") != "openai":
        errors.append(f"Model '{name}': only the openai-compatible protocol is supported.")
    return errors


def routing_errors(routing: Mapping[str, Any], profiles: Mapping[str, ProviderProfile],
                   connections: Mapping[str, Connection], *, strict_keys: bool = False,
                   env: Mapping[str, str] | None = None) -> list[str]:
    errors: list[str] = []
    source = os.environ if env is None else env
    if not isinstance(routing, Mapping):
        return ["Routing must be an object."]
    reviewer_enabled = routing.get("reviewer_enabled", True)
    if not isinstance(reviewer_enabled, bool):
        errors.append("Reviewer enabled must be true or false.")
    workers = routing.get("workers")
    if not isinstance(workers, list) or not workers:
        errors.append("Worker pool must contain at least one model.")
        workers = []
    planner = str(routing.get("planner") or "").strip()
    if not planner:
        errors.append("Planner model is required.")

    referenced: list[str] = []

    def check(target: Any, label: str) -> None:
        name = str(target or "").strip()
        if not name:
            return
        referenced.append(name)
        profile = profiles.get(name)
        if profile is None:
            errors.append(f"{label}: model '{name}' does not exist.")
            return
        for message in model_profile_errors(name, profile, connections):
            if message not in errors:
                errors.append(message)
        if strict_keys:
            resolved = profile.resolve_api_key(source)
            if resolved and is_placeholder_key(resolved):
                errors.append(
                    f"{label}: model '{name}' uses a placeholder API key. "
                    "Replace the key or clear it for a local gateway.")
            elif not profile.api_key_env and profile.api_key \
                    and is_placeholder_key(profile.api_key):
                errors.append(
                    f"{label}: model '{name}' uses a placeholder API key. "
                    "Replace the key or clear it for a local gateway.")

    check(planner, "Planner")
    for worker in workers:
        check(worker, "Worker pool")
    check(routing.get("reviewer"), "Reviewer")
    check(routing.get("fallback"), "Fallback")
    specialists = routing.get("specialists")
    if specialists is not None and not isinstance(specialists, Mapping):
        errors.append("Specialist overrides must be a mapping of specialist name to model.")
    elif isinstance(specialists, Mapping):
        for specialist_name, target in specialists.items():
            if not str(specialist_name or "").strip():
                errors.append("Specialist override name must be non-empty.")
                continue
            check(target, f"Specialist '{str(specialist_name).strip()}'")
    return list(dict.fromkeys(errors))


def routing_referenced_profiles(routing: Mapping[str, Any]) -> list[str]:
    names: list[str] = []
    planner = str(routing.get("planner") or "").strip()
    if planner:
        names.append(planner)
    workers = routing.get("workers")
    if isinstance(workers, list):
        names.extend(str(item).strip() for item in workers if str(item).strip())
    for key in ("reviewer", "fallback"):
        value = str(routing.get(key) or "").strip()
        if value:
            names.append(value)
    specialists = routing.get("specialists")
    if isinstance(specialists, Mapping):
        names.extend(str(value).strip() for value in specialists.values()
                     if str(value).strip())
    return list(dict.fromkeys(names))


def routing_warnings(routing: Mapping[str, Any], profiles: Mapping[str, ProviderProfile],
                     connections: Mapping[str, Connection],
                     env: Mapping[str, str] | None = None) -> list[str]:
    source = os.environ if env is None else env
    warnings: list[str] = []
    seen_connections: set[str] = set()
    for name in routing_referenced_profiles(routing):
        profile = profiles.get(name)
        if profile is None:
            continue
        connection_key = profile.connection or f"inline:{name}"
        if connection_key in seen_connections:
            continue
        seen_connections.add(connection_key)
        label = profile.connection or name
        if profile.api_key_env:
            value = source.get(profile.api_key_env, "")
            if not value:
                warnings.append(
                    f"Environment variable {profile.api_key_env} for connection "
                    f"'{label}' is not set in this dashboard process. It may be "
                    "set only in the hunt shell.")
            elif is_placeholder_key(value):
                warnings.append(
                    f"Environment variable {profile.api_key_env} for connection "
                    f"'{label}' looks like a placeholder value.")
        elif profile.api_key:
            if is_placeholder_key(profile.api_key):
                warnings.append(
                    f"Connection '{label}' has a placeholder-looking stored key.")
        else:
            warnings.append(
                f"Connection '{label}' has no API key. This is fine for a local gateway.")
    return warnings


def _label_for(name: str, profiles: Mapping[str, ProviderProfile]) -> str:
    profile = profiles.get(name)
    if profile and profile.connection:
        return profile.connection
    return "inline connection"


def routing_preview(routing: Mapping[str, Any],
                    profiles: Mapping[str, ProviderProfile],
                    connections: Mapping[str, Connection]) -> str:
    del connections
    sentences: list[str] = []
    planner = str(routing.get("planner") or "").strip()
    workers_raw = routing.get("workers")
    workers = [str(item).strip() for item in workers_raw
               if str(item).strip()] if isinstance(workers_raw, list) else []
    if planner and workers:
        if planner == workers[0] and all(item == planner for item in workers):
            count = len(workers)
            noun = "worker" if count == 1 else "workers"
            sentences.append(
                f"Planner and {count} {noun} use '{planner}' on "
                f"{_label_for(planner, profiles)}.")
        else:
            planner_sentence = (
                f"Planner uses '{planner}' on {_label_for(planner, profiles)}.")
            if all(item == workers[0] for item in workers):
                count = len(workers)
                noun = "worker" if count == 1 else "workers"
                worker_sentence = (
                    f"{count} {noun} use '{workers[0]}' on "
                    f"{_label_for(workers[0], profiles)}.")
            else:
                counts: dict[str, int] = {}
                for item in workers:
                    counts[item] = counts.get(item, 0) + 1
                parts = [
                    f"'{item}' on {_label_for(item, profiles)} ({count} slot"
                    f"{'' if count == 1 else 's'})"
                    for item, count in counts.items()
                ]
                worker_sentence = "Worker pool uses " + ", ".join(parts) + "."
            sentences.append(planner_sentence)
            sentences.append(worker_sentence)
    elif planner:
        sentences.append(
            f"Planner uses '{planner}' on {_label_for(planner, profiles)}.")
    enabled = routing.get("reviewer_enabled", True)
    reviewer = str(routing.get("reviewer") or "").strip()
    if not enabled:
        sentences.append("Reviewer is off.")
    elif reviewer:
        sentences.append(
            f"Reviewer uses '{reviewer}' on {_label_for(reviewer, profiles)}.")
    elif workers:
        sentences.append(f"Reviewer follows the first worker ('{workers[0]}').")
    specialists = routing.get("specialists")
    if isinstance(specialists, Mapping):
        for specialist_name, target in sorted(specialists.items()):
            target_name = str(target or "").strip()
            if target_name:
                sentences.append(
                    f"{str(specialist_name).strip().capitalize()} tasks use "
                    f"'{target_name}' on {_label_for(target_name, profiles)}.")
    fallback = str(routing.get("fallback") or "").strip()
    if fallback:
        sentences.append(
            f"Fallback is '{fallback}' on {_label_for(fallback, profiles)}.")
    return " ".join(sentences)


def preset_defaults(preset: str) -> dict[str, str]:
    key = preset.strip().lower()
    if key not in PRESETS:
        raise ValueError(f"unknown preset {preset!r}; choose one of: {', '.join(sorted(PRESETS))}")
    return dict(PRESETS[key])


def _models_url(base_url: str) -> str:
    base = base_url.rstrip("/")
    if base.endswith("/chat/completions"):
        base = base[: -len("/chat/completions")]
    return base + "/models"


def fetch_models(base_url: str, api_key: str = "", *, timeout: float = 10.0,
                 transport: GetTransport | None = None) -> list[str]:
    """GET /models and return model ids. Errors are guiding, never include the key."""
    url = _models_url(base_url)
    headers = {"Accept": "application/json",
               "User-Agent": f"lasr-runtime/{__version__}"}
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"
    getter = transport or _urllib_get
    try:
        status, _headers, raw = getter(url, headers, timeout)
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise ValueError(
            f"cannot reach {url}: {exc}. Is the gateway running? Check the base URL "
            "or run `lasr init` to choose a local gateway preset.") from exc
    if status in (401, 403):
        raise ValueError(
            f"{url} rejected the API key (HTTP {status}). Set the key with "
            "`lasr provider add <name> --api-key-env ENV_VAR` or store it in the profile.")
    if status == 404:
        raise ValueError(
            f"{url} returned HTTP 404: this gateway has no /models endpoint. "
            "Enter the model name explicitly with --model.")
    if status >= 400:
        raise ValueError(f"{url} returned HTTP {status}. Check the base URL and gateway logs.")
    try:
        payload = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        detail = repr(raw[:120])
        if api_key and api_key in detail:
            detail = detail.replace(api_key, "[REDACTED]")
        raise ValueError(f"{url} returned non-JSON: {detail}") from exc
    items: Any = payload.get("data") if isinstance(payload, Mapping) else payload
    if isinstance(payload, Mapping) and items is None:
        items = payload.get("models")
    if not isinstance(items, list):
        raise ValueError(f"{url} returned no model list; enter the model name explicitly.")
    models: list[str] = []
    for item in items:
        if isinstance(item, str):
            model_id = item
        elif isinstance(item, Mapping):
            model_id = str(item.get("id") or item.get("name") or item.get("model") or "")
        else:
            model_id = ""
        if model_id and model_id not in models:
            models.append(model_id)
    return models


def check_profile(profile: ProviderProfile, *, transport: GetTransport | None = None,
                 env: Mapping[str, str] | None = None) -> dict[str, Any]:
    key = profile.resolve_api_key(env)
    try:
        models = fetch_models(profile.base_url, key, transport=transport)
    except ValueError as exc:
        return {"ok": False, "profile": profile.name, "base_url": profile.base_url,
                "message": str(exc), "models": []}
    return {"ok": True, "profile": profile.name, "base_url": profile.base_url,
            "message": f"connected; {len(models)} model(s) available",
            "models": models}


@dataclass(frozen=True)
class ResolvedProvider:
    profile_name: str
    base_url: str
    api_key: str
    model: str
    reasoning_effort: str = ""
    source: str = ""
    protocol: str = "openai"

    def public_dict(self) -> dict[str, Any]:
        return {"profile": self.profile_name, "base_url": self.base_url,
                "model": self.model, "source": self.source,
                "has_key": bool(self.api_key)}


def _env_has_legacy_config(env: Mapping[str, str]) -> bool:
    return any(env.get(name) for name in (
        "LASR_LLM_BASE_URL", "LASR_LLM_API_KEY", "LASR_LLM_MODEL",
        "LASR_PLANNER_MODEL", "LASR_WORKER_MODEL", "LASR_REVIEWER_MODEL"))


def _configured_local_agent(args: Any, env: Mapping[str, str]) -> str:
    return str(getattr(args, "local_agent", None)
               or env.get("LASR_LOCAL_AGENT") or "").strip()


def _local_agent_spec(role: str, agent: str, args: Any,
                       env: Mapping[str, str]) -> ResolvedProvider:
    from .local_agents import resolve_agent_name
    name = resolve_agent_name(agent)
    model = (getattr(args, f"{role}_model", None)
             or getattr(args, "local_agent_model", None)
             or getattr(args, "model", None)
             or env.get("LASR_LOCAL_AGENT_MODEL")
             or f"local:{name}")
    return ResolvedProvider(
        f"local:{name}", f"local://{name}", "", str(model), "",
        "local_agent", protocol="local_cli")


def _profile_spec(profile: ProviderProfile, role: str, args: Any,
                  env: Mapping[str, str], *, source: str) -> ResolvedProvider:
    base_model = getattr(args, "model", None) or env.get("LASR_LLM_MODEL") or ""
    if role == "planner":
        model = (getattr(args, "planner_model", None) or env.get("LASR_PLANNER_MODEL")
                 or base_model or profile.planner_model or profile.model)
    elif role == "reviewer":
        model = (getattr(args, "reviewer_model", None) or env.get("LASR_REVIEWER_MODEL")
                 or getattr(args, "worker_model", None) or env.get("LASR_WORKER_MODEL")
                 or base_model or profile.reviewer_model or profile.worker_model
                 or profile.model)
    else:
        model = (getattr(args, "worker_model", None) or env.get("LASR_WORKER_MODEL")
                 or base_model or profile.worker_model or profile.model)
    base_url = getattr(args, "base_url", None) or profile.base_url
    key = profile.resolve_api_key(env)
    effort = env.get("LASR_LLM_REASONING_EFFORT") or profile.reasoning_effort
    return ResolvedProvider(profile.name, base_url, key, model, effort, source,
                            protocol=profile.protocol)


@dataclass(frozen=True)
class HuntPlan:
    planner: ResolvedProvider
    workers: tuple[ResolvedProvider, ...]
    reviewer: ResolvedProvider | None
    fallback: ResolvedProvider | None
    reviewer_enabled: bool
    source: str = ""


def _routing_has_content(routing: Mapping[str, Any] | None) -> bool:
    if not isinstance(routing, Mapping):
        return False
    if str(routing.get("planner") or "").strip():
        return True
    if str(routing.get("reviewer") or "").strip():
        return True
    if str(routing.get("fallback") or "").strip():
        return True
    workers = routing.get("workers")
    if isinstance(workers, list) and any(str(item).strip() for item in workers):
        return True
    specialists = routing.get("specialists")
    return isinstance(specialists, Mapping) and bool(specialists)


def _active_routing(store: ProviderStore, env: Mapping[str, str]) -> dict[str, Any] | None:
    routing = store.routing()
    if routing is None or not _routing_has_content(routing):
        return None
    profiles = store.profiles()
    connections = store.connections()
    errors = routing_errors(routing, profiles, connections, strict_keys=False, env=env)
    if errors:
        raise ValueError("saved routing is invalid: " + "; ".join(errors))
    return _merge_routing(routing)


def _legacy_spec(role: str, args: Any, env: Mapping[str, str]) -> ResolvedProvider:
    base = getattr(args, "model", None) or env.get("LASR_LLM_MODEL", "")
    if role == "planner":
        model = (getattr(args, "planner_model", None)
                 or env.get("LASR_PLANNER_MODEL") or base)
    elif role == "reviewer":
        model = (getattr(args, "reviewer_model", None)
                 or env.get("LASR_REVIEWER_MODEL")
                 or getattr(args, "worker_model", None)
                 or env.get("LASR_WORKER_MODEL") or base)
    else:
        model = (getattr(args, "worker_model", None)
                 or env.get("LASR_WORKER_MODEL") or base)
    base_url = (getattr(args, "base_url", None)
                or env.get("LASR_LLM_BASE_URL") or "https://api.openai.com/v1")
    return ResolvedProvider("", base_url, env.get("LASR_LLM_API_KEY", ""), model,
                            env.get("LASR_LLM_REASONING_EFFORT", ""), "legacy_env")


def resolve_provider_for_role(role: str, args: Any, *, env: Mapping[str, str] | None = None,
                              store: ProviderStore | None = None) -> ResolvedProvider:
    """Resolve one role: role flag > common flag > legacy env > routing > default > error."""
    env = os.environ if env is None else env
    store = store or ProviderStore()
    local_agent = _configured_local_agent(args, env)
    if local_agent:
        return _local_agent_spec(role, local_agent, args, env)
    role_flag = getattr(args, f"{role}_provider", None)
    common_flag = getattr(args, "provider", None)
    chosen = role_flag or common_flag
    if chosen:
        profile = store.get(chosen)
        if profile is None:
            available = ", ".join(sorted(store.profiles())) or "(none)"
            raise ValueError(
                f"unknown provider profile {chosen!r}; available: {available}. "
                "Run `lasr provider list` or `lasr init`.")
        source = f"{role}_flag" if role_flag else "provider_flag"
        return _profile_spec(profile, role, args, env, source=source)

    if _env_has_legacy_config(env):
        return _legacy_spec(role, args, env)

    routing = _active_routing(store, env)
    if routing is not None:
        if role == "planner":
            target = str(routing.get("planner") or "")
        elif role == "worker":
            workers = routing.get("workers") or [""]
            target = str(workers[0] or "")
        else:
            target = str(routing.get("reviewer") or "")
            if not target:
                workers = routing.get("workers") or [""]
                target = str(workers[0] or "")
        profile = store.get(target)
        if profile is not None:
            return _profile_spec(profile, role, args, env, source="routing")

    profile = store.default_profile()
    if profile is not None:
        return _profile_spec(profile, role, args, env, source="default_profile")

    raise ValueError(
        "no LLM provider configured. Run `lasr init` to create a provider profile, "
        "or set LASR_LLM_BASE_URL / LASR_LLM_API_KEY / LASR_LLM_MODEL.")


def resolve_worker_specs(args: Any, worker_spec: ResolvedProvider, *,
                         env: Mapping[str, str] | None = None,
                         store: ProviderStore | None = None) -> list[ResolvedProvider]:
    """Resolve ordered worker pool entries; keeps explicit flags single."""
    env = os.environ if env is None else env
    store = store or ProviderStore()
    if _configured_local_agent(args, env):
        return [worker_spec]
    if getattr(args, "provider", None) or getattr(args, "worker_provider", None):
        return [worker_spec]
    if _env_has_legacy_config(env):
        return [worker_spec]
    routing = _active_routing(store, env)
    if routing is None:
        return [worker_spec]
    specs: list[ResolvedProvider] = []
    for raw_name in routing.get("workers") or []:
        name = str(raw_name or "")
        profile = store.get(name)
        if profile is None:
            continue
        specs.append(_profile_spec(profile, "worker", args, env, source="routing"))
    return specs or [worker_spec]


def resolve_specialist_specs(args: Any, *, env: Mapping[str, str] | None = None,
                             store: ProviderStore | None = None) -> dict[str, ResolvedProvider]:
    env = os.environ if env is None else env
    store = store or ProviderStore()
    if _configured_local_agent(args, env):
        return {}
    if getattr(args, "provider", None) or getattr(args, "worker_provider", None):
        return {}
    if _env_has_legacy_config(env):
        return {}
    routing = _active_routing(store, env)
    if routing is None:
        return {}
    specs: dict[str, ResolvedProvider] = {}
    specialists = routing.get("specialists")
    if isinstance(specialists, Mapping):
        for specialist_name, raw_name in specialists.items():
            profile = store.get(str(raw_name or ""))
            if profile is None:
                continue
            specs[str(specialist_name).strip()] = _profile_spec(
                profile, "worker", args, env, source="routing")
    return specs


def resolve_reviewer_enabled(args: Any, *, env: Mapping[str, str] | None = None,
                             store: ProviderStore | None = None) -> bool:
    env = os.environ if env is None else env
    store = store or ProviderStore()
    if getattr(args, "no_reviewer", False):
        return False
    if _configured_local_agent(args, env):
        return True
    if getattr(args, "reviewer_provider", None) or getattr(args, "reviewer_model", None):
        return True
    if _env_has_legacy_config(env):
        return True
    routing = _active_routing(store, env)
    if routing is not None:
        return bool(routing.get("reviewer_enabled", True))
    return True


def resolve_hunt_providers(args: Any, *, env: Mapping[str, str] | None = None,
                           store: ProviderStore | None = None) -> tuple[ResolvedProvider, ResolvedProvider]:
    env = os.environ if env is None else env
    store = store or ProviderStore()
    planner = resolve_provider_for_role("planner", args, env=env, store=store)
    worker = resolve_provider_for_role("worker", args, env=env, store=store)
    for role, spec in (("planner", planner), ("worker", worker)):
        if not spec.model:
            raise ValueError(
                f"no model configured for the {role}. Pass --{role}-model or --model, "
                "set LASR_LLM_MODEL, or run `lasr init` to pick a model from /models.")
    return planner, worker


def resolve_reviewer_provider(args: Any, worker_spec: ResolvedProvider, *,
                              env: Mapping[str, str] | None = None,
                              store: ProviderStore | None = None) -> ResolvedProvider:
    """Resolve reviewer: explicit flag, legacy behavior, routing, else follow worker."""
    env = os.environ if env is None else env
    store = store or ProviderStore()
    local_agent = _configured_local_agent(args, env)
    if local_agent:
        return _local_agent_spec("reviewer", local_agent, args, env)
    if getattr(args, "reviewer_provider", None) or getattr(args, "provider", None):
        return resolve_provider_for_role("reviewer", args, env=env, store=store)
    if not _env_has_legacy_config(env):
        routing = _active_routing(store, env)
        if routing is not None:
            reviewer_name = str(routing.get("reviewer") or "").strip()
            if reviewer_name:
                profile = store.get(reviewer_name)
                if profile is not None:
                    base_model = getattr(args, "model", None) or env.get("LASR_LLM_MODEL") or ""
                    model = (getattr(args, "reviewer_model", None)
                             or env.get("LASR_REVIEWER_MODEL")
                             or base_model
                             or profile.reviewer_model or profile.model)
                    base_url = getattr(args, "base_url", None) or profile.base_url
                    return ResolvedProvider(
                        profile.name, base_url, profile.resolve_api_key(env), model,
                        env.get("LASR_LLM_REASONING_EFFORT") or profile.reasoning_effort,
                        "routing")
    model = (getattr(args, "reviewer_model", None) or env.get("LASR_REVIEWER_MODEL")
             or worker_spec.model)
    return ResolvedProvider(worker_spec.profile_name, worker_spec.base_url,
                            worker_spec.api_key, model,
                            worker_spec.reasoning_effort, worker_spec.source,
                            protocol=worker_spec.protocol)


def resolve_fallback_provider(args: Any, *, env: Mapping[str, str] | None = None,
                              store: ProviderStore | None = None) -> ResolvedProvider | None:
    """Resolve optional fallback: flag > env > saved routing > none."""
    env = os.environ if env is None else env
    store = store or ProviderStore()
    if _configured_local_agent(args, env):
        return None
    name = getattr(args, "fallback_provider", None)
    if name:
        profile = store.get(name)
        if profile is None:
            available = ", ".join(sorted(store.profiles())) or "(none)"
            raise ValueError(
                f"unknown fallback provider profile {name!r}; available: {available}.")
        model = (getattr(args, "fallback_model", None)
                 or env.get("LASR_FALLBACK_MODEL") or profile.model)
        if not model:
            raise ValueError(
                f"fallback profile {name!r} has no model; pass --fallback-model.")
        return ResolvedProvider(profile.name, profile.base_url,
                                profile.resolve_api_key(env), model,
                                env.get("LASR_LLM_REASONING_EFFORT")
                                or profile.reasoning_effort, "fallback_profile")
    base_url = (getattr(args, "fallback_base_url", None)
                or env.get("LASR_FALLBACK_BASE_URL"))
    model = (getattr(args, "fallback_model", None)
             or env.get("LASR_FALLBACK_MODEL"))
    if base_url or model:
        if not base_url or not model:
            raise ValueError(
                "fallback requires both a base URL and a model "
                "(--fallback-provider, or LASR_FALLBACK_BASE_URL and LASR_FALLBACK_MODEL).")
        return ResolvedProvider("", base_url, env.get("LASR_FALLBACK_API_KEY", ""),
                                model, env.get("LASR_LLM_REASONING_EFFORT", ""),
                                "fallback_env")
    if _env_has_legacy_config(env):
        return None
    routing = _active_routing(store, env)
    if routing is not None:
        fallback_name = str(routing.get("fallback") or "").strip()
        if fallback_name:
            profile = store.get(fallback_name)
            if profile is not None:
                routed_model = (getattr(args, "fallback_model", None)
                                or env.get("LASR_FALLBACK_MODEL") or profile.model)
                if not routed_model:
                    raise ValueError(
                        f"fallback profile {fallback_name!r} has no model; "
                        "pass --fallback-model.")
                return ResolvedProvider(
                    profile.name, profile.base_url, profile.resolve_api_key(env),
                    routed_model, env.get("LASR_LLM_REASONING_EFFORT")
                    or profile.reasoning_effort, "routing_fallback")
    return None


def resolve_hunt_plan(args: Any, *, env: Mapping[str, str] | None = None,
                      store: ProviderStore | None = None) -> HuntPlan:
    """Resolve the complete hunt provider plan with CLI precedence."""
    env = os.environ if env is None else env
    store = store or ProviderStore()
    planner, worker = resolve_hunt_providers(args, env=env, store=store)
    workers = resolve_worker_specs(args, worker, env=env, store=store)
    for spec in workers:
        if not spec.model:
            raise ValueError(
                "no model configured for the worker. Pass --worker-model or --model, "
                "set LASR_LLM_MODEL, or run `lasr init` to pick a model from /models.")
    enabled = resolve_reviewer_enabled(args, env=env, store=store)
    reviewer = (resolve_reviewer_provider(args, workers[0], env=env, store=store)
                if enabled else None)
    fallback = resolve_fallback_provider(args, env=env, store=store)
    return HuntPlan(planner=planner, workers=tuple(workers), reviewer=reviewer,
                    fallback=fallback, reviewer_enabled=enabled,
                    source=planner.source)
