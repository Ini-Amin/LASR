"""Reusable provider profiles and `lasr init` support.

Profiles live in a JSON file (default ``~/.config/lasr/providers.json``) with
directory mode 700 and file mode 600. A profile stores either the name of an
environment variable holding the API key or the key itself. Public views never
return the key value.
"""
from __future__ import annotations

import json
import os
import stat
import tempfile
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Mapping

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


def _urllib_get(url: str, headers: Mapping[str, str], timeout: float) -> tuple[int, Mapping[str, str], bytes]:
    request = urllib.request.Request(url, headers=dict(headers), method="GET")
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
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

    def public_dict(self) -> dict[str, Any]:
        """Profile view safe to print: never includes the key value."""
        return {
            "name": self.name,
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
        )

    def resolve_api_key(self, env: Mapping[str, str] | None = None) -> str:
        source = os.environ if env is None else env
        if self.api_key_env:
            return source.get(self.api_key_env, "")
        return self.api_key


@dataclass
class ProviderStore:
    path: Path = field(default_factory=config_path)

    def load(self) -> dict[str, Any]:
        if not self.path.exists():
            return {"version": 1, "default": "", "profiles": {}}
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise ValueError(f"provider config {self.path} is unreadable: {exc}") from exc
        if not isinstance(data, dict) or not isinstance(data.get("profiles", {}), dict):
            raise ValueError(f"provider config {self.path} has an invalid shape")
        data.setdefault("version", 1)
        data.setdefault("default", "")
        data.setdefault("profiles", {})
        return data

    def save(self, data: dict[str, Any]) -> None:
        _write_private_json(self.path, data)

    def profiles(self) -> dict[str, ProviderProfile]:
        data = self.load()
        return {name: ProviderProfile.from_storage(name, raw)
                for name, raw in data["profiles"].items() if isinstance(raw, Mapping)}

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
    headers = {"Accept": "application/json"}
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
        raise ValueError(f"{url} returned non-JSON: {raw[:120]!r}") from exc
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

    def public_dict(self) -> dict[str, Any]:
        return {"profile": self.profile_name, "base_url": self.base_url,
                "model": self.model, "source": self.source,
                "has_key": bool(self.api_key)}


def _env_has_legacy_config(env: Mapping[str, str]) -> bool:
    return any(env.get(name) for name in (
        "LASR_LLM_BASE_URL", "LASR_LLM_API_KEY", "LASR_LLM_MODEL",
        "LASR_PLANNER_MODEL", "LASR_WORKER_MODEL", "LASR_REVIEWER_MODEL"))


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
    return ResolvedProvider(profile.name, base_url, key, model, effort, source)


def resolve_provider_for_role(role: str, args: Any, *, env: Mapping[str, str] | None = None,
                              store: ProviderStore | None = None) -> ResolvedProvider:
    """Resolve one role: role flag > common flag > legacy env > default profile > error."""
    env = os.environ if env is None else env
    store = store or ProviderStore()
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

    profile = store.default_profile()
    if profile is not None:
        return _profile_spec(profile, role, args, env, source="default_profile")

    raise ValueError(
        "no LLM provider configured. Run `lasr init` to create a provider profile, "
        "or set LASR_LLM_BASE_URL / LASR_LLM_API_KEY / LASR_LLM_MODEL.")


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
    """Resolve the reviewer role: explicit provider flag, else worker transport + reviewer model."""
    env = os.environ if env is None else env
    store = store or ProviderStore()
    if getattr(args, "reviewer_provider", None) or getattr(args, "provider", None):
        return resolve_provider_for_role("reviewer", args, env=env, store=store)
    model = (getattr(args, "reviewer_model", None) or env.get("LASR_REVIEWER_MODEL")
             or worker_spec.model)
    return ResolvedProvider(worker_spec.profile_name, worker_spec.base_url,
                            worker_spec.api_key, model,
                            worker_spec.reasoning_effort, worker_spec.source)


def resolve_fallback_provider(args: Any, *, env: Mapping[str, str] | None = None,
                              store: ProviderStore | None = None) -> ResolvedProvider | None:
    """Resolve an optional fallback provider: profile flag or LASR_FALLBACK_* env."""
    env = os.environ if env is None else env
    store = store or ProviderStore()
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
    if not base_url and not model:
        return None
    if not base_url or not model:
        raise ValueError(
            "fallback requires both a base URL and a model "
            "(--fallback-provider, or LASR_FALLBACK_BASE_URL and LASR_FALLBACK_MODEL).")
    return ResolvedProvider("", base_url, env.get("LASR_FALLBACK_API_KEY", ""),
                            model, env.get("LASR_LLM_REASONING_EFFORT", ""),
                            "fallback_env")
