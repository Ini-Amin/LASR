"""Service layer for the dashboard provider settings API.

The module stays HTTP-free: dashboard handlers translate payloads into these
functions and map ``SettingsError`` to JSON error responses. Public payloads
never include stored or resolved API key values.
"""
from __future__ import annotations

import os
import re
from datetime import datetime, timezone
from typing import Any, Mapping
from urllib.parse import urlsplit

from .providers import (
    PRESETS,
    Connection,
    GetTransport,
    ProviderProfile,
    ProviderStore,
    connection_errors,
    default_routing,
    fetch_models,
    is_placeholder_key,
    model_profile_errors,
    routing_errors,
    routing_preview,
    routing_referenced_profiles,
    routing_warnings,
)

LEGACY_ENV_NAMES = (
    "LASR_LLM_BASE_URL",
    "LASR_LLM_API_KEY",
    "LASR_LLM_MODEL",
    "LASR_PLANNER_MODEL",
    "LASR_WORKER_MODEL",
    "LASR_REVIEWER_MODEL",
)
class SettingsError(Exception):
    """Validation or resource error with an HTTP status code."""

    def __init__(self, message: str, status: int = 400):
        super().__init__(message)
        self.message = message
        self.status = status


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _text(value: Any) -> str:
    return str(value if value is not None else "").strip()


def _state_data(store: ProviderStore) -> dict[str, Any]:
    try:
        return store.normalized()
    except ValueError as exc:
        raise SettingsError(str(exc), 400) from exc


def _state_objects(data: Mapping[str, Any]) -> tuple[dict[str, Connection],
                                                     dict[str, ProviderProfile]]:
    connections: dict[str, Connection] = {}
    raw_connections = data.get("connections", {})
    if isinstance(raw_connections, Mapping):
        for name, raw in raw_connections.items():
            if isinstance(raw, Mapping):
                connections[str(name)] = Connection.from_storage(str(name), raw)
    profiles: dict[str, ProviderProfile] = {}
    raw_profiles = data.get("profiles", {})
    if isinstance(raw_profiles, Mapping):
        for name, raw in raw_profiles.items():
            if not isinstance(raw, Mapping):
                continue
            profile = ProviderProfile.from_storage(str(name), raw)
            connection = connections.get(profile.connection)
            if profile.connection:
                if connection is not None:
                    profile.base_url = connection.base_url
                    profile.protocol = connection.protocol
                    profile.api_key = connection.api_key
                    profile.api_key_env = connection.api_key_env
                    profile.preset = connection.preset
                else:
                    profile.base_url = ""
                    profile.protocol = "openai"
                    profile.api_key = ""
                    profile.api_key_env = ""
                    profile.preset = ""
            profiles[str(name)] = profile
    return connections, profiles


def _copy_routing(raw: Any) -> dict[str, Any]:
    routing = default_routing()
    if isinstance(raw, Mapping):
        for key, value in raw.items():
            routing[key] = value
    workers = routing.get("workers")
    if isinstance(workers, list):
        routing["workers"] = list(workers)
    specialists = routing.get("specialists")
    if isinstance(specialists, Mapping):
        routing["specialists"] = dict(specialists)
    return routing


def _sanitize_routing(raw: Mapping[str, Any]) -> dict[str, Any]:
    routing = default_routing()
    for key, value in raw.items():
        routing[key] = value
    for key in ("planner", "reviewer", "fallback"):
        routing[key] = _text(routing.get(key))
    workers = routing.get("workers")
    if isinstance(workers, list):
        routing["workers"] = [_text(item) for item in workers]
    elif workers is None:
        routing["workers"] = []
    specialists = routing.get("specialists")
    if isinstance(specialists, Mapping):
        routing["specialists"] = {
            _text(name): _text(target)
            for name, target in specialists.items()
        }
    elif specialists is None:
        routing["specialists"] = {}
    if "reviewer_enabled" not in raw:
        routing["reviewer_enabled"] = True
    return routing


def _key_issues(connection: Connection, env: Mapping[str, str]
                ) -> tuple[list[str], list[str]]:
    errors: list[str] = []
    warnings: list[str] = []
    if connection.api_key and is_placeholder_key(connection.api_key):
        errors.append(
            f"Connection '{connection.name}' has a placeholder stored API key. "
            "Replace it or clear it for a local gateway.")
    if connection.api_key_env:
        raw_value = env.get(connection.api_key_env, "")
        value = _text(raw_value)
        if not value:
            warnings.append(
                f"Environment variable {connection.api_key_env} for connection "
                f"'{connection.name}' is not set in this dashboard process. It may "
                "be set only in the hunt shell.")
        elif is_placeholder_key(value):
            errors.append(
                f"Environment variable {connection.api_key_env} for connection "
                f"'{connection.name}' looks like a placeholder value.")
    elif not connection.api_key:
        warnings.append(
            f"Connection '{connection.name}' has no API key. This is fine for a "
            "local gateway.")
    return errors, warnings


def _validate_connection(connection: Connection, env: Mapping[str, str]) -> list[str]:
    errors = list(connection_errors(connection.name, connection))
    if connection.api_key_env and any(c.isspace() for c in connection.api_key_env):
        errors.append(
            f"Connection '{connection.name}': environment variable name cannot "
            "contain spaces.")
    key_errors, _warnings = _key_issues(connection, env)
    for message in key_errors:
        if message not in errors:
            errors.append(message)
    return list(dict.fromkeys(errors))


def _connection_from_payload(name: str, payload: Mapping[str, Any],
                             existing: Connection | None = None) -> Connection:
    def pick(field: str, default: str = "") -> str:
        if field in payload:
            return _text(payload.get(field))
        return _text(getattr(existing, field)) if existing is not None else default

    base_url = pick("base_url")
    protocol = pick("protocol", "openai") or "openai"
    preset = pick("preset")
    api_key_env = pick("api_key_env")
    raw_key = _text(payload.get("api_key")) if "api_key" in payload else ""
    host_changed = (
        existing is not None
        and _url_host(base_url) != _url_host(existing.base_url))
    if payload.get("clear_key") is True:
        api_key = ""
    elif raw_key:
        api_key = raw_key
    elif host_changed:
        # Never carry a saved credential over to a different host.
        api_key = ""
    elif existing is not None:
        api_key = existing.api_key
    else:
        api_key = ""
    if host_changed:
        # Never carry a saved credential or env reference to another host.
        api_key_env = ""
    last_check = existing.last_check if existing is not None else None
    connection = Connection(
        name=name, base_url=base_url, protocol=protocol, api_key=api_key,
        api_key_env=api_key_env, preset=preset, last_check=last_check)
    if existing is not None and (
            connection.base_url != existing.base_url
            or connection.protocol != existing.protocol
            or connection.api_key != existing.api_key
            or connection.api_key_env != existing.api_key_env
            or connection.preset != existing.preset):
        connection.last_check = None
    return connection


def _last_check_health(last_check: Any) -> str:
    if not isinstance(last_check, Mapping):
        return "untested"
    return "healthy" if bool(last_check.get("ok")) else "error"


def _open_runtime(runtime_health: Any,
                  profiles: Mapping[str, ProviderProfile],
                  connections: Mapping[str, Connection]
                  ) -> tuple[set[str], set[str]]:
    open_profiles: set[str] = set()
    open_connections: set[str] = set()
    if not isinstance(runtime_health, Mapping):
        return open_profiles, open_connections

    def is_open(entry: Mapping[str, Any]) -> bool:
        if entry.get("circuit_open") is True:
            return True
        if _text(entry.get("state")).lower() == "open":
            return True
        for key in ("circuit", "breaker"):
            nested = entry.get(key)
            if isinstance(nested, Mapping) and \
                    _text(nested.get("state")).lower() == "open":
                return True
        return False

    for key, entry in runtime_health.items():
        if not isinstance(entry, Mapping) or not is_open(entry):
            continue
        profile_name = _text(entry.get("profile"))
        if not profile_name and str(key) in profiles:
            profile_name = str(key)
        if not profile_name:
            model_id = _text(entry.get("model"))
            matches = [name for name, profile in profiles.items()
                       if profile.model == model_id] if model_id else []
            if len(matches) == 1:
                profile_name = matches[0]
        if profile_name and profile_name in profiles:
            open_profiles.add(profile_name)
            connection_name = profiles[profile_name].connection
            if connection_name:
                open_connections.add(connection_name)
        connection_hint = _text(entry.get("connection"))
        if connection_hint and connection_hint in connections:
            open_connections.add(connection_hint)
    return open_profiles, open_connections


def _routing_usage(routing: Mapping[str, Any]) -> dict[str, list[str]]:
    usage: dict[str, list[str]] = {}

    def add(target: Any, label: str) -> None:
        name = _text(target)
        if not name:
            return
        labels = usage.setdefault(name, [])
        if label not in labels:
            labels.append(label)

    add(routing.get("planner"), "planner")
    workers = routing.get("workers")
    if isinstance(workers, list):
        for worker in workers:
            add(worker, "worker")
    add(routing.get("reviewer"), "reviewer")
    add(routing.get("fallback"), "fallback")
    specialists = routing.get("specialists")
    if isinstance(specialists, Mapping):
        for specialist_name, target in specialists.items():
            add(target, f"specialist:{_text(specialist_name)}")
    return usage


def _connection_row(name: str, connection: Connection,
                    profiles: Mapping[str, ProviderProfile],
                    env: Mapping[str, str], open_connections: set[str]) -> dict[str, Any]:
    row = connection.public_dict(env)
    row["models_using"] = sorted(
        model_name for model_name, profile in profiles.items()
        if profile.connection == name)
    if name in open_connections:
        row["health"] = "cooldown"
    else:
        row["health"] = _last_check_health(connection.last_check)
    key_errors, warnings = _key_issues(connection, env)
    errors = list(dict.fromkeys(
        list(connection_errors(name, connection)) + key_errors))
    row["errors"] = errors
    row["warnings"] = list(dict.fromkeys(warnings))
    return row


def _model_issues(name: str, profile: ProviderProfile,
                  connections: Mapping[str, Connection],
                  env: Mapping[str, str]) -> tuple[list[str], list[str]]:
    errors = list(model_profile_errors(name, profile, connections))
    warnings: list[str] = []
    connection = connections.get(profile.connection)
    if connection is not None:
        key_errors, key_warnings = _key_issues(connection, env)
        for message in key_errors:
            if message not in errors:
                errors.append(message)
        warnings.extend(key_warnings)
    return list(dict.fromkeys(errors)), list(dict.fromkeys(warnings))


def _model_row(name: str, profile: ProviderProfile,
               connections: Mapping[str, Connection],
               usage: Mapping[str, list[str]], env: Mapping[str, str],
               open_profiles: set[str]) -> dict[str, Any]:
    row = profile.public_dict()
    row["usage"] = list(usage.get(name, []))
    errors, warnings = _model_issues(name, profile, connections, env)
    row["errors"] = errors
    row["warnings"] = warnings
    connection = connections.get(profile.connection)
    if name in open_profiles:
        row["health"] = "cooldown"
    elif connection is not None:
        row["health"] = _last_check_health(connection.last_check)
    else:
        row["health"] = "untested"
    return row


def _profile_from_fields(name: str, fields: Mapping[str, Any],
                         connections: Mapping[str, Connection]) -> ProviderProfile:
    connection_name = _text(fields.get("connection"))
    connection = connections.get(connection_name)
    return ProviderProfile(
        name=name,
        base_url=connection.base_url if connection is not None else "",
        protocol=connection.protocol if connection is not None else "openai",
        model=_text(fields.get("model")),
        planner_model=_text(fields.get("planner_model")),
        worker_model=_text(fields.get("worker_model")),
        reviewer_model=_text(fields.get("reviewer_model")),
        api_key_env=connection.api_key_env if connection is not None else "",
        api_key=connection.api_key if connection is not None else "",
        reasoning_effort=_text(fields.get("reasoning_effort")),
        preset=connection.preset if connection is not None else "",
        connection=connection_name,
    )


def _missing_env_warnings(routing: Mapping[str, Any],
                          profiles: Mapping[str, ProviderProfile],
                          connections: Mapping[str, Connection],
                          env: Mapping[str, str]) -> list[str]:
    warnings: list[str] = []
    seen: set[str] = set()
    for profile_name in routing_referenced_profiles(routing):
        profile = profiles.get(profile_name)
        if profile is None:
            continue
        connection = connections.get(profile.connection)
        if connection is None or connection.name in seen:
            continue
        seen.add(connection.name)
        if connection.api_key_env and not _text(env.get(connection.api_key_env, "")):
            warnings.append(
                f"Environment variable {connection.api_key_env} for connection "
                f"'{connection.name}' is not set in this dashboard process.")
    return warnings


def _default_specialist_catalog() -> list[dict[str, Any]]:
    try:
        from .skills import SpecialistRegistry
        return list(SpecialistRegistry.load().catalog())
    except Exception:
        return []


def redacted_settings(store: ProviderStore, *,
                      env: Mapping[str, str] | None = None,
                      runtime_health: Mapping[str, Any] | None = None,
                      specialist_catalog: list[dict[str, Any]] | None = None,
                      legacy_env_names: list[str] | None = None) -> dict[str, Any]:
    source = os.environ if env is None else env
    data = _state_data(store)
    connections, profiles = _state_objects(data)
    routing = _copy_routing(data.get("routing"))
    usage = _routing_usage(routing)
    open_profiles, open_connections = _open_runtime(
        runtime_health, profiles, connections)

    connection_rows = [
        _connection_row(name, connections[name], profiles, source, open_connections)
        for name in sorted(connections)
    ]
    model_rows = [
        _model_row(name, profiles[name], connections, usage, source, open_profiles)
        for name in sorted(profiles)
    ]

    errors = routing_errors(routing, profiles, connections,
                            strict_keys=True, env=source)
    warnings = routing_warnings(routing, profiles, connections, env=source)
    missing_env = _missing_env_warnings(routing, profiles, connections, source)
    ready = not errors and not missing_env
    if ready:
        status_message = "Ready. These settings will be used for the next hunt."
    elif errors:
        status_message = "Setup is incomplete: " + errors[0]
    elif missing_env:
        status_message = "Setup needs attention: " + missing_env[0]
    else:
        status_message = "Setup is incomplete."

    if legacy_env_names is None:
        active_legacy = [name for name in LEGACY_ENV_NAMES
                         if _text(source.get(name))]
    else:
        active_legacy = [_text(name) for name in legacy_env_names if _text(name)]
    legacy_message = ""
    if active_legacy:
        names = ", ".join(active_legacy)
        legacy_message = (
            f"Legacy environment variables {names} are set and override saved "
            "routing for CLI hunts.")
    legacy_env = {
        "active": bool(active_legacy),
        "variables": active_legacy,
        "message": legacy_message,
    }

    catalog = (list(specialist_catalog) if specialist_catalog is not None
               else _default_specialist_catalog())
    return {
        "connections": connection_rows,
        "models": model_rows,
        "routing": routing,
        "default": _text(data.get("default")),
        "presets": {name: dict(values) for name, values in PRESETS.items()},
        "specialists": catalog,
        "validation": {
            "errors": errors,
            "warnings": warnings,
            "missing_env": missing_env,
        },
        "routing_preview": routing_preview(routing, profiles, connections),
        "legacy_env": legacy_env,
        "ready": ready,
        "status_message": status_message,
    }


def create_connection(store: ProviderStore, payload: Mapping[str, Any], *,
                      env: Mapping[str, str] | None = None) -> dict[str, Any]:
    source = os.environ if env is None else env
    data = _state_data(store)
    name = _text(payload.get("name"))
    connection = _connection_from_payload(name, payload)
    errors = _validate_connection(connection, source)
    if errors:
        raise SettingsError(" ".join(errors), 400)
    if name in data["connections"]:
        raise SettingsError(f"Connection '{name}' already exists.", 409)
    data["connections"][name] = connection.to_storage()
    store.save(data)
    connections, profiles = _state_objects(data)
    row = _connection_row(name, connections[name], profiles, source, set())
    return {"ok": True, "connection": row}


def update_connection(store: ProviderStore, name: str, payload: Mapping[str, Any],
                      *, env: Mapping[str, str] | None = None) -> dict[str, Any]:
    source = os.environ if env is None else env
    data = _state_data(store)
    connections, profiles = _state_objects(data)
    if name not in connections:
        raise SettingsError(f"Connection '{name}' was not found.", 404)
    payload_name = _text(payload.get("name"))
    if payload_name and payload_name != name:
        raise SettingsError(
            "Connection names cannot be changed. Clone the connection instead.",
            400)
    connection = _connection_from_payload(name, payload, existing=connections[name])
    errors = _validate_connection(connection, source)
    if errors:
        raise SettingsError(" ".join(errors), 400)
    data["connections"][name] = connection.to_storage()
    store.save(data)
    connections_after, profiles_after = _state_objects(data)
    row = _connection_row(name, connections_after[name], profiles_after, source, set())
    return {"ok": True, "connection": row}


def _unique_copy_name(base: str, existing: Mapping[str, Any]) -> str:
    candidate = f"{base}_copy"
    if candidate not in existing:
        return candidate
    suffix = 2
    while f"{base}_copy_{suffix}" in existing:
        suffix += 1
    return f"{base}_copy_{suffix}"


def clone_connection(store: ProviderStore, name: str,
                     payload: Mapping[str, Any] | None = None, *,
                     env: Mapping[str, str] | None = None) -> dict[str, Any]:
    source = os.environ if env is None else env
    data = _state_data(store)
    connections, profiles = _state_objects(data)
    if name not in connections:
        raise SettingsError(f"Connection '{name}' was not found.", 404)
    body = payload or {}
    new_name = _text(body.get("name") or body.get("new_name"))
    if not new_name:
        new_name = _unique_copy_name(name, data["connections"])
    if new_name in data["connections"]:
        raise SettingsError(f"Connection '{new_name}' already exists.", 409)
    original = connections[name]
    cloned = Connection(
        name=new_name, base_url=original.base_url, protocol=original.protocol,
        api_key=original.api_key, api_key_env=original.api_key_env,
        preset=original.preset, last_check=None)
    errors = _validate_connection(cloned, source)
    if errors:
        raise SettingsError(" ".join(errors), 400)
    data["connections"][new_name] = cloned.to_storage()
    store.save(data)
    connections_after, profiles_after = _state_objects(data)
    row = _connection_row(new_name, connections_after[new_name],
                          profiles_after, source, set())
    return {"ok": True, "connection": row}


def delete_connection(store: ProviderStore, name: str) -> dict[str, Any]:
    data = _state_data(store)
    connections, profiles = _state_objects(data)
    if name not in connections:
        raise SettingsError(f"Connection '{name}' was not found.", 404)
    using = sorted(profile_name for profile_name, profile in profiles.items()
                   if profile.connection == name)
    if using:
        raise SettingsError(
            f"Cannot delete connection '{name}': models using it: "
            f"{', '.join(using)}. Reassign or delete those models first.", 409)
    del data["connections"][name]
    store.save(data)
    return {"ok": True, "deleted": name}


def _probe_values(base_url: str, api_key: str, *,
                  transport: GetTransport | None) -> dict[str, Any]:
    try:
        models = fetch_models(base_url, api_key, timeout=10.0,
                              transport=transport)
    except ValueError as exc:
        return {"ok": False, "message": str(exc), "models": []}
    return {
        "ok": True,
        "message": f"connected; {len(models)} model(s) available",
        "models": models,
    }


def _resolve_probe_key(connection: Connection, env: Mapping[str, str]
                       ) -> tuple[str, str | None]:
    if connection.api_key_env:
        value = _text(env.get(connection.api_key_env, ""))
        if not value:
            return "", (f"Environment variable {connection.api_key_env} is not "
                        "set in this dashboard process.")
        if is_placeholder_key(value):
            return "", (f"Environment variable {connection.api_key_env} looks "
                        "like a placeholder value.")
        return value, None
    if connection.api_key and is_placeholder_key(connection.api_key):
        return "", ("The API key looks like a placeholder. Enter the real key "
                    "or clear it for a local gateway.")
    return connection.api_key, None


def _url_host(url: str) -> str:
    try:
        return (urlsplit(url).hostname or "").strip().lower().rstrip(".")
    except ValueError:
        return ""


def probe_connection(store: ProviderStore, payload: Mapping[str, Any], *,
                     env: Mapping[str, str] | None = None,
                     transport: GetTransport | None = None) -> dict[str, Any]:
    source = os.environ if env is None else env
    data = _state_data(store)
    connections, _profiles = _state_objects(data)
    name = _text(payload.get("name"))
    saved = connections.get(name) if name else None

    def pick(field: str, default: str = "") -> str:
        if field in payload:
            return _text(payload.get(field))
        return _text(getattr(saved, field)) if saved is not None else default

    base_url = pick("base_url")
    protocol = pick("protocol", "openai") or "openai"
    preset = pick("preset")
    api_key_env = pick("api_key_env")
    raw_key = _text(payload.get("api_key")) if "api_key" in payload else ""
    key_override = bool(raw_key) or payload.get("clear_key") is True
    if key_override:
        # An explicit key override must not silently resolve an env secret.
        api_key_env = ""
    inherited_saved_key = False
    if payload.get("clear_key") is True:
        stored_key = ""
    elif raw_key:
        stored_key = raw_key
    elif saved is not None:
        stored_key = saved.api_key
        inherited_saved_key = bool(saved.api_key)
    else:
        stored_key = ""
    inherited_saved_env = (
        saved is not None and bool(saved.api_key_env)
        and api_key_env == saved.api_key_env
        and not key_override
    )
    draft = Connection(name=name or "draft", base_url=base_url, protocol=protocol,
                       api_key=stored_key, api_key_env=api_key_env,
                       preset=preset, last_check=None)
    structural = connection_errors(draft.name, draft)
    if structural:
        return {"ok": False, "message": " ".join(structural), "models": [],
                "last_check_updated": False}
    if (saved is not None
            and (inherited_saved_key or inherited_saved_env)
            and _url_host(draft.base_url) != _url_host(saved.base_url)):
        return {
            "ok": False,
            "message": (
                "Cannot reuse saved credentials when probing a different host. "
                "Enter an API key explicitly or save the connection first."),
            "models": [],
            "last_check_updated": False,
        }
    if draft.api_key_env and not inherited_saved_env and not key_override:
        owners = [conn for conn in connections.values()
                  if conn.api_key_env == draft.api_key_env]
        if not owners or all(
                _url_host(owner.base_url) != _url_host(draft.base_url)
                for owner in owners):
            # Arbitrary process environment variables are not probe credentials.
            return {
                "ok": False,
                "message": (
                    f"Environment variable {draft.api_key_env} is not registered "
                    "for this host. Save the connection first or enter an API "
                    "key explicitly."),
                "models": [],
                "last_check_updated": False,
            }
    api_key, key_error = _resolve_probe_key(draft, source)
    if key_error is not None:
        result: dict[str, Any] = {"ok": False, "message": key_error,
                                  "models": []}
    else:
        result = _probe_values(draft.base_url, api_key, transport=transport)

    saved_only = (
        saved is not None
        and not key_override
        and draft.base_url == saved.base_url
        and draft.protocol == saved.protocol
        and draft.api_key_env == saved.api_key_env
        and draft.preset == saved.preset
    )
    if saved_only and name in data["connections"]:
        data["connections"][name]["last_check"] = {
            "ok": bool(result["ok"]),
            "checked_at": _utc_now(),
            "message": result["message"],
        }
        store.save(data)
    return {
        "ok": bool(result["ok"]),
        "message": result["message"],
        "models": result["models"],
        "last_check_updated": bool(saved_only),
    }


def connection_models(store: ProviderStore, name: str, *,
                      env: Mapping[str, str] | None = None,
                      transport: GetTransport | None = None) -> dict[str, Any]:
    source = os.environ if env is None else env
    data = _state_data(store)
    connections, _profiles = _state_objects(data)
    if name not in connections:
        raise SettingsError(f"Connection '{name}' was not found.", 404)
    connection = connections[name]
    structural = connection_errors(name, connection)
    if structural:
        result: dict[str, Any] = {"ok": False, "message": " ".join(structural),
                                  "models": []}
    else:
        api_key, key_error = _resolve_probe_key(connection, source)
        if key_error is not None:
            result = {"ok": False, "message": key_error, "models": []}
        else:
            result = _probe_values(connection.base_url, api_key,
                                   transport=transport)
    data["connections"][name]["last_check"] = {
        "ok": bool(result["ok"]),
        "checked_at": _utc_now(),
        "message": result["message"],
    }
    store.save(data)
    return {
        "ok": bool(result["ok"]),
        "message": result["message"],
        "models": result["models"],
        "last_check_updated": True,
    }


def _model_fields(payload: Mapping[str, Any], existing: Mapping[str, Any] | None,
                  *, connection_name: str | None = None) -> dict[str, str]:
    def pick(field: str) -> str:
        if field in payload:
            return _text(payload.get(field))
        if existing is not None:
            return _text(existing.get(field))
        return ""

    return {
        "connection": (connection_name if connection_name is not None
                       else pick("connection")),
        "model": pick("model"),
        "planner_model": pick("planner_model"),
        "worker_model": pick("worker_model"),
        "reviewer_model": pick("reviewer_model"),
        "reasoning_effort": pick("reasoning_effort"),
    }


def _validate_model_fields(name: str, fields: Mapping[str, Any],
                           connections: Mapping[str, Connection],
                           env: Mapping[str, str]) -> list[str]:
    errors: list[str] = []
    if not name or any(c.isspace() for c in name):
        errors.append("Model name must be non-empty without spaces.")
    connection_name = _text(fields.get("connection"))
    if not connection_name:
        errors.append(f"Model '{name}': choose a connection.")
    elif connection_name not in connections:
        errors.append(
            f"Model '{name}': connection '{connection_name}' does not exist.")
    profile = _profile_from_fields(name, fields, connections)
    for message in model_profile_errors(name, profile, connections):
        if message not in errors:
            errors.append(message)
    connection = connections.get(connection_name)
    if connection is not None:
        key_errors, _warnings = _key_issues(connection, env)
        for message in key_errors:
            if message not in errors:
                errors.append(message)
    return list(dict.fromkeys(errors))


def create_model(store: ProviderStore, payload: Mapping[str, Any], *,
                 env: Mapping[str, str] | None = None) -> dict[str, Any]:
    source = os.environ if env is None else env
    data = _state_data(store)
    connections, _profiles = _state_objects(data)
    name = _text(payload.get("name"))
    fields = _model_fields(payload, None)
    errors = _validate_model_fields(name, fields, connections, source)
    if errors:
        raise SettingsError(" ".join(errors), 400)
    if name in data["profiles"]:
        raise SettingsError(f"Model '{name}' already exists.", 409)
    data["profiles"][name] = fields
    if not _text(data.get("default")):
        data["default"] = name
    store.save(data)
    connections_after, profiles_after = _state_objects(data)
    routing = _copy_routing(data.get("routing"))
    row = _model_row(name, profiles_after[name], connections_after,
                     _routing_usage(routing), source, set())
    return {"ok": True, "model": row}


def update_model(store: ProviderStore, name: str, payload: Mapping[str, Any], *,
                 env: Mapping[str, str] | None = None) -> dict[str, Any]:
    source = os.environ if env is None else env
    data = _state_data(store)
    connections, profiles = _state_objects(data)
    if name not in profiles:
        raise SettingsError(f"Model '{name}' was not found.", 404)
    payload_name = _text(payload.get("name"))
    if payload_name and payload_name != name:
        raise SettingsError(
            "Model names cannot be changed. Create a new model instead.", 400)
    existing = data["profiles"].get(name)
    fields = _model_fields(payload, existing if isinstance(existing, Mapping) else None)
    errors = _validate_model_fields(name, fields, connections, source)
    if errors:
        raise SettingsError(" ".join(errors), 400)
    data["profiles"][name] = fields
    store.save(data)
    connections_after, profiles_after = _state_objects(data)
    routing = _copy_routing(data.get("routing"))
    row = _model_row(name, profiles_after[name], connections_after,
                     _routing_usage(routing), source, set())
    return {"ok": True, "model": row}


def delete_model(store: ProviderStore, name: str) -> dict[str, Any]:
    data = _state_data(store)
    connections, profiles = _state_objects(data)
    if name not in profiles:
        raise SettingsError(f"Model '{name}' was not found.", 404)
    routing = _copy_routing(data.get("routing"))
    roles = _routing_usage(routing).get(name, [])
    if roles:
        raise SettingsError(
            f"Cannot delete model '{name}': routing uses it as "
            f"{', '.join(roles)}. Remove it from routing first.", 409)
    del data["profiles"][name]
    if _text(data.get("default")) == name:
        remaining = sorted(data["profiles"])
        data["default"] = remaining[0] if remaining else ""
    store.save(data)
    return {"ok": True, "deleted": name}


def test_model(store: ProviderStore, name: str, *,
               env: Mapping[str, str] | None = None,
               transport: GetTransport | None = None) -> dict[str, Any]:
    source = os.environ if env is None else env
    data = _state_data(store)
    connections, profiles = _state_objects(data)
    if name not in profiles:
        raise SettingsError(f"Model '{name}' was not found.", 404)
    profile = profiles[name]
    connection = connections.get(profile.connection)
    if connection is None:
        result: dict[str, Any] = {
            "ok": False,
            "message": (f"Model '{name}': connection '{profile.connection}' "
                        "does not exist."),
            "models": [],
        }
    else:
        structural = connection_errors(connection.name, connection)
        if structural:
            result = {"ok": False, "message": " ".join(structural),
                      "models": []}
        else:
            api_key, key_error = _resolve_probe_key(connection, source)
            if key_error is not None:
                result = {"ok": False, "message": key_error, "models": []}
            else:
                result = _probe_values(connection.base_url, api_key,
                                       transport=transport)
        previous = data["connections"].get(connection.name, {})
        if isinstance(previous, Mapping):
            data["connections"][connection.name] = {
                **previous,
                "last_check": {
                    "ok": bool(result["ok"]),
                    "checked_at": _utc_now(),
                    "message": result["message"],
                },
            }
        store.save(data)
    if not result["ok"]:
        return {"ok": False, "listed": False, "message": result["message"]}
    listed = profile.model in result["models"]
    if listed:
        message = f"Connected. Model '{profile.model}' is listed by the gateway."
    else:
        message = (
            f"Connected, but model '{profile.model}' is not in the gateway's "
            "model list. You can still use it manually if the gateway accepts it.")
    return {"ok": True, "listed": listed, "message": message}


def get_routing(store: ProviderStore, *,
                env: Mapping[str, str] | None = None) -> dict[str, Any]:
    source = os.environ if env is None else env
    data = _state_data(store)
    connections, profiles = _state_objects(data)
    routing = _copy_routing(data.get("routing"))
    errors = routing_errors(routing, profiles, connections,
                            strict_keys=True, env=source)
    warnings = routing_warnings(routing, profiles, connections, env=source)
    missing_env = _missing_env_warnings(routing, profiles, connections, source)
    return {
        "routing": routing,
        "errors": errors,
        "warnings": warnings,
        "missing_env": missing_env,
        "preview": routing_preview(routing, profiles, connections),
    }


def save_routing(store: ProviderStore, payload: Mapping[str, Any], *,
                 env: Mapping[str, str] | None = None) -> dict[str, Any]:
    source = os.environ if env is None else env
    data = _state_data(store)
    if not isinstance(payload, Mapping):
        raise SettingsError("Routing must be an object.", 400)
    if "routing" in payload and isinstance(payload.get("routing"), Mapping):
        payload = payload["routing"]
    routing = _sanitize_routing(payload)
    connections, profiles = _state_objects(data)
    errors = routing_errors(routing, profiles, connections,
                            strict_keys=True, env=source)
    if errors:
        raise SettingsError(" ".join(errors), 400)
    data["routing"] = routing
    if not _text(data.get("default")) or data["default"] not in data["profiles"]:
        data["default"] = _text(routing.get("planner"))
    store.save(data)
    warnings = routing_warnings(routing, profiles, connections, env=source)
    missing_env = _missing_env_warnings(routing, profiles, connections, source)
    return {
        "ok": True,
        "routing": routing,
        "errors": [],
        "warnings": warnings,
        "missing_env": missing_env,
        "preview": routing_preview(routing, profiles, connections),
    }


def _suggest_connection_name(payload: Mapping[str, Any]) -> str:
    preset = _text(payload.get("preset")).lower()
    if preset:
        return preset
    base_url = _text(payload.get("base_url"))
    host = ""
    try:
        host = urlsplit(base_url).hostname or ""
    except ValueError:
        host = ""
    candidate = re.sub(r"\s+", "-", host or "connection")
    return candidate or "connection"


def _suggest_model_name(payload: Mapping[str, Any]) -> str:
    model = _text(payload.get("model")) or "default"
    return re.sub(r"\s+", "-", model) or "default"


def atomic_setup(store: ProviderStore, connection_draft: Mapping[str, Any],
                 model_draft: Mapping[str, Any], reviewer_enabled: Any, *,
                 env: Mapping[str, str] | None = None) -> dict[str, Any]:
    source = os.environ if env is None else env
    if not isinstance(connection_draft, Mapping) or not isinstance(model_draft, Mapping):
        raise SettingsError("Setup requires connection and model objects.", 400)
    if not isinstance(reviewer_enabled, bool):
        if reviewer_enabled in (None, ""):
            reviewer_enabled = True
        else:
            raise SettingsError("Reviewer choice must be true or false.", 400)
    data = _state_data(store)
    connections_before, profiles_before = _state_objects(data)

    raw_connection_name = _text(connection_draft.get("name"))
    connection_name = (raw_connection_name or
                       _suggest_connection_name(connection_draft))
    existing_connection = connections_before.get(connection_name)
    connection = _connection_from_payload(
        connection_name, connection_draft, existing=existing_connection)

    model_payload = dict(model_draft)
    raw_model_name = _text(model_payload.get("name"))
    model_name = raw_model_name or _suggest_model_name(model_payload)
    existing_model = data["profiles"].get(model_name)
    existing_fields = existing_model if isinstance(existing_model, Mapping) else None
    fields = _model_fields(model_payload, existing_fields,
                           connection_name=connection_name)

    connections_after = dict(connections_before)
    connections_after[connection_name] = connection
    profiles_after = dict(profiles_before)
    profiles_after[model_name] = _profile_from_fields(
        model_name, fields, connections_after)

    routing = {
        "planner": model_name,
        "reviewer": "",
        "reviewer_enabled": reviewer_enabled,
        "workers": [model_name],
        "specialists": {},
        "fallback": "",
    }
    errors: list[str] = []
    for message in _validate_connection(connection, source):
        if message not in errors:
            errors.append(message)
    for message in _validate_model_fields(model_name, fields,
                                          connections_after, source):
        if message not in errors:
            errors.append(message)
    for message in routing_errors(routing, profiles_after, connections_after,
                                  strict_keys=True, env=source):
        if message not in errors:
            errors.append(message)
    if errors:
        raise SettingsError(" ".join(errors), 400)

    data["connections"][connection_name] = connection.to_storage()
    data["profiles"][model_name] = fields
    data["routing"] = routing
    data["default"] = model_name
    store.save(data)

    usage = _routing_usage(routing)
    connection_row = _connection_row(
        connection_name, connection, profiles_after, source, set())
    model_row = _model_row(
        model_name, profiles_after[model_name], connections_after,
        usage, source, set())
    return {
        "ok": True,
        "connection": connection_row,
        "model": model_row,
        "routing": routing,
        "preview": routing_preview(routing, profiles_after, connections_after),
        "warnings": routing_warnings(routing, profiles_after,
                                     connections_after, env=source),
    }
