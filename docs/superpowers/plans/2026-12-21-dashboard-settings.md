# Dashboard Settings implementation plan

Date: 2026-12-21
Spec: `docs/superpowers/specs/2026-12-21-dashboard-settings-design.md`

Work on branch `full`. Runtime code lives under `src/lasr`; tests and docs stay
on `full`. Preserve untracked `Fix.md` and
`docs/superpowers/plans/2026-12-20-runtime-hardening-p8.md`. Commit messages
must not name external reference repositories. Run Python dashboard tests with
proxy variables unset. No em dashes in new documentation.

## Task 1: Provider store version 2 model and migration

Files:
- `src/lasr/providers.py`
- `tests/test_provider_store_v2.py`

Interfaces:
- `Connection` dataclass with `name`, `protocol="openai"`, `base_url`,
  `api_key=""`, `api_key_env=""`, `preset=""`, `last_check: dict | None = None`.
  Methods `resolve_api_key(env)`, `public_dict(env)` (no key value; includes
  `has_stored_key`, `key_source`, `env_present`, `key_status`, `last_check`),
  `to_storage()`, `from_storage(name, data)`.
- Add `connection: str = ""` to `ProviderProfile`. `from_storage` keeps inline
  fields and optional `connection`. `public_dict` adds `connection`.
- `ProviderStore.connections() -> dict[str, Connection]` returns explicit
  connections only. `ProviderStore.normalized() -> dict` returns version 2 data:
  inline profiles grouped by tuple `(protocol, base_url, api_key, api_key_env,
  preset)`; each tuple gets one connection named after the first sorted profile
  name, with `_2`, `_3` suffix on collision with existing names; profile entries
  keep only `connection`, `model`, `planner_model`, `worker_model`,
  `reviewer_model`, `reasoning_effort`; `routing` defaults added.
- `ProviderStore.profiles()` and `get()` resolve referenced connections so CLI
  callers still receive effective `base_url`, `api_key`, `api_key_env`,
  `preset`, `protocol`. Unknown connection leaves `base_url` empty.
- `default_routing()` returns `{"planner": "", "reviewer": "",
  "reviewer_enabled": True, "workers": [], "specialists": {}, "fallback": ""}`.
- `ProviderStore.routing() -> dict | None` returns saved routing or None.
- `ProviderStore.save(data)` keeps atomic private write behavior. Dashboard
  writes call `store.save(store.normalized())` after edits.
- `is_placeholder_key(value: str) -> bool` matches, case-insensitively:
  contains `your-api-key`, `changeme`, `replace-me`, `replace_me`, `todo`,
  `example-key`, wrapped in `<...>`, starts with `sk-xxx`, or consists only of
  repeated `x`, `*`, `-`, or `.` characters.
- `connection_errors(name, data)`, `model_errors(name, data, connections)`,
  `routing_errors(routing, models, strict_keys=False, env=None)` returning
  list of plain-language error strings. Structural checks always require
  `http://` or `https://` base URL, `protocol == "openai"`, known connection,
  non-empty model, existing planner/workers/reviewer/fallback/specialist
  targets. `strict_keys=True` adds placeholder rejection for stored key and
  resolved env key.
- `routing_warnings(routing, connections, models, env)` returns advisory
  strings for no key and missing or placeholder env values.
- `routing_preview(routing, models, connections)` returns the plain summary
  sentence from the spec.

Steps:
1. Write failing tests for: v1 inline read still resolves profile fields; v2
   read/write round trip; normalize groups identical inline tuples and suffixes
   collisions without losing keys or per-role model overrides; `public_dict`
   never contains `api_key`; inline `store.add` remains readable; placeholder
   detection table; connection/model/routing validation errors and preview.
2. Run `pytest tests/test_provider_store_v2.py -q` and confirm failure.
3. Implement dataclasses and store methods. Keep existing signatures and
   `validate()` behavior of `add` and `set_default` unchanged.
4. Add `resolve_api_key` key precedence: non-empty `api_key_env` resolves only
   from env; stored key used only when env var name is empty.
5. Run `pytest tests/test_provider_store_v2.py tests/test_providers.py -q`,
   then `ruff check src/lasr/providers.py tests/test_provider_store_v2.py` and
   `mypy src/lasr/providers.py`.
6. Commit: `feat: add provider store v2 connections and routing`.

## Task 2: Routing resolution and CLI precedence

Files:
- `src/lasr/providers.py`
- `src/lasr/cli.py`
- `tests/test_routing_resolution.py`

Interfaces:
- `HuntPlan` frozen dataclass: `planner: ResolvedProvider`, `workers:
  tuple[ResolvedProvider, ...]`, `reviewer: ResolvedProvider | None`,
  `fallback: ResolvedProvider | None`, `reviewer_enabled: bool`, `source: str`.
- `resolve_hunt_plan(args, *, env=None, store=None) -> HuntPlan`.
- `resolve_hunt_providers(args, env=None, store=None)` stays and returns
  `(plan.planner, plan.workers[0])`.
- `resolve_provider_for_role` gains saved routing fallback between legacy env
  and default profile for planner and worker (worker uses first routing worker).
- `resolve_reviewer_provider` keeps current signature and behavior for legacy
  and explicit paths; add routing aware resolution inside `resolve_hunt_plan`
  and export `resolve_plan_reviewer(args, plan_workers, env, store)` if needed.
- `resolve_fallback_provider` uses saved routing fallback when no fallback flag
  or fallback env is set and legacy env is not active.

Rules to implement exactly:
1. Per role, explicit provider flags win; `--provider` selects planner and all
   workers and makes reviewer follow first worker.
2. Any active `LASR_LLM_*` legacy variable bypasses saved routing for roles
   without a provider flag. Legacy behavior stays byte-for-byte compatible.
3. Saved routing resolves planner, worker list, reviewer, fallback. Saved
   routing is structurally validated first; invalid routing raises
   `ValueError` with joined errors.
4. `args.provider` or `args.worker_provider` collapses `workers` to one entry.
5. Model override flags change only model ids: common `--model` applies to each
   pool entry's own connection; `--planner-model` to planner; `--worker-model`
   to worker pool entries; `--reviewer-model` to reviewer.
6. Reviewer enabled: `args.no_reviewer` forces false; explicit reviewer flags
   (`reviewer_provider`, `reviewer_model`) force true; otherwise
   `routing.reviewer_enabled`. Empty routing reviewer follows the first worker
   pool entry, then applies reviewer model override.
7. Fallback: flag > fallback env > saved routing fallback.
8. Saved `default` profile remains final fallback when no routing is present.
9. Runtime resolution does not apply placeholder key checks.

Steps:
1. Write failing tests using `ProviderStore(tmp_path / ...)` and `SimpleNamespace`
   args for every precedence row, reviewer off/on, empty reviewer follow first
   worker, pool order with repeated entries, model overrides across two
   connections, fallback from routing, legacy env bypass, and placeholder key
   accepted at runtime.
2. Run `pytest tests/test_routing_resolution.py -q` and confirm failure.
3. Implement `HuntPlan` and resolution helpers in `providers.py`.
4. Update `cli.py` hunt path to use `resolve_hunt_plan` for both single and team
   mode. In team mode pass worker list and specialist map to `TeamEngine` (Task
   4 consumes these). Set `reviewer_enabled=plan.reviewer_enabled`.
5. Keep `_cmd_provider`, `init`, and `quickstart` output compatible. No new CLI
   flags required.
6. Run targeted tests plus existing `tests/test_providers.py`, `ruff`, `mypy`.
7. Commit: `feat: resolve saved routing with CLI precedence`.

## Task 3: Provider labeling and health metadata

Files:
- `src/lasr/llm.py`
- `src/lasr/reliability.py`
- `src/lasr/providers.py`
- `src/lasr/cli.py`
- `tests/test_routing_resolution.py`

Changes:
- Add optional `profile_name: str = ""` constructor parameter to
  `OpenAICompatibleProvider`; store as attribute. `_provider_from_spec` passes
  `spec.profile_name`.
- `provider_health` includes `"profile": getattr(current, "profile_name", "")`
  at every depth and preserves existing keys.
- `UsageTrackingProvider` and wrappers already delegate unknown attributes; add
  explicit `profile_name` property only if needed.

Steps:
1. Add test building provider from spec and asserting `provider.profile_name`
   and `provider_health(provider)["profile"]`.
2. Implement, run tests and lint, commit:
   `feat: expose provider profile names in health metadata`.

## Task 4: Worker pool and specialist provider dispatch

Files:
- `src/lasr/team.py`
- `src/lasr/cli.py`
- `tests/test_worker_pool_runtime.py`

Interfaces:
- `TeamEngine.__init__` accepts `worker_providers: list[Any] | None = None` and
  `specialist_providers: dict[str, Any] | None = None`. Existing
  `TeamEngine(planner, worker, ...)` calls keep working when both are omitted.
- `RunSummary` adds `worker_models: list[str] = field(default_factory=list)` and
  includes it in `to_dict()`.
- `TeamEngine._provider_health()` returns existing role keys plus one entry per
  unique worker/specialist profile keyed by profile name when present, falling
  back to `worker:{index}`. Entries come from actual wrapped providers.
- `hunt.started` records `worker_models`; `hunt.intent_claimed` or worker LLM
  events record actual chosen model.

Implementation rules:
1. Wrap each pool provider once with `_wrap_provider(provider, "worker")`.
   `self.worker` remains pool[0] for compatibility; add `self.worker_pool`.
2. Wrap each specialist provider (reuse pool wrapper when the same provider
   object or profile name is mapped; otherwise wrap it).
3. Worker slot `slot` selects `worker_pool[slot % len(worker_pool)]`.
4. In `_run_intent`, after specialist resolution, if
   `specialist_providers` has `specialist.name`, use that wrapped provider for
   the intent's model context, `_chat`, and settlement lookup.
5. Tokenizer assignment applies to all pool and specialist providers.
6. `summary.worker_models` lists the model of each pool entry; `worker_model`
   stays first entry model. `_role_stats["worker"]` starts from first entry and
   `_chat` updates chosen model stats as today.
7. `--provider` or `--worker-provider` already collapses pool in Task 2. CLI
   builds one wrapped provider per unique `ResolvedProvider` and one wrapped
   specialist provider per specialist routing entry.

Steps:
1. Write failing tests with two fake OpenAI servers and scripted intents:
   worker count 2 yields slot 0 calls server A and slot 1 calls server B
   round-robin; repeating a profile weights slots; specialist `injection`
   mapped to server B causes an injection intent to hit B even when slot would
   use A; `provider_health` contains profile keys and `worker_models` lists both
   models; backward compatible two-argument engine test still passes.
2. Run tests and confirm failure.
3. Implement changes, update CLI wiring.
4. Run new tests, `tests/test_providers.py`, `tests/test_team.py` (if present),
   full targeted team tests, `ruff`, `mypy`.
5. Commit: `feat: dispatch worker pool and specialist providers`.

## Task 5: Settings service layer

Files:
- `src/lasr/provider_settings.py`
- `tests/test_provider_settings.py`

Create a pure-ish service used by dashboard handlers (no HTTP code here).

Constants and helpers:
- `SettingsError(Exception)` with `status` int (`400`, `404`, `409`).
- `redacted_settings(store, *, env=None, runtime_health=None,
  specialist_catalog=None, legacy_env_names=None) -> dict` matching the
  aggregate shape:
  - `connections`: redacted public rows with `models_using`, `health`.
  - `models`: fields plus `connection`, `base_url`, `usage` list of routing
    roles, `errors`, `warnings`, `health`.
  - `routing`, `default`, `presets`, `specialists`, `validation`,
    `routing_preview`, `legacy_env`, `ready`, `status_message`.
- Health states: `untested`, `healthy`, `error`, `cooldown`. `last_check` maps
  to healthy/error. Runtime circuit state from `provider_health` maps profile
  to model row; open circuit maps connection to cooldown. Open detection reads
  `provider_health[role]["state"] == "open"` or `circuit.state == "open"` if
  present, plus `circuit_open` boolean.
- Mutations: `create_connection`, `update_connection`, `delete_connection`,
  `clone_connection`, `probe_connection`, `connection_models`,
  `create_model`, `update_model`, `delete_model`, `test_model`, `get_routing`,
  `save_routing`, `atomic_setup`.
- Probe uses `fetch_models` and updates `last_check` only when the probe used
  saved values exactly (`saved_only=True`). Never return keys.
- `save_connection_draft` update semantics: omitted or empty `api_key` keeps
  stored key; non-empty replaces; `clear_key: true` removes; `api_key_env`
  always assigned from payload when key present.
- Deleting connection reports `models using it: ...` in 409 message. Deleting
  model reports routing roles in 409 message. Both are immutable names.
- `atomic_setup(store, connection_draft, model_draft, reviewer_enabled)`:
  validates new connection, new model, and resulting routing with strict keys;
  performs exactly one `store.save`.

Steps:
1. Write failing unit tests with fake `/models` transport injected through
   optional `transport` parameter on probe helpers: CRUD, key preserve/clear,
   clone copies stored key server-side, delete conflicts, validation strict key
   check, env readiness warning, last_check update rules, runtime cooldown
   mapping, atomic setup no-write on failure.
2. Implement service. Keep `settings_payload` JSON-serializable.
3. Run `pytest tests/test_provider_settings.py -q`, `ruff`, `mypy`.
4. Commit: `feat: add provider settings service`.

## Task 6: Dashboard Settings API and safety endpoint

Files:
- `src/lasr/dashboard.py`
- `tests/test_settings_api.py`

Changes:
- `DashboardServer.__init__` accepts optional `providers_path: str | Path | None
  = None`. Store it; tests pass `tmp_path / "providers.json"`. Use
  `ProviderStore(self.providers_path)` or default `ProviderStore()`.
- Handler supports `PUT` and `DELETE` with the same Host/Origin checks as GET
  and POST. URL-decode path segments with `urllib.parse.unquote`.
- Add endpoints from the spec table:
  - `GET /api/settings`
  - `POST /api/setup`
  - `POST /api/connections`
  - `PUT /api/connections/{name}`
  - `DELETE /api/connections/{name}`
  - `POST /api/connections/probe`
  - `GET /api/connections/{name}/models`
  - `POST /api/connections/{name}/clone`
  - `POST /api/models`
  - `PUT /api/models/{name}`
  - `DELETE /api/models/{name}`
  - `POST /api/models/{name}/test`
  - `GET /api/routing`
  - `PUT /api/routing`
  - `POST /api/safety-demo`
- Map `SettingsError` to status and `{"error": message}`. Probe failures return
  200 with `ok: false`. Unexpected exceptions map to 500 `{"error":
  "unexpected server error"}` without key leakage.
- `GET /api/settings` reads latest run `provider_health` from the event store
  (last `hunt.summary` payload) and passes it into the service.
- `POST /api/safety-demo` calls `run_safety_demo` with paths inside
  `tempfile.TemporaryDirectory()`, trims result to `ok`, `status`, `rounds`,
  `llm_calls`, `tool_calls`, `blackboard`, `lab_requests`, `offline`,
  `elapsed_seconds`, and never includes config or keys.

Steps:
1. Write failing API tests using a fake `/models` HTTP server, temporary
   `providers_path`, and urllib requests with Origin header where required:
   settings aggregate, connection CRUD + key preservation + clear + clone,
   probe draft vs saved key, last_check update only for saved values, model CRUD
   + test listed/not listed, routing GET/PUT validation and preview, setup
   atomic failure writes nothing, safety-demo returns offline summary with no
   key, PUT/DELETE origin enforcement, URL-encoded names, status codes.
2. Implement route parsing and handlers.
3. Run `pytest tests/test_settings_api.py tests/test_dashboard_workspace.py -q`
   with proxy variables unset:
   `env -u HTTP_PROXY -u HTTPS_PROXY -u ALL_PROXY -u http_proxy -u https_proxy
   -u all_proxy pytest tests/test_settings_api.py tests/test_dashboard_workspace.py -q`
4. Run `ruff` and `mypy`, commit:
   `feat: expose dashboard settings API`.

## Task 7: Settings UI assets and dialog integration

Files:
- `src/lasr/dashboard_assets/settings.mjs`
- `src/lasr/dashboard_assets/settings.css`
- `src/lasr/dashboard_assets/workspace.mjs`
- `src/lasr/dashboard_assets/index.html`
- `src/lasr/dashboard.py` (`WORKSPACE_ASSETS`)
- `tests/dashboard_settings.test.mjs`
- `tests/test_dashboard_workspace.py` (asset registration assertion)

HTML:
- Add `<link rel="stylesheet" href="/assets/settings.css" />`.
- Add gear rail button `id="settings-button"`, class `rail-button`,
  `data-focus="nav-settings"`, `aria-label="Provider settings"`,
  `aria-haspopup="dialog"`, with status dot span
  `id="settings-status-dot"`. Put it in `.rail-bottom` before help.
- Add `<dialog id="settings-dialog" aria-labelledby="settings-title">` with
  header, mode switch, section nav, content region, footer status region, and
  close button using `data-focus="settings-close"` and `data-close`.

`settings.mjs` exports:
- Helpers testable under Node: `modelSearch(models, query)`,
  `maskedKeyHint(connection)`, `isDirty(state, initial)`, `readyChecklist(settings)`,
  `routingSummary(routing)` only as fallback display, `safeStartItems(settings)`.
- `createSettings({ dialog, trigger, dot, fetchImpl, storage, keyValueStore })`
  returns `{open, close, refresh, destroy}`.
- Simple mode default: guided preset/base URL/key/env, Load models, searchable
  model picker with manual entry fallback, Test connection, reviewer choice
  (same as workers / off), Save setup (`POST /api/setup`), Safe Start checklist
  and offline demo. Failed save shows inline errors and preserves form.
- Advanced mode: tab nav Connections, Models, Routing, Safe Start.
  - Connections: rows with name, base URL, preset/protocol, key status, health
    badge; Edit, Test, Clone, Delete. Editor masks key, blank preserves saved
    key with hint, clear key checkbox, probe draft without saving, inline
    confirm for delete conflict references.
  - Models: connection select, Load models searchable picker, manual model
    entry fallback, reasoning effort, Test model, usage labels, delete disabled
    or blocked with usage.
  - Routing: planner select, reviewer select + enabled toggle, ordered worker
    pool with add/remove/move up/down and round-robin hint, specialist overrides
    from catalog plus custom specialist, fallback select, preview sentence,
    inline validation errors and links to incomplete models.
  - Safe Start: provider/model checks, per-connection test warnings, offline
    demo button disabled while running with inline summary, copyable
    `lasr safety-lab --port 8766`, `http://127.0.0.1:8766`, saved first-hunt
    command, live-target scope warning.
- Unsaved guard: opening another tab, switching mode, closing via Escape or
  close button with dirty editor shows inline discard confirmation (Keep editing
  / Discard changes). Backdrop click respects guard. Never silently lose edits.
- Focus: trigger opens dialog, close restores trigger through existing
  `data-focus` restoration mechanism or explicit trigger.focus() fallback.
  Tabs use buttons with aria-selected, content tabindex -1, labels on all
  inputs. Mode preference saved in browser localStorage under `lasr.settings`.
- Status dot updates from `GET /api/settings` readiness; dialog header line
  shows ready or first incomplete section; incomplete setup opens first
  incomplete section or Safe Start.
- All fetches use relative `/api/...` with JSON body; handle non-JSON and error
  payloads with plain text. Never render a key value.

`settings.css`:
- Use existing tokens, dialog sizing, section rail, cards, health badges
  (green healthy, amber untested/cooldown, red error), responsive single-column
  tabs under 760px, no horizontal overflow, visible focus outlines, reduced
  motion respect.

`workspace.mjs`:
- Import `createSettings`, initialize with DOM nodes, wire click on
  `#settings-button`, refresh status on load and after session load if useful.
- Ensure existing global Escape handling does not double-close dialog.

Steps:
1. Write Node helper tests first and confirm failure:
   `node --test tests/dashboard_settings.test.mjs`.
2. Implement settings.mjs and CSS, register assets, wire HTML/workspace.
3. Add asset assertions to `tests/test_dashboard_workspace.py`.
4. Run `node --test tests/dashboard_*.test.mjs`, dashboard workspace tests,
   `ruff`, `mypy`.
5. Commit: `feat: add dashboard settings dialog`.

## Task 8: Browser tests and manual verification

Files:
- `tests/dashboard_browser.py` or new `tests/dashboard_browser_settings.py`
- `README.md` (provider settings and safe start note if needed)

Steps:
1. Add Playwright checks using a temporary providers path and fake models HTTP
   server:
   - gear opens Settings, close returns focus to gear
   - Simple setup: preset/base URL, Load models, search picker, manual fallback
     visible, test connection, save setup creates v2 store and shows ready
   - unsaved guard shows discard confirmation when switching tabs or closing
   - Advanced: create/clone connection, delete conflict message, routing
     validation error and preview text, specialist override add
   - Safe Start offline demo button completes and shows summary
   - responsive widths 320, 390, 768, 1024, 1440: content scrollWidth <=
     clientWidth, tabs visible, dialog usable
   - keyboard Tab/Enter/Escape path and labels
2. Run browser test with proxy unset and installed Chromium:
   `env -u HTTP_PROXY -u HTTPS_PROXY -u ALL_PROXY -u http_proxy -u https_proxy
   -u all_proxy PYTHONPATH=src python tests/dashboard_browser.py` (and settings
   suite if separate).
3. Run full verification:
   - `ruff check src tests`
   - `mypy src/lasr`
   - `env -u HTTP_PROXY -u HTTPS_PROXY -u ALL_PROXY -u http_proxy -u https_proxy
     -u all_proxy pytest -q`
   - `node --test tests/dashboard_*.test.mjs`
4. Commit browser tests/docs on `full`: `test: cover dashboard settings flow`.
5. Mirror `src/` changes to `main` (same files, keep tests/docs off `main`),
   commit on `main` with runtime message, push both branches. Preserve
   untracked `Fix.md` and P8 plan.
6. Manual try: point Settings at an available local provider (Ollama on
   `http://127.0.0.1:11434/v1` if reachable or working gateway), import a
   model, save Simple setup, test connection, run offline demo, then run a
   bounded loopback smoke hunt against the safety lab if a model is reachable.
   Record results in final response.
