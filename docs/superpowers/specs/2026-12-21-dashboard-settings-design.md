# Dashboard Settings design

Date: 2026-12-21
Status: Proposed for approval

## Intent and why

LASR already stores reusable provider profiles in `~/.config/lasr/providers.json`
and routes planner, worker, and reviewer to profiles from the CLI. That is
powerful but awkward for a new operator:

- A profile bundles connection details (base URL, key) with one model. Using
  three models on the same gateway means entering the same URL and key three
  times.
- There is no dashboard way to see provider readiness, import models from
  `/v1/models`, or edit routing. Everything is CLI or JSON.
- All workers in a hunt share one worker profile and model, and specialist
  agents cannot use a different model. One optional fallback exists.
- When no provider is configured, `lasr hunt` stops with
  `no LLM provider configured` and the dashboard offers no next step.

This feature adds a Settings dialog to the existing live dashboard. The goal is
a beginner-friendly setup path for connections, models, routing, and a safe
first run, while keeping the CLI and existing `providers.json` files working.

## Goals

- Let an operator add one connection (base URL, protocol, key source) once and
  reuse it for any number of model profiles.
- Let an operator import model names from `GET /models`, search them, fall
  back to manual entry, and test a connection without re-entering a saved key.
- Expose routing as user configuration: planner model, optional reviewer model,
  worker pool (round-robin across worker slots), specialist overrides, and
  optional fallback model.
- Validate routing and block incomplete profiles with plain-language errors and
  a plain-language summary of what will run.
- Offer a Safe Start checklist with an offline `safety-demo` runner and
  `safety-lab` guidance, including a live-target warning.
- Keep credentials out of the browser: list and detail responses never contain
  a key value; they return only presence and source metadata.
- Preserve existing CLI behavior (`lasr init`, `lasr provider`, `lasr hunt`) and
  read old version 1 `providers.json` files without manual migration.
- Work inside the existing loopback dashboard dialog patterns, with keyboard
  access, focus restoration, mobile layout without horizontal overflow, and no
  external assets.

## Non-goals

- No separate settings application or new page route; Settings is a dialog in
  the existing dashboard.
- No new provider protocol beyond the current OpenAI-compatible protocol.
- No automatic background health polling or permanent circuit-breaker state.
- No starting of the `safety-lab` server from the dashboard in this iteration;
  the dashboard shows the command, URL, and copyable next step.
- No live mutation of an already running hunt. Saved settings apply to the next
  hunt process.
- No chat completion call in "Test connection". Tests use `GET /models` and
  report whether the chosen model is listed.

## Anti-goals

- Requiring one connection entry per model, duplicating URL and key.
- Sending a stored key back to the browser or rendering it in HTML.
- Breaking old `providers.json` files or existing CLI flags.
- Allowing a routing save with a missing model, unknown connection, or obvious
  placeholder key.
- Deleting a connection or model that routing still references without warning
  or a clear blocking error.
- Hiding routing in JSON only or making the UI CLI-first.
- A Settings dialog that traps focus incorrectly, loses the trigger focus, or
  overflows on narrow screens.

## Constraints

- Dashboard server remains Python standard library only and loopback only.
  New write endpoints must use the existing Host and Origin checks.
- Frontend assets are packaged local files registered in `WORKSPACE_ASSETS`;
  the main page CSP is self-only, so no CDN fonts, icons, or scripts.
- Provider files stay directory mode 700 and file mode 600, written atomically
  through `ProviderStore`.
- New tests, design docs, and plans stay on branch `full`; runtime changes under
  `src/` are mirrored to `main` as usual.
- Python 3.11 or later, `ruff`, `mypy`, and the full pytest suite stay clean.
  Dashboard browser tests that use IPv6 loopback run with proxy environment
  variables unset.
- New documentation avoids em dashes.

## Approaches considered

1. Keep one profile as connection plus model, and add UI fields for every model
   inside each existing profile.
   Tradeoff: the smallest backend change, but users still repeat URL and key for
   different models on the same gateway, which is the problem we are solving.
2. Separate reusable Connections, Models (named model profiles), and Routing in
   version 2 of `providers.json`, layered over the existing `profiles` map and
   CLI resolution. Chosen.
   Tradeoff: requires a compatibility layer and runtime support for a worker
   pool plus specialist overrides, but gives a clear mental model and keeps
   existing commands and files readable.
3. Put settings in a new `settings.json` and a separate small web app.
   Tradeoff: cleaner separation, but duplicates provider resolution, credential
   handling, and the CLI compatibility story. Deferred unless Settings outgrows
   a dialog.

## Chosen data model and compatibility

`~/.config/lasr/providers.json` stays the single store, written as version 2.
Version 1 files remain readable and are normalized on the next write by the
dashboard.

```json
{
  "version": 2,
  "default": "fast",
  "connections": {
    "local": {
      "protocol": "openai",
      "base_url": "http://127.0.0.1:11434/v1",
      "api_key": "",
      "api_key_env": "",
      "preset": "ollama",
      "last_check": null
    }
  },
  "profiles": {
    "fast": {
      "connection": "local",
      "model": "llama3",
      "planner_model": "",
      "worker_model": "",
      "reviewer_model": "",
      "reasoning_effort": ""
    }
  },
  "routing": {
    "planner": "fast",
    "reviewer": "",
    "reviewer_enabled": true,
    "workers": ["fast"],
    "specialists": {},
    "fallback": ""
  }
}
```

### Connections

A connection is one reusable endpoint: name, protocol (`openai` only), base URL,
optional stored `api_key`, optional `api_key_env`, optional `preset`, and an
optional `last_check` summary `{ok, checked_at, message}`. A stored key takes
effect only when `api_key_env` is empty, matching existing
`resolve_api_key` behavior. Names are immutable after creation; cloning creates
a new connection and copies the stored key without sending it to the browser.

### Models

The UI calls `profiles` entries "Models" because each entry chooses one model
(from the user's point of view) and a connection. Internally they remain
`profiles` entries so existing CLI commands such as `lasr provider list` and
`lasr hunt --provider NAME` keep working. A model profile has a name, a
`connection` reference, a required `model` string, optional
`reasoning_effort`, and the existing legacy fields `planner_model`,
`worker_model`, and `reviewer_model` (preserved and still honored by the CLI
resolver).

A legacy profile without a `connection` field keeps its inline connection
fields. When read, it can be displayed as an implicit connection. On the first
dashboard save, legacy profiles are grouped by identical connection tuple
(protocol, base URL, stored key, key env, preset); each distinct tuple becomes
one connection, named after the first sorted profile if free, with a numeric
suffix on collision. Model profile names, keys, and per-role model overrides are
preserved. Existing `store.add` and CLI additions may keep writing inline
profiles; everything reads both shapes.

### Routing

Routing is optional for old files. When present it is the saved default for
`lasr hunt` after explicit CLI flags and legacy environment variables:

- `planner`: one model profile name.
- `reviewer`: empty (follow the first worker pool entry's connection and model)
  or a model profile name.
- `reviewer_enabled`: boolean, default `true` for old or missing routing. When
  `false`, a hunt skips the reviewer pass unless an explicit reviewer flag turns
  it back on for that run.
- `workers`: an ordered, non-empty list of model profile names. Worker slots
  use this list round-robin; repeating a name weights it with more slots. If
  there are more worker slots than entries, the list repeats.
- `specialists`: map of specialist name to model profile name. A matching
  specialist intent uses that model instead of its worker slot's pool entry.
- `fallback`: empty or one model profile name, used as the single fallback
  provider for role wrappers.

Validation has a hard layer and an advisory layer:

- Hard checks block dashboard saves and CLI saved-routing resolution:
  `planner` must exist; `workers` must contain at least one profile; every
  referenced profile must exist with a known connection, a base URL starting
  with `http://` or `https://`, and a non-empty model string. Reviewer and
  fallback may be empty; when set they pass the same structural checks.
  Specialist keys must be non-empty names and their targets pass the same
  checks. The UI offers known names from `SpecialistRegistry` and allows a
  custom name.
- Hard key check for dashboard saves only: a non-empty stored `api_key` or a
  resolved `api_key_env` value that matches the placeholder pattern list is
  rejected with a plain message. Placeholder detection uses a short documented
  pattern list (for example `your-api-key`, `changeme`, `replace-me`,
  angle-bracket placeholders, and strings that are only repeated `x`, `*`, or
  dots). Runtime CLI resolution does not apply placeholder heuristics, so an
  old profile with a dummy key still runs and fails naturally only if the
  gateway rejects it.
- Advisory readiness only: no key at all is allowed (common for loopback
  gateways) with a warning. If `api_key_env` is set, the dashboard reports
  whether that variable is present in the dashboard process, never its value;
  a missing or placeholder value marks the profile not ready and gives a probe
  error, but does not block saving because the variable may be exported only in
  the hunt shell.

### CLI and runtime compatibility

Resolution order for one hunt, from highest to lowest:

| Layer | Effect |
| --- | --- |
| Explicit provider flags (`--provider`, `--planner-provider`, `--worker-provider`, `--reviewer-provider`, `--fallback-provider`) | Select a named model profile for the affected role. `--provider` selects planner and worker and makes reviewer follow the worker. A worker or provider flag collapses the worker pool to that one profile for this run. |
| Legacy `LASR_LLM_*` variables | If any of the legacy variables is present, saved routing is bypassed and existing legacy-env behavior applies unchanged. Settings shows a non-secret note naming which variables are active. |
| Saved routing | Used when no provider flag or legacy env applies. |
| Saved `default` profile | Existing fallback when no routing is saved. |

Model override flags (`--model` / `LASR_LLM_MODEL`, `--planner-model`,
`--worker-model`, `--reviewer-model`) change only the model id on top of the
resolved connection; they never change a connection URL or key. Common
`--model` applies to each role's own resolved connection, so a multi-connection
worker pool keeps its connections but requests the overridden model id on each.
`--reviewer-model` applies to the reviewer connection after reviewer resolution.
`--no-reviewer` always disables the reviewer; otherwise an explicit reviewer
flag enables it, and with no reviewer flags `routing.reviewer_enabled` applies.
A reviewer with empty `reviewer` uses the first worker pool entry's connection
and model, then applies any reviewer model override.

Runtime behavior:

- Team mode accepts optional worker pool and specialist provider maps. Existing
  `TeamEngine(planner, worker, ...)` callers keep working; `worker_provider`
  remains the default pool of one. Each worker slot uses its round-robin pool
  provider; a matching specialist override selects that provider for the intent.
  The run records the actual model used on worker events, keeps `worker_model`
  for compatibility, and adds a `worker_models` list when a pool is used.
- Single mode uses the first routing worker entry as its provider, and the
  saved reviewer when enabled, otherwise the current fallback behavior.
- Provider budgets and health are tracked per actual wrapped provider; keys are
  never written to events or summaries. Wrapped providers carry their model
  profile name so summary `provider_health` can map back to configured rows.

## Dashboard API

All endpoints live under the existing loopback server and return JSON. Names in
paths are URL-decoded. Errors use `{"error": "plain message"}`: 400 for
validation, 404 for unknown names, 409 for delete conflicts, and 500 for
unexpected probe failures. No response contains an `api_key` value.

| Method | Path | Purpose |
| --- | --- | --- |
| GET | `/api/settings` | Redacted aggregate: connections, models, routing, default, presets, specialist catalog, validation issues, legacy env note |
| POST | `/api/setup` | Atomic Simple-mode save: validate connection, model, and routing together, then write all three or nothing |
| POST | `/api/connections` | Create connection |
| PUT | `/api/connections/{name}` | Update connection; blank key preserves saved key, explicit `clear_key` removes it |
| DELETE | `/api/connections/{name}` | Delete connection; 409 if a model references it |
| POST | `/api/connections/probe` | Probe draft or saved connection using saved key when input is blank; returns `{ok, message, models}` |
| GET | `/api/connections/{name}/models` | Fetch remote `/models` using the saved connection |
| POST | `/api/connections/{name}/clone` | Clone connection including stored key under a new name |
| POST | `/api/models` | Create model profile |
| PUT | `/api/models/{name}` | Update model profile |
| DELETE | `/api/models/{name}` | Delete model profile; 409 if routing references it |
| POST | `/api/models/{name}/test` | Probe its connection and report whether the model id is listed |
| GET | `/api/routing` | Read routing plus validation and plain-language preview |
| PUT | `/api/routing` | Validate and save routing; rejects incomplete profiles |
| POST | `/api/safety-demo` | Run the offline scripted safety demo in a temporary db/workspace and return a trimmed summary |

`POST /api/setup` is the only multi-resource write. Its body carries the chosen
connection draft, model draft, and Simple-mode reviewer choice; the server
validates everything first and performs one atomic store write. If any part
fails, no connection, model, or routing change is written and validation errors
return to the Simple form. Advanced sections each save one resource through
their own endpoint.

Credential update semantics for `PUT /api/connections/{name}`: omitted or empty
`api_key` keeps the saved stored key; non-empty replaces it; `clear_key: true`
removes it. Setting `api_key_env` switches resolution to the environment
variable. A non-empty draft key sent to `/probe` is used for that single request
only and is not saved. Probe errors keep the existing guiding messages from
`fetch_models` (unreachable, 401/403, 404 with manual entry hint, non-JSON) and
never include the key. Probe requests use the existing 10 second timeout.

`last_check` is updated only when the probe uses exactly the saved connection
values (saved name, no draft base URL or key override), including
`POST /api/models/{name}/test` and `GET /api/connections/{name}/models`.
Probing a draft or new connection returns transient health that the UI keeps in
memory until a real save. This prevents a draft URL or key from mislabeling a
saved connection's health.

`GET /api/settings` includes `health` for connections and models from
`last_check` plus, when a latest session is available, runtime circuit state
from that run's `provider_health`. Routed wrapped providers record their model
profile name and model, so pool and specialist entries map to the matching
model row; a connection badge shows Cooldown when any model on that connection
has an open circuit in that run. This is read-only display and the circuit
itself resets per run. A successful probe updates the badge to healthy; an
error updates it to error and the Test button is the recover action.

## UI and UX

### Entry and layout

Add a gear icon button to the bottom rail (`id="settings-button"`,
`data-focus="nav-settings"`, `aria-haspopup="dialog"`) opening
`<dialog id="settings-dialog">`. The dialog follows existing archive dialog
sizing and visual tokens, with a header (title, close button), a section nav
(Connections, Models, Routing, Safe Start), a scrollable content region, and a
per-editor Save/Cancel action row (the dialog footer holds Save or Discard only
for the active dirty editor). Each Advanced editor commits one resource through
its own API call; opening another editor or closing the dialog while a form is
dirty asks for discard confirmation. On narrow screens the
section nav becomes a single column or compact tab row; no horizontal page
overflow. Clicking the backdrop or pressing Escape while edits are dirty shows
an inline discard confirmation rather than silently losing work. Focus restores
to the control that opened Settings using the existing `data-focus` mechanism.

A small status dot on the gear and a matching line in the dialog header show
whether setup is ready (a usable provider/model and valid routing). Incomplete
setup opens on Safe Start or the first incomplete section.

### Simple and Advanced modes

Simple mode is the default and shows one guided path:

1. Choose a preset or enter a connection (base URL, optional key or env var
   name). Load models, search or pick one, or type it manually. Test connection.
2. Save the connection, model, and routing in one atomic action through
   `POST /api/setup`. This creates a model profile, sets it as the planner, puts
   it in the worker pool, sets it as `default`, and saves the reviewer choice
   (same as workers, or off through `reviewer_enabled: false`).
3. Show the Safe Start checklist and offline demo button.

Advanced mode exposes four sections: Connections, Models, Routing, Safe Start.
Users can create multiple connections, clone a connection, manage models per
connection, edit the worker pool order, add specialist overrides, choose
reviewer and fallback models, and disable the reviewer by default. Mode choice
is a display preference stored in the browser, not in `providers.json`.

### Connections section

Rows show name, base URL, preset/protocol, key status (`Stored`, `Env: NAME`,
`None`), and a health badge (`Untested`, `Healthy`, `Error`, `Cooldown` when the
last run reports an open circuit). Actions: Edit, Test connection, Clone,
Delete. Key input is masked and shows a masked hint when a key is already
saved; the browser only receives `has_stored_key`, `key_source`, `api_key_env`,
and `env_present`. Testing an edited draft with a blank key uses the saved key.
Deleting a referenced connection shows which models use it and blocks until the
user reassigns or deletes them.

### Models section

Create or edit a model by choosing a connection from a select, loading that
connection's models into a searchable picker with manual model name fallback,
optional reasoning effort, and Test model. Import errors are shown inline in
plain language with the manual-entry path still available. Models referenced by
routing show their usage and cannot be deleted until removed from routing.

### Routing section

Show five simple groups with plain labels:

- Planner model (required)
- Reviewer model (optional, default follows workers)
- Worker pool (ordered list; add, remove, reorder entries; explain round-robin)
- Specialist overrides (pick a specialist and optional model; explain fallback
  to the worker pool when unset)
- Fallback model (optional)

Each select lists only existing models, marks incomplete ones with the reason,
and links to fix them. Saving is blocked with inline messages if validation
fails. A plain-language preview reads like: "Planner and 2 workers use 'fast' on
local. Reviewer uses 'deep'. Injection tasks use 'deep'. Fallback is 'backup'."
The same preview is returned by `GET /api/routing`.

### Safe Start section

Checklist:

- Provider ready: at least one connection with valid base URL and no
  placeholder key (no key is allowed with a local-gateway note).
- Model chosen: routing valid, with planner and at least one worker model.
- Connection check recommended: one warning line per unique connection used by
  routing, showing that connection's latest test badge and a Test button. Never
  tested, error, or cooldown states are warnings only, not hard blocks.

Actions under the checklist:

- Run offline safety demo. Calls `POST /api/safety-demo`, disables the button
  while running, and shows status, rounds, calls, facts/notes, and lab request
  count inline. No provider is needed; the demo runs in a temporary db and
  workspace so it does not touch the operator's hunt ledger.
- Try the safety lab. Shows the copyable command
  `lasr safety-lab --port 8766`, the loopback URL `http://127.0.0.1:8766`, and
  a copyable first-hunt command using the saved routing.
- Live-target warning. Clear text that loopback is safe practice, while a real
  target sends HTTP traffic to that host and must be inside the operator's
  authorized scope; save settings before starting a hunt.

## Security and privacy

- Key values exist only in `providers.json` on disk (mode 600), in the
  dashboard server process memory, and in the outbound Authorization header.
- List, detail, routing, settings, and safety-demo responses never include a
  stored or resolved key. Key hints are masked labels, not key substrings.
- Mutating endpoints keep the existing loopback Host and Origin checks; new
  HTTP methods (`PUT`, `DELETE`) apply the same checks.
- Outbound probes only call the user-entered base URL plus `/models`, with a 10
  second timeout. Error messages are truncated and never include headers.
- `last_check` stores only `ok`, timestamp, and a key-free message.

## Testing and verification

- Unit tests for `ProviderStore`: version 1 read and normalize, version 2 read
  and write, connection resolution for profiles, key redaction, clone copies
  key without exposing it, inline profile compatibility, file mode 600 and
  atomic write.
- API tests with temporary config dir and fake `/models` server: CRUD, key
  preserve/clear semantics, probe with draft key and saved key, error mapping,
  delete conflicts, routing validation, aggregate metadata, safety-demo
  response with no key leakage.
- Runtime tests with fake OpenAI-compatible servers: routing resolution
  precedence, worker pool round-robin across slots, specialist overrides
  selecting the mapped model, fallback routing, backward compatibility of
  `TeamEngine(planner, worker)` calls and existing CLI flags.
- Browser tests: gear opens Settings, focus returns on close, Simple setup with
  model search and manual fallback, unsaved guard, Advanced connection clone and
  delete conflict, routing validation and preview, Safe Start demo button,
  responsive layout at desktop/tablet/mobile widths without horizontal
  overflow, keyboard navigation.
- Verification: `ruff`, `mypy`, full pytest with proxy variables unset for
  dashboard tests, Node asset tests, and the existing browser suite.

## What is left to the builder

- Exact internal factoring of `ProviderStore` hydration, routing resolution,
  and `TeamEngine` worker pool plumbing, provided existing callers and tests
  keep working.
- Component structure inside a new `settings.mjs` and `settings.css`, using the
  existing dialog, focus, and CSS token patterns, and registration in
  `WORKSPACE_ASSETS`.
- Exact validation error wording and health badge presentation within the
  behaviors above.
- Migration naming collision details for legacy inline profiles, and whether
  migration runs on read or on first dashboard write, as long as no key or model
  data is lost.
- Test file organization following current dashboard, provider, and browser test
  patterns.
