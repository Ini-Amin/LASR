/** Provider settings dialog: reusable connections, models, routing and Safe Start. */

const PREF_KEY = "lasr.settings";
const TABS = ["connections", "models", "routing", "safe"];
const TAB_LABELS = {
  connections: "Connections",
  models: "Models",
  routing: "Routing",
  safe: "Safe Start",
};
const REASONING_OPTIONS = [
  ["", "Default (gateway decides)"],
  ["low", "Low"],
  ["medium", "Medium"],
  ["high", "High"],
];
const HEALTH_LABELS = {
  healthy: "Healthy",
  untested: "Untested",
  cooldown: "Cooldown",
  error: "Error",
};

export function modelSearch(models, query) {
  const ids = (Array.isArray(models) ? models : [])
    .map((item) =>
      typeof item === "string"
        ? item
        : item && typeof item === "object"
          ? String(item.id || item.name || "")
          : "",
    )
    .filter(Boolean);
  const tokens = String(query || "")
    .toLowerCase()
    .split(/\s+/)
    .filter(Boolean);
  if (!tokens.length) return ids;
  return ids.filter((id) => {
    const lower = id.toLowerCase();
    return tokens.every((token) => lower.includes(token));
  });
}

export function maskedKeyHint(connection) {
  const hasStored = Boolean(connection?.has_stored_key);
  const env = String(connection?.api_key_env || "").trim();
  if (hasStored && env) {
    return `Key is saved. Leave blank to keep it. Environment variable ${env} is also set and takes priority.`;
  }
  if (hasStored) {
    return "Key is saved. Leave blank to keep it; type a new value to replace it.";
  }
  if (env) {
    return `Key comes from environment variable ${env}.`;
  }
  return "No API key saved. Leave blank for a local gateway.";
}

function canonical(value) {
  if (Array.isArray(value)) return value.map(canonical);
  if (value && typeof value === "object") {
    const out = {};
    for (const key of Object.keys(value).sort()) {
      if (key.startsWith("_") || value[key] === undefined) continue;
      out[key] = canonical(value[key]);
    }
    return out;
  }
  return value === undefined ? null : value;
}

export function isDirty(current, initial) {
  return (
    JSON.stringify(canonical(current ?? {})) !==
    JSON.stringify(canonical(initial ?? {}))
  );
}

export function readyChecklist(settings) {
  const value = settings || {};
  const connections = Array.isArray(value.connections)
    ? value.connections
    : [];
  const models = Array.isArray(value.models) ? value.models : [];
  const routing = value.routing || {};
  const workers = Array.isArray(routing.workers)
    ? routing.workers.filter(Boolean)
    : [];
  const errors = Array.isArray(value.validation?.errors)
    ? value.validation.errors
    : [];
  const missing = Array.isArray(value.validation?.missing_env)
    ? value.validation.missing_env
    : [];
  const connectionErrors = connections.flatMap(
    (row) => row?.errors || [],
  );
  const modelErrors = models.flatMap((row) => row?.errors || []);

  const connectionsOk =
    connections.length > 0 && connectionErrors.length === 0;
  const modelsOk = models.length > 0 && modelErrors.length === 0;
  const routingOk =
    Boolean(routing.planner) && workers.length > 0 && errors.length === 0;
  const environmentOk = connections.length > 0 && missing.length === 0;
  const readyOk = value.ready === true;

  return [
    {
      key: "connections",
      label: "Save a provider connection",
      ok: connectionsOk,
      detail: connectionsOk
        ? `${connections.length} connection${connections.length === 1 ? "" : "s"} saved.`
        : connectionErrors[0] ||
          "Add a provider URL and optional API key in Connections.",
    },
    {
      key: "models",
      label: "Add at least one model",
      ok: modelsOk,
      detail: modelsOk
        ? `${models.length} model${models.length === 1 ? "" : "s"} ready.`
        : modelErrors[0] || "Import or type a model id in Models.",
    },
    {
      key: "routing",
      label: "Assign a planner and worker pool",
      ok: routingOk,
      detail: routingOk
        ? "Planner and worker pool are assigned."
        : errors[0] || "Choose a planner and at least one worker slot.",
    },
    {
      key: "environment",
      label: "Provide required API key environment variables",
      ok: environmentOk,
      detail: environmentOk
        ? "All referenced environment variables are available."
        : missing[0],
    },
    {
      key: "ready",
      label: "Ready for the next hunt",
      ok: readyOk,
      detail: readyOk
        ? value.status_message || "Settings are ready."
        : value.status_message || "Complete the checklist to start a hunt.",
    },
  ];
}

function routingModelNames(routing) {
  const names = [];
  const add = (value) => {
    const name = String(value || "").trim();
    if (name && !names.includes(name)) names.push(name);
  };
  add(routing?.planner);
  const workers = Array.isArray(routing?.workers) ? routing.workers : [];
  workers.forEach(add);
  if (routing?.reviewer_enabled !== false) {
    if (String(routing?.reviewer || "").trim()) add(routing.reviewer);
    else if (workers.length) add(workers[0]);
  }
  add(routing?.fallback);
  const specialists =
    routing?.specialists && typeof routing.specialists === "object"
      ? routing.specialists
      : {};
  Object.values(specialists).forEach(add);
  return names;
}

export function safeStartItems(settings) {
  const value = settings || {};
  const connections = Array.isArray(value.connections)
    ? value.connections
    : [];
  const models = Array.isArray(value.models) ? value.models : [];
  const modelToConnection = new Map(
    models.map((row) => [row?.name, row?.connection]),
  );
  const referencedNames = routingModelNames(value.routing);
  const names = [];
  for (const modelName of referencedNames) {
    const connectionName = modelToConnection.get(modelName);
    if (connectionName && !names.includes(connectionName)) {
      names.push(connectionName);
    }
  }
  return names.map((name) => {
    const connection = connections.find((row) => row?.name === name);
    if (!connection) {
      return {
        name,
        health: "error",
        ok: false,
        warning: `Connection '${name}' is not saved.`,
        detail: "Missing connection",
      };
    }
    const health = connection.health || "untested";
    const warnings = [];
    if (Array.isArray(connection.errors)) {
      warnings.push(...connection.errors);
    }
    if (
      connection.api_key_env &&
      connection.env_present !== true
    ) {
      warnings.push(
        `Environment variable ${connection.api_key_env} is not set in this dashboard process.`,
      );
    }
    if (health === "error") {
      const message = connection.last_check?.message;
      warnings.push(
        message ? `Connection test failed: ${message}` : "Connection test failed.",
      );
    } else if (health === "cooldown") {
      warnings.push(
        "Runtime circuit is open after recent failures. Test the connection to recover.",
      );
    } else if (health === "untested") {
      warnings.push("Connection has not been tested yet. Use Test to check it.");
    }
    const warning = warnings.join(" ");
    return {
      name,
      health,
      ok: warning === "" && health === "healthy",
      warning,
      detail:
        connection.last_check?.message ||
        warning ||
        "Connection looks healthy.",
    };
  });
}

export function routingSummary(routing) {
  if (
    !routing ||
    (!routing.planner &&
      !routing.reviewer &&
      !(Array.isArray(routing.workers) && routing.workers.length))
  ) {
    return "No routing saved yet.";
  }
  const parts = [];
  parts.push(`Planner: ${routing.planner || "not set"}`);
  const workers = Array.isArray(routing.workers) ? routing.workers : [];
  parts.push(`Workers: ${workers.length ? workers.join(", ") : "none"}`);
  if (routing.reviewer_enabled === false) {
    parts.push("Reviewer: off");
  } else if (routing.reviewer) {
    parts.push(`Reviewer: ${routing.reviewer}`);
  } else {
    parts.push("Reviewer: follows first worker");
  }
  const specialists =
    routing.specialists && typeof routing.specialists === "object"
      ? Object.keys(routing.specialists).sort()
      : [];
  if (specialists.length) {
    parts.push(`Specialists: ${specialists.join(", ")}`);
  }
  if (routing.fallback) {
    parts.push(`Fallback: ${routing.fallback}`);
  }
  return parts.join(" · ");
}

export function createSettings({
  dialog,
  trigger,
  dot,
  fetchImpl,
  storage,
  keyValueStore,
} = {}) {
  if (!dialog) throw new Error("settings dialog is required");
  const fetchFn =
    fetchImpl ||
    ((url, options) => globalThis.fetch(url, options));
  const prefStore = keyValueStore || storage || safeStorage();
  const controller = new AbortController();
  const { signal } = controller;

  const nav = dialog.querySelector("#settings-nav");
  const content = dialog.querySelector("#settings-content");
  const modeBox = dialog.querySelector("#settings-mode");
  const statusLine = dialog.querySelector("#settings-status-line");
  const footStatus = dialog.querySelector("#settings-foot-status");
  const confirmBox = dialog.querySelector("#settings-confirm");

  let prefs = readPrefs();
  let mode = prefs.mode === "advanced" ? "advanced" : "simple";
  let tab = "connections";
  let settings = null;
  let loading = true;
  let loadError = "";
  let notice = "";
  let pending = null;

  let simpleInitialized = false;
  let simpleDraft = emptySimpleDraft();
  let simpleBaseline = cloneSimple(simpleDraft);
  let simpleModels = [];
  let simpleModelQuery = "";
  let simpleProbe = null;
  let simpleError = "";
  let simpleBusy = "";

  let connEditor = null;
  let connRowMessages = {};
  let connRowBusy = {};

  let modelEditor = null;
  let modelRowMessages = {};

  let routingDraft = null;
  let routingBaseline = null;
  let routingErrors = [];
  let routingSaving = false;

  let safety = {
    running: false,
    result: null,
    error: "",
    testing: {},
    testMessages: {},
  };

  function safeStorage() {
    try {
      return globalThis.localStorage;
    } catch {
      return null;
    }
  }

  function readPrefs() {
    try {
      const raw = prefStore?.getItem(PREF_KEY);
      const parsed = raw ? JSON.parse(raw) : {};
      return parsed && typeof parsed === "object" ? parsed : {};
    } catch {
      return {};
    }
  }

  function savePrefs() {
    try {
      prefStore?.setItem(PREF_KEY, JSON.stringify({ ...prefs, mode }));
    } catch {
      /* storage can be unavailable */
    }
  }

  function emptySimpleDraft() {
    return {
      connection_name: "",
      preset: "",
      base_url: "",
      api_key: "",
      api_key_env: "",
      clear_key: false,
      model_name: "",
      model: "",
      reasoning_effort: "",
      reviewer_enabled: true,
    };
  }

  function cloneSimple(value) {
    return { ...value };
  }

  function cloneRouting(value) {
    const source = value && typeof value === "object" ? value : {};
    const specialists =
      source.specialists && typeof source.specialists === "object"
        ? Object.fromEntries(
            Object.entries(source.specialists).map(([key, target]) => [
              String(key),
              String(target ?? ""),
            ]),
          )
        : {};
    return {
      planner: String(source.planner ?? ""),
      reviewer: String(source.reviewer ?? ""),
      reviewer_enabled: source.reviewer_enabled !== false,
      workers: Array.isArray(source.workers)
        ? source.workers.map((item) => String(item))
        : [],
      specialists,
      fallback: String(source.fallback ?? ""),
    };
  }

  function clone(value) {
    return value === undefined ? undefined : JSON.parse(JSON.stringify(value));
  }

  async function api(path, { method = "GET", body } = {}) {
    const options = {
      method,
      headers: { Accept: "application/json" },
    };
    if (body !== undefined) {
      options.headers["Content-Type"] = "application/json";
      options.body = JSON.stringify(body);
    }
    let response;
    try {
      response = await fetchFn(path, options);
    } catch (err) {
      throw new Error(
        `Cannot reach the dashboard: ${err?.message || "network error"}`,
      );
    }
    let text = "";
    try {
      text = await response.text();
    } catch {
      text = "";
    }
    let data = {};
    if (text) {
      try {
        data = JSON.parse(text);
      } catch {
        data = { error: text };
      }
    }
    if (!response.ok) {
      const message =
        (data && (data.error || data.message)) ||
        `Request failed (HTTP ${response.status})`;
      throw new Error(String(message));
    }
    return data;
  }

  function segment(name) {
    return encodeURIComponent(String(name));
  }

  function derivedName(value) {
    return String(value || "")
      .trim()
      .replace(/\s+/g, "-");
  }

  function syncSimpleProbeFromSettings() {
    // kept for clarity: probe results are transient and cleared on reseed
  }

  function seedSimple() {
    const connections = Array.isArray(settings?.connections)
      ? settings.connections
      : [];
    const models = Array.isArray(settings?.models) ? settings.models : [];
    const routing = settings?.routing || {};
    const presets = settings?.presets || {};
    const plannerModel =
      models.find((row) => row.name === routing.planner) || models[0];
    const connection =
      connections.find((row) => row.name === plannerModel?.connection) ||
      connections[0];
    if (connection) {
      simpleDraft = {
        connection_name: connection.name || "",
        preset: connection.preset || "",
        base_url: connection.base_url || "",
        api_key: "",
        api_key_env: connection.api_key_env || "",
        clear_key: false,
        model_name: plannerModel?.name || "",
        model: plannerModel?.model || "",
        reasoning_effort: plannerModel?.reasoning_effort || "",
        reviewer_enabled: routing.reviewer_enabled !== false,
      };
    } else {
      const presetName = presets.ollama
        ? "ollama"
        : Object.keys(presets)[0] || "";
      simpleDraft = {
        ...emptySimpleDraft(),
        connection_name: presetName,
        preset: presetName,
        base_url: presets[presetName]?.base_url || "",
      };
    }
    simpleBaseline = cloneSimple(simpleDraft);
    simpleModels = [];
    simpleModelQuery = "";
    simpleProbe = null;
    simpleError = "";
    simpleBusy = "";
    simpleInitialized = true;
    syncSimpleProbeFromSettings();
  }

  function simpleDirty() {
    return (
      simpleInitialized && isDirty(simpleDraft, simpleBaseline)
    );
  }

  function syncFromSettings() {
    if (!settings) return;
    if (!simpleInitialized || !simpleDirty()) seedSimple();
    if (!routingDraft || !isDirty(routingDraft, routingBaseline)) {
      routingDraft = cloneRouting(settings.routing);
      routingBaseline = cloneRouting(routingDraft);
    }
  }

  async function loadSettings() {
    if (!settings) loading = true;
    try {
      const data = await api("/api/settings");
      settings = data && typeof data === "object" ? data : {};
      loadError = "";
      loading = false;
      syncFromSettings();
      updateDot();
    } catch (err) {
      loadError = err?.message || "Failed to load settings.";
      loading = false;
      if (!settings) settings = null;
      updateDot();
    }
    return settings;
  }

  function updateDot() {
    if (!dot) return;
    let state = "untested";
    if (loadError && !settings) state = "error";
    else if (settings?.ready) state = "ready";
    else if (settings) state = "warning";
    dot.dataset.state = state;
    dot.setAttribute(
      "aria-label",
      state === "ready"
        ? "Provider settings ready"
        : state === "warning"
          ? "Provider settings need attention"
          : state === "error"
            ? "Provider settings unavailable"
            : "Provider settings not checked",
    );
    if (trigger) {
      trigger.title =
        state === "ready"
          ? "Provider settings (ready)"
          : state === "warning"
            ? "Provider settings (needs attention)"
            : "Provider settings";
    }
  }

  function firstIncompleteTab(value) {
    if (!value) return "connections";
    const connections = Array.isArray(value.connections)
      ? value.connections
      : [];
    if (
      !connections.length ||
      connections.some((row) => (row.errors || []).length)
    ) {
      return "connections";
    }
    const models = Array.isArray(value.models) ? value.models : [];
    if (
      !models.length ||
      models.some((row) => (row.errors || []).length)
    ) {
      return "models";
    }
    if ((value.validation?.errors || []).length) return "routing";
    return "safe";
  }

  // ---------------------------------------------------------------------
  // DOM helpers

  function el(tag, attrs = {}, ...children) {
    const node = document.createElement(tag);
    for (const [key, value] of Object.entries(attrs)) {
      if (value === undefined || value === null || value === false) continue;
      if (key === "text") node.textContent = String(value);
      else if (key === "class") node.className = value;
      else if (key === "htmlFor") node.htmlFor = String(value);
      else if (key === "checked") node.checked = Boolean(value);
      else if (key === "disabled") node.disabled = Boolean(value);
      else if (key === "value") node.value = String(value);
      else if (key === "selected") node.selected = Boolean(value);
      else node.setAttribute(key, String(value));
    }
    appendChildren(node, children);
    return node;
  }

  function appendChildren(node, children) {
    for (const child of children.flat(Infinity)) {
      if (child === undefined || child === null || child === false) continue;
      if (child instanceof Node) node.append(child);
      else node.append(document.createTextNode(String(child)));
    }
  }

  function buttonNode(
    text,
    {
      id,
      dataFocus,
      onClick,
      className = "settings-btn",
      disabled = false,
      title = "",
      ariaLabel = "",
      type = "button",
    } = {},
  ) {
    const node = el("button", {
      type,
      id,
      class: className,
      "data-focus": dataFocus || id,
      title,
      "aria-label": ariaLabel || undefined,
    });
    node.textContent = text;
    if (disabled) node.disabled = true;
    if (onClick) node.addEventListener("click", onClick);
    return node;
  }

  function healthBadge(health) {
    const key = ["healthy", "untested", "cooldown", "error"].includes(health)
      ? health
      : "untested";
    return el("span", {
      class: `settings-health health-${key}`,
      text: HEALTH_LABELS[key],
    });
  }

  function banner(text, tone = "info", extra = []) {
    const node = el("div", {
      class: `settings-banner ${tone}`,
      role: tone === "error" ? "alert" : "status",
    });
    appendChildren(node, [...(Array.isArray(text) ? text : [text]), ...extra]);
    return node;
  }

  function resultBanner(result, fallbackRole = "status") {
    if (!result || !result.message) return null;
    const node = el("div", {
      class: `settings-banner ${result.tone || "info"}`,
      role: result.tone === "error" ? "alert" : fallbackRole,
      text: result.message,
    });
    return node;
  }

  function textField({
    id,
    label,
    value = "",
    type = "text",
    placeholder = "",
    hint = "",
    onInput,
    disabled = false,
    dataFocus,
    autocomplete = "off",
    min,
  }) {
    const control = el("input", {
      type,
      id,
      "data-focus": dataFocus || id,
      "aria-label": label,
      "aria-describedby": hint ? `${id}-hint` : undefined,
      placeholder,
      autocomplete,
      min,
    });
    control.value = value ?? "";
    if (disabled) control.disabled = true;
    if (onInput) control.addEventListener("input", () => onInput(control.value));
    return el(
      "label",
      { class: "settings-field", htmlFor: id },
      el("span", { class: "settings-label", text: label }),
      control,
      hint
        ? el("small", { class: "settings-hint", id: `${id}-hint`, text: hint })
        : null,
    );
  }

  function selectField({
    id,
    label,
    value = "",
    options,
    onChange,
    hint = "",
    disabled = false,
    dataFocus,
  }) {
    const select = el("select", {
      id,
      "data-focus": dataFocus || id,
      "aria-label": label,
      "aria-describedby": hint ? `${id}-hint` : undefined,
    });
    if (disabled) select.disabled = true;
    for (const [optionValue, text] of options) {
      select.append(el("option", { value: optionValue, text }));
    }
    select.value = String(value ?? "");
    if (
      select.value !== String(value ?? "") &&
      !options.some(([optionValue]) => optionValue === value)
    ) {
      select.append(el("option", { value: String(value ?? ""), text: String(value) }));
      select.value = String(value ?? "");
    }
    if (onChange) select.addEventListener("change", () => onChange(select.value));
    return el(
      "label",
      { class: "settings-field", htmlFor: id },
      el("span", { class: "settings-label", text: label }),
      select,
      hint
        ? el("small", { class: "settings-hint", id: `${id}-hint`, text: hint })
        : null,
    );
  }

  function checkboxField({ id, label, checked = false, onChange, dataFocus }) {
    const input = el("input", {
      type: "checkbox",
      id,
      "data-focus": dataFocus || id,
    });
    input.checked = Boolean(checked);
    input.addEventListener("change", () => onChange(input.checked));
    return el(
      "label",
      { class: "settings-check", htmlFor: id },
      input,
      el("span", { text: label }),
    );
  }

  function fillModelOptions(select, models, query, selected) {
    select.replaceChildren();
    select.append(
      el("option", {
        value: "",
        text: models.length ? "Choose a model" : "Load models first",
      }),
    );
    for (const id of modelSearch(models, query)) {
      select.append(el("option", { value: id, text: id }));
    }
    if (selected && ![...select.options].some((o) => o.value === selected)) {
      select.append(el("option", { value: selected, text: selected }));
    }
    select.value = selected && [...select.options].some((o) => o.value === selected)
      ? selected
      : "";
  }

  function card(title, subtitle, ...children) {
    return el(
      "section",
      { class: "settings-card" },
      el(
        "div",
        { class: "settings-card-head" },
        el("h3", { text: title }),
        subtitle ? el("p", { text: subtitle }) : null,
      ),
      ...children,
    );
  }

  function actions(...children) {
    return el("div", { class: "settings-actions" }, ...children);
  }

  function formatStamp(value) {
    if (!value) return "";
    const date = new Date(value);
    return Number.isFinite(date.valueOf())
      ? date.toLocaleString([], {
          month: "short",
          day: "numeric",
          hour: "2-digit",
          minute: "2-digit",
        })
      : String(value);
  }

  // ---------------------------------------------------------------------
  // Draft state and unsaved guards

  function routingDirty() {
    return Boolean(
      routingDraft &&
        routingBaseline &&
        isDirty(routingDraft, routingBaseline),
    );
  }

  function dirtyNow() {
    if (mode === "simple") return simpleDirty();
    if (connEditor) {
      return isDirty(connEditor.draft, connEditor.initial);
    }
    if (modelEditor) {
      return isDirty(modelEditor.draft, modelEditor.initial);
    }
    if (tab === "routing") return routingDirty();
    return false;
  }

  function resetDraftsForDiscard() {
    if (simpleBaseline) simpleDraft = cloneSimple(simpleBaseline);
    connEditor = null;
    modelEditor = null;
    if (routingBaseline) routingDraft = cloneRouting(routingBaseline);
    simpleError = "";
    simpleProbe = null;
  }

  function captureFocus() {
    const active = document.activeElement;
    if (!active || !dialog.contains(active)) return "";
    return active.dataset?.focus || active.id || "";
  }

  function restoreFocus(key) {
    if (!key) return;
    const target =
      [...dialog.querySelectorAll("[data-focus]")].find(
        (node) => node.dataset.focus === key,
      ) ||
      (() => {
        try {
          return dialog.querySelector(`#${key}`);
        } catch {
          return null;
        }
      })();
    if (target && !target.disabled) target.focus({ preventScroll: true });
  }

  function showConfirm(run) {
    pending = { focusKey: captureFocus(), run };
    renderFooter();
    const keep = confirmBox?.querySelector("[data-focus='settings-keep-editing']");
    keep?.focus({ preventScroll: true });
  }

  function runGuarded(action) {
    if (!dirtyNow()) {
      action();
      return;
    }
    showConfirm(() => {
      resetDraftsForDiscard();
      action();
    });
  }

  function discardAndRun() {
    const action = pending?.run;
    const previousMode = mode;
    pending = null;
    if (action) {
      action();
    }
    if (mode === previousMode) {
      /* action usually renders; make sure the confirm bar is cleared */
      renderFooter();
    }
  }

  function keepEditing() {
    const key = pending?.focusKey;
    pending = null;
    renderFooter();
    if (key) restoreFocus(key);
    else content?.focus({ preventScroll: true });
  }

  function switchMode(next) {
    if (next === mode) return;
    const apply = () => {
      mode = next;
      pending = null;
      savePrefs();
      if (mode === "advanced" && settings && !settings.ready) {
        tab = firstIncompleteTab(settings);
      }
      if (mode === "simple") {
        connEditor = null;
        modelEditor = null;
      }
      render({ resetScroll: true });
      focusContent();
    };
    runGuarded(apply);
  }

  function switchTab(next) {
    if (!TABS.includes(next) || next === tab) return;
    const apply = () => {
      connEditor = null;
      modelEditor = null;
      if (routingBaseline) routingDraft = cloneRouting(routingBaseline);
      routingErrors = [];
      tab = next;
      pending = null;
      render({ resetScroll: true });
      focusContent();
    };
    runGuarded(apply);
  }

  function requestClose() {
    if (!dialog.open) return;
    if (!dirtyNow()) {
      pending = null;
      dialog.close();
      return;
    }
    showConfirm(() => {
      resetDraftsForDiscard();
      pending = null;
      dialog.close();
    });
  }

  function focusContent() {
    try {
      content.focus({ preventScroll: true });
    } catch {
      /* ignore */
    }
  }

  // ---------------------------------------------------------------------
  // Render entry points

  function render({ resetScroll = false } = {}) {
    const focusKey = captureFocus();
    const scrollTop = content?.scrollTop || 0;
    renderHeader();
    renderModeSwitch();
    if (!settings) {
      if (nav) nav.hidden = true;
      const parts = [];
      if (loading) {
        parts.push(
          el("p", { class: "settings-empty", text: "Loading settings…" }),
        );
      } else {
        parts.push(
          el("p", {
            class: "settings-empty",
            text: `Could not load settings: ${loadError || "unknown error"}`,
          }),
          buttonNode("Try again", {
            id: "settings-retry",
            dataFocus: "settings-retry",
            onClick: retryLoad,
          }),
        );
      }
      content.replaceChildren(...parts);
      content.removeAttribute("role");
      content.setAttribute("aria-label", "Provider settings");
      renderFooter();
      restoreFocus(focusKey);
      return;
    }
    renderNav();
    renderContent();
    renderFooter();
    if (content) {
      content.scrollTop = resetScroll ? 0 : scrollTop;
    }
    restoreFocus(focusKey);
  }

  function renderHeader() {
    if (!statusLine) return;
    let text;
    if (loading && !settings) text = "Loading settings…";
    else if (loadError && !settings) {
      text = `Could not load settings: ${loadError}`;
    } else if (!settings) text = "Settings unavailable.";
    else if (settings.ready) {
      text = settings.status_message || "Ready. These settings will be used for the next hunt.";
    } else {
      text = settings.status_message || "Setup is incomplete.";
    }
    statusLine.textContent = text;
    updateDot();
  }

  function renderModeSwitch() {
    if (!modeBox) return;
    const simple = buttonNode("Simple", {
      id: "settings-mode-simple",
      dataFocus: "settings-mode-simple",
      className: `settings-mode-btn ${mode === "simple" ? "active" : ""}`,
      onClick: () => switchMode("simple"),
      title: "Guided setup for one provider and model",
    });
    simple.setAttribute("aria-pressed", String(mode === "simple"));
    const advanced = buttonNode("Advanced", {
      id: "settings-mode-advanced",
      dataFocus: "settings-mode-advanced",
      className: `settings-mode-btn ${mode === "advanced" ? "active" : ""}`,
      onClick: () => switchMode("advanced"),
      title: "Manage connections, models, routing and Safe Start",
    });
    advanced.setAttribute("aria-pressed", String(mode === "advanced"));
    modeBox.replaceChildren(simple, advanced);
  }

  function renderNav() {
    if (!nav) return;
    if (mode === "simple") {
      nav.hidden = true;
      nav.replaceChildren();
      return;
    }
    nav.hidden = false;
    nav.setAttribute("role", "tablist");
    nav.replaceChildren(
      ...TABS.map((key) => {
        const button = buttonNode(TAB_LABELS[key], {
          id: `settings-tab-${key}`,
          dataFocus: `settings-tab-${key}`,
          className: `settings-nav-btn ${tab === key ? "active" : ""}`,
          onClick: () => switchTab(key),
        });
        button.setAttribute("role", "tab");
        button.setAttribute("aria-selected", String(tab === key));
        button.setAttribute("aria-controls", "settings-content");
        return button;
      }),
    );
  }

  function renderContent() {
    if (!content) return;
    if (!settings) return;
    if (mode === "simple") {
      content.removeAttribute("role");
      content.setAttribute("aria-label", "Simple provider setup");
      content.removeAttribute("aria-labelledby");
      content.replaceChildren(...renderSimple());
      return;
    }
    content.setAttribute("role", "tabpanel");
    content.setAttribute("aria-labelledby", `settings-tab-${tab}`);
    if (tab === "connections") content.replaceChildren(...renderConnectionsTab());
    else if (tab === "models") content.replaceChildren(...renderModelsTab());
    else if (tab === "routing") content.replaceChildren(...renderRoutingTab());
    else content.replaceChildren(...renderSafetyTab());
  }

  function renderFooter() {
    if (confirmBox) {
      confirmBox.hidden = !pending;
      confirmBox.replaceChildren();
      if (pending) {
        confirmBox.append(
          el("span", { class: "settings-confirm-text", text: "You have unsaved changes." }),
          buttonNode("Keep editing", {
            id: "settings-keep-editing",
            dataFocus: "settings-keep-editing",
            className: "settings-btn",
            onClick: keepEditing,
          }),
          buttonNode("Discard changes", {
            id: "settings-discard-changes",
            dataFocus: "settings-discard-changes",
            className: "settings-btn settings-btn-danger",
            onClick: discardAndRun,
          }),
        );
      }
    }
    if (footStatus) {
      footStatus.textContent = notice || "";
    }
  }

  function focusRow(id) {
    requestAnimationFrame(() => {
      try {
        content.querySelector(`[data-focus='${id}']`)?.focus({ preventScroll: true });
      } catch {
        /* ignore */
      }
    });
  }

  // ---------------------------------------------------------------------
  // Simple mode

  function renderSimple() {
    const presets = settings.presets || {};
    const savedConnection = (settings.connections || []).find(
      (row) => row.name === simpleDraft.connection_name,
    );
    const keyHint = maskedKeyHint({
      has_stored_key: Boolean(savedConnection?.has_stored_key),
      api_key_env: simpleDraft.api_key_env,
    });

    const presetOptions = [
      ["", "Custom OpenAI-compatible URL"],
      ...Object.entries(presets).map(([name, value]) => [
        name,
        `${value.label || name} — ${value.base_url}`,
      ]),
    ];

    const presetField = selectField({
      id: "settings-simple-preset",
      label: "Provider preset",
      value: simpleDraft.preset,
      options: presetOptions,
      hint: "Pick a common local gateway or hosted provider, then adjust the URL if needed.",
      onChange: (value) => {
        const previous = simpleDraft.preset;
        const oldDefault = presets[previous]?.base_url;
        const autoName =
          !simpleDraft.connection_name ||
          simpleDraft.connection_name === previous;
        simpleDraft.preset = value;
        if (value && presets[value]) {
          if (!simpleDraft.base_url || simpleDraft.base_url === oldDefault) {
            simpleDraft.base_url = presets[value].base_url || "";
          }
          if (autoName) simpleDraft.connection_name = value;
        }
        render();
      },
    });

    const connectionName = textField({
      id: "settings-simple-connection-name",
      label: "Connection name",
      value: simpleDraft.connection_name,
      placeholder: "ollama",
      hint: "Shared by every model on this provider. Names cannot be renamed later.",
      onInput: (value) => {
        simpleDraft.connection_name = value;
      },
    });

    const baseUrl = textField({
      id: "settings-simple-base-url",
      label: "Base URL",
      value: simpleDraft.base_url,
      placeholder: "http://127.0.0.1:11434/v1",
      hint: "OpenAI-compatible endpoint, usually ending in /v1.",
      onInput: (value) => {
        simpleDraft.base_url = value;
      },
    });

    const apiKey = textField({
      id: "settings-simple-api-key",
      label: "API key",
      value: simpleDraft.api_key,
      type: "password",
      placeholder: savedConnection?.has_stored_key
        ? "Leave blank to keep the saved key"
        : "Leave blank for local gateways",
      hint: keyHint,
      onInput: (value) => {
        simpleDraft.api_key = value;
      },
    });

    const apiKeyEnv = textField({
      id: "settings-simple-api-key-env",
      label: "Environment variable for API key (optional)",
      value: simpleDraft.api_key_env,
      placeholder: "OPENAI_API_KEY",
      hint: "An environment variable name. The value is read when the hunt or test runs.",
      onInput: (value) => {
        simpleDraft.api_key_env = value;
      },
    });

    const clearKey =
      savedConnection?.has_stored_key
        ? checkboxField({
            id: "settings-simple-clear-key",
            label: "Clear the saved API key",
            checked: simpleDraft.clear_key,
            onChange: (checked) => {
              simpleDraft.clear_key = checked;
            },
          })
        : null;

    const connectionActions = actions(
      buttonNode("Test connection", {
        id: "settings-simple-test",
        dataFocus: "settings-simple-test",
        disabled: simpleBusy === "probe" || simpleBusy === "save",
        onClick: runSimpleProbe,
      }),
      buttonNode(
        simpleBusy === "load" ? "Loading models…" : "Load models",
        {
          id: "settings-simple-load-models",
          dataFocus: "settings-simple-load-models",
          disabled: simpleBusy === "load" || simpleBusy === "save",
          onClick: runSimpleLoadModels,
        },
      ),
    );

    const probeBanner =
      simpleBusy === "probe"
        ? banner("Testing connection…", "info")
        : resultBanner(simpleProbe);
    const errorBanner =
      simpleError ? banner(simpleError, "error") : null;

    const searchInput = el("input", {
      type: "search",
      id: "settings-simple-model-search",
      "data-focus": "settings-simple-model-search",
      placeholder: "Filter loaded models",
      autocomplete: "off",
    });
    searchInput.value = simpleModelQuery;

    const picker = el("select", {
      id: "settings-simple-model-select",
      "data-focus": "settings-simple-model-select",
    });
    fillModelOptions(
      picker,
      simpleModels,
      simpleModelQuery,
      simpleDraft.model,
    );

    const manualInput = el("input", {
      type: "text",
      id: "settings-simple-model",
      "data-focus": "settings-simple-model",
      placeholder: "Type a model id manually",
      autocomplete: "off",
    });
    manualInput.value = simpleDraft.model;

    const profileNameInput = el("input", {
      type: "text",
      id: "settings-simple-model-name",
      "data-focus": "settings-simple-model-name",
      placeholder: "Auto from model id",
      autocomplete: "off",
    });
    profileNameInput.value = simpleDraft.model_name;

    searchInput.addEventListener("input", () => {
      simpleModelQuery = searchInput.value;
      fillModelOptions(
        picker,
        simpleModels,
        simpleModelQuery,
        simpleDraft.model,
      );
    });
    picker.addEventListener("change", () => {
      if (!picker.value) return;
      simpleDraft.model = picker.value;
      manualInput.value = picker.value;
      if (!simpleDraft.model_name) {
        simpleDraft.model_name = derivedName(picker.value);
        profileNameInput.value = simpleDraft.model_name;
      }
    });
    manualInput.addEventListener("input", () => {
      simpleDraft.model = manualInput.value;
    });
    profileNameInput.addEventListener("input", () => {
      simpleDraft.model_name = profileNameInput.value;
    });

    const pickerCard = card(
      "Model",
      "Load the gateway model list, pick one, or type a model id yourself.",
      errorBanner,
      el(
        "div",
        { class: "settings-field-grid" },
        el(
          "label",
          { class: "settings-field", htmlFor: "settings-simple-model-search" },
          el("span", { class: "settings-label", text: "Search loaded models" }),
          searchInput,
        ),
        el(
          "label",
          { class: "settings-field", htmlFor: "settings-simple-model-select" },
          el("span", { class: "settings-label", text: "Pick a loaded model" }),
          picker,
          el("small", {
            class: "settings-hint",
            text: simpleModels.length
              ? `${simpleModels.length} model${simpleModels.length === 1 ? "" : "s"} loaded from this endpoint.`
              : "Load models to fill this list, or use manual entry below.",
          }),
        ),
        el(
          "label",
          { class: "settings-field", htmlFor: "settings-simple-model" },
          el("span", { class: "settings-label", text: "Model id (manual entry)" }),
          manualInput,
          el("small", {
            class: "settings-hint",
            text: "Manual entry always works when a gateway hides its model list.",
          }),
        ),
        el(
          "label",
          { class: "settings-field", htmlFor: "settings-simple-model-name" },
          el("span", { class: "settings-label", text: "Model name" }),
          profileNameInput,
          el("small", {
            class: "settings-hint",
            text: "Short nickname used in routing. Leave blank to derive it from the model id.",
          }),
        ),
      ),
      selectField({
        id: "settings-simple-reasoning",
        label: "Reasoning effort (optional)",
        value: simpleDraft.reasoning_effort,
        options: REASONING_OPTIONS,
        onChange: (value) => {
          simpleDraft.reasoning_effort = value;
        },
      }),
    );

    const reviewerField = selectField({
      id: "settings-simple-reviewer",
      label: "Reviewer",
      value: simpleDraft.reviewer_enabled ? "same" : "off",
      options: [
        ["same", "Use the same model as workers"],
        ["off", "Turn the reviewer off"],
      ],
      hint: "A reviewer double-checks findings. You can change this later in Routing.",
      onChange: (value) => {
        simpleDraft.reviewer_enabled = value !== "off";
      },
    });

    return [
      el(
        "div",
        { class: "settings-intro" },
        el("h3", { text: "Quick setup" }),
        el("p", {
          text: "Choose a provider you already use, load its models, and save. Keys are stored locally and are never shown again.",
        }),
      ),
      card(
        "Provider connection",
        "One connection can be reused by many models. Start with a preset, then adjust the URL or key.",
        presetField,
        el(
          "div",
          { class: "settings-field-grid" },
          connectionName,
          baseUrl,
        ),
        el(
          "div",
          { class: "settings-field-grid" },
          apiKey,
          apiKeyEnv,
        ),
        clearKey,
        connectionActions,
        probeBanner,
      ),
      pickerCard,
      card(
        "Reviewer and save",
        "Saving writes the connection, model and basic routing together. A failed save leaves your form intact.",
        reviewerField,
        actions(
          buttonNode(
            simpleBusy === "save" ? "Saving setup…" : "Save setup",
            {
              id: "settings-simple-save",
              dataFocus: "settings-simple-save",
              className: "settings-btn settings-btn-primary",
              disabled: simpleBusy === "save" || simpleBusy === "probe",
              onClick: runSimpleSave,
            },
          ),
        ),
      ),
      ...renderSafetySection({ compact: true }),
    ];
  }

  function simpleConnectionPayload() {
    return {
      name: (simpleDraft.connection_name || "").trim(),
      preset: simpleDraft.preset || "",
      base_url: (simpleDraft.base_url || "").trim(),
      protocol: "openai",
      api_key: simpleDraft.api_key || "",
      api_key_env: (simpleDraft.api_key_env || "").trim(),
      clear_key: Boolean(simpleDraft.clear_key),
    };
  }

  async function runSimpleProbe() {
    if (simpleBusy) return;
    simpleBusy = "probe";
    simpleError = "";
    simpleProbe = null;
    render();
    try {
      const res = await api("/api/connections/probe", {
        method: "POST",
        body: simpleConnectionPayload(),
      });
      simpleProbe = {
        tone: res.ok ? "ok" : "error",
        message: res.message,
      };
      if (res.ok && Array.isArray(res.models)) {
        simpleModels = res.models;
        simpleModelQuery = "";
      }
    } catch (err) {
      simpleError = err.message;
    } finally {
      simpleBusy = "";
      render();
    }
  }

  async function runSimpleLoadModels() {
    if (simpleBusy) return;
    simpleBusy = "load";
    simpleError = "";
    render();
    try {
      const res = await api("/api/connections/probe", {
        method: "POST",
        body: simpleConnectionPayload(),
      });
      simpleModels = Array.isArray(res.models) ? res.models : [];
      simpleProbe = { tone: res.ok ? "ok" : "error", message: res.message };
      simpleModelQuery = "";
    } catch (err) {
      simpleError = err.message;
    } finally {
      simpleBusy = "";
      render();
    }
  }

  async function runSimpleSave() {
    if (simpleBusy) return;
    simpleError = "";
    if (!(simpleDraft.base_url || "").trim()) {
      simpleError = "Base URL is required.";
      render();
      return;
    }
    if (!(simpleDraft.model || "").trim()) {
      simpleError = "Choose a loaded model or type a model id.";
      render();
      return;
    }
    simpleBusy = "save";
    render();
    try {
      const connection = simpleConnectionPayload();
      const model = {
        name: (simpleDraft.model_name || "").trim(),
        model: (simpleDraft.model || "").trim(),
        reasoning_effort: simpleDraft.reasoning_effort || "",
      };
      const result = await api("/api/setup", {
        method: "POST",
        body: {
          connection,
          model,
          reviewer_enabled: Boolean(simpleDraft.reviewer_enabled),
        },
      });
      simpleBaseline = cloneSimple(simpleDraft);
      notice = result.preview
        ? `Setup saved. ${result.preview}`
        : "Setup saved.";
      await loadSettings();
    } catch (err) {
      simpleError = err.message;
    } finally {
      simpleBusy = "";
      render();
    }
  }

  // ---------------------------------------------------------------------
  // Connections tab

  function connectionPayload(draft) {
    return {
      name: (draft.name || "").trim(),
      base_url: (draft.base_url || "").trim(),
      protocol: draft.protocol || "openai",
      preset: draft.preset || "",
      api_key: draft.api_key || "",
      api_key_env: (draft.api_key_env || "").trim(),
      clear_key: Boolean(draft.clear_key),
    };
  }

  function startNewConnection() {
    const draft = {
      name: "",
      preset: "",
      base_url: "",
      protocol: "openai",
      api_key: "",
      api_key_env: "",
      clear_key: false,
    };
    connEditor = {
      mode: "new",
      originalName: "",
      original: null,
      draft,
      initial: clone(draft),
      result: null,
      error: "",
      testing: false,
      saving: false,
    };
    render({ resetScroll: true });
    focusRow("conn-editor-name");
  }

  function startEditConnection(connection) {
    const draft = {
      name: connection.name,
      preset: connection.preset || "",
      base_url: connection.base_url || "",
      protocol: connection.protocol || "openai",
      api_key: "",
      api_key_env: connection.api_key_env || "",
      clear_key: false,
    };
    connEditor = {
      mode: "edit",
      originalName: connection.name,
      original: connection,
      draft,
      initial: clone(draft),
      result: null,
      error: "",
      testing: false,
      saving: false,
    };
    render({ resetScroll: true });
    focusRow("conn-editor-base-url");
  }

  function renderConnectionsTab() {
    const parts = [
      el(
        "div",
        { class: "settings-tab-head" },
        el(
          "div",
          {},
          el("h3", { text: "Connections" }),
          el("p", {
            text: "Reusable provider endpoints. Models share these connections, so you only enter a URL and key once.",
          }),
        ),
        buttonNode("New connection", {
          id: "settings-new-connection",
          dataFocus: "settings-new-connection",
          className: "settings-btn settings-btn-primary",
          disabled: Boolean(connEditor),
          onClick: () => runGuarded(startNewConnection),
        }),
      ),
    ];
    if (connEditor) parts.push(renderConnectionEditor());
    const rows = Array.isArray(settings.connections) ? settings.connections : [];
    if (!rows.length) {
      parts.push(
        el("p", {
          class: "settings-empty",
          text: "No connections saved yet. Use New connection to add a provider URL and optional key.",
        }),
      );
    }
    for (const connection of rows) {
      parts.push(renderConnectionRow(connection));
    }
    return parts;
  }

  function renderConnectionEditor() {
    const draft = connEditor.draft;
    const editing = connEditor.mode === "edit";
    const presets = settings.presets || {};
    const existing = editing ? connEditor.original : null;
    const keyHint = maskedKeyHint({
      has_stored_key: Boolean(existing?.has_stored_key),
      api_key_env: draft.api_key_env,
    });
    const presetOptions = [
      ["", "Custom OpenAI-compatible URL"],
      ...Object.entries(presets).map(([name, value]) => [
        name,
        `${value.label || name} — ${value.base_url}`,
      ]),
    ];

    const nameInput = textField({
      id: "conn-editor-name",
      label: "Connection name",
      value: draft.name,
      placeholder: "ollama",
      disabled: editing,
      hint: editing
        ? "Names cannot be changed. Clone the connection to make a copy."
        : "Non-empty, no spaces. Names cannot be renamed after saving.",
      onInput: (value) => {
        draft.name = value;
      },
    });

    const presetField = selectField({
      id: "conn-editor-preset",
      label: "Provider preset",
      value: draft.preset,
      options: presetOptions,
      onChange: (value) => {
        const previous = draft.preset;
        const oldDefault = presets[previous]?.base_url;
        draft.preset = value;
        if (value && presets[value]) {
          if (!draft.base_url || draft.base_url === oldDefault) {
            draft.base_url = presets[value].base_url || "";
          }
          if (
            !editing &&
            (!draft.name || draft.name === previous)
          ) {
            draft.name = value;
          }
        }
        render();
      },
    });

    const baseUrl = textField({
      id: "conn-editor-base-url",
      label: "Base URL",
      value: draft.base_url,
      placeholder: "http://127.0.0.1:11434/v1",
      hint: "Must start with http:// or https:// and usually ends in /v1.",
      onInput: (value) => {
        draft.base_url = value;
      },
    });

    const protocol = selectField({
      id: "conn-editor-protocol",
      label: "Protocol",
      value: draft.protocol || "openai",
      options: [["openai", "OpenAI-compatible"]],
      onChange: (value) => {
        draft.protocol = value;
      },
    });

    const apiKey = textField({
      id: "conn-editor-api-key",
      label: "API key",
      value: draft.api_key,
      type: "password",
      placeholder: existing?.has_stored_key
        ? "Leave blank to keep the saved key"
        : "Enter API key (optional for local gateways)",
      hint: keyHint,
      onInput: (value) => {
        draft.api_key = value;
      },
    });

    const apiKeyEnv = textField({
      id: "conn-editor-api-key-env",
      label: "Environment variable for API key (optional)",
      value: draft.api_key_env,
      placeholder: "OPENAI_API_KEY",
      hint: "An environment variable name. Takes priority over a saved key when resolved.",
      onInput: (value) => {
        draft.api_key_env = value;
      },
    });

    const clearKey =
      editing && existing?.has_stored_key
        ? checkboxField({
            id: "conn-editor-clear-key",
            label: "Clear the saved API key",
            checked: draft.clear_key,
            onChange: (checked) => {
              draft.clear_key = checked;
            },
          })
        : null;

    return card(
      editing ? `Edit connection '${connEditor.originalName}'` : "New connection",
      editing
        ? "Leave the API key blank to keep the saved key."
        : "Save the connection once, then reuse it from any model.",
      el(
        "div",
        { class: "settings-field-grid" },
        nameInput,
        presetField,
        baseUrl,
        protocol,
        apiKey,
        apiKeyEnv,
      ),
      clearKey,
      resultBanner(connEditor.result),
      connEditor.error ? banner(connEditor.error, "error") : null,
      actions(
        buttonNode(
          connEditor.saving ? "Saving…" : "Save connection",
          {
            id: "conn-editor-save",
            dataFocus: "conn-editor-save",
            className: "settings-btn settings-btn-primary",
            disabled: connEditor.saving || connEditor.testing,
            onClick: saveConnectionEditor,
          },
        ),
        buttonNode(
          connEditor.testing ? "Testing draft…" : "Test draft",
          {
            id: "conn-editor-test",
            dataFocus: "conn-editor-test",
            ariaLabel: "Probe draft connection",
            disabled: connEditor.testing || connEditor.saving,
            onClick: probeConnectionDraft,
          },
        ),
        buttonNode("Cancel", {
          id: "conn-editor-cancel",
          dataFocus: "conn-editor-cancel",
          onClick: () =>
            runGuarded(() => {
              connEditor = null;
              render();
            }),
        }),
      ),
    );
  }

  function renderConnectionRow(connection) {
    const name = connection.name;
    const message = connRowMessages[name];
    const busy = Boolean(connRowBusy[name]);
    const lastCheck = connection.last_check;
    return el(
      "article",
      { class: "settings-row", "data-connection": name },
      el(
        "div",
        { class: "settings-row-head" },
        el(
          "div",
          { class: "settings-row-title" },
          el("strong", { text: name }),
          healthBadge(connection.health),
        ),
        el(
          "div",
          { class: "settings-row-actions" },
          buttonNode("Edit", {
            id: `conn-edit-${name}`,
            dataFocus: `conn-edit-${name}`,
            className: "settings-btn settings-btn-small",
            ariaLabel: `Edit connection ${name}`,
            disabled: Boolean(connEditor),
            onClick: () => runGuarded(() => startEditConnection(connection)),
          }),
          buttonNode(busy ? "Testing…" : "Test", {
            id: `conn-test-${name}`,
            dataFocus: `conn-test-${name}`,
            className: "settings-btn settings-btn-small",
            ariaLabel: `Test connection ${name}`,
            disabled: busy,
            onClick: () => testConnectionRow(name),
          }),
          buttonNode("Clone", {
            id: `conn-clone-${name}`,
            dataFocus: `conn-clone-${name}`,
            className: "settings-btn settings-btn-small",
            ariaLabel: `Clone connection ${name}`,
            disabled: busy,
            onClick: () => cloneConnectionRow(name),
          }),
          buttonNode("Delete", {
            id: `conn-delete-${name}`,
            dataFocus: `conn-delete-${name}`,
            className: "settings-btn settings-btn-small settings-btn-danger",
            ariaLabel: `Delete connection ${name}`,
            disabled: busy,
            onClick: () => deleteConnectionRow(name),
          }),
        ),
      ),
      el("code", { class: "settings-code", text: connection.base_url }),
      el(
        "div",
        { class: "settings-row-meta" },
        el("span", {
          text: connection.preset
            ? `Preset: ${connection.preset}`
            : "Preset: Custom",
        }),
        el("span", { text: `Protocol: ${connection.protocol || "openai"}` }),
        el("span", { text: `Key: ${connection.key_status || "None"}` }),
        connection.api_key_env && !connection.env_present
          ? el("span", {
              class: "settings-warn-text",
              text: `Environment variable ${connection.api_key_env} is not set in this dashboard process.`,
            })
          : null,
        el("span", {
          text:
            Array.isArray(connection.models_using) &&
            connection.models_using.length
              ? `Used by models: ${connection.models_using.join(", ")}`
              : "Not used by any model yet.",
        }),
      ),
      el("small", {
        class: "settings-hint",
        text: lastCheck
          ? `Last check: ${formatStamp(lastCheck.checked_at)} — ${lastCheck.message || (lastCheck.ok ? "ok" : "failed")}`
          : "Last check: not tested yet. Use Test to check the endpoint.",
      }),
      Array.isArray(connection.errors) && connection.errors.length
        ? el("ul", { class: "settings-issue-list" }, ...connection.errors.map((item) => el("li", { text: item })))
        : null,
      Array.isArray(connection.warnings) && connection.warnings.length
        ? el("ul", { class: "settings-issue-list settings-warn-text" }, ...connection.warnings.map((item) => el("li", { text: item })))
        : null,
      resultBanner(message),
    );
  }

  async function probeConnectionDraft() {
    if (!connEditor || connEditor.testing) return;
    connEditor.testing = true;
    connEditor.error = "";
    render();
    try {
      const res = await api("/api/connections/probe", {
        method: "POST",
        body: connectionPayload(connEditor.draft),
      });
      connEditor.result = {
        tone: res.ok ? "ok" : "error",
        message:
          res.message +
          (res.ok && Array.isArray(res.models)
            ? ` · ${res.models.length} model(s) found`
            : ""),
      };
      if (res.last_check_updated) await loadSettings();
    } catch (err) {
      connEditor.result = { tone: "error", message: err.message };
    } finally {
      if (connEditor) connEditor.testing = false;
      render();
    }
  }

  async function saveConnectionEditor() {
    if (!connEditor || connEditor.saving) return;
    connEditor.saving = true;
    connEditor.error = "";
    render();
    let saved = false;
    try {
      const payload = connectionPayload(connEditor.draft);
      if (connEditor.mode === "edit") {
        await api(`/api/connections/${segment(connEditor.originalName)}`, {
          method: "PUT",
          body: payload,
        });
      } else {
        await api("/api/connections", { method: "POST", body: payload });
      }
      const label = payload.name || connEditor.originalName;
      connEditor = null;
      notice = `Connection '${label}' saved.`;
      await loadSettings();
      saved = true;
    } catch (err) {
      if (connEditor) connEditor.error = err.message;
    } finally {
      if (!saved && connEditor) connEditor.saving = false;
      render();
    }
  }

  async function testConnectionRow(name) {
    if (connRowBusy[name]) return;
    connRowBusy[name] = true;
    delete connRowMessages[name];
    render();
    try {
      const res = await api(`/api/connections/${segment(name)}/models`);
      connRowMessages[name] = {
        tone: res.ok ? "ok" : "error",
        message: res.message,
      };
      await loadSettings();
    } catch (err) {
      connRowMessages[name] = { tone: "error", message: err.message };
    } finally {
      connRowBusy[name] = false;
      render();
    }
  }

  async function cloneConnectionRow(name) {
    if (connRowBusy[name]) return;
    connRowBusy[name] = true;
    delete connRowMessages[name];
    render();
    try {
      const res = await api(`/api/connections/${segment(name)}/clone`, {
        method: "POST",
        body: {},
      });
      const copyName = res.connection?.name || "copy";
      notice = `Connection cloned to '${copyName}'.`;
      await loadSettings();
    } catch (err) {
      connRowMessages[name] = { tone: "error", message: err.message };
    } finally {
      connRowBusy[name] = false;
      render();
    }
  }

  async function deleteConnectionRow(name) {
    if (connRowBusy[name]) return;
    connRowBusy[name] = true;
    delete connRowMessages[name];
    render();
    try {
      await api(`/api/connections/${segment(name)}`, { method: "DELETE" });
      notice = `Connection '${name}' deleted.`;
      await loadSettings();
    } catch (err) {
      connRowMessages[name] = { tone: "error", message: err.message };
    } finally {
      connRowBusy[name] = false;
      render();
    }
  }

  // ---------------------------------------------------------------------
  // Models tab

  function startNewModel() {
    const connections = Array.isArray(settings.connections)
      ? settings.connections
      : [];
    if (!connections.length) {
      notice = "Add a connection before creating a model.";
      render();
      return;
    }
    const draft = {
      name: "",
      connection: connections[0].name,
      model: "",
      planner_model: "",
      worker_model: "",
      reviewer_model: "",
      reasoning_effort: "",
    };
    modelEditor = {
      mode: "new",
      originalName: "",
      original: null,
      draft,
      initial: clone(draft),
      models: [],
      query: "",
      loadMessage: null,
      testMessage: null,
      error: "",
      loading: false,
      testing: false,
      saving: false,
    };
    render({ resetScroll: true });
    focusRow("model-editor-name");
  }

  function startEditModel(model) {
    const draft = {
      name: model.name,
      connection: model.connection || "",
      model: model.model || "",
      planner_model: model.planner_model || "",
      worker_model: model.worker_model || "",
      reviewer_model: model.reviewer_model || "",
      reasoning_effort: model.reasoning_effort || "",
    };
    modelEditor = {
      mode: "edit",
      originalName: model.name,
      original: model,
      draft,
      initial: clone(draft),
      models: [],
      query: "",
      loadMessage: null,
      testMessage: null,
      error: "",
      loading: false,
      testing: false,
      saving: false,
    };
    render({ resetScroll: true });
    focusRow("model-editor-model");
  }

  function renderModelsTab() {
    const parts = [
      el(
        "div",
        { class: "settings-tab-head" },
        el(
          "div",
          {},
          el("h3", { text: "Models" }),
          el("p", {
            text: "Model profiles point to a reusable connection and carry an optional reasoning effort. Import names from the gateway or type one manually.",
          }),
        ),
        buttonNode("New model", {
          id: "settings-new-model",
          dataFocus: "settings-new-model",
          className: "settings-btn settings-btn-primary",
          disabled: Boolean(modelEditor),
          onClick: () => runGuarded(startNewModel),
        }),
      ),
    ];
    if (modelEditor) parts.push(renderModelEditor());
    const rows = Array.isArray(settings.models) ? settings.models : [];
    if (!rows.length) {
      parts.push(
        el("p", {
          class: "settings-empty",
          text: "No models saved yet. Add a connection, then create a model profile.",
        }),
      );
    }
    for (const model of rows) parts.push(renderModelRow(model));
    return parts;
  }

  function renderModelEditor() {
    const draft = modelEditor.draft;
    const editing = modelEditor.mode === "edit";
    const connections = Array.isArray(settings.connections)
      ? settings.connections
      : [];
    const connectionOptions = connections.length
      ? connections.map((row) => [row.name, `${row.name} (${row.base_url})`])
      : [["", "Create a connection first"]];

    const nameInput = textField({
      id: "model-editor-name",
      label: "Model name",
      value: draft.name,
      placeholder: "Auto from model id",
      disabled: editing,
      hint: editing
        ? "Names cannot be changed. Create a new model instead."
        : "Short nickname without spaces. Leave blank to derive it from the model id.",
      onInput: (value) => {
        draft.name = value;
      },
    });

    const connectionField = selectField({
      id: "model-editor-connection",
      label: "Connection",
      value: draft.connection,
      options: connectionOptions,
      hint: "Reuses the base URL and API key from this connection.",
      onChange: (value) => {
        draft.connection = value;
        modelEditor.models = [];
        modelEditor.query = "";
        modelEditor.loadMessage = null;
        render();
      },
    });

    const modelInput = el("input", {
      type: "text",
      id: "model-editor-model",
      "data-focus": "model-editor-model",
      placeholder: "Type a model id manually",
      autocomplete: "off",
    });
    modelInput.value = draft.model;
    modelInput.addEventListener("input", () => {
      draft.model = modelInput.value;
    });

    const searchInput = el("input", {
      type: "search",
      id: "model-editor-search",
      "data-focus": "model-editor-search",
      placeholder: "Filter loaded models",
      autocomplete: "off",
    });
    searchInput.value = modelEditor.query;

    const picker = el("select", {
      id: "model-editor-picker",
      "data-focus": "model-editor-picker",
    });
    fillModelOptions(
      picker,
      modelEditor.models,
      modelEditor.query,
      draft.model,
    );
    searchInput.addEventListener("input", () => {
      modelEditor.query = searchInput.value;
      fillModelOptions(picker, modelEditor.models, modelEditor.query, draft.model);
    });
    picker.addEventListener("change", () => {
      if (!picker.value) return;
      draft.model = picker.value;
      modelInput.value = picker.value;
      if (!editing && !draft.name) {
        draft.name = derivedName(picker.value);
        const nameField = content.querySelector("#model-editor-name");
        if (nameField) nameField.value = draft.name;
      }
    });

    const pickerBlock = el(
      "div",
      { class: "settings-model-picker" },
      el(
        "div",
        { class: "settings-field-grid" },
        el(
          "label",
          { class: "settings-field", htmlFor: "model-editor-search" },
          el("span", { class: "settings-label", text: "Search loaded models" }),
          searchInput,
        ),
        el(
          "label",
          { class: "settings-field", htmlFor: "model-editor-picker" },
          el("span", { class: "settings-label", text: "Pick a loaded model" }),
          picker,
          el("small", {
            class: "settings-hint",
            text: modelEditor.models.length
              ? `${modelEditor.models.length} model${modelEditor.models.length === 1 ? "" : "s"} loaded.`
              : "Load models to fill this list, or use manual entry.",
          }),
        ),
      ),
      actions(
        buttonNode(
          modelEditor.loading ? "Loading models…" : "Load models",
          {
            id: "model-editor-load-models",
            dataFocus: "model-editor-load-models",
            disabled: modelEditor.loading || modelEditor.saving,
            onClick: loadEditorModels,
          },
        ),
      ),
      resultBanner(modelEditor.loadMessage),
      el(
        "label",
        { class: "settings-field", htmlFor: "model-editor-model" },
        el("span", { class: "settings-label", text: "Model id (manual entry)" }),
        modelInput,
        el("small", {
          class: "settings-hint",
          text: "Manual entry always works when a gateway hides its model list.",
        }),
      ),
    );

    const reasoning = selectField({
      id: "model-editor-reasoning",
      label: "Reasoning effort (optional)",
      value: draft.reasoning_effort,
      options: REASONING_OPTIONS,
      onChange: (value) => {
        draft.reasoning_effort = value;
      },
    });

    const overrides = el(
      "details",
      { class: "settings-details" },
      el("summary", { text: "Per-role model id overrides (optional)" }),
      el("p", {
        class: "settings-hint",
        text: "Leave blank to use this model id for every role. Overrides change the model id, not the connection.",
      }),
      el(
        "div",
        { class: "settings-field-grid" },
        textField({
          id: "model-editor-planner-model",
          label: "Planner model override",
          value: draft.planner_model,
          placeholder: "Use this model id",
          onInput: (value) => {
            draft.planner_model = value;
          },
        }),
        textField({
          id: "model-editor-worker-model",
          label: "Worker model override",
          value: draft.worker_model,
          placeholder: "Use this model id",
          onInput: (value) => {
            draft.worker_model = value;
          },
        }),
        textField({
          id: "model-editor-reviewer-model",
          label: "Reviewer model override",
          value: draft.reviewer_model,
          placeholder: "Use this model id",
          onInput: (value) => {
            draft.reviewer_model = value;
          },
        }),
      ),
    );

    return card(
      editing ? `Edit model '${modelEditor.originalName}'` : "New model",
      "The connection stays reusable; only this profile's model and overrides change.",
      el(
        "div",
        { class: "settings-field-grid" },
        nameInput,
        connectionField,
      ),
      pickerBlock,
      reasoning,
      overrides,
      resultBanner(modelEditor.testMessage),
      modelEditor.error ? banner(modelEditor.error, "error") : null,
      actions(
        buttonNode(
          modelEditor.saving ? "Saving…" : "Save model",
          {
            id: "model-editor-save",
            dataFocus: "model-editor-save",
            className: "settings-btn settings-btn-primary",
            disabled:
              modelEditor.saving ||
              modelEditor.loading ||
              modelEditor.testing,
            onClick: saveModelEditor,
          },
        ),
        editing
          ? buttonNode(
              modelEditor.testing ? "Testing model…" : "Test model",
              {
                id: "model-editor-test",
                dataFocus: "model-editor-test",
                disabled:
                  modelEditor.testing ||
                  modelEditor.saving ||
                  modelEditor.loading,
                onClick: testModelEditor,
              },
            )
          : null,
        buttonNode("Cancel", {
          id: "model-editor-cancel",
          dataFocus: "model-editor-cancel",
          onClick: () =>
            runGuarded(() => {
              modelEditor = null;
              render();
            }),
        }),
      ),
    );
  }

  function modelPayload(editor) {
    const draft = editor.draft;
    const modelId = (draft.model || "").trim();
    return {
      name: (draft.name || "").trim() || derivedName(modelId),
      connection: (draft.connection || "").trim(),
      model: modelId,
      planner_model: (draft.planner_model || "").trim(),
      worker_model: (draft.worker_model || "").trim(),
      reviewer_model: (draft.reviewer_model || "").trim(),
      reasoning_effort: draft.reasoning_effort || "",
    };
  }

  function renderModelRow(model) {
    const name = model.name;
    const message = modelRowMessages[name];
    const usage = Array.isArray(model.usage) ? model.usage : [];
    return el(
      "article",
      { class: "settings-row", "data-model": name },
      el(
        "div",
        { class: "settings-row-head" },
        el(
          "div",
          { class: "settings-row-title" },
          el("strong", { text: name }),
          healthBadge(model.health),
        ),
        el(
          "div",
          { class: "settings-row-actions" },
          buttonNode("Edit", {
            id: `model-edit-${name}`,
            dataFocus: `model-edit-${name}`,
            className: "settings-btn settings-btn-small",
            ariaLabel: `Edit model ${name}`,
            disabled: Boolean(modelEditor),
            onClick: () => runGuarded(() => startEditModel(model)),
          }),
          buttonNode("Test", {
            id: `model-test-${name}`,
            dataFocus: `model-test-${name}`,
            className: "settings-btn settings-btn-small",
            ariaLabel: `Test model ${name}`,
            onClick: () => testModelRow(name),
          }),
          buttonNode("Delete", {
            id: `model-delete-${name}`,
            dataFocus: `model-delete-${name}`,
            className: "settings-btn settings-btn-small settings-btn-danger",
            ariaLabel: `Delete model ${name}`,
            disabled: usage.length > 0,
            title:
              usage.length > 0
                ? `Used by routing as ${usage.join(", ")}. Remove it from routing first.`
                : "Delete this model",
            onClick: () => deleteModelRow(name),
          }),
        ),
      ),
      el(
        "div",
        { class: "settings-row-meta" },
        el("span", { text: `Connection: ${model.connection || "none"}` }),
        el("span", { text: `Model id: ${model.model || "not set"}` }),
        model.reasoning_effort
          ? el("span", { text: `Reasoning effort: ${model.reasoning_effort}` })
          : null,
        el("span", {
          class: usage.length ? "settings-usage" : "",
          text: usage.length
            ? `Used by routing as: ${usage.join(", ")}`
            : "Not used by routing yet.",
        }),
      ),
      el("small", {
        class: "settings-hint",
        text: `Key source: ${model.key_source || "none"}`,
      }),
      Array.isArray(model.errors) && model.errors.length
        ? el("ul", { class: "settings-issue-list" }, ...model.errors.map((item) => el("li", { text: item })))
        : null,
      Array.isArray(model.warnings) && model.warnings.length
        ? el("ul", { class: "settings-issue-list settings-warn-text" }, ...model.warnings.map((item) => el("li", { text: item })))
        : null,
      resultBanner(message),
    );
  }

  async function loadEditorModels() {
    if (!modelEditor || modelEditor.loading) return;
    const connection = (modelEditor.draft.connection || "").trim();
    if (!connection) {
      modelEditor.loadMessage = { tone: "error", message: "Choose a connection first." };
      render();
      return;
    }
    modelEditor.loading = true;
    modelEditor.loadMessage = null;
    render();
    try {
      const res = await api(`/api/connections/${segment(connection)}/models`);
      modelEditor.models = Array.isArray(res.models) ? res.models : [];
      modelEditor.loadMessage = {
        tone: res.ok ? "ok" : "warning",
        message: res.ok
          ? `${modelEditor.models.length} model${modelEditor.models.length === 1 ? "" : "s"} loaded.`
          : res.message,
      };
      await loadSettings();
    } catch (err) {
      modelEditor.loadMessage = { tone: "error", message: err.message };
    } finally {
      if (modelEditor) modelEditor.loading = false;
      render();
    }
  }

  async function saveModelEditor() {
    if (!modelEditor || modelEditor.saving) return;
    modelEditor.error = "";
    const payload = modelPayload(modelEditor);
    if (!payload.connection) {
      modelEditor.error = "Choose a connection.";
      render();
      return;
    }
    if (!payload.model) {
      modelEditor.error = "Enter a model id or pick one from the loaded list.";
      render();
      return;
    }
    if (!payload.name) {
      modelEditor.error = "Enter a model name.";
      render();
      return;
    }
    modelEditor.saving = true;
    render();
    let saved = false;
    try {
      if (modelEditor.mode === "edit") {
        await api(`/api/models/${segment(modelEditor.originalName)}`, {
          method: "PUT",
          body: { ...payload, name: modelEditor.originalName },
        });
      } else {
        await api("/api/models", { method: "POST", body: payload });
      }
      const label = payload.name;
      modelEditor = null;
      notice = `Model '${label}' saved.`;
      await loadSettings();
      saved = true;
    } catch (err) {
      if (modelEditor) modelEditor.error = err.message;
    } finally {
      if (!saved && modelEditor) modelEditor.saving = false;
      render();
    }
  }

  async function testModelRow(name) {
    delete modelRowMessages[name];
    render();
    try {
      const res = await api(`/api/models/${segment(name)}/test`, {
        method: "POST",
        body: {},
      });
      modelRowMessages[name] = {
        tone: !res.ok ? "error" : res.listed ? "ok" : "warning",
        message: res.message,
      };
      await loadSettings();
    } catch (err) {
      modelRowMessages[name] = { tone: "error", message: err.message };
    }
    render();
  }

  async function testModelEditor() {
    if (!modelEditor || modelEditor.mode !== "edit" || modelEditor.testing) {
      return;
    }
    modelEditor.testing = true;
    modelEditor.testMessage = null;
    render();
    try {
      const res = await api(`/api/models/${segment(modelEditor.originalName)}/test`, {
        method: "POST",
        body: {},
      });
      modelEditor.testMessage = {
        tone: !res.ok ? "error" : res.listed ? "ok" : "warning",
        message: res.message,
      };
      await loadSettings();
    } catch (err) {
      modelEditor.testMessage = { tone: "error", message: err.message };
    } finally {
      if (modelEditor) modelEditor.testing = false;
      render();
    }
  }

  async function deleteModelRow(name) {
    delete modelRowMessages[name];
    render();
    try {
      await api(`/api/models/${segment(name)}`, { method: "DELETE" });
      notice = `Model '${name}' deleted.`;
      await loadSettings();
    } catch (err) {
      modelRowMessages[name] = { tone: "error", message: err.message };
    }
    render();
  }

  // ---------------------------------------------------------------------
  // Routing tab

  function ensureRoutingDraft() {
    if (!routingDraft) {
      routingDraft = cloneRouting(settings?.routing);
      routingBaseline = cloneRouting(routingDraft);
    }
  }

  function modelSelectOptions(models, selected, placeholder) {
    const names = models.map((row) => row.name);
    const options = [[ "", placeholder ]];
    for (const name of names) options.push([name, name]);
    if (selected && !names.includes(selected)) {
      options.push([selected, `${selected} (missing)`]);
    }
    return options;
  }

  function renderRoutingTab() {
    ensureRoutingDraft();
    const models = Array.isArray(settings.models) ? settings.models : [];
    const draft = routingDraft;
    const parts = [
      el(
        "div",
        { class: "settings-tab-head" },
        el(
          "div",
          {},
          el("h3", { text: "Routing" }),
          el("p", {
            text: "Choose which model plans, which models work, and optional specialist or reviewer overrides. Worker slots take turns round-robin.",
          }),
        ),
        buttonNode(
          routingSaving ? "Saving routing…" : "Save routing",
          {
            id: "routing-save",
            dataFocus: "routing-save",
            className: "settings-btn settings-btn-primary",
            disabled: routingSaving,
            onClick: saveRouting,
          },
        ),
      ),
    ];

    const broken = models.filter(
      (row) => Array.isArray(row.errors) && row.errors.length,
    );
    if (broken.length) {
      parts.push(
        banner(
          "Some models need attention before routing can start.",
          "warning",
          broken.map((row) =>
            el(
              "div",
              { class: "settings-fix-row" },
              el("span", { text: `${row.name}: ${row.errors[0]}` }),
              buttonNode(`Fix ${row.name}`, {
                id: `routing-fix-${row.name}`,
                dataFocus: `routing-fix-${row.name}`,
                className: "settings-btn settings-btn-small",
                ariaLabel: `Fix model ${row.name} in Models`,
                onClick: () => fixModel(row.name),
              }),
            ),
          ),
        ),
      );
    }

    if (routingErrors.length) {
      parts.push(
        banner(
          routingErrors.map((item) => el("div", { text: item })),
          "error",
        ),
      );
    }

    const planner = selectField({
      id: "routing-planner",
      label: "Planner model",
      value: draft.planner,
      options: modelSelectOptions(models, draft.planner, "Choose a planner model"),
      hint: "The planner breaks the goal into tasks and reviews progress.",
      onChange: (value) => {
        routingDraft.planner = value;
        routingErrors = [];
        render();
      },
    });

    const reviewerEnabled = checkboxField({
      id: "routing-reviewer-enabled",
      label: "Use a reviewer",
      checked: draft.reviewer_enabled,
      onChange: (checked) => {
        routingDraft.reviewer_enabled = checked;
        routingErrors = [];
        render();
      },
    });

    const reviewer = selectField({
      id: "routing-reviewer",
      label: "Reviewer model",
      value: draft.reviewer,
      options: modelSelectOptions(models, draft.reviewer, "Follow the first worker"),
      hint: "Leave empty to reuse the first worker slot. Turn the reviewer off above to skip review.",
      disabled: !draft.reviewer_enabled,
      onChange: (value) => {
        routingDraft.reviewer = value;
        routingErrors = [];
        render();
      },
    });

    const workerList = el("div", { class: "settings-workers" });
    if (!draft.workers.length) {
      workerList.append(
        el("p", {
          class: "settings-empty",
          text: "No worker slots yet. Add at least one model below.",
        }),
      );
    }
    draft.workers.forEach((workerName, index) => {
      workerList.append(
        el(
          "div",
          { class: "settings-worker-row", "data-worker-slot": index + 1 },
          el("span", { class: "settings-slot-number", text: `Slot ${index + 1}` }),
          el("strong", { class: "settings-worker-name", text: workerName }),
          buttonNode("Up", {
            id: `routing-worker-up-${index}`,
            dataFocus: `routing-worker-up-${index}`,
            className: "settings-btn settings-btn-small",
            ariaLabel: `Move worker slot ${index + 1} up`,
            disabled: index === 0,
            onClick: () => moveWorker(index, -1),
          }),
          buttonNode("Down", {
            id: `routing-worker-down-${index}`,
            dataFocus: `routing-worker-down-${index}`,
            className: "settings-btn settings-btn-small",
            ariaLabel: `Move worker slot ${index + 1} down`,
            disabled: index === draft.workers.length - 1,
            onClick: () => moveWorker(index, 1),
          }),
          buttonNode("Remove", {
            id: `routing-worker-remove-${index}`,
            dataFocus: `routing-worker-remove-${index}`,
            className: "settings-btn settings-btn-small settings-btn-danger",
            ariaLabel: `Remove worker slot ${index + 1}`,
            onClick: () => removeWorker(index),
          }),
        ),
      );
    });

    const addWorkerSelect = el("select", {
      id: "routing-add-worker-model",
      "data-focus": "routing-add-worker-model",
      "aria-label": "Worker model to add",
    });
    for (const row of models) {
      addWorkerSelect.append(el("option", { value: row.name, text: row.name }));
    }
    if (!models.length) {
      addWorkerSelect.append(el("option", { value: "", text: "Add a model first" }));
    }

    const workerSection = card(
      "Worker pool",
      "Workers share tasks round-robin in this order. Add the same model again to give it more slots.",
      workerList,
      el(
        "div",
        { class: "settings-inline-add" },
        el(
          "label",
          { class: "settings-field", htmlFor: "routing-add-worker-model" },
          el("span", { class: "settings-label", text: "Worker model to add" }),
          addWorkerSelect,
        ),
        buttonNode("Add worker", {
          id: "routing-add-worker",
          dataFocus: "routing-add-worker",
          disabled: !models.length,
          onClick: () => {
            const value = addWorkerSelect.value;
            if (!value) return;
            routingDraft.workers.push(value);
            routingErrors = [];
            render();
          },
        }),
      ),
    );

    const catalog = specialistCatalog();
    const specialistRows = catalog.map((item) => {
      const name = item.name;
      const selected = draft.specialists[name] || "";
      return selectField({
        id: `routing-specialist-${name}`,
        label: `Specialist: ${item.name}`,
        value: selected,
        options: modelSelectOptions(models, selected, "Default (follow the worker pool)"),
        hint: item.description || "",
        onChange: (value) => {
          if (value) routingDraft.specialists[name] = value;
          else delete routingDraft.specialists[name];
          routingErrors = [];
          render();
        },
      });
    });

    const customName = el("input", {
      type: "text",
      id: "routing-custom-specialist-name",
      "data-focus": "routing-custom-specialist-name",
      placeholder: "specialist name",
      autocomplete: "off",
    });
    const customModel = el("select", {
      id: "routing-custom-specialist-model",
      "data-focus": "routing-custom-specialist-model",
    });
    for (const row of models) {
      customModel.append(el("option", { value: row.name, text: row.name }));
    }
    if (!models.length) {
      customModel.append(el("option", { value: "", text: "Add a model first" }));
    }

    const specialistSection = card(
      "Specialist overrides",
      "Optional per-specialist model overrides. Leave a specialist on default to use the worker pool.",
      specialistRows.length
        ? el("div", { class: "settings-field-grid" }, ...specialistRows)
        : el("p", {
            class: "settings-empty",
            text: "No specialist catalog entries were loaded. Add a custom specialist below.",
          }),
      el(
        "div",
        { class: "settings-inline-add" },
        el(
          "label",
          { class: "settings-field", htmlFor: "routing-custom-specialist-name" },
          el("span", { class: "settings-label", text: "Custom specialist name" }),
          customName,
        ),
        el(
          "label",
          { class: "settings-field", htmlFor: "routing-custom-specialist-model" },
          el("span", { class: "settings-label", text: "Custom specialist model" }),
          customModel,
        ),
        buttonNode("Add specialist", {
          id: "routing-add-specialist",
          dataFocus: "routing-add-specialist",
          disabled: !models.length,
          onClick: () => {
            const name = customName.value.trim();
            const target = customModel.value;
            if (!name || !target) {
              routingErrors = ["Enter a specialist name and choose a model."];
              render();
              return;
            }
            routingDraft.specialists[name] = target;
            routingErrors = [];
            render();
          },
        }),
      ),
    );

    const fallback = selectField({
      id: "routing-fallback",
      label: "Fallback model",
      value: draft.fallback,
      options: modelSelectOptions(models, draft.fallback, "No fallback model"),
      hint: "Used when a primary provider fails. Optional.",
      onChange: (value) => {
        routingDraft.fallback = value;
        routingErrors = [];
        render();
      },
    });

    const previewText =
      (settings.routing_preview && settings.routing_preview.trim()) ||
      routingSummary(draft);
    const preview = el(
      "section",
      { class: "settings-card settings-preview" },
      el("h3", { text: "Routing preview" }),
      el("p", { class: "settings-preview-text", text: previewText }),
      routingDirty()
        ? el("small", {
            class: "settings-hint",
            text: "Preview shows the last saved routing. Save to refresh it.",
          })
        : null,
    );

    parts.push(
      card(
        "Core roles",
        "Planner and reviewer can use the same model as workers or a different one.",
        el(
          "div",
          { class: "settings-field-grid" },
          planner,
          reviewer,
        ),
        el("div", { class: "settings-toggle-row" }, reviewerEnabled),
      ),
      workerSection,
      specialistSection,
      card("Fallback", "Optional backup model for provider failures.", fallback),
      preview,
    );
    return parts;
  }

  function specialistCatalog() {
    const seen = new Set();
    const list = [];
    for (const item of Array.isArray(settings.specialists)
      ? settings.specialists
      : []) {
      const name = typeof item === "string" ? item : item?.name;
      if (!name || seen.has(name)) continue;
      seen.add(name);
      list.push({
        name,
        description:
          typeof item === "object"
            ? item.description || item.title || ""
            : "",
      });
    }
    for (const name of Object.keys(routingDraft?.specialists || {})) {
      if (seen.has(name)) continue;
      seen.add(name);
      list.push({ name, description: "" });
    }
    return list;
  }

  function moveWorker(index, delta) {
    const target = index + delta;
    if (target < 0 || target >= routingDraft.workers.length) return;
    const [item] = routingDraft.workers.splice(index, 1);
    routingDraft.workers.splice(target, 0, item);
    routingErrors = [];
    render();
  }

  function removeWorker(index) {
    routingDraft.workers.splice(index, 1);
    routingErrors = [];
    render();
  }

  async function saveRouting() {
    if (routingSaving) return;
    ensureRoutingDraft();
    routingSaving = true;
    routingErrors = [];
    render();
    const draft = routingDraft;
    const payload = {
      planner: draft.planner || "",
      reviewer: draft.reviewer || "",
      reviewer_enabled: Boolean(draft.reviewer_enabled),
      workers: [...draft.workers],
      specialists: Object.fromEntries(
        Object.entries(draft.specialists).filter(
          ([name, target]) => name.trim() && String(target || "").trim(),
        ),
      ),
      fallback: draft.fallback || "",
    };
    try {
      await api("/api/routing", { method: "PUT", body: payload });
      routingBaseline = cloneRouting(payload);
      routingDraft = cloneRouting(payload);
      notice = "Routing saved.";
      await loadSettings();
    } catch (err) {
      routingErrors = [err.message || "Could not save routing."];
    } finally {
      routingSaving = false;
      render();
    }
  }

  function fixModel(name) {
    const apply = () => {
      mode = "advanced";
      tab = "models";
      pending = null;
      const model = (settings.models || []).find((row) => row.name === name);
      if (model) startEditModel(model);
      render({ resetScroll: true });
      focusContent();
    };
    runGuarded(apply);
  }

  // ---------------------------------------------------------------------
  // Safe Start

  function renderSafetyTab() {
    return [
      el(
        "div",
        { class: "settings-tab-head" },
        el(
          "div",
          {},
          el("h3", { text: "Safe Start" }),
          el("p", {
            text: "Confirm providers are ready, try the offline demo, then start with the local safety lab.",
          }),
        ),
      ),
      ...renderSafetySection({ compact: false }),
    ];
  }

  function renderSafetySection({ compact = false } = {}) {
    const value = settings || {};
    const parts = [];
    const checklist = readyChecklist(value);
    const checklistNode = el(
      "ul",
      { class: "settings-checklist" },
      ...checklist.map((item) =>
        el(
          "li",
          { class: item.ok ? "ok" : "todo" },
          el("span", {
            class: "settings-check-mark",
            text: item.ok ? "✓" : "•",
            "aria-hidden": "true",
          }),
          el(
            "div",
            {},
            el("strong", { text: item.label }),
            el("small", { text: item.detail }),
          ),
        ),
      ),
    );

    const items = safeStartItems(value);
    const connectionChecks = items.length
      ? el(
          "div",
          { class: "settings-safety-connections" },
          ...items.map((item) => {
            const testing = Boolean(safety.testing[item.name]);
            const testMessage = safety.testMessages[item.name];
            return el(
              "div",
              { class: "settings-safety-row" },
              el(
                "div",
                { class: "settings-safety-row-head" },
                el(
                  "div",
                  { class: "settings-row-title" },
                  el("strong", { text: item.name }),
                  healthBadge(item.health),
                ),
                buttonNode(testing ? "Testing…" : "Test", {
                  id: `safety-test-${item.name}`,
                  dataFocus: `safety-test-${item.name}`,
                  className: "settings-btn settings-btn-small",
                  ariaLabel: `Test connection ${item.name}`,
                  disabled: testing,
                  onClick: () => testSafetyConnection(item.name),
                }),
              ),
              el(
                "small",
                {
                  class: item.ok ? "settings-hint" : "settings-warn-text",
                  text: item.warning || item.detail,
                },
              ),
              resultBanner(testMessage),
            );
          }),
        )
      : el("p", {
          class: "settings-empty",
          text: "No connections are referenced by routing yet. Save routing to see per-connection checks.",
        });

    const demoResult = safety.result;
    const demoNode = el(
      "div",
      { class: "settings-demo" },
      el("h4", { text: "Offline demo" }),
      el("p", {
        class: "settings-hint",
        text: "Runs the built-in safety demo in a temporary database and workspace. No API key and no network are needed.",
      }),
      actions(
        buttonNode(
          safety.running ? "Running offline demo…" : "Run offline demo",
          {
            id: "settings-demo-button",
            dataFocus: "settings-demo-button",
            className: "settings-btn settings-btn-primary",
            disabled: safety.running,
            onClick: runSafetyDemo,
          },
        ),
      ),
      safety.error ? banner(safety.error, "error") : null,
      demoResult
        ? el(
            "div",
            { class: "settings-banner ok", role: "status" },
            el("strong", {
              text: `Offline demo ${demoResult.status || "finished"}`,
            }),
            el(
              "div",
              { class: "settings-demo-grid" },
              el("span", { text: `Rounds: ${demoResult.rounds ?? 0}` }),
              el("span", { text: `LLM calls: ${demoResult.llm_calls ?? 0}` }),
              el("span", { text: `Tool calls: ${demoResult.tool_calls ?? 0}` }),
              el("span", { text: `Lab requests: ${demoResult.lab_requests ?? 0}` }),
              el("span", { text: `Offline: ${demoResult.offline ? "Yes" : "No"}` }),
              el("span", {
                text: `Elapsed: ${demoResult.elapsed_seconds ?? 0}s`,
              }),
              el("span", {
                text: `Blackboard: ${
                  demoResult.blackboard &&
                  Object.keys(demoResult.blackboard).length
                    ? Object.entries(demoResult.blackboard)
                        .map(([key, count]) => `${key}=${count}`)
                        .join(", ")
                    : "empty"
                }`,
              }),
            ),
          )
        : null,
    );

    parts.push(
      el(
        "section",
        { class: "settings-card settings-safety" },
        el(
          "div",
          { class: "settings-card-head" },
          el("h3", { text: "Ready checklist" }),
          el("p", {
            text: "Green marks are ready. Incomplete checks describe the next thing to fix.",
          }),
        ),
        checklistNode,
      ),
      el(
        "section",
        { class: "settings-card settings-safety" },
        el(
          "div",
          { class: "settings-card-head" },
          el("h3", { text: "Connections used by routing" }),
          el("p", {
            text: "Only connections referenced by the saved routing are listed here, with warnings that may need a test.",
          }),
        ),
        connectionChecks,
      ),
      el(
        "section",
        { class: "settings-card settings-safety" },
        demoNode,
      ),
    );

    if (!compact) {
      const legacy = value.legacy_env;
      const commands = el(
        "div",
        { class: "settings-commands" },
        el("h4", { text: "Start the safety lab" }),
        el(
          "div",
          { class: "settings-command-row" },
          el("code", {
            class: "settings-code",
            text: "lasr safety-lab --port 8766",
          }),
          copyButton("lasr safety-lab --port 8766"),
        ),
        el(
          "div",
          { class: "settings-command-row" },
          el("code", {
            class: "settings-code",
            text: "http://127.0.0.1:8766",
          }),
          copyButton("http://127.0.0.1:8766"),
        ),
        el("h4", { text: "First hunt against the lab" }),
        el(
          "div",
          { class: "settings-command-row" },
          el("code", {
            class: "settings-code",
            text: 'lasr hunt --target http://127.0.0.1:8766 --goal "Recon the safety lab and record one fact"',
          }),
          copyButton(
            'lasr hunt --target http://127.0.0.1:8766 --goal "Recon the safety lab and record one fact"',
          ),
        ),
        legacy?.active
          ? banner(
              legacy.message ||
                "Legacy LASR_LLM_* environment variables override saved routing for CLI hunts.",
              "warning",
            )
          : el("p", {
              class: "settings-hint",
              text: "Saved routing is used by default. Legacy LASR_LLM_* environment variables override it for CLI hunts when set.",
            }),
        el("p", {
          class: "settings-scope-warning",
          text: "Safety lab targets are loopback-only (127.0.0.1). Only point LASR at hosts you are authorized to test. Every request carries your identification header.",
        }),
      );
      parts.push(
        el(
          "section",
          { class: "settings-card settings-safety" },
          commands,
        ),
      );
    }
    return parts;
  }

  function copyButton(text) {
    return buttonNode("Copy", {
      className: "settings-btn settings-btn-small",
      ariaLabel: `Copy ${text}`,
      onClick: async () => {
        try {
          await navigator.clipboard?.writeText(text);
          notice = "Copied to clipboard.";
          renderFooter();
        } catch {
          notice = "Copy failed; select the command text manually.";
          renderFooter();
        }
      },
    });
  }

  async function testSafetyConnection(name) {
    if (safety.testing[name]) return;
    safety.testing[name] = true;
    delete safety.testMessages[name];
    render();
    try {
      const res = await api(`/api/connections/${segment(name)}/models`);
      safety.testMessages[name] = {
        tone: res.ok ? "ok" : "error",
        message: res.message,
      };
      await loadSettings();
    } catch (err) {
      safety.testMessages[name] = { tone: "error", message: err.message };
    } finally {
      safety.testing[name] = false;
      render();
    }
  }

  async function runSafetyDemo() {
    if (safety.running) return;
    safety.running = true;
    safety.error = "";
    safety.result = null;
    render();
    try {
      safety.result = await api("/api/safety-demo", {
        method: "POST",
        body: {},
      });
    } catch (err) {
      safety.error = err.message;
    } finally {
      safety.running = false;
      render();
    }
  }

  // ---------------------------------------------------------------------
  // Lifecycle

  async function open() {
    if (dialog.open) return;
    notice = "";
    pending = null;
    routingErrors = [];
    if (!settings) loading = true;
    dialog.showModal();
    render();
    await loadSettings();
    if (settings) {
      if (!settings.ready) {
        if (mode === "advanced") tab = firstIncompleteTab(settings);
      } else if (!TABS.includes(tab)) {
        tab = "connections";
      }
    }
    render({ resetScroll: true });
    focusContent();
  }

  function close() {
    if (!dialog.open) return;
    requestClose();
  }

  async function refresh() {
    if (dialog.open) return;
    await loadSettings();
    if (dialog.open) render();
  }

  async function retryLoad() {
    loading = true;
    loadError = "";
    render();
    await loadSettings();
    render({ resetScroll: true });
  }

  function destroy() {
    controller.abort();
  }

  // Persistent dialog listeners.
  dialog.addEventListener("cancel", (event) => {
    if (!dirtyNow()) {
      pending = null;
      return;
    }
    event.preventDefault();
    showConfirm(() => {
      resetDraftsForDiscard();
      pending = null;
      dialog.close();
    });
  }, { signal });

  dialog.addEventListener("click", (event) => {
    if (event.target !== dialog) return;
    const rect = dialog.getBoundingClientRect();
    const outside =
      event.clientX < rect.left ||
      event.clientX > rect.right ||
      event.clientY < rect.top ||
      event.clientY > rect.bottom;
    if (outside) requestClose();
  }, { signal });

  dialog.addEventListener("close", () => {
    pending = null;
    notice = "";
    connEditor = null;
    modelEditor = null;
    if (confirmBox) {
      confirmBox.hidden = true;
      confirmBox.replaceChildren();
    }
    if (footStatus) footStatus.textContent = "";
    if (trigger && !dialog.open) {
      try {
        trigger.focus({ preventScroll: true });
      } catch {
        /* ignore */
      }
    }
  }, { signal });

  for (const node of dialog.querySelectorAll("[data-close]")) {
    node.addEventListener("click", (event) => {
      event.preventDefault();
      requestClose();
    }, { signal });
  }

  return { open, close, refresh, destroy };
}
