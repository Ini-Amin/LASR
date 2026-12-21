import assert from "node:assert/strict";
import test from "node:test";
import {
  isDirty,
  maskedKeyHint,
  modelSearch,
  readyChecklist,
  routingSummary,
  safeStartItems,
} from "../src/lasr/dashboard_assets/settings.mjs";

test("modelSearch filters case-insensitively and supports token matching", () => {
  const models = ["Llama3", "qwen2.5-coder", "deep-model", { id: "gpt-4o" }];
  assert.deepEqual(modelSearch(models, ""), [
    "Llama3",
    "qwen2.5-coder",
    "deep-model",
    "gpt-4o",
  ]);
  assert.deepEqual(modelSearch(models, "QWEN"), ["qwen2.5-coder"]);
  assert.deepEqual(modelSearch(models, "qwen coder"), ["qwen2.5-coder"]);
  assert.deepEqual(modelSearch(models, "  "), modelSearch(models, ""));
  assert.deepEqual(modelSearch(models, "missing"), []);
  assert.deepEqual(modelSearch(undefined, "x"), []);
  assert.deepEqual(modelSearch(["a-b", "a b"], "a"), ["a-b", "a b"]);
});

test("maskedKeyHint never reveals a key and explains blank semantics", () => {
  assert.equal(
    maskedKeyHint(undefined),
    "No API key saved. Leave blank for a local gateway.",
  );
  assert.equal(
    maskedKeyHint({ has_stored_key: false, api_key_env: "" }),
    "No API key saved. Leave blank for a local gateway.",
  );
  assert.equal(
    maskedKeyHint({ has_stored_key: true, api_key_env: "" }),
    "Key is saved. Leave blank to keep it; type a new value to replace it.",
  );
  assert.equal(
    maskedKeyHint({ has_stored_key: true, api_key_env: "MY_KEY" }),
    "Key is saved. Leave blank to keep it. Environment variable MY_KEY is also set and takes priority.",
  );
  assert.equal(
    maskedKeyHint({ has_stored_key: false, api_key_env: "MY_KEY" }),
    "Key comes from environment variable MY_KEY.",
  );
});

test("isDirty compares nested drafts and ignores undefined fields", () => {
  assert.equal(isDirty({ name: "a", key: "" }, { name: "a", key: "" }), false);
  assert.equal(isDirty({ name: "a", key: "" }, { name: "a", key: "x" }), true);
  assert.equal(
    isDirty(
      { workers: ["a", "b"], nested: { x: 1 } },
      { workers: ["b", "a"], nested: { x: 1 } },
    ),
    true,
  );
  assert.equal(isDirty({ a: 1, b: undefined }, { a: 1 }), false);
  assert.equal(isDirty(undefined, {}), false);
});

test("readyChecklist reports incomplete and ready states", () => {
  const empty = readyChecklist({});
  assert.deepEqual(
    empty.map((item) => item.key),
    ["connections", "models", "routing", "environment", "ready"],
  );
  assert.equal(empty.every((item) => item.ok === false), true);
  assert.match(empty[0].label, /connection/i);

  const partial = readyChecklist({
    connections: [{ name: "local", errors: [] }],
    models: [],
    routing: { planner: "", workers: [] },
    validation: { errors: ["Choose a planner."], missing_env: [] },
    ready: false,
    status_message: "Setup is incomplete: Choose a planner.",
  });
  const partialByKey = Object.fromEntries(
    partial.map((item) => [item.key, item]),
  );
  assert.equal(partialByKey.connections.ok, true);
  assert.equal(partialByKey.models.ok, false);
  assert.equal(partialByKey.routing.ok, false);
  assert.equal(partialByKey.environment.ok, true);
  assert.equal(partialByKey.ready.ok, false);
  assert.match(partialByKey.routing.detail, /Choose a planner/);

  const ready = readyChecklist({
    connections: [{ name: "local", errors: [] }],
    models: [{ name: "fast", errors: [] }],
    routing: { planner: "fast", workers: ["fast"] },
    validation: { errors: [], missing_env: [] },
    ready: true,
    status_message: "Ready. These settings will be used for the next hunt.",
  });
  assert.equal(ready.every((item) => item.ok === true), true);
});

test("safeStartItems checks only connections referenced by routing", () => {
  const settings = {
    connections: [
      {
        name: "local",
        health: "healthy",
        errors: [],
        api_key_env: "",
        env_present: false,
        last_check: { ok: true, message: "connected" },
      },
      {
        name: "cloud",
        health: "error",
        errors: [],
        api_key_env: "CLOUD_KEY",
        env_present: false,
        last_check: { ok: false, message: "missing env" },
      },
      {
        name: "unused",
        health: "error",
        errors: ["Unused broken connection"],
        api_key_env: "",
        env_present: false,
      },
    ],
    models: [
      { name: "fast", connection: "local" },
      { name: "deep", connection: "cloud" },
      { name: "spare", connection: "unused" },
    ],
    routing: {
      planner: "fast",
      reviewer: "fast",
      reviewer_enabled: true,
      workers: ["fast", "fast"],
      specialists: {},
      fallback: "",
    },
  };
  let items = safeStartItems(settings);
  assert.deepEqual(items.map((item) => item.name), ["local"]);
  assert.equal(items[0].ok, true);
  assert.equal(items[0].warning, "");

  items = safeStartItems({
    ...settings,
    routing: { ...settings.routing, workers: ["fast", "deep"], specialists: {} },
  });
  assert.deepEqual(
    items.map((item) => item.name),
    ["local", "cloud"],
  );
  const cloud = items.find((item) => item.name === "cloud");
  assert.equal(cloud.ok, false);
  assert.match(cloud.warning, /CLOUD_KEY/);
  assert.match(cloud.warning, /not set/);

  items = safeStartItems({
    ...settings,
    connections: [
      settings.connections[0],
      {
        ...settings.connections[1],
        api_key_env: "",
        env_present: false,
        last_check: { ok: false, message: "HTTP 401" },
      },
    ],
    routing: { ...settings.routing, workers: ["deep"] },
  });
  const localAfter = items.find((item) => item.name === "local");
  assert.equal(localAfter.ok, true);
  assert.equal(localAfter.warning, "");
  assert.match(items.find((item) => item.name === "cloud").warning, /401/);

  assert.deepEqual(safeStartItems({}), []);
});

test("routingSummary is a compact fallback description", () => {
  assert.equal(routingSummary(undefined), "No routing saved yet.");
  assert.equal(
    routingSummary({
      planner: "fast",
      reviewer: "deep",
      reviewer_enabled: true,
      workers: ["fast", "deep"],
      specialists: { injection: "deep" },
      fallback: "fast",
    }),
    "Planner: fast · Workers: fast, deep · Reviewer: deep · Specialists: injection · Fallback: fast",
  );
  assert.equal(
    routingSummary({
      planner: "fast",
      reviewer: "",
      reviewer_enabled: true,
      workers: ["fast"],
      specialists: {},
      fallback: "",
    }),
    "Planner: fast · Workers: fast · Reviewer: follows first worker",
  );
  assert.equal(
    routingSummary({
      planner: "fast",
      reviewer: "deep",
      reviewer_enabled: false,
      workers: ["fast"],
      specialists: {},
      fallback: "",
    }),
    "Planner: fast · Workers: fast · Reviewer: off",
  );
});
