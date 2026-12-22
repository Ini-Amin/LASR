import { answerReport, formatSavedReports, reportChanges, savedReport } from "./report-lookup.mjs";
import { graphPositions, graphSvg, graphViewBox } from "./workspace-graph.mjs";
import { createReview, reviewState } from "./review.mjs";
import { createInsights } from "./insights.mjs";
import { createAutonomous } from "./autonomous.mjs";
import { createSettings } from "./settings.mjs";
import {
  controlErrorMessage,
  controlSummary,
  controlsSignature,
} from "./controls.mjs";
const $ = (id) => document.getElementById(id);
const NS = "http://www.w3.org/2000/svg";
const paths = {
  route:
    "M4 5h10M14 5l3-3m-3 3 3 3M20 19H10M10 19l-3-3m3 3-3 3M4 5v7a7 7 0 0 0 7 7h9",
  queue: "M5 6h14M5 12h14M5 18h14M2 6h.1M2 12h.1M2 18h.1",
  controls:
    "M4 7h9m4 0h3M4 17h3m4 0h9M13 4v6M7 14v6",
  checkpoints: "M12 3v18m-6-6 6 6 6-6M6 9l6-6 6 6",
  insights: "M4 20V10m6 10V4m6 16v-7m5 7H2",
  coins:
    "M3 6a9 3 0 1 0 18 0a9 3 0 1 0-18 0M3 6v12c0 4 18 4 18 0V6M3 12c0 4 18 4 18 0",
  pulse: "M2 12h5l3-8 4 16 3-8h5",
  quality: "M5 3h14v18H5zM9 12l2 2 5-5",
  archive: "M3 4h18v5H3zM5 9v11h14V9m-9 4h4",
  shield:
    "M12 2 4 5v6c0 5 3.5 9 8 11 4.5-2 8-6 8-11V5z M8.5 11.5l2.5 2.5 4.5-5",
  chat: "M4 4h16v12H9l-5 4z",
  graph:
    "M4 12h6m4-6h6M14 18h6M10 12l4-6m-4 6 4 6M2 10h4v4H2zM18 4h4v4h-4zM18 16h4v4h-4z",
  terminal: "m5 7 4 4-4 4m6 1h7M3 3h18v18H3z",
  browser: "M3 4h18v16H3zM3 9h18M6 6.5h.1M9 6.5h.1",
  arrow: "M12 19V5m-6 6 6-6 6 6",
  expand: "M9 3H3v6m12-6h6v6M3 15v6h6m6 0h6v-6",
  workspace: "M3 3h18v18H3zM3 8h18M9 8v13",
  history: "M3 11a9 9 0 1 1 2 7M3 4v7h7M12 7v5l3 2",
  team: "M8 11a3 3 0 1 0 0-6 3 3 0 0 0 0 6zM2 20v-3c0-3 12-3 12 0v3M16 5a3 3 0 0 1 0 6M17 14c4 0 5 1 5 3v3",
  help: "M12 22a10 10 0 1 0 0-20 10 10 0 0 0 0 20zM9 9a3 3 0 0 1 6 0c0 2-3 2-3 5M12 17v.1",
  settings:
    "M12 15a3 3 0 1 0 0-6 3 3 0 0 0 0 6zM19.4 15a1.7 1.7 0 0 0 .3 1.9l.1.1a2 2 0 1 1-2.8 2.8l-.1-.1a1.7 1.7 0 0 0-1.9-.3 1.7 1.7 0 0 0-1 1.5V21a2 2 0 1 1-4 0v-.1a1.7 1.7 0 0 0-1.1-1.5 1.7 1.7 0 0 0-1.9.3l-.1.1a2 2 0 1 1-2.8-2.8l.1-.1a1.7 1.7 0 0 0 .3-1.9 1.7 1.7 0 0 0-1.5-1H3a2 2 0 1 1 0-4h.1a1.7 1.7 0 0 0 1.5-1.1 1.7 1.7 0 0 0-.3-1.9l-.1-.1a2 2 0 1 1 2.8-2.8l.1.1a1.7 1.7 0 0 0 1.9.3h.1a1.7 1.7 0 0 0 1-1.5V3a2 2 0 1 1 4 0v.1a1.7 1.7 0 0 0 1 1.5 1.7 1.7 0 0 0 1.9-.3l.1-.1a2 2 0 1 1 2.8 2.8l-.1.1a1.7 1.7 0 0 0-.3 1.9v.1a1.7 1.7 0 0 0 1.5 1H21a2 2 0 1 1 0 4h-.1a1.7 1.7 0 0 0-1.5 1z",
  folder: "M3 7h7l2 2h9v11H3zM3 7V4h7l2 3",
  chevron: "m9 5 7 7-7 7",
  refresh:
    "M20 10A8 8 0 0 0 6 5L3 8M3 3v5h5M4 14a8 8 0 0 0 14 5l3-3M21 21v-5h-5",
  panel: "M3 3h18v18H3zM15 3v18",
  search: "M10 17a7 7 0 1 0 0-14 7 7 0 0 0 0 14zM15 15l6 6",
  clock: "M12 22a10 10 0 1 0 0-20 10 10 0 0 0 0 20zM12 6v6l4 2",
  file: "M5 2h9l5 5v15H5zM14 2v6h5M9 12h6M9 16h6",
  check: "m5 12 4 4L19 6",
};

function el(tag, attrs = {}, ...children) {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(attrs)) {
    if (key === "text") node.textContent = String(value ?? "");
    else if (key === "class") node.className = value;
    else node.setAttribute(key, String(value));
  }
  for (const child of children.flat()) if (child != null) node.append(child);
  return node;
}

function icon(name) {
  const svg = document.createElementNS(NS, "svg");
  svg.setAttribute("viewBox", "0 0 24 24");
  svg.setAttribute("class", "icon");
  svg.setAttribute("aria-hidden", "true");
  const path = document.createElementNS(NS, "path");
  path.setAttribute("d", paths[name] || paths.file);
  svg.append(path);
  return svg;
}
document
  .querySelectorAll("[data-icon]")
  .forEach((n) => n.replaceChildren(icon(n.dataset.icon)));

// Keep only presentation choices in this tab. Never persist draft contents here.
const viewKey = "lasr:workspace-view:v1";
function readView() {
  try {
    const value = JSON.parse(sessionStorage.getItem(viewKey));
    return value && typeof value === "object" ? value : {};
  } catch {
    return {};
  }
}
const previousView = readView();
function rememberView() {
  try {
    sessionStorage.setItem(viewKey, JSON.stringify({
      mode: state.experienceMode,
      tab: state.view,
    }));
  } catch {
    // Browsers can disable storage. In-memory navigation still works.
  }
}

const state = {
  data: null,
  runId: new URLSearchParams(location.search).get("run_id") || "",
  agent: "all",
  view: [...document.querySelectorAll("[data-view]")].some(
    (tab) => tab.dataset.view === previousView.tab,
  ) ? previousView.tab : "chat",
  panel: "overview",
  review: reviewState(),
  graphNode: "",
  graphZoom: 1,
  graphPan: { x: 0, y: 0 },
  chatAgent: "reviewer",
  chatDrafts: new Map(),
  chatBusy: false,
  teamCatalog: null,
  huntBusy: false,
  steerDraft: "",
  controlBusy: false,
  controlError: "",
  controlNotice: "",
  search: "",
  finding: "",
  request: null,
  revision: 0,
  signature: "",
  expanded: new Set(),
  drafts: new Map(),
  experienceMode: [...document.querySelectorAll("[data-experience-mode]")].some(
    (mode) => mode.dataset.experienceMode === previousView.mode,
  ) ? previousView.mode : "pentest",
};
const extraAgents = {
  system: { id: "system", name: "LASR", title: "Session record", mascot: 14 },
  operator: { id: "operator", name: "You", title: "Operator", mascot: 13 },
};
const friendly = (value) => String(value || "").replaceAll("_", " ");
const statusText = (value) =>
  ({
    complete: "Session complete",
    recorded: "Recorded activity",
    not_used: "No recorded activity",
  })[value] || friendly(value);
const agents = () => state.data?.agents || [];
const agentFor = (id) =>
  agents().find((a) => a.id === id) ||
  extraAgents[id] || { ...extraAgents.system, name: id || "LASR" };
const mascot = (agent, large = false) =>
  el("span", {
    class: `mascot mascot-${Number.isInteger(agent.mascot) && agent.mascot >= 0 && agent.mascot < 16 ? agent.mascot : 15}${large ? " large" : ""}`,
    "aria-hidden": "true",
  });
const tag = (text, tone = "") =>
  el("span", {
    class: `tag ${["confirmed", "held", "complete", "high", "critical"].includes(tone) ? tone : ""}`,
    text,
  });
function stamp(value) {
  const date = new Date(value);
  if (!value || Number.isNaN(date.valueOf())) return el("time", { text: "—" });
  const now = new Date();
  const sameDay =
    date.getFullYear() === now.getFullYear() &&
    date.getMonth() === now.getMonth() &&
    date.getDate() === now.getDate();
  const time = date.toLocaleTimeString([], {
    hour: "2-digit",
    minute: "2-digit",
  });
  return el("time", {
    datetime: date.toISOString(),
    title: date.toLocaleString(),
    text: sameDay
      ? time
      : `${date.toLocaleDateString([], { month: "short", day: "numeric", year: "numeric" })}, ${time}`,
  });
}
function button(text, fn, className = "btn") {
  const node = el("button", { class: className, text });
  node.addEventListener("click", fn);
  return node;
}
let noticeTimer;
function announce(message) {
  clearTimeout(noticeTimer);
  $("announcement").textContent = message;
  noticeTimer = setTimeout(() => {
    $("announcement").textContent = "";
  }, 3600);
}
const review = createReview({
  el,
  icon,
  button,
  agentFor,
  mascot,
  state,
  renderDetails,
  openFinding,
  openRecord,
});
function openDialog(id) {
  const dialog = $(id);
  if (!dialog.open) dialog.showModal();
}
const insights = createInsights({
  el,
  icon,
  button,
  mascot,
  agentFor,
  openFinding,
  openDialog,
  showPanel,
});
const autonomous = createAutonomous({
  el,
  icon,
  button,
  mascot,
  agentFor,
  openDialog,
  openRecord: (id) => {
    if ($("autonomous-dialog").open) $("autonomous-dialog").close();
    openRecord(id);
  },
  openFinding,
});
for (const id of ["insights-button", "open-insights"])
  $(id).addEventListener("click", () => insights.open(state.data));
for (const id of ["autonomous-button", "open-autonomous"])
  $(id).addEventListener("click", () => autonomous.open(state.data));
const settingsDialog = createSettings({
  dialog: $("settings-dialog"),
  trigger: $("settings-button"),
  dot: $("settings-status-dot"),
});
$("settings-button").addEventListener("click", () => settingsDialog.open());
document
  .querySelectorAll("[data-close]")
  .forEach((node) =>
    node.addEventListener("click", () => {
      const owner = node.closest("dialog");
      if (owner && owner.id === "settings-dialog") return;
      owner?.close();
    }),
  );
document.querySelectorAll("dialog").forEach((dialog) =>
  dialog.addEventListener("click", (event) => {
    if (dialog.id === "settings-dialog") return;
    const r = dialog.getBoundingClientRect();
    if (
      event.target === dialog &&
      (event.clientX < r.left ||
        event.clientX > r.right ||
        event.clientY < r.top ||
        event.clientY > r.bottom)
    )
      dialog.close();
  }),
);

function empty(title, description, face = agentFor("system")) {
  return el(
    "div",
    { class: "empty-state" },
    face ? mascot(face) : null,
    el("h2", { text: title }),
    el("p", { text: description }),
  );
}

function chooseAgent(id) {
  state.agent = id;
  state.finding = "";
  state.view = "chat";
  rememberView();
  resetIntro();
  state.search = "";
  $("search").value = "";
  if ($("team-dialog").open) $("team-dialog").close();
  state.panel = id === "all" ? "overview" : "profile";
  document.querySelector(".workspace").classList.remove("tools-wide");
  state.chatAgent = id === "all" ? "reviewer" : id;
  render();
  announce(
    id === "all"
      ? "Showing all team activity."
      : `Showing ${agentFor(id).name}'s recorded activity.`,
  );
}

function renderTeam() {
  $("team-count").textContent = `${agents().length || 13} profiles`;
  const activityTotal =
    Number.isSafeInteger(state.data?.activity_total) && state.data.activity_total >= 0
      ? state.data.activity_total
      : 0;
  $("activity-count").textContent = activityTotal;
  $("activity-count-label").textContent =
    activityTotal === 1 ? "activity record" : "activity records";
  $("all-agents").title = state.data?.run_id
    ? `${activityTotal} recorded activity entries in the selected session`
    : "No session selected. Activity records appear after choosing a session.";
  $("all-agents").setAttribute(
    "aria-label",
    `Show everyone, ${activityTotal} activity ${activityTotal === 1 ? "record" : "records"}`,
  );
  $("all-agents").classList.toggle("active", state.agent === "all");
  $("all-agents").setAttribute(
    "aria-current",
    state.agent === "all" ? "true" : "false",
  );
  const cards = [];
  for (const agent of agents()) {
    const card = el(
      "button",
      {
        class: "directory-card",
        "aria-label": `${agent.name}, ${agent.title}`,
        "data-focus": `directory-${agent.id}`,
      },
      mascot(agent),
      el("strong", { text: agent.name }),
      el("small", { text: agent.title }),
      el("small", { text: statusText(agent.status) }),
      el("span", { class: `status-dot ${agent.status}` }),
    );
    card.addEventListener("click", () => chooseAgent(agent.id));
    cards.push(card);
  }

  $("directory").replaceChildren(...cards);
}

// At very short heights the whole main column scrolls.
function readingPane() {
  return matchMedia("(max-height: 560px)").matches
    ? $("content") : $("conversation-scroll");
}

function resetIntro() {
  $("intro-toggle").setAttribute("aria-expanded", "false");
  readingPane().scrollTop = 0;
}
$("intro-toggle").addEventListener("click", (event) => {
  const toggle = event.currentTarget;
  toggle.setAttribute("aria-expanded", String(toggle.getAttribute("aria-expanded") !== "true"));
});

function selectedSessionTitle(data = state.data) {
  return data?.run_id ? data.title || data.goal || "Untitled session" : "";
}

function renderHeader() {
  const data = state.data;
  const sessionTitle = selectedSessionTitle(data);
  $("session-name").textContent = sessionTitle || "Your workspace";
  $("session-switch").title = $("session-name").textContent;

  $("run-status").textContent = data?.run_id
    ? data.finished
      ? friendly(data.status).toUpperCase()
      : "RECORDED SESSION"
    : "NO SESSION";
  const selected = state.agent === "all" ? null : agentFor(state.agent);
  $("heading").textContent = selected
    ? `${selected.name}'s workspace`
    : sessionTitle || "A home for your research team.";
  $("description").textContent = selected
    ? selected.description
    : data?.run_id
      ? "Your team’s work, the evidence, and the conversation. All in one place."
      : "Your agents, their specialties, and the evidence behind their work.";
  const meta = [];
  if (data?.target) meta.push(el("span", {}, icon("folder"), data.target));
  if (data?.last_event_at)
    meta.push(
      el("span", {}, icon("clock"), "Last record ", stamp(data.last_event_at)),
    );
  $("session-meta").replaceChildren(...meta);
  $("findings-count").textContent = data?.findings.length || 0;
  $("clear-agent").hidden = !selected;
  $("intro-toggle").hidden = !data?.run_id;
  $("intro-title").textContent = $("heading").textContent;
  $("intro-toggle").setAttribute("aria-label", `Session details · ${$("heading").textContent}`);
  $("session-heading").hidden = !data;
  $("session-intro").hidden = !data;
  $("search").closest("label").hidden = !data?.run_id;
  document.querySelectorAll("[data-view]").forEach((node) => {
    const active = node.dataset.view === state.view;
    node.setAttribute("aria-selected", String(active));
    node.tabIndex = active ? 0 : -1;
  });
  $("view").setAttribute("aria-labelledby", `tab-${state.view}`);
}

const experienceModes = {
  plan: {
    label: "PLAN WORKSPACE",
    title: "Saved plan",
    detail: "Saved objectives and dependencies are ready to explore",
    agent: "planner",
  },
  pentest: {
    label: "PENTEST WORKSPACE",
    title: "Assessment record",
    detail: "Scope, tools, evidence and reports are in one workspace",
    agent: "generalist",
  },
  defense: {
    label: "DEFENSE WORKSPACE",
    title: "Defense record",
    detail: "Detection review, evidence and outcomes are ready to explore",
    agent: "reviewer",
  },
};

function renderExperience() {
  const mode = experienceModes[state.experienceMode] || experienceModes.pentest;
  const agent =
    state.agent === "all" ? agentFor(mode.agent) : agentFor(state.agent);
  // Include the sidebar and sibling dialogs in the same visual context.
  document.documentElement.dataset.experience = state.experienceMode;
  document.querySelector(".workspace").dataset.experience = state.experienceMode;
  $("experience-label").textContent = mode.label;
  const hasSession = Boolean(state.data?.run_id);
  $("presence-title").textContent = hasSession ? mode.title : "No session selected";
  $("presence-detail").textContent = hasSession
    ? mode.detail
    : state.data?.sessions?.length
      ? "Select a saved session to read its report."
      : "Saved reports will appear here when available.";
  $("presence-mascot").replaceChildren(mascot(agent));
  document.querySelectorAll("[data-experience-mode]").forEach((button) => {
    button.setAttribute(
      "aria-pressed",
      String(button.dataset.experienceMode === state.experienceMode),
    );
  });
}

// Use text nodes for matches so record text and queries are always literal.
function highlightMatches() {
  if (!state.search.trim()) return;
  const query = state.search.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const pattern = new RegExp(query, "giu");
  const nodes = $("view").querySelectorAll(
    ".message-text, .entry-meta strong, .entry-source, .chat-question, .saved-note p",
  );
  for (const element of nodes) {
    if (element.childElementCount) continue;
    const text = element.textContent;
    const fragment = document.createDocumentFragment();
    let start = 0;
    for (const match of text.matchAll(pattern)) {
      fragment.append(text.slice(start, match.index), el("mark", { text: match[0] }));
      start = match.index + match[0].length;
    }
    if (start) {
      fragment.append(text.slice(start));
      element.replaceChildren(fragment);
    }
  }
}

function renderActivity() {
  const data = state.data;
  if (!data?.run_id) {
    $("view-caption").textContent =
      state.view === "chat" ? "Conversation" : "Activity";
    const intro = empty(
      "Meet your research team.",
      "Explore the profiles of Atlas, Sage and the rest of the team.",
      null,
    );
    intro.prepend(
      el(
        "div",
        { class: "empty-team" },
        ...["planner", "recon", "reviewer"].map((id) => mascot(agentFor(id))),
      ),
    );
    if (data?.sessions?.length) {
      intro.append(button("Choose session", openSessionHistory, "btn primary"));
    }
    intro.append(button("Explore the team", () => openDialog("team-dialog")));
    $("view").replaceChildren(intro);
    return;
  }
  const items = data.activity.filter(
    (item) =>
      (state.agent === "all" || item.agent_id === state.agent) &&
      `${item.text} ${item.event_type} ${agentFor(item.agent_id).name}`
        .toLowerCase()
        .includes(state.search.toLowerCase()),
  );
  if (state.view === "activity") {
    const count = items.length === 1 ? "1 entry" : `${items.length} entries`;
    $("view-caption").textContent = [
      `${count} in time order`,
      data.activity_total > data.activity_limit &&
        `Latest ${data.activity_limit} of ${data.activity_total} records`,
    ].filter(Boolean).join(" · ");
  }
  if (!items.length) {
    $("view").replaceChildren(
      empty(
        state.search
          ? "No matching activity."
          : "No activity recorded here yet.",
        state.search
          ? "Try another search or show all agents."
          : "This profile is available, but has no matching activity in this session.",
        agentFor(state.agent),
      ),
    );
    return;
  }
  $("view").replaceChildren(
    ...items.map((item) => {
      const agent = agentFor(item.agent_id);
      const body = el(
        "div",
        { class: "entry-body" },
        el(
          "div",
          { class: "entry-meta" },
          el("strong", { text: agent.name }),
          el("span", { class: "role", text: agent.title }),
          stamp(item.created_at),
        ),
      );
      if (["message", "note", "summary", "error"].includes(item.kind)) {
        const expanded = Boolean(state.search) || state.expanded.has(item.seq);
        const long = item.text.length > 850;
        body.append(
          el("p", {
            class: "message-text",
            text: long && !expanded ? `${item.text.slice(0, 850)}…` : item.text,
          }),
        );
        if (long && !state.search)
          body.append(
            button(
              expanded ? "Show less" : "Read full entry",
              () => {
                if (expanded) state.expanded.delete(item.seq);
                else state.expanded.add(item.seq);
                renderView();
              },
              "text-button",
            ),
          );
      } else {
        const finding = data.findings.find((f) => f.id === item.finding_id);
        const task = agents()
          .flatMap((a) => a.tasks)
          .find((t) => t.id === item.intent_id);
        const card = el(
          finding ? "button" : "div",
          { class: `event-card${finding ? "" : " no-click"}` },
          icon(item.kind === "finding" ? "file" : "check"),
          el(
            "div",
            {},
            el("span", { class: "event-kind", text: item.kind }),
            el("strong", {
              text:
                item.kind === "assignment"
                  ? `${agent.title} assigned`
                  : item.text,
            }),
            el("small", {
              text:
                task?.title && task.title !== item.text
                  ? task.title
                  : item.intent_id || "Recorded in this session",
            }),
          ),
          item.status
            ? tag(
                friendly(item.status),
                item.status === "confirmed" ? "confirmed" : "",
              )
            : null,
          finding ? icon("chevron") : null,
        );
        if (finding)
          card.addEventListener("click", () => openFinding(finding.id));
        body.append(card);
      }
      body.append(
        el("div", {
          class: "entry-source",
          text: `#${item.seq} · ${item.event_type}`,
        }),
      );
      return el(
        "article",
        { class: "activity-entry", "data-seq": item.seq },
        mascot(agent),
        body,
      );
    }),
  );
}

function openFinding(id) {
  state.finding = id;
  showPanel("finding");
  if (state.view === "findings") renderFindings();
}
function renderFindings() {
  const findings = (state.data?.findings || []).filter(
    (f) =>
      (state.agent === "all" || f.agent_id === state.agent) &&
      `${f.title} ${f.description} ${f.status} ${f.severity}`
        .toLowerCase()
        .includes(state.search.toLowerCase()),
  );
  $("view-caption").textContent =
    `${findings.length} findings · Status from the session ledger`;
  if (!findings.length) {
    $("view").replaceChildren(
      empty(
        state.search ? "No matching findings." : "No findings recorded.",
        "Findings appear here when they have been recorded in the selected session.",
      ),
    );
    return;
  }
  $("view").replaceChildren(
    ...findings.map((finding) => {
      const row = el(
        "button",
        {
          class: `finding-row${state.finding === finding.id ? " active" : ""}`,
          "data-focus": `finding-${finding.id}`,
          "aria-label": `Inspect ${finding.title}`,
        },
        el(
          "div",
          { class: "finding-meta" },
          tag(
            friendly(finding.status),
            finding.status === "confirmed" ? "confirmed" : "held",
          ),
          tag(finding.severity, finding.severity),
          el("small", { text: agentFor(finding.agent_id).name }),
        ),
        el("h3", { text: finding.title }),
        el("p", {
          text:
            finding.description.slice(0, 170) ||
            "Open to inspect the recorded evidence.",
        }),
      );
      row.addEventListener("click", () => openFinding(finding.id));
      return row;
    }),
  );
}

function renderCoverage() {
  const matrix = state.data?.coverage || {};
  const rows = (matrix.rows || []).filter((r) =>
    r.toLowerCase().includes(state.search.toLowerCase()),
  );
  $("view-caption").textContent =
    `${rows.length} assets · Coverage for the entire session`;
  if (!rows.length) {
    $("view").replaceChildren(
      empty(
        "No matching coverage records.",
        "Coverage is derived from recorded observations. Empty cells do not indicate a successful test.",
      ),
    );
    return;
  }
  const columns = matrix.columns || [];
  const table = el(
    "table",
    {},
    el("caption", { class: "sr-only", text: "Recorded asset coverage" }),
    el(
      "thead",
      {},
      el(
        "tr",
        {},
        el("th", { scope: "col", text: "Asset" }),
        ...columns.map((c) => el("th", { scope: "col", text: friendly(c) })),
      ),
    ),
    el(
      "tbody",
      {},
      ...rows.map((row) =>
        el(
          "tr",
          {},
          el("td", { text: row }),
          ...columns.map((column) => {
            const status = matrix.cells?.[row]?.[column]?.status || "untested";
            return el("td", {
              class: `cell-${["tested", "finding", "blocked"].includes(status) ? status : "untested"}`,
              text: status,
            });
          }),
        ),
      ),
    ),
  );
  $("view").replaceChildren(
    el(
      "div",
      {
        class: "table-scroll",
        tabindex: "0",
        "aria-label": "Scrollable coverage table",
      },
      table,
    ),
    el("p", {
      class: "coverage-key",
      text: "Tested = an observation was recorded. Finding = a finding was linked. Blocked = work was blocked. Untested = no test record. These labels are not independent verification.",
    }),
  );
}

const noteKey = () => `lasr:review-notes:v1:${state.data?.run_id || ""}`;
function readNotes() {
  try {
    const raw = localStorage.getItem(noteKey());
    if (raw === null) return { notes: [], error: "" };
    const parsed = JSON.parse(raw);
    if (
      !Array.isArray(parsed) ||
      parsed.length > 50 ||
      parsed.some(
        (n) =>
          !n ||
          typeof n.id !== "string" ||
          typeof n.text !== "string" ||
          n.text.length > 6000 ||
          typeof n.at !== "string",
      )
    )
      throw new Error("Invalid note data");
    return { notes: parsed, error: "" };
  } catch {
    return {
      notes: [],
      error:
        "Saved notes could not be read. Check browser storage access; existing data has not been replaced.",
    };
  }
}
function writeNotes(notes) {
  try {
    localStorage.setItem(noteKey(), JSON.stringify(notes));
    return true;
  } catch {
    return false;
  }
}
function renderNotes() {
  $("view-caption").textContent =
    "Your private review notes · Stored in this browser";
  if (!state.data?.run_id) {
    $("view").replaceChildren(
      empty(
        "Choose a session first.",
        "Notes are saved separately for each recorded session.",
      ),
    );
    return;
  }
  const runId = state.data.run_id;
  const { notes, error } = readNotes();
  const form = el("form", { class: "note-form" });
  const textarea = el("textarea", {
    id: "review-note",
    maxlength: "6000",
    placeholder: "Keep a question, observation, or follow-up for this report…",
  });
  textarea.value = state.drafts.get(runId) || "";
  textarea.addEventListener("input", () =>
    state.drafts.set(runId, textarea.value),
  );
  const notice = el("p", { class: "inline-error", role: "alert", text: error });
  notice.hidden = !error;
  const submit = el("button", {
    type: "submit",
    class: "btn primary",
    text: "Save note",
  });
  submit.disabled = Boolean(error) || notes.length >= 50;
  form.append(
    el("label", { for: "review-note", text: "Leave a note for yourself" }),
    textarea,
    notice,
    el(
      "div",
      { class: "form-foot" },
      el("small", {
        text: `${notes.length}/50 notes · Not sent to agents or models`,
      }),
      submit,
    ),
  );
  form.addEventListener("submit", (event) => {
    event.preventDefault();
    const text = textarea.value.trim();
    if (!text) {
      textarea.focus();
      return;
    }
    // Re-read just before writing instead of saving a stale render-time copy.
    const current = readNotes();
    if (current.error || current.notes.length >= 50) {
      notice.hidden = false;
      notice.textContent =
        current.error || "This session has reached its 50-note limit.";
      return;
    }
    const note = {
      id: crypto.randomUUID(),
      text,
      at: new Date().toISOString(),
    };
    if (!writeNotes([...current.notes, note])) {
      notice.hidden = false;
      notice.textContent =
        "The note could not be saved. Your draft is still here; check available browser storage.";
      return;
    }
    const outsideFilter = !text.toLowerCase().includes(state.search.toLowerCase());
    if (outsideFilter) {
      state.search = "";
      $("search").value = "";
    }
    state.drafts.delete(runId);
    renderView();
    announce(outsideFilter ? "Note saved. Filter cleared to show it." : "Note saved in this browser.");
    $("review-note").focus();
  });
  const rendered = notes
    .filter((n) => n.text.toLowerCase().includes(state.search.toLowerCase()))
    .slice()
    .reverse()
    .map((note) => {
      const deleteFocus = `note-delete-${note.id}`;
      const remove = button(
        "Delete",
        () => {
          if (!confirm("Delete this saved review note?")) return;
          const current = readNotes();
          if (
            current.error ||
            !writeNotes(current.notes.filter((n) => n.id !== note.id))
          ) {
            notice.hidden = false;
            notice.textContent =
              current.error || "The note could not be deleted.";
            return;
          }
          renderView();
          $("review-note").focus();
          announce("Review note deleted.");
        },
        "text-button",
      );
      remove.dataset.focus = deleteFocus;
      return el(
        "article",
        { class: "saved-note" },
        el("p", { text: note.text }),
        el("footer", {}, stamp(note.at), remove),
      );
    });
  if (!error && state.search && !rendered.length) {
    rendered.push(el("p", { class: "detail-note", text: "No matching notes." }));
  }
  $("view").replaceChildren(form, ...rendered);
}

function section(title, ...children) {
  return el(
    "section",
    { class: "detail-section" },
    el("h3", { class: "section-label", text: title }),
    ...children,
  );
}
function stats(left, right) {
  return el(
    "div",
    { class: "stats-grid" },
    ...[left, right].map(([value, label]) =>
      el(
        "div",
        { class: "stat" },
        el("strong", { text: value }),
        el("small", { text: label }),
      ),
    ),
  );
}
function detailsList(rows) {
  return el(
    "dl",
    { class: "detail-list" },
    ...rows.map(([label, value]) =>
      el(
        "div",
        {},
        el("dt", { text: label }),
        el("dd", { text: value || "Not recorded" }),
      ),
    ),
  );
}

function buildDetails() {
  const finding = state.data?.findings.find((f) => f.id === state.finding);
  const frag = document.createDocumentFragment();
  if (finding) {
    frag.append(
      section(
        "FINDING DETAILS",
        el("h2", { text: finding.title }),
        el("p", { class: "detail-note", text: finding.description }),
      ),
      section(
        "RECORDED STATUS",
        detailsList([
          ["Status", friendly(finding.status)],
          ["Severity", finding.severity],
          ["Attributed to", agentFor(finding.agent_id).name],
          ["Verification method", finding.verification_method],
          ["Duplicate count", String(finding.duplicate_count || 0)],
        ]),
      ),
      section(
        "EVIDENCE",
        el("pre", {
          class: "evidence-text",
          text:
            finding.evidence_quote ||
            finding.evidence ||
            "No evidence text was recorded.",
        }),
        el("p", { class: "detail-note", text: "Evidence digest" }),
        el("pre", {
          class: "evidence-text",
          text: finding.evidence_sha256 || "No digest recorded.",
        }),
      ),
      el("p", {
        class: "detail-note",
        text: "A displayed status is a recorded claim, not a new verification. This review view does not replay requests.",
      }),
    );
    return frag;
  }
  const selected = state.agent === "all" ? null : agentFor(state.agent);
  if (selected) {
    frag.append(
      el(
        "section",
        { class: "profile-card" },
        mascot(selected),
        el("h2", { text: selected.name }),
        el("p", { class: "specialty", text: selected.title }),
        tag(
          statusText(selected.status),
          selected.status === "complete" ? "complete" : "",
        ),
        el("p", { text: selected.description }),
      ),
      section(
        "SESSION CONTRIBUTIONS",
        stats(
          [selected.messages || 0, "Activity entries"],
          [selected.tasks?.length || 0, "Recorded tasks"],
        ),
      ),
      section(
        "PROFILE",
        detailsList([
          ["Runtime key", selected.id],
          [
            "Type",
            selected.kind === "specialist"
              ? "Worker specialist profile"
              : "Runtime role",
          ],
          ["Model", selected.model],
          ["Worker slots", selected.workers?.join(", ")],
        ]),
      ),
      el("p", {
        class: "detail-note",
        text: "A mascot represents a role or specialist profile. Worker slots may be shared; this is not a process-health indicator.",
      }),
    );
    if (selected.tasks?.length)
      frag.append(
        section(
          "RECORDED TASKS",
          ...selected.tasks.map((task) =>
            el(
              "div",
              { class: "detail-task" },
              el("p", { text: task.title }),
              el("small", {
                text: `${friendly(task.status)} · ${task.facts_written} facts`,
              }),
            ),
          ),
        ),
      );
  }
  return frag;
}
function renderDetails() {
  $("open-review").disabled = !state.data?.run_id;
  const active = document.activeElement;
  const focused = active?.dataset.focus;
  const selection =
    active?.matches("input, textarea") && active.selectionStart != null
      ? [active.selectionStart, active.selectionEnd]
      : null;
  const scope = $("detail-dialog").open ? $("mobile-details") : $("details");
  $("details").replaceChildren(buildPanel());
  $("mobile-details").replaceChildren(buildPanel());
  if (focused) {
    const target = [...scope.querySelectorAll("[data-focus]")].find(
      (node) => node.dataset.focus === focused,
    );
    target?.focus({ preventScroll: true });
    if (selection && target?.setSelectionRange)
      target.setSelectionRange(...selection);
  }
  $("detail-title").textContent =
    state.panel === "overview"
      ? "Workspace"
      : state.panel === "profile"
        ? `${agentFor(state.agent).name} · Profile`
        : state.panel === "review"
          ? "Defense review"
          : state.panel === "opplan"
            ? "Assessment plan"
            : state.panel === "files"
              ? "Saved files"
              : state.panel === "controls"
                ? "Live controls"
                : friendly(state.panel);
}

function renderView() {
  if (state.view === "chat") renderChat();
  else if (state.view === "findings") renderFindings();
  else if (state.view === "coverage") renderCoverage();
  else if (state.view === "notes") renderNotes();
  else renderActivity();
  highlightMatches();
}
function selectSession(id) {
  // Keep the archive query, page and comparison picks for the return visit.
  $("sessions-dialog").close();
  state.runId = id;
  state.agent = "all";
  state.finding = "";
  state.search = "";
  state.view = "chat";
  rememberView();
  resetIntro();
  $("search").value = "";
  state.expanded.clear();
  state.panel = "overview";
  state.graphNode = "";
  state.graphZoom = 1;
  state.graphPan = { x: 0, y: 0 };
  state.chatAgent = "reviewer";
  state.steerDraft = "";
  state.controlBusy = false;
  state.controlError = "";
  state.controlNotice = "";
  document.querySelector(".workspace").classList.remove("tools-wide");
  const url = new URL(location.href);
  url.searchParams.set("run_id", id);
  history.replaceState(null, "", url);
  refresh(true);
}

async function readSavedReport(id, signal) {
  if (state.data?.run_id === id) return state.data;
  const response = await fetch(`/api/workspace?run_id=${encodeURIComponent(id)}`, {
    cache: "no-store",
    signal,
  });
  if (!response.ok) throw new Error("Report unavailable");
  return response.json();
}

// Session history is searched and paged on the server across the full ledger.
const historySelection = new Set();
const historyCache = new Map();
let historyRequest;
let reportRequest;
let shownReports = [];
const historyState = {
  query: "",
  page: 1,
  pages: 1,
  size: 5,
  rows: [],
  total: 0,
  sessionsTotal: 0,
  start: 0,
  loading: false,
  error: "",
};
function cacheHistoryRows(rows) {
  for (const row of rows || []) {
    if (!row?.id) continue;
    historyCache.set(row.id, {
      id: row.id,
      title: row.title || row.id,
      status: row.status || "recorded",
      updated_at: row.updated_at || "",
      events: Number.isSafeInteger(row.events) ? row.events : 0,
    });
  }
}
function cacheCurrentSession() {
  if (!state.data?.run_id) return;
  historyCache.set(state.data.run_id, {
    id: state.data.run_id,
    title: state.data.title || state.data.run_id,
    status: state.data.finished ? state.data.status || "finished" : "recorded",
    updated_at: state.data.last_event_at || "",
    events: state.data.last_seq || 0,
  });
}
function historyMeta(id) {
  if (state.data?.run_id === id)
    return {
      id,
      title: state.data.title || id,
      status: state.data.status || "finished",
      finished: Boolean(state.data.finished),
    };
  return historyCache.get(id) || { id, title: id, status: "recorded" };
}

function reportDate(value) {
  const date = new Date(value);
  if (!value || Number.isNaN(date.valueOf())) return "No date";
  return date.toLocaleDateString("en-GB", {
    day: "numeric", month: "short", year: "numeric",
  });
}

function updateHistorySelection() {
  const count = historySelection.size;
  const picks = $("history-picks");
  picks.hidden = !count;
  picks.replaceChildren(...[...historySelection].map((id, index) => {
    const meta = historyMeta(id);
    const title = meta.title || id;
    const duplicate = [...historySelection].some((other) => {
      if (other === id) return false;
      return (historyMeta(other).title || other) === title;
    });
    const name = duplicate ? id + " · " + title : title;
    const side = index === 0 ? "A" : "B";
    const remove = button("×", () => {
      historySelection.delete(id);
      updateHistorySelection();
      (picks.querySelector("button") || $("session-search")).focus();
    }, "pick-remove");
    remove.dataset.focus = `history-remove-${id}`;
    remove.setAttribute("aria-label", `Remove ${side} · ${name} · ${id}`);
    return el("div", { class: "history-pick", title: `${name} · ${id}` },
      el("b", { text: side }),
      el("span", { text: name }),
      remove,
    );
  }));
  $("history-clear").hidden = !count;
  $("history-compare").disabled = count !== 2;
  $("history-selection").textContent = count
    ? `${count} of 2 selected` : "Select two summaries";
  for (const check of $("sessions-list").querySelectorAll("input")) {
    check.checked = historySelection.has(check.value);
    check.disabled = !check.checked && count === 2;
    check.closest(".archive-row").classList.toggle("chosen", check.checked);
  }
}

function hasSummary(session) {
  return session.id === state.data?.run_id
    ? Boolean(state.data.finished)
    : session.status !== "recorded";
}

function historyRow(session) {
  const title = session.title || session.id;
  const label = `${title} · ${session.id}`;
  const selected = session.id === state.data?.run_id;
  const saved = hasSummary(session);
  const row = el("div", { class: "archive-row" });
  const open = el(
    "button",
    {
      class: "session-row",
      title: label,
      "data-focus": `history-open-${session.id}`,
    },
    el(
      "div",
      {},
      el("strong", { text: title }),
      el("small", {
        text: `${reportDate(session.updated_at)} · ${session.events} events · ${session.id}`,
      }),
    ),
    tag(friendly(session.status)),
  );
  if (selected) open.setAttribute("aria-current", "true");
  open.addEventListener("click", () => selectSession(session.id));
  if (saved) {
    const check = el("input", {
      type: "checkbox", value: session.id,
      "aria-label": `Compare ${label}`,
      "data-focus": `history-check-${session.id}`,
    });
    check.addEventListener("change", () => {
      if (check.checked && historySelection.size < 2)
        historySelection.add(session.id);
      else historySelection.delete(session.id);
      updateHistorySelection();
    });
    const report = button("", () => openReports([session.id]), "arc-open");
    report.dataset.focus = `history-summary-${session.id}`;
    report.append(icon("file"), el("span", { text: "Summary" }));
    report.title = "View and export summary";
    report.setAttribute("aria-label", `View and export summary for ${label}`);
    row.append(el("label", { class: "arc-check" }, check), open, report);
  } else {
    row.append(el("span"), open, el("small", { text: "No summary" }));
  }
  return row;
}

function renderSessions() {
  const active = document.activeElement;
  const focused =
    active?.closest("#sessions-dialog") && active.dataset?.focus
      ? active.dataset.focus
      : "";
  const result = historyState;
  const query = result.query.trim();
  const count = result.total;
  const noSessions = result.sessionsTotal === 0;
  const range = count
    ? `${result.start + 1}–${result.start + result.rows.length} of ${count}`
    : "0";
  const showResults = !result.loading && !result.error;
  $("history-range").textContent = result.loading
    ? "Reading sessions…"
    : showResults
      ? noSessions
        ? "0 sessions"
        : [
            `${range} ${query ? (count === 1 ? "match" : "matches") : "sessions"}`,
            query && `${result.sessionsTotal} sessions searched`,
          ].filter(Boolean).join(" · ")
      : "";
  $("history-page").textContent =
    showResults && !noSessions ? `Page ${result.page} of ${result.pages}` : "";
  $("history-pager").hidden = !showResults || noSessions;
  $("history-footer").hidden = !showResults || noSessions;
  $("history-prev").disabled = !showResults || result.page <= 1;
  $("history-next").disabled = !showResults || result.page >= result.pages;
  const list = $("sessions-list");
  const viewKey = `${result.query}|${result.page}|${result.size}|${result.loading}|${result.error}`;
  const scrollTop = list.dataset.historyKey === viewKey ? list.scrollTop : 0;
  list.dataset.historyKey = viewKey;
  list.setAttribute("aria-busy", String(result.loading));
  if (result.loading) {
    // Do not leave old rows actionable under the new search or page.
    list.replaceChildren();
  } else if (result.error) {
    const retry = button("Try again", () => loadHistory(), "arc-action");
    retry.dataset.focus = "history-retry";
    list.replaceChildren(
      el("p", { class: "arc-empty", role: "alert", text: result.error }),
      retry,
    );
  } else {
    list.replaceChildren(...result.rows.map(historyRow));
    if (!result.total) {
      list.append(el("p", {
        class: "arc-empty",
        text: query && !noSessions
          ? `No sessions match this search across all ${result.sessionsTotal} sessions.`
          : "No saved sessions yet.",
      }));
    }
  }
  list.scrollTop = scrollTop;
  updateHistorySelection();
  if (focused) {
    const target = [...$("sessions-dialog").querySelectorAll("[data-focus]")]
      .find((node) => node.dataset.focus === focused);
    if (target) target.focus({ preventScroll: true });
    else if (document.activeElement === document.body && $("sessions-dialog").open)
      $("session-search").focus({ preventScroll: true });
  }
}

async function loadHistory() {
  historyRequest?.abort();
  const controller = new AbortController();
  historyRequest = controller;
  const timeout = setTimeout(() => controller.abort(), 10000);
  historyState.loading = true;
  historyState.error = "";
  renderSessions();
  const params = new URLSearchParams({
    q: historyState.query,
    page: String(historyState.page),
    size: String(historyState.size),
  });
  try {
    const response = await fetch(`/api/sessions?${params}`, {
      cache: "no-store",
      signal: controller.signal,
    });
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    const data = await response.json();
    if (historyRequest !== controller) return;
    if (controller.signal.aborted) throw new Error("Session history timed out");
    if (!Array.isArray(data.sessions)) throw new Error("Invalid session history");
    historyState.loading = false;
    historyState.rows = data.sessions;
    historyState.total =
      Number.isSafeInteger(data.total) && data.total >= 0
        ? data.total
        : data.sessions.length;
    historyState.sessionsTotal =
      Number.isSafeInteger(data.sessions_total) && data.sessions_total >= 0
        ? data.sessions_total
        : historyState.total;
    historyState.pages =
      Number.isSafeInteger(data.pages) && data.pages >= 1 ? data.pages : 1;
    historyState.page =
      Number.isSafeInteger(data.page) && data.page >= 1
        ? Math.min(historyState.pages, data.page)
        : 1;
    historyState.start =
      Number.isSafeInteger(data.start) && data.start >= 0
        ? data.start
        : (historyState.page - 1) * historyState.size;
    cacheHistoryRows(historyState.rows);
    renderSessions();
  } catch {
    if (historyRequest !== controller) return;
    historyState.loading = false;
    historyState.error = controller.signal.aborted
      ? "Reading session history timed out. Try again."
      : "Session history could not be read. Check the local dashboard and try again.";
    renderSessions();
  } finally {
    clearTimeout(timeout);
    if (historyRequest === controller) historyRequest = null;
  }
}

function moveHistory(step) {
  const target = Math.min(
    historyState.pages,
    Math.max(1, historyState.page + step),
  );
  if (target === historyState.page) return;
  historyState.page = target;
  loadHistory();
}
$("history-prev").addEventListener("click", () => moveHistory(-1));
$("history-next").addEventListener("click", () => moveHistory(1));
$("history-size").addEventListener("change", () => {
  historyState.size = Number($("history-size").value) || 5;
  historyState.page = 1;
  loadHistory();
});
$("session-search").addEventListener("input", () => {
  historyState.query = $("session-search").value.slice(0, 200);
  historyState.page = 1;
  loadHistory();
});
$("history-clear").addEventListener("click", () => {
  historySelection.clear();
  updateHistorySelection();
  $("session-search").focus();
});
$("history-compare").addEventListener("click", () =>
  openReports([...historySelection]),
);

function reportCard(report, index, paired) {
  const labels = [
    ["Status", friendly(report.status)],
    ["Entries", report.entries],
    ["Contributors", report.contributors],
  ];
  return el(
    "article",
    { class: "arc-card" },
    el("div", { class: "arc-date" },
      paired ? el("b", { text: index ? "B" : "A" }) : icon("file"),
      reportDate(report.recorded),
    ),
    el("h3", { text: report.title }),
    el("small", { text: report.id }),
    el("dl", {}, ...labels.flatMap(([name, value]) => [
      el("dt", { text: name }), el("dd", { text: value ?? "—" }),
    ])),
    el("h4", { text: "Summary" }),
    el("p", { text: report.summary || "No summary was recorded." }),
  );
}

function showReports(reports) {
  shownReports = reports;
  const [a, b] = reports;
  const body = $("report-body");
  body.replaceChildren();
  if (b) {
    const changes = reportChanges(a, b);
    const delta = (n) => n == null ? "—" : n > 0 ? `+${n}` : String(n);
    body.append(el("div", { class: "arc-change" },
      el("strong", { text: "A → B" }),
      el("span", { text: `Entries  ${delta(changes.entries)}` }),
      el("span", { text: `Contributors  ${delta(changes.contributors)}` }),
      el("span", { text: `Summary  ${changes.summary.toLowerCase()}` }),
    ));
  }
  body.append(
    el("div", { class: "arc-grid" },
      ...reports.map((report, i) => reportCard(report, i, Boolean(b))),
    ),
    el("p", {
      class: "arc-hint",
      text: "Exports include the displayed report details. Private notes and chat history stay in your browser.",
    }),
  );
  body.scrollTop = 0;
  $("report-dialog").scrollTop = 0;
  $("report-swap").hidden = !b;
  $("report-download").hidden = false;
  $("export-result").textContent = "";
}

async function openReports(ids) {
  reportRequest?.abort();
  const controller = new AbortController();
  reportRequest = controller;
  shownReports = [];
  $("report-title").textContent = ids.length === 2 ? "Compare summaries" : "Report summary";
  $("report-export").textContent = ids.length === 2 ? "Export comparison" : "Export summary";
  $("report-download").hidden = true;
  $("export-result").textContent = "";
  $("report-body").replaceChildren(
    el("p", { class: "arc-empty", role: "status", text: "Reading saved reports…" }),
  );
  openDialog("report-dialog");
  $("report-dialog").scrollTop = 0;
  $("report-title").focus({ preventScroll: true });
  const timer = setTimeout(() => controller.abort(), 10000);
  try {
    const reports = await Promise.all(
      ids.map(async (id) => savedReport(await readSavedReport(id, controller.signal), id)),
    );
    if (reportRequest === controller) showReports(reports);
  } catch {
    if (reportRequest !== controller) return;
    controller.abort();
    $("report-body").replaceChildren(
      el("p", {
        class: "arc-empty", role: "alert",
        text: "A completed report could not be read. Check your selection or retry.",
      }),
      button("Try again", () => openReports(ids), "arc-action"),
    );
  } finally {
    clearTimeout(timer);
  }
}

$("report-dialog").addEventListener("close", () => {
  reportRequest?.abort();
  reportRequest = null;
  shownReports = [];
  $("report-body").replaceChildren();
});
$("report-swap").addEventListener("click", () => {
  if (shownReports.length !== 2) return;
  showReports([...shownReports].reverse());
  historySelection.clear();
  for (const report of shownReports) historySelection.add(report.id);
  updateHistorySelection();
});
$("report-export").addEventListener("click", () => {
  if (!shownReports.length) return;
  const format = $("report-format").value;
  const type = format === "json" ? "application/json" : "text/plain";
  const file = new Blob([formatSavedReports(shownReports, format)], {
    type: type + ";charset=utf-8",
  });
  const kind = shownReports.length === 2 ? "comparison" : "summary";
  const stamp = new Date().toISOString().replace(/[:.]/g, "-");
  const name = kind + "-" + stamp;
  const url = URL.createObjectURL(file);
  const link = el("a", { href: url, download: `LASR-${name}.${format}` });
  document.body.append(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(url), 30000);
  $("export-result").textContent = `Download requested · ${link.download}`;
});

function render() {
  insights.sync(state.data);
  autonomous.sync(state.data);
  cacheCurrentSession();
  const active = document.activeElement;
  const focused = active?.dataset.focus;
  const focusScope = active?.closest("#mobile-details, #details") || document;
  const inputId = active?.matches("input, textarea") ? active.id : "";
  const selection =
    inputId && active.selectionStart != null
      ? [active.selectionStart, active.selectionEnd]
      : null;
  renderTeam();
  renderHeader();
  renderExperience();
  renderView();
  renderDetails();
  renderComposer();
  if ($("sessions-dialog").open) renderSessions();
  if (focused)
    [...focusScope.querySelectorAll("[data-focus]")]
      .find((n) => n.dataset.focus === focused)
      ?.focus({ preventScroll: true });
  if (inputId && $(inputId)) {
    $(inputId).focus({ preventScroll: true });
    if (selection) $(inputId).setSelectionRange(...selection);
  }
}

function connection(text, status) {
  $("connection").textContent = text;
  $("connection").dataset.state = status;
}
async function refresh(changingSession = false) {
  const revision = ++state.revision;
  state.request?.abort();
  const controller = new AbortController();
  state.request = controller;
  const timeout = setTimeout(() => controller.abort("timeout"), 10000);
  $("refresh").disabled = true;
  if (changingSession) {
    // Clear the previous run immediately; a failed switch must not mislabel old data.
    state.review = reviewState();
    state.data = null;
    state.signature = "";
    render();
    $("view").replaceChildren(
      el("div", {
        class: "loading-state",
        text: "Reading the selected session…",
      }),
    );
    $("view-caption").textContent = "Reading saved records…";
    connection("Loading session…", "loading");
  }
  try {
    const query = state.runId
      ? `?run_id=${encodeURIComponent(state.runId)}`
      : "";
    const response = await fetch(`/api/workspace${query}`, {
      cache: "no-store",
      signal: controller.signal,
    });
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    const data = await response.json();
    if (revision !== state.revision) return;
    if (
      !Array.isArray(data.agents) ||
      !Array.isArray(data.activity) ||
      !Array.isArray(data.findings)
    )
      throw new Error("Invalid workspace response");
    const signature = JSON.stringify([
      data.run_id,
      data.last_seq,
      data.sessions.map((s) => s.last_seq),
      controlsSignature(data.controls),
    ]);
    if (data.run_id !== state.data?.run_id) {
      state.review = reviewState();
      state.steerDraft = "";
      state.controlBusy = false;
      state.controlError = "";
      state.controlNotice = "";
    }
    state.data = data;
    if (state.agent !== "all" && !agents().some((a) => a.id === state.agent))
      state.agent = "all";
    $("error-banner").hidden = true;
    connection("API connected", "connected");
    if (signature !== state.signature) {
      state.signature = signature;
      render();
    }
  } catch (error) {
    if (revision !== state.revision) return;
    connection(state.data ? "Stale data" : "Disconnected", "error");
    $("error-banner").hidden = false;
    $("error-text").textContent = state.data
      ? "Could not refresh. Showing the last successful snapshot."
      : "Could not read the session. Check that the local dashboard is available.";
    if (!state.data) {
      $("view-caption").textContent = "Report unavailable";
      $("view").replaceChildren(
        empty(
          "The session is unavailable.",
          "Reconnect to the local dashboard, then try again.",
        ),
      );
    }
  } finally {
    clearTimeout(timeout);
    if (revision === state.revision) {
      state.request = null;
      $("refresh").disabled = false;
    }
  }
}

function showHuntError(text) {
  const node = $("hunt-error");
  if (!node) return;
  node.hidden = !text;
  node.textContent = text || "";
}

function renderHuntDialog() {
  const catalog = state.teamCatalog;
  const status = $("hunt-provider-status");
  const box = $("hunt-agents");
  const submit = $("hunt-submit");
  if (!catalog) {
    status.textContent = "Loading providers…";
    submit.disabled = true;
    submit.textContent = "Start hunt";
    return;
  }
  if (catalog.provider_ready) {
    const models = (catalog.models || [])
      .map((row) => row.name)
      .filter(Boolean);
    status.textContent = models.length
      ? `Provider ready · ${models.join(", ")}`
      : "Provider ready";
  } else {
    const errors = (catalog.provider_errors || []).filter(Boolean);
    status.textContent = errors.length
      ? `Provider not ready · ${errors.join("; ")}`
      : "Provider not ready · configure a provider in Settings";
  }
  const fixed = (catalog.agents || []).filter((agent) => !agent.selectable);
  if (fixed.length && $("hunt-fixed")) {
    $("hunt-fixed").textContent = `${fixed
      .map((agent) => `${agent.title || agent.id} ${agent.name}`)
      .join(" and ")} always included.`;
  }
  const previous = new Set(
    [...box.querySelectorAll("input:checked")].map((input) => input.value),
  );
  const options = (catalog.agents || [])
    .filter((agent) => agent.selectable)
    .map((agent) => {
      const input = el("input", {
        type: "checkbox",
        value: agent.id,
        "data-focus": `hunt-agent-${agent.id}`,
      });
      input.checked = previous.size
        ? previous.has(agent.id)
        : agent.id === "generalist";
      return el(
        "label",
        { class: "hunt-agent-option" },
        input,
        mascot(agent),
        el(
          "span",
          { class: "hunt-agent-text" },
          el("strong", { text: agent.name }),
          el("small", { text: agent.title }),
        ),
      );
    });
  box.replaceChildren(...options);
  submit.disabled = !catalog.provider_ready || state.huntBusy;
  submit.textContent = state.huntBusy ? "Starting…" : "Start hunt";
}

async function openHuntDialog() {
  showHuntError("");
  $("hunt-provider-status").textContent = "Loading providers…";
  $("hunt-submit").disabled = true;
  $("hunt-submit").textContent = "Start hunt";
  openDialog("hunt-dialog");
  try {
    const response = await fetch("/api/team", { cache: "no-store" });
    let catalog = null;
    try {
      catalog = await response.json();
    } catch {
      catalog = null;
    }
    if (!response.ok || !catalog)
      throw new Error(catalog?.error || `HTTP ${response.status}`);
    state.teamCatalog = catalog;
    renderHuntDialog();
    $("hunt-goal").focus();
  } catch (error) {
    $("hunt-provider-status").textContent = "Team catalog unavailable";
    showHuntError(error?.message || "Could not load the team catalog.");
  }
}

async function openLaunchedRun(id) {
  state.runId = id;
  state.agent = "all";
  state.finding = "";
  state.search = "";
  state.view = "chat";
  rememberView();
  resetIntro();
  $("search").value = "";
  state.expanded.clear();
  state.panel = "overview";
  state.graphNode = "";
  state.graphZoom = 1;
  state.graphPan = { x: 0, y: 0 };
  state.chatAgent = "reviewer";
  state.steerDraft = "";
  state.controlBusy = false;
  state.controlError = "";
  state.controlNotice = "";
  document.querySelector(".workspace").classList.remove("tools-wide");
  const url = new URL(location.href);
  url.searchParams.set("run_id", id);
  history.replaceState(null, "", url);
  connection("Starting hunt…", "loading");
  for (let attempt = 0; attempt < 24; attempt += 1) {
    try {
      const response = await fetch(
        `/api/workspace?run_id=${encodeURIComponent(id)}`,
        { cache: "no-store" },
      );
      if (response.ok) break;
    } catch {
      // Hunt startup can take a moment before the first event lands.
    }
    await new Promise((resolve) => setTimeout(resolve, 250));
  }
  await refresh(true);
}

$("hunt-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  if (state.huntBusy) return;
  const goal = $("hunt-goal").value.trim();
  if (!goal) {
    showHuntError("Goal is required.");
    $("hunt-goal").focus();
    return;
  }
  const agents = [...$("hunt-agents").querySelectorAll("input:checked")].map(
    (input) => input.value,
  );
  const target = $("hunt-target").value.trim();
  if (!target) {
    showHuntError("Target URL is required.");
    $("hunt-target").focus();
    return;
  }
  let parsedTarget = null;
  try {
    parsedTarget = new URL(target);
  } catch {
    parsedTarget = null;
  }
  if (
    !parsedTarget ||
    !["http:", "https:"].includes(parsedTarget.protocol) ||
    !parsedTarget.hostname
  ) {
    showHuntError("Target must be an absolute http:// or https:// URL.");
    $("hunt-target").focus();
    return;
  }
  const workers = Number($("hunt-workers").value) || 2;
  const maxRounds = Number($("hunt-rounds").value) || 3;
  const body = {
    goal,
    target,
    workers,
    max_rounds: maxRounds,
  };
  if (agents.length) body.agents = agents;
  state.huntBusy = true;
  showHuntError("");
  renderHuntDialog();
  try {
    const launched = await postControl("/api/hunt", body);
    if (!launched?.run_id) throw new Error("Hunt did not return a run id.");
    $("hunt-dialog").close();
    $("hunt-goal").value = "";
    $("hunt-target").value = "";
    announce(
      `Hunt started with ${(launched.agents || []).join(", ") || "the selected team"}.`,
    );
    await openLaunchedRun(launched.run_id);
  } catch (error) {
    showHuntError(error?.message || "Could not start the hunt.");
  } finally {
    state.huntBusy = false;
    if (state.teamCatalog) renderHuntDialog();
  }
});

$("new-hunt-button").addEventListener("click", openHuntDialog);
$("team-start-hunt").addEventListener("click", () => {
  if ($("team-dialog").open) $("team-dialog").close();
  openHuntDialog();
});
$("all-agents").addEventListener("click", () => chooseAgent("all"));
$("clear-agent").addEventListener("click", () => chooseAgent("all"));
$("home").addEventListener("click", () => chooseAgent("all"));
for (const id of ["directory-button", "chat-agent"])
  $(id).addEventListener("click", () => openDialog("team-dialog"));
function openSessionHistory() {
  openDialog("sessions-dialog");
  loadHistory();
}
for (const id of ["sessions-button", "session-switch"])
  $(id).addEventListener("click", openSessionHistory);
$("help-button").addEventListener("click", () => openDialog("help-dialog"));
$("open-review").addEventListener("click", () => showPanel("review"));
document.querySelectorAll("[data-experience-mode]").forEach((button) =>
  button.addEventListener("click", () => {
    state.experienceMode = button.dataset.experienceMode;
    rememberView();
    state.panel = "overview";
    document.querySelector(".workspace").classList.remove("tools-wide");
    renderExperience();
    renderDetails();
    renderComposer();
  }),
);
document
  .querySelectorAll("[data-panel-target]")
  .forEach((button) =>
    button.addEventListener("click", () =>
      showPanel(button.dataset.panelTarget),
    ),
  );
const workspaceForTools = document.querySelector(".workspace");
const toolsOpener = $("open-details");
const toolsDialog = $("detail-dialog");
const compactTools = matchMedia("(max-width:980px)");
let toolsOpenedFromOpener = false;

function syncToolsOpener() {
  const compact = compactTools.matches;
  toolsOpener.setAttribute("aria-controls", compact ? toolsDialog.id : "workspace-tools");
  const expanded = compact
    ? toolsDialog.open
    : !workspaceForTools.classList.contains("tools-hidden");
  toolsOpener.setAttribute("aria-expanded", String(expanded));
  toolsOpener.setAttribute(
    "title",
    expanded ? "Workspace tools" : "Show workspace tools",
  );
}
function restoreToolsFocusWhenLost() {
  const active = document.activeElement;
  if (
    (active === document.body || toolsDialog.contains(active)) &&
    !document.querySelector("dialog[open]")
  ) toolsOpener.focus({ preventScroll: true });
}
function syncToolsViewport() {
  if (!compactTools.matches && toolsDialog.open) {
    const active = document.activeElement;
    const ownedFocus = active === document.body || toolsDialog.contains(active);
    // The desktop uses the visible inspector, not the compact overlay.
    toolsDialog.close();
    if (ownedFocus) restoreToolsFocusWhenLost();
  }
  syncToolsOpener();
}
syncToolsOpener();
compactTools.addEventListener("change", syncToolsViewport);
const toolsVisibilityObserver = new MutationObserver(syncToolsOpener);
toolsVisibilityObserver.observe(workspaceForTools, { attributes: true, attributeFilter: ["class"] });
toolsVisibilityObserver.observe(toolsDialog, { attributes: true, attributeFilter: ["open"] });

toolsOpener.addEventListener("click", () => {
  workspaceForTools.classList.remove("tools-hidden");
  if (!compactTools.matches || toolsDialog.open) return;
  toolsOpenedFromOpener = true;
  // Preserve the native dialog return target even when pointer clicks do not focus a button.
  toolsOpener.focus({ preventScroll: true });
  openDialog("detail-dialog");
});
toolsDialog.addEventListener("close", () => {
  if (toolsDialog.open) return;
  const restoreFocus = toolsOpenedFromOpener;
  toolsOpenedFromOpener = false;
  if (restoreFocus) restoreToolsFocusWhenLost();
});
$("collapse-tools").addEventListener("click", () => {
  workspaceForTools.classList.add("tools-hidden");
  toolsOpener.focus({ preventScroll: true });
});
$("graph-button").addEventListener("click", () => showPanel("graph"));
$("search").addEventListener("input", () => {
  state.search = $("search").value.trim();
  renderView();
  const pane = readingPane();
  const caption = $("view-caption");
  // Keep the search field on screen while typing on a short display.
  const origin = pane === $("content")
    ? $("search").getBoundingClientRect().top - 6
    : caption.getBoundingClientRect().top - 6;
  pane.scrollTop = state.search
    ? pane.scrollTop + origin - pane.getBoundingClientRect().top
    : 0;
});
for (const id of ["refresh", "retry"])
  $(id).addEventListener("click", () => refresh());
document.querySelectorAll("[data-view]").forEach((tab) =>
  tab.addEventListener("click", () => {
    state.view = tab.dataset.view;
    rememberView();
    state.search = "";
    $("search").value = "";
    readingPane().scrollTop = 0;
    renderHeader();
    renderView();
    renderComposer();
  }),
);
document
  .querySelector("[role=tablist]")
  .addEventListener("keydown", (event) => {
    const tabs = [...document.querySelectorAll("[data-view]")];
    const index = tabs.indexOf(document.activeElement);
    if (
      index < 0 ||
      !["ArrowRight", "ArrowLeft", "Home", "End"].includes(event.key)
    )
      return;
    event.preventDefault();
    const next =
      event.key === "Home"
        ? 0
        : event.key === "End"
          ? tabs.length - 1
          : (index + (event.key === "ArrowRight" ? 1 : -1) + tabs.length) %
            tabs.length;
    tabs[next].click();
    tabs[next].focus();
  });
document.addEventListener("keydown", (event) => {
  if (
    event.key === "/" &&
    event.ctrlKey && !event.altKey && !event.metaKey &&
    !event.defaultPrevented && !event.isComposing && !event.repeat &&
    $("search").getClientRects().length &&
    !document.querySelector("dialog[open]") &&
    !event.target.closest?.("input, textarea, select, [contenteditable]:not([contenteditable=false])")
  ) {
    event.preventDefault();
    $("search").focus();
  }
});
window.addEventListener("storage", (event) => {
  if (event.key === noteKey() && state.view === "notes") renderView();
  if (event.key === chatKey() && state.view === "chat") renderView();
});
window.addEventListener("pagehide", () => state.request?.abort());
document.addEventListener("visibilitychange", () => {
  if (!document.hidden && !state.request) refresh();
});
let overviewSource = "";
function showPanel(panel) {
  const active = document.activeElement;
  const fromToolTab = Boolean(active?.closest(".tool-tab"));
  if (state.panel === "overview") {
    overviewSource = active?.closest("#details, #mobile-details")
      ? active.dataset.focus || "" : "";
  }
  if (state.panel !== panel) {
    state.graphZoom = 1;
    state.graphPan = { x: 0, y: 0 };
  }
  if (panel === "review" && state.experienceMode !== "defense") {
    state.experienceMode = "defense";
    rememberView();
    renderExperience();
    renderComposer();
  }
  state.panel = panel;
  const workspace = document.querySelector(".workspace");
  workspace.classList.remove("tools-hidden");
  workspace.classList.toggle(
    "tools-wide",
    ["opplan", "terminal", "browser", "graph", "files", "controls"].includes(panel),
  );
  renderDetails();
  document.querySelector(".inspector").scrollTop = 0;
  $("detail-dialog").scrollTop = 0;
  const compact = matchMedia("(max-width:980px)").matches;
  if (compact) openDialog("detail-dialog");
  const scope = compact ? $("mobile-details") : $("details");
  const back = panel === "overview" && overviewSource
    ? [...scope.querySelectorAll("[data-focus]")].find(
        (node) => node.dataset.focus === overviewSource,
      )
    : null;
  const toolTab = fromToolTab && panel !== "overview"
    ? scope.querySelector(".tool-tab.active")
    : null;
  const next = back || toolTab || scope.querySelector("button:not(:disabled)");
  next?.focus({ preventScroll: true });
  if (back) back.scrollIntoView({ block: "nearest" });
}
function changeGraphZoom(nextZoom) {
  const graph = state.data?.exploration || { nodes: [] };
  const { width, height } = graphPositions((graph.nodes || []).slice(0, 80));
  const current = graphViewBox(width, height, state.graphZoom, state.graphPan);
  const zoom = Math.min(
    1.8,
    Math.max(0.6, Math.round(nextZoom * 10) / 10),
  );
  const nextWidth = width / zoom;
  const nextHeight = height / zoom;
  const centerX = current.x + current.width / 2;
  const centerY = current.y + current.height / 2;
  state.graphZoom = zoom;
  state.graphPan = {
    x: Math.min(
      Math.max(0, width - nextWidth),
      Math.max(0, centerX - nextWidth / 2),
    ),
    y: Math.min(
      Math.max(0, height - nextHeight),
      Math.max(0, centerY - nextHeight / 2),
    ),
  };
  renderDetails();
}
function toolCard(title, name, content, panel, caption = "") {
  const card = el(
    "button",
    { class: "tool-card", "aria-label": `Open ${title}` },
    el("div", { class: "tool-card-label" }, icon(name), title, icon("expand")),
    content,
    caption ? el("div", { class: "tool-caption", text: caption }) : null,
  );
  card.dataset.focus = "overview-" + panel;
  card.addEventListener("click", () => showPanel(panel));
  return card;
}
function terminalPreview() {
  const records = state.data?.tool_activity || [];
  const box = el("div", { class: "terminal-preview" });
  box.append(
    el("div", {
      class: "terminal-preview-label",
      text: state.data?.run_id
        ? "Terminal · recorded session"
        : "Terminal · no session selected",
    }),
    el("div", {
      class: "terminal-line line-good",
      text: "lasr / session activity",
    }),
  );
  if (!records.length)
    box.append(el("div", { text: "No tool events recorded." }));
  for (const r of records.slice(-3))
    box.append(
      el("div", {
        class: `terminal-line${r.phase === "result" ? " line-good" : ""}`,
        text: `${r.phase === "result" ? "↳" : "›"} ${r.tool} · ${r.phase === "result" ? "result recorded" : "call recorded"}`,
      }),
    );
  return box;
}

function recordedTasks() {
  return agents().flatMap((agent) =>
    (agent.tasks || []).map((task) => ({ ...task, agent })),
  );
}

function planPreview() {
  const tasks = recordedTasks();
  return el(
    "div",
    { class: "plan-preview" },
    ...(tasks.length
      ? tasks
          .slice(0, 3)
          .map((task) =>
            el(
              "div",
              { class: "plan-preview-item" },
              el("span", { text: task.title || "Recorded objective" }),
            ),
          )
      : [
          el(
            "div",
            { class: "plan-preview-item" },
            el("span", { text: "No saved objectives in this session" }),
          ),
        ]),
  );
}

function missionDocument() {
  const tasks = recordedTasks();
  return el(
    "section",
    { class: "mission-document" },
    el(
      "header",
      { class: "mission-document-head" },
      icon("route"),
      el("span", { text: "ASSESSMENT PLAN · SAVED SESSION" }),
    ),
    el(
      "div",
      { class: "mission-document-body" },
      el(
        "div",
        {},
        el("h3", { text: "Objective" }),
        el("p", {
          text:
            state.data?.goal ||
            "Choose a session to inspect its recorded mission objective.",
        }),
      ),
      el(
        "div",
        {},
        el("h3", { text: "Recorded scope" }),
        el("p", {
          text:
            state.data?.target || "No scope label was saved for this session.",
        }),
      ),
      el(
        "div",
        {},
        el("h3", { text: "Objectives" }),
        tasks.length
          ? el(
              "ol",
              {},
              ...tasks.map((task) =>
                el("li", {
                  text: `${task.title || "Recorded objective"} · ${friendly(task.status || "recorded")}`,
                }),
              ),
            )
          : el("p", { text: "No task objectives were recorded." }),
      ),
      el(
        "div",
        {},
        el("h3", { text: "Workspace note" }),
        el("p", {
          text: "This view organizes saved session information for review. It does not start tools or change the session.",
        }),
      ),
    ),
  );
}

function browserSurface() {
  const browser = state.data?.browser;
  const actions = Array.isArray(browser?.actions) ? browser.actions : [];
  const screenshots = Array.isArray(browser?.screenshots)
    ? browser.screenshots
    : [];
  const total = Number.isSafeInteger(browser?.total)
    ? browser.total
    : actions.length;
  const header = el(
    "header",
    { class: "browser-chrome" },
    el("i", { "aria-hidden": "true" }),
    el("span", {
      text: actions.length
        ? `Browser · ${total} recorded action${total === 1 ? "" : "s"}`
        : "Browser · saved session view",
    }),
  );
  if (!actions.length) {
    return el(
      "section",
      { class: "browser-surface" },
      header,
      el(
        "div",
        { class: "browser-canvas" },
        el(
          "div",
          {},
          icon("browser"),
          el("strong", { text: "No browser recording connected." }),
          el("p", {
            text: "Recorded browser actions and screenshots appear here after a hunt uses the browser tool.",
          }),
        ),
      ),
    );
  }
  const runId = state.data?.run_id || "";
  const frag = document.createDocumentFragment();
  frag.append(header);
  if (screenshots.length) {
    const gallery = el("div", {
      class: "browser-screenshots",
      "aria-label": "Recorded screenshots",
    });
    for (const shot of screenshots) {
      const src = `/api/evidence/${encodeURIComponent(shot.evidence_sha256)}?run_id=${encodeURIComponent(runId)}`;
      const meta = el(
        "div",
        { class: "browser-shot-meta" },
        el("strong", { text: shot.url || "Screenshot" }),
        el("small", {}, shot.worker_id ? `Worker ${shot.worker_id}` : "Browser", " ", stamp(shot.created_at)),
      );
      gallery.append(
        el(
          "figure",
          { class: "browser-shot" },
          el(
            "a",
            { href: src, target: "_blank", rel: "noopener noreferrer" },
            el("img", {
              src,
              alt: shot.url ? `Screenshot of ${shot.url}` : "Browser screenshot",
              loading: "lazy",
            }),
          ),
          meta,
        ),
      );
    }
    frag.append(gallery);
  }
  const list = el("ol", { class: "browser-actions" });
  for (const action of actions.slice().reverse()) {
    list.append(
      el(
        "li",
        { class: "browser-action" },
        el("strong", { text: action.action || "action" }),
        el("span", { class: "browser-action-url", text: action.url || "—" }),
        el(
          "small",
          {},
          action.worker_id ? `Worker ${action.worker_id}` : "Recorded",
          action.error ? ` · ${action.error}` : "",
          " ",
          stamp(action.created_at),
        ),
      ),
    );
  }
  frag.append(
    el(
      "div",
      { class: "browser-actions-wrap" },
      el("h3", { class: "section-label" }, "RECORDED ACTIONS"),
      list,
    ),
  );
  return el("section", { class: "browser-surface" }, frag);
}

function epochStamp(seconds) {
  return Number.isFinite(seconds) && seconds > 0
    ? stamp(seconds * 1000)
    : el("time", { text: "—" });
}

async function postControl(path, body) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort("timeout"), 10000);
  let response;
  try {
    response = await fetch(path, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
      signal: controller.signal,
    });
  } catch (error) {
    if (controller.signal.aborted) throw new Error("Control request timed out");
    throw error;
  } finally {
    clearTimeout(timer);
  }
  let payload = null;
  try {
    payload = await response.json();
  } catch {
    payload = null;
  }
  if (!response.ok)
    throw new Error(controlErrorMessage(response.status, payload));
  return payload || {};
}

async function decideControl(requestId, approved) {
  if (state.controlBusy) return;
  state.controlBusy = true;
  state.controlError = "";
  state.controlNotice = "";
  renderDetails();
  try {
    await postControl(`/api/approvals/${encodeURIComponent(requestId)}`, {
      approved,
      reason: "workspace operator decision",
    });
    state.controlNotice = approved
      ? `Approval recorded for ${requestId}.`
      : `Denial recorded for ${requestId}.`;
    announce(state.controlNotice);
  } catch (error) {
    state.controlError = `Could not record the decision: ${error.message}`;
  } finally {
    state.controlBusy = false;
    renderDetails();
    await refresh();
  }
}

async function queueControl(command, text = "") {
  if (state.controlBusy) return;
  state.controlBusy = true;
  state.controlError = "";
  state.controlNotice = "";
  renderDetails();
  const runId = state.data?.run_id || "";
  try {
    await postControl("/api/steer", { command, text, run_id: runId });
    if (command === "message" && state.data?.run_id === runId)
      state.steerDraft = "";
    const labels = { pause: "Pause", resume: "Resume", stop: "Stop" };
    state.controlNotice =
      command === "message"
        ? "Message queued for the running hunt."
        : `${labels[command] || "Steering"} command queued.`;
    announce(state.controlNotice);
  } catch (error) {
    state.controlError = `Could not queue steering: ${error.message}`;
  } finally {
    state.controlBusy = false;
    renderDetails();
    await refresh();
  }
}

function controlsPreview() {
  if (!state.data?.controls?.available)
    return el("div", { class: "browser-preview", text: "Control queue unavailable" });
  const summary = controlSummary(state.data.controls);
  return el(
    "div",
    { class: "controls-preview" },
    el("span", {
      text: `${summary.approvalsTotal} pending approval${summary.approvalsTotal === 1 ? "" : "s"}`,
    }),
    el("span", {
      text: `${summary.steeringTotal} queued steering command${summary.steeringTotal === 1 ? "" : "s"}`,
    }),
  );
}

function controlsPanel() {
  const frag = document.createDocumentFragment();
  const controls = state.data?.controls;
  frag.append(
    el(
      "div",
      { class: "panel-title" },
      el("h2", { text: "Live controls" }),
      tag(controls?.available ? "File queue" : "Unavailable"),
    ),
  );
  if (!controls?.available) {
    frag.append(
      empty(
        "Live controls unavailable.",
        "The workspace API did not expose the shared control queue.",
      ),
    );
    return frag;
  }
  frag.append(
    el("p", {
      class: "detail-note",
      text: "Approve pending tools and queue steering commands in the shared file-based control plane. A running hunt consumes the queue; this workspace does not execute tools or start agents.",
    }),
  );
  if (state.controlError)
    frag.append(
      el("p", { class: "inline-error", role: "alert", text: state.controlError }),
    );
  if (state.controlNotice)
    frag.append(
      el("p", { class: "control-notice", role: "status", text: state.controlNotice }),
    );

  const approvals = controls.approvals?.pending || [];
  const approvalsTotal = controls.approvals?.pending_total ?? approvals.length;
  frag.append(
    el(
      "h3",
      { class: "section-label" },
      "PENDING APPROVALS",
      el("span", { text: String(approvalsTotal) }),
    ),
  );
  if (!approvals.length)
    frag.append(el("p", { class: "detail-note", text: "No approvals are waiting." }));
  if (approvalsTotal > approvals.length)
    frag.append(
      el("p", {
        class: "detail-note",
        text: `Showing the first ${approvals.length} of ${approvalsTotal} pending requests.`,
      }),
    );
  for (const item of approvals) {
    const card = el(
      "article",
      { class: "control-card" },
      el(
        "header",
        { class: "control-card-head" },
        el("strong", { text: item.tool || "tool" }),
        item.risk_level
          ? tag(
              friendly(item.risk_level),
              ["high", "critical"].includes(item.risk_level) ? item.risk_level : "",
            )
          : null,
      ),
      el("p", {
        class: "control-meta",
        text: `Request ${item.request_id || "unknown"}`,
      }),
    );
    if (item.arguments)
      card.append(el("pre", { class: "control-arguments", text: item.arguments }));
    const actions = el("div", { class: "control-actions" });
    const approve = button(
      "Approve",
      () => decideControl(item.request_id, true),
      "btn primary",
    );
    approve.setAttribute(
      "aria-label",
      `Approve ${item.tool || "tool"} request ${item.request_id}`,
    );
    approve.dataset.focus = `control-approve-${item.request_id}`;
    approve.disabled = state.controlBusy;
    const deny = button("Deny", () => decideControl(item.request_id, false), "btn");
    deny.setAttribute(
      "aria-label",
      `Deny ${item.tool || "tool"} request ${item.request_id}`,
    );
    deny.dataset.focus = `control-deny-${item.request_id}`;
    deny.disabled = state.controlBusy;
    actions.append(approve, deny);
    card.append(actions);
    frag.append(card);
  }

  const recent = (controls.approvals?.recent || []).slice().reverse().slice(0, 5);
  if (recent.length) {
    frag.append(el("h3", { class: "section-label" }, "RECENT APPROVAL DECISIONS"));
    frag.append(
      el(
        "ul",
        { class: "control-recent" },
        ...recent.map((item) =>
          el(
            "li",
            {},
            el("code", { text: `#${item.seq || 0}` }),
            el("span", {
              text: `${item.tool || "tool"} · ${item.approved ? "approved" : "denied"}`,
            }),
            item.created_at ? stamp(item.created_at) : null,
          ),
        ),
      ),
    );
  }

  frag.append(el("h3", { class: "section-label" }, "OPERATOR STEERING"));
  const steerActions = el("div", { class: "control-actions" });
  for (const [command, label] of [
    ["pause", "Pause"],
    ["resume", "Resume"],
    ["stop", "Stop"],
  ]) {
    const action = button(label, () => queueControl(command), "btn");
    action.setAttribute("aria-label", `${label} the running hunt`);
    action.dataset.focus = `control-${command}`;
    action.disabled = state.controlBusy;
    steerActions.append(action);
  }
  frag.append(
    el("p", {
      class: "detail-note",
      text: "Pause and resume apply before the next turn; stop ends the run with operator_stopped. Commands wait in the queue until a running hunt consumes them.",
    }),
    steerActions,
  );
  const form = el("form", { class: "control-form" });
  const input = el("input", {
    type: "text",
    class: "control-input",
    placeholder: "Message for the planner",
    "aria-label": "Message for the running hunt",
    maxlength: "500",
    autocomplete: "off",
  });
  input.value = state.steerDraft;
  input.dataset.focus = "control-message";
  input.addEventListener("input", () => {
    state.steerDraft = input.value;
    state.controlError = "";
  });
  const send = el("button", {
    type: "submit",
    class: "btn primary",
    text: "Send message",
    "aria-label": "Send steering message",
  });
  send.dataset.focus = "control-send";
  send.disabled = state.controlBusy;
  form.append(input, send);
  form.addEventListener("submit", (event) => {
    event.preventDefault();
    const text = input.value.trim();
    if (!text) {
      state.controlError = "Write a message before sending.";
      state.controlNotice = "";
      renderDetails();
      return;
    }
    queueControl("message", text);
  });
  frag.append(form);

  const steering = controls.steering?.pending || [];
  const steeringTotal = controls.steering?.pending_total ?? steering.length;
  frag.append(
    el(
      "h3",
      { class: "section-label" },
      "QUEUED STEERING",
      el("span", { text: String(steeringTotal) }),
    ),
  );
  if (!steering.length)
    frag.append(el("p", { class: "detail-note", text: "No commands are queued." }));
  if (steeringTotal > steering.length)
    frag.append(
      el("p", {
        class: "detail-note",
        text: `Showing the first ${steering.length} of ${steeringTotal} queued commands.`,
      }),
    );
  for (const item of steering) {
    const card = el(
      "article",
      { class: "control-card" },
      el(
        "header",
        { class: "control-card-head" },
        el("strong", { text: `Steering · ${friendly(item.command)}` }),
        epochStamp(item.created_at),
      ),
    );
    if (item.text) card.append(el("p", { class: "control-text", text: item.text }));
    card.append(
      el("p", { class: "control-meta", text: `Queued by ${item.by || "operator"}` }),
    );
    frag.append(card);
  }
  return frag;
}

function filesSurface() {
  const files = [
    ["Session summary", "Saved outcome and contributions"],
    ...(state.data?.findings || [])
      .slice(0, 5)
      .map((finding) => [
        finding.title,
        `${friendly(finding.status)} · ${finding.severity}`,
      ]),
  ];
  return el(
    "section",
    { class: "files-surface" },
    el(
      "header",
      { class: "files-head" },
      icon("folder"),
      el("span", { text: "SAVED REPORT FILES" }),
    ),
    el(
      "div",
      { class: "files-list" },
      ...files.map(([title, detail]) =>
        el(
          "div",
          { class: "files-row" },
          icon("file"),
          el(
            "div",
            {},
            el("strong", { text: title }),
            el("small", { text: detail }),
          ),
        ),
      ),
    ),
  );
}

function buildOverview() {
  const graph = state.data?.exploration;
  const frag = document.createDocumentFragment();
  if (state.data?.run_id) {
    const summary = el(
      "button",
      { class: "report-link summary-link", "data-focus": "overview-summary" },
      icon("file"),
      el("div", {},
        el("strong", { text: "Session summary" }),
        el("small", {
          text: state.data.finished ? "Read or export this summary" : "Saved overview",
        }),
      ),
      icon("chevron"),
    );
    summary.addEventListener("click", () => showPanel("summary"));
    frag.append(summary);
  }
  if (state.experienceMode === "defense" && state.data?.review && state.data.run_id)
    frag.append(
      toolCard(
        "Defense review",
        "shield",
        review.preview(state.data),
        "review",
      ),
    );
  if (state.experienceMode !== "defense") {
    frag.append(
      toolCard(
        "Assessment plan",
        "route",
        planPreview(),
        "opplan",
        "Saved objectives and dependencies",
      ),
    );
  }
  frag.append(
    toolCard(
      "Live controls",
      "controls",
      controlsPreview(),
      "controls",
      "Approvals & steering · Shared file queue",
    ),
  );
  frag.append(
    toolCard(
      "Terminal",
      "terminal",
      terminalPreview(),
      "terminal",
      "Tool event metadata · Read-only",
    ),
  );
  frag.append(
    toolCard(
      "Browser",
      "browser",
      el(
        "div",
        { class: "browser-preview" },
        icon("browser"),
        state.data?.browser?.total
          ? `${state.data.browser.total} recorded action${state.data.browser.total === 1 ? "" : "s"}`
          : "No recording connected",
      ),
      "browser",
    ),
  );
  frag.append(
    el(
      "h3",
      { class: "section-label" },
      "EXPLORATION",
      el("span", { text: `${graph?.nodes_total || 0} nodes` }),
    ),
  );
  frag.append(
    toolCard(
      "Exploration graph",
      "graph",
      graph?.nodes.length
        ? graphSvg(graph, { mini: true })
        : el("div", { class: "browser-preview", text: "No graph records yet" }),
      "graph",
      "Recorded tasks, tools & observations",
    ),
  );
  const active = agents().filter((a) => a.events);
  frag.append(
    el(
      "h3",
      { class: "section-label" },
      "SPECIALISTS",
      el("span", { text: agents().length }),
    ),
  );
  const strip = el(
    "button",
    { class: "team-strip", "aria-label": "Explore specialist profiles" },
    ...active.slice(0, 4).map((a) => mascot(a)),
    el("span", { text: `${active.length} contributed` }),
    icon("chevron"),
  );
  strip.addEventListener("click", () => openDialog("team-dialog"));
  frag.append(strip);
  if (state.data?.findings.length) {
    frag.append(el("h3", { class: "section-label" }, "FINDINGS",
      el("span", { text: state.data.findings.length }),
    ));
  }
  for (const f of (state.data?.findings || []).slice(0, 3)) {
    const b = el(
      "button",
      { class: "report-link" },
      icon("file"),
      el(
        "div",
        {},
        el("strong", { text: f.title }),
        el("small", { text: `${friendly(f.status)} · ${f.severity}` }),
      ),
      icon("chevron"),
    );
    b.dataset.focus = "overview-entry-" + f.id;
    b.addEventListener("click", () => openFinding(f.id));
    frag.append(b);
  }
  return frag;
}
function buildPanel() {
  if (state.panel === "overview") return buildOverview();
  const frag = document.createDocumentFragment();
  const back = button("← Workspace overview", () => {
    state.finding = "";
    showPanel("overview");
  }, "text-button panel-back");
  back.dataset.focus = "workspace-back";
  frag.append(back);
  if (state.panel === "review" && state.data?.review) {
    frag.append(review.panel(state.data));
    return frag;
  }
  const tabs = el("div", { class: "tool-tabs" });
  for (const [id, name, glyph] of [
    ["opplan", "Plan", "route"],
    ["terminal", "Terminal", "terminal"],
    ["browser", "Browser", "browser"],
    ["graph", "Graph", "graph"],
    ["files", "Files", "folder"],
    ["controls", "Controls", "controls"],
  ]) {
    if (id === "opplan" && state.experienceMode === "defense") continue;
    const b = el(
      "button",
      {
        class: `tool-tab${state.panel === id ? " active" : ""}`,
        "aria-pressed": String(state.panel === id),
        "data-focus": `tool-tab-${id}`,
      },
      icon(glyph),
      name,
    );
    b.addEventListener("click", () => showPanel(id));
    tabs.append(b);
  }
  frag.append(tabs);
  if (["profile", "finding"].includes(state.panel)) {
    frag.append(buildDetails());
    return frag;
  }
  if (state.panel === "opplan") {
    frag.append(
      el(
        "div",
        { class: "panel-title" },
        el("h2", { text: "Assessment plan" }),
        tag("Saved"),
      ),
      missionDocument(),
    );
    return frag;
  }
  if (state.panel === "browser") {
    frag.append(browserSurface());
    return frag;
  }
  if (state.panel === "terminal") {
    frag.append(
      el(
        "div",
        { class: "panel-title" },
        el("h2", { text: "Terminal" }),
        tag("Read-only · recorded"),
      ),
      el("p", {
        class: "detail-note",
        text: "Recorded event metadata only. No interactive shell is attached to this workspace; shell input, raw output, and browser control are not available here.",
      }),
    );
    const items = state.data?.tool_activity || [];
    frag.append(
      el("p", {
        class: "detail-note",
        text: `${items.length} of ${state.data?.tool_activity_total || 0} tool events shown`,
      }),
    );
    if (!items.length)
      frag.append(
        empty(
          "No tool events yet.",
          "Recorded calls and results will appear here when present in the selected session.",
        ),
      );
    for (const r of items.slice().reverse())
      frag.append(
        el(
          "article",
          { class: "tool-log-entry" },
          el(
            "header",
            {},
            mascot(agentFor(r.agent_id)),
            el("strong", { text: r.tool }),
          ),
          el(
            "div",
            { class: "meta" },
            `${agentFor(r.agent_id).name} · ${r.phase} recorded`,
            stamp(r.created_at),
          ),
          el("code", { text: `#${r.seq} · ${r.intent_id || "Session event"}` }),
        ),
      );
    return frag;
  }
  if (state.panel === "summary") {
    if (state.data?.finished)
      frag.append(button("View and export summary", () => openReports([state.data.run_id]), "btn primary"));
    frag.append(
      button("View session insights", () => {
        if ($("detail-dialog").open) $("detail-dialog").close();
        insights.open(state.data);
      }),
      section(
        "SESSION SUMMARY",
        el("h2", {
          text: selectedSessionTitle() || "No session selected",
        }),
        el("p", {
          class: "detail-note",
          text:
            state.data?.summary?.final_message || "No summary was recorded.",
        }),
      ),
      section(
        "RECORDED OUTCOMES",
        stats(
          [state.data?.counts.findings_confirmed || 0, "Confirmed in ledger"],
          [state.data?.counts.findings_held || 0, "Awaiting evidence"],
        ),
      ),
    );
    return frag;
  }
  if (state.panel === "files") {
    frag.append(
      el(
        "div",
        { class: "panel-title" },
        el("h2", { text: "Saved files" }),
        tag("Recorded"),
      ),
      filesSurface(),
    );
    return frag;
  }
  if (state.panel === "controls") {
    frag.append(controlsPanel());
    return frag;
  }
  if (state.panel === "graph") {
    const graph = state.data?.exploration || {
      nodes: [],
      edges: [],
      nodes_total: 0,
      edges_total: 0,
    };
    frag.append(
      el(
        "div",
        { class: "panel-title" },
        el("h2", { text: "Exploration graph" }),
        tag("Recorded"),
      ),
    );
    frag.append(
      el("p", {
        class: "detail-note",
        text: "Explore the relationships between recorded tasks, tools, and observations. Select a node to inspect its connections.",
      }),
    );
    if (!graph.nodes.length) {
      frag.append(
        empty(
          "No exploration records yet.",
          "The graph will appear when the session contains tasks or observations.",
        ),
      );
      return frag;
    }
    const select = (id) => {
      state.graphNode = id;
      renderDetails();
      announce("Graph node selected.");
    };
    frag.append(
      graphSvg(graph, {
        selected: state.graphNode,
        zoom: state.graphZoom,
        pan: state.graphPan,
        onSelect: select,
        onPan: (pan) => {
          state.graphPan = pan;
          renderDetails();
        },
      }),
    );
    const toolbar = el(
      "div",
      { class: "graph-toolbar" },
      el("span", {
        text: `${graph.nodes.length}/${graph.nodes_total} nodes · ${graph.edges.length}/${graph.edges_total} edges`,
      }),
    );
    const zoomOut = button(
      "−",
      () => changeGraphZoom(state.graphZoom - 0.2),
      "icon-button",
    );
    zoomOut.dataset.focus = "graph-zoom-out";
    zoomOut.setAttribute("aria-label", "Zoom out graph");
    const fit = button(
      "Fit",
      () => {
        state.graphZoom = 1;
        state.graphPan = { x: 0, y: 0 };
        renderDetails();
      },
      "text-button",
    );
    fit.dataset.focus = "graph-fit";
    const zoomIn = button(
      "+",
      () => changeGraphZoom(state.graphZoom + 0.2),
      "icon-button",
    );
    zoomIn.dataset.focus = "graph-zoom-in";
    zoomIn.setAttribute("aria-label", "Zoom in graph");
    toolbar.append(zoomOut, fit, zoomIn);
    frag.append(toolbar);
    frag.append(
      el(
        "div",
        { class: "graph-legend" },
        ...["Task", "Tool", "Observation"].map((t) =>
          el("span", {}, el("i"), t),
        ),
      ),
    );
    const node = graph.nodes.find((n) => n.id === state.graphNode);
    if (node) {
      const related = graph.edges.filter(
        (e) => e.source === node.id || e.target === node.id,
      );
      frag.append(
        el(
          "section",
          { class: "graph-node-detail" },
          el("h3", { text: node.label }),
          el("p", {
            text: `${node.type}${node.status ? ` · ${node.status}` : ""}`,
          }),
          el("p", { text: node.id }),
          ...related.map((e) =>
            el("p", {
              text: `${graph.nodes.find((n) => n.id === e.source)?.label || e.source} → ${e.relation} → ${graph.nodes.find((n) => n.id === e.target)?.label || e.target}`,
            }),
          ),
        ),
      );
    }
    const list = el("div", {
      class: "graph-node-list",
      "aria-label": "Graph nodes",
    });
    for (const n of graph.nodes) {
      const b = button(
        `${n.type} · ${n.label}`,
        () => select(n.id),
        n.id === state.graphNode ? "active" : "",
      );
      b.dataset.focus = `graph-list-${n.id}`;
      b.setAttribute("aria-pressed", String(n.id === state.graphNode));
      list.append(b);
    }
    frag.append(list);
    frag.append(
      el("p", {
        class: "detail-note",
        text: "Select a node to see its labeled connections. Edges retain LASR’s recorded relationships; they are not inferred attack paths or proof of causality.",
      }),
    );
    return frag;
  }
  return frag;
}
const chatKey = (id = state.data?.run_id || "") =>
  `lasr:report-chat:v1:${id}`;
function readChat(id = state.data?.run_id || "") {
  try {
    const raw = localStorage.getItem(chatKey(id));
    if (raw === null) return { turns: [], error: "" };
    const turns = JSON.parse(raw);
    if (
      !Array.isArray(turns) ||
      turns.length > 50 ||
      turns.some(
        (t) =>
          !t ||
          typeof t.question !== "string" ||
          t.question.length > 2000 ||
          typeof t.answer !== "string" ||
          t.answer.length > 18000 ||
          typeof t.agent !== "string" ||
          (t.scope !== undefined && typeof t.scope !== "string") ||
          typeof t.at !== "string" ||
          !Array.isArray(t.sources) ||
          t.sources.length > 15 ||
          t.sources.some(
            (s) =>
              !s ||
              ![
                "finding",
                "event",
                "agent",
                "validation",
                "insights",
                "autonomous",
              ].includes(s.kind) ||
              typeof s.id !== "string" ||
              (s.kind === "validation" && !/^\d+$/.test(s.id)) ||
              typeof s.label !== "string",
          ),
      )
    )
      throw Error("Invalid history");
    return { turns, error: "" };
  } catch {
    return {
      turns: [],
      error:
        "Saved report chat could not be read. Existing history has not been replaced.",
    };
  }
}
function openRecord(id) {
  if ($("detail-dialog").open) $("detail-dialog").close();
  state.view = "activity";
  rememberView();
  state.agent = "all";
  state.chatAgent = "reviewer";
  state.search = "";
  $("search").value = "";
  renderHeader();
  renderView();
  renderComposer();
  const entry = [...$("view").querySelectorAll("[data-seq]")].find(
    (e) => e.dataset.seq === id,
  );
  if (entry) {
    entry.scrollIntoView({ block: "center" });
    entry.setAttribute("tabindex", "-1");
    entry.focus({ preventScroll: true });
  } else announce("Source is outside the loaded activity window.");
}
function sourceButton(source) {
  const b = el(
    "button",
    { class: "source-chip", "data-focus": `source-${source.kind}-${source.id}` },
    icon("file"),
    source.label,
  );
  b.addEventListener("click", () => {
    if (source.kind === "finding") {
      if (state.data.findings.some((f) => f.id === source.id))
        openFinding(source.id);
      else announce("Source no longer in the loaded session.");
    } else if (source.kind === "agent") chooseAgent(source.id);
    else if (source.kind === "insights") insights.open(state.data, source.id);
    else if (source.kind === "autonomous")
      autonomous.open(state.data, source.id);
    else if (source.kind === "validation") {
      Object.assign(state.review, {
        tab: "rules",
        selected: source.id,
        filter: "",
        page: 0,
      });
      showPanel("review");
    } else openRecord(source.id);
  });
  return b;
}
function renderChat() {
  renderActivity();
  if (!state.data?.run_id) return;
  const entries = [...$("view").children];
  const items = state.data.activity.filter(
    (a) =>
      (state.agent === "all" || a.agent_id === state.agent) &&
      `${a.text} ${a.event_type} ${agentFor(a.agent_id).name}`
        .toLowerCase()
        .includes(state.search.toLowerCase()),
  );
  const bySeq = new Map(entries.map((n) => [Number(n.dataset.seq), n]));
  const rendered = [],
    seen = new Set();
  for (const item of items) {
    if (item.intent_id) {
      if (seen.has(item.intent_id)) continue;
      seen.add(item.intent_id);
      const related = items.filter((a) => a.intent_id === item.intent_id);
      const specialist = agents().find((a) =>
        a.tasks.some((t) => t.id === item.intent_id),
      );
      const task = specialist?.tasks.find((t) => t.id === item.intent_id);
      const group = el("details", { class: "task-group" });
      const key = `task:${item.intent_id}`;
      // Search temporarily reveals matches without changing the reader's layout.
      group.open = Boolean(state.search) || state.expanded.has(key);
      if (!state.search) {
        group.addEventListener("toggle", () => {
          if (group.open) state.expanded.add(key);
          else state.expanded.delete(key);
        });
      }
      group.append(
        el(
          "summary",
          {},
          mascot(specialist || agentFor(item.agent_id)),
          el("span", { text: task?.title || "Specialist activity" }),
          tag(friendly(task?.status || "recorded")),
        ),
      );
      group.append(
        el(
          "div",
          { class: "task-group-body" },
          ...related.map((a) => bySeq.get(a.seq)).filter(Boolean),
        ),
      );
      rendered.push(group);
    } else if (bySeq.has(item.seq)) rendered.push(bySeq.get(item.seq));
  }
  const { turns: saved, error } = readChat();
  const turns = saved.filter(
    (t) =>
      (state.agent === "all" || t.scope === state.agent) &&
      `${t.question} ${t.answer}`
        .toLowerCase()
        .includes(state.search.toLowerCase()),
  );
  if (turns.length)
    rendered.push(
      el("div", {
        class: "conversation-break",
        text: "YOUR REPORT CONVERSATION",
      }),
    );
  for (const t of turns) {
    rendered.push(el("div", { class: "chat-question", text: t.question }));
    rendered.push(
      el(
        "article",
        { class: "activity-entry chat-answer" },
        mascot(agentFor(t.agent)),
        el(
          "div",
          { class: "entry-body" },
          el(
            "div",
            { class: "entry-meta" },
            el("strong", { text: agentFor(t.agent).name }),
            el("span", {
              class: "recorded-marker",
              text:
                t.mode === "model"
                  ? `Model${t.model ? ` · ${t.model}` : ""}`
                  : t.fallback
                    ? "Local report lookup · model fallback"
                    : "Local report lookup",
            }),
            stamp(t.at),
          ),
          el("p", { class: "message-text", text: t.answer }),
          el("div", { class: "source-chips" }, ...t.sources.map(sourceButton)),
        ),
      ),
    );
  }
  if (!rendered.length)
    rendered.push(
      empty(
        "No matching conversation.",
        "Try another search, or choose a different specialist.",
      ),
    );
  $("view").replaceChildren(...rendered);
  $("view-caption").textContent = [
    "Grouped by task",
    state.search && `${items.length} matching record${items.length === 1 ? "" : "s"}`,
    turns.length && `${turns.length} report question${turns.length === 1 ? "" : "s"}`,
    state.data.activity_total > state.data.activity_limit &&
      `Latest ${state.data.activity_limit} of ${state.data.activity_total} records`,
  ].filter(Boolean).join(" · ");
  $("chat-error").hidden = !error;
  $("chat-error").textContent = error;
}
let lastInsertion = null;
function clearInsertion() {
  lastInsertion = null;
  $("draft-undo").hidden = true;
}

function insertSuggestion(question) {
  const input = $("chat-input");
  const id = state.data?.run_id;
  if (!id) return;
  const text = input.value;
  if (text === question) {
    input.focus();
    return;
  }
  // A selection must not be replaced when a suggestion is clicked.
  const at = input.selectionEnd;
  const prefix = at && !/\s$/.test(text.slice(0, at)) ? " " : "";
  const suffix = at < text.length && !/^\s/.test(text.slice(at)) ? " " : "";
  const addition = prefix + question + suffix;
  if (text.length + addition.length > input.maxLength) {
    announce("Suggestion too long. Your draft was kept.");
    input.focus();
    return;
  }
  lastInsertion = { id, text, start: input.selectionStart, end: at };
  input.setRangeText(addition, at, at, "end");
  state.chatDrafts.set(id, input.value);
  $("draft-undo").hidden = false;
  input.focus();
}

$("undo-insert").addEventListener("click", () => {
  if (!lastInsertion || lastInsertion.id !== state.data?.run_id) return;
  const { id, text, start, end } = lastInsertion;
  const input = $("chat-input");
  input.value = text;
  state.chatDrafts.set(id, text);
  clearInsertion();
  input.focus();
  input.setSelectionRange(start, end);
});

function renderComposer() {
  $("composer-wrap").hidden = state.view !== "chat" || !state.data?.run_id;
  const id = state.data?.run_id || "";
  if (lastInsertion?.id !== id) clearInsertion();
  const value = state.chatDrafts.get(id) || "";
  if ($("chat-input").value !== value) $("chat-input").value = value;
  const modelChat = state.data?.capabilities?.report_chat === "model";
  $("chat-agent").setAttribute(
    "aria-label",
    `Choose report specialist: ${agentFor(state.chatAgent).name}`,
  );
  $("chat-agent").replaceChildren(
    mascot(agentFor(state.chatAgent)),
    agentFor(state.chatAgent).name,
    icon("chevron"),
  );
  $("chat-agent").disabled = !id || state.chatBusy;
  $("chat-input").disabled = !id || state.chatBusy;
  $("chat-send").disabled = !id || state.chatBusy;
  const mode = $("composer-mode");
  if (mode)
    mode.textContent = state.chatBusy
      ? "Thinking…"
      : modelChat
        ? "Model chat"
        : "Local report lookup";
  const caption = $("composer-caption-text");
  if (caption)
    caption.textContent = modelChat
      ? "Answers from the configured model · Session context attached"
      : "Answers from saved records · No AI model connected";
  const prompts = [
    ["Summary", "Summarize this report"],
    ["Evidence", "Show the evidence"],
    ...(state.agent === "all" && state.data?.insights?.usage?.calls != null
      ? [["Usage", "Token usage"]]
      : []),
    state.experienceMode === "defense" &&
    state.agent === "all" &&
    state.data?.review?.validation_total
      ? ["Rules", "Review detection rules"]
      : ["Authors", "Who contributed?"],
  ];
  $("suggestions").replaceChildren(
    ...prompts.map(([label, q]) => {
      const chip = button(
        "",
        () => insertSuggestion(q),
        "suggestion",
      );
      chip.title = q;
      chip.append(
        el("span", { class: "prompt-full", text: q }),
        el("span", { class: "prompt-short", text: label }),
      );
      return chip;
    }),
  );
}
$("chat-input").addEventListener("input", () => {
  clearInsertion();
  state.chatDrafts.set(state.data?.run_id || "", $("chat-input").value);
});
$("chat-input").addEventListener("keydown", (e) => {
  if (e.key === "Enter" && !e.shiftKey && !e.isComposing) {
    e.preventDefault();
    $("chat-form").requestSubmit();
  }
});
$("chat-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  if (state.chatBusy) return;
  const q = $("chat-input").value.trim();
  if (!q || !state.data?.run_id) return;
  const sessionId = state.data.run_id;
  const sessionKey = chatKey(sessionId);
  const sessionAgent = state.chatAgent;
  const sessionScope = state.agent;
  const sameSession = () => state.data?.run_id === sessionId;
  const history = readChat(sessionId);
  const fail = (text) => {
    if (!sameSession()) return;
    $("chat-error").textContent = text;
    $("chat-error").hidden = false;
  };
  if (history.error) {
    fail(history.error);
    return;
  }
  if (history.turns.length >= 50) {
    fail(
      "This session has reached its 50-question limit. Your draft is preserved.",
    );
    return;
  }
  const local = answerReport(state.data, q, sessionScope);
  let answerText = local.text;
  let answerSources = local.sources;
  let mode = "local_lookup";
  let model = "";
  let fallback = "";
  if (state.data?.capabilities?.report_chat === "model") {
    state.chatBusy = true;
    $("chat-error").hidden = true;
    renderComposer();
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort("timeout"), 90000);
    try {
      const response = await fetch("/api/chat", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          question: q,
          run_id: sessionId,
          agent: sessionAgent,
          history: history.turns
            .flatMap((t) => [
              { role: "user", content: t.question },
              { role: "assistant", content: t.answer },
            ])
            .slice(-20),
        }),
        signal: controller.signal,
      });
      let reply = null;
      try {
        reply = await response.json();
      } catch {
        reply = null;
      }
      if (
        !response.ok ||
        !reply ||
        typeof reply.answer !== "string" ||
        !reply.answer.trim()
      ) {
        throw new Error(reply?.error || `HTTP ${response.status}`);
      }
      answerText = reply.answer;
      model = typeof reply.model === "string" ? reply.model : "";
      mode = "model";
    } catch (error) {
      fallback =
        controller.signal.aborted && controller.signal.reason === "timeout"
          ? "Model request timed out"
          : error?.message || "Model unavailable";
      mode = "local_lookup";
      if (sameSession())
        announce("Model unavailable. Answered from local record lookup.");
    } finally {
      clearTimeout(timer);
      state.chatBusy = false;
      if (!sameSession()) renderComposer();
    }
  }
  const turn = {
    question: q,
    answer: String(answerText).slice(0, 18000),
    sources: (answerSources || []).slice(0, 15),
    agent: sessionAgent,
    scope: sessionScope,
    at: new Date().toISOString(),
    mode,
    ...(mode === "model" && model ? { model } : {}),
    ...(fallback ? { fallback: String(fallback).slice(0, 200) } : {}),
  };
  try {
    localStorage.setItem(sessionKey, JSON.stringify([...history.turns, turn]));
  } catch {
    state.chatBusy = false;
    renderComposer();
    fail(
      "The conversation could not be saved. Your draft is still here; check browser storage.",
    );
    return;
  }
  if (!sameSession()) {
    renderComposer();
    return;
  }
  clearInsertion();
  state.chatDrafts.delete(sessionId);
  state.search = "";
  $("search").value = "";
  renderChat();
  renderComposer();
  const scroll = readingPane();
  scroll.scrollTop = scroll.scrollHeight;
  $("chat-input").focus();
  announce(
    mode === "model"
      ? "Model answer ready. Sources are linked below the reply."
      : "Report answer ready. Sources are linked below the reply.",
  );
});

await refresh();
settingsDialog.refresh();
setInterval(() => {
  if (
    !document.hidden &&
    !state.request &&
    !document.querySelector("dialog[open]")
  )
    refresh();
}, 5000);
