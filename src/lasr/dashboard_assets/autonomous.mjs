/** A read-only view of planning and progress already stored in a session. */
const pages = {
  map: ["Run map", "route"],
  queue: ["Work queue", "queue"],
  checkpoints: ["Checkpoints", "checkpoints"],
};
const titleCase = (value) =>
  String(value || "recorded")
    .replaceAll("_", " ")
    .replace(/\b\w/g, (c) => c.toUpperCase());
const count = (value) => (Number.isSafeInteger(value) ? String(value) : "—");
const done = (status) =>
  ["done", "complete", "completed", "finished"].includes(
    String(status).toLowerCase(),
  );
const active = (status) =>
  ["working", "running", "claimed", "in_progress", "active"].includes(
    String(status).toLowerCase(),
  );
const statusText = (status) =>
  done(status)
    ? "Complete"
    : active(status)
      ? "In progress"
      : status
        ? titleCase(status)
        : "Recorded";
const statusTone = (status) =>
  done(status) ? "complete" : active(status) ? "active" : "waiting";
const stamp = (value) => {
  const date = new Date(value);
  return Number.isFinite(date.valueOf())
    ? date.toLocaleString([], {
        month: "short",
        day: "numeric",
        hour: "2-digit",
        minute: "2-digit",
      })
    : "Recorded";
};

export function createAutonomous({
  el,
  icon,
  button,
  mascot,
  agentFor,
  openDialog,
  openRecord,
  openFinding,
}) {
  const dialog = document.getElementById("autonomous-dialog");
  const nav = document.getElementById("autonomous-nav");
  const content = document.getElementById("autonomous-content");
  const box = (className, ...children) =>
    el("div", { class: className }, ...children);
  const label = (text, className = "") =>
    el("span", { class: className, text });
  const note = (text) => el("p", { class: "auto-note", text });
  const card = (title, ...children) =>
    el(
      "section",
      { class: "auto-card" },
      el("h4", { text: title }),
      ...children,
    );
  const action = (text, onClick, focus = "") => {
    const node = button(text, onClick, "auto-link");
    if (focus) node.dataset.focus = focus;
    node.append(icon("chevron"));
    return node;
  };
  const pill = (text, tone) => label(text, "auto-pill " + tone);

  let data;
  let page = "map";
  let selected = "";
  const profileByTask = () => {
    const items = [];
    for (const profile of data?.agents || []) {
      for (const task of profile.tasks || [])
        items.push({ ...task, agent_id: profile.id });
    }
    return items;
  };
  const activityFor = (predicate) => (data?.activity || []).filter(predicate);
  const plan = () => {
    const tasks = profileByTask();
    const taskIds = new Set(tasks.map((task) => task.id));
    const planner = activityFor((entry) => entry.agent_id === "planner");
    const work = activityFor(
      (entry) => entry.intent_id && taskIds.has(entry.intent_id),
    );
    const reviewer = activityFor((entry) => entry.agent_id === "reviewer");
    const report = activityFor((entry) => entry.kind === "summary");
    return [
      {
        id: "plan",
        title: "Plan",
        caption:
          count(tasks.length) +
          " recorded " +
          (tasks.length === 1 ? "task" : "tasks"),
        agent: "planner",
        ready: Boolean(planner.length || tasks.length),
        source: planner.at(-1),
      },
      {
        id: "work",
        title: "Work",
        caption: count(work.length) + " saved activity entries",
        agent: "generalist",
        ready: Boolean(work.length),
        source: work.at(-1),
      },
      {
        id: "review",
        title: "Review",
        caption:
          count(reviewer.length) +
          " reviewer entries · " +
          count((data?.findings || []).length) +
          " findings",
        agent: "reviewer",
        ready: Boolean(reviewer.length),
        source: reviewer.at(-1),
      },
      {
        id: "report",
        title: "Report",
        caption: data?.finished
          ? "Session outcome recorded"
          : "No final outcome yet",
        agent: "planner",
        ready: Boolean(report.length || data?.finished),
        source: report.at(-1),
      },
    ];
  };
  const checkpoints = () => {
    const items = [];
    for (const item of data?.activity || []) {
      if (["summary", "finding", "task"].includes(item.kind)) {
        items.push({
          seq: item.seq,
          text: item.text,
          at: item.created_at,
          tone:
            item.kind === "finding"
              ? "finding"
              : item.kind === "summary"
                ? "complete"
                : "task",
          type:
            item.kind === "summary"
              ? "Outcome"
              : item.kind === "finding"
                ? "Finding"
                : "Task update",
          findingId: item.finding_id,
        });
      }
    }
    return items.slice(-80).reverse();
  };
  function runMap() {
    const stages = plan();
    return [
      box(
        "auto-hero",
        mascot(agentFor("planner"), true),
        box(
          "",
          pill(
            data?.finished ? "Recorded outcome" : "Recorded session",
            data?.finished ? "complete" : "active",
          ),
          el("h3", {
            text: data?.title || data?.goal || "A saved autonomous run",
          }),
          note(
            data?.finished
              ? "The flow below is reconstructed from saved records."
              : "The flow below updates from saved records. No controls are available here.",
          ),
        ),
      ),
      box(
        "auto-strip",
        label(
          data?.mode ? titleCase(data.mode) + " mode" : "Mode not recorded",
        ),
        label(count(profileByTask().length) + " task cards"),
        label(count(data?.tool_activity_total || 0) + " tool events"),
      ),
      card(
        "Recorded flow",
        box(
          "auto-flow",
          ...stages.flatMap((stage, index) => [
            box(
              "auto-stage " + (stage.ready ? "ready" : ""),
              box("auto-stage-number", String(index + 1)),
              mascot(agentFor(stage.agent)),
              box(
                "",
                el("strong", { text: stage.title }),
                label(stage.caption),
                pill(
                  stage.ready
                    ? stage.title === "Report" && data?.finished
                      ? "Recorded"
                      : "Evidence saved"
                    : "Waiting for records",
                  stage.ready ? "complete" : "waiting",
                ),
              ),
              stage.source
                ? action("Open record", () =>
                    openRecord(String(stage.source.seq)),
                  )
                : null,
            ),
            index < stages.length - 1
              ? el("div", {
                  class: "auto-connector " + (stage.ready ? "ready" : ""),
                  "aria-hidden": "true",
                })
              : null,
          ]),
        ),
      ),
      card(
        "How to read it",
        box(
          "auto-reading",
          box(
            "",
            el("strong", { text: "Plan" }),
            label("Tasks recorded by the coordinator"),
          ),
          box(
            "",
            el("strong", { text: "Work" }),
            label("Specialist activity grouped by task"),
          ),
          box(
            "",
            el("strong", { text: "Review" }),
            label("Reviewer contributions and findings"),
          ),
          box(
            "",
            el("strong", { text: "Report" }),
            label("Saved session outcome"),
          ),
        ),
        note(
          "Stages show saved evidence only. They do not predict, start, pause, resume or reassign work.",
        ),
      ),
    ];
  }
  function queue() {
    const tasks = profileByTask();
    const selectedTask = selected
      ? tasks.find((task) => task.id === selected)
      : null;
    return [
      box(
        "auto-summary",
        ...[
          [
            "Complete",
            tasks.filter((task) => done(task.status)).length,
            "complete",
          ],
          [
            "In progress",
            tasks.filter((task) => active(task.status)).length,
            "active",
          ],
          [
            "Recorded",
            tasks.filter((task) => !done(task.status) && !active(task.status))
              .length,
            "waiting",
          ],
        ].map(([name, value, tone]) =>
          box(
            "auto-stat",
            label(name),
            el("strong", { text: count(value), class: tone }),
          ),
        ),
      ),
      tasks.length
        ? box(
            "auto-queue",
            ...tasks.map((task) => {
              const agent = agentFor(task.agent_id);
              const open = selectedTask?.id === task.id;
              const details = button(
                open ? "Hide" : "Details",
                () => {
                  selected = open ? "" : task.id;
                  render();
                },
                "auto-details",
              );
              details.dataset.focus = `auto-details-${task.id}`;
              const item = el(
                "article",
                { class: "auto-task " + (open ? "open" : "") },
                box(
                  "auto-task-top",
                  mascot(agent),
                  box(
                    "",
                    el("strong", { text: task.title || "Recorded task" }),
                    label(agent.name + " · " + agent.title),
                  ),
                  pill(statusText(task.status), statusTone(task.status)),
                  details,
                ),
              );
              if (open) {
                const related = activityFor(
                  (entry) => entry.intent_id === task.id,
                );
                item.append(
                  box(
                    "auto-task-detail",
                    box(
                      "auto-kv",
                      label("Recorded facts"),
                      label(count(task.facts_written)),
                    ),
                    box(
                      "auto-kv",
                      label("Saved activity"),
                      label(count(related.length)),
                    ),
                    related.length
                      ? action(
                          "Open latest activity",
                          () => openRecord(String(related.at(-1).seq)),
                          `auto-open-activity-${task.id}`,
                        )
                      : note("No activity record is in the loaded window."),
                  ),
                );
              }
              return item;
            }),
          )
        : card(
            "No work queue recorded",
            note("This session has no task cards in the loaded record."),
          ),
      note(
        "Queue rows preserve the saved status. They are not scheduling controls.",
      ),
    ];
  }
  function checkpointList() {
    const items = checkpoints();
    return [
      box(
        "auto-filter",
        label(count(items.length) + " checkpoints in the loaded activity"),
        el(
          "select",
          {
            "aria-label": "Filter checkpoints",
            "data-focus": "auto-checkpoint-filter",
          },
          ...[
            ["", "All checkpoints"],
            ["task", "Task updates"],
            ["finding", "Findings"],
            ["complete", "Outcomes"],
          ].map(([value, text]) => el("option", { value, text })),
        ),
      ),
      box(
        "auto-timeline",
        ...items.map((item) =>
          el(
            "article",
            { class: "auto-checkpoint " + item.tone, "data-kind": item.tone },
            box("auto-dot"),
            box(
              "",
              box(
                "auto-checkpoint-meta",
                pill(item.type, item.tone),
                label(stamp(item.at)),
              ),
              el("p", { text: item.text }),
              item.findingId &&
                data.findings.some((finding) => finding.id === item.findingId)
                ? action("Open finding", () => {
                    dialog.close();
                    openFinding(item.findingId);
                  })
                : action("Open record", () => openRecord(String(item.seq))),
            ),
          ),
        ),
      ),
      items.length
        ? null
        : card(
            "No checkpoints recorded",
            note(
              "Task updates, findings and outcomes will appear here when saved.",
            ),
          ),
    ];
  }
  function render({ resetScroll = false } = {}) {
    const active = document.activeElement;
    const focused =
      active && content.contains(active) ? active.dataset.focus || "" : "";
    const scrollTop = content.scrollTop;
    for (const node of nav.children)
      node.setAttribute("aria-pressed", String(node.dataset.page === page));
    const title = pages[page][0];
    content.replaceChildren(
      box(
        "auto-intro",
        box(
          "",
          el("h2", { id: "autonomous-heading", text: title }),
          note("Read-only autonomous workspace"),
        ),
        mascot(
          agentFor(
            page === "queue"
              ? "generalist"
              : page === "checkpoints"
                ? "reviewer"
                : "planner",
          ),
        ),
      ),
      ...(page === "map"
        ? runMap()
        : page === "queue"
          ? queue()
          : checkpointList()
      ).filter(Boolean),
    );
    const filter = content.querySelector(
      "select[aria-label='Filter checkpoints']",
    );
    filter?.addEventListener("change", () => {
      for (const node of content.querySelectorAll(".auto-checkpoint")) {
        node.hidden =
          Boolean(filter.value) && node.dataset.kind !== filter.value;
      }
      filter.focus({ preventScroll: true });
    });
    content.scrollTop = resetScroll ? 0 : scrollTop;
    if (focused) {
      const target = [...content.querySelectorAll("[data-focus]")].find(
        (node) => node.dataset.focus === focused,
      );
      target?.focus({ preventScroll: true });
    }
  }
  for (const [id, [name, glyph]] of Object.entries(pages)) {
    const node = button(
      name,
      () => {
        page = id;
        selected = "";
        render({ resetScroll: true });
        content.focus({ preventScroll: true });
      },
      "auto-nav",
    );
    node.prepend(icon(glyph));
    node.dataset.page = id;
    node.dataset.focus = `auto-nav-${id}`;
    nav.append(node);
  }
  function open(session, next = "map") {
    if (!session?.run_id) return;
    data = session;
    page = Object.hasOwn(pages, next) ? next : "map";
    selected = "";
    document.getElementById("autonomous-session").textContent =
      session.title || session.goal || session.run_id;
    render({ resetScroll: true });
    openDialog("autonomous-dialog");
  }
  function sync(session) {
    const available = Boolean(session?.run_id);
    for (const id of ["open-autonomous", "autonomous-button"]) {
      document.getElementById(id).disabled = !available;
    }
    if (dialog.open && session?.run_id !== data?.run_id) dialog.close();
  }
  dialog.addEventListener("close", () => {
    data = undefined;
    content.replaceChildren();
    document.getElementById("autonomous-session").textContent = "";
  });
  return { open, sync };
}
