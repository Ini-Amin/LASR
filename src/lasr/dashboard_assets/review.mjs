import { outcomes, readPack, validationMessage } from "./review-data.mjs";

const pageSize = 12;
export function reviewState() {
  return {
    tab: "rules",
    selected: "",
    pack: null,
    error: "",
    filter: "",
    page: 0,
    reading: false,
    breakdown: false,
  };
}

function ring(summary) {
  const ns = "http://www.w3.org/2000/svg";
  const svg = document.createElementNS(ns, "svg");
  svg.setAttribute("aria-hidden", "true");
  svg.setAttribute("viewBox", "0 0 100 100");
  function arc(tone, length, offset) {
    const c = document.createElementNS(ns, "circle");
    for (const [k, v] of Object.entries({
      class: tone,
      cx: 50,
      cy: 50,
      r: 44,
      pathLength: 100,
      fill: "none",
      stroke: "currentColor",
      "stroke-width": 8,
      "stroke-dasharray": `${length} 100`,
      "stroke-dashoffset": -offset,
    }))
      c.setAttribute(k, v);
    svg.append(c);
  }
  arc("track", 100, 0);
  let start = 0;
  for (const { key, tone } of outcomes) {
    if (!summary[key]) continue;
    const length = (summary[key] / summary.candidates) * 100;
    const gap = length === 100 ? 0 : Math.min(0.85, length * 0.12);
    arc(tone, length - gap, start);
    start += length;
  }
  return svg;
}

function recordName(row) {
  const date = new Date(row.created_at);
  const stamp = Number.isFinite(date.valueOf())
    ? date.toLocaleString([], { dateStyle: "short", timeStyle: "short" })
    : "";
  return `${row.source === "pack" ? "Defensive pack" : "Session summary"} #${row.seq} · ${stamp}`;
}

function reason(c, checked) {
  if (!checked) return "No traffic to compare.";
  if (c.matches)
    return `Matched ${c.matches} of ${checked} legitimate samples.${c.unknown ? ` ${c.unknown} could not be checked.` : ""}`;
  if (c.unknown) return `Could not check ${c.unknown} of ${checked} samples.`;
  return `No matches across ${checked} legitimate samples.`;
}

// The two inspector surfaces share state. Only a session's current state can
// receive an asynchronous file result, even after switching away and back.
export function createReview({
  el,
  icon,
  button,
  agentFor,
  mascot,
  state,
  renderDetails,
  openFinding,
  openRecord,
}) {
  const line = (text, cls = "review-note") => el("p", { class: cls, text });
  const box = (cls, ...children) => el("div", { class: cls }, ...children);
  function change(patch) {
    Object.assign(state.review, { page: 0 }, patch);
    renderDetails();
  }
  function select(label, value, options, onSelect) {
    const input = el(
      "select",
      { "aria-label": label, "data-focus": label },
      ...options.map(([id, text]) => el("option", { value: id, text })),
    );
    input.value = value;
    input.addEventListener("change", () => onSelect(input.value));
    return input;
  }
  function preview(data) {
    const s = data.review.validations[0]?.summary;
    return box(
      "review-preview",
      s ? ring(s) : mascot(agentFor("reviewer")),
      box(
        "",
        el("strong", {
          text: !s
            ? "Review session evidence"
            : !s.candidates
              ? "No candidate rules"
              : !s.legitimate_checked
                ? "No validation traffic"
                : `${s.rules_emitted} of ${s.candidates} rules emitted`,
        }),
        line(
          `Observations  ${data.review.observation_total}   ·   Reviews  ${data.review.validation_total}`,
        ),
      ),
    );
  }

  function overview(row) {
    const s = row?.summary;
    if (!s) return box("review-overview", line(validationMessage(row)));
    return box(
      "review-overview",
      box(
        "review-metrics",
        box(
          "review-chart",
          ring(s),
          box("", el("strong", { text: s.candidates }), "Candidates"),
        ),
        box(
          "review-legend",
          ...outcomes.map((o) =>
            box(
              "review-count",
              el("span", { class: `review-dot ${o.tone}` }),
              o.label,
              el("strong", { text: s[o.key] }),
            ),
          ),
        ),
      ),
      box(
        "review-stats",
        box(
          "",
          el("strong", { text: s.legitimate_checked }),
          "Legitimate samples",
        ),
        box("", el("strong", { text: s.rules_emitted }), "Rules emitted"),
      ),
      line(validationMessage(row)),
    );
  }

  function page(items, renderItem) {
    const ui = state.review;
    const start =
      Math.min(ui.page, Math.max(0, Math.ceil(items.length / pageSize) - 1)) *
      pageSize;
    const list = box(
      "review-items",
      ...items.slice(start, start + pageSize).map(renderItem),
    );
    if (!items.length) list.append(line("No records match this filter."));
    if (items.length > pageSize) {
      const prev = button("Previous", () => change({ page: ui.page - 1 }));
      const next = button("Next", () => change({ page: ui.page + 1 }));
      for (const control of [prev, next])
        control.addEventListener("click", () => {
          const scope =
            document.querySelector("dialog[open] #mobile-details") ||
            document.getElementById("details");
          const first = scope.querySelector(".review-item");
          if (first) {
            first.tabIndex = -1;
            first.focus({ preventScroll: true });
            first.scrollIntoView({ block: "start" });
          }
        });
      prev.disabled = start === 0;
      next.disabled = start + pageSize >= items.length;
      list.append(
        box(
          "review-bar",
          prev,
          `${start + 1}–${Math.min(start + pageSize, items.length)} of ${items.length}`,
          next,
        ),
      );
    }
    return list;
  }

  function candidates(pack) {
    const ui = state.review;
    const matches = pack.candidates.filter(
      (c) => !ui.filter || c.verdict === ui.filter,
    );
    const findings = new Map(state.data.findings.map((f) => [f.id, f]));
    return box(
      "review-results",
      box(
        "review-bar",
        el("h3", { text: `Candidates · ${matches.length}` }),
        select(
          "Filter candidates",
          ui.filter,
          [["", "All outcomes"], ...outcomes.map((o) => [o.verdict, o.label])],
          (filter) => change({ filter }),
        ),
      ),
      page(matches, (c) => {
        const o = outcomes.find((o) => o.verdict === c.verdict);
        const f = findings.get(c.findingId);
        const link = f
          ? button(
              f.title || "View finding",
              () => openFinding(f.id),
              "review-link",
            )
          : null;
        link?.append(icon("chevron"));
        return box(
          "review-item",
          box(
            "review-bar",
            el("code", { text: c.id }),
            el("strong", { class: o.tone, text: o.label }),
          ),
          line(reason(c, pack.summary.legitimate_checked)),
          link,
        );
      }),
    );
  }

  function importControl() {
    const ui = state.review;
    const file = el("input", {
      type: "file",
      accept: ".json,application/json",
      hidden: "",
      "aria-label": "Choose defensive pack",
    });
    const choose = button(
      ui.pack ? "Replace JSON" : "Open JSON",
      () => file.click(),
      "review-import",
    );
    choose.prepend(icon("folder"));
    choose.dataset.focus = "review-file";
    choose.disabled = ui.reading;
    file.addEventListener("change", async () => {
      const f = file.files[0];
      if (!f || ui !== state.review || ui.reading) return;
      ui.reading = true;
      choose.disabled = true;
      try {
        const pack = await readPack(f, state.data);
        if (ui !== state.review) return;
        Object.assign(ui, {
          pack,
          selected: "local",
          breakdown: false,
          error: "",
          page: 0,
          filter: "",
        });
      } catch (e) {
        ui.error = e.message;
      } finally {
        ui.reading = false;
        if (ui === state.review) renderDetails();
      }
    });
    const remove = ui.pack
      ? button(
          "Remove",
          () =>
            change({
              selected: ui.selected === "local" ? "" : ui.selected,
              pack: null,
              error: "",
              filter: "",
            }),
          "review-link",
        )
      : null;
    if (remove) remove.disabled = ui.reading;
    return box(
      "review-imports",
      box(
        "review-bar",
        box(
          "",
          ui.pack && ui.selected !== "local"
            ? button(
                "View local file",
                () => change({ selected: "local", filter: "" }),
                "review-link",
              )
            : el("strong", {
                text: ui.pack ? "Local file loaded" : "Candidate details",
              }),
          line("JSON · Up to 4 MiB · Stays in this tab"),
        ),
        file,
        choose,
        remove,
      ),
      ui.error ? el("p", { role: "alert", text: ui.error }) : null,
    );
  }

  function rules(data) {
    const ui = state.review;
    const records = data.review.validations;
    const options = records.map((row) => [String(row.seq), recordName(row)]);
    if (records.length)
      options.unshift(["", `Follow latest · #${records[0].seq}`]);
    if (ui.pack) options.unshift(["local", "Local file · Candidate details"]);
    const row =
      ui.selected === "local"
        ? ui.pack
        : ui.selected
          ? records.find((r) => String(r.seq) === ui.selected)
          : records[0];
    if (!row && ui.selected)
      options.push([ui.selected, "Record outside loaded history"]);
    const content = box("review-stack");
    if (options.length)
      content.append(
        select("Validation record", ui.selected, options, (selected) =>
          change({ selected, filter: "" }),
        ),
      );
    if (data.review.validation_total > records.length)
      content.append(
        line(
          `Latest ${records.length} of ${data.review.validation_total} recorded reviews.`,
        ),
      );
    if (row?.source === "local") {
      const s = row.summary;
      const toggle = button(
        `${s.rules_emitted} of ${s.candidates} emitted · ${s.legitimate_checked} samples`,
        () => change({ breakdown: !ui.breakdown, page: ui.page }),
        "review-breakdown",
      );
      toggle.setAttribute("aria-expanded", String(ui.breakdown));
      toggle.dataset.focus = "breakdown";
      toggle.prepend(ring(s));
      toggle.append(icon("chevron"));
      content.append(toggle);
      if (ui.breakdown) content.append(overview(row));
    } else
      content.append(
        !row && ui.selected
          ? line(
              "This record is outside the loaded history. Choose another review.",
            )
          : overview(row),
      );
    content.append(importControl());
    if (row?.source === "local" && row.summary.candidates)
      content.append(candidates(row));
    else if (row?.summary?.legitimate_checked && row.summary.candidates)
      content.append(
        box(
          "review-guide",
          el("h3", { text: "Reading the results" }),
          line(
            "Rejected rules matched legitimate traffic. Unverifiable rules had incomplete sample data. Only passing rules are emitted.",
          ),
        ),
      );
    return content;
  }

  function observations(data) {
    const rows = data.activity.filter((a) => a.observation).reverse();
    const filters = [
      ["", "All observations", () => true],
      ["observed", "Observed", (o) => o.confidence === "observed"],
      ["inferred", "Inferred", (o) => o.confidence === "inferred"],
      ["unknown", "Unspecified", (o) => o.confidence === "unknown"],
      ["qualified", "With context", (o) => o.qualified],
      ["reference", "With reference", (o) => o.has_reference],
      ["missing", "No reference", (o) => !o.has_reference],
    ];
    const predicate = filters.find(([key]) => key === state.review.filter)[2];
    const matches = rows.filter((a) => predicate(a.observation));
    return box(
      "review-stack",
      box(
        "review-bar",
        line(
          `Showing ${matches.length} of ${data.review.observation_total} observations`,
        ),
        select("Filter observations", state.review.filter, filters, (filter) =>
          change({ filter }),
        ),
      ),
      line(
        `${rows.length < data.review.observation_total ? `Filters cover the latest ${rows.length} observations in loaded activity. ` : ""}A SHA-256 reference links to saved evidence. The dashboard does not verify its contents.`,
      ),
      page(matches, (a) => {
        const o = a.observation;
        const agent = agentFor(a.agent_id);
        const record = button(
          `Record #${a.seq}`,
          () => openRecord(String(a.seq)),
          "review-link",
        );
        record.append(icon("chevron"));
        const flags = [
          o.qualified && "Context recorded",
          o.has_reference && "SHA-256 reference",
          o.has_quote && "Quote recorded",
        ].filter(Boolean);
        return box(
          "review-item",
          box(
            "review-bar",
            box("review-person", mascot(agent), agent.name),
            record,
          ),
          line(a.text, "review-text"),
          box(
            "review-tags",
            el("span", {
              class: o.confidence,
              text: o.confidence === "unknown" ? "Unspecified" : o.confidence,
            }),
            ...flags.map((text) => el("span", { text })),
          ),
        );
      }),
    );
  }

  function panel(data) {
    const ui = state.review;
    const tabs = box("review-tabs");
    for (const [tab, name] of [
      ["rules", "Detection rules"],
      ["observations", "Observations"],
    ]) {
      const b = button(name, () => change({ tab, filter: "" }), "review-tab");
      b.setAttribute("aria-pressed", String(ui.tab === tab));
      b.dataset.focus = `review-${tab}`;
      tabs.append(b);
    }
    return box(
      "review-panel",
      box(
        "review-heading",
        mascot(agentFor("reviewer")),
        box(
          "",
          el("h2", { text: "Defense review" }),
          line("Session evidence and rule validation"),
        ),
      ),
      tabs,
      ui.tab === "rules" ? rules(data) : observations(data),
    );
  }
  return { panel, preview };
}
