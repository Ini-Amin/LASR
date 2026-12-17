/** Local views of one dashboard projection. No network requests or storage. */
const pages = {
  overview: ["Overview", "insights", "Session overview", "planner"],
  usage: ["Usage & cost", "coins", "Usage & cost", "generalist"],
  health: ["System health", "pulse", "System health", "misconfig"],
  quality: ["Report quality", "quality", "Report quality", "reviewer"],
  evidence: ["Evidence index", "archive", "Evidence index", "codeaudit"],
  audit: ["Audit log", "history", "Audit log", "access_control"],
};
const number = (n) => (Number.isFinite(n) ? n.toLocaleString("en-US") : "—");
const usd = (n) =>
  Number.isFinite(n)
    ? "$" +
      n.toLocaleString("en-US", {
        minimumFractionDigits: 2,
        maximumFractionDigits: 6,
      })
    : "—";
const label = (s) =>
  s ? s[0].toUpperCase() + s.slice(1).replaceAll("_", " ") : "—";
const sum = (values) => values.reduce((n, v) => n + v, 0);
const percent = (value) =>
  Number.isFinite(value) ? number(Math.round(value * 10000) / 100) + "%" : "—";
function bytes(n) {
  if (!Number.isFinite(n)) return "—";
  const exponent = Math.min(
    4,
    Math.max(0, Math.floor(Math.log(n || 1) / Math.log(1024))),
  );
  return (
    number(Math.round((n / 1024 ** exponent) * 100) / 100) +
    " " +
    ["B", "KiB", "MiB", "GiB", "TiB"][exponent]
  );
}
function duration(n) {
  if (!Number.isFinite(n)) return "—";
  const sec = Math.round(n);
  return [
    sec >= 3600 && Math.floor(sec / 3600) + "h",
    sec >= 60 && (Math.floor(sec / 60) % 60) + "m",
    (sec % 60) + "s",
  ]
    .filter(Boolean)
    .join(" ");
}
const status = (flag, yes, no) =>
  flag === true ? yes : flag === false ? no : "Unreported";
const costText = (u) =>
  u.unpriced_calls > 0 && !u.priced_calls && !u.cost_usd
    ? "Unpriced"
    : usd(u.cost_usd);

export function createInsights({
  el,
  icon,
  button,
  mascot,
  agentFor,
  openFinding,
  openDialog,
  showPanel,
}) {
  const dialog = document.getElementById("insights-dialog");
  const nav = document.getElementById("insights-nav");
  const content = document.getElementById("insights-content");
  const box = (cls, ...children) => el("div", { class: cls }, ...children);
  const txt = (text, cls = "") => el("span", { text, class: cls });
  const note = (text) => el("p", { class: "ins-note", text });
  const card = (title, ...children) =>
    el(
      "section",
      { class: "ins-card" },
      el("h4", { text: title }),
      ...children,
    );
  const grid = (...children) => box("ins-grid", ...children);
  const metrics = (rows) =>
    box(
      "ins-metrics",
      ...rows.map(([name, value, tone = ""]) =>
        box("ins-stat", txt(name), el("strong", { text: value, class: tone })),
      ),
    );
  const rows = (items) =>
    box(
      "ins-rows",
      ...items.map(([name, value]) =>
        box("ins-line", txt(name), el("strong", { text: value })),
      ),
    );
  const meter = (name, n, max, tone = "") =>
    Number.isFinite(n) && max > 0
      ? el("progress", {
          class: "ins-meter " + tone,
          max,
          value: Math.min(n, max),
          "aria-label": name,
        })
      : null;
  function link(name, action) {
    const b = button(name, action, "ins-link");
    b.append(icon("chevron"));
    return b;
  }
  function pick(name, options, current, update) {
    const select = el(
      "select",
      { "aria-label": name },
      ...options.map(([value, text]) => el("option", { value, text })),
    );
    select.value = current;
    select.addEventListener("change", () => {
      update(select.value);
      draw();
      content.querySelector("select")?.focus({ preventScroll: true });
    });
    return select;
  }

  let data, info, active, filter, page;
  const jump = (key) =>
    link("View " + pages[key][0].toLowerCase(), () => navigate(key));
  const totals = () => sum(Object.values(info.audit.totals));
  function proofChart() {
    const levels = info.quality.levels;
    if (levels.some((v) => v == null))
      return note("No complete evidence level breakdown was recorded.");
    const count = sum(levels);
    if (!count) return note("No findings were included in the report.");
    return box(
      "ins-bars",
      ...["Claim", "Observed", "Quoted", "Verified", "Upheld"].map((name, i) =>
        box(
          "ins-bar",
          txt(name),
          meter(name, levels[i], count, "level-" + i),
          txt(number(levels[i])),
        ),
      ),
    );
  }
  function overview() {
    const { usage: u, health: h, quality: q, evidence: e } = info;
    return [
      metrics([
        ["Duration", duration(info.elapsed_seconds)],
        ["Model calls", number(u.calls)],
        [
          u.unpriced_calls > 0 ? "Partial cost" : "Recorded cost",
          costText(u),
          "aqua",
        ],
        ["Audit events", number(totals())],
      ]),
      grid(
        card(
          "Token usage",
          rows([
            ["Input", number(u.input_tokens)],
            ["Output", number(u.output_tokens)],
          ]),
          u.input_tokens != null && u.output_tokens != null
            ? meter(
                "Input share of token usage",
                u.input_tokens,
                u.input_tokens + u.output_tokens,
                "token-split",
              )
            : null,
          u.unpriced_calls > 0 ? note("Some calls have no price.") : null,
          jump("usage"),
        ),
        card(
          "System health",
          rows([
            ["Session", status(h.degraded, "Degraded", "No degradation")],
            ["Alerts", number(h.alerts)],
            ["Health events", number(info.audit.totals.health)],
          ]),
          jump("health"),
        ),
      ),
      grid(
        card("Evidence levels", proofChart(), jump("quality")),
        card(
          "Evidence records",
          rows([
            ["Unique digests", number(e.total)],
            ["Available at delivery", e.indexed ? number(e.present) : "—"],
            ["Missing at delivery", e.indexed ? number(e.missing) : "—"],
          ]),
          box(
            "ins-line",
            jump("evidence"),
            link("Defense review", () => {
              dialog.close();
              showPanel("review");
            }),
          ),
        ),
      ),
    ];
  }

  function usage() {
    const u = info.usage;
    const selected = filter || "roles",
      groups = u[selected];
    const max = Math.max(0, ...groups.items.map((x) => x.calls ?? 0));
    const pickGroup = pick(
      "Break down usage",
      [
        ["roles", "By role"],
        ["models", "By model"],
      ],
      selected,
      (value) => {
        filter = value;
        page = 0;
      },
    );
    const messages = [];
    if (u.partial)
      messages.push(
        "Partial totals from recorded calls. No final summary yet.",
      );
    if (u.estimated) messages.push("Includes estimated token counts.");
    if (u.unpriced_calls > 0)
      messages.push(
        `${number(u.unpriced_calls)} unpriced ${u.unpriced_calls === 1 ? "call" : "calls"}. Costs cover priced calls only.`,
      );
    if (u.calls == null && u.input_tokens == null && u.cost_usd == null)
      messages.push("No usage figures were saved for this session.");
    return [
      metrics([
        ["Input tokens", number(u.input_tokens), "aqua"],
        ["Output tokens", number(u.output_tokens), "lilac"],
        ["Cached input", number(u.cached_input_tokens)],
        ["Model calls", number(u.calls)],
      ]),
      ...messages.map(note),
      card(
        u.unpriced_calls > 0 ? "Partial cost in USD" : "Cost in USD",
        box(
          "ins-line",
          el("strong", { class: "ins-price", text: costText(u) }),
          txt(
            u.max_cost_usd == null
              ? "No limit recorded"
              : `${u.max_cost_usd > 0 && u.cost_usd != null ? percent(u.cost_usd / u.max_cost_usd) + " of " : ""}${usd(u.max_cost_usd)} limit`,
          ),
        ),
        meter(
          "Cost against budget",
          u.cost_usd,
          u.max_cost_usd,
          u.cost_usd > u.max_cost_usd ? "peach" : "",
        ),
        u.max_cost_usd != null && u.cost_usd > u.max_cost_usd
          ? note("Recorded cost exceeded the budget.")
          : null,
      ),
      box("ins-line", el("h4", { text: "Usage breakdown" }), pickGroup),
      groups.items.length
        ? box(
            "ins-table",
            box(
              "ins-split ins-labels",
              txt(selected === "roles" ? "Role" : "Model"),
              txt("Calls"),
              selected === "roles" ? txt("In / out") : null,
              txt("USD"),
            ),
            ...groups.items.map((g) =>
              box(
                "ins-split",
                box("", txt(g.name), meter(g.name, g.calls, max)),
                txt(number(g.calls)),
                selected === "roles"
                  ? txt(
                      `${number(g.input_tokens)} / ${number(g.output_tokens)}`,
                    )
                  : null,
                txt(usd(g.cost_usd)),
              ),
            ),
            groups.total > groups.items.length
              ? note(
                  `Top ${groups.items.length} of ${groups.total} by call count.`,
                )
              : null,
          )
        : note("No breakdown was saved for this grouping."),
    ];
  }

  function health() {
    const h = info.health,
      d = h.disk;
    function space(name, value, cap) {
      return box(
        "ins-space",
        box(
          "ins-line",
          txt(name),
          txt(bytes(value) + (cap != null ? " / " + bytes(cap) : "")),
        ),
        meter(name, value, cap, value > cap ? "peach" : ""),
      );
    }
    return [
      metrics([
        [
          "Session",
          status(h.degraded, "Degraded", "Normal"),
          h.degraded ? "peach" : "",
        ],
        ["Session alerts", number(h.alerts)],
        ["Health events", number(info.audit.totals.health)],
        ["Free disk", bytes(d.free_bytes)],
      ]),
      grid(
        card(
          "Storage at last check",
          space("Workspace", d.workspace_bytes, d.max_workspace_bytes),
          space("Database", d.db_bytes, d.max_db_bytes),
          rows([
            ["Evidence", bytes(d.evidence_bytes)],
            ["Spill files", number(d.spill_files)],
            ["Spill size", bytes(d.spill_bytes)],
          ]),
          d.over_budget ? note("A storage budget was exceeded.") : null,
        ),
        card(
          "Recorded health events",
          ...info.audit.items
            .filter((x) => x.group === "health")
            .slice(0, 4)
            .map((x) =>
              box("ins-line", txt(label(x.status)), txt("#" + x.seq)),
            ),
          !info.audit.items.some((x) => x.group === "health")
            ? note("No health events in the loaded history.")
            : null,
          link("View health log", () => navigate("audit", "health")),
        ),
      ),
      el("h4", { text: "Provider snapshots" }),
      h.providers.length
        ? grid(
            ...h.providers.map((p) =>
              card(
                label(p.role),
                rows([
                  ["Circuit breaker", label(p.breaker)],
                  ["Primary failures", number(p.primary_failures)],
                  ["Fallback calls", number(p.fallback_calls)],
                  ["Fallback failures", number(p.fallback_failures)],
                  [
                    "Peak / concurrency limit",
                    number(p.max_active) + " / " + number(p.max_concurrency),
                  ],
                ]),
              ),
            ),
          )
        : note("No provider health snapshots were recorded."),
    ];
  }

  function quality() {
    const q = info.quality;
    return [
      metrics([
        [
          "Completeness",
          status(q.passed, "Passed", "Failed"),
          q.passed ? "aqua" : q.passed === false ? "peach" : "",
        ],
        ["Score", percent(q.score)],
        ["Checks", number(q.checks)],
        ["Reviewed", number(q.reviewed)],
      ]),
      grid(
        card("Evidence levels", proofChart(), jump("evidence")),
        card(
          "Reviewer verdicts",
          rows([
            ["Upheld", number(q.verdicts.uphold)],
            ["Downgraded", number(q.verdicts.downgrade_held)],
            ["Rejected", number(q.verdicts.reject)],
            ["Review failures", number(q.failed)],
          ]),
          link("View review log", () => navigate("audit", "review")),
        ),
      ),
      card(
        "Report checks",
        rows([
          ["Errors", number(q.errors)],
          ["Warnings", number(q.warnings)],
          ["Verified and confirmed", number(q.verified_confirmed)],
          ["Upheld and confirmed", number(q.reviewed_upheld)],
        ]),
      ),
      note(
        "Completeness measures report checks. Evidence levels reflect the saved report and include held findings.",
      ),
    ];
  }

  function paged(items, build) {
    const size = 8;
    if (!items.length) return note("No records match this view.");
    const start = page * size;
    const list = box(
      "ins-table",
      ...items.slice(start, start + size).map(build),
    );
    if (items.length <= size) return list;
    function move(by) {
      page += by;
      draw();
      content.focus({ preventScroll: true });
    }
    const prev = button("Previous", () => move(-1)),
      next = button("Next", () => move(1));
    prev.disabled = page === 0;
    next.disabled = start + size >= items.length;
    list.append(
      box(
        "ins-line ins-pager",
        prev,
        txt(
          `${start + 1}–${Math.min(start + size, items.length)} of ${items.length}`,
        ),
        next,
      ),
    );
    return list;
  }
  function evidence() {
    const e = info.evidence;
    const stateOf = (row) =>
      row.exists == null ? "unknown" : row.exists ? "present" : "missing";
    const match = e.items.filter((x) => !filter || stateOf(x) === filter);
    const findings = new Map(data.findings.map((f) => [f.id, f]));
    const selected = pick(
      "Filter evidence",
      [
        ["", "All records"],
        ["present", "Available"],
        ["missing", "Missing"],
        ["unknown", "Unchecked"],
      ],
      filter,
      (value) => {
        filter = value;
        page = 0;
      },
    );
    return [
      metrics([
        ["Digests", number(e.total)],
        ["Available", number(e.present), "aqua"],
        ["Missing", number(e.missing), e.missing ? "peach" : ""],
        ["Unchecked", number(e.total - e.present - e.missing)],
      ]),
      note(
        e.indexed
          ? "Availability reflects the saved delivery index. No file contents are loaded."
          : "No delivery index was saved. Only digests referenced by session findings are listed.",
      ),
      e.invalid ? note(`${e.invalid} malformed index entries omitted.`) : null,
      box(
        "ins-line",
        el("h4", {
          text: `SHA-256 · ${match.length}${match.length === 1 ? " record" : " records"}`,
        }),
        selected,
      ),
      e.items.length < e.total
        ? note(
            `Filters apply to the first ${e.items.length} of ${e.total} entries.`,
          )
        : null,
      paged(match, (x) =>
        box(
          "ins-record",
          box(
            "ins-line",
            el("code", {
              text: x.sha256.slice(0, 12) + "…" + x.sha256.slice(-8),
            }),
            txt(
              x.exists == null
                ? "Unchecked"
                : x.exists
                  ? "Available"
                  : "Missing",
              x.exists === false ? "peach" : x.exists ? "aqua" : "",
            ),
          ),
          box(
            "ins-line",
            el(
              "details",
              {},
              el("summary", { text: "Full digest" }),
              el("code", { text: x.sha256 }),
            ),
            txt(
              `${bytes(x.size)} · ${number(x.references)} ${x.references === 1 ? "reference" : "references"}`,
            ),
          ),
          ...x.findings
            .filter((id) => findings.has(id))
            .map((id) =>
              link(findings.get(id).title || "View finding", () => {
                dialog.close();
                openFinding(id);
              }),
            ),
        ),
      ),
    ];
  }

  function audit() {
    const a = info.audit;
    const groups = {
      policy: "Policy",
      approval: "Approvals",
      review: "Reviews",
      health: "Health",
    };
    const options = Object.entries(groups);
    const selected = pick(
      "Filter audit log",
      [["", "All events"], ...options],
      filter,
      (value) => {
        filter = value;
        page = 0;
      },
    );
    const match = a.items.filter((x) => !filter || x.group === filter);
    return [
      metrics(options.map(([key, name]) => [name, number(a.totals[key])])),
      box(
        "ins-line",
        el("h4", {
          text: `${match.length} matching ${match.length === 1 ? "event" : "events"}`,
        }),
        selected,
      ),
      note(
        `Newest first · ${a.items.length} of ${totals()} events loaded. Filters apply to loaded events.`,
      ),
      paged(match, (x) => {
        const time = new Date(x.created_at);
        return box(
          "ins-event",
          txt("#" + x.seq),
          txt(groups[x.group]),
          txt(label(x.status)),
          txt(
            Number.isFinite(time.valueOf())
              ? time.toLocaleString([], {
                  month: "short",
                  day: "numeric",
                  hour: "2-digit",
                  minute: "2-digit",
                  second: "2-digit",
                })
              : "—",
          ),
        );
      }),
    ];
  }
  const builders = { overview, usage, health, quality, evidence, audit };
  function draw() {
    for (const b of nav.children)
      b.setAttribute("aria-pressed", String(b.dataset.page === active));
    const [, , title, role] = pages[active];
    content.replaceChildren(
      box(
        "ins-intro",
        box(
          "",
          el("h3", { id: "insights-heading", text: title }),
          note(`${data.run_id} · Saved through record #${data.last_seq}`),
        ),
        mascot(agentFor(role)),
      ),
      ...builders[active]().filter(Boolean),
    );
    content.scrollTop = 0;
  }
  function navigate(key, selected = "") {
    active = key;
    filter = selected;
    page = 0;
    draw();
    content.focus({ preventScroll: true });
  }
  for (const [key, [name, symbol]] of Object.entries(pages)) {
    const b = button(name, () => navigate(key), "ins-nav");
    b.prepend(icon(symbol));
    b.dataset.page = key;
    nav.append(b);
  }
  function open(session, key = "overview") {
    if (!session?.run_id || !session.insights) return;
    data = session;
    info = data.insights;
    document.getElementById("insights-session").textContent =
      data.title || data.goal || data.run_id;
    navigate(Object.hasOwn(pages, key) ? key : "overview");
    openDialog("insights-dialog");
  }
  function sync(session) {
    const available = !!session?.run_id && !!session.insights;
    for (const id of ["open-insights", "insights-button"])
      document.getElementById(id).disabled = !available;
    if (dialog.open && session?.run_id !== data?.run_id) dialog.close();
  }
  dialog.addEventListener("close", () => {
    if (dialog.open) return;
    content.replaceChildren();
    document.getElementById("insights-session").textContent = "";
    data = info = null;
  });
  return { open, sync };
}
