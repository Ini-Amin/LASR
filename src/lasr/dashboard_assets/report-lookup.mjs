/** Deterministic report lookup. No model, tool execution, or external requests. */
import { validationMessage } from "./review-data.mjs";

function lookupInsights(info, q, agentId) {
  const { usage: u, quality: r, health: h, evidence: e, audit: a } = info;
  const n = (v) => v ?? "unreported";
  let result;
  if (/\b(token usage|tokens?|biaya|costs?|penggunaan token)\b/.test(q)) {
    const cost =
      u.unpriced_calls > 0 && !u.priced_calls && !u.cost_usd
        ? "unpriced"
        : u.cost_usd == null
          ? "unreported"
          : "USD " + u.cost_usd;
    result = [
      "usage",
      "Usage & cost",
      `Model calls · ${n(u.calls)}\nInput tokens · ${n(u.input_tokens)}\nOutput tokens · ${n(u.output_tokens)}\nRecorded cost · ${cost}${u.unpriced_calls > 0 ? " (some calls unpriced)" : ""}${u.estimated ? "\nIncludes estimates." : ""}${u.partial ? "\nPartial totals from recorded calls." : ""}`,
    ];
  } else if (
    /\b(report quality|kualitas laporan|completeness|kelengkapan laporan)\b/.test(
      q,
    )
  ) {
    result = [
      "quality",
      "Report quality",
      `Completeness · ${r.passed == null ? "unreported" : r.passed ? "passed" : "failed"}\nChecks · ${n(r.checks)}\nReviewer decisions · ${n(r.reviewed)}`,
    ];
  } else if (/\b(health|kesehatan|disk|penyimpanan|alerts?)\b/.test(q)) {
    result = [
      "health",
      "System health",
      `Session alerts · ${n(h.alerts)}\nHealth events · ${a.totals.health}\nProvider snapshots · ${h.providers.length}`,
    ];
  } else if (/\b(evidence index|indeks bukti)\b/.test(q)) {
    result = [
      "evidence",
      "Evidence index",
      e.indexed
        ? `${e.total} digests in the delivery index · ${e.present} available · ${e.missing} missing · ${e.total - e.present - e.missing} unchecked.`
        : `No delivery index was recorded. The session references ${e.total} finding digests.`,
    ];
  } else if (/\b(audit log|log audit|riwayat keputusan)\b/.test(q)) {
    result = [
      "audit",
      "Audit log",
      `Policy · ${a.totals.policy}\nApprovals · ${a.totals.approval}\nReviews · ${a.totals.review}\nHealth · ${a.totals.health}`,
    ];
  }
  if (!result) return null;
  if (agentId !== "all")
    return {
      text: "Choose all agents to view session-wide insights.",
      sources: [],
    };
  const [id, label, text] = result;
  return {
    text,
    sources: [{ kind: "insights", id, label: label + " · Latest" }],
  };
}

function lookupAutonomous(data, q, agentId) {
  if (
    !/\b(autonomous|autopilot|run map|work queue|agent flow|alur agent|mode otonom|antrian kerja|rencana agent)\b/.test(
      q,
    )
  )
    return null;
  if (agentId !== "all")
    return {
      text: "Choose all agents to review the session-wide autonomous flow.",
      sources: [],
    };
  const profiles = data.agents || [];
  const tasks = profiles.flatMap((profile) => profile.tasks || []);
  const completed = tasks.filter((task) =>
    ["done", "complete", "completed", "finished"].includes(
      String(task.status).toLowerCase(),
    ),
  ).length;
  const current = tasks.filter((task) =>
    ["working", "running", "claimed", "in_progress", "active"].includes(
      String(task.status).toLowerCase(),
    ),
  ).length;
  return {
    text:
      `${tasks.length} recorded ${tasks.length === 1 ? "task" : "tasks"} · ` +
      `${completed} complete · ${current} in progress.\n\n` +
      (data.finished
        ? "The session has a saved outcome. Open the run map to trace the recorded plan, work, review and report stages."
        : "The session has no saved outcome yet. Open the run map to follow recorded stages."),
    sources: [
      {
        kind: "autonomous",
        id: "map",
        label: "Autonomous flow · Run map",
      },
    ],
  };
}

export function answerReport(data, question, agentId = "all") {
  if (!data?.run_id)
    return { text: "Choose a saved session first.", sources: [] };
  const q = question.toLowerCase();
  const autonomous = lookupAutonomous(data, q, agentId);
  if (autonomous) return autonomous;
  const insight = data.insights && lookupInsights(data.insights, q, agentId);
  if (insight) return insight;
  const findings = data.findings.filter(
    (f) => agentId === "all" || f.agent_id === agentId,
  );
  const activity = data.activity.filter(
    (a) => agentId === "all" || a.agent_id === agentId,
  );
  const profiles = data.agents.filter(
    (a) => agentId === "all" || a.id === agentId,
  );
  const findingSource = (f) => ({ kind: "finding", id: f.id, label: f.title });
  const eventSource = (a) => ({
    kind: "event",
    id: String(a.seq),
    label: `Record #${a.seq}`,
  });
  if (
    /\b(detection rules?|defensive pack|rule validation|false positives?|aturan deteksi|validasi aturan|positif palsu)\b/.test(
      q,
    )
  ) {
    if (agentId !== "all")
      return {
        text: "Rule validation covers the whole session. Choose all agents to review it.",
        sources: [],
      };
    const row = data.review?.validations[0];
    const s = row?.summary;
    const summary = s
      ? `LASR emitted ${s.rules_emitted} of ${s.candidates} candidate ${s.candidates === 1 ? "rule" : "rules"}. The sample contained ${s.legitimate_checked} legitimate ${s.legitimate_checked === 1 ? "request" : "requests"}.\n\n${s.rejected_fp} rejected for false positives · ${s.unverifiable} unverifiable · ${s.no_traffic} untested.\n\n`
      : "";
    return {
      text: summary + validationMessage(row),
      sources: row
        ? [
            {
              kind: "validation",
              id: String(row.seq),
              label: `Defense review · #${row.seq}`,
            },
          ]
        : [],
    };
  }
  if (/\b(observations?|observasi)\b/.test(q)) {
    const rows = activity
      .filter((a) => a.observation)
      .slice(-5)
      .reverse();
    return {
      text: rows.length
        ? rows
            .map(
              (a) =>
                `#${a.seq} · ${a.observation.confidence}\n${a.text.slice(0, 900)}`,
            )
            .join("\n\n")
        : "No observations in the loaded activity for this selection.",
      sources: rows.map(eventSource),
    };
  }
  if (/\b(evidence|bukti|proof)\b/.test(q)) {
    if (!findings.length)
      return {
        text: "No finding evidence is recorded for this selection.",
        sources: [],
      };
    return {
      text: findings
        .slice(0, 5)
        .map(
          (f) =>
            `${f.title}\n${f.evidence_quote || f.evidence || "No evidence text recorded."}\nRecorded method: ${f.verification_method || "Not provided"}`,
        )
        .join("\n\n"),
      sources: findings.slice(0, 5).map(findingSource),
    };
  }
  if (/\b(finding|findings|temuan)\b/.test(q)) {
    return {
      text: findings.length
        ? `${findings.length} findings in this selection:\n\n${findings
            .slice(0, 8)
            .map(
              (f) =>
                `• ${f.title} — ${f.severity || "severity not recorded"}, ${f.status || "status not recorded"}.\n${f.description || "No description recorded."}`,
            )
            .join("\n\n")}`
        : "No findings are recorded for this selection.",
      sources: findings.slice(0, 8).map(findingSource),
    };
  }
  if (/\b(who|siapa|agent|agents|team|tim)\b/.test(q)) {
    const active = profiles.filter((a) => a.events);
    return {
      text: active.length
        ? active
            .map(
              (a) =>
                `${a.name} · ${a.title}\n${a.messages} activity entries · ${a.tasks.length} tasks${a.model ? ` · ${a.model}` : ""}`,
            )
            .join("\n\n")
        : "This specialist has no recorded contributions in this session.",
      sources: active.map((a) => ({ kind: "agent", id: a.id, label: a.name })),
    };
  }
  if (/\b(task|tasks|tugas|progress|progres|status)\b/.test(q)) {
    const tasks = profiles.flatMap((a) =>
      a.tasks.map((t) => ({ ...t, agent: a })),
    );
    return {
      text: tasks.length
        ? tasks
            .slice(0, 12)
            .map(
              (t) =>
                `${t.title}\n${t.agent.name} · ${t.status} · ${t.facts_written} facts recorded`,
            )
            .join("\n\n")
        : "No tasks are recorded for this selection.",
      sources: tasks.slice(0, 12).map((t) => ({
        kind: "agent",
        id: t.agent.id,
        label: `${t.agent.name} · task`,
      })),
    };
  }
  if (
    /\b(summary|summarize|summarise|ringkas|ringkasan|rangkum|laporan|report)\b/.test(
      q,
    )
  ) {
    const summary =
      activity.findLast((a) => a.kind === "summary") ||
      activity.findLast((a) => a.kind === "message");
    return {
      text: summary
        ? `${summary.text}\n\n${findings.length} findings · ${profiles.filter((a) => a.events).length} contributing profiles. This is a lookup of saved records, not a new assessment.`
        : "No summary is recorded for this selection. Try findings, evidence, or a term from the report.",
      sources: summary
        ? [eventSource(summary), ...findings.slice(0, 3).map(findingSource)]
        : [],
    };
  }
  const words = [...new Set(q.match(/[\p{L}\p{N}_-]{3,}/gu) || [])].slice(
    0,
    24,
  );
  const ranked = activity
    .map((a) => ({
      a,
      score: words.filter((w) => a.text.toLowerCase().includes(w)).length,
    }))
    .filter((x) => x.score)
    .sort((a, b) => b.score - a.score)
    .slice(0, 4);
  return ranked.length
    ? {
        text: `Matching saved records:\n\n${ranked.map(({ a }) => `#${a.seq} — ${a.text.slice(0, 900)}`).join("\n\n")}`,
        sources: ranked.map(({ a }) => eventSource(a)),
      }
    : {
        text: "I couldn’t find a matching record in the loaded session. Try a report keyword, or ask for a summary, findings, evidence, or team contributions. Local lookup cannot answer beyond these saved records.",
        sources: [],
      };
}

// Saved report presentation. Keep the export allowlist independent of the workspace payload.
export function historyPage(rows, query, requested, size) {
  const term = query.trim().toLowerCase();
  const matches = rows.filter(({ id, title }) =>
    `${title} ${id}`.toLowerCase().includes(term),
  );
  const total = matches.length;
  const pages = Math.max(1, Math.ceil(total / size));
  const page = Math.min(pages, Math.max(1, requested));
  const start = (page - 1) * size;
  return { rows: matches.slice(start, start + size), start, total, page, pages };
}

export function savedReport(data, id) {
  if (!id || data?.run_id !== id || data.finished !== true)
    throw new Error("A matching, completed report is required.");
  const text = (v) => (typeof v === "string" ? v.trim() : "");
  return {
    id,
    title: text(data.title) || id,
    recorded: text(data.last_event_at),
    status: text(data.status) || text(data.summary?.status) || "finished",
    entries: Number.isSafeInteger(data.activity_total) && data.activity_total >= 0
      ? data.activity_total : null,
    contributors: Array.isArray(data.agents)
      ? data.agents.filter((agent) => agent.events > 0).length : null,
    summary: text(data.summary?.final_message),
  };
}

export function reportChanges(a, b) {
  const delta = (key) =>
    a[key] == null || b[key] == null ? null : b[key] - a[key];
  return {
    entries: delta("entries"),
    contributors: delta("contributors"),
    summary: !a.summary || !b.summary
      ? "Unavailable" : a.summary === b.summary ? "Unchanged" : "Changed",
  };
}

export function formatSavedReports(reports, format) {
  const [a, b] = reports;
  const changes = b ? reportChanges(a, b) : undefined;
  if (format === "json")
    return JSON.stringify({ reports, change_from_a_to_b: changes }, null, 2);
  const lines = reports.map((report, index) => [
    `${b ? (index ? "B · " : "A · ") : ""}${report.title}`,
    `Session ID  ${report.id}`,
    `Recorded    ${report.recorded || "Unknown"}`,
    `Status      ${report.status}`,
    `Entries     ${report.entries ?? "Unknown"}`,
    `Contributors  ${report.contributors ?? "Unknown"}`,
    "",
    report.summary || "No summary was recorded.",
  ].join("\n"));
  if (changes) lines.push([
    "Change from A to B",
    `Entries       ${changes.entries ?? "Unknown"}`,
    `Contributors  ${changes.contributors ?? "Unknown"}`,
    `Summary       ${changes.summary}`,
  ].join("\n"));
  return ["LASR · Saved report" + (b ? " comparison" : ""), ...lines].join("\n\n") + "\n";
}
