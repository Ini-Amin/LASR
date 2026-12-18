import test from "node:test";
import assert from "node:assert/strict";
import {
  formatSavedReports,
  historyPage,
  reportChanges,
  savedReport,
} from "../src/lasr/dashboard_assets/report-lookup.mjs";

const rows = Array.from({ length: 13 }, (_, i) => ({
  id: "r" + i,
  title: "Edition " + (i + 1),
}));
const sample = {
  run_id: "r0",
  title: "Review",
  status: "finished",
  finished: true,
  activity_total: 400,
  activity: [{ text: "PRIVATE RAW" }],
  agents: [{ events: 0 }, { events: 3 }],
  notes: ["PRIVATE NOTE"],
  summary: { final_message: "Reviewed", extra: "PRIVATE DATA" },
};

test("history searches the entire loaded list before slicing", () => {
  const last = historyPage(rows, "", 9, 5);
  assert.equal(last.page, 3);
  assert.equal(last.rows.length, 3);
  const match = historyPage(rows, " R12 ", 3, 5);
  assert.deepEqual(match.rows, [rows[12]]);
  assert.equal(match.page, 1);
  assert.equal(historyPage([], "", 2, 5).page, 1);
  assert.deepEqual(historyPage(rows, "none", 1, 5).rows, []);
  assert.equal(historyPage(rows, "EDITION", 2, 10).start, 10);
});

test("missing, unfinished or mismatched reports cannot be exported", () => {
  assert.throws(() => savedReport(null, "r0"));
  assert.throws(() => savedReport(sample, "r1"));
  assert.throws(() => savedReport({ ...sample, finished: false }, "r0"));
});

test("report files contain only the projected saved summary and totals", () => {
  const one = savedReport(sample, "r0");
  assert.equal(one.entries, 400);
  assert.equal(one.contributors, 1);
  for (const ext of ["json", "txt"]) {
    const output = formatSavedReports([one], ext);
    assert.doesNotMatch(output, /PRIVATE/);
    assert.match(output, /Reviewed/);
  }
  assert.deepEqual(JSON.parse(formatSavedReports([one], "json")), { reports: [one] });
});

test("swapping reports reverses deltas and preserves missing values", () => {
  const a = savedReport(sample, "r0");
  const b = savedReport({
    ...sample, run_id: "r1", activity_total: 390, agents: null,
    summary: { final_message: "New version" },
  }, "r1");
  assert.deepEqual(reportChanges(a, b), {
    entries: -10, contributors: null, summary: "Changed",
  });
  const out = JSON.parse(formatSavedReports([b, a], "json"));
  assert.equal(out.change_from_a_to_b.entries, 10);
  assert.equal(reportChanges(a, a).summary, "Unchanged");
  assert.equal(reportChanges(a, { ...b, summary: "" }).summary, "Unavailable");
});
