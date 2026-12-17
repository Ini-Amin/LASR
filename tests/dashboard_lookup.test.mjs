import assert from "node:assert/strict";
import test from "node:test";
import { answerReport } from "../src/lasr/dashboard_assets/report-lookup.mjs";
import { graphPositions } from "../src/lasr/dashboard_assets/workspace-graph.mjs";
const data = {
  run_id: "review",
  findings: [
    {
      id: "f1",
      agent_id: "codeaudit",
      title: "Refresh notice",
      description: "A stale data message is needed.",
      severity: "low",
      status: "confirmed",
      evidence_quote: "Last successful snapshot",
      verification_method: "UI review",
    },
  ],
  activity: [
    { seq: 1, agent_id: "planner", kind: "summary", text: "Review complete." },
    {
      seq: 2,
      agent_id: "codeaudit",
      kind: "note",
      text: "Retain the draft during refresh.",
    },
  ],
  agents: [
    {
      id: "codeaudit",
      name: "Trace",
      title: "Code audit",
      events: 2,
      messages: 1,
      tasks: [
        { id: "t", title: "Review UI", status: "done", facts_written: 1 },
      ],
      model: "fixture",
    },
  ],
};
test("evidence answers retain recorded text and finding source", () => {
  const a = answerReport(data, "Tunjukkan bukti");
  assert.match(a.text, /Last successful snapshot/);
  assert.equal(a.sources[0].id, "f1");
});
test("specialist filters do not leak other profiles into answers", () => {
  assert.equal(answerReport(data, "findings", "recon").sources.length, 0);
  assert.equal(answerReport(data, "draft", "recon").sources.length, 0);
});
test("unknown questions do not fabricate an answer", () => {
  assert.match(
    answerReport(data, "unrelated encyclopedia").text,
    /couldn’t find/,
  );
  assert.deepEqual(answerReport(null, "summary").sources, []);
});
test("keyword lookup links actual event records without mutating data", () => {
  const before = JSON.stringify(data);
  const a = answerReport(data, "draft");
  assert.equal(a.sources[0].id, "2");
  assert.equal(JSON.stringify(data), before);
});
test("graph layout supports empty and large single-type graphs", () => {
  assert.equal(graphPositions([]).positions.size, 0);
  const nodes = Array.from({ length: 80 }, (_, i) => ({
    id: String(i),
    type: "intent",
  }));
  const g = graphPositions(nodes);
  assert.equal(g.positions.size, 80);
  assert.equal(new Set([...g.positions.values()].map((p) => p.y)).size, 80);
  assert.ok([...g.positions.values()].every((p) => p.y > 0 && p.y < g.height));
});
