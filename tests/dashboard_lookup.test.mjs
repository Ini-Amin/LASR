import assert from "node:assert/strict";
import test from "node:test";
import { answerReport } from "../src/lasr/dashboard_assets/report-lookup.mjs";
import {
  graphPositions,
  graphViewBox,
} from "../src/lasr/dashboard_assets/workspace-graph.mjs";
import {
  parsePack,
  readPack,
} from "../src/lasr/dashboard_assets/review-data.mjs";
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
test("session insight answers route to the right view in both languages", () => {
  const session = {
    ...data,
    insights: {
      usage: {
        calls: 3,
        cost_usd: 0,
        unpriced_calls: 3,
        priced_calls: 0,
        estimated: true,
      },
      quality: { passed: false, checks: 7, reviewed: 1 },
      health: { alerts: 0, providers: [] },
      evidence: { indexed: false, total: 2 },
      audit: { totals: { health: 1, approval: 3, policy: 5, review: 2 } },
    },
  };
  for (const [q, id, match] of [
    ["Berapa biaya sesi ini?", "usage", /unpriced/],
    ["Token usage", "usage", /Includes estimates/],
    ["Kualitas laporan", "quality", /failed/],
    ["System health", "health", /Health events · 1/],
    ["Indeks bukti", "evidence", /No delivery index/],
    ["Log audit", "audit", /Approvals · 3/],
  ]) {
    const reply = answerReport(session, q);
    assert.match(reply.text, match);
    assert.equal(reply.sources[0].kind, "insights");
    assert.equal(reply.sources[0].id, id);
    assert.deepEqual(answerReport(session, q, "codeaudit").sources, []);
  }
});

test("autonomous flow lookup reports saved task status without inventing work", () => {
  const session = {
    ...data,
    finished: true,
    agents: [
      ...data.agents,
      {
        id: "recon",
        name: "Scout",
        title: "Recon",
        events: 0,
        messages: 0,
        tasks: [{ id: "waiting", title: "Read docs", status: "pending" }],
      },
    ],
  };
  for (const question of [
    "Show autonomous flow",
    "Alur agent",
    "Antrian kerja",
  ]) {
    const answer = answerReport(session, question);
    assert.match(answer.text, /2 recorded tasks · 1 complete · 0 in progress/);
    assert.deepEqual(answer.sources, [
      {
        kind: "autonomous",
        id: "map",
        label: "Autonomous flow · Run map",
      },
    ]);
  }
  assert.deepEqual(answerReport(session, "autonomous", "recon").sources, []);
  assert.equal(
    answerReport(data, "autonomous flow").sources[0].kind,
    "autonomous",
  );
});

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
  const points = [...g.positions.values()];
  assert.ok(new Set(points.map((p) => p.x)).size > 1);
  assert.ok(new Set(points.map((p) => p.y)).size > 1);
  assert.equal(new Set(points.map((p) => `${p.x},${p.y}`)).size, 80);
  assert.ok(
    points.every((p) => p.x > 0 && p.x < g.width && p.y > 0 && p.y < g.height),
  );
});

test("graph layout spreads mixed records into a landscape, non-overlapping view", () => {
  const counts = [
    ["intent", 4],
    ["tool", 8],
    ["fact", 18],
  ];
  const nodes = counts.flatMap(([type, count]) =>
    Array.from({ length: count }, (_, i) => ({
      id: `${type}-${i}`,
      type,
    })),
  );
  const g = graphPositions(nodes);
  assert.equal(g.positions.size, 30);
  const ratio = g.width / g.height;
  assert.ok(ratio > 1.4 && ratio < 4, `unexpected graph aspect ${ratio}`);
  const points = [...g.positions.values()];
  assert.equal(new Set(points.map((p) => `${p.x},${p.y}`)).size, 30);
});

function packFixture() {
  const id = "def-0123456789ab";
  const shared = { id, source_finding_id: "f1" };
  const validation = { legitimate_checked: 3, false_positives: 0 };
  return {
    schema_version: 1,
    run_id: data.run_id,
    summary: {
      candidates: 1,
      rules_emitted: 1,
      passed_zero_fp: 1,
      rejected_fp: 0,
      unverifiable: 0,
      no_traffic: 0,
      legitimate_checked: 3,
      extra: "private",
    },
    candidates: [
      {
        ...shared,
        source_title: "private",
        pattern: { body: "private" },
        validation: {
          ...validation,
          candidate_id: id,
          source_finding_id: "f1",
          verdict: "pass_zero_fp",
          unverifiable: 0,
          false_positive_labels: [],
        },
      },
    ],
    rules: [{ ...shared, match: { raw: "private" }, validation }],
  };
}

test("review lookup links a session record and respects specialist scope", () => {
  const record = { seq: 54, state: "ok", summary: packFixture().summary };
  const session = { ...data, review: { validations: [record] } };
  const answer = answerReport(session, "Ringkas validasi aturan");
  assert.match(answer.text, /1 of 1 candidate/);
  assert.equal(answer.sources[0].id, "54");
  assert.equal(answer.sources[0].kind, "validation");
  assert.deepEqual(
    answerReport(session, "Review detection rules", "codeaudit").sources,
    [],
  );
  assert.match(
    answerReport(data, "defensive pack").text,
    /No detection rule review/,
  );
  session.review.validations.unshift({
    seq: 55,
    state: "error",
    summary: null,
  });
  assert.match(
    answerReport(session, "false positives").text,
    /could not build/,
  );
});

test("observation lookup cites only records inside the selected scope", () => {
  const session = {
    ...data,
    activity: data.activity.map((a) => ({
      ...a,
      observation: { confidence: "inferred" },
    })),
  };
  const a = answerReport(session, "Tunjukkan observasi", "codeaudit");
  assert.match(a.text, /inferred/);
  assert.deepEqual(
    a.sources.map((s) => s.id),
    ["2"],
  );
});

test("import keeps counts and session links without carrying raw fields", () => {
  const pack = packFixture();
  const result = parsePack(pack, data);
  assert.equal(result.candidates[0].findingId, "f1");
  assert.equal(
    parsePack(pack, { ...data, findings: [] }).candidates[0].findingId,
    undefined,
  );
  assert.doesNotMatch(JSON.stringify(result), /private/);
  assert.equal(result.summary.rules_emitted, 1);
});

test("import rejects foreign sessions, bad totals, duplicates and mismatched verdicts", () => {
  for (const change of [
    (p) => (p.run_id = "other"),
    (p) => (p.schema_version = 2),
    (p) => (p.summary.rules_emitted = true),
    (p) => (p.summary.passed_zero_fp = 0),
    (p) => p.candidates.push(p.candidates[0]),
    (p) => (p.candidates[0].validation.verdict = "unverifiable"),
    (p) => (p.candidates[0].validation.unverifiable = -1),
    (p) => (p.candidates[0].validation.false_positives = 1),
    (p) => (p.candidates[0].validation.legitimate_checked = 0),
    (p) => (p.rules[0].id = "def-bad"),
    (p) => (p.rules[0].source_finding_id = "other"),
    (p) => (p.rules[0].validation.false_positives = 1),
    (p) => p.rules.push(p.rules[0]),
    (p) => (p.rules = []),
  ]) {
    const pack = packFixture();
    change(pack);
    assert.throws(() => parsePack(pack, data), /pack|session/);
  }
});

test("empty sample is untested even with no recorded false positives", () => {
  const pack = packFixture();
  pack.rules = [];
  Object.assign(pack.summary, {
    rules_emitted: 0,
    passed_zero_fp: 0,
    no_traffic: 1,
    legitimate_checked: 0,
  });
  const v = pack.candidates[0].validation;
  v.legitimate_checked = 0;
  assert.throws(() => parsePack(pack, data));
  v.verdict = "no_traffic";
  assert.equal(parsePack(pack, data).summary.no_traffic, 1);
});

test("large files are rejected before reading and parse errors omit file contents", async () => {
  let read = false;
  await assert.rejects(
    readPack(
      {
        size: 4 * 1024 * 1024 + 1,
        text: () => {
          read = true;
        },
      },
      data,
    ),
    /4 MiB/,
  );
  assert.equal(read, false);
  await assert.rejects(
    readPack({ size: 10, text: () => "private" }, data),
    /^Error: Could not read this file as JSON\.$/,
  );
});

test("graph viewBox keeps zoom centered and pan inside graph bounds", () => {
  const fit = graphViewBox(520, 1782, 1, { x: 0, y: 0 });
  assert.deepEqual(fit, { x: 0, y: 0, width: 520, height: 1782, zoom: 1 });
  const zoomed = graphViewBox(520, 1782, 1.8, { x: 115.5, y: 396 });
  assert.equal(zoomed.width, 520 / 1.8);
  assert.equal(zoomed.height, 1782 / 1.8);
  assert.equal(zoomed.x, 115.5);
  assert.equal(zoomed.y, 396);
  const clamped = graphViewBox(520, 1782, 1.8, { x: 9999, y: -50 });
  assert.equal(clamped.x, 520 - 520 / 1.8);
  assert.equal(clamped.y, 0);
  const out = graphViewBox(520, 1782, 0.6, { x: 99, y: 99 });
  assert.equal(out.x, 0);
  assert.equal(out.y, 0);
  assert.ok(out.width > 520);
});
