import assert from "node:assert/strict";
import test from "node:test";
import {
  controlErrorMessage,
  controlSummary,
  controlsSignature,
} from "../src/lasr/dashboard_assets/controls.mjs";

test("control summary counts valid pending items and keeps totals", () => {
  assert.deepEqual(controlSummary(undefined), {
    pendingApprovals: 0,
    pendingSteering: 0,
    approvalsTotal: 0,
    steeringTotal: 0,
  });
  assert.deepEqual(
    controlSummary({
      approvals: {
        pending: [{ request_id: "a" }],
        pending_total: 3,
        recent: "invalid",
      },
      steering: { pending: [null, { id: "s1" }] },
    }),
    {
      pendingApprovals: 1,
      pendingSteering: 1,
      approvalsTotal: 3,
      steeringTotal: 1,
    },
  );
});

test("control signature changes with queues and decisions", () => {
  const base = {
    approvals: { pending: [], recent: [], pending_total: 0 },
    steering: { pending: [], pending_total: 0 },
  };
  assert.equal(controlsSignature(base), controlsSignature({ ...base }));
  assert.equal(controlsSignature(undefined), "");
  const pending = {
    ...base,
    approvals: {
      ...base.approvals,
      pending: [
        {
          request_id: "r1",
          tool: "write_file",
          risk_level: "medium",
          arguments: "{}",
        },
      ],
    },
  };
  assert.notEqual(controlsSignature(base), controlsSignature(pending));
  const steering = {
    ...base,
    steering: { ...base.steering, pending: [{ id: "s1", command: "pause", text: "" }] },
  };
  assert.notEqual(controlsSignature(base), controlsSignature(steering));
  const decision = {
    ...base,
    approvals: {
      ...base.approvals,
      recent: [{ seq: 7, tool: "shell", approved: true }],
    },
  };
  assert.notEqual(controlsSignature(base), controlsSignature(decision));
  const timed = {
    ...base,
    approvals: {
      ...base.approvals,
      recent: [
        {
          seq: 7,
          tool: "shell",
          approved: true,
          created_at: "2026-12-22T00:58:16+00:00",
        },
      ],
    },
  };
  assert.notEqual(controlsSignature(decision), controlsSignature(timed));
  const totals = {
    ...base,
    steering: { ...base.steering, pending_total: 21 },
  };
  assert.notEqual(controlsSignature(base), controlsSignature(totals));
});

test("control errors prefer a server message and fall back to status", () => {
  assert.equal(
    controlErrorMessage(400, { error: "  message steering requires text  " }),
    "message steering requires text",
  );
  assert.equal(controlErrorMessage(503, null), "Control request failed (HTTP 503)");
  assert.equal(controlErrorMessage(500, { error: "" }), "Control request failed (HTTP 500)");
});
