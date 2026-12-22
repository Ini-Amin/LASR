const list = (value) =>
  Array.isArray(value)
    ? value.filter((item) => item && typeof item === "object")
    : [];

// Pure helpers for the live file-based control plane queues.
export function controlSummary(controls) {
  const approvals = list(controls?.approvals?.pending);
  const steering = list(controls?.steering?.pending);
  const approvalsTotal = Number.isInteger(controls?.approvals?.pending_total)
    && controls.approvals.pending_total >= 0
    ? controls.approvals.pending_total
    : approvals.length;
  const steeringTotal = Number.isInteger(controls?.steering?.pending_total)
    && controls.steering.pending_total >= 0
    ? controls.steering.pending_total
    : steering.length;
  return {
    pendingApprovals: approvals.length,
    pendingSteering: steering.length,
    approvalsTotal,
    steeringTotal,
  };
}

export function controlsSignature(controls) {
  if (!controls || typeof controls !== "object") return "";
  const approvals = list(controls.approvals?.pending);
  const recent = list(controls.approvals?.recent);
  const steering = list(controls.steering?.pending);
  return JSON.stringify({
    totals: [
      Number.isInteger(controls.approvals?.pending_total)
        ? controls.approvals.pending_total
        : approvals.length,
      Number.isInteger(controls.steering?.pending_total)
        ? controls.steering.pending_total
        : steering.length,
    ],
    approvals: approvals.map((item) => [
      item.request_id || "",
      item.tool || "",
      item.risk_level || "",
      item.arguments || "",
    ]),
    recent: recent.map((item) => [
      item.seq || 0,
      item.tool || "",
      Boolean(item.approved),
      item.created_at || "",
    ]),
    steering: steering.map((item) => [
      item.id || "",
      item.command || "",
      item.text || "",
    ]),
  });
}

export function controlErrorMessage(status, payload) {
  if (payload && typeof payload.error === "string" && payload.error.trim())
    return payload.error.trim();
  return `Control request failed (HTTP ${status})`;
}
