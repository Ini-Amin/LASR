/** Only counts and references needed for display leave this parser. */
export const outcomes = [
  {
    key: "passed_zero_fp",
    verdict: "pass_zero_fp",
    label: "Passed",
    tone: "mint",
  },
  {
    key: "rejected_fp",
    verdict: "reject_fp",
    label: "Rejected",
    tone: "peach",
  },
  {
    key: "unverifiable",
    verdict: "unverifiable",
    label: "Unverifiable",
    tone: "lilac",
  },
  {
    key: "no_traffic",
    verdict: "no_traffic",
    label: "No traffic",
    tone: "slate",
  },
];

export function validationMessage(row) {
  if (!row) return "No detection rule review is recorded for this session.";
  if (row.state === "error")
    return "LASR could not build the defensive pack for this record.";
  if (row.state !== "ok")
    return "This validation record has missing or inconsistent counts.";
  const s = row.summary;
  if (!s.candidates) return "This review contained no candidate rules.";
  if (!s.legitimate_checked)
    return "No legitimate traffic was supplied. The candidates remain untested.";
  return "A pass means zero false positives in this sample only.";
}

const isCount = (n) => Number.isSafeInteger(n) && n >= 0;
function requireValid(ok) {
  if (!ok)
    throw new Error("Inconsistent candidate results in the defensive pack.");
}

export function parsePack(pack, data) {
  if (
    pack?.schema_version !== 1 ||
    !pack.summary ||
    !Array.isArray(pack.candidates) ||
    !Array.isArray(pack.rules)
  )
    throw new Error("Choose a LASR defensive pack in JSON format (version 1).");
  if (!data.run_id || pack.run_id !== data.run_id)
    throw new Error("This file belongs to a different session.");

  const checked = pack.summary.legitimate_checked;
  requireValid(isCount(checked));
  const counts = {
    candidates: pack.candidates.length,
    legitimate_checked: checked,
    rules_emitted: pack.rules.length,
    ...Object.fromEntries(outcomes.map((o) => [o.key, 0])),
  };
  const seen = new Set();
  const passed = new Map();
  const findings = new Map(data.findings.map((f) => [f.id, f]));
  const candidates = pack.candidates.map((c) => {
    const v = c?.validation;
    requireValid(
      typeof c?.id === "string" &&
        /^def-[a-f0-9]{12}$/.test(c.id) &&
        !seen.has(c.id) &&
        v?.candidate_id === c.id &&
        (c.source_finding_id === null ||
          typeof c.source_finding_id === "string") &&
        v.source_finding_id === c.source_finding_id &&
        v.legitimate_checked === checked &&
        isCount(v.false_positives) &&
        isCount(v.unverifiable) &&
        v.false_positives + v.unverifiable <= checked,
    );
    seen.add(c.id);
    const verdict = !checked
      ? "no_traffic"
      : v.false_positives
        ? "reject_fp"
        : v.unverifiable
          ? "unverifiable"
          : "pass_zero_fp";
    requireValid(v.verdict === verdict);
    const outcome = outcomes.find((o) => o.verdict === verdict);
    counts[outcome.key]++;
    if (verdict === "pass_zero_fp") passed.set(c.id, c.source_finding_id);
    // Only a finding already visible in the selected session can become a link.
    const finding = findings.get(c.source_finding_id);
    return {
      id: c.id,
      findingId: finding?.id,
      verdict,
      matches: v.false_positives,
      unknown: v.unverifiable,
    };
  });
  for (const rule of pack.rules) {
    requireValid(
      passed.has(rule?.id) &&
        passed.get(rule.id) === rule.source_finding_id &&
        rule.validation?.legitimate_checked === checked &&
        rule.validation.false_positives === 0,
    );
    passed.delete(rule.id);
  }
  requireValid(
    !passed.size &&
      Object.entries(counts).every(([k, v]) => pack.summary[k] === v),
  );
  return { state: "ok", source: "local", summary: counts, candidates };
}

export async function readPack(file, data) {
  if (file.size > 4 * 1024 * 1024)
    throw new Error("Choose a file of 4 MiB or less.");
  let parsed;
  try {
    parsed = JSON.parse(await file.text());
  } catch {
    throw new Error("Could not read this file as JSON.");
  }
  return parsePack(parsed, data);
}
