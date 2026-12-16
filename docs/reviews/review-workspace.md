# Discriminator Review · LASR offline review UI

**Scope** — The standalone graded-results reader and its Rust packaging. This is an increment review, not a phase release. P5–P8 remain planned.

**Reviewer** — Codex, in-session implementation and adversarial review. The author also performed the checks. No independent audit or independent reviewer is claimed.

**Implementation** — [7b597a7](https://github.com/Ini-Amin/LASR/commit/7b597a785b7b5311f68c8049e9cfef0dec6c6af3).

## Review questions

| Question | Evidence and decision |
|---|---|
| Does the app provide an actual interaction beyond a report? | Import via the file selector, filter, search, inspect a case, change charts, navigate views, request an aggregate export, clear the report and reset. Chrome exercises these paths with invented records. |
| Can a failed import erase the active evaluation? | Validate before swapping rows. Test malformed JSON, duplicate keys and an incomplete envelope. The six planned cases must remain visible. |
| Can an ID become executable markup or leak through export? | A literal markup-like ID must appear as text. The export test intercepts the generated Blob and checks for the absence of the private canary. No raw file is embedded by the Rust UI command. |
| Are the charts honest about their inputs? | Only the first 32 cases enter the chart, with a visible limit. All cases contribute to metrics. The spokes indicate category membership. Missing and error rows contribute to the planned denominator. |
| Does the app match the visual reference? | Compare the narrow and desktop screenshots with the supplied Swiss board. Check navigation contrast, numerals, button clipping, compact table and visibility of synthetic data indicators. |
| Are numeric claims reproducible? | Local Node checks compared nine values against the Rust CLI on the six-case fixture. F1 was 50%, retrieval recall 60%, context relevance 75%, mean tokens 90 and mean cost 500 µUSD. These numbers verify arithmetic only. |

## Findings

| ID | Severity | Resolution |
|---|---|---|
| UI-01 | High | Resolved. Checking page width alone missed interaction failures. The new workflow requires an explicit completion marker after real browser file reads, case inspection and export. Initial failures are retained [here](https://github.com/Ini-Amin/LASR/actions/runs/49698190467) and [here](https://github.com/Ini-Amin/LASR/actions/runs/49698468435). |
| UI-02 | Medium | Resolved. The initial [interactive screenshots](https://github.com/Ini-Amin/LASR/actions/runs/49698690204) showed a clipped mobile outcome label and an incorrect singular count. Increase the selector width and check singular text. |
| UI-03 | Medium | Resolved. Large group markers looked actionable but initially had no action. Support click, Enter and Space for filtering. Exercise a group marker in CI. |
| UI-04 | Low | Open. Dense maps can have small touch targets. The same records are reachable in the searchable table. |
| UI-05 | Low | Open. The UI uses browser numeric parsing and display rounding. For exact validation use the Rust summarizer. Never use displayed means for invoice reconciliation. |

## Evidence and decision

[CI evidence](https://github.com/Ini-Amin/LASR/actions/runs/49698900274) · [Browser exercise](../../tools/lasr-review/tests/interactive.cjs) · [Input fixture](../../tools/lasr-review/examples/graded.json) · [Reference notes](../review-workspace.md)

**Verdict** — Pass for the offline UI increment. The Linux run passed 31 Rust tests. Chrome completed the interaction checks at 390 and 1440 pixels. The revised screenshots show the full outcome label and singular error text. The static exports also passed layout checks at 360 and 1440 pixels. No unresolved high or critical finding was identified within this scope.

The browser exercise checks the export payload, not the OS download dialog. It does not establish compatibility with Safari, Firefox or assistive technology. This review covers local use on synthetic data. It does not establish benchmark performance or correctness on arbitrary sensitive files.
