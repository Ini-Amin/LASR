# Focused review: dashboard presentation and session attribution

Scope: `dashboard.py`, the specialist registry and event attribution interfaces,
the new read-only projection, browser assets, packaging, and their tests. This is
not a whole-repository audit or an evaluation of the autonomous research engine.

## Findings and changes

| Finding in the existing presentation | Resulting behavior |
| --- | --- |
| Specialist identity is buried in long tables. Roles and reusable worker slots are easy to confuse. | Thirteen original mascot identities map to the existing planner, reviewer and built-in specialist keys. Profiles show actual recorded models, worker slots, tasks, and activity. |
| `refresh()` silently returns on HTTP errors and hides network failures. | The new client distinguishes connecting, connected, disconnected and stale-data states. A failed refresh keeps the last valid snapshot with an explicit notice. A failed session switch clears the previous session first. |
| The old page refreshes the entire snapshot for every SSE event as well as on a timer. | The new GET-only view polls with at most one in-flight request, cancels superseded requests, checks response revision, pauses in hidden tabs, and avoids re-rendering an unchanged snapshot. Legacy SSE behavior is unchanged. |
| `_event_in_run` admits unscoped events to the legacy snapshot. That is unsuitable for an agent-specific session transcript. | The new review response uses exact run-ID membership, excluding unscoped records. Existing control API compatibility is preserved. |
| Reusing one worker slot can make a naive roster misattribute earlier activity. | Chronological role and intent assignment determines activity ownership. A finding keeps its original attributed profile even when the intent is later reassigned. |
| Inline UI code makes a strict script policy difficult. | New HTML, CSS and JavaScript are separate packaged resources. The new root page has no inline script/style permission and uses a fixed asset allowlist. Untrusted text is inserted with DOM text APIs. |
| Persistent review notes need explicit failure handling. | Browser-local notes are separated by session, validated before display, bounded, and saved only on user action. Failed saves preserve the draft; malformed storage is not silently replaced. |

## Validation

Python tests cover registry identity, chronological attribution, run isolation,
redacted presentation with unchanged source events, bounded history, custom
profiles, strict CSP and packaged resource responses, read-only session switching,
empty stores, and compatibility with the existing dashboard/control tests.

The optional browser test covers profile filtering, finding inspection, session
switching, plain-text notes, note persistence, draft retention when fresh records
arrive, keyboard tabs/search/dialogs, storage failures, stale refresh recovery,
and overflow at 390, 768 and 1440 pixels. It asserts zero page errors, zero
non-loopback requests, and zero write requests from the new workspace.

## Remaining limitations

- This is a review UI, not new chat inference or agent orchestration. Notes are
  personal annotations and are deliberately labeled that way.
- Activity and evidence text are bounded; full records remain in the ledger.
- The projection still uses the existing bounded full-ledger snapshot read.
  Large-ledger pagination and incremental server-side projections are future work.
- Browser notes are local convenience storage, not durable shared records.
- This change leaves the existing `/classic` control frontend and its action
  endpoints in place. Its inline scripting and action UX were not refactored here.
- No live target interaction, provider call, benchmark claim or P5–P8 completion
  claim is part of this validation.
