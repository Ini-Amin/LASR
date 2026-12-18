# Conversation-centered review workspace

Open an existing database with `lasr dashboard --db ./lasr.db` and follow the
printed local URL. The root page is a glass workspace with an icon rail,
conversation, and contextual tools dock. On screens below 980px, the dock opens
as a dialog. The agent directory is a dialog at every viewport.

The public Decepticon workspace screenshots informed the composition: quiet
translucent surfaces, inline specialist activity, a persistent composer, and
details beside the conversation. Source code, styling, and mascot artwork here
are original. No Decepticon code or artwork is bundled.

## Team identities

| Mascot name | Existing runtime key | Represents |
| --- | --- | --- |
| Atlas | `planner` | Coordinator |
| Sage | `reviewer` | Evidence reviewer |
| Orbit | `generalist` | Generalist worker profile |
| Scout | `recon` | Recon specialist |
| Key | `auth` | Authentication specialist |
| Ward | `access_control` | Access control specialist |
| Flux | `injection` | Injection specialist |
| Pixel | `xss` | XSS specialist |
| Relay | `ssrf` | SSRF specialist |
| Bolt | `misconfig` | Misconfiguration specialist |
| Loop | `business_logic` | Business logic specialist |
| Veil | `info_disclosure` | Disclosure specialist |
| Trace | `codeaudit` | Code audit specialist |

## Conversation and agent identity

The default Conversation tab combines saved agent messages with expandable task
cards and a separate report-question history. Activity exposes the chronological
record with source sequence numbers. Specialist selection filters the current
records; Everyone restores the complete session. Profiles show recorded models,
worker slots and tasks from LASR's registry. Reused worker slots do not relabel
older contributions. Custom profiles receive a fallback mascot.

The composer is an actual local question/answer interface, explicitly labeled
**Local report lookup** and **No AI model connected**. It retrieves summaries,
findings, evidence, tasks, contributors, or matching keywords from the loaded
session. Replies identify their source findings, events or profiles. It cannot
reason beyond those records, run a task, send instructions to an agent, or invoke
a provider. A mascot on a lookup reply identifies the selected review persona;
it is not evidence of a new model response. English and Indonesian category
keywords are supported; other text is searched literally.

Questions and answers persist per session in this browser, separately from the
original ledger. Notes remain personal annotations in a separate tab. Input
drafts survive data refreshes and session switches within the page. Enter sends
a question, Shift+Enter adds a line, and IME composition is respected.

## Right-hand workspace

| Panel | Available behavior | Data boundary |
| --- | --- | --- |
| Live controls | Approve or deny pending tool requests and queue pause, resume, stop or planner messages in the shared file-based control plane. | Bounded queue state with redacted arguments. A running hunt consumes the queue; the workspace does not execute tools or start agents. |
| Terminal | Inspect recorded tool-call/result metadata, specialist identity and timestamps. | No shell input, raw arguments or result bodies. It is not a live terminal. |
| Browser | Displays an explicit unavailable state. | No browser stream or saved screenshot adapter is implemented. |
| Exploration graph | Select nodes, inspect relationships, zoom/fit, or use a keyboard-accessible node list. | Uses the existing exploration projection; it does not infer new paths or causal links. |
| Specialists | View original mascots, specialties, tasks and contributions. | Status refers to session records, not process health. |
| Reports | Read the session summary and inspect finding evidence and status beside the conversation. | Displayed claims are not independent verification. |
| Defense review | Compare recorded validation results, open a local defensive pack, or review observation provenance. | Session counts and optional local file details remain separate. |

The graph widens the right pane while keeping the conversation and composer
visible. Graph edges retain source relationship labels. Node attributes such as
instructions are excluded; only IDs, types, labels and status are projected.

## Defense review

The shield in the header opens the review beside the conversation. The
**Detection rules** selector follows the latest record by default. Select a
specific record to keep it in view as the ledger changes. The workspace lists
the last 20 validation records from session summaries and saved defensive packs.
Missing data, malformed counts, failed builds and empty samples have distinct
states. Rejections count candidate rules that matched legitimate traffic.
A pass means zero false positives in the supplied sample only.

**Open JSON** reads an existing LASR v1 defensive pack up to 4 MiB in this
tab. The reader checks the run ID, candidate and rule IDs, outcome counts
and summary consistency. It does not verify authenticity or rerun validation.
Use the outcome filter to inspect candidates and follow matching finding links.
The view retains counts and IDs only. The original file stays on your device.
Choose **Remove**, switch sessions or reload the page to clear the import.

**Observations** filters facts in the loaded activity by reported confidence,
context and presence of an evidence reference. Open a record to see it in
Activity. Older facts without confidence show **Unspecified**. A reference
indicates that a SHA-256 value was recorded. This view does not read evidence
blobs, raw observation qualifiers or quoted contents.

Ask **Ringkas validasi aturan** or **Review detection rules** in the team chat
for the latest ledger result. Its source opens that specific record while it
is still in the history window. Imported files never feed the chat. Ask
**Tunjukkan observasi** for up to five recent facts in the selected scope.
Specialist views show questions saved under that profile. All agents includes
the entire saved conversation, including older questions without a profile tag.

## Workspace feature map

| Session data | Where to look | Scope |
| --- | --- | --- |
| Saved messages and tasks | Conversation, Activity, agent directory | Local lookup and specialist profiles |
| Findings and coverage | Findings, Coverage, finding details | Recorded status, evidence and aggregate coverage |
| Detection results and observations | Defense review | Saved outcomes, optional local pack, provenance flags |
| Tool metadata and relationships | Terminal, Exploration graph | Recorded names, stages and links |
| Duration and outcome totals | Insights → Overview | Selected session, across all roles |
| Token use, model calls and cost | Insights → Usage & cost | Budget, cached input, estimates, missing prices, breakdown by role or model |
| Disk and provider status | Insights → System health | Saved storage, limits, fallback counts, circuit state and number of session alerts |
| Delivery checks and reviewer results | Insights → Report quality | Completeness, error and warning counts, proof levels and verdict totals |
| Saved evidence references | Insights → Evidence index | Filter by availability at delivery, inspect digests and open linked findings |
| Policy and approval decisions | Insights → Audit log, Live controls | Historical metadata alongside review and health events; pending queues and recorded decisions |
| Session history and personal notes | Session history, Notes | Reopen one session, keep browser-local annotations |
| Autonomous run narrative | Autonomous → Run map, Work queue, Checkpoints | Reconstruct saved planning, task ownership, progress and outcomes |

The chart icon opens **Session insights** on all screen sizes. Each page
uses the snapshot visible when opened. Close it to resume periodic refresh.
Questions such as **Berapa biaya sesi ini?**, **System health**, **Kualitas
laporan**, **Indeks bukti** and **Log audit** open the corresponding page
from team chat. A saved reply retains its original figures. Its link opens
the latest loaded snapshot for that session.

An em dash marks missing data. Until a final summary exists, recorded model
calls can supply partial token counts. A missing token count in any call
leaves that total blank. Unpriced calls are excluded from costs. The usage
table shows the top 40 groups by call count. The audit log shows up to 200
recent events, and the index shows up to 200 valid digests with up to ten
finding links each. Filters operate on the loaded rows. Without an index,
finding digests are marked unchecked. No evidence blobs are opened.

The workspace API exposes these bounded values under `insights`. Its `summary`
contains only the status, final message, round and call counts, cost and
degradation flag. Nested settlement text, alert contents, raw reviewer data
and validation messages are excluded from this summary.

## Autonomous workspace

The route icon and the **Autonomous** header button open a read-only narrative
for the selected session.

| Page | Uses saved records to show | Does not do |
| --- | --- | --- |
| Run map | Plan, work, review and report stages, with links to their latest record | Predict the next stage or run an agent |
| Work queue | Task cards, assigned specialist, saved status, facts written and activity count | Reassign, create, pause or schedule a task |
| Checkpoints | Task updates, findings and the session outcome | Alter a finding or replay evidence |

The session goal, mode, tasks, activity, findings and tool-event total already
exist in the workspace response. This UI groups those fields into an
autonomous run narrative. A missing row means no matching saved record is in
the loaded session. Status remains historical, even for a running session.

Ask **Tampilkan alur agent**, **Show autonomous flow**, **Antrian kerja** or
**Run map** in report chat. The response gives only saved task totals and
links to the run map. Selecting one specialist scopes chat questions, so
choose all agents for the session-wide autonomous view.

### UI boundary

Autonomous is a presentation of the existing engine and stays read-only. Live
approval and steering controls are in the workspace **Live controls** panel,
which uses the same `<db>.control` file queues as the classic dashboard and
CLI. Queueing a command or deciding an approval does not dispatch an agent or
execute a tool in the browser; a running hunt consumes the queue. The classic
dashboard remains available at `/classic`.

### Remaining gaps

The workspace lacks a saved browser recording viewer, cross-session comparisons,
and a report export screen. Session alerts are LASR runtime records. There is
no external SIEM ingestion, SOAR connector or incident queue in this dashboard.

## Live controls

The **Live controls** tool opens pending approval requests, recent recorded
approval decisions, queue actions and pending steering commands. Approve and
Deny post to `/api/approvals/<request_id>`; Pause, Resume, Stop and planner
messages post to `/api/steer`. Unknown or invalid input returns an error from
the API and is shown inline without fabricating a queued item. An empty message
is rejected locally.

The steering draft, focus and cursor survive polling refreshes while the panel
remains open. The panel polls the workspace snapshot and re-renders when the
queue or decision list changes; it does not consume queue files. Pending
approval arguments are the server-redacted, bounded browser projection, not raw
tool arguments. Internal queue metadata and approver reasons are not projected
into the workspace.

## State, privacy and limits

The UI uses GET requests to the local dashboard, plus POST requests only to
`/api/steer` and `/api/approvals/<request_id>` when the operator uses **Live
controls**. It polls every five seconds while visible, allows one in-flight
request, cancels superseded requests, and retains the last successful snapshot
with an explicit stale label after errors. A failed session switch clears old
session content instead of relabeling it. `Connected` refers to the API
connection, not a live agent or browser process.

All remote text uses DOM text APIs. Static modules and assets are packaged locally
under a fixed allowlist and strict CSP. The server redacts a browser-facing copy
without changing ledger records. Redaction remains best effort.

- Activity: latest 300 displayable records; individual text fields up to 6,000 characters.
- Tools: latest 120 metadata events, with the full count shown.
- Graph: first 80 nodes in the existing projection order and up to 200 edges whose endpoints remain present; displayed/total counts are shown. Full labels are available in node details and the node list.
- Session history: latest 100 sessions. The existing reader retains its one-million-event bound; this UI does not add server-side pagination.
- Chat: 50 questions per session, up to 2,000 characters each; responses up to 18,000 characters and 15 references.
- Notes: 50 per session, up to 6,000 characters each.
- Live controls: up to 20 pending approvals and 20 pending steering commands shown, with full counts. Approval arguments are truncated to 1,200 characters and steering messages to 500; recent decisions show up to 20 entries with only sequence, tool and approved flag.

Malformed browser history is not overwritten. Failed storage writes preserve the
draft and show an error without fabricating a saved reply. Local storage is tied
to the browser origin and run ID, is not backed up, and is not a transactional
multi-user collaboration store. Changing the dashboard port changes its origin.

An empty ledger produces an empty state. Synthetic example data exists only in
`tests/dashboard_fixtures.py` and is never inserted into a user's database.

## Validation

```sh
PYTHONPATH=src pytest tests/test_dashboard.py tests/test_dashboard_workspace.py tests/test_coverage.py tests/test_redaction.py
node --test tests/dashboard_*.test.mjs
PYTHONPATH=src LASR_TEST_CHROMIUM=/path/to/chromium python tests/dashboard_browser.py
```

The browser check uses a temporary synthetic ledger, blocks non-loopback
requests, and verifies that writes go only to the live control endpoints with no
agent dispatch. It covers local report answers and source inspection, persistent
history, scoped specialist responses, drafts, live approval and steering queues,
draft focus across polling, session switching, graph keyboard selection, notes,
stale refresh recovery, storage failures, corrupt history, and
desktop/tablet/mobile layouts.

## Mascot asset provenance

`src/lasr/dashboard_assets/mascots.png` is an original transparent 4×4 atlas created
with the built-in image-generation tool. It is copied into the repository
unchanged. CSS selects the corresponding cell for each profile; there is no
runtime image-generation request. The generation prompt is recorded in
`docs/reviews/mascot-art-prompt.txt`.
