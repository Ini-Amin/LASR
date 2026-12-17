# Agent review workspace

The existing local dashboard now opens a workspace centered on recorded agent
activity, specialist profiles and finding evidence. It uses three panels on a
wide screen; on narrow screens the team directory and evidence panel use dialogs.
The composition takes inspiration from the public Decepticon workspace preview.
All implementation and mascot artwork in this increment are original.

Open your existing database with `lasr dashboard --db ./lasr.db`, then follow the
printed local URL. This command opens a viewer; it does not start a research run.
An empty database has an empty state. Synthetic sample content exists only in the
test fixture and is never inserted into a user's database.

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

The roster reads the built-in specialist registry. Custom profiles are added when
they appear in the selected session's records and use a fallback mascot. A profile
can be used by several worker slots, and a slot can be reused for several
specialties. The inspector shows recorded worker IDs and models; it never reports
that a process is alive just because a profile exists. `Connected` refers to the
dashboard connection, while agent status refers to the ledger.

## Interaction

- Select a teammate to filter its recorded activity and inspect its profile.
- Use session history to read another run. This does not change the running
  dashboard's control selection or queue a steering command.
- Open a finding to inspect its recorded description, status and evidence.
- Search the current view. Coverage always describes the entire selected session.
- Save personal review notes on the Notes tab. They persist per session in this
  browser's local storage. They are not messages to an agent or a model.
- Use `/` to focus search, arrow keys to switch tabs, and Escape to close dialogs.
- The previous operator dashboard is available at `/classic` and through Help.

The new workspace performs GET requests only. It does not introduce a chat
provider, execution workflow, or new agent capability. Raw ledger text is rendered
as plain text. A redacted copy is prepared for the review response without changing
source events or evidence. Masking is best effort; it is not an export certification.

## Limits

Activity shows the latest 300 displayable entries, with the total shown in the
view caption. Session history lists the latest 100 sessions. Individual activity
and evidence text fields are bounded to 6,000 characters. A successful view does
not independently verify a finding. The existing snapshot reader still has its
one-million-event read limit; this increment does not implement ledger pagination.

Notes are limited to 50 entries of up to 6,000 characters per session. They are
browser-local, are not synchronized or backed up, and use the origin plus run ID
as their storage boundary. Changing the dashboard port changes the browser origin.
Concurrent edits in different tabs are not a transactional collaboration system.
Failed storage writes keep the draft and display an error.

## Development checks

The Python projection and HTTP tests are included in the normal pytest suite:

```sh
PYTHONPATH=src pytest tests/test_dashboard.py tests/test_dashboard_workspace.py
```

Optional browser checks require Playwright and Chromium:

```sh
PYTHONPATH=src python tests/dashboard_browser.py
```

Set `LASR_TEST_CHROMIUM` to use an already installed Chromium binary. The browser
checks use a temporary synthetic ledger, reject non-loopback browser requests,
and assert that the new workspace sends no write requests. No agent is run.

Static HTML, CSS, JavaScript, SVG and the original PNG mascot atlas are bundled as
Python package data. There is no frontend build step, CDN, or new runtime package.
