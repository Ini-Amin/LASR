---
description: Run the LASR XSS scanner lane against one URL
argument-hint: <url> [notes]
---

Run the LASR XSS lane. Target URL and notes: $ARGUMENTS

1. Confirm the URL is inside the current run scope. If there is no run
   yet, create one first with the LASR MCP `create_run` tool.
2. Run `lasr xss <url> --preset bounty` in the shell. Add planting flags
   (`--stored`, `--api-stored`, `--register`, `--blind`) only when the
   program rules and the operator allow creating records or accounts.
3. Read the JSON/Markdown report. Confirmed means canary execution plus a
   clean negative control; reflected-only is not a finding.
4. Record confirmed results as evidence on the matching intent, run
   two-judge vetting, and hand the operator a submission-ready draft.
   Never submit.
