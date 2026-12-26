---
description: Start a LASR hunt run against one in-scope target
agent: lasr-hunter
---

Start a LASR hunt. Target and notes: $ARGUMENTS

1. Restate the program scope and binding rules from the notes. If scope is
   missing or ambiguous, ask before touching anything.
2. Write a short plan of attack, then create the run with the LASR MCP
   `create_run` tool so scope freezes (pass `coordinator_token` read from
   `<db>.coordinator_token`). One target, one run.
3. Split the plan into intents with budgets, claim the first batch, and
   begin testing. Record coverage and negatives as you go.
4. Report findings only through the evidence gate: observed impact plus a
   benign negative control, then two-judge vetting. Prepare drafts for
   the operator; never submit.
