---
description: Start a LASR harness hunt against one in-scope target
argument-hint: <target-url> [program scope and rules]
---

Start a LASR hunt. Target and notes: $ARGUMENTS

1. Restate the program scope and binding rules from the notes. If scope is
   missing or ambiguous, ask before touching anything.
2. Write a short plan of attack, then create the run with the LASR MCP
   `create_run` tool (pass `coordinator_token` read from
   `<db>.coordinator_token`) so scope freezes. One target, one run.
3. Split the plan into intents with `add_intent` (also with the coordinator
   token), claim the first batch with `claim`, and begin testing.
   Record coverage and negative results as you go.
4. Report findings only through the evidence gate: observed impact plus a
   benign negative control, then two-judge vetting. Prepare drafts for the
   operator; never submit.
