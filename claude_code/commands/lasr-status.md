---
description: Show LASR run status, coverage, and held findings
argument-hint: [run-id]
---

Show LASR status. Run id or notes: $ARGUMENTS

1. Use the LASR MCP `status` and `coverage` tools for the run. If no run
   id is given, list what runs exist in the database and ask which one.
2. Summarize: intents by state, coverage tested versus gaps, held
   findings with their hold reasons, confirmed findings awaiting operator
   review, and budget usage as reported.
3. End with the single most useful next action.
