# LASR OpenCode pack

Lets OpenCode act as the host brain while LASR owns scope, run state,
evidence, and the finding gate. The agent plans and pivots freely inside
the workspace; LASR decides what counts as proof. Submission and spending
stay human-only.

## Contents

- `agent/lasr-hunter.md`: primary agent profile with the hunt workflow.
- `command/hunt.md`, `command/xss.md`, `command/status.md`: slash
  commands `/hunt`, `/xss`, `/status`.
- `opencode.json`: template registering the LASR harness MCP server
  (`lasr harness mcp --db lasr.db`, stdio).
- `batteries.md`: per-class test batteries tied to LASR lanes.
- `vrt-matrix.md`: severity mapping tied to the pre-report gate.

## Prerequisites

- OpenCode installed and working with your model provider.
- LASR installed so `lasr` is on PATH (`lasr --help` works) from the
  directory you hunt in. The harness MCP server needs no extra packages.
- A hunt workspace directory, one per target, holding `lasr.db`.

## Install

Global (all projects), from your LASR checkout:

```sh
mkdir -p ~/.config/opencode/agents ~/.config/opencode/commands
cp opencode/agent/lasr-hunter.md ~/.config/opencode/agents/
cp opencode/command/*.md ~/.config/opencode/commands/
```

Then merge the `mcp.lasr` block from `opencode/opencode.json` into
`~/.config/opencode/opencode.json` (create it from the template if you
have none). Adjust the `--db` path if you want one shared database
instead of a per-workspace `lasr.db`.

Per project instead: put the same files under `.opencode/agents/` and
`.opencode/commands/` in the hunt workspace, and the config as
`opencode.json` in that workspace root.

Symlinks work too if you want pack updates to flow from the checkout:

```sh
ln -s "$PWD/opencode/agent/lasr-hunter.md" ~/.config/opencode/agents/
```

## Verify

1. Start `opencode` in the hunt workspace, pick the `lasr-hunter` agent.
2. Ask it to list its LASR tools. You should see `create_run`,
   `add_intent`, `claim`, `heartbeat`, `record_evidence`, `observe_http`,
   `submit_result`, `reopen`, `record_finding`, `status`, `coverage`.
3. Run `/status`. With no runs yet it should say so, not crash.
4. Run `/hunt <target>` with the program scope in the notes and watch it
   freeze scope before testing.

## Coordinator token

`lasr harness mcp` writes a random coordinator token to
`<db>.coordinator_token` (mode 600, next to the `--db` database; for the
template above: `lasr.db.coordinator_token`). Coordinator tools
(`create_run`, `add_intent`, `reopen`, `record_finding`) require it as the
`coordinator_token` argument; worker tools (`claim`, `heartbeat`,
`record_evidence`, `observe_http`, `submit_result`) never take it. Optional
`LASR_HARNESS_ALLOWED_SCOPES="example.com,*.example.com"` in the MCP server
`environment` rejects `create_run` scopes outside the operator-allowed hosts.

The OpenCode model is the only model needed: LASR does not call an LLM in
harness mode.

## Other harnesses

- Claude Code: `claude_code/README.md`
- Antigravity: `antigravity/README.md`
- Generic MCP host: `docs/harness.md` ("Hosts" section)

## Honest limits

- Budget accounting is self-reported by workers at heartbeat/result time.
  It is accounting, not real-time hard enforcement inside the host loop.
- `observe_http` performs bounded GET/HEAD only. State-changing proof
  still goes through worker evidence, which the gate treats as
  agent-controlled until independently observed.
- The pack gives the agent wide permissions inside the workspace. The
  hard stops are the frozen scope, human-only submission, and human-only
  spending. Shell access is operator-trusted, not a sandbox.
- Nothing here submits to a program. Drafts stop at the operator.
