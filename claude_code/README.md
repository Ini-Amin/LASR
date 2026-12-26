# LASR Claude Code pack

Lets Claude Code act as the host brain while LASR owns scope, run state,
evidence, and the finding gate. The Claude Code model does the planning
and pivoting; LASR decides what counts as proof. LASR needs no LLM key in
harness mode: the harness model is the only model.

## Contents

- `.mcp.json`: project-scope MCP server registration (stdio).
- `agents/lasr-hunter.md`: agent profile with the hunt workflow.
- `commands/lasr-hunt.md`, `commands/lasr-xss.md`, `commands/lasr-status.md`:
  slash commands `/lasr-hunt`, `/lasr-xss`, `/lasr-status`.

## Install (user scope)

```sh
mkdir -p ~/.claude/agents ~/.claude/commands
cp claude_code/agents/lasr-hunter.md ~/.claude/agents/
cp claude_code/commands/*.md ~/.claude/commands/
```

Register the MCP server. Use the path to your LASR checkout so the patched
package wins over any other installed copy, and pick the database file
(relative to the directory Claude Code starts in, or absolute):

```sh
claude mcp add lasr -s user -e PYTHONPATH="$PWD/src" -- \
  python3 -m lasr harness mcp --db "$HOME/.local/share/lasr/harness.db"
```

If LASR is installed on Python path (`pip install -e .`), the plain form
works too:

```sh
claude mcp add lasr -s user -- lasr harness mcp --db lasr.db
```

## Install (project scope)

Copy `.mcp.json` to the hunt workspace root and copy the agent/commands to
`.claude/agents/` and `.claude/commands/` there. Claude Code asks once to
approve the project-scope MCP server.

## Verify

```sh
claude mcp list          # lasr: ... - ✔ Connected
```

Inside Claude Code, `/mcp` lists `lasr` with the 11 tools:
`create_run`, `add_intent`, `claim`, `heartbeat`, `record_evidence`,
`observe_http`, `submit_result`, `reopen`, `record_finding`, `status`,
`coverage`.

## Coordinator token

The MCP server writes a random coordinator token to
`<db>.coordinator_token` (mode 600, next to the `--db` database; for the
command above: `$HOME/.local/share/lasr/harness.db.coordinator_token`).
Coordinator tools (`create_run`, `add_intent`, `reopen`, `record_finding`)
require it as the `coordinator_token` argument. The lasr-hunter agent reads
it with the Read tool and passes it on every coordinator call; worker tools
(`claim`, `heartbeat`, `record_evidence`, `observe_http`, `submit_result`)
never take it.

Optional: set `LASR_HARNESS_ALLOWED_SCOPES="example.com,*.example.com"`
in the MCP server `env` to reject `create_run` scopes outside the
operator-allowed hosts.

## Honest limits

- Budget accounting is self-reported by workers at heartbeat/result time;
  it is not real-time enforcement inside the host loop.
- `observe_http` performs bounded GET/HEAD only. State-changing proof goes
  through worker evidence, which the gate treats as agent-controlled until
  independently observed.
- Shell access is operator-trusted, not a sandbox.
- Nothing here submits to a program. Drafts stop at the operator.
