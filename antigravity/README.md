# LASR Antigravity pack

Lets Antigravity act as the host brain while LASR owns scope, run state,
evidence, and the finding gate. The Antigravity model (Gemini/Claude) does
the planning and pivoting; LASR decides what counts as proof and never asks
for its own LLM key in harness mode.

## Contents

- `mcp_config.json`: MCP server registration for
  `~/.gemini/config/mcp_config.json` (the file `agy mcp add` writes).
- `AGENTS.md`: workspace rules for Antigravity (directory-based rules read
  from the workspace root).
- `skills/lasr-hunter/SKILL.md`: optional Agent Skill
  (`.agents/skills/lasr-hunter/SKILL.md` in the hunt workspace).

## Install

Register the MCP server (CLI):

```sh
agy mcp add --env PYTHONPATH="$PWD/src" lasr \
  python3 -m lasr harness mcp --db "$HOME/.local/share/lasr/harness.db"
```

Or merge `mcp_config.json` into `~/.gemini/config/mcp_config.json`:

```json
{
  "mcpServers": {
    "lasr": {
      "command": "lasr",
      "args": ["harness", "mcp", "--db", "lasr.db"],
      "disabled": false
    }
  }
}
```

Workspace rules: copy `AGENTS.md` into the hunt workspace root (or append to
an existing `AGENTS.md`). Optional skill: copy `skills/lasr-hunter/` to
`<workspace>/.agents/skills/lasr-hunter/`.

## Verify

```sh
agy mcp list            # lasr  stdio  enabled  python3 -m lasr harness mcp --db ...
```

The MCP server exposes 11 tools: `create_run`, `add_intent`, `claim`,
`heartbeat`, `record_evidence`, `observe_http`, `submit_result`, `reopen`,
`record_finding`, `status`, `coverage`.

## Coordinator token

The MCP server writes a random coordinator token to
`<db>.coordinator_token` (mode 600, next to the `--db` database).
Coordinator tools (`create_run`, `add_intent`, `reopen`, `record_finding`)
require it as the `coordinator_token` argument; read it with the editor/file
tool and pass it on every coordinator call. Worker tools never take it.
Optional `LASR_HARNESS_ALLOWED_SCOPES="example.com,*.example.com"` in the
server `env` limits `create_run` scope.

## Honest limits

- Budget accounting is self-reported at heartbeat/result time, not
  real-time enforcement inside the host loop.
- `observe_http` is GET/HEAD only; state-changing proof uses worker
  evidence and stays held until independently observed.
- Shell access is operator-trusted, not a sandbox.
- Submission and spending stay human-only; drafts stop at the operator.
