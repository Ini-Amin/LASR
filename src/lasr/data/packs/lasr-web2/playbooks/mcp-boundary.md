# MCP JSON-RPC boundary playbook

1. `POST /mcp` JSON-RPC `initialize` with protocolVersion, capabilities and `Accept: application/json, text/event-stream`.
2. `tools/list`, `resources/list`, `prompts/list`, and `tools/call` for the smallest read-only tool.
3. If 401 is returned with `WWW-Authenticate: Bearer resource_metadata=<url>`, that is an access-controlled boundary, not a finding.
4. A 405 on GET usually means JSON-RPC requires POST and `application/json`.
5. Check whether tool listing contains dangerous filesystem, shell, repo, or remote-write capabilities.
6. Keep one anonymous replay and one authenticated replay so the relative difference is documented.
