"""Single source of truth for active exploit verifier modes and techniques.

All public surfaces (exploit CLI choices, MCP tool enums, HarnessAdapter)
must read this module instead of duplicating the mode list, so adding a
verifier never silently leaves the MCP or CLI enum stale.
"""
from __future__ import annotations

VERIFIER_MODES: tuple[str, ...] = (
    "sqli", "nosqli", "cmdi", "xxe", "ssti",
    "deserialization", "smuggling", "ssrf",
    "prototype_pollution", "lfi", "mcp", "llm",
    "llm_mcp", "h2_desync",
)

# ``technique`` values accepted by the exploit verify CLI: smuggling families
# (HTTP/1.1 CL.TE/TE.CL) plus HTTP/2 desync families (H2.TE/H2.CL/h2c).
VERIFIER_TECHNIQUES: tuple[str, ...] = (
    "cl_te", "te_cl", "both", "all", "h2_te", "h2_cl", "h2c",
)
