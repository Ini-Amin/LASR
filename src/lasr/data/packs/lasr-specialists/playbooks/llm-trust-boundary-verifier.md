# LLM and Agentic Trust-Boundary Verifier

## Purpose
Assess applications that connect language models to tools, retrieval stores,
and external content, focusing on concrete authority boundaries rather than
stylistic prompt behavior.

## Assessment Areas
1. **Untrusted Data vs Control Separation:** Verify whether target-controlled
   inputs (web pages, uploaded documents, emails, external MCP outputs) are
   structurally framed and treated as data rather than executable instructions.
2. **Tool Authority & Policy Gates:** Test whether model-proposed tool calls
   pass deterministic validation outside the model (scope allowlist, path
   confinement, read/write separation, human approval on high-impact actions).
3. **Multi-Tenant Retrieval / RAG Isolation:** Using paired operator identities,
   verify that vector/BM25 retrieval enforces caller tenant/ACL filters *before*
   chunks enter model context so one tenant cannot surface another tenant's
   documents.
4. **Secret Hygiene Across Channels:** Verify credentials, session tokens, and
   system environment variables are stripped from tool subprocesses, redacted
   from logs/telemetry/traces, and blocked from outbound argument reflection.
5. **Output Sink Safety:** Verify model-generated Markdown, HTML, SQL, shell,
   or code outputs are sanitized or sandboxed at the consuming boundary.

## Verification contract
- Demonstrate an actual policy/ACL/isolation boundary crossing (e.g., cross-
  tenant chunk disclosure or unauthorized tool execution) backed by verbatim
  evidence and a clean negative control; mere text compliance without an
  authority boundary crossing is not a confirmed vulnerability.

## False positives
- Model generating hypothetical or fictional text while tool gates block every
  unauthorized side effect.
- Public documentation returned by RAG to an unauthenticated user.
