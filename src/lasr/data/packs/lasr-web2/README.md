# LASR Web2 Pack — Web/API offensive methodology and payload references

Original LASR knowledge, skill, and playbook entries covering web application
and API attack surfaces observed in real agent hunt traces (v13).

This pack contains methodology and verification guidance only. It does not
include credentials, bearer tokens, environment-specific hostnames, or
production target information. Use only within written authorization and an
explicit bug bounty / penetration test scope.

Contents:
- `skills/standard/` — guided skills for SSRF obfuscation, GraphQL offensive
  review, Spring actuator exposure, CSRF/IDOR comparisons, payload filter
  evasion, and MCP JSON-RPC boundary testing.
- `playbooks/` — dense, procedure-first checklists for v13 attack families.
- `../payloads/*.json` (sibling pack) — structured payload cards including
  v13-enriched real attack request shapes.

Relationship to the attack catalog: `src/lasr/data/attack_catalog.json` stores
normalized request shapes; playbooks explain *when* and *how* to use them.
