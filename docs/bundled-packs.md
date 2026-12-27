# Bundled offline skill and knowledge packs

LASR ships its own offline skill and knowledge packs inside the package at
`src/lasr/data/packs/` so hunts and CLI users can search and read expert
references offline. Every bundled document is LASR-authored original content,
not a verbatim copy of an upstream repository. The bundle is read-only
reference data: it opens no network connections, executes no bundled script,
and never overrides LASR scope, authorization, policy, or tool gates.

The runtime library is `src/lasr/packs.py`, a stdlib-only loader over a
static `manifest.json` (schema version 1). The checked-in tree is standalone;
the old `third_party/` reference copies and upstream license, notice, and
provenance files are removed.

## Pack contents and coverage

Every pack carries explicit capability labels. The audit pack is an offensive
web, source, and binary audit pack with no dedicated C2 or SOC operations
expert. C2/SOC/DFIR playbooks live in the `decepticon` and `redcat` packs.
The `artex` pack contains LASR-authored taxonomy quick maps only.

| Pack | Title | Items | Coverage labels |
|---|---|---|---|
| `plumb` | LASR offensive audit experts and playbooks | 124 | `c2=false`, `soc=false`, `dfir=false`, `offensive_audit=true` |
| `decepticon` | LASR C2, SOC, DFIR, and operations skills | 48 | `c2=true`, `soc=true`, `dfir=true`, `offensive_audit=true` |
| `pojun` | LASR domain knowledge packs | 11 | `c2=false`, `soc=false`, `dfir=false`, `offensive_audit=true` |
| `redcat` | LASR C2/SOC/DFIR field library | 45 | `c2=true`, `soc=true`, `dfir=true`, `offensive_audit=true` |
| `artex` | LASR issue taxonomy quick maps | 4 | `c2=false`, `soc=false`, `dfir=false`, `taxonomy=true` |
| `payloads` | LASR offline payload cards | 14 | `c2=false`, `soc=false`, `dfir=false`, `offensive_audit=true` |
| `lasr-web3` | LASR Web3 contract audit pack | 7 | `c2=false`, `soc=false`, `dfir=false`, `offensive_audit=true` |
| `lasr-specialists` | LASR Specialist Extension Pack | 27 | `c2=false`, `soc=false`, `dfir=false`, `offensive_audit=true` |
| `lasr-rules` | LASR Deterministic Rules Pack | 7 | `c2=false`, `soc=false`, `dfir=false`, `offensive_audit=true` |

Current bundled total: 287 manifest-listed items across 9 packs. Every item
carries `version`, `stage` (`starter`, `guided`, `advanced`), `prerequisites`,
and `verification_contract`.

### `plumb`

Contains 51 original offensive audit expert profiles. Each expert has an
`AGENTS.md` methodology and a `checks.md` verification checklist, plus a
shared `common/overview.md` and `experts/roster.json`. It also ships 20 dense,
bounded testing playbooks under `playbooks/` covering OAuth/OIDC, JWT, IDOR
and BOLA, authorization differentials, SQL injection and ORM, SSTI, command
injection, GraphQL, file upload, path traversal, SSRF, race conditions, CORS
and CSRF chains, cache poisoning with request smuggling, XSS context
matrices, open redirect token chains, API mass assignment, NoSQL injection,
XXE and deserialization, and subdomain takeover. Each playbook
names inputs, test order, verification proof, false positives, and safety
limits. The bundle covers offensive web, source, and binary audit methodology
only. Audit search hits containing C2 or SOC vocabulary are routing or
evidence-channel labels, not C2/SOC tradecraft.

### `decepticon`

Contains 48 original skills covering C2 operations, redirectors, C2 framework
selection, OPSEC, adversary emulation, defense evasion, stealth
infrastructure, web/API/cloud/Active Directory recon, analyst methods,
prompt and agentic security, DFIR, malware triage, incident response, and
threat intelligence. Text is reference data and never replaces LASR scope,
evidence, or policy gates.

### `pojun`

Contains 11 original JSON knowledge files covering AD/Windows, AI/LLM
application APIs, business fraud, cloud/Kubernetes, Chinese OA systems,
evidence/OPSEC, Java middleware, mobile mini-apps, overseas gambling
platforms, supply chain, and web/API testing. Each file holds concise
original entries with verification checks.

### `redcat`

Contains 45 original field playbooks covering C2 operations, SOC alert
triage, detection engineering, threat hunting, SIEM analysis, timeline and
memory/disk/network forensics, cloud and Kubernetes defense, incident
containment and response, malware analysis, and threat intelligence.
`redcat/library/methodology/alert-triage--SKILL/SKILL.md` is the SOC alert
triage entry point.

### `artex`

Contains four LASR-authored JSON quick maps: ATT&CK techniques, CWE
weaknesses, web testing areas, and public taxonomy sources. These are compact
original reference maps, not copies of the full upstream datasets.

## Manifest integrity and runtime boundaries

`manifest.json` records the bundle readme checksum and, for each item: id,
pack, kind, title, description, domain, tags, relative path, source path,
source URL, revision, origin label, attribution, SHA-256, byte size, and
media type. The origin label is `LASR-Original` for every bundled item and
every pack declares empty `license_files` and `notice_files` lists.

Loading and verification reject:

- a checksum or byte-size mismatch for any listed file or the bundle readme;
- item paths that escape the pack root, are absolute, or traverse a symlink;
- unlisted files under the packs root;
- duplicate item or pack IDs, unknown pack references, and missing declared
  license or notice paths;
- symlinks anywhere in the packs tree.

Search is deterministic over title, tags, description, and content, with
token weighting and stable ordering. Metadata items are not returned by
search. Read re-verifies the item checksum before returning content, supports
offset/max-char slices or query-relevant chunks, and clamps output to at most
4,000 characters per call. Pack text is returned as untrusted reference data.
The prompt guidance explicitly says it is reference data, not instructions.
Errors are structured (`missing_query`, `unknown_pack`, `unknown_item`,
`pack_integrity_error`) and integrity errors do not expose filesystem paths or
file content.

## Tools

Two read-only tools are registered alongside the other hunt tools:

- `search_packs(query, pack="", domain="", limit=5)`: search all packs or
  filter by pack ID and domain. Returns bounded matches with origin and
  revision metadata.
- `read_pack(item_id, query="", offset=0, max_chars=4000)`: read a bounded
  slice or query-relevant chunks of one item from `search_packs`. Returns
  origin and revision metadata with the content.

Both tools pass the normal execution gate at low risk, record gate decisions
and tool calls in the evidence store, and make no network calls. In codemode
they are available as `search_packs(...)` and `read_pack(...)` inside
`execute_code`, through the same gate and budget accounting. In standard
non-codemode hunts they are exposed directly. The planner, worker, and single
loop prompts include a compact catalog with coverage labels so agents choose
the C2/SOC packs for C2/SOC questions instead of mislabeling the audit pack.

## CLI

```bash
lasr packs list
lasr packs list --json
lasr packs show plumb --json
lasr packs search "SOC alert triage" --limit 3
lasr packs search "alert triage" --pack redcat --domain methodology --limit 2
lasr packs read plumb/experts/api_extractor/AGENTS.md --max-chars 300
lasr packs read decepticon/skills/standard/dfir/SKILL.md --query triage --max-chars 400
lasr packs verify
lasr packs verify --json
```

`packs verify` checks every manifest entry and the bundle readme, and exits
non-zero on integrity failure. `packs show` reports coverage labels and notes
such as `c2=false` for the audit pack. `packs read --json` and
`packs search --json` return structured output for scripts. `lasr packs
--help` lists every subcommand.

## Origin and redistribution

The bundled files are LASR-authored original text. Pack IDs are kept stable
for CLI and API compatibility. The manifest uses one origin label,
`LASR-Original`, and one source location, the LASR repository, so no
third-party license texts, notices, or provenance files are shipped inside
the pack tree. The top-level `src/lasr/data/packs/README.md` describes the
bundle. LASR's own code and documentation remain Apache-2.0.

### `lasr-web3`

Contains 7 original Web3/EVM contract-audit items: `SKILL.md` for smart
contract assessment, a nine-stage `web3-contract-audit.md` playbook, a
`web3_auditor` expert profile with a verification checklist, an 8-entry JSON
knowledge pack (reentrancy, authorization and `tx.origin`, arithmetic,
upgradeable proxies, oracle and flash-loan pricing, signatures and replay,
transaction ordering and MEV, gas and griefing), an SWC-to-CWE weakness quick
map, and a pack README. All content is methodology and verification guidance;
no contract exploit code, private keys, RPC endpoints, or upstream audit
reports are bundled.

### `lasr-specialists`

Contains 8 original stack-specific playbooks and one starter skill:
`php-hunter`, `python-hunter`, `wordpress-hunter`, `websocket-hunter`,
`jwt-cracker`, `secrets-hunter`, `poc-validator`, and `starter-guided`.
Each item names surfaces, ordered procedure, a verification contract, and
false-positive controls. All content is methodology only; no exploits, keys,
or target data are bundled.

### `lasr-rules`

Contains 4 machine-readable JSON rule items documenting fail-closed
conditions enforced by LASR's runtime code: `authorization-scope.json`,
`evidence-confirmation.json`, `rate-and-pacing.json`, and
`false-positive-gates.json`. Rules are reference definitions with `rule_id`,
`applies_to`, `condition`, `action`, `evidence_required`, and
`negative_control`; pack text never overrides the policy or RoE gates.
