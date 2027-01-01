# LASR bundled offline packs

This tree contains checksummed, read-only reference packs for offline search and read across `lasr packs`, `lasr research`, MCP `research_knowledge`, and `lasr hunt`.

## Original LASR-authored packs (`LASR-Original`)

Nine logical packs contain original LASR-authored content with no third-party copies or notices inside their directories: `plumb` (offensive audit experts), `decepticon` (C2, SOC, DFIR, and operations skills), `pojun` (domain knowledge packs), `redcat` (C2/SOC/DFIR field library), `artex` (taxonomy quick maps), `payloads` (offline payload cards), `lasr-web3` (Web3 contract audit pack), `lasr-specialists` (stack-specific specialist playbooks and workflow skills), and `lasr-rules` (deterministic JSON rules).

## Vendored upstream read-only packs

Four checksummed upstream skill/pattern packs are bundled verbatim (Markdown reference data only; zero bundled scripts or binaries are copied or executed) with their original licenses, notices, pinned commit SHAs, and attribution preserved in `manifest.json`:

- `claude-bughunter` (`elementalsouls/Claude-BugHunter`) — `CC-BY-4.0` (content) / `MIT` (code), see `claude-bughunter/LICENSE-CONTENT`, `claude-bughunter/LICENSE`, and `claude-bughunter/NOTICE`.
- `claude-red` (`SnailSploit/Claude-Red`) — `MIT`, see `claude-red/LICENSE`.
- `trailofbits-skills` (`trailofbits/skills`, 32 curated security/audit/RE/crypto/fuzzing/Web3 plugins) — `CC-BY-SA-4.0`, see `trailofbits-skills/LICENSE`.
- `claude-bug-bounty` (`shuvonsec/claude-bug-bounty`) — `MIT`, see `claude-bug-bounty/LICENSE`.

Every file in this tree is verified by SHA-256 and byte size against `manifest.json`. The bundle is strictly read-only reference data and contains no scripts that LASR executes.
