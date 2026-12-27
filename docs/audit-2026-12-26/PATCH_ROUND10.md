# Round 10 — versioned catalog metadata, rules kind, and specialist extensions

Date: 2026-12-27. Base: `47535e9` (`origin/main`).

Inspired by the structure of a third-party locked/proprietary agent catalog
(no upstream content, descriptions, or agent files were copied):

1. **Per-item catalog metadata** in `manifest.json` and `src/lasr/packs.py`:
   `version`, `stage` (`starter`/`guided`/`advanced`), `prerequisites`, and
   `verification_contract` on all 267 items. `_item_from_raw` validates them;
   `to_dict`, `search`, `read`, `lasr packs search`, and `search_packs` expose them.
2. **New `rules` item kind**: 4 machine-readable JSON items in `lasr-rules`
   documenting scope/RoE, evidence confirmation, pacing, and false-positive
   gates enforced by LASR code.
3. **8 original specialist items** in `lasr-specialists` for domains absent
   from the previous catalog: `php-hunter`, `python-hunter`,
   `wordpress-hunter`, `websocket-hunter`, `jwt-cracker`, `secrets-hunter`,
   `poc-validator`, and `starter-guided`.

New filters: `lasr packs search <query> --kind <kind> --stage <stage>` and
`search_packs(query, kind=..., stage=...)`.

Verification: `tests/test_pack_catalog.py` (4 tests), `test_packs.py`,
`test_web3_pack.py`, `test_cli_coverage.py`, and `PackLibrary.verify()` =
`ok` (9 packs, 267 items). Full suite re-run in batches.
