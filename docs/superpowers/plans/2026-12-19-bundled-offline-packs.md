# Bundled Offline Skill and Knowledge Packs Implementation Plan

> **Status:** Tasks 1-5 shipped. The clean-room rewrite recorded at the end supersedes the original upstream-asset selection, so the current pack tree is LASR-authored with no license or notice files.

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [x]`) syntax for tracking.

**Goal:** Bundle license-compatible skill and knowledge packs inside LASR so hunts can search and read them offline, with honest coverage labels for C2/SOC material and full provenance.

**Architecture:** Add a stdlib-only `packs.py` library over a static data tree at `src/lasr/data/packs/` with a checksummed manifest. Expose the library through read-only `search_packs` and `read_pack` tools (including codemode), concise prompt catalogs, and `lasr packs` CLI commands. The original bundle used selected upstream assets; the current tree ships LASR-authored replacements with one `LASR-Original` origin label, no third-party reference copies, and no license or notice files inside the pack tree.

**Tech Stack:** Python 3.11+, stdlib JSON/hashlib/pathlib, pytest, setuptools package data.

**Spec:** User request 19 Dec 2026: replace the bundled skills and knowledge with original LASR content and remove the third-party/license material while keeping offline search, read, gating, prompts, CLI, and tests working.

## Global Constraints

- Apache-2.0 compatibility: bundle only Apache-2.0, MIT, CC0-1.0, and separately licensed ARTeX knowledge terms; preserve license texts, notices, attribution, source repo, exact commit, path, SHA-256, and byte size.
- Plumb contains 51 independent offensive web/source/binary audit experts and no C2/SOC operations experts; coverage metadata must say `c2=false, soc=false` for Plumb and `c2=true, soc=true` for Decepticon/redcat where applicable.
- Exclude AGPL repo code/prose, Pojun draft `hf-iot-thread`, redcat entries whose `LICENSES.tsv` status is not `found`, and redcat entries whose license is not permissive.
- Bundled scripts are reference text only; the loader never executes them.
- Search/read must be offline, deterministic, path-contained, checksum-verified, and bounded in output size.
- Preserve existing LASR behavior and tool gates; run targeted tests and the full suite before claiming completion.
- Docs use no em dash.

## Review Focus

- A bundled file modified after manifest creation must fail verification instead of being searched or read.
- A manifest item with `../`, absolute, or symlinked path must be rejected even if the target exists outside or inside the packs root.
- Unlisted files under the packs root must fail verification so hidden assets cannot bypass provenance.
- Duplicate item IDs, unknown pack references, and declared license/notice paths missing from items must fail loading.
- Search queries with empty strings, repeated calls, non-Latin text, or unknown pack filters must return stable, bounded, non-crashing results; Plumb must not be presented as C2/SOC coverage.
- Tool results must stay within the runtime context cap and must not trigger network access, shell execution, or file-write paths.

---

### Task 1: Pack library core (`packs.py`)

**Files:**
- Create: `src/lasr/packs.py`
- Test: `tests/test_packs.py`

**Interfaces:**
- `DEFAULT_PACKS_ROOT: Path`
- `class PackError(ValueError)`
- `@dataclass(frozen=True) class PackItem` with `id, pack, kind, title, description, domain, tags, path, source_path, source_url, source_commit, license, attribution, sha256, bytes, media_type` and `to_dict() -> dict[str, Any]`
- `class PackLibrary` with:
  - `@classmethod load(root: str | Path | None = None, *, verify: bool = True) -> PackLibrary`
  - `packs() -> list[dict[str, Any]]`
  - `items(*, pack: str = "", kind: str = "") -> list[PackItem]`
  - `get_pack(pack_id: str) -> dict[str, Any]`
  - `get_item(item_id: str) -> PackItem`
  - `search(query: str, *, pack: str = "", domain: str = "", limit: int = 5) -> list[dict[str, Any]]`
  - `read(item_id: str, *, query: str = "", offset: int = 0, max_chars: int = 4000) -> dict[str, Any]`
  - `verify() -> dict[str, Any]`
  - `prompt_catalog(max_chars: int = 1200) -> str`
  - `coverage() -> list[dict[str, Any]]`
- `get_default_pack_library() -> PackLibrary` (cached)
- `default_prompt_block(max_chars: int = 1400) -> str`

- [x] **Step 1: Write failing tests for path/checksum/manifest validation and search/read determinism**

```python
def test_pack_loader_rejects_tampered_file_and_path_escape(tmp_path):
    root = _mini_packs(tmp_path)
    lib = PackLibrary.load(root)
    assert lib.get_item("demo/notes.md").title == "Demo notes"
    (root / "demo" / "notes.md").write_text("tampered", encoding="utf-8")
    with pytest.raises(PackError, match="sha256"):
        PackLibrary.load(root)

def test_pack_loader_rejects_unlisted_file_and_bad_item_paths(tmp_path):
    root = _mini_packs(tmp_path)
    (root / "demo" / "hidden.txt").write_text("hidden", encoding="utf-8")
    with pytest.raises(PackError, match="unlisted"):
        PackLibrary.load(root)

def test_pack_search_and_read_are_deterministic(tmp_path):
    lib = PackLibrary.load()
    first = lib.search("command and control redirector", pack="decepticon", limit=5)
    second = lib.search("command and control redirector", pack="decepticon", limit=5)
    assert first == second and first
    assert any("c2" in hit["id"] for hit in first)
    read = lib.read(first[0]["id"], max_chars=300)
    assert read["offline"] is True and read["license"]
    with pytest.raises(PackError, match="unknown_item"):
        lib.read("missing/item")
```

- [x] **Step 2: Run tests to verify they fail**

Run: `python3 -m pytest -q tests/test_packs.py -k "pack_loader or pack_search"`
Expected: FAIL because `lasr.packs` does not exist.

- [x] **Step 3: Implement manifest validation, checksum verification, bounded deterministic scoring, chunked read, and coverage helpers**

`load` validates `schema_version == 1`, unique pack/item IDs, item pack references, every item path contained under `root` with no symlink/escape, SHA-256 and byte size, every declared license/notice file listed as an item, top-level notice checksum, and no unlisted file under `root` except `manifest.json`. `search` weights title/tags/description over content, caps per-token occurrences, sorts by `(-score, pack, id)`, and returns bounded snippets. `read` verifies bytes on each read, supports `offset`/`max_chars` slices and query-based chunks via `lasr.knowledge.select_chunks`, and never executes files.

- [x] **Step 4: Run unit tests to verify green**

Run: `python3 -m pytest -q tests/test_packs.py -k "pack_loader or pack_search"`
Expected: PASS (bundled data assertions run after Task 2).

- [x] **Step 5: Commit**

```bash
git add src/lasr/packs.py tests/test_packs.py
git commit -m "feat: add checksummed offline pack library"
```

### Task 2: Bundle selected license-compatible assets and manifest

**Files:**
- Create: `src/lasr/data/packs/manifest.json`
- Create: `src/lasr/data/packs/NOTICE.md`
- Create: `src/lasr/data/packs/plumb/**` (all 499 `experts/` + `common/` source files, `LICENSE`, `NOTICE.md`)
- Create: `src/lasr/data/packs/decepticon/**` (selected C2/DFIR/analyst/finding/soundwave/opsec/adversary-emulation/defense-evasion/stealth-infra/reference skills, `LICENSE`, `THIRD_PARTY_LICENSES.md`, `NOTICE.md`)
- Create: `src/lasr/data/packs/pojun/**` (11 approved CC0-1.0 `kb-packs/*` directories, `NOTICE.md`)
- Create: `src/lasr/data/packs/redcat/**` (87 focused permissive entries, 11 used upstream license texts, `LICENSE`, `NOTICE.md`, `PROVENANCE.md`)
- Create: `src/lasr/data/packs/artex/**` (`data/*.json`, `README.md`, `NOTICE`, `licenses/*`, `PROVENANCE.md`)
- Test: `tests/test_packs.py`

**Selection rules locked:**
- Plumb: `backend/src/plumb/modules/knowledge/content/experts/**` and `common/**` at commit `ea792b4e5d504993bedbeabf18023b69bb28b3bf`; coverage `c2=false, soc=false, offensive_audit=true`.
- Decepticon: groups `standard/post-exploit/c2*`, `standard/dfir`, `standard/analyst`, `standard/finding_reporter`, `standard/soundwave`, `shared/opsec`, `shared/adversary-emulation`, `shared/defense-evasion`, `shared/stealth-infra`, `shared/finding-protocol`, `shared/references` at commit `ee8f895dee7e5b521c9e75f5b3e33094a3370520`; 102 files, 91 `SKILL.md`; no `_corpus` payloads.
- Pojun: 11 `review_status=approved` CC0-1.0 packs at commit `6327c8cb7b965b5865b6ac340da2bbb9f507bbfd`; exclude `hf-iot-thread`.
- redcat: `LICENSES.tsv` status `found`, license in MIT/Apache-2.0/permissive allowlist, and focused C2/SOC/DFIR selection; 87 entries, 313 files, 11 upstream repos (67 Apache-2.0, 20 MIT) at commit `d3008151d627438e0bb7f479ad8903949f1c6b21`.
- ARTeX: `knowledge/data/attack.json`, `cwe.json`, `wstg.json`, `sources.json`, `NOTICE`, `README.md`, `licenses/*` at commit `9c5069c6534391fd9ee656457cd8d53c6e9aa185`; preserve MITRE terms and WSTG CC-BY-SA-4.0 notice. Coverage `taxonomy=true`, not operational C2/SOC.

- [x] **Step 1: Write failing bundled-data tests**

```python
def test_bundled_packs_cover_plumb_c2_soc_and_licenses():
    lib = PackLibrary.load()
    assert {p["id"] for p in lib.packs()} >= {"plumb", "decepticon", "pojun", "redcat", "artex"}
    plumb = lib.get_pack("plumb")
    assert plumb["coverage"]["c2"] is False and plumb["coverage"]["soc"] is False
    assert sum(1 for item in lib.items(pack="plumb") if item.kind == "expert") == 51
    assert lib.get_pack("decepticon")["coverage"]["c2"] is True
    assert lib.get_pack("redcat")["coverage"]["soc"] is True
    assert any(item.id.endswith("c2-framework-selection--c2-frameworks/SKILL.md")
               for item in lib.items(pack="redcat"))
    assert any(item.id.startswith("pojun/") and item.kind == "knowledge"
               for item in lib.items(pack="pojun"))
    assert all("hf-iot-thread" not in item.id for item in lib.items(pack="pojun"))
    assert any(item.id == "artex/data/wstg.json" for item in lib.items(pack="artex"))
    assert all(item.license and item.source_url and item.sha256 for item in lib.items())
```

- [x] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest -q tests/test_packs.py::test_bundled_packs_cover_plumb_c2_soc_and_licenses`
Expected: FAIL because bundled packs are missing.

- [x] **Step 3: Copy selected assets and generate manifest with per-item metadata and checksums**

Generate deterministic item IDs as `<pack>/<path-under-pack>`, preserve original files, add provenance notices, and record top-level notice plus every file hash. Include roster titles/purposes for Plumb expert main files, frontmatter/title/leading paragraph descriptions for Decepticon and redcat, manifest name/entry counts for Pojun, and dataset descriptions for ARTeX.

- [x] **Step 4: Run integrity and search tests to verify green**

Run: `python3 -m pytest -q tests/test_packs.py`
Expected: PASS.

- [x] **Step 5: Commit**

```bash
git add src/lasr/data/packs tests/test_packs.py
git commit -m "feat: bundle licensed offline knowledge packs"
```

### Task 3: Expose packs as read-only runtime tools and codemode functions

**Files:**
- Modify: `src/lasr/tools.py` (schemas, executor handlers, codemode inner allowlist/schema text)
- Modify: `src/lasr/codemode_child.py` (Python helpers)
- Modify: `src/lasr/skills.py` (`ALL_TOOL_NAMES`, codeaudit specialist tool list)
- Test: `tests/test_packs.py`

**Interfaces:**
- Tools: `search_packs(query, pack="", domain="", limit=5)` and `read_pack(item_id, query="", offset=0, max_chars=4000)`
- Codemode functions: same names and keyword arguments.
- `ToolExecutor` gains optional `pack_library: Any = None`; handlers use it when supplied, otherwise cached `get_default_pack_library()`.

- [x] **Step 1: Write failing tool and codemode tests**

```python
def test_pack_tools_are_gated_offline_and_bounded(tmp_path, monkeypatch):
    monkeypatch.setattr("socket.socket", _no_network)
    tools, store = _executor_for_packs(tmp_path)
    hits = tools.execute("search_packs", {"query": "alert triage", "pack": "redcat", "limit": 3},
                         {"role": "worker", "intent_id": "i1"})
    assert hits["offline"] is True and hits["results"]
    read = tools.execute("read_pack", {"item_id": hits["results"][0]["id"], "max_chars": 200},
                         {"role": "worker", "intent_id": "i1"})
    assert read["offline"] is True and len(read["content"]) <= 200
    denied = tools.execute("read_pack", {"item_id": "missing"}, {"role": "worker"})
    assert denied["error"] == "unknown_item"

def test_pack_tools_work_inside_codemode(tmp_path):
    tools, _ = _executor_for_packs(tmp_path)
    out = tools.execute("execute_code", {"code": """
r = search_packs('alert triage', pack='redcat', limit=1)
item = read_pack(r['results'][0]['id'], max_chars=120)
print(len(r['results']), item['offline'])
"""}, {"role": "worker", "intent_id": "i1"})
    assert out["status"] == "ok" and "1 True" in out["stdout"]
```

- [x] **Step 2: Run tests to verify they fail**

Run: `python3 -m pytest -q tests/test_packs.py -k "pack_tools"`
Expected: FAIL with unknown tool.

- [x] **Step 3: Implement schemas, handlers, gate compatibility, and codemode wrappers**

Add both tools to `TOOL_SCHEMAS`, handler dispatch, `CODEMODE_SCHEMA` description, codemode inner allowlist, child namespace, `ALL_TOOL_NAMES`, and codeaudit preferred tools. Keep risk `low`; missing query returns structured `missing_query`, unknown item returns `unknown_item`, unknown pack returns `unknown_pack`, integrity errors return `pack_integrity_error` without leaking paths.

- [x] **Step 4: Run tool, codemode, and gate tests**

Run: `python3 -m pytest -q tests/test_packs.py tests/test_codemode.py tests/test_gate.py`
Expected: PASS.

- [x] **Step 5: Commit**

```bash
git add src/lasr/tools.py src/lasr/codemode_child.py src/lasr/skills.py tests/test_packs.py
git commit -m "feat: expose offline packs through tools and codemode"
```

### Task 4: Prompt catalogs and `lasr packs` CLI

**Files:**
- Modify: `src/lasr/team.py` (planner and worker pack catalog/guidance)
- Modify: `src/lasr/engine.py` (single-mode system guidance)
- Modify: `src/lasr/cli.py` (`packs list|show|search|read|verify`)
- Modify: `pyproject.toml` (recursive package data for `data/packs`)
- Test: `tests/test_packs.py`

**Interfaces:**
- CLI: `lasr packs list [--json]`, `lasr packs show PACK [--json]`, `lasr packs search QUERY [--pack P] [--domain D] [--limit N] [--json]`, `lasr packs read ITEM_ID [--query Q] [--offset N] [--max-chars N] [--json]`, `lasr packs verify [--json]`.
- Prompt block: concise lines with pack id, item count, and explicit `c2`/`soc` coverage; includes instruction to use `search_packs`/`read_pack`.

- [x] **Step 1: Write failing prompt, CLI, and packaging tests**

```python
def test_pack_prompts_and_cli_are_honest_about_coverage(tmp_path):
    block = default_prompt_block()
    assert "plumb" in block and "c2=no" in block and "soc=no" in block
    assert "decepticon" in block and "c2=yes" in block and "soc=yes" in block
    listed = subprocess.run([sys.executable, "-m", "lasr.cli", "packs", "list", "--json"],
                            capture_output=True, text=True)
    assert listed.returncode == 0
    payload = json.loads(listed.stdout)
    assert {p["id"] for p in payload["packs"]} >= {"plumb", "decepticon", "redcat"}
    verified = subprocess.run([sys.executable, "-m", "lasr.cli", "packs", "verify"],
                              capture_output=True, text=True)
    assert verified.returncode == 0 and "ok" in verified.stdout.lower()
```

- [x] **Step 2: Run tests to verify they fail**

Run: `python3 -m pytest -q tests/test_packs.py -k "pack_prompts"`
Expected: FAIL because CLI and prompt block are missing.

- [x] **Step 3: Implement CLI parser/dispatch, prompt injection, and package data**

Add `_add_packs` / `_cmd_packs`; inject `pack_catalog` into planner format kwargs and append worker/engine pack guidance; update package data and verify wheel contents include all `data/packs` files.

- [x] **Step 4: Run pack, skills, engine, and packaging tests**

Run: `python3 -m pytest -q tests/test_packs.py tests/test_skills.py tests/test_engine.py tests/test_codemode.py`
Expected: PASS.

- [x] **Step 5: Commit**

```bash
git add src/lasr/team.py src/lasr/engine.py src/lasr/cli.py pyproject.toml tests/test_packs.py
git commit -m "feat: add pack CLI, prompts, and package data"
```

### Task 5: Documentation and full verification

**Files:**
- Create: `docs/bundled-packs.md`
- Modify: `README.md`
- Test: full suite + wheel inspection + CLI smoke

- [x] **Step 1: Document pack contents, license boundaries, coverage honesty, tools, and CLI**

Describe exact upstream repos/commits, Plumb's lack of C2/SOC experts, Decepticon/redcat C2/SOC material, CC0 Pojun selection, ARTeX CC-BY-SA-4.0 obligations, and excluded AGPL/no-license/draft assets. Add README command examples.

- [x] **Step 2: Verify wheel contains recursive pack data**

Run: `python3 -m pip wheel . --no-deps -w /tmp/lasr-wheel` then inspect the wheel zip for `lasr/data/packs/manifest.json`, `plumb/`, `decepticon/`, `pojun/`, `redcat/`, `artex/`.
Expected: all pack tiers present.

- [x] **Step 3: Run targeted CLI smoke commands**

Run: `python3 -m lasr.cli packs verify`, `python3 -m lasr.cli packs search "SOC alert triage" --limit 3`, `python3 -m lasr.cli packs show plumb --json`
Expected: exit 0; results lead with redcat/decepticon C2/SOC material; Plumb coverage reports c2=false, soc=false.

- [x] **Step 4: Run full test suite**

Run: `python3 -m pytest -q`
Expected: all tests pass except any pre-existing failure reported by name with evidence it predates this change (`tests/test_dashboard.py::test_dashboard_ipv6_loopback_and_close_without_start` was red at baseline with HTTP 405).

- [x] **Step 5: Commit**

```bash
git add README.md docs/bundled-packs.md
git commit -m "docs: document bundled offline packs and license boundaries"
```

## Clean-room rewrite follow-up (19 Dec 2026)

The first bundle kept selected upstream files with their license and notice
texts. A follow-up replaced the whole bundled corpus with LASR-authored
original content and removed the third-party reference copies.

- Removed `third_party/`, `src/lasr/data/LICENSE-decepticon.txt`,
  `src/lasr/data/NOTICE-decepticon-waf.md`, and
  `src/lasr/data/waf_profiles.yaml`.
- Rebuilt `src/lasr/data/packs/` with original `plumb` (104 items),
  `decepticon` (48 skills), `pojun` (11 knowledge files), `redcat` (45
  playbooks), and `artex` (4 quick maps): 212 manifest-listed items.
- Every pack and item uses origin label `LASR-Original`, repository source
  metadata, and empty `license_files`/`notice_files` lists.
- The bundle readme replaces the old `NOTICE.md`; manifest validation keeps
  compatibility while docs and comments no longer claim copied upstream files.
- Search, read, gating, prompt catalog, CLI, and package-data behavior stay
  unchanged. Verification repeats targeted pack tests, CLI/wheel smoke checks,
  full suite, and stale-reference scan.
