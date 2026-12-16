# LASR · Review workspace

The app is a local reader for previously graded records and reports. It has no execution controls, provider access or remote integrations. The HTML file is bundled by Rust and runs in a browser without installation. Its calculations and interaction logic run in JavaScript.

## Design decisions

| Source | Observation | Behavior in the workspace | Limitation |
|---|---|---|---|
| [ARTEX-Ultra](https://github.com/markmini1234/ARTEX-Ultra) | Usage breakdowns, version history and an explicit review state for imports | Validate a new dataset before replacing the displayed one. Capture an aggregate snapshot on import, rejection and export request. Show the number of measured cases. | Session history has no verified identity or durable audit trail. |
| [Decepticon](https://github.com/BitterSecurity/Decepticon) | The web preview shows a central workspace with supporting panels. The README identifies it as a preview. | Keep the overview available while inspecting a case. A narrow viewport uses a dialog. | No live stream or recording. |
| [Cairn](https://github.com/oritera/Cairn) | The runtime screenshot puts a graph next to a detail panel. | Each selectable leaf maps to one planned case. Spokes represent shared outcome, never causality. The token view shares the same selection behavior. | The map covers at most 32 cases. Search and paging use the entire dataset. |
| [PentAGI](https://github.com/vxcontrol/pentagi) | The documentation separates files, monitoring and report exports. | Local file drop, a report reader, distinct quality and usage views, and aggregate-only export. | Opening a report displays its contents without authenticating them. |

The Swiss visual reference informed the dark navigation rail, red active state, warm canvas, simple geometric mark and tabular numbers. No source code or artwork from these repositories is bundled.

## What to look for

1. Open the app and select **Failed**. Four of the synthetic cases should remain.
2. Search for **REV-003** and open it. Closing the details must preserve the filter.
3. Open **File guide**, download the example and import it. Try a malformed JSON file next. Confirm that the imported evaluation stays available.
4. Use **History** to see whether the import succeeded. The last 25 actions contain aggregate snapshots. Resetting to demo clears that history.
5. Export a summary. The JSON covers the whole evaluation even when the table is filtered. Case IDs, filenames and report text are excluded.
6. Choose **Reports**. Use the Rust verifier separately to check an output digest. Never infer report authenticity from a successful preview.

## Remaining limitations

The browser requires JavaScript, accepts local JSON files up to 4 MiB, and operates on safe integer counts and totals. Numeric validation uses browser number semantics and may differ from the Rust parser on decimal spellings and near precision boundaries. Use the CLI as the reference for exact input validation. The app does not persist imports, compare evaluations automatically, or replace the existing script-free export.

This utility is separate from the Python core. The implementation does not close P5–P8 or establish benchmark performance.
