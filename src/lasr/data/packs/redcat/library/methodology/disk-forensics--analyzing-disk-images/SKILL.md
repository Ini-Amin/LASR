# Disk Image Forensics

**Domain:** methodology - analyzing disk images for artifacts, timeline, and persistence.

## Purpose
Recover and interpret file system, deleted, and application artifacts from disk images without altering evidence. Findings must distinguish observation from inference and stay tied to file system metadata.

## When to use
- A full disk image is available for incident investigation or review.
- Deleted files, file system timelines, or installed application artifacts matter.
- Memory analysis needs disk context for persistence and execution.

## Workflow
1. Verify the image hash against the acquisition record and note any mismatch.
2. Work from a copy or with write-blocking; never mount the evidence image read-write.
3. Identify partition layout, file systems, volume shadow copies, and encryption state.
4. Generate file listings and a file system timeline before reviewing content.
5. Recover deleted files and carved objects, recording offsets and recovery method.
6. Inspect persistence, execution, browser, registry, log, and user artifacts relevant to scope.
7. Correlate disk findings with memory, network, and log evidence.
8. Separate confirmed artifacts from interpretation in the report.

## Signals and validation
- Carved files parse cleanly and hash consistently after extraction.
- File system metadata timelines agree with application logs and user activity windows.
- Persistence artifacts reference files, services, or scripts that actually exist or existed.
- Deleted or slack content corroborates events found in allocated files.

## Pitfalls
- Mounting read-write and changing access times, journal state, or file metadata.
- Trusting file timestamps without timezone, clock, or timestamp manipulation checks.
- Treating carved fragments as complete files without validating structure.
- Ignoring unallocated space, volume shadow copies, and alternate data streams.

## Output contract
- Image identification, hash verification, and acquisition notes.
- Findings with file paths, offsets, hashes, and interpretation confidence.
- Timeline entries with source object and timestamp reliability notes.
- List of recovered artifacts and any limitations or unrecovered areas.
