# Memory Forensics

## Purpose
Acquire and analyze volatile memory for authorized incident response while preserving integrity and chain of custody.

## Inputs
- Authorized target host or memory image, acquisition tooling, and hash verification method.
- Case number, collector identity, time source, and write-isolated storage.
- Known system profile, operating system build, and analysis workstation.

## Procedure
1. Document host state, time source, and acquisition approval before touching memory.
2. Choose an approved acquisition method; capture memory to encrypted, write-protected storage with the tool version recorded.
3. Hash the image at acquisition and verify the copy hash; record the chain-of-custody entry.
4. Analyze processes, modules, handles, network connections, and injected regions in a copy.
5. Extract suspicious strings, files, or command lines; validate against disk and logs where possible.
6. Preserve the original image, store reports and extracted artifacts with hashes, and document limitations.

## Verification signals
- Image hash matches the acquisition record and analysis uses a verified working copy.
- Findings cite process, offset, or artifact identifiers and corroborate with another source where available.

## Escalation or false positives
- Escalate volatile evidence loss, acquisition errors, or credible active malware.
- Stale process structures, shared memory, and tool version mismatch can create false positives; verify with symbols and a second tool.

## Reference data boundary note
No memory images, symbol packs, or tool binaries are bundled; use approved local forensic assets.
