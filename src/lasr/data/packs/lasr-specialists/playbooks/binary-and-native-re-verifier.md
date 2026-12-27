# Binary, Native & Protocol Reverse-Engineering Verifier

## Target Surface
Authorized native binaries (ELF, PE, Mach-O), shared libraries, Electron/native
bridges, CLI tools, firmware images, file/network parsers, and IPC daemons.

## Inputs
- Target binary/package (verified with `honeyguard` if bundled in an untrusted
  tree), architecture/build metadata, and optional RE/MCP backend (`zword`,
  `rea`, Ghidra/radare2/objdump/nm/strings).

## Test Order
1. **Binary Triage & Attack Surface Mapping:**
   - Capture file format, arch, mitigations (PIE, RELRO, NX, stack canary, CET,
     code signing/entitlements), imported symbols, exported entry points, and
     external input channels (CLI args, env vars, files, sockets, IPC/DBus/XPC).
2. **Parser, Boundary & Trust-Check Verification:**
   - Trace untrusted input from entry functions into memory/length operations
     (`memcpy`, `sprintf`, integer arithmetic before allocation, TLV/length
     fields), path/archive extractors (Zip Slip, symlink traversal), and child
     process execution (`exec*`/`CreateProcess`/argument injection).
   - Inspect license/signature/policy verifiers for parser differentials
     (TOCTOU between verify and load, partial header checks, ignored return
     codes, weak/missing constant-time comparison).
3. **Managed / Native & IPC Bridges (Electron, JNI, FFI):**
   - For desktop/hybrid apps, unpack `app.asar` / FFI wrappers and trace
     renderer-to-main IPC (`ipcRenderer`, `contextIsolation`, `nodeIntegration`,
     `preload.js`, `shell.openExternal`) into privileged native handlers.
4. **Byte-Level Provenance & Minimal Reproducer:**
   - Ground every claim in exact addresses/offsets, disassembled instructions or
     decompiled functions, and a deterministic local reproducer (crash input,
     ASAN/UBSAN trace, or policy-bypass artifact) without guessing semantics.

## Verification Proof
- Exact binary SHA-256, function name/virtual address/file offset, minimal
  deterministic reproducer command/input, observed crash/boundary-violation
  output, and a clean negative control input showing expected rejection.

## False Positives to Eliminate
- Null-dereference or OOB reachable only by a local user passing malformed flags
  to a non-privileged local CLI with no trust boundary crossed.
- Decompiler pseudo-code artifacts not confirmed against actual disassembly or
  runtime execution.

## Safety Limits
- Execute untrusted binaries only inside isolated sandboxes (`bwrap`/`docker`/VM)
  and never run unverified samples directly on the operator host.
