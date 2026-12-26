# AGENTS.md — Lintas Engineering & Security Guardrails

Read `docs/PRD.md` and `docs/TEAM-PLAN.md` before modifying code. Every developer and AI coding agent working on this repository MUST obey these rules without exception.

## 1. Crate Ownership (Zero Merge Conflict)
- **Arya (Backend, Core, Security, Linux/NixOS):**
  - `flake.nix`
  - `crates/lintas-core/`
  - `crates/lintas-adb/`
  - `crates/lintas-scrcpy/`
  - `crates/lintas-storage/`
  - `crates/lintas-platform/src/linux.rs`
- **Fatih (Frontend, Render, Media, Windows):**
  - `crates/lintas-app/`
  - `crates/lintas-media-ffi/`
  - `crates/lintas-platform/src/windows.rs`
- **Shared Contract Rule:** Changes to public types/traits in `crates/lintas-core/` or `crates/lintas-platform/src/lib.rs` must land in a small dedicated PR to `main` before downstream branches depend on them. Never silently edit your partner's crates.

## 2. Hard Security Gates (Non-Negotiable)
1. **Zero Unsafe Leakage:** Keep `#![forbid(unsafe_code)]` at the top of every crate except `lintas-media-ffi` (and narrowly scoped Win32 FFI inside `lintas-platform/src/windows.rs` if required).
2. **No Shell Injection:** File transfer MUST use the binary `adb sync` protocol. Never build `adb shell` strings with user-controlled filenames.
3. **Path & Transfer Safety:** Reject `..`, `\0`, absolute remote paths, symlinks, Windows reserved filenames (`CON`, `PRN`, `AUX`, `NUL`, `COM1..9`, `LPT1..9`), and trailing dots/spaces. Enforce `canonicalize().starts_with(root)`, check free disk space (`>= file_size + 200 MiB`), write to `.lintas.part`, and atomically rename.
4. **No Secret Leakage:**
   - Pass Wi-Fi pairing codes via `stdin` (never CLI args) and zeroize from memory immediately after use.
   - Never persist clipboard history to SQLite or log clipboard contents.
   - Respect password-manager sensitive flags (`ExcludeClipboardContentFromMonitorProcessing` on Windows, `x-kde-passwordManagerHint=secret` on Linux, `EXTRA_IS_SENSITIVE` on Android 13+).
5. **Process & Port Isolation:** Generate 31-bit `scid` using a CSPRNG, bind `adb forward` to `127.0.0.1`, remove the forward immediately after socket connect, and NEVER call `adb kill-server`.
6. **Single-Instance IPC:** Accept ONLY the fixed `FOCUS_HUB` message over Named Pipe (Windows) or `$XDG_RUNTIME_DIR/lintas.sock` mode `0600` (Linux). Never execute arbitrary IPC commands.
7. **Windows DLL Hardening:** Call `SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_APPLICATION_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32)` before loading FFmpeg DLLs on Windows.
8. **LGPL / Apache-2.0 Compliance:** No GPL crates (`cargo deny` must stay green). Use LGPL-only FFmpeg builds (no GPL `x264`/`x265`).

## 3. Low-End & Cross-Platform Compatibility (Intel HD 3000 / 8 GB RAM)
- `wgpu` MUST enable `DX12 | VULKAN | GL` backends and restrict pipeline requirements to `wgpu::Limits::downlevel_webgl2_defaults()`.
- `YUV420P`/`NV12 -> RGB` conversion MUST use a standard **Fragment Shader** (never a Compute Shader requiring OpenGL 4.3+).
- Video decode-to-render queue MUST use a bounded channel (`capacity = 2`, latest-frame-wins).
- On Linux/NixOS, prefer system `adb` (`android-tools`); never download FHS binaries blindly on NixOS.

## 4. Verification Before Push
Always run and confirm exit code `0` before pushing:
```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```
