# Lintas

Local-only Android-to-PC mirroring, private clipboard, and safe file transfer in pure Rust.  
`scrcpy` speed with Smart Connect ease — Windows & Linux, zero accounts, zero cloud, zero telemetry.

## Docs
- [Product Requirements Document (v2.0)](docs/PRD.md)
- [Team Plan & Task Ownership](docs/TEAM-PLAN.md)
- [AI Agent Guardrails](AGENTS.md)

## Workspace Layout
```text
crates/
├── lintas-core/       # #![forbid(unsafe_code)] DeviceSession FSM, fingerprint, AppCommand/AppEvent
├── lintas-adb/        # #![forbid(unsafe_code)] ADB client, adb sync, mDNS, TLS pairing (stdin+zeroize)
├── lintas-scrcpy/     # #![forbid(unsafe_code)] scrcpy-server protocol, CSPRNG scid, control & clipboard
├── lintas-storage/    # #![forbid(unsafe_code)] SQLite WAL worker, migrations, log redaction
├── lintas-platform/   # OS traits: Linux (ksni, Wayland, Unix sock) & Windows (tray-icon, Win32, Named Pipe)
├── lintas-media-ffi/  # Isolated unsafe crate: FFmpeg LGPL decoder + cpal audio
└── lintas-app/        # egui + wgpu (DX12 | VULKAN | GL downlevel) desktop application
```

## Quickstart

### Linux / NixOS
```bash
nix develop
cargo test --workspace
cargo run -p lintas-app -- --mock
```

### Windows (PowerShell)
```powershell
cargo test --workspace
cargo run -p lintas-app -- --mock
```

## License
Licensed under the [Apache License, Version 2.0](LICENSE).
