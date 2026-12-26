#![forbid(unsafe_code)]

//! Lintas desktop entry point (`egui` + `wgpu` DX12 | VULKAN | GL downlevel).
//!
//! Owner: Fatih

use lintas_core::{DeviceId, DeviceSession, QualityPreset};
use lintas_media_ffi::{MockDecoder, VideoDecoder, VIDEO_FRAME_QUEUE_CAPACITY};
use lintas_platform::default_adapter;

fn main() {
    let mock_mode = std::env::args().any(|arg| arg == "--mock");
    let platform = default_adapter();
    if let Err(err) = platform.harden_process() {
        eprintln!("warning: process hardening failed: {err}");
    }

    let decoder = MockDecoder;
    let session = DeviceSession::new(DeviceId("mock-device".into()));
    let preset = QualityPreset::default();

    println!(
        "Lintas v{} booted (platform={}, mock={}, decoder={:?}, queue_cap={}, default_preset={}p@{}fps, session={:?})",
        env!("CARGO_PKG_VERSION"),
        platform.platform_name(),
        mock_mode,
        decoder.backend(),
        VIDEO_FRAME_QUEUE_CAPACITY,
        preset.max_size(),
        preset.max_fps(),
        session.state,
    );
}
