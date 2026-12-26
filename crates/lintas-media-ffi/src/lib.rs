//! Isolated FFI boundary for FFmpeg LGPL H.264 decoding (`D3D11VA` / `VA-API` / software fallback)
//! and `cpal` audio playback (`WASAPI` / `PipeWire` / `ALSA`).
//!
//! This is the ONLY crate permitted to contain FFmpeg/media `unsafe` bindings.
//! Owner: Fatih (Linux/OpenGL fallback verified with Arya)

use lintas_core::{DecodedFrame, EncodedVideoPacket};

/// Bounded decode-to-render queue capacity (latest-frame-wins backpressure).
pub const VIDEO_FRAME_QUEUE_CAPACITY: usize = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecoderBackend {
    D3d11va,
    VaApi,
    SoftwareH264,
}

pub trait VideoDecoder {
    fn backend(&self) -> DecoderBackend;
    fn decode(&mut self, packet: &EncodedVideoPacket) -> Result<Option<DecodedFrame>, String>;
}

/// Day-0 mock decoder so `lintas-app --mock` compiles and runs without FFmpeg DLLs installed yet.
pub struct MockDecoder;

impl VideoDecoder for MockDecoder {
    fn backend(&self) -> DecoderBackend {
        DecoderBackend::SoftwareH264
    }

    fn decode(&mut self, _packet: &EncodedVideoPacket) -> Result<Option<DecodedFrame>, String> {
        Ok(None)
    }
}
