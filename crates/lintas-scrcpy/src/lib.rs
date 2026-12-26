#![forbid(unsafe_code)]

//! `scrcpy-server` lifecycle, versioned jar push, CSPRNG `scid` generation,
//! H.264/audio demuxing, and control/clipboard wire protocol.
//!
//! Owner: Arya

use lintas_core::QualityPreset;

pub const SCRCPY_SERVER_VERSION: &str = "3.1";
pub const HANDSHAKE_TIMEOUT_MS: u64 = 3_000;

/// Returns the versioned remote path on Android to prevent collisions with third-party tools.
pub fn versioned_remote_jar_path() -> String {
    format!("/data/local/tmp/lintas-scrcpy-server-{SCRCPY_SERVER_VERSION}.jar")
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScrcpyLaunchConfig {
    /// 31-bit cryptographically random session identifier (`scid`).
    pub scid: u32,
    pub preset: QualityPreset,
    pub video_enabled: bool,
    pub audio_enabled: bool,
    pub cleanup: bool,
}

impl ScrcpyLaunchConfig {
    pub fn new(scid: u32, preset: QualityPreset, video_enabled: bool, audio_enabled: bool) -> Self {
        Self {
            scid: scid & 0x7FFF_FFFF,
            preset,
            video_enabled,
            audio_enabled,
            cleanup: true,
        }
    }

    pub fn abstract_socket_name(&self) -> String {
        format!("localabstract:scrcpy_{:08x}", self.scid)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn masks_scid_to_31_bits_and_enables_cleanup() {
        let cfg = ScrcpyLaunchConfig::new(0xFFFF_FFFF, QualityPreset::Balanced, true, true);
        assert_eq!(cfg.scid, 0x7FFF_FFFF);
        assert!(cfg.cleanup);
        assert_eq!(cfg.abstract_socket_name(), "localabstract:scrcpy_7fffffff");
    }
}
