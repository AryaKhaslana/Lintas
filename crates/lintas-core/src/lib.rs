#![forbid(unsafe_code)]

//! Core domain types, canonical device fingerprinting, `DeviceSession` state machine,
//! and the shared Day-0 contract between `lintas-app` (UI/renderer) and backend crates.

use std::fmt;
use std::path::PathBuf;
use zeroize::Zeroizing;

pub mod transport;
pub use transport::{SwitchDecision, UsbFallbackDebouncer};

pub const MAX_CLIPBOARD_BYTES: usize = 256 * 1024;
pub const USB_FALLBACK_DEBOUNCE_MS: u64 = 2_000;
pub const CLIPBOARD_SUPPRESSION_WINDOW_MS: u64 = 500;
pub const MIN_DISK_HEADROOM_BYTES: u64 = 200 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct DeviceId(pub String);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportKind {
    Usb,
    WirelessTls,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionMode {
    Headless,
    Mirroring,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionState {
    Disconnected,
    Connecting,
    ConnectedHeadless,
    ConnectedMirroring,
    SwitchingTransport,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum QualityPreset {
    /// 1280 px, 60 FPS, 4 Mbps (recommended for older CPUs/GPUs such as Intel HD 3000)
    Low,
    /// 1920 px, 60 FPS, 8 Mbps (default)
    #[default]
    Balanced,
    /// 1920 px, 60 FPS, 16 Mbps
    High,
}

impl QualityPreset {
    pub const fn max_size(self) -> u32 {
        match self {
            Self::Low => 1280,
            Self::Balanced | Self::High => 1920,
        }
    }

    pub const fn max_fps(self) -> u32 {
        60
    }

    pub const fn bit_rate_bps(self) -> u32 {
        match self {
            Self::Low => 4_000_000,
            Self::Balanced => 8_000_000,
            Self::High => 16_000_000,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceFingerprint {
    pub canonical_serial: String,
    pub model: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CoreError {
    InvalidSerial(String),
    InvalidTransition {
        from: SessionState,
        to: SessionState,
    },
    ClipboardTooLarge {
        bytes: usize,
        limit: usize,
    },
    UnsupportedOperation(String),
}

impl fmt::Display for CoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidSerial(s) => write!(f, "invalid or placeholder device serial: {s:?}"),
            Self::InvalidTransition { from, to } => {
                write!(f, "invalid session transition from {from:?} to {to:?}")
            }
            Self::ClipboardTooLarge { bytes, limit } => {
                write!(f, "clipboard payload {bytes} bytes exceeds limit {limit}")
            }
            Self::UnsupportedOperation(msg) => write!(f, "unsupported operation: {msg}"),
        }
    }
}

impl std::error::Error for CoreError {}

pub type Result<T> = std::result::Result<T, CoreError>;

/// Rejects empty, `unknown`, or common OEM placeholder serials (`0123456789ABCDEF`).
pub fn validate_canonical_serial(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    let lower = trimmed.to_ascii_lowercase();
    let is_placeholder = trimmed.is_empty()
        || lower == "unknown"
        || lower == "null"
        || lower == "0123456789abcdef"
        || trimmed.chars().all(|c| c == '0');

    if is_placeholder {
        return Err(CoreError::InvalidSerial(trimmed.to_string()));
    }
    Ok(trimmed.to_string())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceSummary {
    pub id: DeviceId,
    pub display_name: String,
    pub manufacturer: String,
    pub model: String,
    pub android_version: String,
    pub api_level: u32,
    pub is_officially_supported: bool,
    pub active_transport: Option<TransportKind>,
    pub state: SessionState,
}

/// Per-device session state machine (no global mutable state).
#[derive(Debug, Clone)]
pub struct DeviceSession {
    pub device_id: DeviceId,
    pub state: SessionState,
    pub transport: Option<TransportKind>,
    pub clipboard_enabled: bool,
    pub preset: QualityPreset,
}

impl DeviceSession {
    pub fn new(device_id: DeviceId) -> Self {
        Self {
            device_id,
            state: SessionState::Disconnected,
            transport: None,
            clipboard_enabled: true,
            preset: QualityPreset::default(),
        }
    }

    pub fn transition(&mut self, next: SessionState) -> Result<()> {
        let allowed = matches!(
            (self.state, next),
            (SessionState::Disconnected, SessionState::Connecting)
                | (SessionState::Connecting, SessionState::ConnectedHeadless)
                | (SessionState::Connecting, SessionState::ConnectedMirroring)
                | (SessionState::Connecting, SessionState::Disconnected)
                | (
                    SessionState::ConnectedHeadless,
                    SessionState::ConnectedMirroring
                )
                | (
                    SessionState::ConnectedHeadless,
                    SessionState::SwitchingTransport
                )
                | (SessionState::ConnectedHeadless, SessionState::Disconnected)
                | (
                    SessionState::ConnectedMirroring,
                    SessionState::ConnectedHeadless
                )
                | (
                    SessionState::ConnectedMirroring,
                    SessionState::SwitchingTransport
                )
                | (SessionState::ConnectedMirroring, SessionState::Disconnected)
                | (
                    SessionState::SwitchingTransport,
                    SessionState::ConnectedHeadless
                )
                | (
                    SessionState::SwitchingTransport,
                    SessionState::ConnectedMirroring
                )
                | (SessionState::SwitchingTransport, SessionState::Disconnected)
        );

        if !allowed {
            return Err(CoreError::InvalidTransition {
                from: self.state,
                to: next,
            });
        }
        self.state = next;
        if next == SessionState::Disconnected {
            self.transport = None;
        }
        Ok(())
    }
}

/// Secret wrapper for Wi-Fi pairing codes; redacted in `Debug` and zeroized on drop.
#[derive(Clone)]
pub struct PairingCode(Zeroizing<String>);

impl PairingCode {
    pub fn new(code: impl Into<String>) -> Self {
        Self(Zeroizing::new(code.into()))
    }

    pub fn expose(&self) -> &str {
        self.0.as_str()
    }
}

impl fmt::Debug for PairingCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PairingCode([REDACTED])")
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum ControlEvent {
    PointerDown { x: f32, y: f32 },
    PointerMove { x: f32, y: f32 },
    PointerUp { x: f32, y: f32 },
    Scroll { dx: f32, dy: f32 },
    KeyCode { code: u32, pressed: bool },
    NavBack,
    NavHome,
    NavRecents,
    SetScreenPower { on: bool },
    SetStayAwake { enabled: bool },
}

#[derive(Debug, Clone)]
pub enum AppCommand {
    ConnectDevice {
        device_id: DeviceId,
        mode: SessionMode,
    },
    DisconnectDevice {
        device_id: DeviceId,
    },
    StartMirroring {
        device_id: DeviceId,
        preset: QualityPreset,
    },
    StopMirroring {
        device_id: DeviceId,
    },
    PairWireless {
        host: String,
        port: u16,
        pairing_code: PairingCode,
    },
    SendControl {
        device_id: DeviceId,
        event: ControlEvent,
    },
    SendClipboardText {
        device_id: DeviceId,
        text: String,
    },
    PushFiles {
        device_id: DeviceId,
        paths: Vec<PathBuf>,
    },
    InstallApk {
        device_id: DeviceId,
        path: PathBuf,
    },
    ListRecentFiles {
        device_id: DeviceId,
        offset: usize,
        limit: usize,
    },
    PullFiles {
        device_id: DeviceId,
        remote_paths: Vec<String>,
        dest_dir: PathBuf,
    },
    CancelTransfer {
        transfer_id: String,
    },
    ForgetDevice {
        device_id: DeviceId,
    },
    ExportRedactedLogs,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdbState {
    Ready { path: PathBuf, version: String },
    Missing,
    LinuxUdevPermissionError,
    Downloading { percent: u8 },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransferStatus {
    Queued,
    InProgress,
    Completed,
    Cancelled,
    Failed(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ToastLevel {
    Info,
    Warning,
    Error,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AppEvent {
    AdbStatus(AdbState),
    DevicesUpdated(Vec<DeviceSummary>),
    SessionStateChanged {
        device_id: DeviceId,
        state: SessionState,
    },
    VideoConfigChanged {
        width: u32,
        height: u32,
    },
    TransferProgress {
        transfer_id: String,
        bytes_done: u64,
        total_bytes: u64,
        status: TransferStatus,
    },
    LogPreviewReady(String),
    Toast {
        level: ToastLevel,
        message_key: String,
    },
}

/// High-throughput encoded video packet (H.264 in MVP v0.1).
#[derive(Debug, Clone)]
pub struct EncodedVideoPacket {
    pub pts_us: u64,
    pub is_config: bool,
    pub is_keyframe: bool,
    pub data: Vec<u8>,
}

/// High-throughput encoded audio packet (Opus/PCM in MVP v0.1).
#[derive(Debug, Clone)]
pub struct EncodedAudioPacket {
    pub pts_us: u64,
    pub data: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PixelFormat {
    Yuv420p,
    Nv12,
    Rgba8,
}

/// Decoded frame passed to the `wgpu` fragment shader over a bounded channel (`capacity = 2`).
#[derive(Debug, Clone)]
pub struct DecodedFrame {
    pub width: u32,
    pub height: u32,
    pub format: PixelFormat,
    pub planes: Vec<Vec<u8>>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_placeholder_serials() {
        assert!(validate_canonical_serial("").is_err());
        assert!(validate_canonical_serial("unknown").is_err());
        assert!(validate_canonical_serial("0123456789ABCDEF").is_err());
        assert!(validate_canonical_serial("00000000").is_err());
        assert_eq!(
            validate_canonical_serial("  R58M1234ABC  ").unwrap(),
            "R58M1234ABC"
        );
    }

    #[test]
    fn enforces_device_session_state_transitions() {
        let mut s = DeviceSession::new(DeviceId("dev-1".into()));
        assert!(s.transition(SessionState::ConnectedMirroring).is_err());
        s.transition(SessionState::Connecting).unwrap();
        s.transition(SessionState::ConnectedMirroring).unwrap();
        s.transition(SessionState::SwitchingTransport).unwrap();
        s.transition(SessionState::ConnectedHeadless).unwrap();
        s.transition(SessionState::Disconnected).unwrap();
        assert_eq!(s.state, SessionState::Disconnected);
    }

    #[test]
    fn pairing_code_redacts_debug_output() {
        let code = PairingCode::new("123456");
        assert_eq!(format!("{code:?}"), "PairingCode([REDACTED])");
        assert_eq!(code.expose(), "123456");
    }
}
