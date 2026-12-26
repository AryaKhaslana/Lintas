use std::fmt;
use std::path::PathBuf;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdbPathError {
    Empty,
    ContainsNullByte,
    PathTraversal,
    AbsolutePathRejected,
    SymlinkRejected,
    OutsideDestinationRoot,
}

impl fmt::Display for AdbPathError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => f.write_str("filename is empty after sanitization"),
            Self::ContainsNullByte => f.write_str("filename contains null byte"),
            Self::PathTraversal => f.write_str("path traversal segment rejected"),
            Self::AbsolutePathRejected => f.write_str("absolute remote path rejected"),
            Self::SymlinkRejected => f.write_str("symlink rejected"),
            Self::OutsideDestinationRoot => f.write_str("resolved path escapes destination root"),
        }
    }
}

impl std::error::Error for AdbPathError {}

#[derive(Debug)]
pub enum AdbError {
    Io(std::io::Error),
    NotFound,
    InvalidAdbPath {
        path: PathBuf,
        reason: String,
    },
    UnsupportedVersion {
        found: String,
        minimum_major: u32,
    },
    UdevPermissionDenied {
        transport_serial: String,
    },
    CommandFailed {
        args: Vec<String>,
        stderr: String,
    },
    DigestMismatch {
        expected: String,
        actual: String,
    },
    InvalidSerial(String),
    SerialMismatch {
        expected: String,
        actual: String,
    },
    InvalidWirelessEndpoint(String),
    PairingFailed(String),
    InsecureAdbKeyPermissions {
        path: PathBuf,
        mode: u32,
    },
    InsufficientDiskSpace {
        required_bytes: u64,
        available_bytes: u64,
    },
    TransferCancelled,
    SyncProtocol(String),
    InvalidApkPath(String),
    ZipSlipRejected(String),
    Path(AdbPathError),
}

impl fmt::Display for AdbError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(err) => write!(f, "I/O error: {err}"),
            Self::NotFound => f.write_str("system adb binary not found in PATH"),
            Self::InvalidAdbPath { path, reason } => {
                write!(f, "invalid adb path {}: {reason}", path.display())
            }
            Self::UnsupportedVersion {
                found,
                minimum_major,
            } => write!(
                f,
                "adb version {found} is older than required Platform-Tools {minimum_major}"
            ),
            Self::UdevPermissionDenied { transport_serial } => write!(
                f,
                "Linux udev permission denied for device {transport_serial} (install android-udev-rules)"
            ),
            Self::CommandFailed { args, stderr } => {
                write!(f, "adb {:?} failed: {}", args, stderr.trim())
            }
            Self::DigestMismatch { expected, actual } => {
                write!(f, "SHA-256 mismatch: expected {expected}, got {actual}")
            }
            Self::InvalidSerial(msg) => write!(f, "invalid device serial: {msg}"),
            Self::SerialMismatch { expected, actual } => write!(
                f,
                "wireless verification failed: expected device serial {expected}, got {actual}"
            ),
            Self::InvalidWirelessEndpoint(msg) => {
                write!(f, "invalid wireless endpoint: {msg}")
            }
            Self::PairingFailed(msg) => write!(f, "wireless TLS pairing failed: {msg}"),
            Self::InsecureAdbKeyPermissions { path, mode } => write!(
                f,
                "adbkey {} has insecure permissions 0o{:o} (expected 0o600)",
                path.display(),
                mode
            ),
            Self::InsufficientDiskSpace {
                required_bytes,
                available_bytes,
            } => write!(
                f,
                "insufficient disk space: need {required_bytes} bytes (including 200 MiB headroom), available {available_bytes}"
            ),
            Self::TransferCancelled => f.write_str("file transfer cancelled by user"),
            Self::SyncProtocol(msg) => write!(f, "adb sync protocol error: {msg}"),
            Self::InvalidApkPath(msg) => write!(f, "unsafe or invalid APK path: {msg}"),
            Self::ZipSlipRejected(entry) => {
                write!(f, "Zip-Slip archive entry rejected: {entry:?}")
            }
            Self::Path(err) => write!(f, "unsafe path: {err}"),
        }
    }
}

impl std::error::Error for AdbError {}

impl From<std::io::Error> for AdbError {
    fn from(value: std::io::Error) -> Self {
        Self::Io(value)
    }
}

impl From<AdbPathError> for AdbError {
    fn from(value: AdbPathError) -> Self {
        Self::Path(value)
    }
}

pub type Result<T> = std::result::Result<T, AdbError>;
