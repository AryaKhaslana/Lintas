use lintas_adb::AdbError;
use std::fmt;

#[derive(Debug)]
pub enum ScrcpyError {
    Io(std::io::Error),
    Adb(AdbError),
    Rng(String),
    HandshakeTimeout,
    InvalidDummyByte(u8),
    UnsupportedVideoCodec(u32),
    PacketTooLarge { size: usize, limit: usize },
}

impl fmt::Display for ScrcpyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(err) => write!(f, "scrcpy I/O error: {err}"),
            Self::Adb(err) => write!(f, "adb error: {err}"),
            Self::Rng(msg) => write!(f, "CSPRNG failure generating scid: {msg}"),
            Self::HandshakeTimeout => f.write_str("timed out waiting for scrcpy-server handshake"),
            Self::InvalidDummyByte(b) => {
                write!(f, "unexpected scrcpy dummy handshake byte: 0x{b:02x}")
            }
            Self::UnsupportedVideoCodec(id) => {
                write!(f, "unsupported video codec id 0x{id:08x} (expected H.264)")
            }
            Self::PacketTooLarge { size, limit } => {
                write!(f, "packet size {size} exceeds safety cap {limit}")
            }
        }
    }
}

impl std::error::Error for ScrcpyError {}

impl From<std::io::Error> for ScrcpyError {
    fn from(value: std::io::Error) -> Self {
        Self::Io(value)
    }
}

impl From<AdbError> for ScrcpyError {
    fn from(value: AdbError) -> Self {
        Self::Adb(value)
    }
}

pub type Result<T> = std::result::Result<T, ScrcpyError>;
