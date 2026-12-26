#![forbid(unsafe_code)]

//! ADB transport, pinned SHA-256 downloader (Windows), system `adb` discovery (Linux/NixOS),
//! wireless TLS pairing via `stdin`, and safe binary `adb sync` file transfer.
//!
//! Owner: Arya

use std::path::Path;

const WINDOWS_RESERVED_NAMES: &[&str] = &[
    "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
    "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdbPathError {
    Empty,
    ContainsNullByte,
    PathTraversal,
    AbsolutePathRejected,
}

/// Sanitizes a single remote filename for safe writing on both Windows and Linux.
pub fn sanitize_remote_filename(raw: &str) -> Result<String, AdbPathError> {
    if raw.contains('\0') {
        return Err(AdbPathError::ContainsNullByte);
    }
    if raw.starts_with('/') || raw.starts_with('\\') {
        return Err(AdbPathError::AbsolutePathRejected);
    }
    if raw == "." || raw == ".." || raw.contains('/') || raw.contains('\\') {
        return Err(AdbPathError::PathTraversal);
    }

    let mut cleaned: String = raw
        .chars()
        .map(|c| match c {
            ':' | '*' | '?' | '"' | '<' | '>' | '|' => '_',
            _ => c,
        })
        .collect();

    while cleaned.ends_with('.') || cleaned.ends_with(' ') {
        cleaned.pop();
    }

    if cleaned.is_empty() {
        return Err(AdbPathError::Empty);
    }

    let stem_upper = Path::new(&cleaned)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or(&cleaned)
        .to_ascii_uppercase();

    if WINDOWS_RESERVED_NAMES.contains(&stem_upper.as_str()) {
        cleaned.insert(0, '_');
    }

    Ok(cleaned)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitizes_windows_reserved_and_illegal_names() {
        assert_eq!(sanitize_remote_filename("CON.txt").unwrap(), "_CON.txt");
        assert_eq!(sanitize_remote_filename("nul").unwrap(), "_nul");
        assert_eq!(
            sanitize_remote_filename("foto:1?.jpg. ").unwrap(),
            "foto_1_.jpg"
        );
        assert_eq!(
            sanitize_remote_filename(".."),
            Err(AdbPathError::PathTraversal)
        );
        assert_eq!(
            sanitize_remote_filename("/etc/passwd"),
            Err(AdbPathError::AbsolutePathRejected)
        );
    }
}
