use crate::error::{AdbError, AdbPathError, Result};
use std::fs;
use std::path::{Path, PathBuf};

const WINDOWS_RESERVED_NAMES: &[&str] = &[
    "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
    "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
];

/// Sanitizes a single remote filename for safe writing on both Windows and Linux.
pub fn sanitize_remote_filename(raw: &str) -> std::result::Result<String, AdbPathError> {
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
            c if c.is_control() => '_',
            _ => c,
        })
        .collect();

    while cleaned.ends_with('.') || cleaned.ends_with(' ') {
        cleaned.pop();
    }

    if cleaned.is_empty() {
        return Err(AdbPathError::Empty);
    }

    // Windows treats any filename whose base before the FIRST dot is reserved (e.g. `CON.tar.gz`) as a device.
    let first_label_upper = cleaned
        .split('.')
        .next()
        .unwrap_or(&cleaned)
        .to_ascii_uppercase();

    if WINDOWS_RESERVED_NAMES.contains(&first_label_upper.as_str()) {
        cleaned.insert(0, '_');
    }

    Ok(cleaned)
}

/// Resolves a sanitized filename inside `dest_dir`, rejecting symlinks and root escapes.
pub fn safe_destination_path(dest_dir: &Path, remote_filename: &str) -> Result<PathBuf> {
    let clean_name = sanitize_remote_filename(remote_filename)?;
    let canonical_root = fs::canonicalize(dest_dir)?;
    let candidate = canonical_root.join(&clean_name);

    if let Ok(meta) = fs::symlink_metadata(&candidate) {
        if meta.file_type().is_symlink() {
            return Err(AdbError::Path(AdbPathError::SymlinkRejected));
        }
    }

    if !candidate.starts_with(&canonical_root) {
        return Err(AdbError::Path(AdbPathError::OutsideDestinationRoot));
    }
    Ok(candidate)
}
