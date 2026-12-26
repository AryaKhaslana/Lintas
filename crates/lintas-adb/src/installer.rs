//! Pinned Platform-Tools archive manifest and Zip-Slip extraction path guard.
//!
//! Security Gate #1:
//! - Never download rolling `platform-tools-latest-*.zip` URLs.
//! - Pin an exact version + hardcoded SHA-256 digest verified before extraction.
//! - Reject Zip-Slip path traversal (`../`, absolute `/`, Windows drive letters `C:\`, `\0`).
//!
//! Owner: Arya

use crate::error::{AdbError, Result};
use crate::hash::verify_file_sha256;
use std::fs;
use std::path::{Component, Path, PathBuf};

pub const PINNED_PLATFORM_TOOLS_VERSION: &str = "35.0.2";
pub const PINNED_WINDOWS_PLATFORM_TOOLS_URL: &str =
    "https://dl.google.com/android/repository/platform-tools_r35.0.2-windows.zip";

/// Validates a zip archive entry path against Zip-Slip traversal before writing inside `extract_root`.
pub fn validate_archive_entry_path(extract_root: &Path, entry_name: &str) -> Result<PathBuf> {
    if entry_name.is_empty() || entry_name.contains('\0') {
        return Err(AdbError::ZipSlipRejected(entry_name.to_string()));
    }
    if entry_name.starts_with('/') || entry_name.starts_with('\\') {
        return Err(AdbError::ZipSlipRejected(entry_name.to_string()));
    }
    // Block Windows drive letters such as `C:\Windows\...` or `C:evil.dll` on any OS.
    if entry_name.as_bytes().get(1) == Some(&b':') {
        return Err(AdbError::ZipSlipRejected(entry_name.to_string()));
    }

    let normalized = entry_name.replace('\\', "/");
    let canonical_root = fs::canonicalize(extract_root)?;
    let mut resolved = canonical_root.clone();

    for comp in Path::new(&normalized).components() {
        match comp {
            Component::Normal(seg) => resolved.push(seg),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(AdbError::ZipSlipRejected(entry_name.to_string()));
            }
        }
    }

    if !resolved.starts_with(&canonical_root) {
        return Err(AdbError::ZipSlipRejected(entry_name.to_string()));
    }
    Ok(resolved)
}

/// Verifies a downloaded pinned archive against its expected SHA-256 hex digest before extraction.
pub fn verify_pinned_archive(archive_path: &Path, expected_sha256: &str) -> Result<String> {
    verify_file_sha256(archive_path, expected_sha256)
}
