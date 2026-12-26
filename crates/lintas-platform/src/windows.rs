//! Windows platform adapter (`tray-icon`, Win32 sensitive clipboard skip, Named Pipe, DLL hardening).
//!
//! Owner: Fatih

use crate::{ClipboardRead, PlatformAdapter};
use std::path::Path;

pub struct WindowsPlatform;

impl PlatformAdapter for WindowsPlatform {
    fn platform_name(&self) -> &'static str {
        "windows"
    }

    fn read_clipboard_if_not_sensitive(&self) -> ClipboardRead {
        ClipboardRead::Unavailable("Day-0 stub: wire Win32 clipboard in Day 5".into())
    }

    fn write_clipboard_text(&self, _text: &str) -> Result<(), String> {
        Ok(())
    }

    fn available_disk_bytes(&self, _dir: &Path) -> Result<u64, String> {
        Ok(0)
    }

    fn harden_process(&self) -> Result<(), String> {
        // Day 4 (Fatih): Call SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_APPLICATION_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32)
        Ok(())
    }
}
