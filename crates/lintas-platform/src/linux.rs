//! Linux/NixOS platform adapter (`ksni` tray, `wayland-data-control`, Unix socket IPC `0600`).
//!
//! Owner: Arya

use crate::{ClipboardRead, PlatformAdapter};
use std::path::Path;

pub struct LinuxPlatform;

impl PlatformAdapter for LinuxPlatform {
    fn platform_name(&self) -> &'static str {
        "linux"
    }

    fn read_clipboard_if_not_sensitive(&self) -> ClipboardRead {
        ClipboardRead::Unavailable("Day-0 stub: wire wayland-data-control / X11 in Day 5".into())
    }

    fn write_clipboard_text(&self, _text: &str) -> Result<(), String> {
        Ok(())
    }

    fn available_disk_bytes(&self, _dir: &Path) -> Result<u64, String> {
        Ok(0)
    }

    fn harden_process(&self) -> Result<(), String> {
        Ok(())
    }
}
