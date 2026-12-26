#![cfg_attr(not(target_os = "windows"), forbid(unsafe_code))]

//! OS adapter traits shared across Linux (Arya) and Windows (Fatih).

use std::path::Path;

/// Single-instance IPC MUST accept ONLY this fixed command (no arbitrary execution).
pub const SINGLE_INSTANCE_FOCUS_MSG: &str = "FOCUS_HUB";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClipboardRead {
    Text(String),
    SkippedSensitive,
    Unavailable(String),
}

pub trait PlatformAdapter {
    fn platform_name(&self) -> &'static str;
    fn read_clipboard_if_not_sensitive(&self) -> ClipboardRead;
    fn write_clipboard_text(&self, text: &str) -> Result<(), String>;
    fn available_disk_bytes(&self, dir: &Path) -> Result<u64, String>;
    fn harden_process(&self) -> Result<(), String>;
}

#[cfg(target_os = "linux")]
pub mod linux;

#[cfg(target_os = "windows")]
pub mod windows;

pub fn default_adapter() -> Box<dyn PlatformAdapter> {
    #[cfg(target_os = "linux")]
    {
        Box::new(linux::LinuxPlatform)
    }
    #[cfg(target_os = "windows")]
    {
        Box::new(windows::WindowsPlatform)
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    {
        compile_error!("Lintas v0.1 targets Windows and Linux only")
    }
}
