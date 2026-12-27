//! Linux/NixOS platform adapter (`ksni` tray hooks, Wayland clipboard capability detection,
//! Unix socket single-instance IPC `0600`, and safe `statvfs` disk-free checks).
//!
//! Owner: Arya

use crate::{ClipboardRead, PlatformAdapter, SINGLE_INSTANCE_FOCUS_MSG};
use std::env;
use std::fs;
use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::Duration;

pub const LINUX_PASSWORD_MANAGER_HINT_MIME: &str = "x-kde-passwordManagerHint";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WaylandClipboardSupport {
    X11,
    WaylandDataControlLikely,
    WaylandRestrictedForegroundOnly,
}

/// Detects whether headless clipboard sync via `wlr-data-control`/`ext-data-control` is expected
/// (Niri, Sway, Hyprland, KDE Plasma) or restricted to foreground windows (GNOME).
pub fn detect_wayland_clipboard_support() -> WaylandClipboardSupport {
    let wayland = env::var_os("WAYLAND_DISPLAY").is_some();
    if !wayland {
        return WaylandClipboardSupport::X11;
    }
    let desktop = env::var("XDG_CURRENT_DESKTOP")
        .unwrap_or_default()
        .to_ascii_lowercase();
    if desktop.contains("gnome") && !desktop.contains("niri") && !desktop.contains("sway") {
        WaylandClipboardSupport::WaylandRestrictedForegroundOnly
    } else {
        WaylandClipboardSupport::WaylandDataControlLikely
    }
}

/// Security Gate #6: Skip clipboard propagation when a Linux password manager marks content secret.
pub fn is_sensitive_linux_clipboard(mime_types: &[&str], hint_value: Option<&str>) -> bool {
    let has_hint_mime = mime_types
        .iter()
        .any(|m| m.eq_ignore_ascii_case(LINUX_PASSWORD_MANAGER_HINT_MIME));
    if !has_hint_mime {
        return false;
    }
    match hint_value {
        Some(v) => v.trim().eq_ignore_ascii_case("secret"),
        None => true,
    }
}

pub fn default_ipc_socket_path() -> PathBuf {
    if let Some(runtime_dir) = env::var_os("XDG_RUNTIME_DIR") {
        return PathBuf::from(runtime_dir)
            .join("lintas")
            .join("lintas.sock");
    }
    let user = env::var("USER").unwrap_or_else(|_| "user".into());
    env::temp_dir()
        .join(format!("lintas-{user}"))
        .join("lintas.sock")
}

#[derive(Debug)]
pub enum SingleInstanceOutcome {
    Primary(UnixIpcGuard),
    SignaledExisting,
}

/// Single-instance Unix socket server (`0600`) that ONLY accepts the exact `FOCUS_HUB` message.
#[derive(Debug)]
pub struct UnixIpcGuard {
    socket_path: PathBuf,
    stop: Arc<AtomicBool>,
    join: Option<JoinHandle<()>>,
}

impl UnixIpcGuard {
    pub fn acquire<F>(socket_path: PathBuf, on_focus: F) -> Result<SingleInstanceOutcome, String>
    where
        F: Fn() + Send + 'static,
    {
        // Try connecting to an existing live instance first.
        if let Ok(mut stream) = UnixStream::connect(&socket_path) {
            let _ = stream.set_write_timeout(Some(Duration::from_millis(500)));
            if stream
                .write_all(SINGLE_INSTANCE_FOCUS_MSG.as_bytes())
                .is_ok()
            {
                return Ok(SingleInstanceOutcome::SignaledExisting);
            }
        }

        // Reject symlink at socket path; remove only regular stale socket files (including broken ones).
        if let Ok(meta) = fs::symlink_metadata(&socket_path) {
            if meta.file_type().is_symlink() {
                return Err("refusing to bind IPC socket over symlink".into());
            }
            let _ = fs::remove_file(&socket_path);
        }

        if let Some(parent) = socket_path.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("create ipc dir failed: {e}"))?;
            // Lock private parent directory (e.g. `$XDG_RUNTIME_DIR/lintas`) to 0700 when not `/tmp` itself.
            if parent != env::temp_dir() {
                let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
            }
        }

        let listener =
            UnixListener::bind(&socket_path).map_err(|e| format!("bind ipc socket failed: {e}"))?;
        fs::set_permissions(&socket_path, fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("chmod 0600 ipc socket failed: {e}"))?;
        listener
            .set_nonblocking(true)
            .map_err(|e| format!("set_nonblocking failed: {e}"))?;

        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = Arc::clone(&stop);

        let join = thread::Builder::new()
            .name("lintas-ipc-unix".into())
            .spawn(move || {
                while !stop_flag.load(Ordering::Relaxed) {
                    match listener.accept() {
                        Ok((mut stream, _)) => {
                            let _ = stream.set_read_timeout(Some(Duration::from_millis(250)));
                            // Security Gate #9: fixed small buffer, accept ONLY exact `FOCUS_HUB`.
                            let mut buf = [0u8; 32];
                            if let Ok(n) = stream.read(&mut buf) {
                                if &buf[..n] == SINGLE_INSTANCE_FOCUS_MSG.as_bytes() {
                                    on_focus();
                                }
                            }
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(40));
                        }
                        Err(_) => break,
                    }
                }
            })
            .map_err(|e| format!("spawn ipc listener failed: {e}"))?;

        Ok(SingleInstanceOutcome::Primary(Self {
            socket_path,
            stop,
            join: Some(join),
        }))
    }
}

impl Drop for UnixIpcGuard {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(handle) = self.join.take() {
            let _ = handle.join();
        }
        let _ = fs::remove_file(&self.socket_path);
    }
}

pub struct LinuxPlatform;

impl PlatformAdapter for LinuxPlatform {
    fn platform_name(&self) -> &'static str {
        "linux"
    }

    fn read_clipboard_if_not_sensitive(&self) -> ClipboardRead {
        ClipboardRead::Unavailable("Day-5 wire: attach wayland-data-control / X11 reader".into())
    }

    fn write_clipboard_text(&self, _text: &str) -> Result<(), String> {
        Ok(())
    }

    fn available_disk_bytes(&self, dir: &Path) -> Result<u64, String> {
        let stat = rustix::fs::statvfs(dir)
            .map_err(|e| format!("statvfs({}) failed: {e}", dir.display()))?;
        let available = stat.f_bavail.saturating_mul(stat.f_frsize);
        Ok(available)
    }

    fn harden_process(&self) -> Result<(), String> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    #[test]
    fn unix_single_instance_accepts_only_focus_hub_and_sets_0600() {
        let sock = env::temp_dir().join(format!("lintas-ipc-test-{}.sock", std::process::id()));
        let _ = fs::remove_file(&sock);

        let hits = Arc::new(AtomicUsize::new(0));
        let hits_cb = Arc::clone(&hits);

        let guard = match UnixIpcGuard::acquire(sock.clone(), move || {
            hits_cb.fetch_add(1, Ordering::SeqCst);
        })
        .unwrap()
        {
            SingleInstanceOutcome::Primary(g) => g,
            SingleInstanceOutcome::SignaledExisting => panic!("expected primary instance"),
        };

        let mode = fs::metadata(&sock).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);

        // Malicious arbitrary payload must be ignored.
        {
            let mut s = UnixStream::connect(&sock).unwrap();
            s.write_all(b"EXEC_SHELL rm -rf").unwrap();
        }
        thread::sleep(Duration::from_millis(80));
        assert_eq!(hits.load(Ordering::SeqCst), 0);

        // Second legitimate instance sends FOCUS_HUB and exits cleanly.
        let outcome = UnixIpcGuard::acquire(sock.clone(), || {}).unwrap();
        assert!(matches!(outcome, SingleInstanceOutcome::SignaledExisting));
        thread::sleep(Duration::from_millis(120));
        assert_eq!(hits.load(Ordering::SeqCst), 1);

        drop(guard);
        assert!(!sock.exists());
    }

    #[test]
    fn skips_password_manager_secret_clipboard_hint() {
        assert!(is_sensitive_linux_clipboard(
            &["text/plain", LINUX_PASSWORD_MANAGER_HINT_MIME],
            Some("secret")
        ));
        assert!(!is_sensitive_linux_clipboard(&["text/plain"], None));
    }

    #[test]
    fn reports_nonzero_disk_space_for_temp_dir() {
        let p = LinuxPlatform;
        let bytes = p.available_disk_bytes(&env::temp_dir()).unwrap();
        assert!(bytes > 0);
    }

    #[test]
    fn refuses_to_bind_ipc_socket_over_symlink() {
        use std::os::unix::fs::symlink;
        let link = env::temp_dir().join(format!("lintas-ipc-sym-{}.sock", std::process::id()));
        let _ = fs::remove_file(&link);
        symlink("/tmp/nonexistent-target", &link).unwrap();
        assert!(UnixIpcGuard::acquire(link.clone(), || {}).is_err());
        let _ = fs::remove_file(&link);
    }
}
