//! Binary `adb sync` protocol client over loopback ADB smart-socket (`127.0.0.1:5037`)
//! plus hardened `.apk` installation.
//!
//! Security Gate #5:
//! - File transfer NEVER builds `adb shell` strings (eliminates shell injection).
//! - Rejects symlinks, `..`, `\0`, Windows reserved names, and root escapes.
//! - Checks disk space (`>= file_size + 200 MiB`), downloads to `.lintas.part`,
//!   cleans `.lintas.part` on cancel/error, and atomically renames with `(1)` collision suffix.
//!
//! Owner: Arya

use crate::client::AdbClient;
use crate::error::{AdbError, AdbPathError, Result};
use crate::path::{safe_destination_path, sanitize_remote_filename};
use lintas_core::MIN_DISK_HEADROOM_BYTES;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub const DEFAULT_ADB_DAEMON_PORT: u16 = 5037;
pub const MAX_SYNC_CHUNK_BYTES: usize = 64 * 1024;
pub const DEFAULT_PULL_FOLDERS: &[&str] =
    &["/sdcard/Download", "/sdcard/DCIM", "/sdcard/Documents"];
pub const DEFAULT_RECENT_FILES_LIMIT: usize = 100;

const S_IFMT: u32 = 0o170_000;
const S_IFREG: u32 = 0o100_000;
const S_IFLNK: u32 = 0o120_000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteFileEntry {
    pub remote_path: String,
    pub name: String,
    pub size: u64,
    pub mtime: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RemoteStat {
    pub mode: u32,
    pub size: u64,
    pub mtime: u32,
}

impl RemoteStat {
    pub fn is_symlink(self) -> bool {
        (self.mode & S_IFMT) == S_IFLNK
    }

    pub fn is_regular_file(self) -> bool {
        (self.mode & S_IFMT) == S_IFREG
    }
}

/// Low-level binary `adb sync` session connected to `127.0.0.1:<adb_port>`.
pub struct AdbSyncSession {
    stream: TcpStream,
}

impl AdbSyncSession {
    /// Connects to the local ADB daemon (`127.0.0.1:5037`) and switches to `sync:` mode.
    pub fn connect(transport_serial: &str) -> Result<Self> {
        Self::connect_on_port(DEFAULT_ADB_DAEMON_PORT, transport_serial)
    }

    pub fn connect_on_port(adb_port: u16, transport_serial: &str) -> Result<Self> {
        let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, adb_port));
        let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(3))?;
        stream.set_nodelay(true)?;
        stream.set_read_timeout(Some(Duration::from_secs(15)))?;
        stream.set_write_timeout(Some(Duration::from_secs(15)))?;

        send_adb_command(&mut stream, &format!("host:transport:{transport_serial}"))?;
        send_adb_command(&mut stream, "sync:")?;
        Ok(Self { stream })
    }

    pub fn stat(&mut self, remote_path: &str) -> Result<RemoteStat> {
        write_sync_req(&mut self.stream, b"STAT", remote_path.as_bytes())?;
        let mut hdr = [0u8; 16];
        self.stream.read_exact(&mut hdr)?;
        if &hdr[0..4] != b"STAT" {
            return Err(AdbError::SyncProtocol(format!(
                "unexpected STAT response: {:?}",
                String::from_utf8_lossy(&hdr[0..4])
            )));
        }
        let mode = u32::from_le_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]);
        let size = u64::from(u32::from_le_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]));
        let mtime = u32::from_le_bytes([hdr[12], hdr[13], hdr[14], hdr[15]]);
        Ok(RemoteStat { mode, size, mtime })
    }

    /// Lists regular non-symlink files inside `remote_dir` via binary `LIST`.
    pub fn list_dir(&mut self, remote_dir: &str) -> Result<Vec<RemoteFileEntry>> {
        write_sync_req(&mut self.stream, b"LIST", remote_dir.as_bytes())?;
        let mut entries = Vec::new();

        loop {
            let mut hdr = [0u8; 20];
            self.stream.read_exact(&mut hdr)?;
            let id = &hdr[0..4];
            if id == b"DONE" {
                break;
            }
            if id != b"DENT" {
                return Err(AdbError::SyncProtocol(format!(
                    "unexpected LIST frame: {:?}",
                    String::from_utf8_lossy(id)
                )));
            }
            let mode = u32::from_le_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]);
            let size = u64::from(u32::from_le_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]));
            let mtime = u32::from_le_bytes([hdr[12], hdr[13], hdr[14], hdr[15]]);
            let name_len = u32::from_le_bytes([hdr[16], hdr[17], hdr[18], hdr[19]]) as usize;
            if name_len > 4096 {
                return Err(AdbError::SyncProtocol("remote entry name too long".into()));
            }
            let mut name_buf = vec![0u8; name_len];
            self.stream.read_exact(&mut name_buf)?;
            let name = String::from_utf8_lossy(&name_buf).into_owned();

            // Skip `.`, `..`, dotfiles, directories, and symlinks.
            let is_reg = (mode & S_IFMT) == S_IFREG;
            let is_link = (mode & S_IFMT) == S_IFLNK;
            if !is_reg || is_link || name.starts_with('.') {
                continue;
            }

            let base = remote_dir.trim_end_matches('/');
            entries.push(RemoteFileEntry {
                remote_path: format!("{base}/{name}"),
                name,
                size,
                mtime,
            });
        }
        Ok(entries)
    }

    /// Lists recent regular files across folders (`Download`/`DCIM`/`Documents`),
    /// sorted newest-first and paginated (default 100) to avoid RAM spikes on huge galleries.
    pub fn list_recent_files(
        &mut self,
        folders: &[&str],
        offset: usize,
        limit: usize,
    ) -> Result<Vec<RemoteFileEntry>> {
        let mut all = Vec::new();
        for folder in folders {
            match self.list_dir(folder) {
                Ok(mut items) => all.append(&mut items),
                // Propagate broken TCP connections instead of silently returning an empty list.
                Err(AdbError::Io(err)) => return Err(AdbError::Io(err)),
                Err(_) => {}
            }
        }
        all.sort_by(|a, b| b.mtime.cmp(&a.mtime).then_with(|| a.name.cmp(&b.name)));
        Ok(all.into_iter().skip(offset).take(limit).collect())
    }

    /// Pushes a local file to `remote_dir` using binary `SEND` + `DATA` + `DONE`.
    /// Rejects local symlinks and sanitizes filename.
    pub fn push_file<F>(
        &mut self,
        local_path: &Path,
        remote_dir: &str,
        cancel: &AtomicBool,
        mut on_progress: F,
    ) -> Result<u64>
    where
        F: FnMut(u64, u64),
    {
        let meta = fs::symlink_metadata(local_path)?;
        if meta.file_type().is_symlink() {
            return Err(AdbError::Path(AdbPathError::SymlinkRejected));
        }
        if !meta.is_file() {
            return Err(AdbError::InvalidAdbPath {
                path: local_path.to_path_buf(),
                reason: "push source must be a regular file".into(),
            });
        }
        let raw_name = local_path
            .file_name()
            .and_then(|s| s.to_str())
            .ok_or(AdbError::Path(AdbPathError::Empty))?;
        let clean_name = sanitize_remote_filename(raw_name)?;
        let total_bytes = meta.len();

        let remote_spec = format!("{}/{},33188", remote_dir.trim_end_matches('/'), clean_name);
        write_sync_req(&mut self.stream, b"SEND", remote_spec.as_bytes())?;

        let mut file = File::open(local_path)?;
        let mut chunk = vec![0u8; MAX_SYNC_CHUNK_BYTES];
        let mut sent: u64 = 0;

        loop {
            if cancel.load(Ordering::Relaxed) {
                return Err(AdbError::TransferCancelled);
            }
            let n = file.read(&mut chunk)?;
            if n == 0 {
                break;
            }
            write_sync_req(&mut self.stream, b"DATA", &chunk[..n])?;
            sent += n as u64;
            on_progress(sent, total_bytes);
        }

        let mtime = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as u32)
            .unwrap_or(0);
        self.stream.write_all(b"DONE")?;
        self.stream.write_all(&mtime.to_le_bytes())?;
        self.stream.flush()?;

        read_sync_ok_or_fail(&mut self.stream)?;
        Ok(sent)
    }

    /// Pulls a remote regular file into `dest_dir` with full security & disk-space guards:
    /// - Rejects remote symlinks.
    /// - Requires `available_disk_bytes >= file_size + 200 MiB`.
    /// - Downloads into `<clean_name>.lintas.part`, removes `.lintas.part` on error/cancel.
    /// - Atomically renames into final path, auto-numbering `(1)`, `(2)` on name collision.
    pub fn pull_file<F>(
        &mut self,
        remote_path: &str,
        dest_dir: &Path,
        available_disk_bytes: u64,
        cancel: &AtomicBool,
        mut on_progress: F,
    ) -> Result<PathBuf>
    where
        F: FnMut(u64, u64),
    {
        let st = self.stat(remote_path)?;
        if st.is_symlink() {
            return Err(AdbError::Path(AdbPathError::SymlinkRejected));
        }
        if !st.is_regular_file() {
            return Err(AdbError::SyncProtocol(
                "remote path is not a regular file".into(),
            ));
        }

        let required_bytes = st.size.saturating_add(MIN_DISK_HEADROOM_BYTES);
        if available_disk_bytes < required_bytes {
            return Err(AdbError::InsufficientDiskSpace {
                required_bytes,
                available_bytes: available_disk_bytes,
            });
        }

        let max_allowed_bytes = available_disk_bytes.saturating_sub(MIN_DISK_HEADROOM_BYTES);
        let remote_name = remote_path
            .rsplit('/')
            .next()
            .filter(|s| !s.is_empty())
            .ok_or(AdbError::Path(AdbPathError::Empty))?;
        let base_dest = safe_destination_path(dest_dir, remote_name)?;
        let part_path = make_part_path(&base_dest);

        // Refuse pre-existing symlink at `.lintas.part`; remove regular stale `.part` before `create_new`.
        if let Ok(meta) = fs::symlink_metadata(&part_path) {
            if meta.file_type().is_symlink() {
                return Err(AdbError::Path(AdbPathError::SymlinkRejected));
            }
            fs::remove_file(&part_path)?;
        }

        write_sync_req(&mut self.stream, b"RECV", remote_path.as_bytes())?;

        let result = (|| -> Result<PathBuf> {
            let mut out = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&part_path)?;
            let mut received: u64 = 0;

            loop {
                if cancel.load(Ordering::Relaxed) {
                    return Err(AdbError::TransferCancelled);
                }
                let mut hdr = [0u8; 8];
                self.stream.read_exact(&mut hdr)?;
                let id = &hdr[0..4];
                let len = u32::from_le_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]) as usize;

                if id == b"DATA" {
                    if len > MAX_SYNC_CHUNK_BYTES * 2 {
                        return Err(AdbError::SyncProtocol(
                            "DATA chunk exceeds safety cap".into(),
                        ));
                    }
                    let next_total = received.saturating_add(len as u64);
                    // Enforce disk headroom continuously during streaming even if STAT lied.
                    if next_total > max_allowed_bytes {
                        return Err(AdbError::InsufficientDiskSpace {
                            required_bytes: next_total.saturating_add(MIN_DISK_HEADROOM_BYTES),
                            available_bytes: available_disk_bytes,
                        });
                    }
                    let mut buf = vec![0u8; len];
                    self.stream.read_exact(&mut buf)?;
                    out.write_all(&buf)?;
                    received = next_total;
                    on_progress(received, st.size);
                } else if id == b"DONE" {
                    break;
                } else if id == b"FAIL" {
                    let mut msg = vec![0u8; len.min(512)];
                    self.stream.read_exact(&mut msg)?;
                    return Err(AdbError::SyncProtocol(
                        String::from_utf8_lossy(&msg).into_owned(),
                    ));
                } else {
                    return Err(AdbError::SyncProtocol(format!(
                        "unexpected RECV frame: {:?}",
                        String::from_utf8_lossy(id)
                    )));
                }
            }

            out.sync_all()?;
            drop(out);

            let final_path = next_non_colliding_path(&base_dest);
            if let Ok(meta) = fs::symlink_metadata(&final_path) {
                if meta.file_type().is_symlink() {
                    return Err(AdbError::Path(AdbPathError::SymlinkRejected));
                }
            }
            fs::rename(&part_path, &final_path)?;
            Ok(final_path)
        })();

        if result.is_err() {
            let _ = fs::remove_file(&part_path);
        }
        result
    }
}

impl Drop for AdbSyncSession {
    fn drop(&mut self) {
        let _ = self.stream.write_all(b"QUIT\0\0\0\0");
    }
}

/// Validates an `.apk` path before invoking `adb install` (blocks symlinks & `-flag` argument injection).
pub fn validate_apk_install_path(apk_path: &Path) -> Result<PathBuf> {
    let raw_str = apk_path.to_string_lossy();
    if raw_str.starts_with('-') {
        return Err(AdbError::InvalidApkPath(
            "APK path must not start with '-' (argument injection rejected)".into(),
        ));
    }
    let sym_meta = fs::symlink_metadata(apk_path)?;
    if sym_meta.file_type().is_symlink() {
        return Err(AdbError::Path(AdbPathError::SymlinkRejected));
    }
    if !sym_meta.is_file() {
        return Err(AdbError::InvalidApkPath(
            "APK path must point to a regular file".into(),
        ));
    }
    let is_apk = apk_path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("apk"));
    if !is_apk {
        return Err(AdbError::InvalidApkPath(
            "file extension must be .apk".into(),
        ));
    }
    let canonical = fs::canonicalize(apk_path)?;
    Ok(canonical)
}

/// Installs an `.apk` using its canonical absolute path so filenames starting with `-` can never inject flags.
pub fn install_apk_safe(adb: &AdbClient, transport_serial: &str, apk_path: &Path) -> Result<()> {
    let canonical = validate_apk_install_path(apk_path)?;
    let out = Command::new(adb.adb_path())
        .arg("-s")
        .arg(transport_serial)
        .arg("install")
        .arg(&canonical)
        .output()?;

    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    if out.status.success() && stdout.contains("Success") {
        Ok(())
    } else {
        Err(AdbError::CommandFailed {
            args: vec!["install".into(), canonical.to_string_lossy().into_owned()],
            stderr: format!("{stdout} {stderr}").trim().to_string(),
        })
    }
}

fn send_adb_command(stream: &mut TcpStream, cmd: &str) -> Result<()> {
    let payload = format!("{:04x}{}", cmd.len(), cmd);
    stream.write_all(payload.as_bytes())?;
    stream.flush()?;

    let mut status = [0u8; 4];
    stream.read_exact(&mut status)?;
    if &status == b"OKAY" {
        return Ok(());
    }
    if &status == b"FAIL" {
        let mut len_hex = [0u8; 4];
        stream.read_exact(&mut len_hex)?;
        let len = usize::from_str_radix(&String::from_utf8_lossy(&len_hex), 16).unwrap_or(0);
        let mut msg = vec![0u8; len.min(512)];
        stream.read_exact(&mut msg)?;
        return Err(AdbError::SyncProtocol(
            String::from_utf8_lossy(&msg).into_owned(),
        ));
    }
    Err(AdbError::SyncProtocol(format!(
        "unexpected adb status: {:?}",
        String::from_utf8_lossy(&status)
    )))
}

fn write_sync_req(stream: &mut TcpStream, id: &[u8; 4], payload: &[u8]) -> Result<()> {
    stream.write_all(id)?;
    stream.write_all(&(payload.len() as u32).to_le_bytes())?;
    stream.write_all(payload)?;
    stream.flush()?;
    Ok(())
}

fn read_sync_ok_or_fail(stream: &mut TcpStream) -> Result<()> {
    let mut hdr = [0u8; 8];
    stream.read_exact(&mut hdr)?;
    let id = &hdr[0..4];
    let len = u32::from_le_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]) as usize;
    if id == b"OKAY" {
        return Ok(());
    }
    if id == b"FAIL" {
        let mut msg = vec![0u8; len.min(512)];
        stream.read_exact(&mut msg)?;
        return Err(AdbError::SyncProtocol(
            String::from_utf8_lossy(&msg).into_owned(),
        ));
    }
    Err(AdbError::SyncProtocol(format!(
        "unexpected sync reply: {:?}",
        String::from_utf8_lossy(id)
    )))
}

fn make_part_path(base_dest: &Path) -> PathBuf {
    let mut name = base_dest.file_name().unwrap_or_default().to_os_string();
    name.push(".lintas.part");
    base_dest.with_file_name(name)
}

/// Resolves auto-rename collision pattern: `photo.jpg` -> `photo (1).jpg`, `photo (2).jpg`.
pub fn next_non_colliding_path(base_dest: &Path) -> PathBuf {
    if !base_dest.exists() {
        return base_dest.to_path_buf();
    }
    let stem = base_dest
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("file");
    let ext = base_dest.extension().and_then(|e| e.to_str());
    let parent = base_dest.parent().unwrap_or_else(|| Path::new("."));

    for idx in 1..=9999u32 {
        let candidate_name = match ext {
            Some(e) => format!("{stem} ({idx}).{e}"),
            None => format!("{stem} ({idx})"),
        };
        let candidate = parent.join(candidate_name);
        if !candidate.exists() {
            return candidate;
        }
    }
    base_dest.to_path_buf()
}
