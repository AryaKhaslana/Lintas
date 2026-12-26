use crate::error::{AdbError, Result};
use lintas_core::{
    validate_canonical_serial, DeviceId, DeviceSummary, SessionState, TransportKind,
};
use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};

pub const MIN_PLATFORM_TOOLS_MAJOR: u32 = 31;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdbVersion {
    pub major: u32,
    pub minor: u32,
    pub patch: u32,
    pub raw: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdbDeviceStatus {
    Device,
    Unauthorized,
    Offline,
    NoPermissions,
    Other(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdbDeviceRaw {
    pub transport_serial: String,
    pub status: AdbDeviceStatus,
    pub model: Option<String>,
    pub device: Option<String>,
    pub transport_id: Option<String>,
    pub transport_kind: TransportKind,
}

/// Validates that `adb` path is absolute, points to a regular file, and is not world-writable on Unix.
pub fn validate_adb_binary_path(path: &Path) -> Result<PathBuf> {
    if !path.is_absolute() {
        return Err(AdbError::InvalidAdbPath {
            path: path.to_path_buf(),
            reason: "must be an absolute path".into(),
        });
    }
    let meta = fs::metadata(path).map_err(|err| AdbError::InvalidAdbPath {
        path: path.to_path_buf(),
        reason: format!("cannot stat binary: {err}"),
    })?;
    if !meta.is_file() {
        return Err(AdbError::InvalidAdbPath {
            path: path.to_path_buf(),
            reason: "target is not a regular file".into(),
        });
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if meta.permissions().mode() & 0o002 != 0 {
            return Err(AdbError::InvalidAdbPath {
                path: path.to_path_buf(),
                reason: "world-writable adb binary rejected".into(),
            });
        }
    }

    Ok(path.to_path_buf())
}

/// Parses `adb version` output (e.g. `Version 35.0.2-12147458` or `Android Debug Bridge version 1.0.41`).
pub fn parse_adb_version(stdout: &str) -> Result<AdbVersion> {
    for line in stdout.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("Version ") {
            let core = rest.split('-').next().unwrap_or(rest).trim();
            let parts: Vec<u32> = core.split('.').filter_map(|p| p.parse().ok()).collect();
            if let Some(&major) = parts.first() {
                let minor = parts.get(1).copied().unwrap_or(0);
                let patch = parts.get(2).copied().unwrap_or(0);
                return Ok(AdbVersion {
                    major,
                    minor,
                    patch,
                    raw: rest.to_string(),
                });
            }
        }
    }
    Err(AdbError::UnsupportedVersion {
        found: stdout.lines().next().unwrap_or("unknown").to_string(),
        minimum_major: MIN_PLATFORM_TOOLS_MAJOR,
    })
}

/// Parses `adb devices -l` stdout into structured entries, flagging Linux `udev` permission issues.
pub fn parse_adb_devices_output(stdout: &str) -> Vec<AdbDeviceRaw> {
    let mut devices = Vec::new();
    for line in stdout.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with("List of devices") || trimmed.starts_with('*')
        {
            continue;
        }
        let mut tokens = trimmed.split_whitespace();
        let Some(serial) = tokens.next() else {
            continue;
        };
        let Some(second) = tokens.next() else {
            continue;
        };

        let (status, rest_tokens): (AdbDeviceStatus, Vec<&str>) =
            if second == "no" && tokens.clone().next() == Some("permissions") {
                tokens.next();
                (AdbDeviceStatus::NoPermissions, tokens.collect())
            } else {
                let st = match second {
                    "device" => AdbDeviceStatus::Device,
                    "unauthorized" => AdbDeviceStatus::Unauthorized,
                    "offline" => AdbDeviceStatus::Offline,
                    other => AdbDeviceStatus::Other(other.to_string()),
                };
                (st, tokens.collect())
            };

        let mut model = None;
        let mut device = None;
        let mut transport_id = None;
        for tok in rest_tokens {
            if let Some(v) = tok.strip_prefix("model:") {
                model = Some(v.to_string());
            } else if let Some(v) = tok.strip_prefix("device:") {
                device = Some(v.to_string());
            } else if let Some(v) = tok.strip_prefix("transport_id:") {
                transport_id = Some(v.to_string());
            }
        }

        let transport_kind = infer_transport_kind(serial);
        devices.push(AdbDeviceRaw {
            transport_serial: serial.to_string(),
            status,
            model,
            device,
            transport_id,
            transport_kind,
        });
    }
    devices
}

pub fn infer_transport_kind(transport_serial: &str) -> TransportKind {
    if transport_serial.contains(':') || transport_serial.contains("._adb-tls-connect.") {
        TransportKind::WirelessTls
    } else {
        TransportKind::Usb
    }
}

/// Locates `adb` (or `adb.exe` on Windows) in `PATH`.
pub fn find_system_adb_in_path() -> Option<PathBuf> {
    let exe_name = if cfg!(windows) { "adb.exe" } else { "adb" };
    let path_var = env::var_os("PATH")?;
    for dir in env::split_paths(&path_var) {
        let candidate = dir.join(exe_name);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

#[derive(Debug, Clone)]
pub struct AdbClient {
    adb_path: PathBuf,
    version: AdbVersion,
}

impl AdbClient {
    /// Detects and validates system `adb` from `PATH` (preferred on Linux/NixOS & Windows).
    pub fn detect_system() -> Result<Self> {
        let found = find_system_adb_in_path().ok_or(AdbError::NotFound)?;
        Self::from_path(found)
    }

    /// Validates an explicit `adb` binary path and checks `Platform-Tools >= 31`.
    pub fn from_path(path: PathBuf) -> Result<Self> {
        let valid_path = validate_adb_binary_path(&path)?;
        let out = Command::new(&valid_path).arg("version").output()?;
        if !out.status.success() {
            return Err(AdbError::CommandFailed {
                args: vec!["version".into()],
                stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
            });
        }
        let stdout = String::from_utf8_lossy(&out.stdout);
        let version = parse_adb_version(&stdout)?;
        if version.major < MIN_PLATFORM_TOOLS_MAJOR {
            return Err(AdbError::UnsupportedVersion {
                found: version.raw,
                minimum_major: MIN_PLATFORM_TOOLS_MAJOR,
            });
        }
        Ok(Self {
            adb_path: valid_path,
            version,
        })
    }

    pub fn adb_path(&self) -> &Path {
        &self.adb_path
    }

    pub fn version(&self) -> &AdbVersion {
        &self.version
    }

    pub fn list_devices_raw(&self) -> Result<Vec<AdbDeviceRaw>> {
        let stdout = self.run_capture(&["devices", "-l"])?;
        Ok(parse_adb_devices_output(&stdout))
    }

    /// Lists connected devices deduplicated by canonical serial, prioritizing USB over Wi-Fi TLS.
    pub fn list_canonical_devices(&self) -> Result<Vec<DeviceSummary>> {
        let raw_devices = self.list_devices_raw()?;
        let mut by_canonical: BTreeMap<String, DeviceSummary> = BTreeMap::new();

        for raw in raw_devices {
            match raw.status {
                AdbDeviceStatus::NoPermissions => {
                    return Err(AdbError::UdevPermissionDenied {
                        transport_serial: raw.transport_serial,
                    });
                }
                AdbDeviceStatus::Device => {}
                _ => continue,
            }

            let serial = self.resolve_canonical_serial(&raw.transport_serial)?;
            let manufacturer = self
                .get_prop(&raw.transport_serial, "ro.product.manufacturer")
                .unwrap_or_default();
            let model = self
                .get_prop(&raw.transport_serial, "ro.product.model")
                .ok()
                .filter(|s| !s.is_empty())
                .or(raw.model.clone())
                .unwrap_or_else(|| "Android Device".into());
            let android_version = self
                .get_prop(&raw.transport_serial, "ro.build.version.release")
                .unwrap_or_else(|_| "unknown".into());
            let api_level: u32 = self
                .get_prop(&raw.transport_serial, "ro.build.version.sdk")
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(0);

            let display_name = if manufacturer.is_empty()
                || model
                    .to_ascii_lowercase()
                    .starts_with(&manufacturer.to_ascii_lowercase())
            {
                model.clone()
            } else {
                format!("{manufacturer} {model}")
            };

            let summary = DeviceSummary {
                id: DeviceId(serial.clone()),
                display_name,
                manufacturer,
                model,
                android_version,
                api_level,
                is_officially_supported: api_level >= 30,
                active_transport: Some(raw.transport_kind),
                state: SessionState::Disconnected,
            };

            // USB transport always wins during deduplication of the same physical phone.
            match by_canonical.get(&serial) {
                Some(existing) if existing.active_transport == Some(TransportKind::Usb) => {}
                _ => {
                    by_canonical.insert(serial, summary);
                }
            }
        }

        Ok(by_canonical.into_values().collect())
    }

    pub fn resolve_canonical_serial(&self, transport_serial: &str) -> Result<String> {
        for prop in ["ro.serialno", "ro.boot.serialno"] {
            if let Ok(val) = self.get_prop(transport_serial, prop) {
                if let Ok(valid) = validate_canonical_serial(&val) {
                    return Ok(valid);
                }
            }
        }
        validate_canonical_serial(transport_serial)
            .map_err(|err| AdbError::InvalidSerial(err.to_string()))
    }

    pub fn get_prop(&self, transport_serial: &str, prop_name: &str) -> Result<String> {
        let out = self.run_capture(&["-s", transport_serial, "shell", "getprop", prop_name])?;
        Ok(out.trim().to_string())
    }

    /// Pushes a verified local artifact (such as `scrcpy-server.jar`) to an explicit remote path.
    pub fn push_file(
        &self,
        transport_serial: &str,
        local_path: &Path,
        remote_path: &str,
    ) -> Result<()> {
        if !local_path.is_absolute() || !local_path.is_file() {
            return Err(AdbError::InvalidAdbPath {
                path: local_path.to_path_buf(),
                reason: "push source must be an existing absolute file".into(),
            });
        }
        let local_str = local_path.to_string_lossy();
        let _ = self.run_capture(&["-s", transport_serial, "push", &local_str, remote_path])?;
        Ok(())
    }

    /// Creates a loopback-only OS-assigned TCP forward (`tcp:0 -> localabstract:...`).
    /// Call `ForwardGuard::remove_now` immediately after connecting sockets to minimize exposure.
    pub fn forward_abstract(
        &self,
        transport_serial: &str,
        abstract_socket: &str,
    ) -> Result<ForwardGuard> {
        let stdout =
            self.run_capture(&["-s", transport_serial, "forward", "tcp:0", abstract_socket])?;
        let local_port: u16 = stdout.trim().parse().map_err(|_| AdbError::CommandFailed {
            args: vec!["forward".into(), "tcp:0".into(), abstract_socket.into()],
            stderr: format!("unexpected port output: {}", stdout.trim()),
        })?;

        Ok(ForwardGuard {
            adb_path: self.adb_path.clone(),
            transport_serial: transport_serial.to_string(),
            local_port,
            removed: false,
        })
    }

    /// Spawns `adb -s <serial> shell <argv...>` with piped stdout/stderr (used for `app_process`).
    pub fn spawn_shell_argv(&self, transport_serial: &str, argv: &[String]) -> Result<Child> {
        let mut cmd = Command::new(&self.adb_path);
        cmd.arg("-s").arg(transport_serial).arg("shell");
        for arg in argv {
            cmd.arg(arg);
        }
        cmd.stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        Ok(cmd.spawn()?)
    }

    fn run_capture(&self, args: &[&str]) -> Result<String> {
        // Security invariant: Lintas must NEVER invoke `adb kill-server`.
        debug_assert!(!args.contains(&"kill-server"));
        let out = Command::new(&self.adb_path).args(args).output()?;
        if !out.status.success() {
            return Err(AdbError::CommandFailed {
                args: args.iter().map(|s| (*s).to_string()).collect(),
                stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
            });
        }
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    }
}

/// RAII guard for an `adb forward tcp:<port>` rule; guarantees cleanup immediately or on drop.
#[derive(Debug)]
pub struct ForwardGuard {
    adb_path: PathBuf,
    transport_serial: String,
    local_port: u16,
    removed: bool,
}

impl ForwardGuard {
    pub fn local_port(&self) -> u16 {
        self.local_port
    }

    pub fn is_removed(&self) -> bool {
        self.removed
    }

    /// Immediately removes `adb forward tcp:<port>` once scrcpy sockets are connected.
    pub fn remove_now(&mut self) -> Result<()> {
        if self.removed {
            return Ok(());
        }
        let spec = format!("tcp:{}", self.local_port);
        let out = Command::new(&self.adb_path)
            .args(["-s", &self.transport_serial, "forward", "--remove", &spec])
            .output()?;
        self.removed = true;
        if !out.status.success() {
            return Err(AdbError::CommandFailed {
                args: vec!["forward".into(), "--remove".into(), spec],
                stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
            });
        }
        Ok(())
    }
}

impl Drop for ForwardGuard {
    fn drop(&mut self) {
        if !self.removed {
            let _ = self.remove_now();
        }
    }
}
