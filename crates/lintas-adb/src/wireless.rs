use crate::client::AdbClient;
use crate::error::{AdbError, Result};
use lintas_core::PairingCode;
use std::io::Write;
use std::net::IpAddr;
use std::path::Path;
use std::process::{Command, Stdio};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MdnsEndpoint {
    pub service_name: String,
    pub service_type: String,
    pub host: String,
    pub port: u16,
}

/// Validates a wireless `host:port` pair against CLI argument injection or malformed ports.
pub fn validate_wireless_endpoint(host: &str, port: u16) -> Result<String> {
    let trimmed = host.trim();
    if trimmed.is_empty() || port == 0 {
        return Err(AdbError::InvalidWirelessEndpoint(
            "host must be non-empty and port must be > 0".into(),
        ));
    }
    if trimmed.starts_with('-') || trimmed.chars().any(|c| c.is_whitespace() || c == '\0') {
        return Err(AdbError::InvalidWirelessEndpoint(
            "host contains forbidden characters".into(),
        ));
    }
    let valid_host = trimmed.parse::<IpAddr>().is_ok()
        || trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-'));
    if !valid_host {
        return Err(AdbError::InvalidWirelessEndpoint(format!(
            "unsupported host format: {trimmed}"
        )));
    }
    if trimmed.contains(':') {
        Ok(format!("[{trimmed}]:{port}"))
    } else {
        Ok(format!("{trimmed}:{port}"))
    }
}

/// Pairs an Android 11+ device over Wireless Debugging TLS by piping the pairing code via `stdin`.
/// Security Gate #3: Pairing code NEVER appears in process CLI arguments (`ps aux` / WMI).
pub fn pair_wireless_tls(
    adb: &AdbClient,
    host: &str,
    port: u16,
    pairing_code: &PairingCode,
) -> Result<()> {
    let endpoint = validate_wireless_endpoint(host, port)?;
    let code = pairing_code.expose().trim();
    if code.is_empty() || code.len() > 32 || !code.chars().all(|c| c.is_ascii_digit()) {
        return Err(AdbError::PairingFailed(
            "pairing code must contain digits only".into(),
        ));
    }

    let mut child = Command::new(adb.adb_path())
        .args(["pair", &endpoint])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;

    if let Some(mut stdin) = child.stdin.take() {
        writeln!(stdin, "{code}")?;
        stdin.flush()?;
    }

    let output = child.wait_with_output()?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    if output.status.success() && stdout.to_ascii_lowercase().contains("successfully paired") {
        Ok(())
    } else {
        let reason = if stderr.trim().is_empty() {
            stdout.trim().to_string()
        } else {
            stderr.trim().to_string()
        };
        Err(AdbError::PairingFailed(reason))
    }
}

/// Connects to a Wireless Debugging endpoint and enforces 2-layer identity verification
/// against `expected_canonical_serial` (disconnecting immediately on mismatch).
pub fn connect_wireless_verified(
    adb: &AdbClient,
    host: &str,
    port: u16,
    expected_canonical_serial: Option<&str>,
) -> Result<String> {
    let endpoint = validate_wireless_endpoint(host, port)?;
    let out = Command::new(adb.adb_path())
        .args(["connect", &endpoint])
        .output()?;
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    if !out.status.success()
        || (!stdout.contains("connected to") && !stdout.contains("already connected"))
    {
        return Err(AdbError::CommandFailed {
            args: vec!["connect".into(), endpoint],
            stderr: format!("{stdout} {stderr}").trim().to_string(),
        });
    }

    let actual_serial = match adb.resolve_canonical_serial(&endpoint) {
        Ok(s) => s,
        Err(err) => {
            let _ = disconnect_wireless(adb, host, port);
            return Err(err);
        }
    };

    if let Some(expected) = expected_canonical_serial {
        if actual_serial != expected {
            let _ = disconnect_wireless(adb, host, port);
            return Err(AdbError::SerialMismatch {
                expected: expected.to_string(),
                actual: actual_serial,
            });
        }
    }

    Ok(actual_serial)
}

pub fn disconnect_wireless(adb: &AdbClient, host: &str, port: u16) -> Result<()> {
    let endpoint = validate_wireless_endpoint(host, port)?;
    let _ = Command::new(adb.adb_path())
        .args(["disconnect", &endpoint])
        .output()?;
    Ok(())
}

/// Parses `adb mdns services` stdout into structured Wireless Debugging endpoints.
pub fn parse_mdns_services_output(stdout: &str) -> Vec<MdnsEndpoint> {
    let mut endpoints = Vec::new();
    for line in stdout.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with("List of discovered") {
            continue;
        }
        let cols: Vec<&str> = trimmed.split_whitespace().collect();
        if cols.len() < 3 {
            continue;
        }
        let service_name = cols[0].to_string();
        let service_type = cols[1].to_string();
        let addr_col = cols[2];
        if let Some((host, port_str)) = split_host_port(addr_col) {
            if let Ok(port) = port_str.parse::<u16>() {
                if port > 0 {
                    endpoints.push(MdnsEndpoint {
                        service_name,
                        service_type,
                        host: host.to_string(),
                        port,
                    });
                }
            }
        }
    }
    endpoints
}

fn split_host_port(addr: &str) -> Option<(&str, &str)> {
    if let Some(rest) = addr.strip_prefix('[') {
        let (host, after) = rest.split_once("]:")?;
        return Some((host, after));
    }
    addr.rsplit_once(':')
}

/// Audits `~/.android/adbkey` file permissions on Unix (must not be group/world readable).
pub fn audit_adbkey_permissions(adbkey_path: &Path) -> Result<()> {
    if !adbkey_path.exists() {
        return Ok(());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(adbkey_path)?.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            return Err(AdbError::InsecureAdbKeyPermissions {
                path: adbkey_path.to_path_buf(),
                mode,
            });
        }
    }
    Ok(())
}
