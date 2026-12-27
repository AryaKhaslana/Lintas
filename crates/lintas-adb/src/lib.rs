#![forbid(unsafe_code)]

//! ADB transport, pinned SHA-256 verification, system `adb` discovery (Linux/NixOS & Windows),
//! loopback-only `adb forward` lifecycle, and safe path sanitization.
//!
//! Owner: Arya

pub mod client;
pub mod error;
pub mod hash;
pub mod installer;
pub mod path;
pub mod sync;
pub mod wireless;

pub use client::{
    find_system_adb_in_path, infer_transport_kind, parse_adb_devices_output, parse_adb_version,
    validate_adb_binary_path, AdbClient, AdbDeviceRaw, AdbDeviceStatus, AdbVersion, ForwardGuard,
    MIN_PLATFORM_TOOLS_MAJOR,
};
pub use error::{AdbError, AdbPathError, Result};
pub use hash::{sha256_hex_bytes, sha256_hex_file, verify_file_sha256};
pub use installer::{
    validate_archive_entry_path, verify_pinned_archive, PINNED_PLATFORM_TOOLS_VERSION,
    PINNED_WINDOWS_PLATFORM_TOOLS_URL,
};
pub use path::{safe_destination_path, sanitize_remote_filename};
pub use sync::{
    install_apk_safe, next_non_colliding_path, validate_apk_install_path, AdbSyncSession,
    RemoteFileEntry, RemoteStat, DEFAULT_ADB_DAEMON_PORT, DEFAULT_PULL_FOLDERS,
    DEFAULT_RECENT_FILES_LIMIT, MAX_SYNC_CHUNK_BYTES,
};
pub use wireless::{
    audit_adbkey_permissions, connect_wireless_verified, disconnect_wireless, pair_wireless_tls,
    parse_mdns_services_output, validate_wireless_endpoint, MdnsEndpoint,
};

#[cfg(test)]
mod tests {
    use super::*;
    use lintas_core::TransportKind;
    use std::fs;
    use std::path::Path;

    #[test]
    fn sanitizes_windows_reserved_and_illegal_names() {
        assert_eq!(sanitize_remote_filename("CON.txt").unwrap(), "_CON.txt");
        assert_eq!(
            sanitize_remote_filename("CON.tar.gz").unwrap(),
            "_CON.tar.gz"
        );
        assert_eq!(sanitize_remote_filename("nul").unwrap(), "_nul");
        assert_eq!(
            sanitize_remote_filename("foto:1?\t\n.jpg. ").unwrap(),
            "foto_1___.jpg"
        );
        assert_eq!(
            sanitize_remote_filename(".."),
            Err(AdbPathError::PathTraversal)
        );
        assert_eq!(
            sanitize_remote_filename("dir/nested.txt"),
            Err(AdbPathError::PathTraversal)
        );
        assert_eq!(
            sanitize_remote_filename("bad\0name.txt"),
            Err(AdbPathError::ContainsNullByte)
        );
        assert_eq!(
            sanitize_remote_filename("/etc/passwd"),
            Err(AdbPathError::AbsolutePathRejected)
        );
    }

    #[test]
    fn parses_platform_tools_version_output() {
        let sample = "\
Android Debug Bridge version 1.0.41
Version 35.0.2-12147458
Installed as /usr/bin/adb
";
        let v = parse_adb_version(sample).unwrap();
        assert_eq!(v.major, 35);
        assert_eq!(v.minor, 0);
        assert_eq!(v.patch, 2);
        assert!(v.major >= MIN_PLATFORM_TOOLS_MAJOR);
    }

    #[test]
    fn parses_adb_devices_and_detects_linux_udev_permission_error() {
        let sample = "\
* daemon not running; starting now at tcp:5037
* daemon started successfully
List of devices attached
R58M1234ABC            device usb:1-2 product:a52sxq model:SM_A528B device:a52sxq transport_id:1
192.168.1.44:37891     device product:umi model:Mi_10 device:umi transport_id:2
????????????           no permissions (user in plugdev group; are your udev rules wrong?) usb:1-3 transport_id:3
";
        let devs = parse_adb_devices_output(sample);
        assert_eq!(devs.len(), 3);
        assert_eq!(devs[0].status, AdbDeviceStatus::Device);
        assert_eq!(devs[0].transport_kind, TransportKind::Usb);
        assert_eq!(devs[0].model.as_deref(), Some("SM_A528B"));
        assert_eq!(devs[1].transport_kind, TransportKind::WirelessTls);
        assert_eq!(devs[2].status, AdbDeviceStatus::NoPermissions);
    }

    #[test]
    fn verifies_sha256_and_rejects_tampered_file() {
        let tmp =
            std::env::temp_dir().join(format!("lintas-sha256-test-{}.bin", std::process::id()));
        fs::write(&tmp, b"lintas-scrcpy-jar-test").unwrap();
        let digest = sha256_hex_bytes(b"lintas-scrcpy-jar-test");
        assert_eq!(verify_file_sha256(&tmp, &digest).unwrap(), digest);
        assert!(matches!(
            verify_file_sha256(
                &tmp,
                "0000000000000000000000000000000000000000000000000000000000000000"
            ),
            Err(AdbError::DigestMismatch { .. })
        ));
        let _ = fs::remove_file(&tmp);
    }

    #[test]
    fn rejects_relative_adb_binary_path() {
        assert!(matches!(
            validate_adb_binary_path(Path::new("relative/adb")),
            Err(AdbError::InvalidAdbPath { .. })
        ));
    }

    #[test]
    fn validates_wireless_endpoints_and_parses_mdns_services() {
        assert_eq!(
            validate_wireless_endpoint("192.168.1.50", 37891).unwrap(),
            "192.168.1.50:37891"
        );
        assert!(validate_wireless_endpoint("-bad-flag", 37891).is_err());
        assert!(validate_wireless_endpoint("192.168.1.50", 0).is_err());

        let mdns = "\
List of discovered mdns services
adb-R58M1234-xyz\t_adb-tls-connect._tcp\t192.168.1.50:41234
adb-R58M1234-pair\t_adb-tls-pairing._tcp\t192.168.1.50:39811
";
        let eps = parse_mdns_services_output(mdns);
        assert_eq!(eps.len(), 2);
        assert_eq!(eps[0].host, "192.168.1.50");
        assert_eq!(eps[0].port, 41234);
        assert_eq!(eps[1].service_type, "_adb-tls-pairing._tcp");
    }

    #[cfg(unix)]
    #[test]
    fn audits_adbkey_unix_permissions() {
        use std::os::unix::fs::PermissionsExt;
        let p = std::env::temp_dir().join(format!("lintas-adbkey-test-{}", std::process::id()));
        fs::write(&p, b"fake-key").unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(matches!(
            audit_adbkey_permissions(&p),
            Err(AdbError::InsecureAdbKeyPermissions { .. })
        ));
        fs::set_permissions(&p, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(audit_adbkey_permissions(&p).is_ok());
        let _ = fs::remove_file(&p);
    }
}
