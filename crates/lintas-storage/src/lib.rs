#![forbid(unsafe_code)]

//! Hardened SQLite WAL worker, deterministic `PRAGMA user_version` migrations,
//! and diagnostic log redaction.
//!
//! Owner: Arya

pub mod db;

pub use db::{
    now_epoch_secs, AppSettings, FileTransferRecord, StorageError, StorageWorker, StoredDevice,
    WirelessEndpointRecord, FILE_TRANSFER_RETENTION_SECS, SCHEMA_VERSION,
};

pub const FILE_TRANSFER_RETENTION_HOURS: u64 = 24;

/// Redacts sensitive tokens (serials, custom device names, IPv4 addresses, mDNS names,
/// and user home paths) from diagnostic log lines before export preview.
pub fn redact_log_line(line: &str, known_serials: &[&str]) -> String {
    redact_log_line_with_names(line, known_serials, &[])
}

pub fn redact_log_line_with_names(
    line: &str,
    known_serials: &[&str],
    custom_device_names: &[&str],
) -> String {
    let mut out = line.to_string();
    for serial in known_serials {
        if !serial.is_empty() {
            out = out.replace(serial, "<REDACTED_SERIAL>");
        }
    }
    for name in custom_device_names {
        if !name.is_empty() {
            out = out.replace(name, "<REDACTED_DEVICE>");
        }
    }
    out = redact_path_prefix_case_insensitive(&out, "/home/", "/home/<REDACTED>");
    out = redact_path_prefix_case_insensitive(&out, "C:\\Users\\", "C:\\Users\\<REDACTED>");
    out = redact_path_prefix_case_insensitive(&out, "C:/Users/", "C:/Users/<REDACTED>");
    out = redact_ipv4_addresses(&out);
    out = redact_mdns_tokens(&out);
    out
}

fn redact_path_prefix_case_insensitive(input: &str, prefix: &str, replacement: &str) -> String {
    let prefix_lower = prefix.to_ascii_lowercase();
    let mut result = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(idx) = rest.to_ascii_lowercase().find(&prefix_lower) {
        result.push_str(&rest[..idx]);
        result.push_str(replacement);
        let after_prefix = &rest[idx + prefix.len()..];
        let user_len = after_prefix
            .find(['/', '\\', ' ', '"', '\'', '\n', '\r'])
            .unwrap_or(after_prefix.len());
        rest = &after_prefix[user_len..];
    }
    result.push_str(rest);
    result
}

fn redact_ipv4_addresses(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i].is_ascii_digit() {
            let start = i;
            while i < bytes.len() && (bytes[i].is_ascii_digit() || bytes[i] == b'.') {
                i += 1;
            }
            let candidate = &input[start..i];
            if is_ipv4(candidate) {
                out.push_str("<REDACTED_IP>");
            } else {
                out.push_str(candidate);
            }
        } else {
            let ch = input[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

fn is_ipv4(token: &str) -> bool {
    let mut count = 0;
    for part in token.split('.') {
        if part.is_empty() || part.len() > 3 || part.parse::<u8>().is_err() {
            return false;
        }
        count += 1;
    }
    count == 4
}

fn redact_mdns_tokens(input: &str) -> String {
    input
        .split(' ')
        .map(|tok| {
            if tok.contains("._adb-tls-") || (tok.contains("adb-") && tok.contains("._tcp")) {
                "<REDACTED_MDNS>"
            } else {
                tok
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn redacts_home_paths_serials_ips_mdns_and_device_names() {
        let raw = r#"serial=R58M999 name=HP-Pribadi ip=192.168.1.44:37891 mdns=adb-R58M-xyz._adb-tls-connect._tcp mdns2=adb-123._tcp path=/home/wisesa/file.txt win=C:\Users\Fatih\AppData win2=c:\users\Raka\Doc win3=C:/Users/Nadia/Log"#;
        let clean = redact_log_line_with_names(raw, &["R58M999"], &["HP-Pribadi"]);
        assert!(!clean.contains("R58M999"));
        assert!(!clean.contains("HP-Pribadi"));
        assert!(!clean.contains("192.168.1.44"));
        assert!(!clean.contains("adb-R58M-xyz"));
        assert!(!clean.contains("adb-123"));
        assert!(!clean.contains("wisesa"));
        assert!(!clean.contains("Fatih"));
        assert!(!clean.contains("Raka"));
        assert!(!clean.contains("Nadia"));
        assert!(clean.contains("<REDACTED_IP>:37891"));
        assert!(clean.contains("/home/<REDACTED>/file.txt"));
        assert!(clean.contains(r"C:\Users\<REDACTED>\AppData"));
        assert!(clean.contains(r"C:\Users\<REDACTED>\Doc"));
        assert!(clean.contains("C:/Users/<REDACTED>/Log"));
    }

    #[test]
    fn sqlite_wal_worker_migrations_cascade_and_exit_cleanup() {
        let dir = std::env::temp_dir().join(format!("lintas-db-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let db_path = dir.join("lintas.db");

        let worker = StorageWorker::open(db_path.clone()).unwrap();
        let mut settings = worker.get_settings().unwrap();
        assert_eq!(settings.locale, "id");
        settings.locale = "en".into();
        worker.save_settings(settings.clone()).unwrap();
        assert_eq!(worker.get_settings().unwrap().locale, "en");

        worker
            .upsert_device(StoredDevice {
                id: "dev-uuid-1".into(),
                serial_number: "R58M1234ABC".into(),
                display_name: "Samsung A52s".into(),
                manufacturer: "Samsung".into(),
                model: "SM-A528B".into(),
                android_version: "14".into(),
                api_level: 34,
                is_officially_supported: true,
                last_transport: "usb".into(),
            })
            .unwrap();
        assert_eq!(worker.list_devices().unwrap().len(), 1);

        worker
            .upsert_endpoint(WirelessEndpointRecord {
                device_id: "dev-uuid-1".into(),
                mdns_service_name: Some("adb-test".into()),
                last_ip: "192.168.1.50".into(),
                last_port: 41234,
                is_tls_paired: true,
            })
            .unwrap();
        assert_eq!(worker.list_endpoints("dev-uuid-1").unwrap().len(), 1);

        let now = now_epoch_secs();
        worker
            .record_transfer(FileTransferRecord {
                id: "tr-old".into(),
                device_id: "dev-uuid-1".into(),
                direction: "pull".into(),
                status: "completed".into(),
                total_bytes: 1024,
                created_at: now - (FILE_TRANSFER_RETENTION_SECS + 100),
            })
            .unwrap();
        worker
            .record_transfer(FileTransferRecord {
                id: "tr-new".into(),
                device_id: "dev-uuid-1".into(),
                direction: "push".into(),
                status: "completed".into(),
                total_bytes: 2048,
                created_at: now,
            })
            .unwrap();

        let purged = worker
            .purge_stale_transfers(now - FILE_TRANSFER_RETENTION_SECS)
            .unwrap();
        assert_eq!(purged, 1);
        assert_eq!(worker.count_transfers().unwrap(), 1);

        // Cascade delete via forget_device removes endpoints + transfers too.
        assert_eq!(worker.forget_device("dev-uuid-1").unwrap(), 1);
        assert!(worker.list_endpoints("dev-uuid-1").unwrap().is_empty());
        assert_eq!(worker.count_transfers().unwrap(), 0);

        worker.shutdown().unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&db_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        let _ = fs::remove_dir_all(&dir);
    }
}
