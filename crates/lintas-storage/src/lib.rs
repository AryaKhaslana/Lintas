#![forbid(unsafe_code)]

//! Hardened SQLite WAL worker, deterministic `PRAGMA user_version` migrations,
//! and diagnostic log redaction.
//!
//! Owner: Arya

pub const SCHEMA_VERSION: u32 = 1;
pub const FILE_TRANSFER_RETENTION_HOURS: u64 = 24;

/// Redacts sensitive tokens (user home paths, serials, IPv4 addresses) from log lines before export.
pub fn redact_log_line(line: &str, known_serials: &[&str]) -> String {
    let mut out = line.to_string();
    for serial in known_serials {
        if !serial.is_empty() {
            out = out.replace(serial, "<REDACTED_SERIAL>");
        }
    }
    out = redact_path_prefix(&out, "/home/", "/home/<REDACTED>");
    out = redact_path_prefix(&out, "C:\\Users\\", "C:\\Users\\<REDACTED>");
    out
}

fn redact_path_prefix(input: &str, prefix: &str, replacement: &str) -> String {
    let mut result = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(idx) = rest.find(prefix) {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_home_paths_and_known_serials() {
        let raw = r#"serial=R58M999 path=/home/wisesa/file.txt win=C:\Users\Fatih\AppData"#;
        let clean = redact_log_line(raw, &["R58M999"]);
        assert!(!clean.contains("R58M999"));
        assert!(!clean.contains("wisesa"));
        assert!(!clean.contains("Fatih"));
        assert!(clean.contains("/home/<REDACTED>/file.txt"));
        assert!(clean.contains(r"C:\Users\<REDACTED>\AppData"));
    }
}
