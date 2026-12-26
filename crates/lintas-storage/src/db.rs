use rusqlite::{params, Connection};
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Sender};
use std::thread::{self, JoinHandle};
use std::time::{SystemTime, UNIX_EPOCH};

pub const SCHEMA_VERSION: u32 = 1;
pub const FILE_TRANSFER_RETENTION_SECS: i64 = 24 * 60 * 60;

#[derive(Debug)]
pub enum StorageError {
    Io(std::io::Error),
    Sql(rusqlite::Error),
    WorkerClosed,
}

impl fmt::Display for StorageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "storage I/O error: {e}"),
            Self::Sql(e) => write!(f, "SQLite error: {e}"),
            Self::WorkerClosed => f.write_str("storage worker thread closed"),
        }
    }
}

impl std::error::Error for StorageError {}

impl From<std::io::Error> for StorageError {
    fn from(v: std::io::Error) -> Self {
        Self::Io(v)
    }
}

impl From<rusqlite::Error> for StorageError {
    fn from(v: rusqlite::Error) -> Self {
        Self::Sql(v)
    }
}

pub type Result<T> = std::result::Result<T, StorageError>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppSettings {
    pub locale: String,
    pub adb_path: Option<String>,
    pub default_quality_preset: String,
    pub clipboard_disclosure_shown: bool,
    pub check_updates_enabled: bool,
    pub minimize_to_tray_on_close: bool,
    pub default_download_dir: Option<String>,
}

impl Default for AppSettings {
    fn default() -> Self {
        Self {
            locale: "id".into(),
            adb_path: None,
            default_quality_preset: "balanced".into(),
            clipboard_disclosure_shown: false,
            check_updates_enabled: false,
            minimize_to_tray_on_close: true,
            default_download_dir: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredDevice {
    pub id: String,
    pub serial_number: String,
    pub display_name: String,
    pub manufacturer: String,
    pub model: String,
    pub android_version: String,
    pub api_level: u32,
    pub is_officially_supported: bool,
    pub last_transport: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WirelessEndpointRecord {
    pub device_id: String,
    pub mdns_service_name: Option<String>,
    pub last_ip: String,
    pub last_port: u16,
    pub is_tls_paired: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileTransferRecord {
    pub id: String,
    pub device_id: String,
    pub direction: String,
    pub status: String,
    pub total_bytes: i64,
    pub created_at: i64,
}

enum DbMsg {
    GetSettings(Sender<Result<AppSettings>>),
    SaveSettings(AppSettings, Sender<Result<()>>),
    UpsertDevice(StoredDevice, Sender<Result<()>>),
    ListDevices(Sender<Result<Vec<StoredDevice>>>),
    ForgetDevice(String, Sender<Result<usize>>),
    UpsertEndpoint(WirelessEndpointRecord, Sender<Result<()>>),
    ListEndpoints(String, Sender<Result<Vec<WirelessEndpointRecord>>>),
    RecordTransfer(FileTransferRecord, Sender<Result<()>>),
    CountTransfers(Sender<Result<i64>>),
    PurgeStaleTransfers(i64, Sender<Result<usize>>),
    Shutdown(Sender<Result<()>>),
}

/// Thread-safe handle to the dedicated single-thread SQLite WAL worker.
pub struct StorageWorker {
    tx: Sender<DbMsg>,
    join: Option<JoinHandle<()>>,
}

impl StorageWorker {
    pub fn open(db_path: PathBuf) -> Result<Self> {
        prepare_secure_db_dir(&db_path)?;
        let (init_tx, init_rx) = mpsc::channel();
        let (tx, rx) = mpsc::channel();

        let join = thread::Builder::new()
            .name("lintas-sqlite".into())
            .spawn(move || {
                let conn = match open_hardened_connection(&db_path) {
                    Ok(c) => {
                        let _ = init_tx.send(Ok(()));
                        c
                    }
                    Err(e) => {
                        let _ = init_tx.send(Err(e));
                        return;
                    }
                };

                while let Ok(msg) = rx.recv() {
                    match msg {
                        DbMsg::GetSettings(reply) => {
                            let _ = reply.send(db_get_settings(&conn));
                        }
                        DbMsg::SaveSettings(s, reply) => {
                            let _ = reply.send(db_save_settings(&conn, &s));
                        }
                        DbMsg::UpsertDevice(dev, reply) => {
                            let _ = reply.send(db_upsert_device(&conn, &dev));
                        }
                        DbMsg::ListDevices(reply) => {
                            let _ = reply.send(db_list_devices(&conn));
                        }
                        DbMsg::ForgetDevice(id, reply) => {
                            let _ = reply.send(db_forget_device(&conn, &id));
                        }
                        DbMsg::UpsertEndpoint(ep, reply) => {
                            let _ = reply.send(db_upsert_endpoint(&conn, &ep));
                        }
                        DbMsg::ListEndpoints(dev_id, reply) => {
                            let _ = reply.send(db_list_endpoints(&conn, &dev_id));
                        }
                        DbMsg::RecordTransfer(tr, reply) => {
                            let _ = reply.send(db_record_transfer(&conn, &tr));
                        }
                        DbMsg::CountTransfers(reply) => {
                            let _ = reply.send(db_count_transfers(&conn));
                        }
                        DbMsg::PurgeStaleTransfers(cutoff, reply) => {
                            let _ = reply.send(db_purge_stale_transfers(&conn, cutoff));
                        }
                        DbMsg::Shutdown(reply) => {
                            // PRD v2: clear transient file_transfers table on normal exit.
                            let res = conn
                                .execute("DELETE FROM file_transfers", [])
                                .map(|_| ())
                                .map_err(StorageError::from);
                            let _ = reply.send(res);
                            break;
                        }
                    }
                }
            })?;

        init_rx.recv().map_err(|_| StorageError::WorkerClosed)??;
        Ok(Self {
            tx,
            join: Some(join),
        })
    }

    pub fn get_settings(&self) -> Result<AppSettings> {
        let (reply_tx, reply_rx) = mpsc::channel();
        self.tx
            .send(DbMsg::GetSettings(reply_tx))
            .map_err(|_| StorageError::WorkerClosed)?;
        reply_rx.recv().map_err(|_| StorageError::WorkerClosed)?
    }

    pub fn save_settings(&self, settings: AppSettings) -> Result<()> {
        let (reply_tx, reply_rx) = mpsc::channel();
        self.tx
            .send(DbMsg::SaveSettings(settings, reply_tx))
            .map_err(|_| StorageError::WorkerClosed)?;
        reply_rx.recv().map_err(|_| StorageError::WorkerClosed)?
    }

    pub fn upsert_device(&self, device: StoredDevice) -> Result<()> {
        let (reply_tx, reply_rx) = mpsc::channel();
        self.tx
            .send(DbMsg::UpsertDevice(device, reply_tx))
            .map_err(|_| StorageError::WorkerClosed)?;
        reply_rx.recv().map_err(|_| StorageError::WorkerClosed)?
    }

    pub fn list_devices(&self) -> Result<Vec<StoredDevice>> {
        let (reply_tx, reply_rx) = mpsc::channel();
        self.tx
            .send(DbMsg::ListDevices(reply_tx))
            .map_err(|_| StorageError::WorkerClosed)?;
        reply_rx.recv().map_err(|_| StorageError::WorkerClosed)?
    }

    pub fn forget_device(&self, device_id: &str) -> Result<usize> {
        let (reply_tx, reply_rx) = mpsc::channel();
        self.tx
            .send(DbMsg::ForgetDevice(device_id.to_string(), reply_tx))
            .map_err(|_| StorageError::WorkerClosed)?;
        reply_rx.recv().map_err(|_| StorageError::WorkerClosed)?
    }

    pub fn upsert_endpoint(&self, endpoint: WirelessEndpointRecord) -> Result<()> {
        let (reply_tx, reply_rx) = mpsc::channel();
        self.tx
            .send(DbMsg::UpsertEndpoint(endpoint, reply_tx))
            .map_err(|_| StorageError::WorkerClosed)?;
        reply_rx.recv().map_err(|_| StorageError::WorkerClosed)?
    }

    pub fn list_endpoints(&self, device_id: &str) -> Result<Vec<WirelessEndpointRecord>> {
        let (reply_tx, reply_rx) = mpsc::channel();
        self.tx
            .send(DbMsg::ListEndpoints(device_id.to_string(), reply_tx))
            .map_err(|_| StorageError::WorkerClosed)?;
        reply_rx.recv().map_err(|_| StorageError::WorkerClosed)?
    }

    pub fn record_transfer(&self, transfer: FileTransferRecord) -> Result<()> {
        let (reply_tx, reply_rx) = mpsc::channel();
        self.tx
            .send(DbMsg::RecordTransfer(transfer, reply_tx))
            .map_err(|_| StorageError::WorkerClosed)?;
        reply_rx.recv().map_err(|_| StorageError::WorkerClosed)?
    }

    pub fn count_transfers(&self) -> Result<i64> {
        let (reply_tx, reply_rx) = mpsc::channel();
        self.tx
            .send(DbMsg::CountTransfers(reply_tx))
            .map_err(|_| StorageError::WorkerClosed)?;
        reply_rx.recv().map_err(|_| StorageError::WorkerClosed)?
    }

    pub fn purge_stale_transfers(&self, older_than_epoch: i64) -> Result<usize> {
        let (reply_tx, reply_rx) = mpsc::channel();
        self.tx
            .send(DbMsg::PurgeStaleTransfers(older_than_epoch, reply_tx))
            .map_err(|_| StorageError::WorkerClosed)?;
        reply_rx.recv().map_err(|_| StorageError::WorkerClosed)?
    }

    pub fn shutdown(mut self) -> Result<()> {
        let (reply_tx, reply_rx) = mpsc::channel();
        let _ = self.tx.send(DbMsg::Shutdown(reply_tx));
        let res = reply_rx.recv().unwrap_or(Ok(()));
        if let Some(handle) = self.join.take() {
            let _ = handle.join();
        }
        res
    }
}

impl Drop for StorageWorker {
    fn drop(&mut self) {
        if let Some(handle) = self.join.take() {
            let (reply_tx, _reply_rx) = mpsc::channel();
            let _ = self.tx.send(DbMsg::Shutdown(reply_tx));
            let _ = handle.join();
        }
    }
}

fn prepare_secure_db_dir(db_path: &Path) -> Result<()> {
    if let Some(parent) = db_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(parent, fs::Permissions::from_mode(0o700))?;
            }
        }
    }
    Ok(())
}

fn open_hardened_connection(db_path: &Path) -> Result<Connection> {
    let conn = Connection::open(db_path)?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if db_path.exists() {
            fs::set_permissions(db_path, fs::Permissions::from_mode(0o600))?;
        }
    }

    conn.execute_batch(
        "PRAGMA foreign_keys = ON;
         PRAGMA journal_mode = WAL;
         PRAGMA busy_timeout = 5000;
         PRAGMA synchronous = NORMAL;",
    )?;

    run_migrations(&conn)?;

    // Startup hygiene: purge transient file_transfers older than 24 hours.
    let cutoff = now_epoch_secs() - FILE_TRANSFER_RETENTION_SECS;
    let _ = db_purge_stale_transfers(&conn, cutoff);
    Ok(conn)
}

fn run_migrations(conn: &Connection) -> Result<()> {
    let current_ver: u32 = conn.query_row("PRAGMA user_version", [], |row| row.get(0))?;
    if current_ver < 1 {
        conn.execute_batch(
            "BEGIN IMMEDIATE;
             CREATE TABLE IF NOT EXISTS app_settings (
                 id INTEGER PRIMARY KEY CHECK (id = 1),
                 locale TEXT NOT NULL DEFAULT 'id',
                 adb_path TEXT,
                 adb_license_accepted_at INTEGER,
                 default_quality_preset TEXT NOT NULL DEFAULT 'balanced',
                 clipboard_disclosure_shown INTEGER NOT NULL DEFAULT 0,
                 check_updates_enabled INTEGER NOT NULL DEFAULT 0,
                 minimize_to_tray_on_close INTEGER NOT NULL DEFAULT 1,
                 default_download_dir TEXT,
                 updated_at INTEGER NOT NULL DEFAULT 0
             );
             INSERT OR IGNORE INTO app_settings (id) VALUES (1);

             CREATE TABLE IF NOT EXISTS devices (
                 id TEXT PRIMARY KEY,
                 serial_number TEXT NOT NULL UNIQUE,
                 display_name TEXT NOT NULL,
                 manufacturer TEXT NOT NULL DEFAULT '',
                 model TEXT NOT NULL,
                 android_version TEXT NOT NULL DEFAULT '',
                 api_level INTEGER NOT NULL DEFAULT 0,
                 is_officially_supported INTEGER NOT NULL DEFAULT 0,
                 paired_at INTEGER,
                 last_connected_at INTEGER,
                 last_transport TEXT NOT NULL DEFAULT 'usb',
                 created_at INTEGER NOT NULL,
                 updated_at INTEGER NOT NULL
             );

             CREATE TABLE IF NOT EXISTS device_preferences (
                 device_id TEXT PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE,
                 auto_connect INTEGER NOT NULL DEFAULT 0,
                 clipboard_sync_enabled INTEGER NOT NULL DEFAULT 1,
                 quality_preset_override TEXT,
                 audio_enabled INTEGER NOT NULL DEFAULT 1,
                 pc_audio_volume INTEGER NOT NULL DEFAULT 80,
                 pc_audio_muted INTEGER NOT NULL DEFAULT 0,
                 turn_screen_off_on_mirror INTEGER NOT NULL DEFAULT 0,
                 stay_awake_while_charging INTEGER NOT NULL DEFAULT 0,
                 power_off_on_disconnect INTEGER NOT NULL DEFAULT 0,
                 mirror_window_width INTEGER,
                 mirror_window_height INTEGER,
                 updated_at INTEGER NOT NULL
             );

             CREATE TABLE IF NOT EXISTS device_wireless_endpoints (
                 id INTEGER PRIMARY KEY AUTOINCREMENT,
                 device_id TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
                 mdns_service_name TEXT,
                 last_ip TEXT NOT NULL,
                 last_port INTEGER NOT NULL,
                 is_tls_paired INTEGER NOT NULL DEFAULT 0,
                 last_seen_at INTEGER NOT NULL,
                 UNIQUE(device_id, last_ip, last_port)
             );

             CREATE TABLE IF NOT EXISTS file_transfers (
                 id TEXT PRIMARY KEY,
                 device_id TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
                 direction TEXT NOT NULL,
                 status TEXT NOT NULL,
                 total_bytes INTEGER NOT NULL DEFAULT 0,
                 created_at INTEGER NOT NULL
             );

             PRAGMA user_version = 1;
             COMMIT;",
        )?;
    }
    Ok(())
}

fn db_get_settings(conn: &Connection) -> Result<AppSettings> {
    conn.query_row(
        "SELECT locale, adb_path, default_quality_preset, clipboard_disclosure_shown,
                check_updates_enabled, minimize_to_tray_on_close, default_download_dir
         FROM app_settings WHERE id = 1",
        [],
        |row| {
            Ok(AppSettings {
                locale: row.get(0)?,
                adb_path: row.get(1)?,
                default_quality_preset: row.get(2)?,
                clipboard_disclosure_shown: row.get::<_, i64>(3)? != 0,
                check_updates_enabled: row.get::<_, i64>(4)? != 0,
                minimize_to_tray_on_close: row.get::<_, i64>(5)? != 0,
                default_download_dir: row.get(6)?,
            })
        },
    )
    .map_err(StorageError::from)
}

fn db_save_settings(conn: &Connection, s: &AppSettings) -> Result<()> {
    conn.execute(
        "UPDATE app_settings SET
            locale = ?1,
            adb_path = ?2,
            default_quality_preset = ?3,
            clipboard_disclosure_shown = ?4,
            check_updates_enabled = ?5,
            minimize_to_tray_on_close = ?6,
            default_download_dir = ?7,
            updated_at = ?8
         WHERE id = 1",
        params![
            s.locale,
            s.adb_path,
            s.default_quality_preset,
            i64::from(s.clipboard_disclosure_shown),
            i64::from(s.check_updates_enabled),
            i64::from(s.minimize_to_tray_on_close),
            s.default_download_dir,
            now_epoch_secs(),
        ],
    )?;
    Ok(())
}

fn db_upsert_device(conn: &Connection, dev: &StoredDevice) -> Result<()> {
    let now = now_epoch_secs();
    conn.execute(
        "INSERT INTO devices (
            id, serial_number, display_name, manufacturer, model,
            android_version, api_level, is_officially_supported,
            last_connected_at, last_transport, created_at, updated_at
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?9, ?9)
        ON CONFLICT(serial_number) DO UPDATE SET
            display_name = excluded.display_name,
            manufacturer = excluded.manufacturer,
            model = excluded.model,
            android_version = excluded.android_version,
            api_level = excluded.api_level,
            is_officially_supported = excluded.is_officially_supported,
            last_connected_at = excluded.last_connected_at,
            last_transport = excluded.last_transport,
            updated_at = excluded.updated_at",
        params![
            dev.id,
            dev.serial_number,
            dev.display_name,
            dev.manufacturer,
            dev.model,
            dev.android_version,
            i64::from(dev.api_level),
            i64::from(dev.is_officially_supported),
            now,
            dev.last_transport,
        ],
    )?;
    conn.execute(
        "INSERT OR IGNORE INTO device_preferences (device_id, updated_at)
         SELECT id, ?1 FROM devices WHERE serial_number = ?2",
        params![now, dev.serial_number],
    )?;
    Ok(())
}

fn db_list_devices(conn: &Connection) -> Result<Vec<StoredDevice>> {
    let mut stmt = conn.prepare(
        "SELECT id, serial_number, display_name, manufacturer, model,
                android_version, api_level, is_officially_supported, last_transport
         FROM devices ORDER BY updated_at DESC",
    )?;
    let rows = stmt.query_map([], |row| {
        Ok(StoredDevice {
            id: row.get(0)?,
            serial_number: row.get(1)?,
            display_name: row.get(2)?,
            manufacturer: row.get(3)?,
            model: row.get(4)?,
            android_version: row.get(5)?,
            api_level: row.get::<_, i64>(6)? as u32,
            is_officially_supported: row.get::<_, i64>(7)? != 0,
            last_transport: row.get(8)?,
        })
    })?;
    let mut out = Vec::new();
    for r in rows {
        out.push(r?);
    }
    Ok(out)
}

fn db_forget_device(conn: &Connection, device_id: &str) -> Result<usize> {
    let affected = conn.execute("DELETE FROM devices WHERE id = ?1", params![device_id])?;
    Ok(affected)
}

fn db_upsert_endpoint(conn: &Connection, ep: &WirelessEndpointRecord) -> Result<()> {
    conn.execute(
        "INSERT INTO device_wireless_endpoints (
            device_id, mdns_service_name, last_ip, last_port, is_tls_paired, last_seen_at
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)
         ON CONFLICT(device_id, last_ip, last_port) DO UPDATE SET
            mdns_service_name = excluded.mdns_service_name,
            is_tls_paired = excluded.is_tls_paired,
            last_seen_at = excluded.last_seen_at",
        params![
            ep.device_id,
            ep.mdns_service_name,
            ep.last_ip,
            i64::from(ep.last_port),
            i64::from(ep.is_tls_paired),
            now_epoch_secs(),
        ],
    )?;
    Ok(())
}

fn db_list_endpoints(conn: &Connection, device_id: &str) -> Result<Vec<WirelessEndpointRecord>> {
    let mut stmt = conn.prepare(
        "SELECT device_id, mdns_service_name, last_ip, last_port, is_tls_paired
         FROM device_wireless_endpoints WHERE device_id = ?1 ORDER BY last_seen_at DESC",
    )?;
    let rows = stmt.query_map(params![device_id], |row| {
        Ok(WirelessEndpointRecord {
            device_id: row.get(0)?,
            mdns_service_name: row.get(1)?,
            last_ip: row.get(2)?,
            last_port: row.get::<_, i64>(3)? as u16,
            is_tls_paired: row.get::<_, i64>(4)? != 0,
        })
    })?;
    let mut out = Vec::new();
    for r in rows {
        out.push(r?);
    }
    Ok(out)
}

fn db_record_transfer(conn: &Connection, tr: &FileTransferRecord) -> Result<()> {
    conn.execute(
        "INSERT OR REPLACE INTO file_transfers (id, device_id, direction, status, total_bytes, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![
            tr.id,
            tr.device_id,
            tr.direction,
            tr.status,
            tr.total_bytes,
            tr.created_at,
        ],
    )?;
    Ok(())
}

fn db_count_transfers(conn: &Connection) -> Result<i64> {
    conn.query_row("SELECT COUNT(*) FROM file_transfers", [], |row| row.get(0))
        .map_err(StorageError::from)
}

fn db_purge_stale_transfers(conn: &Connection, older_than_epoch: i64) -> Result<usize> {
    let deleted = conn.execute(
        "DELETE FROM file_transfers WHERE created_at < ?1",
        params![older_than_epoch],
    )?;
    Ok(deleted)
}

pub fn now_epoch_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}
