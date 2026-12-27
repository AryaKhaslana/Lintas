use lintas_adb::{
    validate_apk_install_path, validate_archive_entry_path, AdbError, AdbSyncSession,
};
use lintas_core::MIN_DISK_HEADROOM_BYTES;
use std::fs;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::path::Path;
use std::sync::atomic::AtomicBool;
use std::thread;

fn read_adb_cmd(stream: &mut TcpStream) -> String {
    let mut len_hex = [0u8; 4];
    stream.read_exact(&mut len_hex).unwrap();
    let len = usize::from_str_radix(&String::from_utf8_lossy(&len_hex), 16).unwrap();
    let mut buf = vec![0u8; len];
    stream.read_exact(&mut buf).unwrap();
    String::from_utf8(buf).unwrap()
}

fn read_sync_req(stream: &mut TcpStream) -> ([u8; 4], Vec<u8>) {
    let mut hdr = [0u8; 8];
    stream.read_exact(&mut hdr).unwrap();
    let id = [hdr[0], hdr[1], hdr[2], hdr[3]];
    let len = u32::from_le_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]) as usize;
    let mut payload = vec![0u8; len];
    if len > 0 {
        stream.read_exact(&mut payload).unwrap();
    }
    (id, payload)
}

fn write_dent(stream: &mut TcpStream, mode: u32, size: u32, mtime: u32, name: &str) {
    stream.write_all(b"DENT").unwrap();
    stream.write_all(&mode.to_le_bytes()).unwrap();
    stream.write_all(&size.to_le_bytes()).unwrap();
    stream.write_all(&mtime.to_le_bytes()).unwrap();
    stream
        .write_all(&(name.len() as u32).to_le_bytes())
        .unwrap();
    stream.write_all(name.as_bytes()).unwrap();
}

#[test]
fn loopback_adb_sync_list_pull_collision_low_disk_and_push() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let port = listener.local_addr().unwrap().port();

    let server = thread::spawn(move || {
        let (mut s, _) = listener.accept().unwrap();
        assert_eq!(read_adb_cmd(&mut s), "host:transport:TEST123");
        s.write_all(b"OKAY").unwrap();
        assert_eq!(read_adb_cmd(&mut s), "sync:");
        s.write_all(b"OKAY").unwrap();

        // 1) LIST /sdcard/Download -> regular files + symlink + dotfile
        let (id, path) = read_sync_req(&mut s);
        assert_eq!(&id, b"LIST");
        assert_eq!(path, b"/sdcard/Download");
        write_dent(&mut s, 0o100_644, 120, 1000, "older.jpg");
        write_dent(&mut s, 0o100_644, 240, 2000, "newest.pdf");
        write_dent(&mut s, 0o120_777, 10, 9999, "evil_link"); // symlink -> must skip
        write_dent(&mut s, 0o100_644, 10, 9999, ".hidden"); // dotfile -> must skip
        s.write_all(b"DONE").unwrap();
        s.write_all(&[0u8; 16]).unwrap();

        // 2) STAT for low-disk check
        let (id, _) = read_sync_req(&mut s);
        assert_eq!(&id, b"STAT");
        s.write_all(b"STAT").unwrap();
        s.write_all(&0o100_644u32.to_le_bytes()).unwrap();
        s.write_all(&1024u32.to_le_bytes()).unwrap();
        s.write_all(&2000u32.to_le_bytes()).unwrap();

        // 3) STAT + RECV for actual pull #1
        let (id, _) = read_sync_req(&mut s);
        assert_eq!(&id, b"STAT");
        s.write_all(b"STAT").unwrap();
        s.write_all(&0o100_644u32.to_le_bytes()).unwrap();
        s.write_all(&11u32.to_le_bytes()).unwrap();
        s.write_all(&2000u32.to_le_bytes()).unwrap();

        let (id, _) = read_sync_req(&mut s);
        assert_eq!(&id, b"RECV");
        s.write_all(b"DATA").unwrap();
        s.write_all(&11u32.to_le_bytes()).unwrap();
        s.write_all(b"hello-world").unwrap();
        s.write_all(b"DONE").unwrap();
        s.write_all(&0u32.to_le_bytes()).unwrap();

        // 4) STAT + RECV for pull #2 (collision -> auto-rename "(1)")
        let (id, _) = read_sync_req(&mut s);
        assert_eq!(&id, b"STAT");
        s.write_all(b"STAT").unwrap();
        s.write_all(&0o100_644u32.to_le_bytes()).unwrap();
        s.write_all(&11u32.to_le_bytes()).unwrap();
        s.write_all(&2000u32.to_le_bytes()).unwrap();

        let (id, _) = read_sync_req(&mut s);
        assert_eq!(&id, b"RECV");
        s.write_all(b"DATA").unwrap();
        s.write_all(&11u32.to_le_bytes()).unwrap();
        s.write_all(b"hello-world").unwrap();
        s.write_all(b"DONE").unwrap();
        s.write_all(&0u32.to_le_bytes()).unwrap();

        // 5) SEND + DATA + DONE for push
        let (id, spec) = read_sync_req(&mut s);
        assert_eq!(&id, b"SEND");
        assert!(String::from_utf8_lossy(&spec).starts_with("/sdcard/Download/upload.txt,"));
        let (id, data) = read_sync_req(&mut s);
        assert_eq!(&id, b"DATA");
        assert_eq!(data, b"push-bytes");
        let mut done_hdr = [0u8; 8];
        s.read_exact(&mut done_hdr).unwrap();
        assert_eq!(&done_hdr[0..4], b"DONE");
        s.write_all(b"OKAY").unwrap();
        s.write_all(&0u32.to_le_bytes()).unwrap();
    });

    let tmp_dir = std::env::temp_dir().join(format!("lintas-sync-test-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp_dir);
    fs::create_dir_all(&tmp_dir).unwrap();

    let mut sync = AdbSyncSession::connect_on_port(port, "TEST123").unwrap();
    let recent = sync
        .list_recent_files(&["/sdcard/Download"], 0, 100)
        .unwrap();
    assert_eq!(recent.len(), 2);
    assert_eq!(recent[0].name, "newest.pdf");
    assert_eq!(recent[1].name, "older.jpg");

    let cancel = AtomicBool::new(false);
    // Reject pull when free space < file_size + 200 MiB headroom
    assert!(matches!(
        sync.pull_file(
            "/sdcard/Download/newest.pdf",
            &tmp_dir,
            MIN_DISK_HEADROOM_BYTES - 1,
            &cancel,
            |_, _| {}
        ),
        Err(AdbError::InsufficientDiskSpace { .. })
    ));

    let plenty = MIN_DISK_HEADROOM_BYTES + 10_000;
    let first = sync
        .pull_file(
            "/sdcard/Download/newest.pdf",
            &tmp_dir,
            plenty,
            &cancel,
            |_, _| {},
        )
        .unwrap();
    assert_eq!(first.file_name().unwrap(), "newest.pdf");
    assert_eq!(fs::read(&first).unwrap(), b"hello-world");

    let second = sync
        .pull_file(
            "/sdcard/Download/newest.pdf",
            &tmp_dir,
            plenty,
            &cancel,
            |_, _| {},
        )
        .unwrap();
    assert_eq!(second.file_name().unwrap(), "newest (1).pdf");

    let upload_file = tmp_dir.join("upload.txt");
    fs::write(&upload_file, b"push-bytes").unwrap();
    let pushed = sync
        .push_file(&upload_file, "/sdcard/Download", &cancel, |_, _| {})
        .unwrap();
    assert_eq!(pushed, 10);

    drop(sync);
    server.join().unwrap();
    let _ = fs::remove_dir_all(&tmp_dir);
}

#[test]
fn rejects_zip_slip_entries_and_apk_flag_injection() {
    let tmp_dir = std::env::temp_dir().join(format!("lintas-sec-test-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp_dir);
    fs::create_dir_all(&tmp_dir).unwrap();

    assert!(matches!(
        validate_archive_entry_path(&tmp_dir, "../../evil.exe"),
        Err(AdbError::ZipSlipRejected(_))
    ));
    assert!(matches!(
        validate_archive_entry_path(&tmp_dir, r"C:\Windows\System32\evil.dll"),
        Err(AdbError::ZipSlipRejected(_))
    ));
    assert!(matches!(
        validate_archive_entry_path(&tmp_dir, "/etc/cron.d/pwn"),
        Err(AdbError::ZipSlipRejected(_))
    ));
    assert!(validate_archive_entry_path(&tmp_dir, "platform-tools/adb.exe").is_ok());

    // APK argument injection starting with '-'
    assert!(matches!(
        validate_apk_install_path(Path::new("-r.apk")),
        Err(AdbError::InvalidApkPath(_))
    ));

    // Symlink APK rejection (Unix)
    #[cfg(unix)]
    {
        use lintas_adb::AdbPathError;
        use std::os::unix::fs::symlink;
        let real_apk = tmp_dir.join("legit.apk");
        let link_apk = tmp_dir.join("link.apk");
        fs::write(&real_apk, b"PK").unwrap();
        symlink(&real_apk, &link_apk).unwrap();
        assert!(matches!(
            validate_apk_install_path(&link_apk),
            Err(AdbError::Path(AdbPathError::SymlinkRejected))
        ));
        assert!(validate_apk_install_path(&real_apk).is_ok());
    }

    let _ = fs::remove_dir_all(&tmp_dir);
}

#[test]
fn aborts_pull_and_cleans_part_file_when_stream_exceeds_disk_headroom() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let port = listener.local_addr().unwrap().port();

    let server = thread::spawn(move || {
        let (mut s, _) = listener.accept().unwrap();
        assert_eq!(read_adb_cmd(&mut s), "host:transport:LIE123");
        s.write_all(b"OKAY").unwrap();
        assert_eq!(read_adb_cmd(&mut s), "sync:");
        s.write_all(b"OKAY").unwrap();

        // Server lies in STAT (claims 5 bytes), then streams 128 bytes.
        let (id, _) = read_sync_req(&mut s);
        assert_eq!(&id, b"STAT");
        s.write_all(b"STAT").unwrap();
        s.write_all(&0o100_644u32.to_le_bytes()).unwrap();
        s.write_all(&5u32.to_le_bytes()).unwrap();
        s.write_all(&2000u32.to_le_bytes()).unwrap();

        let (id, _) = read_sync_req(&mut s);
        assert_eq!(&id, b"RECV");
        let _ = s.write_all(b"DATA");
        let _ = s.write_all(&128u32.to_le_bytes());
        let _ = s.write_all(&[0xAB; 128]);
    });

    let tmp_dir = std::env::temp_dir().join(format!("lintas-diskcap-test-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp_dir);
    fs::create_dir_all(&tmp_dir).unwrap();

    let mut sync = AdbSyncSession::connect_on_port(port, "LIE123").unwrap();
    let cancel = AtomicBool::new(false);
    let err = sync.pull_file(
        "/sdcard/Download/bomb.bin",
        &tmp_dir,
        MIN_DISK_HEADROOM_BYTES + 20,
        &cancel,
        |_, _| {},
    );
    assert!(matches!(err, Err(AdbError::InsufficientDiskSpace { .. })));
    assert!(!tmp_dir.join("bomb.bin.lintas.part").exists());
    assert!(!tmp_dir.join("bomb.bin").exists());

    drop(sync);
    server.join().unwrap();
    let _ = fs::remove_dir_all(&tmp_dir);
}
