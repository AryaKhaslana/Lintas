//! Developer USB probe: lists detected Android devices via system `adb`
//! and optionally starts a live H.264 stream if `--jar <path> --sha256 <hex>` are passed.

use lintas_adb::AdbClient;
use lintas_core::QualityPreset;
use lintas_scrcpy::{read_video_packet, ScrcpyLaunchConfig, ScrcpySession};
use std::path::PathBuf;

fn main() {
    let adb = match AdbClient::detect_system() {
        Ok(client) => client,
        Err(err) => {
            eprintln!("ADB detection failed: {err}");
            std::process::exit(1);
        }
    };

    println!(
        "Using adb {} (Platform-Tools {})",
        adb.adb_path().display(),
        adb.version().raw
    );

    let devices = match adb.list_canonical_devices() {
        Ok(list) => list,
        Err(err) => {
            eprintln!("Failed to list devices: {err}");
            std::process::exit(1);
        }
    };

    if devices.is_empty() {
        println!("No authorized Android devices found.");
        return;
    }

    for dev in &devices {
        println!(
            "- {} (id={}, Android {} / API {}, transport={:?}, official={})",
            dev.display_name,
            dev.id.0,
            dev.android_version,
            dev.api_level,
            dev.active_transport,
            dev.is_officially_supported
        );
    }

    let args: Vec<String> = std::env::args().collect();
    let jar = args
        .windows(2)
        .find(|w| w[0] == "--jar")
        .map(|w| PathBuf::from(&w[1]));
    let sha = args
        .windows(2)
        .find(|w| w[0] == "--sha256")
        .map(|w| w[1].clone());

    if let (Some(jar_path), Some(expected_sha)) = (jar, sha) {
        let target = &devices[0].id.0;
        let cfg =
            ScrcpyLaunchConfig::new_random(QualityPreset::Low, true, false).expect("CSPRNG scid");
        let mut session = ScrcpySession::start(&adb, target, &jar_path, &expected_sha, cfg)
            .expect("start scrcpy session");
        println!(
            "Connected to {} — video header: {:?}",
            session.streams.device_meta.device_name, session.streams.video_header
        );
        if let Some(vs) = session.streams.video_stream.as_mut() {
            for i in 0..5 {
                let pkt = read_video_packet(vs).expect("read H.264 packet");
                println!(
                    "  pkt #{i}: {} bytes (config={}, keyframe={}, pts_us={})",
                    pkt.data.len(),
                    pkt.is_config,
                    pkt.is_keyframe,
                    pkt.pts_us
                );
            }
        }
        session.shutdown();
    }
}
