#![forbid(unsafe_code)]

//! `scrcpy-server` lifecycle, versioned jar push, CSPRNG `scid` generation,
//! H.264/audio demuxing, and loopback-hardened session handshake.
//!
//! Owner: Arya

pub mod control;
pub mod error;
pub mod protocol;
pub mod session;

pub use control::{
    encode_control_event, encode_keycode, encode_scroll, encode_set_clipboard,
    encode_set_display_power, encode_touch, read_device_message, ClipboardGuard, DeviceMessage,
    KEYCODE_APP_SWITCH, KEYCODE_BACK, KEYCODE_HOME,
};
pub use error::{Result, ScrcpyError};
pub use protocol::{
    generate_scid, read_audio_header, read_audio_packet, read_device_meta, read_dummy_byte,
    read_video_header, read_video_packet, versioned_remote_jar_path, AudioCodecHeader, DeviceMeta,
    ScrcpyLaunchConfig, VideoStreamHeader, AUDIO_CONFIG_ERROR, AUDIO_DISABLED_BY_DEVICE,
    CODEC_ID_H264, CODEC_ID_OPUS, HANDSHAKE_TIMEOUT_MS, MAX_AUDIO_PACKET_BYTES,
    MAX_VIDEO_PACKET_BYTES, PACKET_FLAG_CONFIG, PACKET_FLAG_KEYFRAME, SCRCPY_SERVER_VERSION,
};
pub use session::{connect_forwarded_streams, ConnectedStreams, ScrcpySession};

#[cfg(test)]
mod tests {
    use super::*;
    use lintas_core::QualityPreset;
    use std::io::{Cursor, Write};
    use std::net::{Ipv4Addr, TcpListener};
    use std::thread;

    #[test]
    fn masks_scid_to_31_bits_and_enables_cleanup() {
        let cfg = ScrcpyLaunchConfig::new(0xFFFF_FFFF, QualityPreset::Balanced, true, true);
        assert_eq!(cfg.scid, 0x7FFF_FFFF);
        assert!(cfg.cleanup);
        assert_eq!(cfg.abstract_socket_name(), "localabstract:scrcpy_7fffffff");
    }

    #[test]
    fn generates_nonzero_31bit_csprng_scids() {
        let a = generate_scid().unwrap();
        let b = generate_scid().unwrap();
        assert!(a > 0 && a <= 0x7FFF_FFFF);
        assert!(b > 0 && b <= 0x7FFF_FFFF);
        assert_ne!(a, b);
    }

    #[test]
    fn rejects_oversized_video_packet_before_allocating() {
        let mut fake = Vec::new();
        fake.extend_from_slice(&0u64.to_be_bytes());
        fake.extend_from_slice(&((MAX_VIDEO_PACKET_BYTES as u32) + 1).to_be_bytes());
        let mut cursor = Cursor::new(fake);
        assert!(matches!(
            read_video_packet(&mut cursor),
            Err(ScrcpyError::PacketTooLarge { .. })
        ));
    }

    #[test]
    fn loopback_handshake_and_h264_opus_demux_roundtrip() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();

        let server = thread::spawn(move || {
            // Exact scrcpy-server v3.1 DesktopConnection.open() order:
            // 1. Accept video -> write dummy byte immediately.
            // 2. Accept audio -> accept control.
            // 3. ONLY AFTER all 3 sockets are accepted, send device_meta + codec headers.
            let (mut vid, _) = listener.accept().unwrap();
            vid.write_all(&[0u8]).unwrap();
            let (mut aud, _) = listener.accept().unwrap();
            let (_ctrl, _) = listener.accept().unwrap();

            let mut name = [0u8; 64];
            name[..11].copy_from_slice(b"Pixel 7 Pro");
            vid.write_all(&name).unwrap();
            vid.write_all(&CODEC_ID_H264.to_be_bytes()).unwrap();
            vid.write_all(&1080u32.to_be_bytes()).unwrap();
            vid.write_all(&2400u32.to_be_bytes()).unwrap();

            // Config packet (SPS/PPS)
            let sps = [0x00, 0x00, 0x00, 0x01, 0x67, 0x42, 0x00, 0x1f];
            vid.write_all(&PACKET_FLAG_CONFIG.to_be_bytes()).unwrap();
            vid.write_all(&(sps.len() as u32).to_be_bytes()).unwrap();
            vid.write_all(&sps).unwrap();

            // Keyframe packet
            let idr = [0x00, 0x00, 0x00, 0x01, 0x65, 0x88, 0x84];
            let pts_key = PACKET_FLAG_KEYFRAME | 16_666u64;
            vid.write_all(&pts_key.to_be_bytes()).unwrap();
            vid.write_all(&(idr.len() as u32).to_be_bytes()).unwrap();
            vid.write_all(&idr).unwrap();

            // Audio header + 1 Opus packet
            aud.write_all(&CODEC_ID_OPUS.to_be_bytes()).unwrap();
            let opus = [0xfc, 0xff, 0xfe];
            aud.write_all(&20_000u64.to_be_bytes()).unwrap();
            aud.write_all(&(opus.len() as u32).to_be_bytes()).unwrap();
            aud.write_all(&opus).unwrap();
        });

        let cfg = ScrcpyLaunchConfig::new_random(QualityPreset::Low, true, true).unwrap();
        let mut streams = connect_forwarded_streams(port, &cfg).unwrap();
        assert_eq!(streams.device_meta.device_name, "Pixel 7 Pro");
        let vh = streams.video_header.unwrap();
        assert_eq!(
            (vh.codec_id, vh.width, vh.height),
            (CODEC_ID_H264, 1080, 2400)
        );
        assert_eq!(
            streams.audio_header,
            Some(AudioCodecHeader::Active {
                codec_id: CODEC_ID_OPUS
            })
        );
        assert!(streams.control_stream.is_some());

        let vs = streams.video_stream.as_mut().unwrap();
        let p1 = read_video_packet(vs).unwrap();
        assert!(p1.is_config && !p1.is_keyframe && p1.data.len() == 8);
        let p2 = read_video_packet(vs).unwrap();
        assert!(!p2.is_config && p2.is_keyframe && p2.pts_us == 16_666);

        let aus = streams.audio_stream.as_mut().unwrap();
        let ap = read_audio_packet(aus).unwrap();
        assert_eq!(ap.pts_us, 20_000);
        assert_eq!(ap.data, vec![0xfc, 0xff, 0xfe]);

        server.join().unwrap();
    }

    #[test]
    fn android11_audio_disabled_does_not_fail_video_session() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();

        let server = thread::spawn(move || {
            let (mut vid, _) = listener.accept().unwrap();
            vid.write_all(&[0u8]).unwrap();
            let (mut aud, _) = listener.accept().unwrap();
            let (_ctrl, _) = listener.accept().unwrap();

            vid.write_all(&[0u8; 64]).unwrap();
            vid.write_all(&CODEC_ID_H264.to_be_bytes()).unwrap();
            vid.write_all(&720u32.to_be_bytes()).unwrap();
            vid.write_all(&1600u32.to_be_bytes()).unwrap();

            aud.write_all(&AUDIO_DISABLED_BY_DEVICE.to_be_bytes())
                .unwrap();
        });

        let cfg = ScrcpyLaunchConfig::new_random(QualityPreset::Low, true, true).unwrap();
        let streams = connect_forwarded_streams(port, &cfg).unwrap();
        assert!(streams.video_stream.is_some());
        assert_eq!(
            streams.audio_header,
            Some(AudioCodecHeader::DisabledByDevice)
        );
        assert!(streams.audio_stream.is_none());
        server.join().unwrap();
    }

    #[test]
    fn encodes_touch_nav_display_power_and_clipboard_messages() {
        use lintas_core::ControlEvent;

        let touch = encode_control_event(&ControlEvent::PointerDown { x: 0.5, y: 0.5 }, 1080, 2400);
        assert_eq!(touch.len(), 1);
        assert_eq!(touch[0].len(), 32);
        assert_eq!(touch[0][0], control::MSG_INJECT_TOUCH_EVENT);

        let nav = encode_control_event(&ControlEvent::NavBack, 1080, 2400);
        assert_eq!(nav.len(), 2);
        assert_eq!(nav[0][0], control::MSG_INJECT_KEYCODE);

        let power = encode_control_event(&ControlEvent::SetScreenPower { on: false }, 1080, 2400);
        assert_eq!(power, vec![vec![control::MSG_SET_DISPLAY_POWER, 0]]);

        let clip = encode_set_clipboard(42, true, "hello").unwrap();
        assert_eq!(clip[0], control::MSG_SET_CLIPBOARD);
        assert_eq!(&clip[14..], b"hello");

        let too_big = "a".repeat(lintas_core::MAX_CLIPBOARD_BYTES + 1);
        assert!(matches!(
            encode_set_clipboard(1, false, &too_big),
            Err(ScrcpyError::PacketTooLarge { .. })
        ));
    }

    #[test]
    fn clipboard_guard_normalizes_crlf_and_suppresses_echo_within_500ms() {
        use std::time::{Duration, Instant};

        let mut guard = ClipboardGuard::new();
        let t0 = Instant::now();
        assert_eq!(
            guard.should_propagate("line1\r\nline2", t0).as_deref(),
            Some("line1\nline2")
        );
        assert!(guard
            .should_propagate("line1\nline2", t0 + Duration::from_millis(200))
            .is_none());
        assert!(guard
            .should_propagate("line1\nline2", t0 + Duration::from_millis(600))
            .is_some());
    }
}
